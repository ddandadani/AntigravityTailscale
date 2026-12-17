package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mdp/qrterminal/v3"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/acp"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/app"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/tailscale"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/controller"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/service"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		runServe()
		return
	}
	switch os.Args[1] {
	case "serve":
		runServe()
	case "setup":
		runSetup(os.Args[2:])
	case "connect", "pair":
		runPair(os.Args[2:])
	case "disconnect":
		runDisconnect(os.Args[2:])
	case "status":
		runStatus()
	case "guide", "howto":
		runGuide(os.Args[2:])
	case "hook":
		runHook(os.Args[2:])
	case "install":
		runInstall()
	case "doctor":
		runDoctor()
	case "tailscale":
		runTailscale(os.Args[2:])
	case "devices":
		runDevices(os.Args[2:])
	case "config":
		runConfig(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("pocketd %s (%s/%s)\n", service.Version, runtime.GOOS, runtime.GOARCH)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`Antigravity Pocket (pocketd) - Private Tailscale browser bridge for Google Antigravity

Everyday Commands:
  pocketd setup [--port <https-port>]        First-time setup: verify prerequisites & enable private Tailscale HTTPS (default 443)
  pocketd connect [--port <https-port>]      Connect a new phone/browser (QR code + laptop 6-char SAS confirm)
  pocketd disconnect [<device-id> | --all]   Cut Tailscale access, revoke one device, or revoke all & disconnect
  pocketd status                             Check health, Tailnet URL, and list paired devices
  pocketd guide [topic]                      Built-in how-to (topics: requirements, first-connect, disconnect, security)

Advanced / Plugin Commands:
  pocketd serve                              Run the loopback HTTP+WS sidecar & isolated admin socket
  pocketd install                            Install/update the Antigravity Plugin bundle
  pocketd pair [--bearer] [--port <port>]    Alias for connect with advanced options
  pocketd tailscale enable|disable [--port]  Manage targeted Tailscale HTTPS serving (default port 443)
  pocketd devices list|revoke <id>           Manage paired devices (live via admin socket)
  pocketd config get|set <key> <value>       Manage host-local security policy (live via admin socket)
  pocketd doctor                             Run environment diagnostics only
  pocketd hook <event>                       Internal hook entrypoint invoked by hooks.json
  pocketd version                            Print version`)
}

type acpPolicyAdapter struct {
	cfg *store.ConfigStore
}

func (p acpPolicyAdapter) AgyBinary() string               { return p.cfg.Settings().AgyBinary }
func (p acpPolicyAdapter) AllowedWorkspaceRoots() []string { return p.cfg.Settings().AllowedWorkspaceRoots }
func (p acpPolicyAdapter) DataDir() string                 { return p.cfg.DataDir }
func (p acpPolicyAdapter) AppDataDir() string              { return p.cfg.AppDataDir }
func (p acpPolicyAdapter) AllowRemoteAlwaysApprove() bool {
	return p.cfg.Settings().AllowRemoteAlwaysApprove
}
func (p acpPolicyAdapter) AllowRemoteTurbo() bool {
	return p.cfg.Settings().AllowRemoteTurbo
}
func (p acpPolicyAdapter) ApprovalTimeout() time.Duration {
	return time.Duration(p.cfg.Settings().ApprovalTimeoutSec) * time.Second
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runServe() {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if !isLoopbackListenAddr(cfg.ListenAddr) {
		log.Fatalf("SECURITY REFUSAL: POCKETD_LISTEN=%q must bind strictly to a loopback address (127.0.0.1, ::1, or localhost)", cfg.ListenAddr)
	}

	// Single-writer lock BEFORE touching admin.sock (C-1 / M-8 / SEC-26).
	lock, err := store.TryLock(cfg.LockPath())
	if err != nil {
		log.Fatalf("cannot start pocketd: %v", err)
	}
	defer func() { _ = lock.Unlock() }()

	// Detect Tailscale Funnel & auto-record canonical Tailnet HTTPS origin (T-14 / H-3).
	tsCtx, tsCancel := context.WithTimeout(context.Background(), 4*time.Second)
	tsInfo := tailscale.Inspect(tsCtx, cfg.ListenAddr)
	tsCancel()
	if tsInfo.FunnelActive {
		log.Fatalf("SECURITY REFUSAL: %v - disable Funnel (`tailscale funnel off`) before running pocketd", model.ErrFunnelDetected)
	}
	if tsInfo.HTTPSURL != "" && cfg.Settings().CanonicalOrigin == "" {
		_ = cfg.UpdateSettings(func(st *model.HostSettings) {
			st.CanonicalOrigin = tsInfo.HTTPSURL
		})
	}

	adminSecret, err := cfg.RotateAdminSecret()
	if err != nil {
		log.Fatalf("rotate admin secret: %v", err)
	}

	notifSvc, err := service.NewNotificationService(cfg)
	if err != nil {
		log.Fatalf("init notification service: %v", err)
	}

	authSvc, err := service.NewAuthService(cfg, nil, notifSvc, notifSvc)
	if err != nil {
		notifSvc.Shutdown()
		log.Fatalf("init auth service: %v", err)
	}

	hub := controller.NewHub(cfg, authSvc)
	authSvc.SetTerminator(hub)

	apprSvc := service.NewApprovalService(cfg, hub, notifSvc)
	appClient := app.NewLSClient(cfg.LSAddress, cfg.CSRFToken, cfg.BrainDir)

	acpMgr, err := acp.NewManager(
		cfg.ACPStatePath(),
		acpPolicyAdapter{cfg: cfg},
		apprSvc,
		acp.Callbacks{
			OnDelta: func(d model.StreamDelta) {
				hub.Broadcast("stream.delta", d)
			},
			OnConversationUpdated: func(c model.Conversation) {
				hub.Broadcast("conversation.updated", c)
			},
			OnStepAdded: func(convID string, step model.MessageStep) {
				hub.Broadcast("message.step", map[string]any{
					"conversationId": convID,
					"step":           step,
				})
			},
			OnTurnFinished: func(c model.Conversation, errMsg string) {
				title := "Mobile Chat Finished"
				body := c.Title
				cat := "done"
				if errMsg != "" {
					title = "Mobile Chat Error"
					body = errMsg
					cat = "error"
				}
				notifSvc.Send(context.Background(), model.Notification{
					Title:          title,
					Body:           body,
					Category:       cat,
					ConversationID: c.ID,
					Priority:       "default",
				})
			},
		},
	)
	if err != nil {
		notifSvc.Shutdown()
		log.Fatalf("init acp manager: %v", err)
	}

	convSvc := service.NewConversationService(cfg, appClient, acpMgr, hub)
	hookSvc := service.NewHookService(cfg, authSvc, apprSvc, hub, notifSvc)
	hostSvc := service.NewHostService(cfg, appClient, acpMgr, authSvc, apprSvc, hub, hub.ClientCount)

	adminSrv, err := controller.NewAdminServer(cfg, adminSecret, authSvc, hookSvc, hostSvc)
	if err != nil {
		acpMgr.Shutdown()
		notifSvc.Shutdown()
		log.Fatalf("init admin socket server: %v", err)
	}

	router := controller.NewRouter(cfg, authSvc, convSvc, apprSvc, hostSvc, notifSvc, hub)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	watcherDone := make(chan struct{})
	watcher := app.NewWatcher(cfg.BrainDir, func(convID string, step model.MessageStep) {
		hub.Broadcast("message.step", map[string]any{
			"conversationId": convID,
			"step":           step,
		})
	})
	go func() {
		defer close(watcherDone)
		if err := watcher.Run(ctx); err != nil {
			log.Printf("transcript watcher exited: %v", err)
		}
	}()

	adminErrCh := make(chan error, 1)
	go func() {
		if err := adminSrv.Serve(); !controller.IsServerClosed(err) {
			adminErrCh <- err
		}
		close(adminErrCh)
	}()

	httpErrCh := make(chan error, 1)
	go func() {
		log.Printf("pocketd %s listening on http://%s (admin=%s, LS=%v, ACP=%v)",
			service.Version, cfg.ListenAddr, cfg.AdminSockPath, appClient.Configured(), acpMgr.Available())
		if err := httpSrv.ListenAndServe(); !controller.IsServerClosed(err) {
			httpErrCh <- err
		}
		close(httpErrCh)
	}()

	select {
	case <-ctx.Done():
	case err := <-adminErrCh:
		if err != nil {
			log.Printf("admin server error: %v", err)
		}
	case err := <-httpErrCh:
		if err != nil {
			log.Printf("http server error: %v", err)
		}
	}

	// Ordered graceful shutdown (M-7 / NFR-05):
	// 1. Stop accepting -> 2. Answer pending approvals with ask -> 3. Close WS ->
	// 4. Kill ACP process groups -> 5. Drain HTTP/admin/watcher/notifier -> 6. Release lock.
	stop()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer shutCancel()

	apprSvc.Shutdown()
	hub.Shutdown()
	acpMgr.Shutdown()
	_ = adminSrv.Shutdown(shutCtx)
	_ = httpSrv.Shutdown(shutCtx)
	<-watcherDone
	notifSvc.Shutdown()
}

// --- Two-Phase Pairing CLI (`pocketd pair`) ---

func BuildPairFragmentURL(hostURL, code string) string {
	return fmt.Sprintf("%s/#pair=%s", strings.TrimRight(hostURL, "/"), url.QueryEscape(code))
}

func runPair(args []string) {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	defaultPort := configuredTailscalePort(cfg)
	port, portSet, rest, err := parsePortFlag(args, defaultPort)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	allowBearer := false
	autoApprove := false
	for _, arg := range rest {
		switch arg {
		case "--bearer":
			allowBearer = true
		case "--auto-approve":
			autoApprove = true
		}
	}

	secret, err := cfg.ReadAdminSecret()
	if err != nil {
		fmt.Fprintln(os.Stderr, "pocketd does not appear to be running yet (missing admin.secret). Start `pocketd serve` first.")
		os.Exit(1)
	}

	client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, 2*time.Second, 10*time.Second)

	// Ensure Tailscale HTTPS serve is active (never Funnel) and canonicalOrigin is synced in the live
	// daemon BEFORE printing the QR code so newly paired phones never hit `forbidden_host`.
	tsCtx, tsCancel := context.WithTimeout(context.Background(), 10*time.Second)
	ts := tailscale.Inspect(tsCtx, cfg.ListenAddr)
	if ts.FunnelActive {
		tsCancel()
		fmt.Fprintln(os.Stderr, "SECURITY REFUSAL: Tailscale Funnel is active! Run `tailscale funnel off` before connecting a device.")
		os.Exit(1)
	}
	if ts.Installed && ts.Running && (!ts.ServeActive || portSet) {
		fmt.Printf("Enabling private Tailscale HTTPS:%d serving for this machine...\n", port)
		if _, err := tailscale.EnableServeOnPort(tsCtx, cfg.ListenAddr, port); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not auto-enable Tailscale serve (%v). Run `pocketd setup`.\n", err)
		} else {
			ts = tailscale.Inspect(tsCtx, cfg.ListenAddr)
		}
	}
	tsCancel()
	effectiveURL := tailscale.FormatHTTPSURL(ts.DNSName, port)
	if effectiveURL != "" && (cfg.Settings().CanonicalOrigin == "" || portSet) {
		syncTailscaleOriginAndPort(cfg, client, secret, effectiveURL, port)
	}

	payload, _ := json.Marshal(map[string]bool{
		"allowBearer": allowBearer,
		"autoApprove": autoApprove,
	})
	resp, err := adminRequest(client, http.MethodPost, "/internal/pair/create", secret, payload)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Could not reach pocketd admin socket (%v). Is Antigravity App / `pocketd serve` running?\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		fmt.Fprintf(os.Stderr, "Failed to create pairing challenge (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		os.Exit(1)
	}

	var ch model.PairingChallenge
	if err := json.NewDecoder(resp.Body).Decode(&ch); err != nil {
		log.Fatalf("decode challenge: %v", err)
	}

	hostURL := effectiveURL
	if hostURL == "" {
		hostURL = cfg.Settings().CanonicalOrigin
	}
	if hostURL == "" && ts.HTTPSURL != "" {
		hostURL = ts.HTTPSURL
	}
	if hostURL == "" {
		hostURL = "http://" + cfg.ListenAddr
	}

	// Fragment-only URL (#pair=): NEVER query parameter (?pair=)!
	qrURL := BuildPairFragmentURL(hostURL, ch.Code)

	fmt.Println()
	fmt.Println("=== Antigravity Pocket - Two-Phase Browser Pairing ===")
	fmt.Printf("Host URL:     %s\n", hostURL)
	fmt.Printf("Pairing Code: %s  (single-use, expires in 5 min)\n", ch.Code)
	fmt.Printf("Browser Link: %s\n", qrURL)
	if !ts.ServeActive && ts.Installed {
		fmt.Println("\nTip: Run `pocketd tailscale enable` to expose HTTPS on your private Tailnet.")
	}
	fmt.Println("\nScan this QR code with your iPhone Camera (or enter the code inside the Home-Screen PWA):")
	qrterminal.GenerateHalfBlock(qrURL, qrterminal.L, os.Stdout)
	fmt.Println()

	if autoApprove {
		fmt.Println("Auto-approve mode enabled; waiting is skipped.")
		return
	}

	fmt.Println("Waiting for your phone to submit the pairing code (Ctrl+C to cancel)...")
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for time.Now().UTC().Before(ch.ExpiresAt) {
		<-ticker.C
		stResp, err := adminRequest(client, http.MethodGet, "/internal/pair/status/"+ch.ChallengeID, secret, nil)
		if err != nil {
			continue
		}
		var st model.PairStatus
		_ = json.NewDecoder(stResp.Body).Decode(&st)
		_ = stResp.Body.Close()

		if st.State == "pending_confirm" {
			fmt.Println()
			fmt.Printf("Incoming device: %s (%s)\n", st.DeviceName, st.Platform)
			if st.TailscaleUser != "" {
				fmt.Printf("Tailscale user:  %s\n", st.TailscaleUser)
			}
			fmt.Printf("Verification SAS: %s  <-- Confirm this matches your phone screen!\n", st.SAS)
			fmt.Print("Approve pairing? [y/N]: ")

			reader := bufio.NewReader(os.Stdin)
			ans, _ := reader.ReadString('\n')
			approved := strings.EqualFold(strings.TrimSpace(ans), "y") || strings.EqualFold(strings.TrimSpace(ans), "yes")

			confirmBody, _ := json.Marshal(map[string]any{
				"challengeId": ch.ChallengeID,
				"approve":     approved,
			})
			cResp, err := adminRequest(client, http.MethodPost, "/internal/pair/confirm", secret, confirmBody)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed to confirm pairing: %v\n", err)
				os.Exit(1)
			}
			_ = cResp.Body.Close()
			if approved {
				fmt.Printf("Approved! %s is now paired.\n", st.DeviceName)
			} else {
				fmt.Println("Pairing denied and pending token burned.")
			}
			return
		}
		if st.State == "expired" || st.State == "denied" {
			fmt.Println("Pairing challenge expired or was denied.")
			return
		}
	}
	fmt.Println("Pairing challenge timed out.")
}

// --- Hardened Lifecycle Hook Client (`pocketd hook`) ---

func runHook(args []string) {
	eventType := "event"
	if len(args) > 0 {
		eventType = args[0]
	}

	// Cap stdin at 16 MiB+1 so we can detect truncation and fail closed on oversized PreToolUse payloads.
	const maxHookStdin = 16 << 20
	stdinBytes, err := io.ReadAll(io.LimitReader(os.Stdin, maxHookStdin+1))
	if err != nil || len(bytes.TrimSpace(stdinBytes)) == 0 {
		fmt.Println("{}")
		return
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		fmt.Println("{}")
		return
	}

	offlineFallback := func() {
		if eventType == "pre-tool-use" && cfg.Settings().MobileApprovalMode {
			// M-4: Do NOT silently auto-run desktop tools if daemon crashed while MobileApprovalMode is ON.
			fmt.Println(`{"decision":"ask","reason":"Antigravity Pocket daemon unreachable; confirm on desktop."}`)
			return
		}
		fmt.Println("{}")
	}

	if len(stdinBytes) > maxHookStdin {
		if eventType == "pre-tool-use" {
			fmt.Println(`{"decision":"ask","reason":"Tool payload exceeded 16 MiB inspection cap; confirm on desktop."}`)
			return
		}
		fmt.Println("{}")
		return
	}

	// Local pre-tool-use fast checks:
	// 1. Agent-as-adversary sensitive path guard ALWAYS forces "ask" even if daemon is offline!
	// 2. Truncate oversized args (>32 KiB) so big write_to_file payloads never hit 413 (H-06).
	postBody := stdinBytes
	if eventType == "pre-tool-use" {
		var parsed service.PreToolUseInput
		if err := json.Unmarshal(stdinBytes, &parsed); err != nil {
			// Fail closed on unparseable PreToolUse payload so sensitive paths cannot hide behind malformed JSON.
			fmt.Println(`{"decision":"ask","reason":"Unparseable PreToolUse payload; confirm on desktop."}`)
			return
		}
		if service.IsSensitiveToolTarget(parsed.ToolCall.Args, cfg.DataDir, cfg.AppDataDir) {
			fmt.Println(`{"decision":"ask","reason":"Sensitive Antigravity Pocket or credential path requires desktop confirmation."}`)
			return
		}
		parsed.ToolCall.Args = model.TruncateHookArgs(parsed.ToolCall.Args, 32*1024)
		if b, err := json.Marshal(parsed); err == nil {
			postBody = b
		}
		// If multi-field payload still exceeds the 1 MiB HTTP limit, truncate further or fail closed to ask.
		if len(postBody) >= controller.MaxJSONBodyBytes {
			parsed.ToolCall.Args = model.TruncateHookArgs(parsed.ToolCall.Args, 4*1024)
			if b, err := json.Marshal(parsed); err == nil && len(b) < controller.MaxJSONBodyBytes {
				postBody = b
			} else {
				fmt.Println(`{"decision":"ask","reason":"Oversized PreToolUse payload; confirm on desktop."}`)
				return
			}
		}
	}

	secret, err := cfg.ReadAdminSecret()
	if err != nil {
		offlineFallback()
		return
	}

	endpoint := "/internal/hook/event"
	reqTimeout := 4 * time.Second
	if eventType == "pre-tool-use" {
		endpoint = "/internal/hook/pre-tool-use"
		reqTimeout = 115 * time.Second
	}

	client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, 300*time.Millisecond, reqTimeout)
	resp, err := adminRequest(client, http.MethodPost, endpoint, secret, postBody)
	if err != nil {
		offlineFallback()
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil || resp.StatusCode != http.StatusOK {
		offlineFallback()
		return
	}

	// Strict schema validation on daemon output (M-4 / SEC-24).
	if eventType == "pre-tool-use" {
		var out service.PreToolUseOutput
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out); err != nil {
			offlineFallback()
			return
		}
		switch out.Decision {
		case "", "allow", "deny", "ask", "force_ask":
		default:
			offlineFallback()
			return
		}
		clean, _ := json.Marshal(out)
		fmt.Println(string(clean))
		return
	}
	fmt.Println("{}")
}

// --- Single-Writer Device & Config CLI (`pocketd devices`, `pocketd config`) ---

func runDevices(args []string) {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}

	// Route through running daemon's admin socket first (C-1 / C-02 / SEC-16).
	if secret, err := cfg.ReadAdminSecret(); err == nil {
		client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, 1*time.Second, 5*time.Second)
		switch sub {
		case "list":
			if resp, err := adminRequest(client, http.MethodGet, "/internal/devices", secret, nil); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var out struct {
						Devices []model.PublicDevice `json:"devices"`
					}
					_ = json.NewDecoder(resp.Body).Decode(&out)
					printDevices(out.Devices)
					return
				}
			}
		case "revoke":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "Usage: pocketd devices revoke <device-id>")
				os.Exit(2)
			}
			if resp, err := adminRequest(client, http.MethodDelete, "/internal/devices/"+url.PathEscape(args[1]), secret, nil); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					fmt.Printf("Revoked device %s (active sessions & push subscriptions purged)\n", args[1])
					return
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				fmt.Fprintf(os.Stderr, "Revoke failed (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
				os.Exit(1)
			}
		default:
			fmt.Fprintln(os.Stderr, "Usage: pocketd devices <list|revoke <id>>")
			os.Exit(2)
		}
	}

	// Offline fallback ONLY permitted if we hold the exclusive flock (guarantees no live daemon!).
	lock, err := store.TryLock(cfg.LockPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "Daemon is running but admin socket was unreachable; refusing unsafe offline edit.")
		os.Exit(1)
	}
	defer func() { _ = lock.Unlock() }()

	notifSvc, _ := service.NewNotificationService(cfg)
	if notifSvc != nil {
		defer notifSvc.Shutdown()
	}
	authSvc, err := service.NewAuthService(cfg, nil, notifSvc, nil)
	if err != nil {
		log.Fatalf("load devices: %v", err)
	}
	switch sub {
	case "list":
		printDevices(authSvc.ListDevices())
	case "revoke":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: pocketd devices revoke <device-id>")
			os.Exit(2)
		}
		if err := authSvc.RevokeDevice(args[1]); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to revoke %s: %v\n", args[1], err)
			os.Exit(1)
		}
		fmt.Printf("Revoked device %s (offline)\n", args[1])
	}
}

func printDevices(list []model.PublicDevice) {
	if len(list) == 0 {
		fmt.Println("No paired devices yet. Run `pocketd pair` to connect your phone.")
		return
	}
	for _, d := range list {
		fmt.Printf("%s\t%s\t(%s/%s)\tlast seen %s\n", d.ID, d.Name, d.Platform, d.AuthMode, d.LastSeenAt.Format(time.RFC3339))
	}
}

func runConfig(args []string) {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	sub := "get"
	if len(args) > 0 {
		sub = args[0]
	}

	if sub == "get" {
		if secret, err := cfg.ReadAdminSecret(); err == nil {
			client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, 1*time.Second, 5*time.Second)
			if resp, err := adminRequest(client, http.MethodGet, "/internal/config", secret, nil); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					_, _ = io.Copy(os.Stdout, io.LimitReader(resp.Body, 64*1024))
					fmt.Println()
					return
				}
			}
		}
		b, _ := json.MarshalIndent(cfg.Settings(), "", "  ")
		fmt.Println(string(b))
		return
	}

	if sub != "set" || len(args) < 3 {
		fmt.Fprintln(os.Stderr, "Usage: pocketd config get | pocketd config set <key> <value>")
		fmt.Fprintln(os.Stderr, "Keys: require-tailscale-user, allowed-workspace-roots, canonical-origin, tailscale-https-port, ntfy-topic-url, ntfy-bearer-token, agy-binary, mobile-approval-mode, approval-timeout-sec, allow-remote-always-approve, allow-remote-turbo, redact-notification-body")
		os.Exit(2)
	}

	patch, err := parseConfigPatch(args[1], args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}

	if secret, err := cfg.ReadAdminSecret(); err == nil {
		client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, 1*time.Second, 5*time.Second)
		body, _ := json.Marshal(patch)
		if resp, err := adminRequest(client, http.MethodPatch, "/internal/config", secret, body); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				fmt.Printf("Updated %s live on running daemon.\n", args[1])
				return
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			fmt.Fprintf(os.Stderr, "Config update rejected (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(raw)))
			os.Exit(1)
		}
	}

	lock, err := store.TryLock(cfg.LockPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "Daemon holds lock; cannot edit config offline.")
		os.Exit(1)
	}
	defer func() { _ = lock.Unlock() }()

	hostSvc := service.NewHostService(cfg, nil, nil, nil, nil, nil, nil)
	if _, err := hostSvc.UpdateLocalConfig(patch); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid config value: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Updated %s (offline).\n", args[1])
}

func parseConfigPatch(key, val string) (service.HostLocalConfigPatch, error) {
	var p service.HostLocalConfigPatch
	switch key {
	case "require-tailscale-user":
		p.RequireTailscaleUser = &val
	case "canonical-origin":
		p.CanonicalOrigin = &val
	case "tailscale-https-port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return p, fmt.Errorf("tailscale-https-port must be an integer between 1 and 65535")
		}
		p.TailscaleHTTPSPort = &n
	case "allowed-workspace-roots":
		roots := []string{}
		for _, item := range strings.Split(val, ",") {
			if t := strings.TrimSpace(item); t != "" {
				roots = append(roots, t)
			}
		}
		p.AllowedWorkspaceRoots = &roots
	case "ntfy-topic-url":
		p.NtfyTopicURL = &val
	case "ntfy-bearer-token":
		p.NtfyBearerToken = &val
	case "agy-binary":
		p.AgyBinary = &val
	case "mobile-approval-mode":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return p, err
		}
		p.MobileApprovalMode = &b
	case "approval-timeout-sec":
		n, err := strconv.Atoi(val)
		if err != nil {
			return p, err
		}
		p.ApprovalTimeoutSec = &n
	case "allow-remote-always-approve":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return p, err
		}
		p.AllowRemoteAlwaysApprove = &b
	case "allow-remote-turbo":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return p, err
		}
		p.AllowRemoteTurbo = &b
	case "redact-notification-body":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return p, err
		}
		p.RedactNotificationBody = &b
	default:
		return p, fmt.Errorf("unknown config key: %s", key)
	}
	return p, nil
}

func runTailscale(args []string) {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	port, _, rest, err := parsePortFlag(args, configuredTailscalePort(cfg))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	sub := "status"
	if len(rest) > 0 {
		sub = rest[0]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch sub {
	case "status":
		info := tailscale.Inspect(ctx, cfg.ListenAddr)
		b, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(b))
	case "enable":
		out, err := tailscale.EnableServeOnPort(ctx, cfg.ListenAddr, port)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		info := tailscale.Inspect(ctx, cfg.ListenAddr)
		if info.FunnelActive {
			fmt.Fprintln(os.Stderr, "WARNING: Tailscale Funnel appears enabled! Run `tailscale funnel off` to keep pocketd private.")
		}
		httpsURL := tailscale.FormatHTTPSURL(info.DNSName, port)
		if httpsURL != "" {
			secret, _ := cfg.ReadAdminSecret()
			client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, time.Second, 3*time.Second)
			syncTailscaleOriginAndPort(cfg, client, secret, httpsURL, port)
		}
		fmt.Printf("Tailscale HTTPS:%d serve enabled!\n", port)
		if out != "" {
			fmt.Println(out)
		}
		if httpsURL != "" {
			fmt.Printf("Private Tailnet URL: %s\n", httpsURL)
		}
	case "disable":
		out, err := tailscale.DisableServeOnPort(ctx, port)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Tailscale HTTPS:%d serve disabled.\n", port)
		if out != "" {
			fmt.Println(out)
		}
	default:
		fmt.Fprintln(os.Stderr, "Usage: pocketd tailscale <status|enable|disable> [--port <https-port>]")
		os.Exit(2)
	}
}

func runInstall() {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("locate executable: %v", err)
	}
	exe, _ = filepath.EvalSymlinks(exe)

	binName := "pocketd"
	if runtime.GOOS == "windows" {
		binName = "pocketd.exe"
	}

	destDir := cfg.PluginDir
	binDir := filepath.Join(destDir, "bin")
	sidecarDir := filepath.Join(destDir, "sidecars", "pocket-bridge")
	skillDir := filepath.Join(destDir, "skills", "pocket-control")
	assetsDir := filepath.Join(destDir, "assets")

	for _, d := range []string{binDir, sidecarDir, skillDir, assetsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			log.Fatalf("mkdir %s: %v", d, err)
		}
	}

	destBin := filepath.Join(binDir, binName)
	if exe != destBin {
		if err := copyFileAtomic(exe, destBin, 0o755); err != nil {
			log.Fatalf("copy binary: %v", err)
		}
	}

	repoPlugin := findNearbyPluginDir(exe)
	if repoPlugin != "" {
		copyIfExists(filepath.Join(repoPlugin, "plugin.json"), filepath.Join(destDir, "plugin.json"))
		copyIfExists(filepath.Join(repoPlugin, "README.md"), filepath.Join(destDir, "README.md"))
		copyIfExists(filepath.Join(repoPlugin, "assets", "logo.svg"), filepath.Join(assetsDir, "logo.svg"))
		if entries, err := os.ReadDir(filepath.Join(repoPlugin, "skills")); err == nil {
			for _, ent := range entries {
				if !ent.IsDir() {
					continue
				}
				srcSkill := filepath.Join(repoPlugin, "skills", ent.Name(), "SKILL.md")
				if _, err := os.Stat(srcSkill); err == nil {
					dstSkillDir := filepath.Join(destDir, "skills", ent.Name())
					_ = os.MkdirAll(dstSkillDir, 0o755)
					copyIfExists(srcSkill, filepath.Join(dstSkillDir, "SKILL.md"))
				}
			}
		}
	} else {
		_ = store.WriteAtomic(filepath.Join(destDir, "plugin.json"), []byte(defaultPluginJSON), 0o644)
		for name, content := range defaultSkills {
			sDir := filepath.Join(destDir, "skills", name)
			_ = os.MkdirAll(sDir, 0o755)
			_ = store.WriteAtomic(filepath.Join(sDir, "SKILL.md"), []byte(content), 0o644)
		}
	}

	sidecarCfg := map[string]any{
		"display_name":   "Antigravity Pocket Bridge",
		"description":    "Local loopback HTTP + WebSocket bridge exposing Antigravity conversations, artifacts, ACP sessions, and mobile approvals over Tailscale.",
		"command":        destBin,
		"args":           []string{"serve"},
		"restart_policy": "always",
		"env": map[string]string{
			"POCKETD_LISTEN": cfg.ListenAddr,
		},
	}
	sb, _ := json.MarshalIndent(sidecarCfg, "", "  ")
	if err := store.WriteAtomic(filepath.Join(sidecarDir, "sidecar.json"), append(sb, '\n'), 0o644); err != nil {
		log.Fatalf("write sidecar.json: %v", err)
	}

	// OS-safe command quoting (H-06: avoids Go %q corrupting Windows backslashes).
	hookCmd := func(sub string) string {
		if runtime.GOOS == "windows" {
			return fmt.Sprintf(`"%s" hook %s`, destBin, sub)
		}
		return fmt.Sprintf("'%s' hook %s", strings.ReplaceAll(destBin, "'", `'\''`), sub)
	}
	hooksCfg := map[string]any{
		"antigravity-pocket-approvals": map[string]any{
			"PreToolUse": []map[string]any{{
				"matcher": "*",
				"hooks": []map[string]any{{
					"type":    "command",
					"command": hookCmd("pre-tool-use"),
					"timeout": 120,
				}},
			}},
		},
		"antigravity-pocket-events": map[string]any{
			"SessionStart":   []map[string]any{{"type": "command", "command": hookCmd("session-start"), "timeout": 5}},
			"PostInvocation": []map[string]any{{"type": "command", "command": hookCmd("post-invocation"), "timeout": 5}},
			"Stop":           []map[string]any{{"type": "command", "command": hookCmd("stop"), "timeout": 5}},
		},
	}
	hb, _ := json.MarshalIndent(hooksCfg, "", "  ")
	if err := store.WriteAtomic(filepath.Join(destDir, "hooks.json"), append(hb, '\n'), 0o644); err != nil {
		log.Fatalf("write hooks.json: %v", err)
	}

	fmt.Printf("Installed Antigravity Pocket plugin to:\n  %s\n\n", destDir)
	fmt.Println("Next steps:")
	fmt.Println("  1. Enable \"Antigravity Pocket\" in Antigravity App -> Plugins -> Installed.")
	fmt.Println("  2. Run first-time setup:     pocketd setup")
	fmt.Println("  3. Connect your phone:       pocketd connect")
	fmt.Println("  4. Read the built-in guide:  pocketd guide")
}

// --- Everyday Ergonomic Commands (`setup`, `disconnect`, `status`, `guide`) ---

type disconnectOptions struct {
	revokeAll bool
	deviceID  string
	showHelp  bool
}

func parseDisconnectArgs(args []string) (disconnectOptions, error) {
	var opts disconnectOptions
	for _, a := range args {
		switch {
		case a == "--all" || a == "-a":
			opts.revokeAll = true
		case a == "--help" || a == "-h":
			opts.showHelp = true
		case strings.HasPrefix(a, "-"):
			return opts, fmt.Errorf("unknown flag: %s", a)
		default:
			if opts.deviceID != "" {
				return opts, fmt.Errorf("unexpected extra argument: %s", a)
			}
			opts.deviceID = a
		}
	}
	if opts.revokeAll && opts.deviceID != "" {
		return opts, fmt.Errorf("specify either --all or a single <device-id>, not both")
	}
	return opts, nil
}

func configuredTailscalePort(cfg *store.ConfigStore) int {
	if p := cfg.Settings().TailscaleHTTPSPort; p > 0 && p <= 65535 {
		return p
	}
	return 443
}

// parsePortFlag extracts optional `--port <n>` / `--port=<n>` flags from CLI args,
// returning the resolved port (defaulting to defaultPort), whether --port was explicitly given,
// and the remaining arguments.
func parsePortFlag(args []string, defaultPort int) (int, bool, []string, error) {
	if defaultPort <= 0 || defaultPort > 65535 {
		defaultPort = 443
	}
	port := defaultPort
	explicit := false
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--port" || a == "-p" {
			if i+1 >= len(args) {
				return 0, false, nil, fmt.Errorf("missing value for %s", a)
			}
			i++
			n, err := strconv.Atoi(strings.TrimSpace(args[i]))
			if err != nil || n < 1 || n > 65535 {
				return 0, false, nil, fmt.Errorf("invalid port %q: must be 1-65535", args[i])
			}
			port = n
			explicit = true
			continue
		}
		if strings.HasPrefix(a, "--port=") {
			raw := strings.TrimPrefix(a, "--port=")
			n, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || n < 1 || n > 65535 {
				return 0, false, nil, fmt.Errorf("invalid port %q: must be 1-65535", raw)
			}
			port = n
			explicit = true
			continue
		}
		rest = append(rest, a)
	}
	return port, explicit, rest, nil
}

func syncTailscaleOriginAndPort(cfg *store.ConfigStore, client *http.Client, secret, httpsURL string, port int) bool {
	if httpsURL == "" {
		return false
	}
	if port <= 0 || port > 65535 {
		port = 443
	}
	if secret != "" && client != nil {
		body, _ := json.Marshal(map[string]any{
			"canonicalOrigin":    httpsURL,
			"tailscaleHttpsPort": port,
		})
		if resp, err := adminRequest(client, http.MethodPatch, "/internal/config", secret, body); err == nil {
			ok := resp.StatusCode == http.StatusOK
			_ = resp.Body.Close()
			if ok {
				return true
			}
		}
	}
	if lock, err := store.TryLock(cfg.LockPath()); err == nil {
		defer func() { _ = lock.Unlock() }()
		if err := cfg.UpdateSettings(func(st *model.HostSettings) {
			st.CanonicalOrigin = httpsURL
			st.TailscaleHTTPSPort = port
		}); err == nil {
			return true
		}
	}
	return false
}

func syncCanonicalOrigin(cfg *store.ConfigStore, client *http.Client, secret, httpsURL string) bool {
	return syncTailscaleOriginAndPort(cfg, client, secret, httpsURL, configuredTailscalePort(cfg))
}

func revokeAllDevices(cfg *store.ConfigStore, client *http.Client, secret string) (int, error) {
	// Live daemon path via admin socket (immediately drops all live WebSockets & push subs).
	if secret != "" && client != nil {
		resp, err := adminRequest(client, http.MethodGet, "/internal/devices", secret, nil)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var out struct {
					Devices []model.PublicDevice `json:"devices"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
					return 0, err
				}
				revoked := 0
				for _, d := range out.Devices {
					dResp, err := adminRequest(client, http.MethodDelete, "/internal/devices/"+url.PathEscape(d.ID), secret, nil)
					if err != nil {
						return revoked, err
					}
					_ = dResp.Body.Close()
					if dResp.StatusCode == http.StatusOK {
						revoked++
					}
				}
				return revoked, nil
			}
		}
	}

	// Offline fallback under exclusive flock.
	lock, err := store.TryLock(cfg.LockPath())
	if err != nil {
		return 0, fmt.Errorf("daemon running but admin socket unreachable; refusing unsafe offline revoke")
	}
	defer func() { _ = lock.Unlock() }()

	notifSvc, _ := service.NewNotificationService(cfg)
	if notifSvc != nil {
		defer notifSvc.Shutdown()
	}
	authSvc, err := service.NewAuthService(cfg, nil, notifSvc, nil)
	if err != nil {
		return 0, err
	}
	revoked := 0
	for _, d := range authSvc.ListDevices() {
		if err := authSvc.RevokeDevice(d.ID); err != nil {
			return revoked, err
		}
		revoked++
	}
	return revoked, nil
}

func runSetup(args []string) {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	port, portSet, _, err := parsePortFlag(args, configuredTailscalePort(cfg))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	fmt.Printf("=== Antigravity Pocket - First-Time Setup (pocketd %s) ===\n\n", service.Version)

	ts := tailscale.Inspect(ctx, cfg.ListenAddr)
	if !ts.Installed {
		fmt.Println("[FAIL] Tailscale CLI not found.")
		fmt.Println("       Install Tailscale on this laptop and your phone: https://tailscale.com/download")
		fmt.Println("       Sign in to the same Tailnet, enable MagicDNS + HTTPS, then re-run `pocketd setup`.")
		os.Exit(1)
	}
	if !ts.Running {
		fmt.Printf("[FAIL] Tailscale is installed (%s) but not running: %s\n", ts.BinaryPath, ts.Error)
		fmt.Println("       Open Tailscale and connect to your tailnet, then re-run `pocketd setup`.")
		os.Exit(1)
	}
	if ts.FunnelActive {
		fmt.Println("[FAIL] SECURITY REFUSAL: Tailscale Funnel is active!")
		fmt.Println("       Run `tailscale funnel off` so Pocket is never exposed to the public internet.")
		os.Exit(1)
	}
	httpsURL := tailscale.FormatHTTPSURL(ts.DNSName, port)
	fmt.Printf("[OK]   Tailscale connected - %s\n", httpsURL)

	if !ts.ServeActive || portSet {
		if _, err := tailscale.EnableServeOnPort(ctx, cfg.ListenAddr, port); err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] Could not enable Tailscale HTTPS:%d serve: %v\n", port, err)
			os.Exit(1)
		}
		fmt.Printf("[OK]   Enabled private Tailscale HTTPS:%d proxy -> http://%s (Funnel off)\n", port, cfg.ListenAddr)
	} else {
		fmt.Printf("[OK]   Private Tailscale HTTPS:%d proxy already active -> http://%s (Funnel off)\n", port, cfg.ListenAddr)
	}

	if httpsURL != "" {
		secret, _ := cfg.ReadAdminSecret()
		client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, time.Second, 3*time.Second)
		if syncTailscaleOriginAndPort(cfg, client, secret, httpsURL, port) {
			fmt.Printf("[OK]   Allowlisted canonical Tailnet origin: %s\n", httpsURL)
		}
	}

	if _, err := os.Stat(filepath.Join(cfg.PluginDir, "plugin.json")); err == nil {
		fmt.Printf("[OK]   Antigravity plugin installed at %s\n", cfg.PluginDir)
	} else {
		fmt.Println("[WARN] Antigravity plugin not installed yet -> run `pocketd install` and enable it in Antigravity App.")
	}

	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + cfg.ListenAddr + "/api/v1/health"); err == nil && resp.StatusCode == http.StatusOK {
		_ = resp.Body.Close()
		fmt.Printf("[OK]   pocketd sidecar is live on http://%s\n", cfg.ListenAddr)
	} else {
		fmt.Println("[WARN] pocketd sidecar is not responding yet - make sure Antigravity App is open with Antigravity Pocket enabled (or run `pocketd serve`).")
	}

	if bin, err := acp.FindAgyBinary(cfg.Settings().AgyBinary); err == nil {
		fmt.Printf("[OK]   Antigravity CLI (agy) found at %s (live mobile replies enabled)\n", bin)
	} else {
		fmt.Println("[INFO] Optional: install `agy` (`brew install --cask antigravity-cli`) to start & reply to live chats from your phone.")
	}

	fmt.Println("\nReady! Next step:")
	fmt.Println("  Run `pocketd connect` to display your QR code and pair your phone.")
	fmt.Println("  (Tip: run `pocketd guide` anytime for Safari vs Home-Screen PWA instructions.)")
}

func runDisconnect(args []string) {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	port, _, rest, err := parsePortFlag(args, configuredTailscalePort(cfg))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n\n", err)
		printDisconnectUsage()
		os.Exit(2)
	}
	opts, err := parseDisconnectArgs(rest)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n\n", err)
		printDisconnectUsage()
		os.Exit(2)
	}
	if opts.showHelp {
		printDisconnectUsage()
		return
	}

	secret, _ := cfg.ReadAdminSecret()
	client := controller.NewUnixAdminHTTPClient(cfg.AdminSockPath, time.Second, 5*time.Second)

	// Single-device instant revoke.
	if opts.deviceID != "" {
		runDevices([]string{"revoke", opts.deviceID})
		return
	}

	// Full kill switch: revoke all paired devices AND ALWAYS cut Tailscale exposure even if revoke errors (M-3).
	var revokeErr error
	if opts.revokeAll {
		n, err := revokeAllDevices(cfg, client, secret)
		if err != nil {
			revokeErr = err
			fmt.Fprintf(os.Stderr, "Warning: could not revoke devices (%v); continuing to cut Tailscale network access...\n", err)
		} else {
			fmt.Printf("Revoked %d paired device(s) and dropped all active mobile sessions.\n", n)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := tailscale.DisableServeOnPort(ctx, port); err != nil {
		fmt.Fprintf(os.Stderr, "Could not disable Tailscale HTTPS:%d serve: %v\n", port, err)
		os.Exit(1)
	}
	fmt.Printf("Cut Tailscale HTTPS:%d exposure - no remote device can reach Antigravity Pocket.\n", port)
	if revokeErr != nil {
		os.Exit(1)
	}
	if !opts.revokeAll {
		fmt.Println("Paired devices were kept saved. Re-enable anytime with `pocketd setup` (or run `pocketd disconnect --all` to also revoke all devices).")
	}
}

func printDisconnectUsage() {
	fmt.Println(`Usage:
  pocketd disconnect [--port <port>]       Cut Tailscale HTTPS access immediately (keeps paired devices saved)
  pocketd disconnect <device-id>           Immediately revoke one paired device & drop its live session
  pocketd disconnect --all [--port <port>] Full kill switch: revoke ALL devices AND cut Tailscale HTTPS access`)
}

func runStatus() {
	runDoctor()
	fmt.Println()
	fmt.Println("Paired Devices:")
	runDevices([]string{"list"})
}

func runGuide(args []string) {
	topic := ""
	if len(args) > 0 {
		topic = args[0]
	}
	fmt.Print(FormatGuide(topic))
}

// FormatGuide returns concise, human-friendly terminal documentation for Pocket commands & workflows.
func FormatGuide(topic string) string {
	switch strings.ToLower(strings.TrimSpace(topic)) {
	case "requirements", "prereqs", "need":
		return `=== Antigravity Pocket - What You Need ===

1. Google Antigravity App running on this laptop (enable "Keep computer awake" in Settings when stepping away).
2. Tailscale installed & signed in on BOTH this laptop and your phone (same tailnet, MagicDNS + HTTPS enabled).
3. Your phone's browser (Safari on iPhone or Chrome/Firefox on Android - no App Store install needed).
4. Optional (for live multi-turn mobile chats): Antigravity CLI -> brew install --cask antigravity-cli
`
	case "first-connect", "connect", "pair":
		return `=== Antigravity Pocket - First-Time Connect ===

1. Run setup once on this laptop:
     pocketd setup
2. Start pairing on this laptop:
     pocketd connect
3. On your phone (with Tailscale ON):
   - Fastest (Safari): Scan the QR code -> tap "Pair This Device" -> check the 6-char SAS matches your laptop -> press 'y' on your laptop.
   - Full-screen app + iOS Push alerts: Open your Tailnet HTTPS URL in Safari first -> Share -> "Add to Home Screen" -> open the Pocket icon -> paste the pairing code -> verify SAS -> press 'y' on your laptop.
`
	case "disconnect", "cut", "revoke":
		return `=== Antigravity Pocket - Cutting & Revoking Access ===

- Pause remote access (keep devices paired):   pocketd disconnect
- Kick one specific device immediately:        pocketd disconnect <device-id>
- Full kill switch (revoke all + cut network): pocketd disconnect --all
- From your phone browser:                     Drawer -> Settings -> Sign Out & Revoke Device
- Re-enable after pausing:                     pocketd setup
`
	case "security":
		return `=== Antigravity Pocket - Security Quick Reference ===

- Private tailnet only: pocketd binds strictly to 127.0.0.1:7420 and refuses to run if Tailscale Funnel is active.
- Lock to one Tailscale account (recommended on shared tailnets):
    pocketd config set require-tailscale-user you@example.com
- Restrict ACP workspace directories:
    pocketd config set allowed-workspace-roots /path/to/projects
- Two-phase pairing: scanning a QR code alone NEVER grants access until you confirm the 6-char SAS on your laptop.
`
	default:
		return `=== Antigravity Pocket - Quick Guide ===

WHAT YOU NEED
  - Google Antigravity App open on your laptop (enable Settings -> Keep computer awake)
  - Tailscale signed in on BOTH laptop & phone (MagicDNS + HTTPS enabled)
  - Optional: Antigravity CLI (brew install --cask antigravity-cli) for live mobile replies

FIRST-TIME CONNECT
  1. pocketd setup        Verify Tailscale & enable private HTTPS serving
  2. pocketd connect      Print QR code & confirm the 6-char SAS on your laptop
  Tip: For full-screen mode & iOS Web Push, add your Tailnet URL to iPhone Home Screen BEFORE entering the pairing code.

CUT OR REVOKE CONNECTION
  - pocketd disconnect              Cut Tailscale HTTPS access right now (keeps paired devices)
  - pocketd disconnect <device-id>  Immediately kick one device (find IDs via 'pocketd status')
  - pocketd disconnect --all        Full kill switch: revoke ALL devices & cut Tailscale access

MORE TOPICS
  pocketd guide requirements | first-connect | disconnect | security
`
	}
}

func runDoctor() {
	cfg, err := store.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fmt.Printf("Antigravity Pocket Doctor (pocketd %s)\n", service.Version)
	fmt.Println(strings.Repeat("-", 54))

	ts := tailscale.Inspect(ctx, cfg.ListenAddr)
	if ts.Installed && ts.Running {
		fmt.Printf("[OK]   Tailscale running (%s) - %s\n", ts.BinaryPath, ts.HTTPSURL)
		if ts.FunnelActive {
			fmt.Printf("[FAIL] Tailscale FUNNEL is active! Run `tailscale funnel off` to keep pocketd private.\n")
		} else if ts.ServeActive {
			fmt.Printf("[OK]   tailscale serve is active for %s (Funnel off)\n", cfg.ListenAddr)
		} else {
			fmt.Printf("[WARN] tailscale serve is not configured yet -> run `pocketd tailscale enable`\n")
		}
	} else if ts.Installed {
		fmt.Printf("[WARN] Tailscale installed (%s) but not running (%s)\n", ts.BinaryPath, ts.Error)
	} else {
		fmt.Printf("[FAIL] Tailscale CLI not found - install from https://tailscale.com/download\n")
	}

	if entries, err := os.ReadDir(cfg.BrainDir); err == nil {
		fmt.Printf("[OK]   Antigravity brain directory found (%d entries at %s)\n", len(entries), cfg.BrainDir)
	} else {
		fmt.Printf("[WARN] Antigravity brain directory not found at %s\n", cfg.BrainDir)
	}

	appClient := app.NewLSClient(cfg.LSAddress, cfg.CSRFToken, cfg.BrainDir)
	if appClient.Ping(ctx) {
		fmt.Printf("[OK]   Antigravity ConversationService reachable at %s\n", cfg.LSAddress)
	} else if cfg.LSAddress != "" {
		fmt.Printf("[WARN] ANTIGRAVITY_LS_ADDRESS=%s set, but did not respond\n", cfg.LSAddress)
	} else {
		fmt.Printf("[INFO] ANTIGRAVITY_LS_ADDRESS not set in this shell (normal outside Antigravity sidecar)\n")
	}

	if bin, err := acp.FindAgyBinary(cfg.Settings().AgyBinary); err == nil {
		fmt.Printf("[OK]   Antigravity CLI (agy) found at %s (multi-turn ACP enabled)\n", bin)
	} else {
		fmt.Printf("[WARN] Antigravity CLI (agy) not found - install with `brew install --cask antigravity-cli` for live mobile ACP chats\n")
	}

	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + cfg.ListenAddr + "/api/v1/health")
	if err == nil && resp.StatusCode == http.StatusOK {
		_ = resp.Body.Close()
		fmt.Printf("[OK]   pocketd HTTP listener responding on http://%s\n", cfg.ListenAddr)
	} else {
		fmt.Printf("[WARN] pocketd HTTP listener is not running on http://%s\n", cfg.ListenAddr)
	}

	if _, err := os.Stat(cfg.AdminSockPath); err == nil {
		fmt.Printf("[OK]   Isolated admin Unix socket present at %s\n", cfg.AdminSockPath)
	} else {
		fmt.Printf("[INFO] Isolated admin Unix socket not active (%s)\n", cfg.AdminSockPath)
	}

	if _, err := os.Stat(filepath.Join(cfg.PluginDir, "plugin.json")); err == nil {
		fmt.Printf("[OK]   Antigravity plugin installed at %s\n", cfg.PluginDir)
	} else {
		fmt.Printf("[WARN] Antigravity plugin not installed yet -> run `pocketd install`\n")
	}

	authSvc, _ := service.NewAuthService(cfg, nil, nil, nil)
	if authSvc != nil {
		fmt.Printf("[INFO] Paired devices: %d\n", len(authSvc.ListDevices()))
	}
}

func adminRequest(client *http.Client, method, path, secret string, body []byte) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://unix"+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(controller.LocalSecretHeader, secret)
	return client.Do(req)
}

func findNearbyPluginDir(exe string) string {
	dir := filepath.Dir(exe)
	for i := 0; i < 4; i++ {
		cand := filepath.Join(dir, "plugin")
		if _, err := os.Stat(filepath.Join(cand, "plugin.json")); err == nil {
			return cand
		}
		dir = filepath.Dir(dir)
	}
	if wd, err := os.Getwd(); err == nil {
		for _, rel := range []string{"plugin", "../plugin"} {
			cand := filepath.Join(wd, rel)
			if _, err := os.Stat(filepath.Join(cand, "plugin.json")); err == nil {
				return cand
			}
		}
	}
	return ""
}

func copyIfExists(src, dst string) {
	if _, err := os.Stat(src); err == nil {
		_ = copyFileAtomic(src, dst, 0o644)
	}
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return store.WriteAtomic(dst, data, mode)
}

const defaultPluginJSON = `{
  "name": "antigravity-pocket",
  "displayName": "Antigravity Pocket",
  "version": "0.2.0",
  "description": "Connect your phone browser to Google Antigravity over your private Tailscale tailnet - zero-framework fast mobile PWA, live conversation sync, artifacts, interactive ACP chats, and remote tool approvals.",
  "suggestedPrompts": [
    "How do I set up Antigravity Pocket and connect my phone for the first time?",
    "Connect a new phone to Antigravity Pocket",
    "Cut the Antigravity Pocket connection",
    "Check Antigravity Pocket status and paired devices"
  ]
}
`

var defaultSkills = map[string]string{
	"pocket-setup": "---\nname: pocket-setup\ndescription: Guided first-time setup and how-to walkthrough for Antigravity Pocket.\n---\nRun `pocketd setup`, then `pocketd connect` in a local terminal. Use `pocketd guide` for the full walkthrough.\n",
	"pocket-connect": "---\nname: pocket-connect\ndescription: Connect or pair a new phone or mobile browser to Antigravity Pocket over Tailscale.\n---\nCheck `pocketd status` and run `pocketd connect` in a local terminal to confirm the 6-char SAS.\n",
	"pocket-disconnect": "---\nname: pocket-disconnect\ndescription: Cut the Antigravity Pocket remote connection or revoke paired mobile devices immediately.\n---\nRun `pocketd disconnect` to cut Tailscale HTTPS, `pocketd disconnect <id>` to revoke one device, or `pocketd disconnect --all` for a full kill switch.\n",
	"pocket-control": "---\nname: pocket-control\ndescription: Check Antigravity Pocket status, list paired devices, inspect security config, or print the built-in guide.\n---\nRun `pocketd status`, `pocketd guide`, or `pocketd config get|set` from the plugin bin directory.\n",
}
