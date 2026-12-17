package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

func newTestConfigStore(t *testing.T) *store.ConfigStore {
	t.Helper()
	base := t.TempDir()
	t.Setenv("POCKETD_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", filepath.Join(base, "appdata"))
	t.Setenv("POCKETD_PLUGIN_DIR", filepath.Join(base, "plugin"))
	t.Setenv("POCKETD_ADMIN_SOCK", filepath.Join(base, "a.sock"))
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type recordingPublisher struct {
	events []string
}

func (p *recordingPublisher) Broadcast(eventType string, _ any) {
	p.events = append(p.events, eventType)
}

// SEC-09: SSRF URL validator, dial address blocker (including IPv4-mapped IPv6), and redirect blocking.
func TestSEC09_SSRFValidationDialAndRedirects(t *testing.T) {
	blockedURLs := []string{
		"http://ntfy.sh/mytopic",
		"https://localhost/hook",
		"https://localhost:8443/hook",
		"https://mybox.tail00000.ts.net/hook",
		"https://127.0.0.1/hook",
		"https://0.0.0.0/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://100.64.0.1/hook",
		"https://10.0.0.1/hook",
		"https://[::1]/hook",
		"https://[::ffff:127.0.0.1]/hook",
		"https://[::ffff:169.254.169.254]/hook",
		"https://[fd7a:115c:a1e0::1]/hook",
	}
	for _, raw := range blockedURLs {
		if err := ValidateOutboundHTTPSURL(raw, nil); !errors.Is(err, model.ErrUnsafeURL) {
			t.Fatalf("ValidateOutboundHTTPSURL(%q) err=%v, want ErrUnsafeURL", raw, err)
		}
	}

	if err := ValidateOutboundHTTPSURL("https://ntfy.sh/antigravity-test", nil); err != nil {
		t.Fatalf("expected valid public HTTPS URL to pass, got %v", err)
	}

	blockedDialTargets := []string{
		"127.0.0.1:443",
		"0.0.0.0:443",
		"169.254.169.254:80",
		"100.64.0.1:443",
		"10.0.0.1:443",
		"[::1]:443",
		"[::ffff:127.0.0.1]:443",
		"[::ffff:169.254.169.254]:80",
		"[fd7a:115c:a1e0::1]:443",
	}
	for _, addr := range blockedDialTargets {
		if err := CheckDialAddress(addr); !errors.Is(err, model.ErrUnsafeURL) {
			t.Fatalf("CheckDialAddress(%q) err=%v, want ErrUnsafeURL", addr, err)
		}
	}
	if err := CheckDialAddress("93.184.216.34:443"); err != nil {
		t.Fatalf("expected public IP dial target to pass, got %v", err)
	}

	// NewSSRFSafeHTTPClient must block loopback connections at Dialer.Control.
	loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer loopbackSrv.Close()

	client := NewSSRFSafeHTTPClient(3 * time.Second)
	if _, err := client.Get(loopbackSrv.URL); err == nil || !errors.Is(err, model.ErrUnsafeURL) {
		t.Fatalf("expected SSRF client to block loopback dial with ErrUnsafeURL, got %v", err)
	}

	// NewSSRFSafeHTTPClient must refuse HTTP 302 redirects.
	redirectClient := NewSSRFSafeHTTPClient(3 * time.Second)
	redirectClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://127.0.0.1/secret"}},
			Body:       http.NoBody,
			Request:    r,
		}, nil
	})
	resp, err := redirectClient.Get("https://ntfy.sh/redirect-test")
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "redirects are disabled") {
		t.Fatalf("expected redirect to be blocked by NewSSRFSafeHTTPClient, got err=%v", err)
	}
}

// SEC-22: Push subscription endpoint allowlist/SSRF rejection, MaxPushSubsPerDevice=4 cap,
// and cascading removal on AuthService.RevokeDevice.
func TestSEC22_WebPushSSRFAndRevokeCascade(t *testing.T) {
	cfg := newTestConfigStore(t)
	notifSvc, err := NewNotificationService(cfg)
	if err != nil {
		t.Fatalf("NewNotificationService: %v", err)
	}
	t.Cleanup(notifSvc.Shutdown)

	authSvc, err := NewAuthService(cfg, nil, notifSvc, notifSvc)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}

	// Pair two devices via two-phase flow.
	pairApproved := func(name string) string {
		ch, err := authSvc.CreatePairingChallenge(false, true)
		if err != nil {
			t.Fatalf("CreatePairingChallenge: %v", err)
		}
		res, err := authSvc.ExchangePairingCode(PairExchangeInput{
			Code:       ch.Code,
			DeviceName: name,
			Platform:   "pwa",
		})
		if err != nil {
			t.Fatalf("ExchangePairingCode: %v", err)
		}
		return res.Device.ID
	}
	dev1 := pairApproved("Phone-1")
	dev2 := pairApproved("Phone-2")

	makeSub := func(endpoint string) model.PushSubscription {
		var sub model.PushSubscription
		sub.Endpoint = endpoint
		sub.Keys.P256dh = "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM="
		sub.Keys.Auth = "tBHItJI5svbpez7KI4CCXg=="
		return sub
	}

	// Non-allowlisted / loopback / IPv6-mapped / tailnet endpoints must be rejected.
	badEndpoints := []string{
		"https://evil.example/push/1",
		"http://fcm.googleapis.com/fcm/send/1",
		"https://127.0.0.1/push/1",
		"https://[::ffff:127.0.0.1]/push/1",
		"https://[::1]/push/1",
		"https://169.254.169.254/latest/meta-data",
		"https://box.tail00000.ts.net/push/1",
	}
	for _, ep := range badEndpoints {
		if err := notifSvc.Subscribe(dev1, makeSub(ep)); !errors.Is(err, model.ErrUnsafeURL) {
			t.Fatalf("Subscribe(%q) err=%v, want ErrUnsafeURL", ep, err)
		}
	}

	// Enforce MaxPushSubsPerDevice = 4.
	for i := 1; i <= MaxPushSubsPerDevice; i++ {
		ep := "https://fcm.googleapis.com/fcm/send/dev1-" + string(rune('0'+i))
		if err := notifSvc.Subscribe(dev1, makeSub(ep)); err != nil {
			t.Fatalf("Subscribe #%d failed: %v", i, err)
		}
	}
	if err := notifSvc.Subscribe(dev1, makeSub("https://fcm.googleapis.com/fcm/send/dev1-5")); !errors.Is(err, model.ErrRateLimited) {
		t.Fatalf("5th subscription err=%v, want ErrRateLimited", err)
	}
	if got := notifSvc.SubscriptionCount(dev1); got != MaxPushSubsPerDevice {
		t.Fatalf("SubscriptionCount(dev1)=%d want %d", got, MaxPushSubsPerDevice)
	}

	// Another device can still subscribe independently.
	if err := notifSvc.Subscribe(dev2, makeSub("https://web.push.apple.com/dev2-1")); err != nil {
		t.Fatalf("dev2 subscribe failed: %v", err)
	}

	// Revoking dev1 must cascade to delete all dev1 push subscriptions while leaving dev2 intact.
	if err := authSvc.RevokeDevice(dev1); err != nil {
		t.Fatalf("RevokeDevice(dev1): %v", err)
	}
	if got := notifSvc.SubscriptionCount(dev1); got != 0 {
		t.Fatalf("dev1 push subscriptions after revoke=%d want 0", got)
	}
	if got := notifSvc.SubscriptionCount(dev2); got != 1 {
		t.Fatalf("dev2 push subscriptions after dev1 revoke=%d want 1", got)
	}

	// Verify persisted push_subscriptions.json no longer contains dev1 endpoints.
	rawSubs, err := os.ReadFile(cfg.PushSubsPath())
	if err != nil {
		t.Fatalf("read push_subscriptions.json: %v", err)
	}
	if strings.Contains(string(rawSubs), "dev1-") {
		t.Fatalf("push_subscriptions.json still contains revoked dev1 endpoint: %s", rawSubs)
	}
}

// SEC-13: ANSI/bidi/zero-width sanitization in model & ApprovalService, timeout->ask, late Resolve->ErrConflict.
func TestSEC13_SanitizationAndApprovalTimeoutConflict(t *testing.T) {
	cfg := newTestConfigStore(t)
	pub := &recordingPublisher{}
	apprSvc := NewApprovalService(cfg, pub, nil)
	t.Cleanup(apprSvc.Shutdown)

	// Direct model.SanitizeDisplayString checks.
	dirty := "\x1b[31mrm\x1b[0m \u202Efdp.exe\u200B\u200C\u200D\uFEFF"
	cleaned := model.SanitizeDisplayString(dirty)
	if cleaned != "rm fdp.exe" {
		t.Fatalf("SanitizeDisplayString(%q)=%q want %q", dirty, cleaned, "rm fdp.exe")
	}

	// Pending approval must sanitize ToolName and Args, time out with "ask", and reject late Resolve with ErrConflict.
	reqID := "apr_sec13_test"
	doneCh := make(chan struct {
		dec model.ApprovalDecision
		err error
	}, 1)

	go func() {
		dec, err := apprSvc.Request(context.Background(), model.ApprovalRequest{
			ID:             reqID,
			Source:         "hook",
			ConversationID: "conv-1",
			ToolName:       "\x1b[33mrun_command\x1b[0m\u202E",
			Args: map[string]any{
				"CommandLine": "\x1b[31mecho\x1b[0m \u202Eevil\u200B\uFEFF",
			},
		}, 40*time.Millisecond)
		doneCh <- struct {
			dec model.ApprovalDecision
			err error
		}{dec: dec, err: err}
	}()

	// Poll briefly until request appears in apprSvc.List() so we verify sanitized pending state.
	deadline := time.Now().Add(time.Second)
	var listed []model.ApprovalRequest
	for time.Now().Before(deadline) {
		listed = apprSvc.List()
		if len(listed) == 1 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if len(listed) != 1 {
		t.Fatalf("expected 1 pending approval in List(), got %d", len(listed))
	}
	if listed[0].ToolName != "run_command" {
		t.Fatalf("pending ToolName=%q want %q", listed[0].ToolName, "run_command")
	}
	if cmd, _ := listed[0].Args["CommandLine"].(string); cmd != "echo evil" {
		t.Fatalf("pending CommandLine=%q want %q", cmd, "echo evil")
	}

	res := <-doneCh
	if !errors.Is(res.err, model.ErrTimeout) {
		t.Fatalf("timeout err=%v want ErrTimeout", res.err)
	}
	if res.dec.Decision != "ask" {
		t.Fatalf("timeout decision=%q want %q", res.dec.Decision, "ask")
	}

	// Late Resolve after timeout must return model.ErrConflict.
	if err := apprSvc.Resolve(reqID, model.ApprovalDecision{Decision: "allow"}); !errors.Is(err, model.ErrConflict) {
		t.Fatalf("late Resolve err=%v want ErrConflict", err)
	}
}

// SEC-19: HookService.HandlePreToolUse always returns decision="ask" for sensitive paths
// (dataDir/admin.secret, brain/.../.system_generated, ~/.ssh/id_ed25519) even when mobileApprovalMode=false or read-only tool.
func TestSEC19_SensitiveToolTargetAlwaysAsks(t *testing.T) {
	cfg := newTestConfigStore(t)
	if err := cfg.UpdateSettings(func(st *model.HostSettings) {
		st.MobileApprovalMode = false
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	authSvc, err := NewAuthService(cfg, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}
	apprSvc := NewApprovalService(cfg, nil, nil)
	t.Cleanup(apprSvc.Shutdown)
	hookSvc := NewHookService(cfg, authSvc, apprSvc, nil, nil)

	sensitiveCases := []struct {
		name     string
		toolName string
		pathKey  string
		pathVal  string
	}{
		{
			name:     "read_file targeting dataDir/admin.secret",
			toolName: "read_file",
			pathKey:  "AbsolutePath",
			pathVal:  filepath.Join(cfg.DataDir, "admin.secret"),
		},
		{
			name:     "view_file targeting brain/.system_generated",
			toolName: "view_file",
			pathKey:  "AbsolutePath",
			pathVal:  filepath.Join(cfg.BrainDir, "conv123", ".system_generated", "logs", "transcript.jsonl"),
		},
		{
			name:     "read_file targeting ~/.ssh/id_ed25519",
			toolName: "read_file",
			pathKey:  "Path",
			pathVal:  "~/.ssh/id_ed25519",
		},
		{
			name:     "view_file targeting ~/.ssh/id_ed25519 nested arg",
			toolName: "view_file",
			pathKey:  "TargetFile",
			pathVal:  "/Users/anyone/.ssh/id_ed25519",
		},
	}

	for _, tc := range sensitiveCases {
		t.Run(tc.name, func(t *testing.T) {
			var in PreToolUseInput
			in.ConversationID = "conv-sec19"
			in.ToolCall.Name = tc.toolName
			in.ToolCall.Args = map[string]any{
				tc.pathKey: tc.pathVal,
			}
			out := hookSvc.HandlePreToolUse(context.Background(), in)
			if out.Decision != "ask" {
				t.Fatalf("Decision=%q want %q (reason=%q)", out.Decision, "ask", out.Reason)
			}
		})
	}

	// Non-sensitive read_file returns empty decision (bypass) when mobileApprovalMode=false.
	var benign PreToolUseInput
	benign.ConversationID = "conv-sec19"
	benign.ToolCall.Name = "read_file"
	benign.ToolCall.Args = map[string]any{
		"AbsolutePath": "/tmp/workspace/README.md",
	}
	benignOut := hookSvc.HandlePreToolUse(context.Background(), benign)
	if benignOut.Decision != "" {
		t.Fatalf("benign read_file Decision=%q want empty bypass", benignOut.Decision)
	}
}
