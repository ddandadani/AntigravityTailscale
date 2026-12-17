package controller

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/service"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

// AdminServer exposes /internal/* EXCLUSIVELY over an isolated local AF_UNIX socket
// (mode 0600 inside 0700 dataDir), verified by peer UID + boot-ephemeral admin.secret.
// It is NEVER mounted on the Tailnet-proxied TCP listener.
type AdminServer struct {
	sockPath    string
	adminSecret string
	server      *http.Server
	listener    net.Listener
}

func NewAdminServer(
	cfg *store.ConfigStore,
	adminSecret string,
	authSvc *service.AuthService,
	hookSvc *service.HookService,
	hostSvc *service.HostService,
) (*AdminServer, error) {
	sockPath := cfg.AdminSockPath
	if runtime.GOOS == "darwin" && len(sockPath) > 100 {
		return nil, fmt.Errorf("admin socket path exceeds macOS 104-byte sun_path limit (%d bytes): %s", len(sockPath), sockPath)
	}
	if err := store.EnsurePrivateDir(filepath.Dir(sockPath)); err != nil {
		return nil, err
	}
	// Caller MUST already hold exclusive pocketd.lock before removing a stale socket (SEC-26).
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen admin unix socket %s: %w", sockPath, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(sockPath, 0o600); err != nil {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			return nil, err
		}
	}

	mux := http.NewServeMux()
	a := &AdminServer{
		sockPath:    sockPath,
		adminSecret: adminSecret,
		listener:    &peerCheckedListener{Listener: ln},
	}

	guard := func(h http.HandlerFunc) http.Handler {
		return a.requireLocalSecret(h)
	}

	mux.Handle("POST /internal/pair/create", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		var body struct {
			AllowBearer bool `json:"allowBearer"`
			AutoApprove bool `json:"autoApprove"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ch, err := authSvc.CreatePairingChallenge(body.AllowBearer, body.AutoApprove)
		if err != nil {
			writeSafeError(w, http.StatusInternalServerError, "pair_create_failed", "failed to create pairing challenge")
			return
		}
		writeJSON(w, http.StatusOK, ch)
	}))

	mux.Handle("GET /internal/pair/status/{id}", guard(func(w http.ResponseWriter, r *http.Request) {
		st, err := authSvc.GetPairStatus(r.PathValue("id"))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.Handle("POST /internal/pair/confirm", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		var body struct {
			ChallengeID string `json:"challengeId"`
			Approve     bool   `json:"approve"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeSafeError(w, http.StatusBadRequest, "bad_json", "invalid JSON")
			return
		}
		st, err := authSvc.ConfirmPairing(body.ChallengeID, body.Approve)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.Handle("POST /internal/hook/pre-tool-use", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
		var in service.PreToolUseInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusOK, service.PreToolUseOutput{})
			return
		}
		out := hookSvc.HandlePreToolUse(r.Context(), in)
		writeJSON(w, http.StatusOK, out)
	}))

	mux.Handle("POST /internal/hook/event", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{})
			return
		}
		hookSvc.HandleLifecycleEvent(payload)
		writeJSON(w, http.StatusOK, map[string]any{})
	}))

	mux.Handle("GET /internal/devices", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"devices": authSvc.ListDevices()})
	}))

	mux.Handle("DELETE /internal/devices/{id}", guard(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := authSvc.RevokeDevice(id); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
	}))

	mux.Handle("GET /internal/config", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, cfg.Settings())
	}))

	mux.Handle("PATCH /internal/config", guard(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var patch service.HostLocalConfigPatch
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&patch); err != nil {
			writeSafeError(w, http.StatusBadRequest, "bad_json", "invalid config patch")
			return
		}
		updated, err := hostSvc.UpdateLocalConfig(patch)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, updated)
	}))

	mux.Handle("GET /internal/status", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, hostSvc.Status(r.Context()))
	}))

	a.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return a, nil
}

func (a *AdminServer) Serve() error {
	return a.server.Serve(a.listener)
}

func (a *AdminServer) Shutdown(ctx context.Context) error {
	err := a.server.Shutdown(ctx)
	_ = os.Remove(a.sockPath)
	return err
}

func (a *AdminServer) requireLocalSecret(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject any proxied or Tailscale headers as defense-in-depth.
		for _, hdr := range []string{
			TailscaleUserHeader, "Tailscale-User-Name", "Tailscale-Caps",
			"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Via",
		} {
			if r.Header.Get(hdr) != "" {
				writeSafeError(w, http.StatusForbidden, "proxy_rejected", "proxied requests forbidden on admin socket")
				return
			}
		}
		got := r.Header.Get(LocalSecretHeader)
		if a.adminSecret == "" || subtle.ConstantTimeCompare([]byte(got), []byte(a.adminSecret)) != 1 {
			writeSafeError(w, http.StatusUnauthorized, "unauthorized", "invalid local admin secret")
			return
		}
		next(w, r)
	})
}

// NewUnixAdminHTTPClient creates an HTTP client that dials the local admin.sock directly.
func NewUnixAdminHTTPClient(sockPath string, dialTimeout, reqTimeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: dialTimeout}
	return &http.Client{
		Timeout: reqTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

type peerCheckedListener struct {
	net.Listener
}

func (l *peerCheckedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !verifyUnixPeerUID(conn) {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// Helper for checking closed error cleanly
func IsServerClosed(err error) bool {
	return err == nil || errors.Is(err, http.ErrServerClosed) || strings.Contains(err.Error(), "use of closed network connection")
}
