package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/acp"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/app"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/service"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

const (
	testTailnetHost   = "mybox.tail00000.ts.net"
	testTailnetOrigin = "https://" + testTailnetHost
)

type testACPPolicy struct {
	cfg *store.ConfigStore
}

func (p testACPPolicy) AgyBinary() string               { return p.cfg.Settings().AgyBinary }
func (p testACPPolicy) AllowedWorkspaceRoots() []string { return p.cfg.Settings().AllowedWorkspaceRoots }
func (p testACPPolicy) DataDir() string                 { return p.cfg.DataDir }
func (p testACPPolicy) AllowRemoteAlwaysApprove() bool {
	return p.cfg.Settings().AllowRemoteAlwaysApprove
}
func (p testACPPolicy) ApprovalTimeout() time.Duration {
	return time.Duration(p.cfg.Settings().ApprovalTimeoutSec) * time.Second
}

type testEnv struct {
	cfg         *store.ConfigStore
	authSvc     *service.AuthService
	apprSvc     *service.ApprovalService
	hookSvc     *service.HookService
	hostSvc     *service.HostService
	notifSvc    *service.NotificationService
	hub         *Hub
	router      *Router
	srv         *httptest.Server
	adminSrv    *AdminServer
	adminClient *http.Client
	adminSecret string
	httpClient  *http.Client
}

func newTestEnv(t *testing.T, canonicalOrigin string) *testEnv {
	t.Helper()

	dataDir := filepath.Join(t.TempDir(), "data")
	appDataDir := filepath.Join(t.TempDir(), "appdata")
	sockBase := "/tmp"
	if runtime.GOOS == "windows" {
		sockBase = os.TempDir()
	}
	sockDir, err := os.MkdirTemp(sockBase, "agp-")
	if err != nil {
		t.Fatalf("mkdirtemp for admin socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	adminSock := filepath.Join(sockDir, "a.sock")

	t.Setenv("POCKETD_DATA_DIR", dataDir)
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", appDataDir)
	t.Setenv("POCKETD_PLUGIN_DIR", filepath.Join(t.TempDir(), "plugin"))
	t.Setenv("POCKETD_ADMIN_SOCK", adminSock)
	t.Setenv("POCKETD_LISTEN", "127.0.0.1:7420")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if canonicalOrigin != "" {
		if err := cfg.UpdateSettings(func(st *model.HostSettings) {
			st.CanonicalOrigin = canonicalOrigin
		}); err != nil {
			t.Fatalf("UpdateSettings canonicalOrigin: %v", err)
		}
	}

	adminSecret, err := cfg.RotateAdminSecret()
	if err != nil {
		t.Fatalf("RotateAdminSecret: %v", err)
	}

	notifSvc, err := service.NewNotificationService(cfg)
	if err != nil {
		t.Fatalf("NewNotificationService: %v", err)
	}
	t.Cleanup(notifSvc.Shutdown)

	authSvc, err := service.NewAuthService(cfg, nil, notifSvc, notifSvc)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}

	hub := NewHub(cfg, authSvc)
	t.Cleanup(hub.Shutdown)
	authSvc.SetTerminator(hub)

	apprSvc := service.NewApprovalService(cfg, hub, notifSvc)
	t.Cleanup(apprSvc.Shutdown)

	appClient := app.NewLSClient("", "", cfg.BrainDir)
	acpMgr, err := acp.NewManager(cfg.ACPStatePath(), testACPPolicy{cfg: cfg}, apprSvc, acp.Callbacks{})
	if err != nil {
		t.Fatalf("acp.NewManager: %v", err)
	}
	t.Cleanup(acpMgr.Shutdown)

	convSvc := service.NewConversationService(cfg, appClient, acpMgr, hub)
	hookSvc := service.NewHookService(cfg, authSvc, apprSvc, hub, notifSvc)
	hostSvc := service.NewHostService(cfg, appClient, acpMgr, authSvc, apprSvc, hub, hub.ClientCount)

	adminSrv, err := NewAdminServer(cfg, adminSecret, authSvc, hookSvc, hostSvc)
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	go func() {
		_ = adminSrv.Serve()
	}()
	t.Cleanup(func() {
		_ = adminSrv.Shutdown(context.Background())
	})

	router := NewRouter(cfg, authSvc, convSvc, apprSvc, hostSvc, notifSvc, hub)
	srv := httptest.NewServer(router.Handler())
	t.Cleanup(srv.Close)

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	adminClient := NewUnixAdminHTTPClient(cfg.AdminSockPath, 2*time.Second, 5*time.Second)

	return &testEnv{
		cfg:         cfg,
		authSvc:     authSvc,
		apprSvc:     apprSvc,
		hookSvc:     hookSvc,
		hostSvc:     hostSvc,
		notifSvc:    notifSvc,
		hub:         hub,
		router:      router,
		srv:         srv,
		adminSrv:    adminSrv,
		adminClient: adminClient,
		adminSecret: adminSecret,
		httpClient:  httpClient,
	}
}

func (e *testEnv) adminReq(t *testing.T, method, path string, body any, extraHeaders map[string]string, withSecret bool) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal admin body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://unix"+path, r)
	if err != nil {
		t.Fatalf("new admin request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withSecret {
		req.Header.Set(LocalSecretHeader, e.adminSecret)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := e.adminClient.Do(req)
	if err != nil {
		t.Fatalf("admin request %s %s: %v", method, path, err)
	}
	return resp
}

func (e *testEnv) tailnetReq(t *testing.T, method, path string, body io.Reader, headers map[string]string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, body)
	if err != nil {
		t.Fatalf("new tailnet request: %v", err)
	}
	req.Host = testTailnetHost
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		t.Fatalf("tailnet request %s %s: %v", method, path, err)
	}
	return resp
}

func (e *testEnv) dialWS(hostHeader, pathAndQuery string, headers http.Header) (*websocket.Conn, *http.Response, error) {
	dialer := websocket.Dialer{
		HandshakeTimeout: 3 * time.Second,
		NetDialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", e.srv.Listener.Addr().String())
		},
	}
	return dialer.Dial("ws://"+hostHeader+pathAndQuery, headers)
}

func (e *testEnv) pairCookieDevice(t *testing.T, name string, autoApprove bool) (cookie *http.Cookie, csrf string, devID string, challengeID string) {
	t.Helper()
	ch, err := e.authSvc.CreatePairingChallenge(false, autoApprove)
	if err != nil {
		t.Fatalf("CreatePairingChallenge: %v", err)
	}
	payload, _ := json.Marshal(map[string]any{
		"code":        ch.Code,
		"deviceName":  name,
		"platform":    "pwa",
		"clientNonce": "nonce-" + name,
	})
	resp := e.tailnetReq(t, http.MethodPost, "/api/v1/pair/exchange", bytes.NewReader(payload), map[string]string{
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		"X-Forwarded-Proto": "https",
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("pair exchange failed status=%d body=%s", resp.StatusCode, string(b))
	}
	var out struct {
		Status      string             `json:"status"`
		ChallengeID string             `json:"challengeId"`
		CSRFToken   string             `json:"csrfToken"`
		Device      model.PublicDevice `json:"device"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode pair exchange: %v", err)
	}
	for _, c := range resp.Cookies() {
		if c.Name == CookieNameSecure {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatalf("expected %s cookie from pair exchange", CookieNameSecure)
	}
	return cookie, out.CSRFToken, out.Device.ID, out.ChallengeID
}

func readErrorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read error body: %v", err)
	}
	var out struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(b, &out)
	return out.Code
}

// SEC-01 & SEC-23: Cookie-auth WS upgrade strict Origin & Sec-Fetch-Site checks.
func TestSEC01_SEC23_WebSocketOriginMatrix(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)
	cookie, _, _, _ := env.pairCookieDevice(t, "iPhone-WS", true)

	cases := []struct {
		name         string
		origin       string
		omitOrigin   bool
		secFetchSite string
		wantStatus   int
	}{
		{
			name:         "evil origin rejected",
			origin:       "https://evil.example",
			secFetchSite: "same-origin",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "sibling tailnet origin rejected",
			origin:       "https://other.tail00000.ts.net",
			secFetchSite: "same-origin",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "null origin rejected",
			origin:       "null",
			secFetchSite: "same-origin",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "missing origin rejected for cookie auth",
			omitOrigin:   true,
			secFetchSite: "same-origin",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "sec-fetch-site same-site rejected",
			origin:       testTailnetOrigin,
			secFetchSite: "same-site",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "sec-fetch-site cross-site rejected",
			origin:       testTailnetOrigin,
			secFetchSite: "cross-site",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "canonical origin and same-origin upgrades cleanly",
			origin:       testTailnetOrigin,
			secFetchSite: "same-origin",
			wantStatus:   http.StatusSwitchingProtocols,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := http.Header{}
			hdr.Set("Cookie", cookie.Name+"="+cookie.Value)
			hdr.Set("X-Forwarded-Proto", "https")
			if !tc.omitOrigin {
				hdr.Set("Origin", tc.origin)
			}
			if tc.secFetchSite != "" {
				hdr.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			conn, resp, err := env.dialWS(testTailnetHost, "/api/v1/ws", hdr)
			if conn != nil {
				_ = conn.Close()
			}
			if resp == nil {
				t.Fatalf("expected HTTP response on WS dial, got err=%v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d want=%d (err=%v)", resp.StatusCode, tc.wantStatus, err)
			}
		})
	}
}

// SEC-02: Cookie hardening (__Host-agp_session), bearer omission for PWA, and ?token= rejection.
func TestSEC02_CookieHardeningAndQueryTokenRejected(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)

	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{
			name: "X-Forwarded-Proto https",
			headers: map[string]string{
				"Content-Type":      "application/json",
				"Origin":            testTailnetOrigin,
				"Sec-Fetch-Site":    "same-origin",
				"X-Forwarded-Proto": "https",
			},
		},
		{
			name: "Tailscale-User-Login header",
			headers: map[string]string{
				"Content-Type":         "application/json",
				"Origin":               testTailnetOrigin,
				"Sec-Fetch-Site":       "same-origin",
				"Tailscale-User-Login": "alice@example.com",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch, err := env.authSvc.CreatePairingChallenge(true, true)
			if err != nil {
				t.Fatalf("CreatePairingChallenge: %v", err)
			}
			body, _ := json.Marshal(map[string]any{
				"code":        ch.Code,
				"deviceName":  "PWA Phone",
				"platform":    "pwa",
				"clientNonce": "c1",
				"wantBearer":  true, // Must be ignored for platform="pwa"
			})
			resp := env.tailnetReq(t, http.MethodPost, "/api/v1/pair/exchange", bytes.NewReader(body), tc.headers)
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200, got %d", resp.StatusCode)
			}

			var payload map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if _, hasBearer := payload["bearerToken"]; hasBearer {
				t.Fatalf("PWA pairing must omit bearerToken, got %v", payload["bearerToken"])
			}

			var sessCookie *http.Cookie
			for _, c := range resp.Cookies() {
				if c.Name == CookieNameSecure {
					sessCookie = c
				}
			}
			if sessCookie == nil {
				t.Fatalf("missing %s cookie", CookieNameSecure)
			}
			if !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteStrictMode || sessCookie.Path != "/" || sessCookie.Domain != "" {
				t.Fatalf("cookie attributes not hardened: %+v", sessCookie)
			}

			// ?token= query parameter must be rejected with 401 on HTTP and WS endpoints.
			for _, path := range []string{
				"/api/v1/ws?token=" + sessCookie.Value,
				"/api/v1/host?token=" + sessCookie.Value,
				"/api/v1/session?token=" + sessCookie.Value,
			} {
				qResp := env.tailnetReq(t, http.MethodGet, path, nil, map[string]string{
					"X-Forwarded-Proto": "https",
				})
				_ = qResp.Body.Close()
				if qResp.StatusCode != http.StatusUnauthorized {
					t.Fatalf("%s expected 401, got %d", path, qResp.StatusCode)
				}
			}
		})
	}
}

// SEC-03: Strict CSP and defensive browser headers on GET /.
func TestSEC03_SecurityHeadersAndCSP(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)
	resp := env.tailnetReq(t, http.MethodGet, "/", nil, map[string]string{
		"X-Forwarded-Proto": "https",
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d want 200", resp.StatusCode)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, directive := range []string{
		"script-src 'self'",
		"connect-src 'self'",
		"frame-ancestors 'none'",
		"object-src 'none'",
	} {
		if !strings.Contains(csp, directive) {
			t.Fatalf("CSP %q missing directive %q", csp, directive)
		}
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy=%q want no-referrer", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options=%q want DENY", got)
	}
}

// SEC-04 & SEC-23: Cookie-auth mutating requests require X-Pocket-CSRF, JSON Content-Type, and strict Same-Origin.
func TestSEC04_SEC23_CookieCSRFAndOriginEnforcement(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)
	cookie, csrf, _, _ := env.pairCookieDevice(t, "iPhone-CSRF", true)
	_, _, targetDevID, _ := env.pairCookieDevice(t, "iPhone-Target", true)

	badCases := []struct {
		name         string
		method       string
		path         string
		body         string
		contentType  string
		csrf         string
		origin       string
		omitOrigin   bool
		secFetchSite string
		wantStatuses []int
	}{
		{
			name:         "POST missing CSRF",
			method:       http.MethodPost,
			path:         "/api/v1/push/test",
			body:         "{}",
			contentType:  "application/json",
			csrf:         "",
			origin:       testTailnetOrigin,
			secFetchSite: "same-origin",
			wantStatuses: []int{http.StatusForbidden},
		},
		{
			name:         "PATCH wrong CSRF",
			method:       http.MethodPatch,
			path:         "/api/v1/host/settings",
			body:         `{"mobileApprovalMode":true}`,
			contentType:  "application/json",
			csrf:         "wrong-csrf-token",
			origin:       testTailnetOrigin,
			secFetchSite: "same-origin",
			wantStatuses: []int{http.StatusForbidden},
		},
		{
			name:         "DELETE missing CSRF",
			method:       http.MethodDelete,
			path:         "/api/v1/devices/" + targetDevID,
			body:         "",
			contentType:  "application/json",
			csrf:         "",
			origin:       testTailnetOrigin,
			secFetchSite: "same-origin",
			wantStatuses: []int{http.StatusForbidden},
		},
		{
			name:         "POST text/plain rejected",
			method:       http.MethodPost,
			path:         "/api/v1/push/test",
			body:         "{}",
			contentType:  "text/plain",
			csrf:         csrf,
			origin:       testTailnetOrigin,
			secFetchSite: "same-origin",
			wantStatuses: []int{http.StatusUnsupportedMediaType},
		},
		{
			name:         "PATCH Sec-Fetch-Site same-site rejected",
			method:       http.MethodPatch,
			path:         "/api/v1/host/settings",
			body:         `{"mobileApprovalMode":true}`,
			contentType:  "application/json",
			csrf:         csrf,
			origin:       testTailnetOrigin,
			secFetchSite: "same-site",
			wantStatuses: []int{http.StatusForbidden},
		},
		{
			name:         "POST sibling ts.net origin rejected",
			method:       http.MethodPost,
			path:         "/api/v1/push/test",
			body:         "{}",
			contentType:  "application/json",
			csrf:         csrf,
			origin:       "https://sibling.tail00000.ts.net",
			secFetchSite: "same-origin",
			wantStatuses: []int{http.StatusForbidden},
		},
		{
			name:         "POST null origin rejected",
			method:       http.MethodPost,
			path:         "/api/v1/push/test",
			body:         "{}",
			contentType:  "application/json",
			csrf:         csrf,
			origin:       "null",
			secFetchSite: "same-origin",
			wantStatuses: []int{http.StatusForbidden},
		},
		{
			name:         "POST missing origin rejected",
			method:       http.MethodPost,
			path:         "/api/v1/push/test",
			body:         "{}",
			contentType:  "application/json",
			csrf:         csrf,
			omitOrigin:   true,
			secFetchSite: "same-origin",
			wantStatuses: []int{http.StatusForbidden},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := map[string]string{
				"X-Forwarded-Proto": "https",
				"Content-Type":      tc.contentType,
			}
			if tc.csrf != "" {
				hdr[CSRFHeader] = tc.csrf
			}
			if !tc.omitOrigin {
				hdr["Origin"] = tc.origin
			}
			if tc.secFetchSite != "" {
				hdr["Sec-Fetch-Site"] = tc.secFetchSite
			}
			resp := env.tailnetReq(t, tc.method, tc.path, strings.NewReader(tc.body), hdr, cookie)
			_ = resp.Body.Close()
			matched := false
			for _, want := range tc.wantStatuses {
				if resp.StatusCode == want {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("status=%d want one of %v", resp.StatusCode, tc.wantStatuses)
			}
		})
	}

	// Valid CSRF + JSON + same-origin succeeds for POST, PATCH, DELETE.
	validPost := env.tailnetReq(t, http.MethodPost, "/api/v1/push/test", strings.NewReader("{}"), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = validPost.Body.Close()
	if validPost.StatusCode != http.StatusOK {
		t.Fatalf("valid POST status=%d want 200", validPost.StatusCode)
	}

	validPatch := env.tailnetReq(t, http.MethodPatch, "/api/v1/host/settings", strings.NewReader(`{"mobileApprovalMode":true}`), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = validPatch.Body.Close()
	if validPatch.StatusCode != http.StatusOK {
		t.Fatalf("valid PATCH status=%d want 200", validPatch.StatusCode)
	}

	validDel := env.tailnetReq(t, http.MethodDelete, "/api/v1/devices/"+targetDevID, nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = validDel.Body.Close()
	if validDel.StatusCode != http.StatusOK {
		t.Fatalf("valid DELETE status=%d want 200", validDel.StatusCode)
	}

	// Simulate restart: reload ConfigStore + AuthService from persisted csrfKey & devices.json.
	reloadedCfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("reload ConfigStore: %v", err)
	}
	reloadedAuth, err := service.NewAuthService(reloadedCfg, nil, nil, nil)
	if err != nil {
		t.Fatalf("reload AuthService: %v", err)
	}
	_, derivedCSRF, err := reloadedAuth.Authenticate(cookie.Value, model.AuthModeCookie, "")
	if err != nil {
		t.Fatalf("authenticate after restart: %v", err)
	}
	if !reloadedAuth.VerifyCSRF(derivedCSRF, csrf) {
		t.Fatalf("CSRF token did not survive restart via persisted csrfKey")
	}
}

// SEC-05: Replay valid pairing code -> 401; 5 rapid bad guesses trip circuit breaker -> 429 and burn active challenge.
func TestSEC05_PairingReplayAndCircuitBreaker(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)

	ch1, err := env.authSvc.CreatePairingChallenge(false, true)
	if err != nil {
		t.Fatalf("CreatePairingChallenge 1: %v", err)
	}

	exchange := func(code, xff string) *http.Response {
		b, _ := json.Marshal(map[string]any{
			"code":       code,
			"deviceName": "Test",
			"platform":   "pwa",
		})
		return env.tailnetReq(t, http.MethodPost, "/api/v1/pair/exchange", bytes.NewReader(b), map[string]string{
			"Content-Type":      "application/json",
			"Origin":            testTailnetOrigin,
			"Sec-Fetch-Site":    "same-origin",
			"X-Forwarded-Proto": "https",
			"X-Forwarded-For":   xff,
		})
	}

	// First use succeeds.
	r1 := exchange(ch1.Code, "100.64.0.10")
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("initial exchange status=%d want 200", r1.StatusCode)
	}

	// Replay same code must return 401.
	rReplay := exchange(ch1.Code, "100.64.0.11")
	_ = rReplay.Body.Close()
	if rReplay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed code status=%d want 401", rReplay.StatusCode)
	}

	// Create a new active valid challenge ch2.
	ch2, err := env.authSvc.CreatePairingChallenge(false, true)
	if err != nil {
		t.Fatalf("CreatePairingChallenge 2: %v", err)
	}

	// 5 rapid bad guesses from peer 100.64.0.20 (5th trips global circuit breaker -> 429).
	for i := 1; i <= 5; i++ {
		badResp := exchange("BAD0-0000-0000-000"+string(rune('0'+i)), "100.64.0.20")
		_ = badResp.Body.Close()
		if i < 5 && badResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad guess %d status=%d want 401", i, badResp.StatusCode)
		}
		if i == 5 && badResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("5th bad guess status=%d want 429", badResp.StatusCode)
		}
	}

	// 6th attempt from same peer hits 429.
	r6 := exchange(ch2.Code, "100.64.0.20")
	_ = r6.Body.Close()
	if r6.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th attempt same IP status=%d want 429", r6.StatusCode)
	}

	// Subsequent valid code from a fresh peer IP must fail with 401 because ch2 was burned!
	rBurned := exchange(ch2.Code, "100.64.0.21")
	_ = rBurned.Body.Close()
	if rBurned.StatusCode != http.StatusUnauthorized {
		t.Fatalf("valid code after circuit breaker status=%d want 401 (burned)", rBurned.StatusCode)
	}
}

// SEC-06: /internal/* on Tailnet router returns 404; AdminServer rejects missing/wrong secret (401) and proxy headers (403).
func TestSEC06_InternalRoutesAndAdminSocketIsolation(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)

	// Tailnet router must return 404 for any /internal/* route and HTTP method.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/internal/config"},
		{http.MethodGet, "/internal/status"},
		{http.MethodGet, "/internal/devices"},
		{http.MethodPost, "/internal/pair/create"},
		{http.MethodPost, "/internal/pair/confirm"},
		{http.MethodDelete, "/internal/devices/dev_123"},
		{http.MethodGet, "/internal"},
	} {
		resp := env.tailnetReq(t, tc.method, tc.path, nil, map[string]string{
			"X-Forwarded-Proto": "https",
		})
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("tailnet %s %s status=%d want 404", tc.method, tc.path, resp.StatusCode)
		}
	}

	// AdminServer over Unix socket: missing secret -> 401.
	rMissing := env.adminReq(t, http.MethodGet, "/internal/config", nil, nil, false)
	_ = rMissing.Body.Close()
	if rMissing.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin missing secret status=%d want 401", rMissing.StatusCode)
	}

	// AdminServer: wrong secret -> 401.
	rWrong := env.adminReq(t, http.MethodGet, "/internal/config", nil, map[string]string{
		LocalSecretHeader: "wrong-secret",
	}, false)
	_ = rWrong.Body.Close()
	if rWrong.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin wrong secret status=%d want 401", rWrong.StatusCode)
	}

	// AdminServer: proxy headers -> 403 even with valid secret.
	for _, hdr := range []string{"Tailscale-User-Login", "X-Forwarded-For"} {
		rProxy := env.adminReq(t, http.MethodGet, "/internal/config", nil, map[string]string{
			hdr: "attacker",
		}, true)
		_ = rProxy.Body.Close()
		if rProxy.StatusCode != http.StatusForbidden {
			t.Fatalf("admin with %s status=%d want 403", hdr, rProxy.StatusCode)
		}
	}

	// AdminServer: valid secret with no proxy headers -> 200.
	rOK := env.adminReq(t, http.MethodGet, "/internal/config", nil, nil, true)
	_ = rOK.Body.Close()
	if rOK.StatusCode != http.StatusOK {
		t.Fatalf("admin valid request status=%d want 200", rOK.StatusCode)
	}
}

// SEC-11: Mobile PATCH /api/v1/host/settings rejects host-local fields (400) and never alters disk.
func TestSEC11_MobileSettingsRejectUnknownFields(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)
	cookie, csrf, _, _ := env.pairCookieDevice(t, "iPhone-Settings", true)

	// Ensure settings.json exists on disk so we can compare bytes before and after.
	if err := env.cfg.UpdateSettings(func(st *model.HostSettings) {
		st.RequireTailscaleUser = "alice@example.com"
	}); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	beforeDisk, err := os.ReadFile(env.cfg.SettingsPath())
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}

	forbiddenPayloads := []string{
		`{"requireTailscaleUser":"evil@example.com"}`,
		`{"agyBinary":"/tmp/evil"}`,
		`{"ntfyTopicUrl":"https://evil.example/topic"}`,
		`{"allowedWorkspaceRoots":["/"]}`,
		`{"allowRemoteAlwaysApprove":true}`,
		`{"mobileApprovalMode":true,"allowRemoteAlwaysApprove":true}`,
	}

	for _, body := range forbiddenPayloads {
		resp := env.tailnetReq(t, http.MethodPatch, "/api/v1/host/settings", strings.NewReader(body), map[string]string{
			"X-Forwarded-Proto":    "https",
			"Content-Type":         "application/json",
			"Origin":               testTailnetOrigin,
			"Sec-Fetch-Site":       "same-origin",
			"Tailscale-User-Login": "alice@example.com",
			CSRFHeader:             csrf,
		}, cookie)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("payload %s status=%d want 400", body, resp.StatusCode)
		}
	}

	afterDisk, err := os.ReadFile(env.cfg.SettingsPath())
	if err != nil {
		t.Fatalf("read settings.json after: %v", err)
	}
	if !bytes.Equal(beforeDisk, afterDisk) {
		t.Fatalf("settings.json mutated despite rejected unknown fields:\nbefore=%s\nafter=%s", beforeDisk, afterDisk)
	}
}

// SEC-12: >1 MiB POST body -> 413; 17th concurrent WS exceeds MaxWSClients=16 -> 503.
func TestSEC12_BodyLimitAndMaxWSClients(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)
	cookie, csrf, _, _ := env.pairCookieDevice(t, "iPhone-DoS", true)

	// >1 MiB POST body -> 413.
	oversized := `{"title":"` + strings.Repeat("A", (1<<20)+1024) + `"}`
	resp := env.tailnetReq(t, http.MethodPost, "/api/v1/conversations", strings.NewReader(oversized), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf(">1 MiB POST status=%d want 413", resp.StatusCode)
	}

	// Open MaxWSClients (16) concurrent WS connections.
	wsHdr := http.Header{
		"Cookie":            {cookie.Name + "=" + cookie.Value},
		"Origin":            {testTailnetOrigin},
		"Sec-Fetch-Site":    {"same-origin"},
		"X-Forwarded-Proto": {"https"},
	}
	conns := make([]*websocket.Conn, 0, MaxWSClients)
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	for i := 0; i < MaxWSClients; i++ {
		c, r, err := env.dialWS(testTailnetHost, "/api/v1/ws", wsHdr)
		if r != nil {
			_ = r.Body.Close()
		}
		if err != nil {
			t.Fatalf("WS %d failed: %v", i+1, err)
		}
		conns = append(conns, c)
	}

	// 17th WS connection must return 503.
	c17, r17, err := env.dialWS(testTailnetHost, "/api/v1/ws", wsHdr)
	if c17 != nil {
		_ = c17.Close()
	}
	if r17 == nil {
		t.Fatalf("expected HTTP response for 17th WS, err=%v", err)
	}
	_ = r17.Body.Close()
	if r17.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("17th WS status=%d want 503", r17.StatusCode)
	}
}

// SEC-16: Live CLI revocation via DELETE /internal/devices/{id} immediately rejects HTTP, drops WS,
// stays revoked after new pairing; rightmost X-Forwarded-For peer rate-limit resists leftmost spoofing.
func TestSEC16_LiveRevocationAndRightmostXFFRateKeying(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)
	cookie1, _, devID1, _ := env.pairCookieDevice(t, "iPhone-Revoke", true)

	wsHdr := http.Header{
		"Cookie":            {cookie1.Name + "=" + cookie1.Value},
		"Origin":            {testTailnetOrigin},
		"Sec-Fetch-Site":    {"same-origin"},
		"X-Forwarded-Proto": {"https"},
	}
	conn, wsResp, err := env.dialWS(testTailnetHost, "/api/v1/ws", wsHdr)
	if wsResp != nil {
		_ = wsResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial WS: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Revoke via admin socket while daemon is live.
	delResp := env.adminReq(t, http.MethodDelete, "/internal/devices/"+devID1, nil, nil, true)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("admin DELETE device status=%d want 200", delResp.StatusCode)
	}

	// Open WS must be dropped promptly.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, readErr := conn.ReadMessage(); readErr == nil {
		t.Fatalf("expected revoked WS connection to close")
	}

	// Subsequent HTTP request with revoked cookie -> 401.
	sessResp := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
	}, cookie1)
	_ = sessResp.Body.Close()
	if sessResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device session status=%d want 401", sessResp.StatusCode)
	}

	// Pair a new device; revoked device must remain revoked.
	_, _, _, _ = env.pairCookieDevice(t, "iPhone-New", true)
	sessResp2 := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
	}, cookie1)
	_ = sessResp2.Body.Close()
	if sessResp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device after new pairing status=%d want 401", sessResp2.StatusCode)
	}

	// Verify rightmost X-Forwarded-For peer rate-limit keying resists leftmost IP spoofing.
	rA := httptest.NewRequest(http.MethodPost, "/api/v1/pair/exchange", nil)
	rA.RemoteAddr = "127.0.0.1:43210"
	rA.Header.Set("X-Forwarded-For", "1.1.1.1, 100.64.0.99")
	rB := httptest.NewRequest(http.MethodPost, "/api/v1/pair/exchange", nil)
	rB.RemoteAddr = "127.0.0.1:43211"
	rB.Header.Set("X-Forwarded-For", "8.8.8.8, 100.64.0.99")
	if PeerRateKey(rA) != PeerRateKey(rB) || PeerRateKey(rA) != "100.64.0.99" {
		t.Fatalf("expected identical rightmost key 100.64.0.99, got %q and %q", PeerRateKey(rA), PeerRateKey(rB))
	}

	pairWithXFF := func(code, xff string) int {
		b, _ := json.Marshal(map[string]any{"code": code, "platform": "pwa"})
		r := env.tailnetReq(t, http.MethodPost, "/api/v1/pair/exchange", bytes.NewReader(b), map[string]string{
			"Content-Type":      "application/json",
			"Origin":            testTailnetOrigin,
			"Sec-Fetch-Site":    "same-origin",
			"X-Forwarded-Proto": "https",
			"X-Forwarded-For":   xff,
		})
		_ = r.Body.Close()
		return r.StatusCode
	}
	// Exhaust the per-peer HTTP limiter (burst=5) for 100.64.0.88 using valid/invalid attempts
	// without tripping AuthService's global circuit breaker (valid exchange resets failedTries).
	chRate, err := env.authSvc.CreatePairingChallenge(false, true)
	if err != nil {
		t.Fatalf("CreatePairingChallenge rate: %v", err)
	}
	for i := 0; i < 4; i++ {
		_ = pairWithXFF("NOPE-NOPE", "1.2.3.4, 100.64.0.88")
	}
	if st := pairWithXFF(chRate.Code, "1.2.3.4, 100.64.0.88"); st != http.StatusOK {
		t.Fatalf("5th attempt with valid code status=%d want 200", st)
	}
	// Rotating leftmost spoofed IP must still hit the 100.64.0.88 bucket -> 429.
	if st := pairWithXFF("NOPE-NOPE", "9.9.9.9, 100.64.0.88"); st != http.StatusTooManyRequests {
		t.Fatalf("spoofed leftmost XFF status=%d want 429", st)
	}
	// Different rightmost IP gets its own bucket -> not 429.
	if st := pairWithXFF("NOPE-NOPE", "9.9.9.9, 100.64.0.89"); st == http.StatusTooManyRequests {
		t.Fatalf("distinct rightmost XFF unexpectedly rate-limited (429)")
	}
}

// SEC-17 (pairing part): Cross-site / wrong-Tailscale-user POST /api/v1/pair/exchange returns 403/415
// WITHOUT burning an active pairing challenge.
func TestSEC17_CrossSitePairingDoesNotBurnChallenge(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)
	if err := env.cfg.UpdateSettings(func(st *model.HostSettings) {
		st.RequireTailscaleUser = "alice@example.com"
	}); err != nil {
		t.Fatalf("set RequireTailscaleUser: %v", err)
	}

	ch, err := env.authSvc.CreatePairingChallenge(false, true)
	if err != nil {
		t.Fatalf("CreatePairingChallenge: %v", err)
	}
	validBody, _ := json.Marshal(map[string]any{
		"code":       ch.Code,
		"deviceName": "Alice Phone",
		"platform":   "pwa",
	})

	// Send >5 blocked cross-site/unauthorized attempts; none may burn challenge or rate budget.
	badAttempts := []struct {
		headers    map[string]string
		wantStatus int
	}{
		{
			headers: map[string]string{
				"Content-Type":         "text/plain",
				"Origin":               testTailnetOrigin,
				"Sec-Fetch-Site":       "same-origin",
				"X-Forwarded-Proto":    "https",
				"Tailscale-User-Login": "alice@example.com",
			},
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			headers: map[string]string{
				"Content-Type":         "application/json",
				"Origin":               "https://evil.example",
				"Sec-Fetch-Site":       "same-origin",
				"X-Forwarded-Proto":    "https",
				"Tailscale-User-Login": "alice@example.com",
			},
			wantStatus: http.StatusForbidden,
		},
		{
			headers: map[string]string{
				"Content-Type":         "application/json",
				"Origin":               testTailnetOrigin,
				"Sec-Fetch-Site":       "cross-site",
				"X-Forwarded-Proto":    "https",
				"Tailscale-User-Login": "alice@example.com",
			},
			wantStatus: http.StatusForbidden,
		},
		{
			headers: map[string]string{
				"Content-Type":         "application/json",
				"Origin":               testTailnetOrigin,
				"Sec-Fetch-Site":       "same-origin",
				"X-Forwarded-Proto":    "https",
				"Tailscale-User-Login": "mallory@example.com",
			},
			wantStatus: http.StatusForbidden,
		},
	}

	for i := 0; i < 2; i++ {
		for _, tc := range badAttempts {
			resp := env.tailnetReq(t, http.MethodPost, "/api/v1/pair/exchange", bytes.NewReader(validBody), tc.headers)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("attempt status=%d want=%d", resp.StatusCode, tc.wantStatus)
			}
		}
	}

	// Legitimate exchange with the same active challenge must still succeed!
	okResp := env.tailnetReq(t, http.MethodPost, "/api/v1/pair/exchange", bytes.NewReader(validBody), map[string]string{
		"Content-Type":         "application/json",
		"Origin":               testTailnetOrigin,
		"Sec-Fetch-Site":       "same-origin",
		"X-Forwarded-Proto":    "https",
		"Tailscale-User-Login": "alice@example.com",
	})
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("legitimate exchange after cross-site probes status=%d want 200", okResp.StatusCode)
	}
}

// SEC-18: Two-phase pairing pending confirmation, Cookie+Bearer rejection, and server-side logout.
func TestSEC18_TwoPhasePairingAuthPrecedenceAndLogout(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)

	// Phase 1: Exchange without autoApprove -> pending_confirm cookie returns 401 pending_confirmation.
	cookie, csrf, _, challengeID := env.pairCookieDevice(t, "iPhone-TwoPhase", false)

	pendingResp := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
	}, cookie)
	code := readErrorCode(t, pendingResp)
	_ = pendingResp.Body.Close()
	if pendingResp.StatusCode != http.StatusUnauthorized || code != "pending_confirmation" {
		t.Fatalf("pending session status=%d code=%q want 401 pending_confirmation", pendingResp.StatusCode, code)
	}

	// Phase 2: Laptop confirms via admin socket POST /internal/pair/confirm.
	confResp := env.adminReq(t, http.MethodPost, "/internal/pair/confirm", map[string]any{
		"challengeId": challengeID,
		"approve":     true,
	}, nil, true)
	_ = confResp.Body.Close()
	if confResp.StatusCode != http.StatusOK {
		t.Fatalf("confirm pairing status=%d want 200", confResp.StatusCode)
	}

	// Now cookie succeeds on /api/v1/session.
	okResp := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
	}, cookie)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("confirmed session status=%d want 200", okResp.StatusCode)
	}

	// Sending BOTH Cookie and Authorization: Bearer must return 401.
	bothResp := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		"Authorization":     "Bearer agp_some_bearer_token",
	}, cookie)
	_ = bothResp.Body.Close()
	if bothResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie+bearer status=%d want 401", bothResp.StatusCode)
	}

	// Connect WS before logout.
	wsConn, wsResp, err := env.dialWS(testTailnetHost, "/api/v1/ws", http.Header{
		"Cookie":            {cookie.Name + "=" + cookie.Value},
		"Origin":            {testTailnetOrigin},
		"Sec-Fetch-Site":    {"same-origin"},
		"X-Forwarded-Proto": {"https"},
	})
	if wsResp != nil {
		_ = wsResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial WS: %v", err)
	}
	defer func() { _ = wsConn.Close() }()

	// Logout revokes session server-side, drops WS, and clears cookie.
	logoutResp := env.tailnetReq(t, http.MethodPost, "/api/v1/session/logout", strings.NewReader("{}"), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("logout status=%d want 200", logoutResp.StatusCode)
	}

	clearedCookie := false
	for _, c := range logoutResp.Cookies() {
		if c.Name == CookieNameSecure && c.MaxAge < 0 && c.Value == "" {
			clearedCookie = true
		}
	}
	if !clearedCookie {
		t.Fatalf("expected logout to clear %s cookie", CookieNameSecure)
	}

	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, readErr := wsConn.ReadMessage(); readErr == nil {
		t.Fatalf("expected WS to close after logout")
	}

	afterLogout := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
	}, cookie)
	_ = afterLogout.Body.Close()
	if afterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session after logout status=%d want 401", afterLogout.StatusCode)
	}
}

// SEC-20: HostAllowlist rejects DNS-rebinding Host: evil.example:7420 even with matching Origin.
func TestSEC20_HostAllowlistDNSRebinding(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)

	for _, path := range []string{"/", "/api/v1/health"} {
		resp := env.tailnetReq(t, http.MethodGet, path, nil, map[string]string{
			"Host":   "evil.example:7420",
			"Origin": "http://evil.example:7420",
		})
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("DNS rebinding %s status=%d want 403", path, resp.StatusCode)
		}
	}
}

// FUNC-01 & FUNC-08: End-to-end 2-phase pairing -> confirm -> session -> WS event + boot-epoch afterSeq replay ->
// /internal/config host-local update persists across mobile PATCH /api/v1/host/settings.
func TestFUNC01_FUNC08_EndToEndPairingWSReplayAndConfigPersistence(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)

	// 1. Create pairing challenge via admin socket.
	createResp := env.adminReq(t, http.MethodPost, "/internal/pair/create", map[string]any{
		"allowBearer": false,
		"autoApprove": false,
	}, nil, true)
	defer func() { _ = createResp.Body.Close() }()
	if createResp.StatusCode != http.StatusOK {
		t.Fatalf("pair/create status=%d want 200", createResp.StatusCode)
	}
	var ch model.PairingChallenge
	if err := json.NewDecoder(createResp.Body).Decode(&ch); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}

	// 2. Mobile exchanges code.
	exBody, _ := json.Marshal(map[string]any{
		"code":        ch.Code,
		"deviceName":  "E2E Phone",
		"platform":    "pwa",
		"clientNonce": "e2e-nonce",
	})
	exResp := env.tailnetReq(t, http.MethodPost, "/api/v1/pair/exchange", bytes.NewReader(exBody), map[string]string{
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		"X-Forwarded-Proto": "https",
	})
	defer func() { _ = exResp.Body.Close() }()
	if exResp.StatusCode != http.StatusOK {
		t.Fatalf("pair/exchange status=%d want 200", exResp.StatusCode)
	}
	var exOut struct {
		Status      string `json:"status"`
		ChallengeID string `json:"challengeId"`
		CSRFToken   string `json:"csrfToken"`
		SAS         string `json:"sas"`
	}
	if err := json.NewDecoder(exResp.Body).Decode(&exOut); err != nil {
		t.Fatalf("decode exchange: %v", err)
	}
	if exOut.Status != "pending_confirm" || exOut.SAS == "" {
		t.Fatalf("unexpected exchange result: %+v", exOut)
	}
	var cookie *http.Cookie
	for _, c := range exResp.Cookies() {
		if c.Name == CookieNameSecure {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("missing session cookie")
	}

	// 3. Laptop confirms pairing via admin socket.
	confResp := env.adminReq(t, http.MethodPost, "/internal/pair/confirm", map[string]any{
		"challengeId": exOut.ChallengeID,
		"approve":     true,
	}, nil, true)
	_ = confResp.Body.Close()
	if confResp.StatusCode != http.StatusOK {
		t.Fatalf("pair/confirm status=%d want 200", confResp.StatusCode)
	}

	// 4. Fetch /api/v1/session and bootEpoch.
	sessResp := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
	}, cookie)
	defer func() { _ = sessResp.Body.Close() }()
	if sessResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/session status=%d want 200", sessResp.StatusCode)
	}
	var sessOut struct {
		BootEpoch string `json:"bootEpoch"`
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.NewDecoder(sessResp.Body).Decode(&sessOut); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if sessOut.BootEpoch == "" || sessOut.CSRFToken != exOut.CSRFToken {
		t.Fatalf("unexpected session payload: %+v", sessOut)
	}

	// 5. Broadcast 2 events before connecting, then reconnect with epoch + afterSeq=1 to verify replay.
	env.hub.Broadcast("test.event", map[string]any{"n": 1})
	env.hub.Broadcast("test.event", map[string]any{"n": 2})

	wsHdr := http.Header{
		"Cookie":            {cookie.Name + "=" + cookie.Value},
		"Origin":            {testTailnetOrigin},
		"Sec-Fetch-Site":    {"same-origin"},
		"X-Forwarded-Proto": {"https"},
	}
	wsConn, wsResp, err := env.dialWS(testTailnetHost, "/api/v1/ws?epoch="+sessOut.BootEpoch+"&afterSeq=1", wsHdr)
	if wsResp != nil {
		_ = wsResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial WS with replay: %v", err)
	}
	defer func() { _ = wsConn.Close() }()

	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msgBytes, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("read replayed WS event: %v", err)
	}
	var ev model.StreamEvent
	if err := json.Unmarshal(msgBytes, &ev); err != nil {
		t.Fatalf("unmarshal WS event: %v", err)
	}
	if ev.Seq != 2 || ev.BootEpoch != sessOut.BootEpoch {
		t.Fatalf("expected replayed seq=2 epoch=%s, got seq=%d epoch=%s", sessOut.BootEpoch, ev.Seq, ev.BootEpoch)
	}

	// Live event #3 arrives on same WS.
	env.hub.Broadcast("test.event", map[string]any{"n": 3})
	_, msgBytes3, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("read live WS event: %v", err)
	}
	var ev3 model.StreamEvent
	if err := json.Unmarshal(msgBytes3, &ev3); err != nil {
		t.Fatalf("unmarshal live WS event: %v", err)
	}
	if ev3.Seq != 3 {
		t.Fatalf("expected live seq=3, got seq=%d", ev3.Seq)
	}

	// Stale bootEpoch must NOT replay seq=2; only subsequent live event arrives.
	staleConn, staleResp, err := env.dialWS(testTailnetHost, "/api/v1/ws?epoch=stale123&afterSeq=1", wsHdr)
	if staleResp != nil {
		_ = staleResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial WS stale epoch: %v", err)
	}
	defer func() { _ = staleConn.Close() }()
	env.hub.Broadcast("test.event", map[string]any{"n": 4})
	_ = staleConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msgBytes4, err := staleConn.ReadMessage()
	if err != nil {
		t.Fatalf("read live event on stale-epoch WS: %v", err)
	}
	var ev4 model.StreamEvent
	if err := json.Unmarshal(msgBytes4, &ev4); err != nil {
		t.Fatalf("unmarshal WS event 4: %v", err)
	}
	if ev4.Seq != 4 {
		t.Fatalf("stale epoch should skip replay and receive live seq=4, got seq=%d", ev4.Seq)
	}

	// 6. FUNC-08: Update host-local config via /internal/config, then mobile PATCH /api/v1/host/settings.
	cfgPatchResp := env.adminReq(t, http.MethodPatch, "/internal/config", map[string]any{
		"allowedWorkspaceRoots":    []string{"/tmp/ws1"},
		"allowRemoteAlwaysApprove": true,
		"agyBinary":                "/usr/local/bin/agy",
	}, nil, true)
	_ = cfgPatchResp.Body.Close()
	if cfgPatchResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /internal/config status=%d want 200", cfgPatchResp.StatusCode)
	}

	mobResp := env.tailnetReq(t, http.MethodPatch, "/api/v1/host/settings", strings.NewReader(`{"mobileApprovalMode":true,"approvalTimeoutSec":45}`), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          exOut.CSRFToken,
	}, cookie)
	_ = mobResp.Body.Close()
	if mobResp.StatusCode != http.StatusOK {
		t.Fatalf("mobile PATCH /api/v1/host/settings status=%d want 200", mobResp.StatusCode)
	}

	// Verify both host-local and mobile settings persisted on disk.
	reloaded, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("reload ConfigStore: %v", err)
	}
	st := reloaded.Settings()
	if !st.MobileApprovalMode || st.ApprovalTimeoutSec != 45 {
		t.Fatalf("mobile settings did not persist: %+v", st)
	}
	if !st.AllowRemoteAlwaysApprove || st.AgyBinary != "/usr/local/bin/agy" || len(st.AllowedWorkspaceRoots) != 1 || st.AllowedWorkspaceRoots[0] != "/tmp/ws1" {
		t.Fatalf("host-local config lost across mobile PATCH: %+v", st)
	}
}
