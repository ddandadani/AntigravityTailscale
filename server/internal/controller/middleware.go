package controller

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/service"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

const (
	CookieNameSecure    = "__Host-agp_session"
	CookieNameLocalDev  = "agp_session"
	CSRFHeader          = "X-Pocket-CSRF"
	LocalSecretHeader   = "X-Pocket-Local-Secret"
	TailscaleUserHeader = "Tailscale-User-Login"
	MaxJSONBodyBytes    = 1 << 20 // 1 MiB
)

type ctxKey int

const (
	ctxAuthKey ctxKey = iota
)

// AuthContext carries authenticated device identity, auth mode, and expected CSRF token.
type AuthContext struct {
	Device        model.PublicDevice
	AuthMode      model.AuthMode
	CSRFToken     string
	TailscaleUser string
}

func AuthFromContext(ctx context.Context) (AuthContext, bool) {
	ac, ok := ctx.Value(ctxAuthKey).(AuthContext)
	return ac, ok
}

// SecurityHeaders attaches strict CSP and defensive headers to every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
		if !strings.HasPrefix(r.URL.Path, "/api/v1/conversations/") || !strings.Contains(r.URL.Path, "/artifacts/") {
			h.Set("Content-Security-Policy",
				"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

// HostAllowlist rejects unknown Host headers to prevent loopback DNS rebinding attacks (H-3 / SEC-20).
func HostAllowlist(cfg *store.ConfigStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAllowedHost(r.Host, cfg) {
			writeSafeError(w, http.StatusForbidden, "forbidden_host", "request host is not in allowlist")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func IsAllowedHost(reqHost string, cfg *store.ConfigStore) bool {
	host := normalizeHost(reqHost)
	if host == "" {
		return false
	}
	// Allow exact loopback dev hosts (matching listen port or standard localhost).
	_, listenPort, _ := net.SplitHostPort(cfg.ListenAddr)
	if isLoopbackHostPort(host, listenPort) {
		return true
	}
	settings := cfg.Settings()
	if settings.CanonicalOrigin != "" {
		if u, err := url.Parse(settings.CanonicalOrigin); err == nil {
			if strings.EqualFold(normalizeHost(u.Host), host) {
				return true
			}
		}
	}
	for _, allowed := range settings.AllowedHosts {
		if strings.EqualFold(normalizeHost(allowed), host) {
			return true
		}
	}
	return false
}

// CanonicalOrigin returns the expected browser Origin for this request.
func CanonicalOrigin(r *http.Request, cfg *store.ConfigStore) string {
	if co := strings.TrimRight(strings.TrimSpace(cfg.Settings().CanonicalOrigin), "/"); co != "" {
		// If hitting directly on loopback dev (not via Tailscale proxy), match loopback origin.
		if isDirectLoopbackDev(r, cfg) {
			return "http://" + r.Host
		}
		return co
	}
	if IsSecureRequest(r, cfg) {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

// IsSecureRequest defaults fail-closed to true unless clearly direct non-proxied loopback dev HTTP.
func IsSecureRequest(r *http.Request, cfg *store.ConfigStore) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	if r.Header.Get(TailscaleUserHeader) != "" {
		return true
	}
	if isDirectLoopbackDev(r, cfg) {
		return false
	}
	// Fail-closed: default Secure=true whenever ambiguous.
	return true
}

func isDirectLoopbackDev(r *http.Request, cfg *store.ConfigStore) bool {
	if r.TLS != nil {
		return false
	}
	if r.Header.Get("X-Forwarded-Proto") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get(TailscaleUserHeader) != "" {
		return false
	}
	if r.RemoteAddr != "" {
		remHost, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			remHost = r.RemoteAddr
		}
		if ip := net.ParseIP(remHost); ip != nil && !ip.IsLoopback() {
			return false
		}
	}
	_, listenPort, _ := net.SplitHostPort(cfg.ListenAddr)
	return isLoopbackHostPort(normalizeHost(r.Host), listenPort)
}

// ValidateBrowserOrigin enforces strict same-origin checks (rejects missing, "null",
// sibling *.ts.net origins, and Sec-Fetch-Site != "same-origin").
func ValidateBrowserOrigin(r *http.Request, cfg *store.ConfigStore, requireOrigin bool) error {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if !strings.EqualFold(sfs, "same-origin") {
			return model.ErrForbidden
		}
	}
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		if requireOrigin {
			return model.ErrForbidden
		}
		return nil
	}
	if strings.EqualFold(origin, "null") {
		return model.ErrForbidden
	}
	expected := strings.TrimRight(CanonicalOrigin(r, cfg), "/")
	if !strings.EqualFold(origin, expected) {
		// Also permit exact loopback match if canonicalOrigin is set while testing locally.
		if isDirectLoopbackDev(r, cfg) && strings.EqualFold(origin, "http://"+r.Host) {
			return nil
		}
		return model.ErrForbidden
	}
	return nil
}

// PeerRateKey extracts a spoof-resistant client key behind tailscale serve:
// uses the RIGHTMOST X-Forwarded-For IP (appended by tailscale serve) when RemoteAddr is loopback.
func PeerRateKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	peerIP := host
	if ip != nil && ip.IsLoopback() {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			rightmost := strings.TrimSpace(parts[len(parts)-1])
			if rightmost != "" {
				peerIP = rightmost
			}
		}
	}
	if tsUser := strings.TrimSpace(r.Header.Get(TailscaleUserHeader)); tsUser != "" {
		return peerIP + "|" + strings.ToLower(tsUser)
	}
	return peerIP
}

// RateLimiter implements a lightweight per-key token bucket.
type RateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*tokenBucket
	ratePerS float64
	burst    float64
}

type tokenBucket struct {
	tokens   float64
	lastTime time.Time
}

func NewRateLimiter(perMinute int, burst int) *RateLimiter {
	return &RateLimiter{
		buckets:  make(map[string]*tokenBucket),
		ratePerS: float64(perMinute) / 60.0,
		burst:    float64(burst),
	}
}

func (rl *RateLimiter) Allow(key string) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.buckets) > 2048 {
		for k, b := range rl.buckets {
			if now.Sub(b.lastTime) > 10*time.Minute {
				delete(rl.buckets, k)
			}
		}
	}

	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &tokenBucket{tokens: rl.burst - 1, lastTime: now}
		return true
	}
	elapsed := now.Sub(b.lastTime).Seconds()
	b.tokens += elapsed * rl.ratePerS
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	b.lastTime = now
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// RequireAuth authenticates either via __Host-agp_session Cookie (+ CSRF & Origin on mutations)
// OR via Authorization: Bearer (never both at once, never ?token= query parameter).
func RequireAuth(
	cfg *store.ConfigStore,
	authSvc *service.AuthService,
	postAuthLimiter *RateLimiter,
	next http.Handler,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Explicitly reject ?token= query auth attempts (T-02 / SEC-02).
		if r.URL.Query().Get("token") != "" {
			writeSafeError(w, http.StatusUnauthorized, "query_token_forbidden", "query token authentication is disabled")
			return
		}

		cookieTok := extractSessionCookie(r, cfg)
		bearerHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		hasBearer := bearerHeader != ""

		// Reject ambiguous requests carrying both Cookie and Authorization headers (M-9 / SEC-18).
		if cookieTok != "" && hasBearer {
			writeSafeError(w, http.StatusUnauthorized, "ambiguous_credentials", "provide either session cookie or bearer token, not both")
			return
		}

		tsUser := strings.TrimSpace(r.Header.Get(TailscaleUserHeader))
		var dev model.PublicDevice
		var csrfTok string
		var mode model.AuthMode
		var err error

		if hasBearer {
			if !strings.HasPrefix(bearerHeader, "Bearer ") {
				writeSafeError(w, http.StatusUnauthorized, "unauthorized", "invalid authorization header")
				return
			}
			raw := strings.TrimSpace(strings.TrimPrefix(bearerHeader, "Bearer "))
			mode = model.AuthModeBearer
			dev, csrfTok, err = authSvc.Authenticate(raw, model.AuthModeBearer, tsUser)
		} else if cookieTok != "" {
			mode = model.AuthModeCookie
			dev, csrfTok, err = authSvc.Authenticate(cookieTok, model.AuthModeCookie, tsUser)
		} else {
			writeSafeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		if err != nil {
			switch {
			case errors.Is(err, model.ErrPendingConfirmation):
				writeSafeError(w, http.StatusUnauthorized, "pending_confirmation", "pairing awaits laptop confirmation")
			case errors.Is(err, model.ErrForbidden):
				writeSafeError(w, http.StatusForbidden, "forbidden", "identity policy rejected request")
			default:
				writeSafeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			}
			return
		}

		// Per-device post-auth rate limit (C-01).
		if postAuthLimiter != nil && !postAuthLimiter.Allow(dev.ID) {
			writeSafeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}

		// Cookie-authenticated state mutations require JSON Content-Type, strict same-origin, and X-Pocket-CSRF.
		if mode == model.AuthModeCookie && isMutatingMethod(r.Method) {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if !strings.HasPrefix(ct, "application/json") {
				writeSafeError(w, http.StatusUnsupportedMediaType, "invalid_content_type", "Content-Type must be application/json")
				return
			}
			if err := ValidateBrowserOrigin(r, cfg, true); err != nil {
				writeSafeError(w, http.StatusForbidden, "origin_rejected", "cross-origin request rejected")
				return
			}
			if !authSvc.VerifyCSRF(csrfTok, r.Header.Get(CSRFHeader)) {
				writeSafeError(w, http.StatusForbidden, "csrf_invalid", "missing or invalid CSRF token")
				return
			}
		}

		ctx := context.WithValue(r.Context(), ctxAuthKey, AuthContext{
			Device:        dev,
			AuthMode:      mode,
			CSRFToken:     csrfTok,
			TailscaleUser: tsUser,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// extractSessionCookie enforces __Host-agp_session exclusively on secure/Tailnet requests (H-2)
// so a sibling *.ts.net node cannot toss a domain-scoped agp_session cookie.
func extractSessionCookie(r *http.Request, cfg *store.ConfigStore) string {
	if c, err := r.Cookie(CookieNameSecure); err == nil && c.Value != "" {
		return c.Value
	}
	if !IsSecureRequest(r, cfg) {
		if c, err := r.Cookie(CookieNameLocalDev); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, cfg *store.ConfigStore, token string, maxAge int) {
	secure := IsSecureRequest(r, cfg)
	name := CookieNameSecure
	if !secure {
		name = CookieNameLocalDev
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookies(w http.ResponseWriter, r *http.Request, cfg *store.ConfigStore) {
	secure := IsSecureRequest(r, cfg)
	for _, name := range []string{CookieNameSecure, CookieNameLocalDev} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   secure || name == CookieNameSecure,
			SameSite: http.SameSiteStrictMode,
		})
	}
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

func normalizeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ":443")
	h = strings.TrimSuffix(h, ":80")
	return h
}

func isLoopbackHostPort(host, _ string) bool {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = strings.Trim(host, "[]")
	}
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// --- Zero-Allocation Pooled Gzip Compression Middleware ---

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

// GzipMiddleware transparently gzip-compresses text/JSON/JS/CSS/HTML responses for fast mobile loads.
// It deliberately bypasses WebSocket upgrades, Range requests, already-compressed binaries, and
// token-issuing auth endpoints (/api/v1/pair/exchange, /api/v1/session) as defense-in-depth against
// compression side-channels (BREACH).
func GzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead ||
			r.Header.Get("Upgrade") != "" ||
			r.Header.Get("Range") != "" ||
			isGzipExcludedPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		if !acceptsGzip(r.Header.Get("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}
		grw := &gzipResponseWriter{ResponseWriter: w}
		defer grw.Close()
		next.ServeHTTP(grw, r)
	})
}

func isGzipExcludedPath(p string) bool {
	if p == "/api/v1/ws" || p == "/api/v1/pair/exchange" || p == "/api/v1/session" {
		return true
	}
	return strings.HasPrefix(p, "/api/v1/conversations/") && strings.Contains(p, "/artifacts/")
}

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if part == "" {
			continue
		}
		tok, params, hasParams := strings.Cut(part, ";")
		if strings.TrimSpace(tok) != "gzip" {
			continue
		}
		if hasParams {
			for _, kv := range strings.Split(params, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
				if ok && strings.TrimSpace(k) == "q" {
					q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
					if err == nil && q <= 0 {
						return false
					}
				}
			}
		}
		return true
	}
	return false
}

func isCompressibleContentType(ct string) bool {
	if ct == "" {
		return true
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	switch {
	case strings.HasPrefix(ct, "text/"),
		ct == "application/json",
		ct == "application/javascript",
		ct == "application/manifest+json",
		ct == "image/svg+xml":
		return true
	default:
		return false
	}
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	decided     bool
	compress    bool
	wroteHeader bool
}

func (g *gzipResponseWriter) decide(status int, sniff []byte) {
	if g.decided {
		return
	}
	g.decided = true

	// Never compress bodyless responses or already-encoded responses.
	if (status >= 100 && status < 200) || status == http.StatusNoContent || status == http.StatusNotModified {
		return
	}
	h := g.Header()
	if h.Get("Content-Encoding") != "" {
		return
	}
	ct := h.Get("Content-Type")
	if ct == "" && len(sniff) > 0 {
		ct = http.DetectContentType(sniff)
		h.Set("Content-Type", ct)
	}
	if !isCompressibleContentType(ct) {
		return
	}

	g.compress = true
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(g.ResponseWriter)
	g.gz = gz
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	g.decide(code, nil)
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.wroteHeader = true
		g.decide(http.StatusOK, p)
		g.ResponseWriter.WriteHeader(http.StatusOK)
	}
	if g.compress && g.gz != nil {
		return g.gz.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

func (g *gzipResponseWriter) Flush() {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if g.compress && g.gz != nil {
		_ = g.gz.Flush()
	}
	if fl, ok := g.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) Close() {
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriterPool.Put(g.gz)
		g.gz = nil
	}
}
