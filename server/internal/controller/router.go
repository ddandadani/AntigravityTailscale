package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/service"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/web"
)

// Router wires the Tailnet-facing public + authenticated /api/v1/* endpoints and embedded PWA.
// ZERO /internal/* routes exist on this handler.
type Router struct {
	cfg             *store.ConfigStore
	authSvc         *service.AuthService
	convSvc         *service.ConversationService
	apprSvc         *service.ApprovalService
	hostSvc         *service.HostService
	notifSvc        *service.NotificationService
	hub             *Hub
	pairRateLimiter *RateLimiter
	apiRateLimiter  *RateLimiter
	handler         http.Handler
}

func NewRouter(
	cfg *store.ConfigStore,
	authSvc *service.AuthService,
	convSvc *service.ConversationService,
	apprSvc *service.ApprovalService,
	hostSvc *service.HostService,
	notifSvc *service.NotificationService,
	hub *Hub,
) *Router {
	r := &Router{
		cfg:             cfg,
		authSvc:         authSvc,
		convSvc:         convSvc,
		apprSvc:         apprSvc,
		hostSvc:         hostSvc,
		notifSvc:        notifSvc,
		hub:             hub,
		pairRateLimiter: NewRateLimiter(5, 5),
		apiRateLimiter:  NewRateLimiter(240, 60),
	}
	r.build()
	return r
}

func (rt *Router) Handler() http.Handler { return rt.handler }

func (rt *Router) build() {
	mux := http.NewServeMux()

	// --- Public endpoints (no /internal/* mounted here!) ---
	mux.HandleFunc("GET /api/v1/health", rt.handleHealth)
	mux.HandleFunc("POST /api/v1/pair/exchange", rt.handlePairExchange)

	// --- Authenticated endpoints ---
	protect := func(fn http.HandlerFunc) http.Handler {
		return RequireAuth(rt.cfg, rt.authSvc, rt.apiRateLimiter, fn)
	}

	mux.Handle("GET /api/v1/session", protect(rt.handleGetSession))
	mux.Handle("POST /api/v1/session/logout", protect(rt.handleLogout))
	mux.Handle("GET /api/v1/ws", protect(rt.handleWS))

	mux.Handle("GET /api/v1/host", protect(rt.handleHostInfo))
	mux.Handle("PATCH /api/v1/host/settings", protect(rt.handleUpdateMobileSettings))
	mux.Handle("GET /api/v1/devices", protect(rt.handleListDevices))
	mux.Handle("DELETE /api/v1/devices/{id}", protect(rt.handleRevokeDevice))

	mux.Handle("GET /api/v1/projects", protect(rt.handleListProjects))
	mux.Handle("GET /api/v1/skills", protect(rt.handleListSkills))
	mux.Handle("GET /api/v1/conversations", protect(rt.handleListConversations))
	mux.Handle("POST /api/v1/conversations", protect(rt.handleCreateConversation))
	mux.Handle("GET /api/v1/conversations/{id}", protect(rt.handleGetConversation))
	mux.Handle("GET /api/v1/conversations/{id}/steps/{stepIdx}/full", protect(rt.handleGetFullStep))
	mux.Handle("PATCH /api/v1/conversations/{id}", protect(rt.handleUpdateConversation))
	mux.Handle("DELETE /api/v1/conversations/{id}", protect(rt.handleDeleteConversation))
	mux.Handle("POST /api/v1/conversations/{id}/messages", protect(rt.handleSendMessage))
	mux.Handle("POST /api/v1/conversations/{id}/continue-acp", protect(rt.handleContinueInACP))
	mux.Handle("POST /api/v1/conversations/{id}/cancel", protect(rt.handleCancelConversation))
	mux.Handle("GET /api/v1/conversations/{id}/artifacts", protect(rt.handleListArtifacts))
	mux.Handle("GET /api/v1/conversations/{id}/artifacts/{path...}", protect(rt.handleGetArtifact))

	mux.Handle("GET /api/v1/approvals", protect(rt.handleListApprovals))
	mux.Handle("POST /api/v1/approvals/{id}", protect(rt.handleResolveApproval))

	mux.Handle("GET /api/v1/push/vapid-public-key", protect(rt.handleGetVAPIDKey))
	mux.Handle("POST /api/v1/push/subscribe", protect(rt.handlePushSubscribe))
	mux.Handle("POST /api/v1/push/test", protect(rt.handlePushTest))

	// --- Embedded Mobile PWA (View layer) ---
	mux.Handle("GET /", web.Handler())

	// Reject any /internal/* path on the Tailnet-facing router with 404 across all methods
	// so the PWA SPA fallback or ServeMux 405 never exposes or leaks /internal/* routes (SEC-06).
	blockInternal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleaned := path.Clean("/" + r.URL.Path)
		if cleaned == "/internal" || strings.HasPrefix(cleaned, "/internal/") {
			writeSafeError(w, http.StatusNotFound, "not_found", "resource not found")
			return
		}
		mux.ServeHTTP(w, r)
	})

	// Outer middleware: Host allowlist -> Security headers -> Gzip compression -> /internal guard
	rt.handler = HostAllowlist(rt.cfg, SecurityHeaders(GzipMiddleware(blockInternal)))
}

func (rt *Router) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": service.Version,
	})
}

func (rt *Router) handlePairExchange(w http.ResponseWriter, r *http.Request) {
	// Pre-limiter security checks (H-02 / SEC-17): block cross-site DoS BEFORE burning failures/rate budget!
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		writeSafeError(w, http.StatusUnsupportedMediaType, "invalid_content_type", "Content-Type must be application/json")
		return
	}
	if err := ValidateBrowserOrigin(r, rt.cfg, false); err != nil {
		writeSafeError(w, http.StatusForbidden, "origin_rejected", "cross-origin pairing request rejected")
		return
	}
	tsUser := strings.TrimSpace(r.Header.Get(TailscaleUserHeader))
	if reqUser := strings.TrimSpace(rt.cfg.Settings().RequireTailscaleUser); reqUser != "" {
		if !strings.EqualFold(reqUser, tsUser) {
			writeSafeError(w, http.StatusForbidden, "tailscale_user_mismatch", "tailscale user not authorized")
			return
		}
	}

	// Per-peer rate limit using rightmost X-Forwarded-For IP (C-01 / SEC-16).
	if !rt.pairRateLimiter.Allow(PeerRateKey(r)) {
		writeSafeError(w, http.StatusTooManyRequests, "rate_limited", "too many pairing attempts")
		return
	}

	var body struct {
		Code        string `json:"code"`
		DeviceName  string `json:"deviceName"`
		Platform    string `json:"platform"`
		ClientNonce string `json:"clientNonce"`
		WantBearer  bool   `json:"wantBearer"`
	}
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeDecodeError(w, err)
		return
	}

	res, err := rt.authSvc.ExchangePairingCode(service.PairExchangeInput{
		Code:          body.Code,
		DeviceName:    body.DeviceName,
		Platform:      body.Platform,
		ClientNonce:   body.ClientNonce,
		TailscaleUser: tsUser,
		CanonicalHost: normalizeHost(r.Host),
		WantBearer:    body.WantBearer,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	hostName, _ := os.Hostname()
	respPayload := map[string]any{
		"status":      res.Status,
		"challengeId": res.ChallengeID,
		"device":      res.Device,
		"sas":         res.SAS,
		"hostName":    hostName,
		"version":     service.Version,
	}

	if res.Device.AuthMode == model.AuthModeCookie {
		setSessionCookie(w, r, rt.cfg, res.SessionTok, int(service.SessionAbsoluteTTL.Seconds()))
		respPayload["csrfToken"] = res.CSRFToken
	} else {
		// Bearer token ONLY returned when laptop operator explicitly created with allowBearer=true
		// and client platform != "pwa".
		respPayload["bearerToken"] = res.SessionTok
	}
	writeJSON(w, http.StatusOK, respPayload)
}

func (rt *Router) handleGetSession(w http.ResponseWriter, r *http.Request) {
	ac, _ := AuthFromContext(r.Context())
	if ac.AuthMode == model.AuthModeCookie {
		if err := ValidateBrowserOrigin(r, rt.cfg, false); err != nil {
			writeSafeError(w, http.StatusForbidden, "origin_rejected", "cross-origin session read rejected")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device":    ac.Device,
		"authMode":  ac.AuthMode,
		"csrfToken": ac.CSRFToken,
		"bootEpoch": rt.hub.BootEpoch(),
	})
}

func (rt *Router) handleLogout(w http.ResponseWriter, r *http.Request) {
	ac, _ := AuthFromContext(r.Context())
	_ = rt.authSvc.RevokeDevice(ac.Device.ID)
	clearSessionCookies(w, r, rt.cfg)
	writeJSON(w, http.StatusOK, map[string]any{"loggedOut": true})
}

func (rt *Router) handleWS(w http.ResponseWriter, r *http.Request) {
	ac, _ := AuthFromContext(r.Context())
	var afterSeq uint64
	if raw := r.URL.Query().Get("afterSeq"); raw != "" {
		afterSeq, _ = strconv.ParseUint(raw, 10, 64)
	}
	clientEpoch := r.URL.Query().Get("epoch")
	rt.hub.ServeWS(w, r, ac, clientEpoch, afterSeq)
}

func (rt *Router) handleHostInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, rt.hostSvc.Status(r.Context()))
}

func (rt *Router) handleUpdateMobileSettings(w http.ResponseWriter, r *http.Request) {
	var patch service.MobileSettingsPatch
	// SEC-11: DisallowUnknownFields strictly rejects host-local fields from mobile API!
	if err := decodeStrictJSON(w, r, &patch, true); err != nil {
		writeDecodeError(w, err)
		return
	}
	res, err := rt.hostSvc.UpdateMobileSettings(patch)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (rt *Router) handleListDevices(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"devices": rt.authSvc.ListDevices()})
}

func (rt *Router) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := rt.authSvc.RevokeDevice(id); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (rt *Router) handleListProjects(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"projects": rt.convSvc.ListProjects()})
}

func (rt *Router) handleListSkills(w http.ResponseWriter, r *http.Request) {
	projectID := r.URL.Query().Get("projectId")
	writeJSON(w, http.StatusOK, map[string]any{"skills": rt.convSvc.ListSkills(projectID)})
}

func (rt *Router) handleListConversations(w http.ResponseWriter, r *http.Request) {
	includeArchived := r.URL.Query().Get("includeArchived") == "true"
	sourceFilter := r.URL.Query().Get("source")
	writeJSON(w, http.StatusOK, rt.convSvc.List(r.Context(), includeArchived, sourceFilter))
}

func (rt *Router) handleCreateConversation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Engine    string   `json:"engine"`
		Title     string   `json:"title"`
		Prompt    string   `json:"prompt"`
		ProjectID string   `json:"projectId"`
		Cwd       string   `json:"cwd"`
		Model     string   `json:"model"`
		Thinking  string   `json:"thinking"`
		Mode      string   `json:"mode"`
		Tags      []string `json:"tags"`
	}
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeDecodeError(w, err)
		return
	}
	conv, err := rt.convSvc.Create(r.Context(), service.CreateConversationInput{
		Engine:    body.Engine,
		Title:     body.Title,
		Prompt:    body.Prompt,
		ProjectID: body.ProjectID,
		Cwd:       body.Cwd,
		Model:     body.Model,
		Thinking:  body.Thinking,
		Mode:      body.Mode,
		Tags:      body.Tags,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"conversation": conv})
}

func (rt *Router) handleGetConversation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	afterStep := -1
	if raw := r.URL.Query().Get("afterStep"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			afterStep = parsed
		}
	}
	beforeStep := -1
	if raw := r.URL.Query().Get("beforeStep"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			beforeStep = parsed
		}
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			limit = parsed
		}
	}
	detail, err := rt.convSvc.GetPage(r.Context(), id, afterStep, beforeStep, limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (rt *Router) handleGetFullStep(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	idx, err := strconv.Atoi(r.PathValue("stepIdx"))
	if err != nil {
		writeSafeError(w, http.StatusBadRequest, "invalid_step_index", "invalid step index")
		return
	}
	step, err := rt.convSvc.GetFullStep(id, idx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"step": step})
}

func (rt *Router) handleUpdateConversation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var patch service.UpdateConversationInput
	if err := decodeStrictJSON(w, r, &patch, false); err != nil {
		writeDecodeError(w, err)
		return
	}
	conv, err := rt.convSvc.Update(r.Context(), id, patch)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"conversation": conv})
}

func (rt *Router) handleDeleteConversation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := rt.convSvc.Delete(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (rt *Router) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Text string `json:"text"`
	}
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := rt.convSvc.SendMessage(r.Context(), id, body.Text); err != nil {
		if errors.Is(err, model.ErrNotFound) {
			writeSafeError(w, http.StatusNotImplemented, "app_reply_unsupported", "Direct reply to Antigravity App threads is not yet exposed; use /continue-acp.")
			return
		}
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "streaming"})
}

func (rt *Router) handleContinueInACP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Cwd      string `json:"cwd"`
		Model    string `json:"model"`
		Thinking string `json:"thinking"`
		Mode     string `json:"mode"`
		Prompt   string `json:"prompt"`
	}
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeDecodeError(w, err)
		return
	}
	conv, err := rt.convSvc.ContinueInACP(r.Context(), id, body.Cwd, body.Model, body.Thinking, body.Mode, body.Prompt)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"conversation": conv})
}

func (rt *Router) handleCancelConversation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := rt.convSvc.Cancel(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "cancelling"})
}

func (rt *Router) handleListArtifacts(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	list, err := rt.convSvc.ListArtifacts(id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"artifacts": list})
}

func (rt *Router) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	relPath := r.PathValue("path")
	art, err := rt.convSvc.ReadArtifact(id, relPath)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	// T-06 / SEC-08: strict sandbox CSP + nosniff + attachment for non-allowlisted types (kills Stored XSS).
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Type", art.ContentType)
	if !art.SafeInline {
		safeName := strings.ReplaceAll(art.DownloadName, `"`, "_")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(art.Bytes)
}

func (rt *Router) handleListApprovals(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"approvals": rt.apprSvc.List()})
}

func (rt *Router) handleResolveApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var dec model.ApprovalDecision
	if err := decodeStrictJSON(w, r, &dec, false); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := rt.apprSvc.Resolve(id, dec); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resolved": id, "decision": dec.Decision})
}

func (rt *Router) handleGetVAPIDKey(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": rt.notifSvc.VAPIDPublicKey()})
}

func (rt *Router) handlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	ac, _ := AuthFromContext(r.Context())
	var sub model.PushSubscription
	if err := decodeStrictJSON(w, r, &sub, false); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := rt.notifSvc.Subscribe(ac.Device.ID, sub); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscribed": true})
}

func (rt *Router) handlePushTest(w http.ResponseWriter, _ *http.Request) {
	rt.notifSvc.Send(context.Background(), model.Notification{
		Title:    "Antigravity Pocket",
		Body:     "Push notifications are connected and working.",
		Category: "info",
		Priority: "default",
	})
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

// --- Safe Decoding & Error Mapping (never leaks filesystem paths or raw upstream bodies) ---

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, disallowUnknown bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	return dec.Decode(dst)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeSafeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds 1 MiB limit")
		return
	}
	writeSafeError(w, http.StatusBadRequest, "invalid_json", "invalid or unsupported JSON payload")
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, model.ErrUnauthorized), errors.Is(err, model.ErrInvalidPairingCode):
		writeSafeError(w, http.StatusUnauthorized, "unauthorized", "authentication failed")
	case errors.Is(err, model.ErrPendingConfirmation):
		writeSafeError(w, http.StatusUnauthorized, "pending_confirmation", "pairing awaits laptop confirmation")
	case errors.Is(err, model.ErrForbidden):
		writeSafeError(w, http.StatusForbidden, "forbidden", "operation not permitted by host policy")
	case errors.Is(err, model.ErrInvalidPath), errors.Is(err, model.ErrUnsafeURL), errors.Is(err, model.ErrBadRequest):
		writeSafeError(w, http.StatusBadRequest, "bad_request", "invalid request parameter")
	case errors.Is(err, model.ErrNotFound):
		writeSafeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, model.ErrConflict):
		writeSafeError(w, http.StatusConflict, "conflict", "resource state conflict")
	case errors.Is(err, model.ErrPayloadTooLarge):
		writeSafeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "resource exceeds size limit")
	case errors.Is(err, model.ErrRateLimited):
		writeSafeError(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
	case errors.Is(err, model.ErrTooManyProcesses), errors.Is(err, model.ErrTooManyClients), errors.Is(err, model.ErrServiceUnavailable):
		writeSafeError(w, http.StatusServiceUnavailable, "service_unavailable", "service temporarily unavailable")
	default:
		writeSafeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSafeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"code": code, "error": msg})
}
