package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

const (
	PairingTTL              = 5 * time.Minute
	PendingConfirmTTL       = 3 * time.Minute
	SessionAbsoluteTTL      = 30 * 24 * time.Hour
	SessionIdleTTL          = 7 * 24 * time.Hour
	MaxFailedPairAttempts   = 5
	lastSeenPersistInterval = 5 * time.Minute
)

type deviceRecord struct {
	dev      model.Device
	lastSeen atomic.Int64 // UnixNano, lock-free reads/writes
}

type pendingPairRecord struct {
	challengeID   string
	codeNorm      string
	serverNonce   string
	allowBearer   bool
	autoApprove   bool
	expiresAt     time.Time
	state         string // "waiting_scan", "pending_confirm", "approved", "denied", "expired"
	device        *model.Device
	sas           string
	confirmExpire time.Time
}

// AuthService manages two-phase pairing, SAS confirmation, session/CSRF tokens,
// device persistence, and instant cascading revocation.
type AuthService struct {
	cfg        *store.ConfigStore
	devicesDir string
	terminator model.SessionTerminator
	pushClean  model.PushCleaner
	notifier   model.Notifier

	mu           sync.RWMutex
	byID         map[string]*deviceRecord
	byTokenHash  map[string]*deviceRecord
	challenges   map[string]*pendingPairRecord // challengeID -> record
	codeToChall  map[string]string             // normalizedCode -> challengeID
	pendingByTok map[string]*pendingPairRecord // tokenHash -> pending record
	failedTries  int
	lastFlush    time.Time
}

func NewAuthService(
	cfg *store.ConfigStore,
	terminator model.SessionTerminator,
	pushClean model.PushCleaner,
	notifier model.Notifier,
) (*AuthService, error) {
	a := &AuthService{
		cfg:          cfg,
		devicesDir:   cfg.DevicesPath(),
		terminator:   terminator,
		pushClean:    pushClean,
		notifier:     notifier,
		byID:         make(map[string]*deviceRecord),
		byTokenHash:  make(map[string]*deviceRecord),
		challenges:   make(map[string]*pendingPairRecord),
		codeToChall:  make(map[string]string),
		pendingByTok: make(map[string]*pendingPairRecord),
		lastFlush:    time.Now().UTC(),
	}
	if err := a.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return a, nil
}

func (a *AuthService) SetTerminator(t model.SessionTerminator) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.terminator = t
}

// CreatePairingChallenge mints an 80-bit single-use challenge valid for 5 minutes.
// Only the laptop operator decides whether allowBearer or autoApprove is enabled.
func (a *AuthService) CreatePairingChallenge(allowBearer, autoApprove bool) (model.PairingChallenge, error) {
	rawCode := make([]byte, 10) // 80 bits entropy -> 16 base32 chars
	nonce := make([]byte, 16)
	idBytes := make([]byte, 8)
	if _, err := rand.Read(rawCode); err != nil {
		return model.PairingChallenge{}, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return model.PairingChallenge{}, err
	}
	if _, err := rand.Read(idBytes); err != nil {
		return model.PairingChallenge{}, err
	}

	encoded := strings.TrimRight(base32.StdEncoding.EncodeToString(rawCode), "=")
	code := formatCode(encoded)
	norm := model.NormalizeCode(code)
	chID := "chl_" + hex.EncodeToString(idBytes)
	serverNonce := hex.EncodeToString(nonce)
	expiresAt := time.Now().UTC().Add(PairingTTL)

	rec := &pendingPairRecord{
		challengeID: chID,
		codeNorm:    norm,
		serverNonce: serverNonce,
		allowBearer: allowBearer,
		autoApprove: autoApprove,
		expiresAt:   expiresAt,
		state:       "waiting_scan",
	}

	a.mu.Lock()
	a.pruneLocked(time.Now().UTC())
	a.failedTries = 0
	a.challenges[chID] = rec
	a.codeToChall[norm] = chID
	a.mu.Unlock()

	log.Printf("audit: pair_challenge_created id=%s allow_bearer=%v auto_approve=%v", chID, allowBearer, autoApprove)
	return model.PairingChallenge{
		ChallengeID: chID,
		Code:        code,
		ServerNonce: serverNonce,
		AllowBearer: allowBearer,
		AutoApprove: autoApprove,
		ExpiresAt:   expiresAt,
	}, nil
}

type PairExchangeInput struct {
	Code          string
	DeviceName    string
	Platform      string
	ClientNonce   string
	TailscaleUser string
	CanonicalHost string
	WantBearer    bool
}

type PairExchangeResult struct {
	Status      string // "pending_confirm" or "approved"
	ChallengeID string
	Device      model.PublicDevice
	SessionTok  string // caller puts into HttpOnly cookie (or bearer ONLY when AuthMode==bearer)
	CSRFToken   string
	SAS         string
}

// ExchangePairingCode validates and consumes a pairing code. Unless autoApprove was
// explicitly set on the local admin challenge, the device enters "pending_confirm"
// and its cookie returns 401 until confirmed on the laptop TTY via ConfirmPairing.
func (a *AuthService) ExchangePairingCode(in PairExchangeInput) (PairExchangeResult, error) {
	norm := model.NormalizeCode(in.Code)
	now := time.Now().UTC()

	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(now)

	chID, ok := a.codeToChall[norm]
	var rec *pendingPairRecord
	if ok {
		rec = a.challenges[chID]
	}
	if !ok || rec == nil || rec.state != "waiting_scan" || now.After(rec.expiresAt) {
		a.failedTries++
		if a.failedTries >= MaxFailedPairAttempts {
			// Global circuit breaker (T-04): burn all waiting challenges on brute-force burst.
			for id, c := range a.challenges {
				if c.state == "waiting_scan" {
					c.state = "expired"
					delete(a.codeToChall, c.codeNorm)
					delete(a.challenges, id)
				}
			}
			log.Printf("audit: pair_circuit_breaker_tripped failed_attempts=%d", a.failedTries)
			a.failedTries = 0
			return PairExchangeResult{}, model.ErrRateLimited
		}
		return PairExchangeResult{}, model.ErrInvalidPairingCode
	}

	// Single-use: consume the pairing code immediately.
	delete(a.codeToChall, norm)
	a.failedTries = 0

	platform := strings.ToLower(strings.TrimSpace(in.Platform))
	if platform == "" {
		platform = "pwa"
	}
	deviceName := strings.TrimSpace(model.SanitizeDisplayString(in.DeviceName))
	if deviceName == "" {
		deviceName = "Mobile Browser"
	}
	if len(deviceName) > 64 {
		deviceName = deviceName[:64]
	}

	// Host decides whether Bearer auth may be minted; never for platform=="pwa".
	authMode := model.AuthModeCookie
	if in.WantBearer && rec.allowBearer && platform != "pwa" {
		authMode = model.AuthModeBearer
	}

	idBytes := make([]byte, 8)
	tokBytes := make([]byte, 32)
	if _, err := rand.Read(idBytes); err != nil {
		return PairExchangeResult{}, err
	}
	if _, err := rand.Read(tokBytes); err != nil {
		return PairExchangeResult{}, err
	}

	devID := "dev_" + hex.EncodeToString(idBytes)
	plainTok := "agp_" + hex.EncodeToString(tokBytes)
	tokHash := hashToken(plainTok)

	clientNonce := strings.TrimSpace(in.ClientNonce)
	if clientNonce == "" {
		clientNonce = devID
	}
	sas := model.ComputeSAS(norm, rec.serverNonce, clientNonce, in.CanonicalHost)

	dev := model.Device{
		ID:            devID,
		Name:          deviceName,
		Platform:      platform,
		AuthMode:      authMode,
		TokenHash:     tokHash,
		TailscaleUser: strings.TrimSpace(in.TailscaleUser),
		CreatedAt:     now,
		LastSeenAt:    now,
		ExpiresAt:     now.Add(SessionAbsoluteTTL),
	}

	csrfTok := a.DeriveCSRFToken(tokHash)

	if rec.autoApprove {
		rec.state = "approved"
		rec.device = &dev
		rec.sas = sas
		if err := a.activateDeviceLocked(dev); err != nil {
			return PairExchangeResult{}, err
		}
		a.notifyNewDeviceLocked(dev)
		return PairExchangeResult{
			Status:      "approved",
			ChallengeID: rec.challengeID,
			Device:      toPublicDevice(dev),
			SessionTok:  plainTok,
			CSRFToken:   csrfTok,
			SAS:         sas,
		}, nil
	}

	rec.state = "pending_confirm"
	rec.device = &dev
	rec.sas = sas
	rec.confirmExpire = now.Add(PendingConfirmTTL)
	a.pendingByTok[tokHash] = rec

	log.Printf("audit: pair_pending_confirmation challenge=%s device=%s sas=%s", rec.challengeID, devID, sas)
	return PairExchangeResult{
		Status:      "pending_confirm",
		ChallengeID: rec.challengeID,
		Device:      toPublicDevice(dev),
		SessionTok:  plainTok,
		CSRFToken:   csrfTok,
		SAS:         sas,
	}, nil
}

// GetPairStatus lets `pocketd pair` (over the admin socket) inspect pending confirmation details.
func (a *AuthService) GetPairStatus(challengeID string) (model.PairStatus, error) {
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(now)

	rec, ok := a.challenges[challengeID]
	if !ok {
		return model.PairStatus{}, model.ErrNotFound
	}
	st := model.PairStatus{
		ChallengeID: rec.challengeID,
		State:       rec.state,
		SAS:         rec.sas,
		ExpiresAt:   rec.expiresAt,
	}
	if rec.device != nil {
		st.DeviceID = rec.device.ID
		st.DeviceName = rec.device.Name
		st.Platform = rec.device.Platform
		st.TailscaleUser = rec.device.TailscaleUser
	}
	return st, nil
}

// ConfirmPairing completes or denies phase 2 of pairing from the laptop operator's TTY.
func (a *AuthService) ConfirmPairing(challengeID string, approve bool) (model.PairStatus, error) {
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(now)

	rec, ok := a.challenges[challengeID]
	if !ok {
		return model.PairStatus{}, model.ErrNotFound
	}
	if rec.state != "pending_confirm" || rec.device == nil {
		return model.PairStatus{}, model.ErrConflict
	}
	delete(a.pendingByTok, rec.device.TokenHash)

	if !approve {
		rec.state = "denied"
		log.Printf("audit: pair_denied challenge=%s device=%s", challengeID, rec.device.ID)
		return model.PairStatus{
			ChallengeID: rec.challengeID,
			State:       rec.state,
			DeviceID:    rec.device.ID,
			DeviceName:  rec.device.Name,
			SAS:         rec.sas,
		}, nil
	}

	if err := a.activateDeviceLocked(*rec.device); err != nil {
		return model.PairStatus{}, err
	}
	rec.state = "approved"
	a.notifyNewDeviceLocked(*rec.device)
	log.Printf("audit: pair_approved challenge=%s device=%s name=%q", challengeID, rec.device.ID, rec.device.Name)

	return model.PairStatus{
		ChallengeID:   rec.challengeID,
		State:         rec.state,
		DeviceID:      rec.device.ID,
		DeviceName:    rec.device.Name,
		Platform:      rec.device.Platform,
		TailscaleUser: rec.device.TailscaleUser,
		SAS:           rec.sas,
		ExpiresAt:     rec.device.ExpiresAt,
	}, nil
}

// Authenticate validates a credential strictly against its expected AuthMode (cookie vs bearer),
// checks server-side absolute & idle expiry, checks Tailscale login binding, and updates LastSeenAt lock-free.
func (a *AuthService) Authenticate(token string, expectedMode model.AuthMode, tsUser string) (model.PublicDevice, string, error) {
	if token == "" {
		return model.PublicDevice{}, "", model.ErrUnauthorized
	}
	candidateHash := hashToken(token)
	now := time.Now().UTC()

	a.mu.RLock()
	rec, ok := a.byTokenHash[candidateHash]
	if !ok {
		_, isPending := a.pendingByTok[candidateHash]
		a.mu.RUnlock()
		if isPending {
			return model.PublicDevice{}, "", model.ErrPendingConfirmation
		}
		return model.PublicDevice{}, "", model.ErrUnauthorized
	}
	if subtle.ConstantTimeCompare([]byte(rec.dev.TokenHash), []byte(candidateHash)) != 1 {
		a.mu.RUnlock()
		return model.PublicDevice{}, "", model.ErrUnauthorized
	}
	if rec.dev.AuthMode != expectedMode {
		a.mu.RUnlock()
		return model.PublicDevice{}, "", model.ErrUnauthorized
	}
	// Fail-closed Tailscale user binding: if device was bound to a Tailscale user, header MUST match.
	tsUser = strings.TrimSpace(tsUser)
	if reqUser := strings.TrimSpace(a.cfg.Settings().RequireTailscaleUser); reqUser != "" {
		if !strings.EqualFold(reqUser, tsUser) {
			a.mu.RUnlock()
			return model.PublicDevice{}, "", model.ErrForbidden
		}
	}
	if rec.dev.TailscaleUser != "" && !strings.EqualFold(rec.dev.TailscaleUser, tsUser) {
		a.mu.RUnlock()
		return model.PublicDevice{}, "", model.ErrForbidden
	}

	// Enforce server-side absolute & idle expiry.
	if !rec.dev.ExpiresAt.IsZero() && now.After(rec.dev.ExpiresAt) {
		a.mu.RUnlock()
		return model.PublicDevice{}, "", model.ErrUnauthorized
	}
	lastSeen := time.Unix(0, rec.lastSeen.Load())
	if !lastSeen.IsZero() && now.Sub(lastSeen) > SessionIdleTTL {
		a.mu.RUnlock()
		return model.PublicDevice{}, "", model.ErrUnauthorized
	}

	rec.lastSeen.Store(now.UnixNano())
	devCopy := rec.dev
	devCopy.LastSeenAt = now
	needFlush := now.Sub(a.lastFlush) > lastSeenPersistInterval
	a.mu.RUnlock()

	if needFlush {
		go a.flushLastSeen()
	}

	return toPublicDevice(devCopy), a.DeriveCSRFToken(candidateHash), nil
}

// VerifyCSRF checks a submitted X-Pocket-CSRF token in constant time.
func (a *AuthService) VerifyCSRF(expected, provided string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

// DeriveCSRFToken computes a restart-stable per-session CSRF token derived from secrets.json CSRFKey.
func (a *AuthService) DeriveCSRFToken(tokenHash string) string {
	key := a.cfg.Secrets().CSRFKey
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = fmt.Fprintf(mac, "csrf-v2:%s", tokenHash)
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *AuthService) ListDevices() []model.PublicDevice {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]model.PublicDevice, 0, len(a.byID))
	for _, r := range a.byID {
		d := r.dev
		if ts := r.lastSeen.Load(); ts > 0 {
			d.LastSeenAt = time.Unix(0, ts).UTC()
		}
		out = append(out, toPublicDevice(d))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (a *AuthService) HasDevices() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.byID) > 0
}

func (a *AuthService) IsDeviceValid(deviceID, tsUser string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	r, ok := a.byID[deviceID]
	if !ok {
		return false
	}
	now := time.Now().UTC()
	if !r.dev.ExpiresAt.IsZero() && now.After(r.dev.ExpiresAt) {
		return false
	}
	lastSeen := time.Unix(0, r.lastSeen.Load())
	if !lastSeen.IsZero() && now.Sub(lastSeen) > SessionIdleTTL {
		return false
	}
	tsUser = strings.TrimSpace(tsUser)
	if reqUser := strings.TrimSpace(a.cfg.Settings().RequireTailscaleUser); reqUser != "" {
		if !strings.EqualFold(reqUser, tsUser) {
			return false
		}
	}
	if r.dev.TailscaleUser != "" && !strings.EqualFold(r.dev.TailscaleUser, tsUser) {
		return false
	}
	return true
}

// RevokeDevice removes a device from memory & disk and cascades to disconnect live WebSockets
// and remove all its Web Push subscriptions.
func (a *AuthService) RevokeDevice(id string) error {
	a.mu.Lock()
	rec, ok := a.byID[id]
	if !ok {
		a.mu.Unlock()
		return model.ErrNotFound
	}
	delete(a.byID, id)
	delete(a.byTokenHash, rec.dev.TokenHash)
	err := a.saveLocked()
	term := a.terminator
	push := a.pushClean
	a.mu.Unlock()

	if term != nil {
		term.DisconnectDevice(id)
	}
	if push != nil {
		_ = push.UnsubscribeDevice(id)
	}
	log.Printf("audit: device_revoked id=%s", id)
	return err
}

func (a *AuthService) activateDeviceLocked(dev model.Device) error {
	r := &deviceRecord{dev: dev}
	r.lastSeen.Store(dev.LastSeenAt.UnixNano())
	a.byID[dev.ID] = r
	a.byTokenHash[dev.TokenHash] = r
	if err := a.saveLocked(); err != nil {
		delete(a.byID, dev.ID)
		delete(a.byTokenHash, dev.TokenHash)
		return err
	}
	return nil
}

func (a *AuthService) notifyNewDeviceLocked(dev model.Device) {
	if a.notifier == nil || len(a.byID) <= 1 {
		return
	}
	a.notifier.Send(context.Background(), model.Notification{
		Title:    "New Device Paired",
		Body:     fmt.Sprintf("%s (%s) was authorized on your laptop.", dev.Name, dev.Platform),
		Category: "security",
		Priority: "high",
	})
}

func (a *AuthService) pruneLocked(now time.Time) {
	for id, c := range a.challenges {
		if c.state == "waiting_scan" && now.After(c.expiresAt) {
			c.state = "expired"
			delete(a.codeToChall, c.codeNorm)
			delete(a.challenges, id)
		} else if c.state == "pending_confirm" && now.After(c.confirmExpire) {
			c.state = "expired"
			if c.device != nil {
				delete(a.pendingByTok, c.device.TokenHash)
			}
			delete(a.challenges, id)
		} else if (c.state == "approved" || c.state == "denied" || c.state == "expired") && now.After(c.expiresAt.Add(10*time.Minute)) {
			delete(a.challenges, id)
		}
	}
}

func (a *AuthService) flushLastSeen() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.lastFlush) < lastSeenPersistInterval {
		return
	}
	a.lastFlush = time.Now().UTC()
	_ = a.saveLocked()
}

func (a *AuthService) load() error {
	data, err := os.ReadFile(a.devicesDir)
	if err != nil {
		return err
	}
	var list []model.Device
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, d := range list {
		if d.ID == "" || d.TokenHash == "" {
			continue
		}
		if d.AuthMode == "" {
			d.AuthMode = model.AuthModeCookie
		}
		if d.ExpiresAt.IsZero() {
			d.ExpiresAt = d.CreatedAt.Add(SessionAbsoluteTTL)
		}
		r := &deviceRecord{dev: d}
		r.lastSeen.Store(d.LastSeenAt.UnixNano())
		a.byID[d.ID] = r
		a.byTokenHash[d.TokenHash] = r
	}
	return nil
}

func (a *AuthService) saveLocked() error {
	list := make([]model.Device, 0, len(a.byID))
	for _, r := range a.byID {
		d := r.dev
		if ts := r.lastSeen.Load(); ts > 0 {
			d.LastSeenAt = time.Unix(0, ts).UTC()
		}
		list = append(list, d)
	}
	return store.WriteJSONAtomic(a.devicesDir, list)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func formatCode(raw string) string {
	var parts []string
	for i := 0; i < len(raw); i += 4 {
		end := i + 4
		if end > len(raw) {
			end = len(raw)
		}
		parts = append(parts, raw[i:end])
	}
	return strings.Join(parts, "-")
}

func toPublicDevice(d model.Device) model.PublicDevice {
	return model.PublicDevice{
		ID:            d.ID,
		Name:          d.Name,
		Platform:      d.Platform,
		AuthMode:      d.AuthMode,
		TailscaleUser: d.TailscaleUser,
		CreatedAt:     d.CreatedAt,
		LastSeenAt:    d.LastSeenAt,
		ExpiresAt:     d.ExpiresAt,
	}
}
