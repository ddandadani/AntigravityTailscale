package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	webpush "github.com/SherClockHolmes/webpush-go"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

const (
	MaxPushSubsPerDevice = 4
	MaxPushSubsTotal     = 32
	notifyWorkerCount    = 4
	notifyQueueCap       = 64
)

// NotificationService delivers SSRF-hardened VAPID Web Push and optional host-local ntfy alerts
// using a bounded background worker pool.
type NotificationService struct {
	cfg        *store.ConfigStore
	subsPath   string
	httpClient *http.Client

	// allowUnsafeTestClient allows hermetic unit tests to target httptest.Server on loopback.
	skipEndpointCheck bool

	mu   sync.RWMutex
	subs map[string]model.PushSubscription

	queue  chan model.Notification
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewNotificationService(cfg *store.ConfigStore) (*NotificationService, error) {
	ctx, cancel := context.WithCancel(context.Background())
	n := &NotificationService{
		cfg:        cfg,
		subsPath:   cfg.PushSubsPath(),
		httpClient: NewSSRFSafeHTTPClient(10 * time.Second),
		subs:       make(map[string]model.PushSubscription),
		queue:      make(chan model.Notification, notifyQueueCap),
		ctx:        ctx,
		cancel:     cancel,
	}
	if err := n.ensureVAPIDKeys(); err != nil {
		cancel()
		return nil, err
	}
	if err := n.loadSubs(); err != nil && !errors.Is(err, os.ErrNotExist) {
		cancel()
		return nil, err
	}
	for i := 0; i < notifyWorkerCount; i++ {
		n.wg.Add(1)
		go n.worker()
	}
	return n, nil
}

// SetTestHTTPClient swaps the HTTP client for hermetic unit tests only.
func (n *NotificationService) SetTestHTTPClient(c *http.Client, skipValidation bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c != nil {
		n.httpClient = c
	}
	n.skipEndpointCheck = skipValidation
}

func (n *NotificationService) Shutdown() {
	n.cancel()
	n.wg.Wait()
}

func (n *NotificationService) ensureVAPIDKeys() error {
	pub := n.cfg.Settings().VAPIDPublicKey
	priv := n.cfg.Secrets().VAPIDPrivateKey
	if pub != "" && priv != "" {
		return nil
	}
	newPriv, newPub, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		return err
	}
	if err := n.cfg.UpdateSecrets(func(sec *model.HostSecrets) {
		if sec.VAPIDPrivateKey == "" {
			sec.VAPIDPrivateKey = newPriv
		}
	}); err != nil {
		return err
	}
	return n.cfg.UpdateSettings(func(st *model.HostSettings) {
		if st.VAPIDPublicKey == "" {
			st.VAPIDPublicKey = newPub
		}
		if st.VAPIDSubject == "" {
			st.VAPIDSubject = "mailto:pocket@antigravity.local"
		}
	})
}

func (n *NotificationService) VAPIDPublicKey() string {
	return n.cfg.Settings().VAPIDPublicKey
}

func (n *NotificationService) Subscribe(deviceID string, sub model.PushSubscription) error {
	if strings.TrimSpace(deviceID) == "" {
		return model.ErrUnauthorized
	}
	n.mu.RLock()
	skipCheck := n.skipEndpointCheck
	n.mu.RUnlock()

	if !skipCheck {
		if err := ValidateWebPushEndpoint(sub.Endpoint); err != nil {
			return err
		}
	}
	if strings.TrimSpace(sub.Keys.P256dh) == "" || strings.TrimSpace(sub.Keys.Auth) == "" {
		return fmt.Errorf("%w: push keys are required", model.ErrBadRequest)
	}
	if len(sub.Keys.P256dh) > 256 || len(sub.Keys.Auth) > 128 {
		return fmt.Errorf("%w: invalid push key length", model.ErrBadRequest)
	}

	sub.DeviceID = deviceID

	n.mu.Lock()
	defer n.mu.Unlock()
	if _, exists := n.subs[sub.Endpoint]; !exists {
		if len(n.subs) >= MaxPushSubsTotal {
			return fmt.Errorf("%w: global push subscription cap reached", model.ErrRateLimited)
		}
		perDev := 0
		for _, existing := range n.subs {
			if existing.DeviceID == deviceID {
				perDev++
			}
		}
		if perDev >= MaxPushSubsPerDevice {
			return fmt.Errorf("%w: per-device push subscription limit reached", model.ErrRateLimited)
		}
	}
	n.subs[sub.Endpoint] = sub
	return n.saveSubsLocked()
}

func (n *NotificationService) Unsubscribe(endpoint string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.subs[endpoint]; !ok {
		return nil
	}
	delete(n.subs, endpoint)
	return n.saveSubsLocked()
}

// UnsubscribeDevice cascades device revocation/logout to remove all push endpoints for deviceID.
func (n *NotificationService) UnsubscribeDevice(deviceID string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	changed := false
	for ep, sub := range n.subs {
		if sub.DeviceID == deviceID {
			delete(n.subs, ep)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return n.saveSubsLocked()
}

func (n *NotificationService) SubscriptionCount(deviceID string) int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if deviceID == "" {
		return len(n.subs)
	}
	count := 0
	for _, s := range n.subs {
		if s.DeviceID == deviceID {
			count++
		}
	}
	return count
}

// Send enqueues a notification on the bounded worker pool without blocking callers.
func (n *NotificationService) Send(_ context.Context, note model.Notification) {
	if n.cfg.Settings().RedactNotificationBody {
		switch note.Category {
		case "approval":
			note.Body = "An Antigravity tool call requires your approval."
		case "done":
			note.Body = "An Antigravity conversation finished."
		case "error":
			note.Body = "An Antigravity conversation encountered an error."
		}
	}
	select {
	case n.queue <- note:
	default:
		// Drop rather than spawning unbounded goroutines under flood.
	}
}

func (n *NotificationService) worker() {
	defer n.wg.Done()
	for {
		select {
		case <-n.ctx.Done():
			return
		case note := <-n.queue:
			n.sendWebPush(n.ctx, note)
			n.sendNtfy(n.ctx, note)
		}
	}
}

func (n *NotificationService) sendWebPush(ctx context.Context, note model.Notification) {
	settings := n.cfg.Settings()
	secrets := n.cfg.Secrets()
	if settings.VAPIDPublicKey == "" || secrets.VAPIDPrivateKey == "" {
		return
	}

	n.mu.RLock()
	client := n.httpClient
	skipCheck := n.skipEndpointCheck
	subs := make([]model.PushSubscription, 0, len(n.subs))
	for _, sub := range n.subs {
		subs = append(subs, sub)
	}
	n.mu.RUnlock()

	if len(subs) == 0 {
		return
	}
	payload, err := json.Marshal(note)
	if err != nil {
		return
	}

	urgency := webpush.UrgencyNormal
	if note.Priority == "high" || note.Category == "approval" || note.Category == "security" {
		urgency = webpush.UrgencyHigh
	}

	for _, sub := range subs {
		if !skipCheck && ValidateWebPushEndpoint(sub.Endpoint) != nil {
			continue
		}
		wpSub := &webpush.Subscription{
			Endpoint: sub.Endpoint,
			Keys: webpush.Keys{
				P256dh: sub.Keys.P256dh,
				Auth:   sub.Keys.Auth,
			},
		}
		resp, err := webpush.SendNotificationWithContext(ctx, payload, wpSub, &webpush.Options{
			HTTPClient:      client, // SSRF-hardened client!
			Subscriber:      settings.VAPIDSubject,
			VAPIDPublicKey:  settings.VAPIDPublicKey,
			VAPIDPrivateKey: secrets.VAPIDPrivateKey,
			TTL:             120,
			Urgency:         urgency,
		})
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
			_ = n.Unsubscribe(sub.Endpoint)
		}
	}
}

func (n *NotificationService) sendNtfy(ctx context.Context, note model.Notification) {
	settings := n.cfg.Settings()
	secrets := n.cfg.Secrets()
	topicURL := strings.TrimSpace(settings.NtfyTopicURL)
	if topicURL == "" {
		return
	}

	n.mu.RLock()
	client := n.httpClient
	skipCheck := n.skipEndpointCheck
	n.mu.RUnlock()

	if !skipCheck {
		if err := ValidateOutboundHTTPSURL(topicURL, nil); err != nil {
			return
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, topicURL, bytes.NewBufferString(note.Body))
	if err != nil {
		return
	}
	safeTitle := sanitizeHeaderValue(note.Title)
	if safeTitle != "" {
		req.Header.Set("Title", safeTitle)
	}
	if note.Priority == "high" || note.Category == "approval" || note.Category == "security" {
		req.Header.Set("Priority", "urgent")
		req.Header.Set("Tags", "rotating_light,iphone")
	} else {
		req.Header.Set("Priority", "default")
		req.Header.Set("Tags", "sparkles")
	}
	if secrets.NtfyBearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+sanitizeHeaderValue(secrets.NtfyBearerToken))
	}

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(model.SanitizeDisplayString(s))
}

func (n *NotificationService) loadSubs() error {
	data, err := os.ReadFile(n.subsPath)
	if err != nil {
		return err
	}
	var list []model.PushSubscription
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, s := range list {
		if s.Endpoint != "" {
			n.subs[s.Endpoint] = s
		}
	}
	return nil
}

func (n *NotificationService) saveSubsLocked() error {
	list := make([]model.PushSubscription, 0, len(n.subs))
	for _, s := range n.subs {
		list = append(list, s)
	}
	return store.WriteJSONAtomic(n.subsPath, list)
}
