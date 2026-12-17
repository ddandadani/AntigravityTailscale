package controller

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/service"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

const (
	MaxWSClients       = 16
	MaxReplayEvents    = 128
	MaxReplayBytes     = 2 << 20 // 2 MiB
	MaxSingleEventSize = 256 << 10
)

type wsClient struct {
	deviceID string
	tsUser   string
	conn     *websocket.Conn
	send     chan []byte
	closed   bool
}

type bufferedEvent struct {
	seq uint64
	raw []byte
}

// Hub implements model.EventPublisher and model.SessionTerminator cleanly with
// boot epochs, bounded replay memory, race-free close handling, and instant device revocation.
type Hub struct {
	cfg       *store.ConfigStore
	authSvc   *service.AuthService
	bootEpoch string
	seq       atomic.Uint64

	mu          sync.RWMutex
	shuttingDn  bool
	clients     map[*wsClient]struct{}
	recent      []bufferedEvent
	recentBytes int
	wg          sync.WaitGroup
}

func NewHub(cfg *store.ConfigStore, authSvc *service.AuthService) *Hub {
	buf := make([]byte, 4)
	_, _ = rand.Read(buf)
	return &Hub{
		cfg:       cfg,
		authSvc:   authSvc,
		bootEpoch: hex.EncodeToString(buf),
		clients:   make(map[*wsClient]struct{}),
		recent:    make([]bufferedEvent, 0, MaxReplayEvents),
	}
}

func (h *Hub) BootEpoch() string { return h.bootEpoch }

func (h *Hub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

func (h *Hub) Broadcast(eventType string, payload any) {
	ev := model.StreamEvent{
		BootEpoch: h.bootEpoch,
		Seq:       h.seq.Add(1),
		Type:      eventType,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	if len(raw) > MaxSingleEventSize {
		// Prevent oversized payloads from bloating replay memory.
		ev.Payload = map[string]any{"truncated": true}
		raw, err = json.Marshal(ev)
		if err != nil {
			return
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shuttingDn {
		return
	}

	h.recent = append(h.recent, bufferedEvent{seq: ev.Seq, raw: raw})
	h.recentBytes += len(raw)
	for len(h.recent) > MaxReplayEvents || (h.recentBytes > MaxReplayBytes && len(h.recent) > 1) {
		h.recentBytes -= len(h.recent[0].raw)
		h.recent = h.recent[1:]
	}

	for c := range h.clients {
		if c.closed {
			continue
		}
		select {
		case c.send <- raw:
		default:
			c.closed = true
			close(c.send)
			delete(h.clients, c)
		}
	}
}

// DisconnectDevice immediately drops all active WebSocket connections for deviceID.
func (h *Hub) DisconnectDevice(deviceID string) {
	h.mu.Lock()
	var targets []*wsClient
	for c := range h.clients {
		if c.deviceID == deviceID {
			if !c.closed {
				c.closed = true
				close(c.send)
			}
			delete(h.clients, c)
			targets = append(targets, c)
		}
	}
	h.mu.Unlock()

	for _, c := range targets {
		_ = c.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "device revoked"),
			time.Now().Add(time.Second),
		)
		_ = c.conn.Close()
	}
}

// Shutdown sends CloseGoingAway to every connected WebSocket client and waits for pumps to exit.
func (h *Hub) Shutdown() {
	h.mu.Lock()
	h.shuttingDn = true
	targets := make([]*wsClient, 0, len(h.clients))
	for c := range h.clients {
		if !c.closed {
			c.closed = true
			close(c.send)
		}
		delete(h.clients, c)
		targets = append(targets, c)
	}
	h.mu.Unlock()

	for _, c := range targets {
		_ = c.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseGoingAway, "server shutting down"),
			time.Now().Add(time.Second),
		)
		_ = c.conn.Close()
	}
	h.wg.Wait()
}

// ServeWS upgrades an authenticated request after enforcing strict Origin / CSWSH checks and MaxWSClients.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request, ac AuthContext, clientEpoch string, afterSeq uint64) {
	// Strict CSWSH check (T-01 / M-1 / M-9): Cookie auth MUST have exact canonical Origin
	// and Sec-Fetch-Site == same-origin. Pure Bearer non-browser clients may omit Origin.
	requireOrigin := ac.AuthMode == model.AuthModeCookie
	if err := ValidateBrowserOrigin(r, h.cfg, requireOrigin); err != nil {
		writeSafeError(w, http.StatusForbidden, "origin_rejected", "websocket origin rejected")
		return
	}

	h.mu.Lock()
	if h.shuttingDn || len(h.clients) >= MaxWSClients {
		h.mu.Unlock()
		writeSafeError(w, http.StatusServiceUnavailable, "too_many_clients", "maximum concurrent WebSocket connections reached")
		return
	}
	h.mu.Unlock()

	upgrader := websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 16384,
		CheckOrigin: func(req *http.Request) bool {
			return ValidateBrowserOrigin(req, h.cfg, requireOrigin) == nil
		},
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	client := &wsClient{
		deviceID: ac.Device.ID,
		tsUser:   ac.TailscaleUser,
		conn:     conn,
		send:     make(chan []byte, 160),
	}

	// Atomically enqueue replay BEFORE inserting into h.clients so live Broadcasts
	// can never overtake replay or race with close(c.send) (H-08).
	h.mu.Lock()
	if h.shuttingDn || len(h.clients) >= MaxWSClients {
		h.mu.Unlock()
		_ = conn.Close()
		return
	}
	if afterSeq > 0 && (clientEpoch == "" || clientEpoch == h.bootEpoch) {
		for _, item := range h.recent {
			if item.seq > afterSeq {
				select {
				case client.send <- item.raw:
				default:
				}
			}
		}
	}
	h.clients[client] = struct{}{}
	h.wg.Add(2)
	h.mu.Unlock()

	go h.writePump(client)
	h.readPump(client)
}

func (h *Hub) readPump(c *wsClient) {
	defer func() {
		h.mu.Lock()
		if !c.closed {
			c.closed = true
			close(c.send)
		}
		delete(h.clients, c)
		h.mu.Unlock()
		_ = c.conn.Close()
		h.wg.Done()
	}()

	c.conn.SetReadLimit(64 * 1024)
	_ = c.conn.SetReadDeadline(time.Now().Add(70 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(70 * time.Second))
	})
	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			return
		}
	}
}

func (h *Hub) writePump(c *wsClient) {
	ticker := time.NewTicker(25 * time.Second)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
		h.wg.Done()
	}()

	for {
		select {
		case msg, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			// Re-verify device validity on every ping (M-9).
			if h.authSvc != nil && !h.authSvc.IsDeviceValid(c.deviceID, c.tsUser) {
				_ = c.conn.WriteControl(
					websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "session expired"),
					time.Now().Add(time.Second),
				)
				return
			}
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
