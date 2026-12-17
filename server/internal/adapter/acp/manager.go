package acp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

const (
	MaxActiveProcesses = 8
	MaxRPCLineBytes    = 16 << 20 // 16 MiB cap on incoming JSON-RPC lines
	IdleProcessTTL     = 30 * time.Minute
)

var (
	ErrACPUnavailable  = errors.New("agy CLI not installed or unavailable")
	ErrSessionNotFound = model.ErrNotFound
	ErrSessionBusy     = model.ErrConflict
)

// CommandFactory constructs the ACP subprocess (defaults to `<agy> acp` with scrubbed env).
type CommandFactory func(ctx context.Context, binary, cwd string) *exec.Cmd

// Callbacks decouple ACP streaming output from services/controllers.
type Callbacks struct {
	OnDelta               func(delta model.StreamDelta)
	OnConversationUpdated func(conv model.Conversation)
	OnStepAdded           func(conversationID string, step model.MessageStep)
	OnTurnFinished        func(conv model.Conversation, errMsg string)
}

// PolicyProvider supplies live host-local security settings to the ACP adapter.
type PolicyProvider interface {
	AgyBinary() string
	AllowedWorkspaceRoots() []string
	DataDir() string
	ApprovalTimeout() time.Duration
	AllowRemoteAlwaysApprove() bool
}

type persistedSession struct {
	Conversation model.Conversation  `json:"conversation"`
	ACPSessionID string              `json:"acpSessionId,omitempty"`
	Steps        []model.MessageStep `json:"steps"`
}

// Manager supervises interactive multi-turn `agy acp` subprocess sessions.
// Depends strictly on model.PermissionPrompter - zero imports of internal/service.
type Manager struct {
	statePath    string
	policy       PolicyProvider
	prompter     model.PermissionPrompter
	callbacks    Callbacks
	cmdFactory   CommandFactory
	customRunner bool

	daemonCtx    context.Context
	daemonCancel context.CancelFunc
	reaperWG     sync.WaitGroup

	mu          sync.RWMutex
	saveMu      sync.Mutex
	activeProcs int
	maxProcs    int
	sessions    map[string]*sessionHandle
}

type sessionHandle struct {
	startMu sync.Mutex // serializes process startup (singleflight per session)
	mu      sync.Mutex

	deleted      bool
	conv         model.Conversation
	acpSessionID string
	steps        []model.MessageStep
	proc         *rpcProcess
	lastActivity time.Time

	streamText     strings.Builder
	streamThinking strings.Builder
	streamTools    []model.ToolCallInfo
	running        bool
}

func NewManager(
	statePath string,
	policy PolicyProvider,
	prompter model.PermissionPrompter,
	callbacks Callbacks,
) (*Manager, error) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		statePath:    statePath,
		policy:       policy,
		prompter:     prompter,
		callbacks:    callbacks,
		cmdFactory:   defaultCommandFactory,
		daemonCtx:    ctx,
		daemonCancel: cancel,
		maxProcs:     MaxActiveProcesses,
		sessions:     make(map[string]*sessionHandle),
	}
	if err := m.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		cancel()
		return nil, err
	}
	m.reaperWG.Add(1)
	go m.reapIdleLoop()
	return m, nil
}

// SetCommandFactory overrides subprocess construction (for hermetic tests).
func (m *Manager) SetCommandFactory(fn CommandFactory) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cmdFactory = fn
	m.customRunner = fn != nil
}

// SetMaxProcesses adjusts the concurrent process cap (primarily for tests).
func (m *Manager) SetMaxProcesses(n int) {
	if n <= 0 {
		n = MaxActiveProcesses
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxProcs = n
}

func defaultCommandFactory(_ context.Context, binary, cwd string) *exec.Cmd {
	// Do not bind to CommandContext, which sends SIGKILL only to the direct leader PID
	// instead of the process group; Shutdown() explicitly kills the entire -pgid group.
	cmd := exec.Command(binary, "acp")
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.Env = BuildScrubbedEnv()
	configureProcessGroup(cmd)
	return cmd
}

// FindAgyBinary locates the Antigravity CLI (`agy`) binary purely read-only without opening
// or modifying acp_sessions.json (safe for CLI diagnostics like setup/doctor/status).
func FindAgyBinary(customBinary string) (string, error) {
	if custom := strings.TrimSpace(customBinary); custom != "" {
		if st, err := os.Stat(custom); err == nil && !st.IsDir() {
			return custom, nil
		}
		if p, err := exec.LookPath(custom); err == nil {
			return p, nil
		}
	}
	if p, err := exec.LookPath("agy"); err == nil {
		return p, nil
	}
	home, _ := os.UserHomeDir()
	var candidates []string
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".local", "bin", "agy"),
			filepath.Join(home, ".gemini", "bin", "agy"),
		)
	}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/opt/homebrew/bin/agy", "/usr/local/bin/agy")
	}
	if runtime.GOOS == "windows" {
		if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
			candidates = append(candidates, filepath.Join(localApp, "Programs", "Antigravity", "agy.exe"))
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", ErrACPUnavailable
}

func (m *Manager) FindAgyBinary() (string, error) {
	custom := ""
	if m.policy != nil {
		custom = m.policy.AgyBinary()
	}
	return FindAgyBinary(custom)
}

func (m *Manager) Available() bool {
	m.mu.RLock()
	custom := m.customRunner
	m.mu.RUnlock()
	if custom {
		return true
	}
	_, err := m.FindAgyBinary()
	return err == nil
}

func (m *Manager) ActiveProcessCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeProcs
}

func (m *Manager) ListConversations(includeArchived bool) []model.Conversation {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.Conversation, 0, len(m.sessions))
	for _, h := range m.sessions {
		h.mu.Lock()
		c := h.conv
		h.mu.Unlock()
		if !includeArchived && c.Archived {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

func (m *Manager) GetConversation(id string) (model.Conversation, []model.MessageStep, error) {
	m.mu.RLock()
	h, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return model.Conversation{}, nil, ErrSessionNotFound
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	steps := append([]model.MessageStep(nil), h.steps...)
	return h.conv, steps, nil
}

type CreateSessionOptions struct {
	Title         string
	ProjectID     string
	Cwd           string
	Model         string
	Mode          string
	InitialPrompt string
	Tags          []string
}

func (m *Manager) CreateSession(ctx context.Context, opts CreateSessionOptions) (model.Conversation, error) {
	var allowedRoots []string
	var dataDir string
	if m.policy != nil {
		allowedRoots = m.policy.AllowedWorkspaceRoots()
		dataDir = m.policy.DataDir()
	}
	canonicalCwd, err := ValidateCwd(opts.Cwd, allowedRoots, dataDir)
	if err != nil {
		return model.Conversation{}, err
	}

	now := time.Now().UTC()
	id := newSessionID()
	title := strings.TrimSpace(opts.Title)
	if title == "" {
		if opts.InitialPrompt != "" {
			title = truncateTitle(opts.InitialPrompt)
		} else {
			title = "Mobile Chat " + id[4:10]
		}
	}

	mode, err := model.NormalizeExecutionMode(opts.Mode)
	if err != nil {
		return model.Conversation{}, err
	}

	h := &sessionHandle{
		lastActivity: now,
		conv: model.Conversation{
			ID:        id,
			Source:    model.SourceACP,
			Title:     title,
			Summary:   opts.InitialPrompt,
			ProjectID: strings.TrimSpace(opts.ProjectID),
			Cwd:       canonicalCwd,
			Model:     opts.Model,
			Mode:      mode,
			RunState:  model.RunStateIdle,
			Tags:      opts.Tags,
			CreatedAt: now,
			UpdatedAt: now,
			Capabilities: model.ConversationCaps{
				CanReply:         true,
				CanCancel:        true,
				CanContinueInACP: false,
				HasArtifacts:     false,
			},
		},
	}

	if err := m.ensureProcess(ctx, h); err != nil {
		return model.Conversation{}, err
	}

	m.mu.Lock()
	m.sessions[id] = h
	m.mu.Unlock()
	_ = m.save()

	h.mu.Lock()
	conv := h.conv
	h.mu.Unlock()

	if m.callbacks.OnConversationUpdated != nil {
		m.callbacks.OnConversationUpdated(conv)
	}

	if strings.TrimSpace(opts.InitialPrompt) != "" {
		if err := m.SendMessage(ctx, id, opts.InitialPrompt); err != nil {
			return conv, err
		}
		h.mu.Lock()
		conv = h.conv
		h.mu.Unlock()
	}
	return conv, nil
}

func (m *Manager) SendMessage(ctx context.Context, id, text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return fmt.Errorf("%w: message text is required", model.ErrBadRequest)
	}

	m.mu.RLock()
	h, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return ErrSessionNotFound
	}

	if err := m.ensureProcess(ctx, h); err != nil {
		return err
	}

	h.mu.Lock()
	if h.deleted {
		h.mu.Unlock()
		return ErrSessionNotFound
	}
	if h.running {
		h.mu.Unlock()
		return ErrSessionBusy
	}
	if h.proc == nil || !h.proc.Alive() {
		h.mu.Unlock()
		return model.ErrServiceUnavailable
	}
	now := time.Now().UTC()
	userStep := model.MessageStep{
		StepIndex: len(h.steps),
		Role:      "user",
		Content:   text,
		Status:    "DONE",
		CreatedAt: now,
	}
	h.steps = append(h.steps, userStep)
	h.conv.RunState = model.RunStateRunning
	h.conv.UpdatedAt = now
	h.lastActivity = now
	if h.conv.Summary == "" {
		h.conv.Summary = text
	}
	h.streamText.Reset()
	h.streamThinking.Reset()
	h.streamTools = nil
	h.running = true
	proc := h.proc
	acpSessionID := h.acpSessionID
	convModel := h.conv.Model
	convSnapshot := h.conv
	h.mu.Unlock()

	_ = m.save()
	if m.callbacks.OnStepAdded != nil {
		m.callbacks.OnStepAdded(id, userStep)
	}
	if m.callbacks.OnConversationUpdated != nil {
		m.callbacks.OnConversationUpdated(convSnapshot)
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				h.mu.Lock()
				h.running = false
				h.conv.RunState = model.RunStateError
				h.mu.Unlock()
			}
		}()
		params := map[string]any{
			"sessionId": acpSessionID,
			"prompt": []map[string]any{
				{"type": "text", "text": text},
			},
		}
		if convModel != "" {
			params["model"] = convModel
		}
		_, err := proc.Call(m.daemonCtx, "session/prompt", params)

		h.mu.Lock()
		assistantStep := model.MessageStep{
			StepIndex: len(h.steps),
			Role:      "assistant",
			Content:   strings.TrimSpace(h.streamText.String()),
			Thinking:  strings.TrimSpace(h.streamThinking.String()),
			Model:     h.conv.Model,
			ToolCalls: append([]model.ToolCallInfo(nil), h.streamTools...),
			Status:    "DONE",
			CreatedAt: time.Now().UTC(),
		}
		errMsg := ""
		if err != nil {
			assistantStep.Status = "ERROR"
			errMsg = err.Error()
			if assistantStep.Content == "" {
				assistantStep.Content = "Turn ended with error"
			}
			h.conv.RunState = model.RunStateError
		} else {
			h.conv.RunState = model.RunStateIdle
		}
		hasBody := assistantStep.Content != "" || assistantStep.Thinking != "" || len(assistantStep.ToolCalls) > 0
		if hasBody {
			h.steps = append(h.steps, assistantStep)
		}
		h.conv.UpdatedAt = time.Now().UTC()
		h.lastActivity = h.conv.UpdatedAt
		h.running = false
		finalConv := h.conv
		h.mu.Unlock()

		_ = m.save()

		if m.callbacks.OnStepAdded != nil && hasBody {
			m.callbacks.OnStepAdded(id, assistantStep)
		}
		if m.callbacks.OnDelta != nil {
			kind := "done"
			if errMsg != "" {
				kind = "error"
			}
			m.callbacks.OnDelta(model.StreamDelta{
				ConversationID: id,
				Kind:           kind,
				Text:           errMsg,
			})
		}
		if m.callbacks.OnConversationUpdated != nil {
			m.callbacks.OnConversationUpdated(finalConv)
		}
		if m.callbacks.OnTurnFinished != nil {
			m.callbacks.OnTurnFinished(finalConv, errMsg)
		}
	}()

	return nil
}

func (m *Manager) Cancel(_ context.Context, id string) error {
	m.mu.RLock()
	h, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return ErrSessionNotFound
	}
	h.mu.Lock()
	proc := h.proc
	acpSessionID := h.acpSessionID
	if h.running {
		h.conv.RunState = model.RunStateCancelling
	}
	conv := h.conv
	h.mu.Unlock()

	if m.callbacks.OnConversationUpdated != nil {
		m.callbacks.OnConversationUpdated(conv)
	}
	if proc != nil && acpSessionID != "" {
		return proc.Notify("session/cancel", map[string]any{"sessionId": acpSessionID})
	}
	return nil
}

func (m *Manager) UpdateConversation(id string, title *string, pinned, starred, archived *bool, tags []string) (model.Conversation, error) {
	m.mu.RLock()
	h, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return model.Conversation{}, ErrSessionNotFound
	}
	h.mu.Lock()
	if title != nil && strings.TrimSpace(*title) != "" {
		h.conv.Title = strings.TrimSpace(*title)
	}
	if pinned != nil {
		h.conv.Pinned = *pinned
	}
	if starred != nil {
		h.conv.Starred = *starred
	}
	if archived != nil {
		h.conv.Archived = *archived
	}
	if len(tags) > 0 {
		h.conv.Tags = append([]string(nil), tags...)
	}
	h.conv.UpdatedAt = time.Now().UTC()
	conv := h.conv
	h.mu.Unlock()

	_ = m.save()
	if m.callbacks.OnConversationUpdated != nil {
		m.callbacks.OnConversationUpdated(conv)
	}
	return conv, nil
}

// UpdateSessionConfig updates an active ACP session's model and/or execution mode mid-conversation.
// If the live ACP subprocess supports `session/set_model`, it notifies it immediately; otherwise
// the updated model is carried on subsequent `session/prompt` and reload calls.
func (m *Manager) UpdateSessionConfig(ctx context.Context, id string, modelSpec, mode *string) (model.Conversation, error) {
	m.mu.RLock()
	h, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return model.Conversation{}, ErrSessionNotFound
	}

	var normMode string
	if mode != nil {
		var err error
		normMode, err = model.NormalizeExecutionMode(*mode)
		if err != nil {
			return model.Conversation{}, err
		}
	}

	h.mu.Lock()
	if h.deleted {
		h.mu.Unlock()
		return model.Conversation{}, ErrSessionNotFound
	}
	if modelSpec != nil && h.running {
		h.mu.Unlock()
		return model.Conversation{}, ErrSessionBusy
	}
	modelChanged := false
	if modelSpec != nil {
		modelChanged = h.conv.Model != *modelSpec
		h.conv.Model = *modelSpec
	}
	if mode != nil {
		h.conv.Mode = normMode
	}
	h.conv.UpdatedAt = time.Now().UTC()
	proc := h.proc
	acpSessionID := h.acpSessionID
	conv := h.conv
	h.mu.Unlock()

	if modelChanged && modelSpec != nil && *modelSpec != "" && proc != nil && proc.Alive() && acpSessionID != "" {
		setCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _ = proc.Call(setCtx, "session/set_model", map[string]any{
			"sessionId": acpSessionID,
			"modelId":   *modelSpec,
			"model":     *modelSpec,
		})
		cancel()
	}

	_ = m.save()
	if m.callbacks.OnConversationUpdated != nil {
		m.callbacks.OnConversationUpdated(conv)
	}
	return conv, nil
}

func (m *Manager) DeleteConversation(id string) error {
	m.mu.Lock()
	h, ok := m.sessions[id]
	if ok {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	if !ok {
		return ErrSessionNotFound
	}
	h.startMu.Lock()
	h.mu.Lock()
	h.deleted = true
	proc := h.proc
	h.proc = nil
	h.mu.Unlock()
	h.startMu.Unlock()

	if proc != nil {
		_ = proc.Close()
	}
	return m.save()
}

// Shutdown cleanly cancels active turns, kills all ACP process groups BEFORE canceling
// daemonCtx (so grandchildren are signaled via -pgid rather than orphaned), and flushes state.
func (m *Manager) Shutdown() {
	m.mu.RLock()
	handles := make([]*sessionHandle, 0, len(m.sessions))
	for _, h := range m.sessions {
		handles = append(handles, h)
	}
	m.mu.RUnlock()

	for _, h := range handles {
		h.startMu.Lock()
		h.mu.Lock()
		proc := h.proc
		acpID := h.acpSessionID
		h.proc = nil
		h.mu.Unlock()
		h.startMu.Unlock()

		if proc != nil {
			if acpID != "" {
				_ = proc.Notify("session/cancel", map[string]any{"sessionId": acpID})
			}
			_ = proc.Close()
		}
	}

	m.daemonCancel()
	m.reaperWG.Wait()
	_ = m.save()
}

func (m *Manager) reapIdleLoop() {
	defer m.reaperWG.Done()
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.daemonCtx.Done():
			return
		case <-ticker.C:
			m.reapIdleOnce(time.Now().UTC())
		}
	}
}

func (m *Manager) reapIdleOnce(now time.Time) {
	m.mu.RLock()
	handles := make([]*sessionHandle, 0, len(m.sessions))
	for _, h := range m.sessions {
		handles = append(handles, h)
	}
	m.mu.RUnlock()

	for _, h := range handles {
		h.mu.Lock()
		shouldReap := h.proc != nil && !h.running && now.Sub(h.lastActivity) > IdleProcessTTL
		var proc *rpcProcess
		if shouldReap {
			proc = h.proc
			h.proc = nil
		}
		h.mu.Unlock()
		if proc != nil {
			_ = proc.Close()
		}
	}
}

func (m *Manager) ensureProcess(ctx context.Context, h *sessionHandle) error {
	// Per-session singleflight prevents concurrent double-spawn & process leaks.
	h.startMu.Lock()
	defer h.startMu.Unlock()

	h.mu.Lock()
	if h.deleted {
		h.mu.Unlock()
		return ErrSessionNotFound
	}
	if h.proc != nil && h.proc.Alive() && h.acpSessionID != "" {
		h.lastActivity = time.Now().UTC()
		h.mu.Unlock()
		return nil
	}
	cwd := h.conv.Cwd
	existingACP := h.acpSessionID
	convID := h.conv.ID
	convModel := h.conv.Model
	h.mu.Unlock()

	// Re-validate persisted CWD on reload (M-6 / SEC-10).
	var allowedRoots []string
	var dataDir string
	if m.policy != nil {
		allowedRoots = m.policy.AllowedWorkspaceRoots()
		dataDir = m.policy.DataDir()
	}
	canonicalCwd, err := ValidateCwd(cwd, allowedRoots, dataDir)
	if err != nil {
		return err
	}

	m.mu.RLock()
	custom := m.customRunner
	factory := m.cmdFactory
	m.mu.RUnlock()

	bin := "agy"
	if !custom {
		resolvedBin, err := m.FindAgyBinary()
		if err != nil {
			return err
		}
		bin = resolvedBin
	}

	// Atomically reserve a process slot BEFORE spawning (fixes check-then-act race).
	m.mu.Lock()
	if m.activeProcs >= m.maxProcs {
		m.mu.Unlock()
		return model.ErrTooManyProcesses
	}
	m.activeProcs++
	m.mu.Unlock()

	released := atomic.Bool{}
	releaseSlot := func() {
		if released.CompareAndSwap(false, true) {
			m.mu.Lock()
			if m.activeProcs > 0 {
				m.activeProcs--
			}
			m.mu.Unlock()
		}
	}

	cmd := factory(m.daemonCtx, bin, canonicalCwd)
	// Always scrub environment even for custom factories unless explicitly pre-set by test.
	if len(cmd.Env) == 0 {
		cmd.Env = BuildScrubbedEnv()
	}
	configureProcessGroup(cmd)

	proc, err := startRPCProcess(
		cmd,
		func(method string, params json.RawMessage) {
			if method == "session/update" {
				m.handleSessionUpdate(h, params)
			}
		},
		func(method string, params json.RawMessage) (any, *rpcError) {
			if method == "session/request_permission" {
				return m.handlePermissionRequest(convID, canonicalCwd, params)
			}
			return nil, &rpcError{Code: -32601, Message: "method not implemented: " + method}
		},
		releaseSlot,
	)
	if err != nil {
		releaseSlot()
		return err
	}

	initCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	if _, err := proc.Call(initCtx, "initialize", map[string]any{
		"protocolVersion": 1,
		"clientInfo": map[string]any{
			"name":    "antigravity-pocket",
			"version": "0.2.0",
		},
		"clientCapabilities": map[string]any{},
	}); err != nil {
		_ = proc.Close()
		return fmt.Errorf("acp initialize failed: %w", err)
	}

	var sessionID string
	if existingACP != "" {
		if _, err := proc.Call(initCtx, "session/load", map[string]any{
			"sessionId":  existingACP,
			"cwd":        canonicalCwd,
			"mcpServers": []any{},
		}); err == nil {
			sessionID = existingACP
		}
	}
	if sessionID == "" {
		newParams := map[string]any{
			"cwd":        canonicalCwd,
			"mcpServers": []any{},
		}
		if convModel != "" {
			newParams["model"] = convModel
		}
		res, err := proc.Call(initCtx, "session/new", newParams)
		if err != nil {
			_ = proc.Close()
			return fmt.Errorf("acp session/new failed: %w", err)
		}
		var newRes struct {
			SessionID string `json:"sessionId"`
		}
		if err := json.Unmarshal(res, &newRes); err != nil || newRes.SessionID == "" {
			_ = proc.Close()
			return errors.New("acp session/new returned empty sessionId")
		}
		sessionID = newRes.SessionID
	}

	h.mu.Lock()
	if h.deleted {
		h.mu.Unlock()
		_ = proc.Close()
		return ErrSessionNotFound
	}
	h.proc = proc
	h.acpSessionID = sessionID
	h.conv.Cwd = canonicalCwd
	h.lastActivity = time.Now().UTC()
	h.mu.Unlock()
	return nil
}

func (m *Manager) handleSessionUpdate(h *sessionHandle, raw json.RawMessage) {
	var envelope struct {
		SessionID string         `json:"sessionId"`
		Update    map[string]any `json:"update"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Update == nil {
		return
	}
	u := envelope.Update
	uType, _ := u["sessionUpdate"].(string)
	if uType == "" {
		uType, _ = u["type"].(string)
	}

	extractText := func(v map[string]any) string {
		if c, ok := v["content"].(map[string]any); ok {
			if t, ok := c["text"].(string); ok {
				return t
			}
		}
		if t, ok := v["text"].(string); ok {
			return t
		}
		return ""
	}

	h.mu.Lock()
	convID := h.conv.ID
	var delta *model.StreamDelta

	switch uType {
	case "agent_message_chunk":
		txt := extractText(u)
		if txt != "" {
			h.streamText.WriteString(txt)
			delta = &model.StreamDelta{ConversationID: convID, Kind: "text", Text: txt}
		}
	case "agent_thought_chunk", "thought":
		txt := extractText(u)
		if txt != "" {
			h.streamThinking.WriteString(txt)
			delta = &model.StreamDelta{ConversationID: convID, Kind: "thinking", Text: txt}
		}
	case "tool_call", "tool_call_update":
		tcID, _ := u["toolCallId"].(string)
		title, _ := u["title"].(string)
		if title == "" {
			title, _ = u["name"].(string)
		}
		status, _ := u["status"].(string)
		rawInput, _ := u["rawInput"].(map[string]any)
		rawOutput, _ := u["rawOutput"].(string)
		tc := model.ToolCallInfo{
			ID:     tcID,
			Name:   title,
			Args:   rawInput,
			Status: status,
			Output: rawOutput,
		}
		updated := false
		for i := range h.streamTools {
			if tcID != "" && h.streamTools[i].ID == tcID {
				if tc.Name != "" {
					h.streamTools[i].Name = tc.Name
				}
				if tc.Status != "" {
					h.streamTools[i].Status = tc.Status
				}
				if len(tc.Args) > 0 {
					h.streamTools[i].Args = tc.Args
				}
				if tc.Output != "" {
					h.streamTools[i].Output = tc.Output
				}
				tc = h.streamTools[i]
				updated = true
				break
			}
		}
		if !updated {
			h.streamTools = append(h.streamTools, tc)
		}
		delta = &model.StreamDelta{ConversationID: convID, Kind: uType, ToolCall: &tc}
	case "plan":
		delta = &model.StreamDelta{ConversationID: convID, Kind: "plan", Data: u}
	}
	h.mu.Unlock()

	if delta != nil && m.callbacks.OnDelta != nil {
		m.callbacks.OnDelta(*delta)
	}
}

func (m *Manager) handlePermissionRequest(convID, cwd string, raw json.RawMessage) (any, *rpcError) {
	if m.prompter == nil {
		return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
	}
	var params struct {
		SessionID string `json:"sessionId"`
		ToolCall  struct {
			ToolCallID string         `json:"toolCallId"`
			Title      string         `json:"title"`
			Kind       string         `json:"kind"`
			RawInput   map[string]any `json:"rawInput"`
			Content    any            `json:"content"`
			Locations  []struct {
				Path string `json:"path"`
			} `json:"locations"`
		} `json:"toolCall"`
		Options []struct {
			OptionID string `json:"optionId"`
			Name     string `json:"name"`
			Kind     string `json:"kind"`
		} `json:"options"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, &rpcError{Code: -32602, Message: "invalid permission request params"}
	}

	allowAlways := m.policy != nil && m.policy.AllowRemoteAlwaysApprove()
	opts := make([]model.ApprovalOption, 0, len(params.Options))
	for _, o := range params.Options {
		if o.Kind == "allow_always" && !allowAlways {
			continue
		}
		opts = append(opts, model.ApprovalOption{
			ID:    o.OptionID,
			Label: o.Name,
			Kind:  o.Kind,
		})
	}

	toolName := params.ToolCall.Title
	if toolName == "" {
		toolName = params.ToolCall.Kind
	}
	if toolName == "" {
		toolName = "tool_call"
	}

	// Enforce session execution mode (review | auto | turbo) with fail-closed sensitive-path
	// protection across ALL toolCall fields (rawInput, locations, content, title) and live
	// re-evaluation of host-local AllowRemoteTurbo policy.
	sessionMode := m.sessionMode(convID)
	dataDir := ""
	appDataDir := ""
	if m.policy != nil {
		dataDir = m.policy.DataDir()
		if ap, ok := m.policy.(interface{ AppDataDir() string }); ok {
			appDataDir = ap.AppDataDir()
		}
	}
	locPaths := make([]string, 0, len(params.ToolCall.Locations))
	for _, loc := range params.ToolCall.Locations {
		if strings.TrimSpace(loc.Path) != "" {
			locPaths = append(locPaths, loc.Path)
		}
	}
	hasInspectablePayload := len(params.ToolCall.RawInput) > 0 || len(locPaths) > 0 || params.ToolCall.Content != nil
	sensitive := !hasInspectablePayload ||
		model.ContainsSensitivePath(params.ToolCall.RawInput, dataDir, appDataDir) ||
		model.ContainsSensitivePath(locPaths, dataDir, appDataDir) ||
		model.ContainsSensitivePath(params.ToolCall.Content, dataDir, appDataDir) ||
		model.ContainsSensitivePath(params.ToolCall.Title, dataDir, appDataDir)

	if !sensitive {
		autoApprove := false
		switch sessionMode {
		case "auto":
			autoApprove = isACPReadOnlyCall(params.ToolCall.Kind, params.ToolCall.Title)
		case "turbo":
			if tp, ok := m.policy.(interface{ AllowRemoteTurbo() bool }); ok && tp.AllowRemoteTurbo() {
				autoApprove = true
			}
		}
		if autoApprove {
			if chosen := pickOptionID(opts, "allow", false); chosen != "" {
				return map[string]any{
					"outcome": map[string]any{
						"outcome":  "selected",
						"optionId": chosen,
					},
				}, nil
			}
		}
	}

	timeout := 90 * time.Second
	if m.policy != nil && m.policy.ApprovalTimeout() > 0 {
		timeout = m.policy.ApprovalTimeout()
	}

	dec, err := m.prompter.Request(m.daemonCtx, model.ApprovalRequest{
		Source:         "acp",
		ConversationID: convID,
		ToolName:       model.SanitizeDisplayString(toolName),
		Args:           model.SanitizeArgs(params.ToolCall.RawInput),
		Cwd:            cwd,
		Options:        opts,
	}, timeout)
	if err != nil {
		return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
	}

	// Independently validate decision + optionId against filtered offered options & host policy (H-1).
	if dec.Decision == "allow_always" && !allowAlways {
		dec.Decision = "allow"
		dec.OptionID = ""
	}
	chosenOptionID, verr := model.ValidateOptionDecision(dec.Decision, dec.OptionID, opts, allowAlways)
	if verr != nil {
		return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
	}
	if chosenOptionID == "" {
		chosenOptionID = pickOptionID(opts, dec.Decision, allowAlways)
	}
	if chosenOptionID == "" {
		return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
	}
	return map[string]any{
		"outcome": map[string]any{
			"outcome":  "selected",
			"optionId": chosenOptionID,
		},
	}, nil
}

func pickOptionID(opts []model.ApprovalOption, decision string, allowAlways bool) string {
	var wantKinds []string
	switch decision {
	case "allow_always":
		if allowAlways {
			wantKinds = []string{"allow_always", "allow_once"}
		} else {
			wantKinds = []string{"allow_once"}
		}
	case "allow":
		wantKinds = []string{"allow_once"}
	case "deny":
		wantKinds = []string{"reject_once", "reject_always"}
	default:
		return ""
	}
	for _, want := range wantKinds {
		for _, o := range opts {
			if o.Kind == want {
				return o.ID
			}
		}
	}
	return ""
}

func (m *Manager) load() error {
	if m.statePath == "" {
		return nil
	}
	data, err := os.ReadFile(m.statePath)
	if err != nil {
		return err
	}
	var list []persistedSession
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, item := range list {
		item.Conversation.RunState = model.RunStateIdle
		item.Conversation.Source = model.SourceACP
		item.Conversation.Capabilities = model.ConversationCaps{
			CanReply:  true,
			CanCancel: true,
		}
		m.sessions[item.Conversation.ID] = &sessionHandle{
			conv:         item.Conversation,
			acpSessionID: item.ACPSessionID,
			steps:        item.Steps,
			lastActivity: item.Conversation.UpdatedAt,
		}
	}
	return nil
}

func (m *Manager) save() error {
	if m.statePath == "" {
		return nil
	}
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	m.mu.RLock()
	list := make([]persistedSession, 0, len(m.sessions))
	for _, h := range m.sessions {
		h.mu.Lock()
		list = append(list, persistedSession{
			Conversation: h.conv,
			ACPSessionID: h.acpSessionID,
			Steps:        append([]model.MessageStep(nil), h.steps...),
		})
		h.mu.Unlock()
	}
	m.mu.RUnlock()

	return store.WriteJSONAtomic(m.statePath, list)
}

func newSessionID() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "acp_" + hex.EncodeToString(buf)
}

func truncateTitle(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= 72 {
		return s
	}
	return strings.TrimSpace(s[:69]) + "..."
}

// --- Bounded JSON-RPC 2.0 stdio transport ---

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message)
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcResponse struct {
	result json.RawMessage
	err    error
}

type rpcProcess struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	writeMu  sync.Mutex
	nextID   atomic.Int64
	pending  map[string]chan rpcResponse
	pendMu   sync.Mutex
	onNotify func(method string, params json.RawMessage)
	onCall   func(method string, params json.RawMessage) (any, *rpcError)
	onExit   func()
	done     chan struct{}
}

func startRPCProcess(
	cmd *exec.Cmd,
	onNotify func(method string, params json.RawMessage),
	onCall func(method string, params json.RawMessage) (any, *rpcError),
	onExit func(),
) (*rpcProcess, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	p := &rpcProcess{
		cmd:      cmd,
		stdin:    stdin,
		pending:  make(map[string]chan rpcResponse),
		onNotify: onNotify,
		onCall:   onCall,
		onExit:   onExit,
		done:     make(chan struct{}),
	}
	go p.readLoop(stdout)
	return p, nil
}

func (p *rpcProcess) Alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *rpcProcess) Close() error {
	_ = p.stdin.Close()
	killProcessGroup(p.cmd, p.done)
	<-p.done
	return nil
}

func (p *rpcProcess) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := p.nextID.Add(1)
	idKey := fmt.Sprintf("%d", id)

	ch := make(chan rpcResponse, 1)
	p.pendMu.Lock()
	p.pending[idKey] = ch
	p.pendMu.Unlock()

	if err := p.writeJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}); err != nil {
		p.pendMu.Lock()
		delete(p.pending, idKey)
		p.pendMu.Unlock()
		return nil, err
	}

	select {
	case resp := <-ch:
		return resp.result, resp.err
	case <-ctx.Done():
		p.pendMu.Lock()
		delete(p.pending, idKey)
		p.pendMu.Unlock()
		return nil, ctx.Err()
	case <-p.done:
		return nil, errors.New("acp subprocess exited")
	}
}

func (p *rpcProcess) Notify(method string, params any) error {
	return p.writeJSON(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
}

func (p *rpcProcess) writeJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_, err = p.stdin.Write(data)
	return err
}

func (p *rpcProcess) readLoop(r io.Reader) {
	defer func() {
		_ = p.cmd.Wait()
		p.pendMu.Lock()
		for k, ch := range p.pending {
			ch <- rpcResponse{err: errors.New("acp subprocess closed")}
			delete(p.pending, k)
		}
		p.pendMu.Unlock()
		if p.onExit != nil {
			p.onExit()
		}
		close(p.done)
	}()

	reader := bufio.NewReaderSize(r, 64*1024)
	for {
		line, oversized, err := readBoundedRPCLine(reader, MaxRPCLineBytes)
		if len(line) > 0 && !oversized {
			var msg rpcMessage
			if jErr := json.Unmarshal(line, &msg); jErr == nil {
				p.dispatch(msg)
			}
		}
		if err != nil {
			return
		}
	}
}

func readBoundedRPCLine(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf bytes.Buffer
	oversized := false
	for {
		frag, err := r.ReadSlice('\n')
		if !oversized {
			if buf.Len()+len(frag) > maxBytes {
				oversized = true
				buf.Reset()
			} else {
				buf.Write(frag)
			}
		}
		if err == nil {
			return buf.Bytes(), oversized, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf.Bytes(), oversized, err
	}
}

func (p *rpcProcess) dispatch(msg rpcMessage) {
	if msg.Method == "" && len(msg.ID) > 0 {
		idKey := strings.TrimSpace(string(msg.ID))
		p.pendMu.Lock()
		ch, ok := p.pending[idKey]
		if ok {
			delete(p.pending, idKey)
		}
		p.pendMu.Unlock()
		if ok {
			if msg.Error != nil {
				ch <- rpcResponse{err: msg.Error}
			} else {
				ch <- rpcResponse{result: msg.Result}
			}
		}
		return
	}
	if msg.Method != "" && len(msg.ID) == 0 {
		if p.onNotify != nil {
			p.onNotify(msg.Method, msg.Params)
		}
		return
	}
	if msg.Method != "" && len(msg.ID) > 0 {
		go func() {
			var res any
			var rpcErr *rpcError
			if p.onCall != nil {
				res, rpcErr = p.onCall(msg.Method, msg.Params)
			} else {
				rpcErr = &rpcError{Code: -32601, Message: "unhandled client request"}
			}
			reply := map[string]any{
				"jsonrpc": "2.0",
				"id":      json.RawMessage(msg.ID),
			}
			if rpcErr != nil {
				reply["error"] = rpcErr
			} else {
				reply["result"] = res
			}
			_ = p.writeJSON(reply)
		}()
	}
}

func (m *Manager) sessionMode(convID string) string {
	m.mu.RLock()
	h, ok := m.sessions[convID]
	m.mu.RUnlock()
	if !ok {
		return "review"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conv.Mode == "" {
		return "review"
	}
	return h.conv.Mode
}

func isACPReadOnlyCall(kind, title string) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k != "" {
		// Standard ACP ToolKind enum: only "read" and "search" are strictly read-only.
		switch k {
		case "read", "search",
			"read_file", "view_file", "list_dir", "grep_search", "find_by_name", "glob":
			return true
		default:
			return false
		}
	}
	// Fallback ONLY when ACP kind is omitted: strict exact tool-name allowlist (never free-form prose).
	switch strings.ToLower(strings.TrimSpace(title)) {
	case "read_file", "view_file", "view_file_outline", "view_code_item",
		"list_dir", "grep_search", "find_by_name", "glob", "read_resource", "list_resources":
		return true
	default:
		return false
	}
}
