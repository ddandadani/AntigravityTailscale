package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

const MaxPendingApprovals = 64

type pendingApproval struct {
	req      model.ApprovalRequest
	ch       chan model.ApprovalDecision
	resolved bool
}

// ApprovalService implements model.PermissionPrompter and coordinates live approvals
// across both Antigravity PreToolUse hooks and ACP session/request_permission callbacks.
type ApprovalService struct {
	cfg      *store.ConfigStore
	events   model.EventPublisher
	notifier model.Notifier

	mu      sync.Mutex
	pending map[string]*pendingApproval
}

func NewApprovalService(cfg *store.ConfigStore, events model.EventPublisher, notifier model.Notifier) *ApprovalService {
	return &ApprovalService{
		cfg:      cfg,
		events:   events,
		notifier: notifier,
		pending:  make(map[string]*pendingApproval),
	}
}

func (a *ApprovalService) SetEventPublisher(events model.EventPublisher) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = events
}

// Request registers an approval request and waits until resolved, timed out, or shut down.
// Priority tie-breaking guarantees Resolve() and timer.C never diverge (split-brain fix).
func (a *ApprovalService) Request(ctx context.Context, req model.ApprovalRequest, timeout time.Duration) (model.ApprovalDecision, error) {
	if req.ID == "" {
		req.ID = newApprovalID()
	}
	now := time.Now().UTC()
	if req.CreatedAt.IsZero() {
		req.CreatedAt = now
	}
	if timeout <= 0 || timeout > 110*time.Second {
		timeout = 90 * time.Second
	}
	if req.ExpiresAt.IsZero() {
		req.ExpiresAt = now.Add(timeout)
	}
	req.ToolName = model.SanitizeDisplayString(req.ToolName)
	req.Args = model.SanitizeArgs(req.Args)

	entry := &pendingApproval{
		req: req,
		ch:  make(chan model.ApprovalDecision, 1),
	}

	a.mu.Lock()
	if len(a.pending) >= MaxPendingApprovals {
		a.mu.Unlock()
		return model.ApprovalDecision{Decision: "ask", Reason: "Too many pending approvals"}, model.ErrRateLimited
	}
	a.pending[req.ID] = entry
	events := a.events
	a.mu.Unlock()

	if events != nil {
		events.Broadcast("approval.requested", req)
	}
	if a.notifier != nil {
		summary := req.ToolName
		if cmdLine, ok := req.Args["CommandLine"].(string); ok && cmdLine != "" {
			summary = fmt.Sprintf("%s: %s", req.ToolName, cmdLine)
		}
		if len(summary) > 120 {
			summary = summary[:117] + "..."
		}
		a.notifier.Send(context.Background(), model.Notification{
			Title:          "Approval Required",
			Body:           summary,
			Category:       "approval",
			ConversationID: req.ConversationID,
			ApprovalID:     req.ID,
			Priority:       "high",
		})
	}

	timer := time.NewTimer(time.Until(req.ExpiresAt))
	defer timer.Stop()

	select {
	case dec := <-entry.ch:
		return dec, nil
	case <-timer.C:
		return a.finishTimedOutOrCanceled(req.ID, entry, "Mobile approval timed out", model.ErrTimeout)
	case <-ctx.Done():
		return a.finishTimedOutOrCanceled(req.ID, entry, "Approval wait canceled", ctx.Err())
	}
}

func (a *ApprovalService) finishTimedOutOrCanceled(id string, entry *pendingApproval, reason string, cause error) (model.ApprovalDecision, error) {
	a.mu.Lock()
	if entry.resolved {
		// Resolve() beat the timer - honor the user's decision cleanly!
		a.mu.Unlock()
		return <-entry.ch, nil
	}
	entry.resolved = true
	delete(a.pending, id)
	events := a.events
	a.mu.Unlock()

	fallback := model.ApprovalDecision{Decision: "ask", Reason: reason}
	if events != nil {
		events.Broadcast("approval.resolved", map[string]any{
			"id":       id,
			"decision": fallback.Decision,
			"reason":   fallback.Reason,
		})
	}
	log.Printf("audit: approval_timeout id=%s reason=%q", id, reason)
	return fallback, cause
}

// Resolve submits a mobile decision. Returns model.ErrConflict (HTTP 409) if the approval
// already timed out or was resolved.
func (a *ApprovalService) Resolve(id string, dec model.ApprovalDecision) error {
	switch dec.Decision {
	case "allow", "allow_always", "deny", "ask":
	default:
		return fmt.Errorf("%w: invalid approval decision", model.ErrBadRequest)
	}

	a.mu.Lock()
	entry, ok := a.pending[id]
	if !ok || entry.resolved {
		a.mu.Unlock()
		return model.ErrConflict
	}
	// Host-local gating & strict OptionID validation (H-1 / M-6 / T-09):
	// never allow unoffered optionIds, allow_always bypass, or decision/option kind mismatch.
	allowAlways := entry.req.Source != "hook" && a.cfg.Settings().AllowRemoteAlwaysApprove
	validatedOptID, err := model.ValidateOptionDecision(dec.Decision, dec.OptionID, entry.req.Options, allowAlways)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	dec.OptionID = validatedOptID
	dec.Reason = model.TruncateUTF8(model.SanitizeDisplayString(strings.TrimSpace(dec.Reason)), 240)

	entry.resolved = true
	delete(a.pending, id)
	events := a.events
	a.mu.Unlock()

	entry.ch <- dec
	if events != nil {
		events.Broadcast("approval.resolved", map[string]any{
			"id":       id,
			"decision": dec.Decision,
			"reason":   dec.Reason,
		})
	}
	log.Printf("audit: approval_resolved id=%s source=%s tool=%s decision=%s", id, entry.req.Source, entry.req.ToolName, dec.Decision)
	return nil
}

func (a *ApprovalService) List() []model.ApprovalRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]model.ApprovalRequest, 0, len(a.pending))
	for _, e := range a.pending {
		if !e.resolved {
			out = append(out, e.req)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Shutdown resolves all in-flight approvals with "ask" so desktop hooks finish cleanly.
func (a *ApprovalService) Shutdown() {
	a.mu.Lock()
	entries := make([]*pendingApproval, 0, len(a.pending))
	for id, e := range a.pending {
		if !e.resolved {
			e.resolved = true
			entries = append(entries, e)
		}
		delete(a.pending, id)
	}
	a.mu.Unlock()

	for _, e := range entries {
		e.ch <- model.ApprovalDecision{
			Decision: "ask",
			Reason:   "Antigravity Pocket shutting down; confirm on desktop",
		}
	}
}

// IsSensitiveToolTarget inspects ALL tool argument strings and returns true if any argument
// references dataDir (admin.secret, devices.json, secrets.json, admin.sock), brain/.system_generated,
// ~/.gemini, or credential paths - defending against a prompt-injected agent (H-2 / T-11).
func IsSensitiveToolTarget(args map[string]any, dataDir, appDataDir string) bool {
	if len(args) == 0 {
		return false
	}
	return model.ContainsSensitivePath(args, dataDir, appDataDir)
}

// ShouldPromptForTool checks configured tool matchers or defaults to intercepting non-read-only tools.
func ShouldPromptForTool(toolName string, matchers []string) bool {
	if len(matchers) > 0 {
		for _, m := range matchers {
			if m == "*" || strings.EqualFold(m, toolName) {
				return true
			}
		}
		return false
	}
	readOnly := map[string]bool{
		"read_file":            true,
		"view_file":            true,
		"view_file_outline":    true,
		"view_code_item":       true,
		"grep_search":          true,
		"find_by_name":         true,
		"list_dir":             true,
		"search_web":           true,
		"search_marketplace":   true,
		"list_plugin_accounts": true,
		"update_focus":         true,
		"update_steps":         true,
		"list_resources":       true,
		"read_resource":        true,
		"command_status":       true,
		"manage_subagents":     true,
	}
	return !readOnly[strings.ToLower(toolName)]
}

func newApprovalID() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "apr_" + hex.EncodeToString(buf)
}
