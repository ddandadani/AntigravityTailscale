package service

import (
	"context"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

type PreToolUseInput struct {
	ConversationID string `json:"conversationId"`
	Cwd            string `json:"cwd"`
	StepIdx        int    `json:"stepIdx"`
	ToolCall       struct {
		ID   string         `json:"id"`
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
}

type PreToolUseOutput struct {
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// HookService encapsulates Antigravity PreToolUse and lifecycle event hook business logic.
type HookService struct {
	cfg       *store.ConfigStore
	auth      *AuthService
	approvals *ApprovalService
	events    model.EventPublisher
	notifier  model.Notifier
}

func NewHookService(
	cfg *store.ConfigStore,
	auth *AuthService,
	approvals *ApprovalService,
	events model.EventPublisher,
	notifier model.Notifier,
) *HookService {
	return &HookService{
		cfg:       cfg,
		auth:      auth,
		approvals: approvals,
		events:    events,
		notifier:  notifier,
	}
}

func (h *HookService) SetEventPublisher(events model.EventPublisher) {
	h.events = events
}

// HandlePreToolUse enforces the Agent-as-Adversary sensitive path guard (H-2) BEFORE any
// read-only bypass, then gates eligible actions through ApprovalService when MobileApprovalMode is on.
func (h *HookService) HandlePreToolUse(ctx context.Context, in PreToolUseInput) PreToolUseOutput {
	// H-2: ALWAYS force desktop confirmation when ANY tool (even read_file/view_file)
	// attempts to touch pocketd's dataDir, admin.secret, .system_generated, or credential paths.
	if IsSensitiveToolTarget(in.ToolCall.Args, h.cfg.DataDir, h.cfg.AppDataDir) {
		return PreToolUseOutput{
			Decision: "ask",
			Reason:   "Sensitive Antigravity Pocket or credential path requires explicit desktop confirmation.",
		}
	}

	settings := h.cfg.Settings()
	if !settings.MobileApprovalMode || !h.auth.HasDevices() || !ShouldPromptForTool(in.ToolCall.Name, settings.ApprovalToolMatchers) {
		return PreToolUseOutput{}
	}

	timeout := time.Duration(settings.ApprovalTimeoutSec) * time.Second
	if timeout < 10*time.Second || timeout > 110*time.Second {
		timeout = 90 * time.Second
	}

	dec, _ := h.approvals.Request(ctx, model.ApprovalRequest{
		Source:         "hook",
		ConversationID: in.ConversationID,
		ToolName:       in.ToolCall.Name,
		Args:           model.TruncateHookArgs(in.ToolCall.Args, 32*1024),
		Cwd:            in.Cwd,
		StepIdx:        in.StepIdx,
	}, timeout)

	switch dec.Decision {
	case "allow":
		return PreToolUseOutput{
			Decision: "allow",
			Reason:   "Approved remotely via Antigravity Pocket",
		}
	case "deny":
		reason := model.TruncateUTF8(model.SanitizeDisplayString(dec.Reason), 240)
		if reason == "" {
			reason = "Denied remotely via Antigravity Pocket"
		}
		return PreToolUseOutput{
			Decision: "deny",
			Reason:   reason,
		}
	default:
		return PreToolUseOutput{
			Decision: "ask",
			Reason:   dec.Reason,
		}
	}
}

func (h *HookService) HandleLifecycleEvent(payload map[string]any) {
	eventName, _ := payload["hookEventName"].(string)
	convID, _ := payload["conversationId"].(string)

	if h.events != nil {
		h.events.Broadcast("hook.event", map[string]any{
			"event":          eventName,
			"conversationId": convID,
		})
	}

	if eventName == "Stop" && h.notifier != nil {
		termReason, _ := payload["terminationReason"].(string)
		title := "Antigravity finished"
		category := "done"
		body := "Agent turn completed."
		if termReason == "ERROR" {
			title = "Antigravity hit an error"
			category = "error"
			if errStr, ok := payload["error"].(string); ok && errStr != "" {
				body = model.SanitizeDisplayString(errStr)
			}
		} else if lastInput, ok := payload["lastUserInput"].(string); ok && lastInput != "" {
			cleaned := model.TruncateUTF8(model.SanitizeDisplayString(lastInput), 90)
			body = "Finished: " + cleaned
		}
		h.notifier.Send(context.Background(), model.Notification{
			Title:          title,
			Body:           body,
			Category:       category,
			ConversationID: convID,
			Priority:       "default",
		})
	}
}
