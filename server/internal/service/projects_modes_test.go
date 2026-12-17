package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/acp"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/app"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

func TestResolveModelSpecAndNormalizeMode(t *testing.T) {
	modelCases := []struct {
		name     string
		model    string
		thinking string
		want     string
		wantErr  error
	}{
		{
			name:     "neon xhigh",
			model:    "gemini-4-neon",
			thinking: "xhigh",
			want:     "gemini-4-neon-xhigh",
		},
		{
			name:     "carbon clamps xhigh to high",
			model:    "gemini-4-carbon",
			thinking: "xhigh",
			want:     "gemini-4-carbon-high",
		},
		{
			name:     "hydrogen low",
			model:    "gemini-4-hydrogen",
			thinking: "low",
			want:     "gemini-4-hydrogen-low",
		},
		{
			name:     "flash alias passes through",
			model:    "flash",
			thinking: "high",
			want:     "flash",
		},
		{
			name:     "empty model returns empty",
			model:    "",
			thinking: "high",
			want:     "",
		},
		{
			name:     "default model returns empty",
			model:    "default",
			thinking: "xhigh",
			want:     "",
		},
		{
			name:     "invalid model chars rejected",
			model:    "gemini-4-neon;rm -rf",
			thinking: "low",
			wantErr:  model.ErrBadRequest,
		},
		{
			name:     "invalid thinking rejected",
			model:    "gemini-4-neon",
			thinking: "ultra",
			wantErr:  model.ErrBadRequest,
		},
	}

	for _, tc := range modelCases {
		t.Run("model/"+tc.name, func(t *testing.T) {
			got, err := model.ResolveModelSpec(tc.model, tc.thinking)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ResolveModelSpec(%q, %q) err=%v, want %v", tc.model, tc.thinking, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveModelSpec(%q, %q) unexpected err: %v", tc.model, tc.thinking, err)
			}
			if got != tc.want {
				t.Fatalf("ResolveModelSpec(%q, %q) = %q, want %q", tc.model, tc.thinking, got, tc.want)
			}
		})
	}

	modeCases := []struct {
		raw     string
		want    string
		wantErr error
	}{
		{raw: "", want: "review"},
		{raw: "default", want: "review"},
		{raw: "review", want: "review"},
		{raw: "auto", want: "auto"},
		{raw: "turbo", want: "turbo"},
		{raw: "invalid-mode", wantErr: model.ErrBadRequest},
	}

	for _, tc := range modeCases {
		t.Run("mode/"+tc.raw, func(t *testing.T) {
			got, err := model.NormalizeExecutionMode(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NormalizeExecutionMode(%q) err=%v, want %v", tc.raw, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeExecutionMode(%q) unexpected err: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeExecutionMode(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestHostLocalAllowRemoteTurboBoundary(t *testing.T) {
	cfg := newTestConfigStore(t)

	notifSvc, err := NewNotificationService(cfg)
	if err != nil {
		t.Fatalf("NewNotificationService: %v", err)
	}
	t.Cleanup(notifSvc.Shutdown)

	authSvc, err := NewAuthService(cfg, nil, notifSvc, notifSvc)
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}
	apprSvc := NewApprovalService(cfg, nil, notifSvc)
	t.Cleanup(apprSvc.Shutdown)

	appClient := app.NewLSClient("", "", cfg.BrainDir)
	acpMgr, err := acp.NewManager(filepath.Join(cfg.DataDir, "acp_sessions.json"), nil, apprSvc, acp.Callbacks{})
	if err != nil {
		t.Fatalf("acp.NewManager: %v", err)
	}
	t.Cleanup(acpMgr.Shutdown)

	convSvc := NewConversationService(cfg, appClient, acpMgr, nil)
	hostSvc := NewHostService(cfg, appClient, acpMgr, authSvc, apprSvc, nil, nil)

	if cfg.Settings().AllowRemoteTurbo {
		t.Fatal("expected AllowRemoteTurbo to default to false")
	}

	// While AllowRemoteTurbo is false, turbo creation must be rejected with ErrForbidden.
	_, err = convSvc.Create(context.Background(), CreateConversationInput{
		Engine: "app",
		Title:  "Blocked Turbo",
		Mode:   "turbo",
	})
	if !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("Create(mode=turbo) with AllowRemoteTurbo=false err=%v, want ErrForbidden", err)
	}

	// Host-local config can enable AllowRemoteTurbo.
	enable := true
	updated, err := hostSvc.UpdateLocalConfig(HostLocalConfigPatch{
		AllowRemoteTurbo: &enable,
	})
	if err != nil {
		t.Fatalf("UpdateLocalConfig(enable): %v", err)
	}
	if !updated.AllowRemoteTurbo || !cfg.Settings().AllowRemoteTurbo {
		t.Fatal("expected AllowRemoteTurbo to be true after UpdateLocalConfig(true)")
	}

	// With AllowRemoteTurbo=true, Create passes the turbo policy gate (only fails on unavailable LS).
	_, err = convSvc.Create(context.Background(), CreateConversationInput{
		Engine: "app",
		Title:  "Allowed Turbo",
		Mode:   "turbo",
	})
	if errors.Is(err, model.ErrForbidden) {
		t.Fatalf("Create(mode=turbo) with AllowRemoteTurbo=true still returned ErrForbidden: %v", err)
	}

	// Host-local config can disable AllowRemoteTurbo again, immediately restoring the block.
	disable := false
	updated, err = hostSvc.UpdateLocalConfig(HostLocalConfigPatch{
		AllowRemoteTurbo: &disable,
	})
	if err != nil {
		t.Fatalf("UpdateLocalConfig(disable): %v", err)
	}
	if updated.AllowRemoteTurbo || cfg.Settings().AllowRemoteTurbo {
		t.Fatal("expected AllowRemoteTurbo to be false after UpdateLocalConfig(false)")
	}

	_, err = convSvc.Create(context.Background(), CreateConversationInput{
		Engine: "app",
		Title:  "Re-blocked Turbo",
		Mode:   "turbo",
	})
	if !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("Create(mode=turbo) after disabling AllowRemoteTurbo err=%v, want ErrForbidden", err)
	}
}

func TestPaginateSteps_ReturnsLatestTailAndSupportsBeforeStep(t *testing.T) {
	all := make([]model.MessageStep, 350)
	for i := range all {
		all[i] = model.MessageStep{StepIndex: i, Role: "assistant", Content: "step"}
	}

	// Initial load (afterStep=-1, beforeStep=-1) returns the latest 200 steps (150..349).
	page, hasMore := paginateSteps(all, -1, -1, 200)
	if len(page) != 200 || !hasMore {
		t.Fatalf("initial tail: len=%d hasMore=%v, want 200 true", len(page), hasMore)
	}
	if page[0].StepIndex != 150 || page[len(page)-1].StepIndex != 349 {
		t.Fatalf("initial tail bounds: [%d..%d], want [150..349]", page[0].StepIndex, page[len(page)-1].StepIndex)
	}

	// Loading earlier steps before 150 returns 0..149 with hasMore=false.
	older, olderMore := paginateSteps(all, -1, 150, 200)
	if len(older) != 150 || olderMore {
		t.Fatalf("beforeStep=150: len=%d hasMore=%v, want 150 false", len(older), olderMore)
	}
	if older[0].StepIndex != 0 || older[len(older)-1].StepIndex != 149 {
		t.Fatalf("beforeStep=150 bounds: [%d..%d], want [0..149]", older[0].StepIndex, older[len(older)-1].StepIndex)
	}

	// Smaller page size beforeStep=150 returns 50..149 with hasMore=true.
	olderChunk, chunkMore := paginateSteps(all, -1, 150, 100)
	if len(olderChunk) != 100 || !chunkMore {
		t.Fatalf("beforeStep=150 limit=100: len=%d hasMore=%v, want 100 true", len(olderChunk), chunkMore)
	}
	if olderChunk[0].StepIndex != 50 || olderChunk[len(olderChunk)-1].StepIndex != 149 {
		t.Fatalf("beforeStep=150 limit=100 bounds: [%d..%d], want [50..149]", olderChunk[0].StepIndex, olderChunk[len(olderChunk)-1].StepIndex)
	}

	// Forward tailing with afterStep=340 returns 341..349 with hasMore=false.
	tail, tailMore := paginateSteps(all, 340, -1, 200)
	if len(tail) != 9 || tailMore {
		t.Fatalf("afterStep=340: len=%d hasMore=%v, want 9 false", len(tail), tailMore)
	}
	if tail[0].StepIndex != 341 || tail[len(tail)-1].StepIndex != 349 {
		t.Fatalf("afterStep=340 bounds: [%d..%d], want [341..349]", tail[0].StepIndex, tail[len(tail)-1].StepIndex)
	}
}

func TestConversationService_UpdateModelAndModeEnforcesTurboPolicy(t *testing.T) {
	cfg := newTestConfigStore(t)
	appClient := app.NewLSClient("", "", cfg.BrainDir)
	acpMgr, err := acp.NewManager(filepath.Join(cfg.DataDir, "acp_sessions.json"), nil, nil, acp.Callbacks{})
	if err != nil {
		t.Fatalf("acp.NewManager: %v", err)
	}
	defer acpMgr.Shutdown()

	convSvc := NewConversationService(cfg, appClient, acpMgr, nil)

	// Host-gated turbo must be rejected on Update() and ContinueInACP() when AllowRemoteTurbo is false.
	turbo := "turbo"
	_, err = convSvc.Update(context.Background(), "acp_nonexistent", UpdateConversationInput{
		Mode: &turbo,
	})
	if !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("Update(mode=turbo) with AllowRemoteTurbo=false err=%v, want ErrForbidden", err)
	}

	_, err = convSvc.ContinueInACP(context.Background(), "conv-123", "", "gemini-4-neon", "high", "turbo", "hello")
	if !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("ContinueInACP(mode=turbo) with AllowRemoteTurbo=false err=%v, want ErrForbidden", err)
	}

	// Invalid model specs must be rejected cleanly on Update().
	badModel := "gemini-4-neon;whoami"
	_, err = convSvc.Update(context.Background(), "acp_nonexistent", UpdateConversationInput{
		Model: &badModel,
	})
	if !errors.Is(err, model.ErrBadRequest) {
		t.Fatalf("Update(badModel) err=%v, want ErrBadRequest", err)
	}
}
