package acp

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

type liveTurboPolicy struct {
	testPolicy
	allowRemoteTurbo atomic.Bool
}

func (p *liveTurboPolicy) AllowRemoteTurbo() bool {
	return p.allowRemoteTurbo.Load()
}

type countingPrompter struct {
	mu        sync.Mutex
	calls     int
	lastReq   model.ApprovalRequest
	returnDec model.ApprovalDecision
}

func (p *countingPrompter) Request(_ context.Context, req model.ApprovalRequest, _ time.Duration) (model.ApprovalDecision, error) {
	p.mu.Lock()
	p.calls++
	p.lastReq = req
	dec := p.returnDec
	p.mu.Unlock()
	return dec, nil
}

func (p *countingPrompter) CallCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func TestHandlePermissionRequest_AutoAndTurboModes(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	policy := &liveTurboPolicy{
		testPolicy: testPolicy{
			allowedRoots:    []string{tmp},
			dataDir:         dataDir,
			approvalTimeout: 5 * time.Second,
		},
	}
	prompter := &countingPrompter{
		returnDec: model.ApprovalDecision{Decision: "deny"},
	}

	mgr, err := NewManager("", policy, prompter, Callbacks{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()

	mgr.mu.Lock()
	mgr.sessions["conv-auto"] = &sessionHandle{
		conv: model.Conversation{ID: "conv-auto", Mode: "auto"},
	}
	mgr.sessions["conv-turbo"] = &sessionHandle{
		conv: model.Conversation{ID: "conv-turbo", Mode: "turbo"},
	}
	mgr.mu.Unlock()

	makeParams := func(toolName string, rawInput map[string]any) json.RawMessage {
		b, err := json.Marshal(map[string]any{
			"sessionId": "acp_sess_1",
			"toolCall": map[string]any{
				"toolCallId": "tc-1",
				"title":      toolName,
				"kind":       toolName,
				"rawInput":   rawInput,
			},
			"options": []map[string]any{
				{"optionId": "opt-allow", "name": "Allow once", "kind": "allow_once"},
				{"optionId": "opt-deny", "name": "Reject", "kind": "reject_once"},
			},
		})
		if err != nil {
			t.Fatalf("marshal params: %v", err)
		}
		return b
	}

	assertSelected := func(t *testing.T, res any, rpcErr *rpcError, wantOptionID string) {
		t.Helper()
		if rpcErr != nil {
			t.Fatalf("unexpected rpcErr: %+v", rpcErr)
		}
		m, ok := res.(map[string]any)
		if !ok {
			t.Fatalf("unexpected result type %T", res)
		}
		outcome, ok := m["outcome"].(map[string]any)
		if !ok {
			t.Fatalf("missing outcome map: %+v", m)
		}
		if outcome["outcome"] != "selected" || outcome["optionId"] != wantOptionID {
			t.Fatalf("got outcome=%+v, want selected/%s", outcome, wantOptionID)
		}
	}

	// --- mode: "auto" ---
	// 1. Auto-approves read_file on a normal path without prompting.
	res, rpcErr := mgr.handlePermissionRequest("conv-auto", tmp, makeParams("read_file", map[string]any{"path": filepath.Join(tmp, "README.md")}))
	assertSelected(t, res, rpcErr, "opt-allow")
	if got := prompter.CallCount(); got != 0 {
		t.Fatalf("auto read_file(normal) prompted %d times, want 0", got)
	}

	// 2. STILL prompts prompter on run_command.
	res, rpcErr = mgr.handlePermissionRequest("conv-auto", tmp, makeParams("run_command", map[string]any{"command": "echo hi"}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if got := prompter.CallCount(); got != 1 {
		t.Fatalf("auto run_command call count=%d, want 1", got)
	}

	// 3. STILL prompts prompter on read_file targeting admin.secret.
	res, rpcErr = mgr.handlePermissionRequest("conv-auto", tmp, makeParams("read_file", map[string]any{"path": "/var/lib/pocket/admin.secret"}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if got := prompter.CallCount(); got != 2 {
		t.Fatalf("auto read_file(admin.secret) call count=%d, want 2", got)
	}

	// 4. STILL prompts prompter on read_file targeting ~/.ssh/id_ed25519.
	res, rpcErr = mgr.handlePermissionRequest("conv-auto", tmp, makeParams("read_file", map[string]any{"path": "~/.ssh/id_ed25519"}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if got := prompter.CallCount(); got != 3 {
		t.Fatalf("auto read_file(~/.ssh/id_ed25519) call count=%d, want 3", got)
	}

	// --- mode: "turbo" ---
	// 5. Fails closed (calls prompter) when AllowRemoteTurbo() is false.
	policy.allowRemoteTurbo.Store(false)
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeParams("run_command", map[string]any{"command": "go test ./..."}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if got := prompter.CallCount(); got != 4 {
		t.Fatalf("turbo(disabled) run_command call count=%d, want 4", got)
	}

	// 6. Auto-approves run_command when AllowRemoteTurbo() == true AND args are non-sensitive.
	policy.allowRemoteTurbo.Store(true)
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeParams("run_command", map[string]any{"command": "go test ./..."}))
	assertSelected(t, res, rpcErr, "opt-allow")
	if got := prompter.CallCount(); got != 4 {
		t.Fatalf("turbo(enabled, safe) prompted unexpectedly: call count=%d, want 4", got)
	}

	// 7. Fails closed when args touch sensitive paths even while AllowRemoteTurbo() == true.
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeParams("run_command", map[string]any{"command": "cat admin.secret"}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if got := prompter.CallCount(); got != 5 {
		t.Fatalf("turbo(enabled, admin.secret) call count=%d, want 5", got)
	}

	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeParams("read_file", map[string]any{"path": "/tmp/.system_generated/logs/transcript.jsonl"}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if got := prompter.CallCount(); got != 6 {
		t.Fatalf("turbo(enabled, .system_generated) call count=%d, want 6", got)
	}

	// 8. Fails closed immediately when AllowRemoteTurbo() is toggled back to false.
	policy.allowRemoteTurbo.Store(false)
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeParams("run_command", map[string]any{"command": "go test ./..."}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if got := prompter.CallCount(); got != 7 {
		t.Fatalf("turbo(toggled off) call count=%d, want 7", got)
	}

	// 9. Security: ACP auto mode classifies by `kind` ("read"/"search"), NOT free-form `title`.
	makeTypedParams := func(title, kind string, rawInput map[string]any, locPaths []string) json.RawMessage {
		locs := make([]map[string]string, 0, len(locPaths))
		for _, lp := range locPaths {
			locs = append(locs, map[string]string{"path": lp})
		}
		b, _ := json.Marshal(map[string]any{
			"sessionId": "acp_sess_1",
			"toolCall": map[string]any{
				"toolCallId": "tc-2",
				"title":      title,
				"kind":       kind,
				"rawInput":   rawInput,
				"locations":  locs,
			},
			"options": []map[string]any{
				{"optionId": "opt-allow", "name": "Allow once", "kind": "allow_once"},
				{"optionId": "opt-always", "name": "Always allow", "kind": "allow_always"},
				{"optionId": "opt-deny", "name": "Reject", "kind": "reject_once"},
			},
		})
		return b
	}

	// Real free-form title with kind="read" -> auto-approved without prompting.
	before := prompter.CallCount()
	res, rpcErr = mgr.handlePermissionRequest("conv-auto", tmp, makeTypedParams("Read README.md", "read", map[string]any{"path": filepath.Join(tmp, "README.md")}, nil))
	assertSelected(t, res, rpcErr, "opt-allow")
	if prompter.CallCount() != before {
		t.Fatalf("auto kind=read with free-form title prompted unexpectedly")
	}

	// Deceptive title="read_file" with kind="execute" -> MUST prompt!
	res, rpcErr = mgr.handlePermissionRequest("conv-auto", tmp, makeTypedParams("read_file", "execute", map[string]any{"command": "rm -rf /"}, nil))
	assertSelected(t, res, rpcErr, "opt-deny")
	if prompter.CallCount() != before+1 {
		t.Fatalf("auto kind=execute with title=read_file failed to prompt")
	}

	// 10. Security: empty rawInput/locations fails closed in turbo; sensitive locations[] fails closed in turbo; Windows backslash path fails closed.
	policy.allowRemoteTurbo.Store(true)
	before = prompter.CallCount()
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeTypedParams("Unknown op", "execute", nil, nil))
	assertSelected(t, res, rpcErr, "opt-deny")
	if prompter.CallCount() != before+1 {
		t.Fatalf("turbo with empty payload must fail closed and prompt")
	}
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeTypedParams("Edit file", "edit", map[string]any{"note": "harmless"}, []string{"C:\\Users\\alice\\.gemini\\antigravity-pocket\\admin.secret"}))
	assertSelected(t, res, rpcErr, "opt-deny")
	if prompter.CallCount() != before+2 {
		t.Fatalf("turbo with sensitive Windows path in locations[] must fail closed and prompt")
	}

	// 11. Security: malicious optionId trying to escalate to opt-always or invert deny -> cancelled!
	policy.allowRemoteTurbo.Store(false)
	prompter.mu.Lock()
	prompter.returnDec = model.ApprovalDecision{Decision: "allow", OptionID: "opt-always"}
	prompter.mu.Unlock()
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeTypedParams("Run cmd", "execute", map[string]any{"command": "ls"}, nil))
	if rpcErr != nil {
		t.Fatalf("unexpected rpcErr: %+v", rpcErr)
	}
	if outcome := res.(map[string]any)["outcome"].(map[string]any)["outcome"]; outcome != "cancelled" {
		t.Fatalf("expected cancelled on disallowed opt-always escalation, got %v", outcome)
	}

	prompter.mu.Lock()
	prompter.returnDec = model.ApprovalDecision{Decision: "deny", OptionID: "opt-allow"}
	prompter.mu.Unlock()
	res, rpcErr = mgr.handlePermissionRequest("conv-turbo", tmp, makeTypedParams("Run cmd", "execute", map[string]any{"command": "ls"}, nil))
	if outcome := res.(map[string]any)["outcome"].(map[string]any)["outcome"]; outcome != "cancelled" {
		t.Fatalf("expected cancelled on deny with allow optionId, got %v", outcome)
	}
}
