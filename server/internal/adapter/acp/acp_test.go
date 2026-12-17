package acp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

func isACPHelperProcess() bool {
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) && os.Args[i+1] == "acp-helper" {
			return true
		}
	}
	return false
}

// TestHelperACPProcess acts as a hermetic JSON-RPC 2.0 `agy acp` subprocess when invoked
// with `-- acp-helper`. When run normally by `go test`, it returns immediately.
func TestHelperACPProcess(t *testing.T) {
	if !isACPHelperProcess() {
		return
	}

	var writeMu sync.Mutex
	sendJSON := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			return
		}
		writeMu.Lock()
		_, _ = os.Stdout.Write(append(b, '\n'))
		writeMu.Unlock()
	}

	var stateMu sync.Mutex
	loadedSessionID := ""
	nextSessionNum := 0
	var cancelChMu sync.Mutex
	var activeCancelCh chan struct{}

	pendMu := sync.Mutex{}
	pendingClientReplies := make(map[string]chan rpcMessage)
	var nextServerReqID int64 = 9000

	callClient := func(method string, params any) (json.RawMessage, error) {
		pendMu.Lock()
		nextServerReqID++
		id := nextServerReqID
		idKey := strconv.FormatInt(id, 10)
		ch := make(chan rpcMessage, 1)
		pendingClientReplies[idKey] = ch
		pendMu.Unlock()

		sendJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})

		select {
		case resp := <-ch:
			if resp.Error != nil {
				return nil, resp.Error
			}
			return resp.Result, nil
		case <-time.After(5 * time.Second):
			return nil, errors.New("timeout waiting for client permission reply")
		}
	}

	sendUpdate := func(sessionID string, update map[string]any) {
		sendJSON(map[string]any{
			"jsonrpc": "2.0",
			"method":  "session/update",
			"params": map[string]any{
				"sessionId": sessionID,
				"update":    update,
			},
		})
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var wg sync.WaitGroup
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg rpcMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			continue
		}

		// Response to server->client request (e.g., session/request_permission).
		if msg.Method == "" && len(msg.ID) > 0 {
			idKey := strings.TrimSpace(string(msg.ID))
			pendMu.Lock()
			ch, ok := pendingClientReplies[idKey]
			if ok {
				delete(pendingClientReplies, idKey)
			}
			pendMu.Unlock()
			if ok {
				ch <- msg
			}
			continue
		}

		switch msg.Method {
		case "initialize":
			sendJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"protocolVersion": 1,
					"capabilities":    map[string]any{},
				},
			})

		case "session/new":
			stateMu.Lock()
			nextSessionNum++
			sid := fmt.Sprintf("acp_sess_%d", nextSessionNum)
			stateMu.Unlock()
			sendJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result":  map[string]any{"sessionId": sid},
			})

		case "session/load":
			var p struct {
				SessionID string `json:"sessionId"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			stateMu.Lock()
			loadedSessionID = p.SessionID
			stateMu.Unlock()
			sendJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result":  map[string]any{"sessionId": p.SessionID},
			})

		case "session/cancel":
			cancelChMu.Lock()
			if activeCancelCh != nil {
				close(activeCancelCh)
				activeCancelCh = nil
			}
			cancelChMu.Unlock()

		case "session/prompt":
			reqID := msg.ID
			rawParams := msg.Params
			wg.Add(1)
			go func() {
				defer wg.Done()
				var p struct {
					SessionID string `json:"sessionId"`
					Prompt    []struct {
						Type string `json:"type"`
						Text string `json:"text"`
					} `json:"prompt"`
				}
				_ = json.Unmarshal(rawParams, &p)
				promptText := ""
				if len(p.Prompt) > 0 {
					promptText = p.Prompt[0].Text
				}

				switch promptText {
				case "dump-env":
					keys := make([]string, 0, len(os.Environ()))
					for _, kv := range os.Environ() {
						if k, _, ok := strings.Cut(kv, "="); ok {
							keys = append(keys, k)
						}
					}
					b, _ := json.Marshal(keys)
					sendUpdate(p.SessionID, map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content":       map[string]any{"text": string(b)},
					})
					sendJSON(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{}})

				case "full-flow":
					sendUpdate(p.SessionID, map[string]any{
						"sessionUpdate": "agent_thought_chunk",
						"content":       map[string]any{"text": "Thinking step..."},
					})
					sendUpdate(p.SessionID, map[string]any{
						"sessionUpdate": "tool_call",
						"toolCallId":    "tc-1",
						"title":         "write_to_file",
						"status":        "running",
						"rawInput":      map[string]any{"path": "hello.txt"},
					})

					res, err := callClient("session/request_permission", map[string]any{
						"sessionId": p.SessionID,
						"toolCall": map[string]any{
							"toolCallId": "tc-1",
							"title":      "write_to_file",
							"kind":       "edit",
							"rawInput":   map[string]any{"path": "hello.txt"},
						},
						"options": []map[string]any{
							{"optionId": "opt-once", "name": "Allow once", "kind": "allow_once"},
							{"optionId": "opt-always", "name": "Allow always", "kind": "allow_always"},
							{"optionId": "opt-deny", "name": "Reject", "kind": "reject_once"},
						},
					})
					chosen := "err"
					if err == nil {
						var permRes struct {
							Outcome struct {
								Outcome  string `json:"outcome"`
								OptionID string `json:"optionId"`
							} `json:"outcome"`
						}
						if json.Unmarshal(res, &permRes) == nil {
							chosen = permRes.Outcome.Outcome + ":" + permRes.Outcome.OptionID
						}
					}

					sendUpdate(p.SessionID, map[string]any{
						"sessionUpdate": "tool_call_update",
						"toolCallId":    "tc-1",
						"status":        "completed",
						"rawOutput":     chosen,
					})
					sendUpdate(p.SessionID, map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content":       map[string]any{"text": "Completed with " + chosen},
					})
					sendJSON(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{}})

				case "slow-cancel":
					ch := make(chan struct{})
					cancelChMu.Lock()
					activeCancelCh = ch
					cancelChMu.Unlock()

					select {
					case <-ch:
						sendUpdate(p.SessionID, map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"text": "turn-canceled"},
						})
					case <-time.After(4 * time.Second):
						sendUpdate(p.SessionID, map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"text": "turn-timeout"},
						})
					}
					sendJSON(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{}})

				case "spawn-grandchild":
					cmd := exec.Command("sleep", "60")
					if err := cmd.Start(); err != nil {
						sendJSON(map[string]any{"jsonrpc": "2.0", "id": reqID, "error": map[string]any{"code": -32000, "message": err.Error()}})
						return
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						_ = cmd.Wait()
					}()
					sendUpdate(p.SessionID, map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content":       map[string]any{"text": fmt.Sprintf("grandchild_pid=%d", cmd.Process.Pid)},
					})
					sendJSON(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{}})

				default:
					stateMu.Lock()
					lid := loadedSessionID
					stateMu.Unlock()
					sendUpdate(p.SessionID, map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content":       map[string]any{"text": fmt.Sprintf("echo:%s|loaded:%s", promptText, lid)},
					})
					sendJSON(map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{}})
				}
			}()
		}
	}
	wg.Wait()
	os.Exit(0)
}

type testPolicy struct {
	agyBinary                string
	allowedRoots             []string
	dataDir                  string
	approvalTimeout          time.Duration
	allowRemoteAlwaysApprove bool
}

func (p testPolicy) AgyBinary() string                { return p.agyBinary }
func (p testPolicy) AllowedWorkspaceRoots() []string  { return p.allowedRoots }
func (p testPolicy) DataDir() string                  { return p.dataDir }
func (p testPolicy) ApprovalTimeout() time.Duration   { return p.approvalTimeout }
func (p testPolicy) AllowRemoteAlwaysApprove() bool   { return p.allowRemoteAlwaysApprove }

type mockPrompter struct {
	mu           sync.Mutex
	lastReq      model.ApprovalRequest
	returnDec    model.ApprovalDecision
	returnErr    error
	requestedCh  chan model.ApprovalRequest
}

func (p *mockPrompter) Request(ctx context.Context, req model.ApprovalRequest, timeout time.Duration) (model.ApprovalDecision, error) {
	p.mu.Lock()
	p.lastReq = req
	dec := p.returnDec
	err := p.returnErr
	ch := p.requestedCh
	p.mu.Unlock()
	if ch != nil {
		select {
		case ch <- req:
		default:
		}
	}
	return dec, err
}

func helperCommandFactory(ctx context.Context, _, cwd string) *exec.Cmd {
	exe, _ := os.Executable()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestHelperACPProcess$", "--", "acp-helper")
	if cwd != "" {
		cmd.Dir = cwd
	}
	// Intentionally leave cmd.Env nil so Manager.ensureProcess invokes BuildScrubbedEnv().
	return cmd
}

func TestValidateCwd_SEC10_RejectsSensitiveAndOutsidePaths(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	projectDir := filepath.Join(fakeHome, "projects", "my-app")
	sshDir := filepath.Join(fakeHome, ".ssh")
	sshSub := filepath.Join(sshDir, "sub")
	geminiDir := filepath.Join(fakeHome, ".gemini")
	dataDir := filepath.Join(geminiDir, "antigravity-pocket")
	outsideDir := t.TempDir()
	allowedRoot := filepath.Join(fakeHome, "projects")

	for _, d := range []string{projectDir, sshSub, dataDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	escapeLink := filepath.Join(allowedRoot, "escape")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// Valid project inside allowedWorkspaceRoots succeeds and returns canonical path.
	got, err := ValidateCwd(projectDir, []string{allowedRoot}, dataDir)
	if err != nil {
		t.Fatalf("ValidateCwd(valid) unexpected error: %v", err)
	}
	wantCanon, _ := filepath.EvalSymlinks(projectDir)
	if got != wantCanon {
		t.Fatalf("ValidateCwd(valid) = %q, want %q", got, wantCanon)
	}

	rejected := []struct {
		name string
		cwd  string
		root []string
	}{
		{"/etc", "/etc", []string{allowedRoot}},
		{"~/.ssh", "~/.ssh", []string{fakeHome}},
		{"~/.ssh/sub", "~/.ssh/sub", []string{fakeHome}},
		{"~/.gemini", "~/.gemini", []string{fakeHome}},
		{"case-folded ~/.SSH", filepath.Join(fakeHome, ".SSH"), []string{fakeHome}},
		{"symlink escaping allowedWorkspaceRoots", escapeLink, []string{allowedRoot}},
		{"nonexistent dir", filepath.Join(allowedRoot, "does-not-exist"), []string{allowedRoot}},
		{"outside allowedRoots", outsideDir, []string{allowedRoot}},
		{"dataDir itself", dataDir, []string{fakeHome}},
		{"$HOME root with empty allowedRoots", fakeHome, nil},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if res, err := ValidateCwd(tc.cwd, tc.root, dataDir); err == nil {
				t.Fatalf("ValidateCwd(%q) unexpectedly succeeded with %q", tc.cwd, res)
			}
		})
	}
}

func TestACPManager_SEC17_EnvScrubbedInChildProcess(t *testing.T) {
	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "proj")
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatalf("mkdir projectDir: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "secret-csrf-token-999")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:45555")
	t.Setenv("POCKETD_ADMIN_SECRET", "secret-admin-999")
	t.Setenv("POCKETD_DATA_DIR", dataDir)

	turnDone := make(chan string, 1)
	var stepMu sync.Mutex
	var lastContent string
	mgr, err := NewManager(
		filepath.Join(dataDir, "acp_sessions.json"),
		testPolicy{allowedRoots: []string{tmp}, dataDir: dataDir, approvalTimeout: 5 * time.Second},
		nil,
		Callbacks{
			OnStepAdded: func(_ string, step model.MessageStep) {
				if step.Role == "assistant" {
					stepMu.Lock()
					lastContent = step.Content
					stepMu.Unlock()
				}
			},
			OnTurnFinished: func(_ model.Conversation, errMsg string) {
				turnDone <- errMsg
			},
		},
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()
	mgr.SetCommandFactory(helperCommandFactory)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conv, err := mgr.CreateSession(ctx, CreateSessionOptions{
		Cwd:           projectDir,
		InitialPrompt: "dump-env",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if conv.ID == "" {
		t.Fatalf("expected non-empty conversation ID")
	}

	select {
	case errMsg := <-turnDone:
		if errMsg != "" {
			t.Fatalf("turn finished with error: %s", errMsg)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for dump-env turn")
	}

	stepMu.Lock()
	rawKeys := lastContent
	stepMu.Unlock()

	var envKeys []string
	if err := json.Unmarshal([]byte(rawKeys), &envKeys); err != nil {
		t.Fatalf("unmarshal child env keys %q: %v", rawKeys, err)
	}
	for _, k := range envKeys {
		if k == "ANTIGRAVITY_CSRF_TOKEN" || k == "ANTIGRAVITY_LS_ADDRESS" || strings.HasPrefix(k, "POCKETD_") {
			t.Fatalf("SEC-17 violation: leaked sensitive env var %q into ACP child process (all keys: %v)", k, envKeys)
		}
	}
}

func TestACPManager_FUNC04_FullLifecyclePermissionCancelAndLoad(t *testing.T) {
	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "proj")
	dataDir := filepath.Join(tmp, "data")
	statePath := filepath.Join(dataDir, "acp_sessions.json")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatalf("mkdir projectDir: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	// Verify AllowRemoteAlwaysApprove=false strips allow_always and downgrades allow_always decisions.
	prompter := &mockPrompter{
		returnDec:   model.ApprovalDecision{Decision: "allow_always"},
		requestedCh: make(chan model.ApprovalRequest, 4),
	}

	var mu sync.Mutex
	var deltas []model.StreamDelta
	turnDone := make(chan string, 4)

	mgr, err := NewManager(
		statePath,
		testPolicy{
			allowedRoots:             []string{tmp},
			dataDir:                  dataDir,
			approvalTimeout:          5 * time.Second,
			allowRemoteAlwaysApprove: false,
		},
		prompter,
		Callbacks{
			OnDelta: func(d model.StreamDelta) {
				mu.Lock()
				deltas = append(deltas, d)
				mu.Unlock()
			},
			OnTurnFinished: func(_ model.Conversation, errMsg string) {
				turnDone <- errMsg
			},
		},
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.SetCommandFactory(helperCommandFactory)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conv, err := mgr.CreateSession(ctx, CreateSessionOptions{
		Title: "Full ACP Test",
		Cwd:   projectDir,
	})
	if err != nil {
		mgr.Shutdown()
		t.Fatalf("CreateSession: %v", err)
	}

	if err := mgr.SendMessage(ctx, conv.ID, "full-flow"); err != nil {
		mgr.Shutdown()
		t.Fatalf("SendMessage(full-flow): %v", err)
	}

	select {
	case errMsg := <-turnDone:
		if errMsg != "" {
			mgr.Shutdown()
			t.Fatalf("full-flow error: %s", errMsg)
		}
	case <-ctx.Done():
		mgr.Shutdown()
		t.Fatalf("timed out waiting for full-flow")
	}

	// Verify allow_always option was stripped from ApprovalRequest.Options.
	select {
	case req := <-prompter.requestedCh:
		for _, opt := range req.Options {
			if opt.Kind == "allow_always" {
				mgr.Shutdown()
				t.Fatalf("expected allow_always option to be stripped when AllowRemoteAlwaysApprove=false")
			}
		}
	default:
		mgr.Shutdown()
		t.Fatalf("expected PermissionPrompter.Request to be called")
	}

	// Verify streamed thinking, text, tool_call, and downgraded optionId ("opt-once", never "opt-always").
	_, steps, err := mgr.GetConversation(conv.ID)
	if err != nil || len(steps) < 2 {
		mgr.Shutdown()
		t.Fatalf("GetConversation = (len=%d, err=%v)", len(steps), err)
	}
	lastStep := steps[len(steps)-1]
	if lastStep.Thinking != "Thinking step..." {
		mgr.Shutdown()
		t.Fatalf("unexpected Thinking: %q", lastStep.Thinking)
	}
	if !strings.Contains(lastStep.Content, "selected:opt-once") {
		mgr.Shutdown()
		t.Fatalf("expected downgraded opt-once in content, got %q", lastStep.Content)
	}
	if len(lastStep.ToolCalls) != 1 || lastStep.ToolCalls[0].Output != "selected:opt-once" {
		mgr.Shutdown()
		t.Fatalf("unexpected ToolCalls: %+v", lastStep.ToolCalls)
	}

	// Verify session/cancel interrupts an active turn cleanly.
	if err := mgr.SendMessage(ctx, conv.ID, "slow-cancel"); err != nil {
		mgr.Shutdown()
		t.Fatalf("SendMessage(slow-cancel): %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := mgr.Cancel(ctx, conv.ID); err != nil {
		mgr.Shutdown()
		t.Fatalf("Cancel: %v", err)
	}
	select {
	case errMsg := <-turnDone:
		if errMsg != "" {
			mgr.Shutdown()
			t.Fatalf("slow-cancel error: %s", errMsg)
		}
	case <-ctx.Done():
		mgr.Shutdown()
		t.Fatalf("timed out waiting for slow-cancel")
	}

	_, stepsAfterCancel, _ := mgr.GetConversation(conv.ID)
	if !strings.Contains(stepsAfterCancel[len(stepsAfterCancel)-1].Content, "turn-canceled") {
		mgr.Shutdown()
		t.Fatalf("expected turn-canceled step, got %+v", stepsAfterCancel[len(stepsAfterCancel)-1])
	}

	mgr.Shutdown()

	// Verify session/load on reload from persisted acp_sessions.json.
	turnDone2 := make(chan string, 2)
	mgr2, err := NewManager(
		statePath,
		testPolicy{allowedRoots: []string{tmp}, dataDir: dataDir, approvalTimeout: 5 * time.Second},
		prompter,
		Callbacks{
			OnTurnFinished: func(_ model.Conversation, errMsg string) {
				turnDone2 <- errMsg
			},
		},
	)
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	defer mgr2.Shutdown()
	mgr2.SetCommandFactory(helperCommandFactory)

	if err := mgr2.SendMessage(ctx, conv.ID, "after-load"); err != nil {
		t.Fatalf("SendMessage(after-load): %v", err)
	}
	select {
	case errMsg := <-turnDone2:
		if errMsg != "" {
			t.Fatalf("after-load error: %s", errMsg)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for after-load")
	}
	_, stepsReloaded, err := mgr2.GetConversation(conv.ID)
	if err != nil {
		t.Fatalf("GetConversation reloaded: %v", err)
	}
	lastReloaded := stepsReloaded[len(stepsReloaded)-1].Content
	if !strings.Contains(lastReloaded, "echo:after-load|loaded:acp_sess_1") {
		t.Fatalf("expected session/load to restore acp_sess_1, got %q", lastReloaded)
	}

	mu.Lock()
	hasThoughtDelta := slices.ContainsFunc(deltas, func(d model.StreamDelta) bool { return d.Kind == "thinking" })
	hasTextDelta := slices.ContainsFunc(deltas, func(d model.StreamDelta) bool { return d.Kind == "text" })
	mu.Unlock()
	if !hasThoughtDelta || !hasTextDelta {
		t.Fatalf("expected both thinking and text stream deltas, got %+v", deltas)
	}
}

func TestACPManager_SEC25_ParallelCapContentionAndProcessGroupKill(t *testing.T) {
	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "proj")
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatalf("mkdir projectDir: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	turnDone := make(chan model.Conversation, 4)
	mgr, err := NewManager(
		filepath.Join(dataDir, "acp_sessions.json"),
		testPolicy{allowedRoots: []string{tmp}, dataDir: dataDir, approvalTimeout: 5 * time.Second},
		nil,
		Callbacks{
			OnTurnFinished: func(c model.Conversation, _ string) {
				turnDone <- c
			},
		},
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.SetCommandFactory(helperCommandFactory)
	mgr.SetMaxProcesses(2)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const total = 6
	var wg sync.WaitGroup
	var mu sync.Mutex
	var createdIDs []string
	var tooManyCount int
	var otherErrs []error

	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := mgr.CreateSession(ctx, CreateSessionOptions{Cwd: projectDir})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				createdIDs = append(createdIDs, c.ID)
			} else if errors.Is(err, model.ErrTooManyProcesses) {
				tooManyCount++
			} else {
				otherErrs = append(otherErrs, err)
			}
		}()
	}
	wg.Wait()

	if len(otherErrs) > 0 {
		mgr.Shutdown()
		t.Fatalf("unexpected errors during concurrent CreateSession: %v", otherErrs)
	}
	if len(createdIDs) != 2 || tooManyCount != 4 {
		mgr.Shutdown()
		t.Fatalf("expected 2 succeeded and 4 ErrTooManyProcesses, got succeeded=%d tooMany=%d", len(createdIDs), tooManyCount)
	}
	if got := mgr.ActiveProcessCount(); got != 2 {
		mgr.Shutdown()
		t.Fatalf("ActiveProcessCount() = %d, want 2", got)
	}

	// Spawn a grandchild process inside one ACP session's process group and verify Shutdown() kills it.
	if err := mgr.SendMessage(ctx, createdIDs[0], "spawn-grandchild"); err != nil {
		mgr.Shutdown()
		t.Fatalf("SendMessage(spawn-grandchild): %v", err)
	}
	select {
	case <-turnDone:
	case <-ctx.Done():
		mgr.Shutdown()
		t.Fatalf("timed out waiting for spawn-grandchild")
	}

	_, steps, err := mgr.GetConversation(createdIDs[0])
	if err != nil || len(steps) == 0 {
		mgr.Shutdown()
		t.Fatalf("GetConversation failed: %v", err)
	}
	last := steps[len(steps)-1].Content
	_, pidStr, ok := strings.Cut(last, "grandchild_pid=")
	if !ok {
		mgr.Shutdown()
		t.Fatalf("expected grandchild_pid= in %q", last)
	}
	grandchildPID, err := strconv.Atoi(strings.TrimSpace(pidStr))
	if err != nil || grandchildPID <= 0 {
		mgr.Shutdown()
		t.Fatalf("invalid grandchild PID %q: %v", pidStr, err)
	}

	if runtime.GOOS != "windows" {
		if !isProcessAlive(grandchildPID) {
			mgr.Shutdown()
			t.Fatalf("expected grandchild PID %d to be alive before Shutdown", grandchildPID)
		}
	}

	mgr.Shutdown()

	if got := mgr.ActiveProcessCount(); got != 0 {
		t.Fatalf("ActiveProcessCount() after Shutdown = %d, want 0", got)
	}
	if runtime.GOOS != "windows" {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if isProcessGone(grandchildPID) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		forceKillProcess(grandchildPID)
		t.Fatalf("grandchild PID %d survived Shutdown() process-group kill", grandchildPID)
	}
}
