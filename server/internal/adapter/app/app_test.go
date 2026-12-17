package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

func TestIsValidConversationID_RejectsTraversalAndDotSegments(t *testing.T) {
	invalid := []string{
		"",
		".",
		"..",
		"../secret",
		"a..b",
		"foo/bar",
		`foo\bar`,
		".hidden",
		"-leading-dash",
		strings.Repeat("a", 129),
	}
	for _, id := range invalid {
		if model.IsValidConversationID(id) {
			t.Fatalf("IsValidConversationID(%q) = true, want false", id)
		}
	}

	valid := []string{
		"148245f7-c756-4ed4-9a2a-026a9f17aff9",
		"conv_01",
		"abc.def-123",
	}
	for _, id := range valid {
		if !model.IsValidConversationID(id) {
			t.Fatalf("IsValidConversationID(%q) = false, want true", id)
		}
	}
}

func TestArtifacts_SEC07_SEC08_SEC21_SecurityAndMIME(t *testing.T) {
	tmp := t.TempDir()
	brainDir := filepath.Join(tmp, "brain")
	outsideDir := filepath.Join(tmp, "outside")
	convID := "conv-sec-test-1"
	convDir := filepath.Join(brainDir, convID)

	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatalf("mkdir convDir: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}

	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("TOP_SECRET_OUTSIDE"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	// SEC-21: Reject "." and ".." as conversation IDs.
	for _, badID := range []string{".", ".."} {
		if _, err := ReadArtifact(brainDir, badID, "notes.md"); !errors.Is(err, model.ErrInvalidPath) {
			t.Fatalf("ReadArtifact(%q) err = %v, want ErrInvalidPath", badID, err)
		}
		if _, err := ListArtifacts(brainDir, badID); !errors.Is(err, model.ErrInvalidPath) {
			t.Fatalf("ListArtifacts(%q) err = %v, want ErrInvalidPath", badID, err)
		}
	}

	// SEC-07: Symlink escape (`escape.md -> outside/secret.txt`) must be rejected.
	if err := os.Symlink(outsideFile, filepath.Join(convDir, "escape.md")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if _, err := ReadArtifact(brainDir, convID, "escape.md"); !errors.Is(err, model.ErrInvalidPath) {
		t.Fatalf("ReadArtifact(escape.md) err = %v, want ErrInvalidPath", err)
	}

	// SEC-07: Symlinked directory component (`linkdir/secret.txt`) must be rejected.
	if err := os.Symlink(outsideDir, filepath.Join(convDir, "linkdir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := ReadArtifact(brainDir, convID, "linkdir/secret.txt"); !errors.Is(err, model.ErrInvalidPath) {
		t.Fatalf("ReadArtifact(linkdir/secret.txt) err = %v, want ErrInvalidPath", err)
	}

	// SEC-21: Hard link (`Nlink > 1`) must be rejected.
	hardlinkTarget := filepath.Join(outsideDir, "hardtarget.md")
	if err := os.WriteFile(hardlinkTarget, []byte("HARDLINK_OUTSIDE"), 0o600); err != nil {
		t.Fatalf("write hardlink target: %v", err)
	}
	if err := os.Link(hardlinkTarget, filepath.Join(convDir, "hardlink.md")); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if _, err := ReadArtifact(brainDir, convID, "hardlink.md"); !errors.Is(err, model.ErrInvalidPath) {
		t.Fatalf("ReadArtifact(hardlink.md) err = %v, want ErrInvalidPath", err)
	}

	// SEC-21: FIFO must be rejected immediately without hanging (Unix).
	if runtime.GOOS != "windows" {
		fifoPath := filepath.Join(convDir, "pipe.md")
		if err := createTestFIFO(fifoPath); err != nil {
			t.Fatalf("createTestFIFO: %v", err)
		}
		doneFIFO := make(chan error, 1)
		go func() {
			_, err := ReadArtifact(brainDir, convID, "pipe.md")
			doneFIFO <- err
		}()
		select {
		case err := <-doneFIFO:
			if !errors.Is(err, model.ErrInvalidPath) {
				t.Fatalf("ReadArtifact(pipe.md) err = %v, want ErrInvalidPath", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("ReadArtifact(pipe.md) hung on FIFO")
		}
	}

	// Hidden metadata & resolved artifacts must also be rejected by ReadArtifact (L5).
	if err := os.WriteFile(filepath.Join(convDir, "plan.md.metadata.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write metadata: %v", err)
	}
	if _, err := ReadArtifact(brainDir, convID, "plan.md.metadata.json"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("ReadArtifact(metadata.json) err = %v, want ErrNotFound", err)
	}

	// SEC-21 & SEC-07: Excluded dirs (`scratch/`, `browser_sandbox/`, `.system_generated/`) rejected.
	for _, rel := range []string{
		"scratch/tmp.md",
		"browser_sandbox/page.png",
		".system_generated/logs/transcript.jsonl",
	} {
		full := filepath.Join(convDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte("forbidden"), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
		if _, err := ReadArtifact(brainDir, convID, rel); !errors.Is(err, model.ErrInvalidPath) {
			t.Fatalf("ReadArtifact(%q) err = %v, want ErrInvalidPath", rel, err)
		}
	}

	// SEC-07: Traversal attempts rejected.
	for _, rel := range []string{"../outside/secret.txt", "sub/../../outside/secret.txt", "a\x00b.md"} {
		if _, err := ReadArtifact(brainDir, convID, rel); !errors.Is(err, model.ErrInvalidPath) {
			t.Fatalf("ReadArtifact(%q) err = %v, want ErrInvalidPath", rel, err)
		}
	}

	// SEC-07: >10 MiB artifact returns ErrPayloadTooLarge.
	bigPath := filepath.Join(convDir, "huge.md")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatalf("create huge.md: %v", err)
	}
	if err := f.Truncate(MaxArtifactBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate huge.md: %v", err)
	}
	_ = f.Close()
	if _, err := ReadArtifact(brainDir, convID, "huge.md"); !errors.Is(err, model.ErrPayloadTooLarge) {
		t.Fatalf("ReadArtifact(huge.md) err = %v, want ErrPayloadTooLarge", err)
	}

	// SEC-08: Active content extensions must NOT be SafeInline and must be application/octet-stream.
	for _, name := range []string{"evil.svg", "evil.html", "evil.xhtml", "evil.xml", "evil.js"} {
		if err := os.WriteFile(filepath.Join(convDir, name), []byte("<svg onload=alert(1)>"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		data, err := ReadArtifact(brainDir, convID, name)
		if err != nil {
			t.Fatalf("ReadArtifact(%q) err = %v", name, err)
		}
		if data.SafeInline {
			t.Fatalf("ReadArtifact(%q) SafeInline = true, want false", name)
		}
		if data.ContentType != "application/octet-stream" {
			t.Fatalf("ReadArtifact(%q) ContentType = %q, want application/octet-stream", name, data.ContentType)
		}
	}

	// SEC-08: Safe inline formats (.md, .png) return SafeInline=true.
	if err := os.WriteFile(filepath.Join(convDir, "notes.md"), []byte("# Hello"), 0o600); err != nil {
		t.Fatalf("write notes.md: %v", err)
	}
	mdData, err := ReadArtifact(brainDir, convID, "notes.md")
	if err != nil {
		t.Fatalf("ReadArtifact(notes.md): %v", err)
	}
	if !mdData.SafeInline || !strings.HasPrefix(mdData.ContentType, "text/markdown") {
		t.Fatalf("unexpected notes.md metadata: SafeInline=%v ContentType=%q", mdData.SafeInline, mdData.ContentType)
	}

	if err := os.WriteFile(filepath.Join(convDir, "shot.png"), []byte("\x89PNG\r\n\x1a\n"), 0o600); err != nil {
		t.Fatalf("write shot.png: %v", err)
	}
	pngData, err := ReadArtifact(brainDir, convID, "shot.png")
	if err != nil {
		t.Fatalf("ReadArtifact(shot.png): %v", err)
	}
	if !pngData.SafeInline || pngData.ContentType != "image/png" {
		t.Fatalf("unexpected shot.png metadata: SafeInline=%v ContentType=%q", pngData.SafeInline, pngData.ContentType)
	}

	// ListArtifacts must omit symlinks, hardlinks, FIFOs, scratch, browser_sandbox, and .system_generated.
	listed, err := ListArtifacts(brainDir, convID)
	if err != nil {
		t.Fatalf("ListArtifacts: %v", err)
	}
	listedNames := make(map[string]bool, len(listed))
	for _, a := range listed {
		listedNames[a.Path] = true
	}
	for _, forbidden := range []string{"escape.md", "linkdir/secret.txt", "hardlink.md", "pipe.md", "scratch/tmp.md", "browser_sandbox/page.png", ".system_generated/logs/transcript.jsonl"} {
		if listedNames[forbidden] {
			t.Fatalf("ListArtifacts leaked forbidden entry %q", forbidden)
		}
	}
	if !listedNames["notes.md"] || !listedNames["shot.png"] {
		t.Fatalf("ListArtifacts missing safe entries: %v", listedNames)
	}
}

func TestLSClient_FUNC02_CRUDAndDiskFallback(t *testing.T) {
	brainDir := filepath.Join(t.TempDir(), "brain")

	var mu sync.Mutex
	convs := map[string]map[string]any{
		"conv-1": {
			"id": "conv-1",
			"metadata": map[string]any{
				"createTime": "2026-01-01T10:00:00Z",
				"projectId":  "proj-1",
				"tags":       []string{"go"},
			},
			"annotations": map[string]any{
				"title":   "Initial Title",
				"pinned":  false,
				"starred": false,
			},
			"state": map[string]any{
				"summary":    "First summary",
				"runState":   "RUN_STATE_RUNNING",
				"updateTime": "2026-01-01T10:05:00Z",
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("x-antigravity-csrf-token") != "ls-csrf-123" {
			http.Error(w, "missing csrf", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Connect-Protocol-Version") != "1" {
			http.Error(w, "missing connect header", http.StatusBadRequest)
			return
		}

		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)

		mu.Lock()
		defer mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/product.v1.ConversationService/ListConversations":
			list := make([]map[string]any, 0, len(convs))
			for _, c := range convs {
				list = append(list, c)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"conversations": list})
		case "/product.v1.ConversationService/GetConversation":
			id, _ := body["conversationId"].(string)
			c, ok := convs[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(c)
		case "/product.v1.ConversationService/CreateConversation":
			title, _ := body["title"].(string)
			newConv := map[string]any{
				"id": "conv-2",
				"metadata": map[string]any{
					"createTime": "2026-01-02T10:00:00Z",
					"projectId":  body["projectId"],
				},
				"annotations": map[string]any{
					"title": title,
				},
				"state": map[string]any{
					"runState":   "RUN_STATE_IDLE",
					"updateTime": "2026-01-02T10:00:00Z",
				},
			}
			convs["conv-2"] = newConv
			_ = json.NewEncoder(w).Encode(map[string]any{"conversation": newConv})
		case "/product.v1.ConversationService/UpdateConversation":
			id, _ := body["conversationId"].(string)
			c, ok := convs[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			annPatch, _ := body["annotations"].(map[string]any)
			ann := c["annotations"].(map[string]any)
			for k, v := range annPatch {
				ann[k] = v
			}
			_ = json.NewEncoder(w).Encode(c)
		case "/product.v1.ConversationService/DeleteConversation":
			id, _ := body["conversationId"].(string)
			delete(convs, id)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	client := NewLSClient(addr, "ls-csrf-123", brainDir)
	ctx := context.Background()

	if !client.Configured() || !client.Ping(ctx) {
		t.Fatalf("expected LSClient Configured() and Ping() to return true")
	}

	list, fromLS, err := client.ListConversations(ctx, false, 20)
	if err != nil || !fromLS || len(list) != 1 || list[0].RunState != model.RunStateRunning {
		t.Fatalf("ListConversations = (%v, fromLS=%v, err=%v)", list, fromLS, err)
	}

	created, err := client.CreateConversation(ctx, CreateOptions{
		Title:     "Created Mobile",
		ProjectID: "proj-2",
		Prompt:    "Hello",
	})
	if err != nil || created.ID != "conv-2" || created.Title != "Created Mobile" {
		t.Fatalf("CreateConversation = (%+v, err=%v)", created, err)
	}

	pinned := true
	newTitle := "Renamed Mobile"
	updated, err := client.UpdateConversation(ctx, "conv-2", UpdateAnnotations{
		Title:  &newTitle,
		Pinned: &pinned,
	})
	if err != nil || updated.Title != "Renamed Mobile" || !updated.Pinned {
		t.Fatalf("UpdateConversation = (%+v, err=%v)", updated, err)
	}

	got, err := client.GetConversation(ctx, "conv-2")
	if err != nil || got.Title != "Renamed Mobile" {
		t.Fatalf("GetConversation = (%+v, err=%v)", got, err)
	}

	if err := client.DeleteConversation(ctx, "conv-2"); err != nil {
		t.Fatalf("DeleteConversation: %v", err)
	}
	list, _, err = client.ListConversations(ctx, false, 20)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 conversation after delete, got %d (err=%v)", len(list), err)
	}

	// Disk fallback when LS address is empty.
	diskID := "disk-conv-1"
	tPath := TranscriptPath(brainDir, diskID)
	if err := os.MkdirAll(filepath.Dir(tPath), 0o755); err != nil {
		t.Fatalf("mkdir transcript dir: %v", err)
	}
	line := `{"step_index":0,"source":"USER","type":"USER_INPUT","created_at":"2026-01-03T12:00:00Z","content":"<USER_REQUEST>\nDisk fallback prompt\n</USER_REQUEST>"}` + "\n"
	if err := os.WriteFile(tPath, []byte(line), 0o600); err != nil {
		t.Fatalf("write transcript: %v", err)
	}

	offline := NewLSClient("", "", brainDir)
	diskList, fromLS, err := offline.ListConversations(ctx, false, 50)
	if err != nil || fromLS || len(diskList) != 1 || diskList[0].ID != diskID || diskList[0].Title != "Disk fallback prompt" {
		t.Fatalf("disk fallback ListConversations = (%+v, fromLS=%v, err=%v)", diskList, fromLS, err)
	}
	diskConv, err := offline.GetConversation(ctx, diskID)
	if err != nil || diskConv.Summary != "Disk fallback prompt" {
		t.Fatalf("disk fallback GetConversation = (%+v, err=%v)", diskConv, err)
	}
}

func TestTranscriptParser_FUNC03_SEC21_LargeLinesDoubleEncodedAnd18MiBCap(t *testing.T) {
	brainDir := filepath.Join(t.TempDir(), "brain")
	convID := "conv-transcript-1"
	tPath := TranscriptPath(brainDir, convID)
	fullPath := TranscriptFullPath(brainDir, convID)
	if err := os.MkdirAll(filepath.Dir(tPath), 0o755); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}

	// 1. User turn with <ADDITIONAL_METADATA> and <USER_REQUEST>.
	line0 := `{"step_index":0,"source":"USER","type":"USER_INPUT","status":"DONE","created_at":"2026-01-04T01:00:00Z","content":"<ADDITIONAL_METADATA>ignored</ADDITIONAL_METADATA>\n<USER_REQUEST>\n  Fix the parser bug  \n</USER_REQUEST>"}`

	// 2. >128 KB assistant line with double-encoded tool call args.
	bigText := strings.Repeat("A", 160*1024)
	line1Obj := map[string]any{
		"step_index": 1,
		"type":       "PLANNER_RESPONSE",
		"status":     "DONE",
		"content":    bigText,
		"tool_calls": []map[string]any{{
			"id":   "tc-1",
			"name": "run_command",
			"args": map[string]any{
				"payload": `{"nested":"ok","count":3}`,
				"plain":   "raw-str",
			},
		}},
	}
	line1Bytes, err := json.Marshal(line1Obj)
	if err != nil {
		t.Fatalf("marshal line1: %v", err)
	}

	// 3. 18 MiB single line (exceeds 16 MiB MaxTranscriptLineBytes) -> skipped cleanly without OOM!
	oversizedPrefix := []byte(`{"step_index":2,"type":"PLANNER_RESPONSE","content":"`)
	oversizedPayload := bytes.Repeat([]byte("X"), 18<<20)
	oversizedSuffix := []byte(`"}`)

	// 4. Subsequent valid line after the 18 MiB line.
	line3 := `{"step_index":3,"type":"GENERIC","status":"DONE","content":"Created At: 2026-01-04\nCompleted At: 2026-01-04\nActual tool output"}`

	f, err := os.Create(tPath)
	if err != nil {
		t.Fatalf("create transcript: %v", err)
	}
	for _, chunk := range [][]byte{
		[]byte(line0 + "\n"),
		line1Bytes, []byte("\n"),
		oversizedPrefix, oversizedPayload, oversizedSuffix, []byte("\n"),
		[]byte(line3 + "\n"),
	} {
		if _, err := f.Write(chunk); err != nil {
			_ = f.Close()
			t.Fatalf("write chunk: %v", err)
		}
	}
	_ = f.Close()

	steps, newOffset, err := ReadTranscriptSteps(brainDir, convID, 0)
	if err != nil {
		t.Fatalf("ReadTranscriptSteps: %v", err)
	}
	if len(steps) != 4 {
		t.Fatalf("expected 4 steps (including truncated placeholder), got %d", len(steps))
	}
	if steps[0].Role != "user" || steps[0].Content != "Fix the parser bug" {
		t.Fatalf("unexpected step 0: %+v", steps[0])
	}
	if steps[1].Role != "assistant" || len(steps[1].Content) != 160*1024 {
		t.Fatalf("unexpected step 1 len=%d role=%s", len(steps[1].Content), steps[1].Role)
	}
	if len(steps[1].ToolCalls) != 1 {
		t.Fatalf("expected 1 tool call, got %d", len(steps[1].ToolCalls))
	}
	nested, ok := steps[1].ToolCalls[0].Args["payload"].(map[string]any)
	if !ok || nested["nested"] != "ok" {
		t.Fatalf("expected double-encoded JSON arg decoded, got %#v", steps[1].ToolCalls[0].Args)
	}
	if steps[1].ToolCalls[0].Args["plain"] != "raw-str" {
		t.Fatalf("expected plain string preserved, got %#v", steps[1].ToolCalls[0].Args["plain"])
	}
	if !steps[2].Truncated || steps[2].Role != "system" {
		t.Fatalf("expected oversized 18 MiB line to yield Truncated system step, got %+v", steps[2])
	}
	if steps[3].Role != "tool" || steps[3].Content != "Actual tool output" {
		t.Fatalf("unexpected step 3 after oversized line: %+v", steps[3])
	}

	// Incremental read from newOffset returns 0 steps.
	more, offset2, err := ReadTranscriptSteps(brainDir, convID, newOffset)
	if err != nil || len(more) != 0 || offset2 != newOffset {
		t.Fatalf("expected 0 new steps at EOF, got len=%d offset=%d (want %d) err=%v", len(more), offset2, newOffset, err)
	}

	// Streaming ReadFullStep reads from transcript_full.jsonl when present.
	fullLine := `{"step_index":2,"type":"PLANNER_RESPONSE","status":"DONE","content":"Full untruncated step 2"}` + "\n"
	if err := os.WriteFile(fullPath, []byte(fullLine), 0o600); err != nil {
		t.Fatalf("write transcript_full: %v", err)
	}
	fullStep, err := ReadFullStep(brainDir, convID, 2)
	if err != nil || fullStep.Content != "Full untruncated step 2" {
		t.Fatalf("ReadFullStep(2) = (%+v, err=%v)", fullStep, err)
	}
	if _, err := ReadFullStep(brainDir, convID, 999); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("ReadFullStep(999) err = %v, want ErrNotFound", err)
	}
}

func TestWatcher_FUNC03_Caps45DirsAtMaxWatchesAndTailsAppendAndReset(t *testing.T) {
	brainDir := filepath.Join(t.TempDir(), "brain")
	baseTime := time.Now().Add(-1 * time.Hour)

	var mostRecentID string
	for i := 0; i < 45; i++ {
		convID := fmt.Sprintf("conv-%02d", i)
		tPath := TranscriptPath(brainDir, convID)
		if err := os.MkdirAll(filepath.Dir(tPath), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", convID, err)
		}
		initial := fmt.Sprintf(`{"step_index":0,"type":"USER_INPUT","content":"conv %d"}`+"\n", i)
		if err := os.WriteFile(tPath, []byte(initial), 0o600); err != nil {
			t.Fatalf("write %s: %v", convID, err)
		}
		mt := baseTime.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(tPath, mt, mt); err != nil {
			t.Fatalf("chtimes %s: %v", convID, err)
		}
		mostRecentID = convID
	}

	var mu sync.Mutex
	var received []model.MessageStep
	w := NewWatcher(brainDir, func(convID string, step model.MessageStep) {
		if convID == mostRecentID {
			mu.Lock()
			received = append(received, step)
			mu.Unlock()
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- w.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Wait for initial reconcileWatches to settle.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if w.ActiveWatchCount() == MaxActiveFSWatches {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := w.ActiveWatchCount(); got != MaxActiveFSWatches {
		t.Fatalf("ActiveWatchCount() = %d, want <= %d (specifically %d for 45 dirs)", got, MaxActiveFSWatches, MaxActiveFSWatches)
	}

	// Append a step to the most recent watched transcript and verify fsnotify tailing.
	targetPath := TranscriptPath(brainDir, mostRecentID)
	f, err := os.OpenFile(targetPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.WriteString(`{"step_index":1,"type":"PLANNER_RESPONSE","content":"streamed append"}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatalf("append: %v", err)
	}
	_ = f.Close()

	waitForStep := func(wantContent string) {
		t.Helper()
		dl := time.Now().Add(4 * time.Second)
		for time.Now().Before(dl) {
			mu.Lock()
			for _, s := range received {
				if s.Content == wantContent {
					mu.Unlock()
					return
				}
			}
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for step %q", wantContent)
	}
	waitForStep("streamed append")

	// Truncate transcript to smaller size and verify offset reset delivers new step.
	if err := os.WriteFile(targetPath, []byte(`{"step_index":0,"type":"USER_INPUT","content":"after reset"}`+"\n"), 0o600); err != nil {
		t.Fatalf("truncate rewrite: %v", err)
	}
	waitForStep("after reset")
}

func FuzzParseTranscriptLine(f *testing.F) {
	f.Add([]byte(`{"step_index":0,"source":"USER","type":"USER_INPUT","content":"<USER_REQUEST>hi</USER_REQUEST>"}`))
	f.Add([]byte(`{"step_index":1,"type":"PLANNER_RESPONSE","tool_calls":[{"id":"1","name":"read","args":{"x":"{\"a\":1}"}}]}`))
	f.Add([]byte(`{"step_index":2,"type":"GENERIC","content":"Created At: 1\nCompleted At: 2\noutput"}`))
	f.Add([]byte(`not json`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		step, ok := ParseTranscriptLine(data)
		if ok && step.Role == "" {
			t.Fatalf("ParseTranscriptLine returned ok=true with empty Role")
		}
	})
}

func FuzzArtifactPath(f *testing.F) {
	tmp := f.TempDir()
	brainDir := filepath.Join(tmp, "brain")
	outsideDir := filepath.Join(tmp, "outside")
	convID := "fuzz-conv-1"
	convDir := filepath.Join(brainDir, convID)

	if err := os.MkdirAll(filepath.Join(convDir, "scratch"), 0o755); err != nil {
		f.Fatalf("mkdir scratch: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(convDir, ".system_generated", "logs"), 0o755); err != nil {
		f.Fatalf("mkdir logs: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		f.Fatalf("mkdir outside: %v", err)
	}
	if err := os.WriteFile(filepath.Join(convDir, "safe.md"), []byte("SAFE_CONTENT"), 0o600); err != nil {
		f.Fatalf("write safe: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("OUTSIDE_SECRET_DO_NOT_LEAK"), 0o600); err != nil {
		f.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "secret.txt"), filepath.Join(convDir, "escape.md")); err != nil {
		f.Fatalf("symlink: %v", err)
	}
	if err := os.WriteFile(filepath.Join(convDir, "scratch", "tmp.md"), []byte("SCRATCH_SECRET_DO_NOT_LEAK"), 0o600); err != nil {
		f.Fatalf("write scratch: %v", err)
	}
	if err := os.WriteFile(filepath.Join(convDir, ".system_generated", "logs", "transcript.jsonl"), []byte("TRANSCRIPT_SECRET_DO_NOT_LEAK"), 0o600); err != nil {
		f.Fatalf("write transcript: %v", err)
	}

	f.Add("safe.md")
	f.Add("escape.md")
	f.Add("../outside/secret.txt")
	f.Add("scratch/tmp.md")
	f.Add(".system_generated/logs/transcript.jsonl")
	f.Add("..\\outside\\secret.txt")
	f.Add("./safe.md")
	f.Add(".")
	f.Add("..")
	f.Add("")

	f.Fuzz(func(t *testing.T, relPath string) {
		_ = model.IsValidConversationID(relPath)
		data, err := ReadArtifact(brainDir, convID, relPath)
		if err == nil {
			s := string(data.Bytes)
			if strings.Contains(s, "OUTSIDE_SECRET_DO_NOT_LEAK") ||
				strings.Contains(s, "SCRATCH_SECRET_DO_NOT_LEAK") ||
				strings.Contains(s, "TRANSCRIPT_SECRET_DO_NOT_LEAK") {
				t.Fatalf("ReadArtifact(%q) leaked protected content!", relPath)
			}
		}
	})
}

func TestParseTranscriptLine_UserMediaAttachments(t *testing.T) {
	// Image-only upload (empty <USER_REQUEST>) renders basename without leaking host directories.
	line := []byte(`{"step_index":840,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n\n</USER_REQUEST>\n<ADDITIONAL_METADATA>ignored</ADDITIONAL_METADATA>","media":[{"mime_type":"image/png","uri":"/private/secret/dir/shot_01.png"}]}`)
	step, ok := ParseTranscriptLine(line)
	if !ok {
		t.Fatal("expected ParseTranscriptLine to succeed")
	}
	if step.Role != "user" {
		t.Fatalf("Role=%q, want user", step.Role)
	}
	if step.Content != "[image: shot_01.png]" {
		t.Fatalf("Content=%q, want [image: shot_01.png]", step.Content)
	}
	if strings.Contains(step.Content, "/private/secret") {
		t.Fatalf("Content leaked directory path: %q", step.Content)
	}

	// Text + image keeps both separated by newline.
	lineWithText := []byte(`{"step_index":841,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nCheck this\n</USER_REQUEST>","media":[{"mime_type":"image/png","uri":"C:\\Users\\alice\\pic.png"}]}`)
	step2, ok := ParseTranscriptLine(lineWithText)
	if !ok || step2.Content != "Check this\n[image: pic.png]" {
		t.Fatalf("text+media got ok=%v content=%q", ok, step2.Content)
	}
}
