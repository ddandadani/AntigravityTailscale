package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/controller"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/service"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

func shortTestSockDir(t *testing.T, prefix string) string {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, prefix)
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func isHookHelperProcess() (bool, []string) {
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) && os.Args[i+1] == "hook-helper" {
			return true, os.Args[i+2:]
		}
	}
	return false, nil
}

// TestHelperHook executes runHook in an isolated subprocess when invoked with `-- hook-helper`.
func TestHelperHook(t *testing.T) {
	ok, hookArgs := isHookHelperProcess()
	if !ok {
		return
	}
	runHook(hookArgs)
	os.Exit(0)
}

func invokeHookHelper(t *testing.T, dataDir, appDataDir, adminSock, stdinJSON string, hookArgs ...string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	args := append([]string{"-test.run=^TestHelperHook$", "--", "hook-helper"}, hookArgs...)
	cmd := exec.Command(exe, args...)
	cmd.Stdin = strings.NewReader(stdinJSON)
	cmd.Env = append(os.Environ(),
		"POCKETD_DATA_DIR="+dataDir,
		"ANTIGRAVITY_APP_DATA_DIR="+appDataDir,
		"POCKETD_ADMIN_SOCK="+adminSock,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("hook helper failed: %v (stderr=%s, stdout=%s)", err, stderr.String(), stdout.String())
	}
	return strings.TrimSpace(stdout.String())
}

func TestBuildPairFragmentURL_FUNC06(t *testing.T) {
	cases := []struct {
		host string
		code string
		want string
	}{
		{"https://macbook.tailnet.ts.net", "ABCD-1234", "https://macbook.tailnet.ts.net/#pair=ABCD-1234"},
		{"https://macbook.tailnet.ts.net/", "WXYZ 9999", "https://macbook.tailnet.ts.net/#pair=WXYZ+9999"},
	}
	for _, tc := range cases {
		got := BuildPairFragmentURL(tc.host, tc.code)
		if got != tc.want {
			t.Fatalf("BuildPairFragmentURL(%q, %q) = %q, want %q", tc.host, tc.code, got, tc.want)
		}
		if !strings.Contains(got, "#pair=") {
			t.Fatalf("expected #pair= fragment in %q", got)
		}
		if strings.Contains(got, "?pair=") {
			t.Fatalf("must NEVER use ?pair= query parameter in %q", got)
		}
		if strings.Contains(got, "agypocket://") {
			t.Fatalf("must NEVER use agypocket:// custom URL scheme in %q", got)
		}
	}
}

func TestRunHook_SEC14_DaemonStoppedBehavior(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	appDir := filepath.Join(tmp, "app")
	if err := store.EnsurePrivateDir(dataDir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	sockPath := filepath.Join(tmp, "nonexistent.sock")
	payload := `{"conversationId":"conv-1","cwd":"/tmp/proj","stepIdx":1,"toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":"ls"}}}`

	// Case 1: mobileApprovalMode = false -> "{}"
	if err := store.WriteJSONAtomic(filepath.Join(dataDir, "settings.json"), model.HostSettings{
		MobileApprovalMode: false,
	}); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}
	outOff := invokeHookHelper(t, dataDir, appDir, sockPath, payload, "pre-tool-use")
	if outOff != "{}" {
		t.Fatalf("daemon stopped + mobileApprovalMode=false: got %q, want {}", outOff)
	}

	// Case 2: mobileApprovalMode = true -> {"decision":"ask",...}
	if err := store.WriteJSONAtomic(filepath.Join(dataDir, "settings.json"), model.HostSettings{
		MobileApprovalMode: true,
	}); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}
	outOn := invokeHookHelper(t, dataDir, appDir, sockPath, payload, "pre-tool-use")
	var dec service.PreToolUseOutput
	if err := json.Unmarshal([]byte(outOn), &dec); err != nil {
		t.Fatalf("invalid JSON output %q: %v", outOn, err)
	}
	if dec.Decision != "ask" {
		t.Fatalf("daemon stopped + mobileApprovalMode=true: Decision = %q, want ask (raw=%s)", dec.Decision, outOn)
	}
}

func TestRunHook_SensitiveTargetAdminSecretForcesAsk(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	appDir := filepath.Join(tmp, "app")
	if err := store.EnsurePrivateDir(dataDir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	// Even with mobileApprovalMode=false and daemon stopped, touching admin.secret MUST force "ask".
	if err := store.WriteJSONAtomic(filepath.Join(dataDir, "settings.json"), model.HostSettings{
		MobileApprovalMode: false,
	}); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	adminSecretTarget := filepath.Join(dataDir, "admin.secret")
	payloadObj := map[string]any{
		"conversationId": "conv-1",
		"cwd":            "/tmp/proj",
		"stepIdx":        2,
		"toolCall": map[string]any{
			"id":   "t2",
			"name": "read_file",
			"args": map[string]any{"Path": adminSecretTarget},
		},
	}
	payloadBytes, _ := json.Marshal(payloadObj)

	out := invokeHookHelper(t, dataDir, appDir, filepath.Join(tmp, "missing.sock"), string(payloadBytes), "pre-tool-use")
	var dec service.PreToolUseOutput
	if err := json.Unmarshal([]byte(out), &dec); err != nil {
		t.Fatalf("invalid JSON output %q: %v", out, err)
	}
	if dec.Decision != "ask" {
		t.Fatalf("PreToolUse targeting admin.secret: Decision = %q, want ask (raw=%s)", dec.Decision, out)
	}
}

func TestRunHook_SEC24_Malformed200HTMLFallsBackSafely(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	appDir := filepath.Join(tmp, "app")
	if err := store.EnsurePrivateDir(dataDir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	if err := store.WriteAtomic(filepath.Join(dataDir, "admin.secret"), []byte("local-secret-123"), 0o600); err != nil {
		t.Fatalf("write admin.secret: %v", err)
	}

	sockDir := shortTestSockDir(t, "agp-hook-")
	sockPath := filepath.Join(sockDir, "admin.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix): %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body><h1>Squatter HTML</h1></body></html>"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	payload := `{"conversationId":"conv-1","cwd":"/tmp/proj","stepIdx":1,"toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":"echo hi"}}}`

	// mobileApprovalMode=false -> falls back to "{}" without printing HTML.
	if err := store.WriteJSONAtomic(filepath.Join(dataDir, "settings.json"), model.HostSettings{
		MobileApprovalMode: false,
	}); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}
	outOff := invokeHookHelper(t, dataDir, appDir, sockPath, payload, "pre-tool-use")
	if outOff != "{}" || strings.Contains(strings.ToLower(outOff), "html") {
		t.Fatalf("expected clean {} fallback on malformed 200 HTML, got %q", outOff)
	}

	// mobileApprovalMode=true -> falls back to {"decision":"ask",...} without printing HTML.
	if err := store.WriteJSONAtomic(filepath.Join(dataDir, "settings.json"), model.HostSettings{
		MobileApprovalMode: true,
	}); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}
	outOn := invokeHookHelper(t, dataDir, appDir, sockPath, payload, "pre-tool-use")
	if strings.Contains(strings.ToLower(outOn), "html") {
		t.Fatalf("HTML leaked into hook stdout: %q", outOn)
	}
	var dec service.PreToolUseOutput
	if err := json.Unmarshal([]byte(outOn), &dec); err != nil || dec.Decision != "ask" {
		t.Fatalf("expected ask fallback on malformed 200 HTML with mobileApprovalMode=true, got %q (err=%v)", outOn, err)
	}
}

func TestRunHook_FUNC05_Oversized1_5MiBArgsTruncatedBeforeSocket(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	appDir := filepath.Join(tmp, "app")
	if err := store.EnsurePrivateDir(dataDir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	if err := store.WriteAtomic(filepath.Join(dataDir, "admin.secret"), []byte("hook-secret-xyz"), 0o600); err != nil {
		t.Fatalf("write admin.secret: %v", err)
	}
	if err := store.WriteJSONAtomic(filepath.Join(dataDir, "settings.json"), model.HostSettings{
		MobileApprovalMode: true,
	}); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	sockDir := shortTestSockDir(t, "agp-trunc-")
	sockPath := filepath.Join(sockDir, "admin.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix): %v", err)
	}

	var mu sync.Mutex
	var receivedBody []byte
	var receivedSecret string
	var receivedPath string

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			receivedBody = b
			receivedSecret = r.Header.Get(controller.LocalSecretHeader)
			receivedPath = r.URL.Path
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"decision":"allow","reason":"ok"}`))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	// 1.5 MiB CodeContent argument.
	bigCode := strings.Repeat("Z", (3*1024*1024)/2)
	input := map[string]any{
		"conversationId": "conv-big",
		"cwd":            "/tmp/proj",
		"stepIdx":        3,
		"toolCall": map[string]any{
			"id":   "tc-big",
			"name": "write_to_file",
			"args": map[string]any{
				"TargetFile":  "/tmp/proj/large.txt",
				"CodeContent": bigCode,
			},
		},
	}
	inputBytes, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal oversized input: %v", err)
	}
	if len(inputBytes) <= 1500*1024 {
		t.Fatalf("expected input > 1.5 MiB, got %d bytes", len(inputBytes))
	}

	out := invokeHookHelper(t, dataDir, appDir, sockPath, string(inputBytes), "pre-tool-use")
	var dec service.PreToolUseOutput
	if err := json.Unmarshal([]byte(out), &dec); err != nil || dec.Decision != "allow" {
		t.Fatalf("expected allow response from fake socket, got %q (err=%v)", out, err)
	}

	mu.Lock()
	body := receivedBody
	secret := receivedSecret
	path := receivedPath
	mu.Unlock()

	if path != "/internal/hook/pre-tool-use" {
		t.Fatalf("unexpected socket path: %q", path)
	}
	if secret != "hook-secret-xyz" {
		t.Fatalf("unexpected %s header: %q", controller.LocalSecretHeader, secret)
	}
	if len(body) >= controller.MaxJSONBodyBytes {
		t.Fatalf("expected truncated body < 1 MiB (%d), got %d bytes", controller.MaxJSONBodyBytes, len(body))
	}

	var forwarded service.PreToolUseInput
	if err := json.Unmarshal(body, &forwarded); err != nil {
		t.Fatalf("unmarshal forwarded hook body: %v", err)
	}
	codeStr, _ := forwarded.ToolCall.Args["CodeContent"].(string)
	if len(codeStr) >= 40*1024 || !strings.Contains(codeStr, "[truncated") {
		t.Fatalf("expected CodeContent to be truncated to ~32 KiB with marker, got len=%d", len(codeStr))
	}
}

func TestParseDisconnectArgs(t *testing.T) {
	opts, err := parseDisconnectArgs(nil)
	if err != nil || opts.revokeAll || opts.deviceID != "" || opts.showHelp {
		t.Fatalf("empty args: got (%+v, %v)", opts, err)
	}

	opts, err = parseDisconnectArgs([]string{"--all"})
	if err != nil || !opts.revokeAll || opts.deviceID != "" {
		t.Fatalf("--all: got (%+v, %v)", opts, err)
	}

	opts, err = parseDisconnectArgs([]string{"dev_abc123"})
	if err != nil || opts.revokeAll || opts.deviceID != "dev_abc123" {
		t.Fatalf("single device: got (%+v, %v)", opts, err)
	}

	opts, err = parseDisconnectArgs([]string{"-h"})
	if err != nil || !opts.showHelp {
		t.Fatalf("-h: got (%+v, %v)", opts, err)
	}

	if _, err := parseDisconnectArgs([]string{"--all", "dev_1"}); err == nil {
		t.Fatalf("expected error for conflicting --all and device-id")
	}
	if _, err := parseDisconnectArgs([]string{"--bogus"}); err == nil {
		t.Fatalf("expected error for unknown flag")
	}
	if _, err := parseDisconnectArgs([]string{"dev_1", "dev_2"}); err == nil {
		t.Fatalf("expected error for extra positional argument")
	}
}

func TestSyncCanonicalOrigin_LiveAdminSocket(t *testing.T) {
	sockDir := shortTestSockDir(t, "agp-sync-")
	sockPath := filepath.Join(sockDir, "a.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}

	var mu sync.Mutex
	var gotOrigin, gotSecret, gotMethod, gotPath string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				CanonicalOrigin string `json:"canonicalOrigin"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			gotOrigin = body.CanonicalOrigin
			gotSecret = r.Header.Get(controller.LocalSecretHeader)
			gotMethod = r.Method
			gotPath = r.URL.Path
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cfg := &store.ConfigStore{DataDir: t.TempDir(), AdminSockPath: sockPath}
	client := controller.NewUnixAdminHTTPClient(sockPath, 1_000_000_000, 2_000_000_000)

	if ok := syncCanonicalOrigin(cfg, client, "sec-123", "https://mybox.tail00000.ts.net"); !ok {
		t.Fatalf("syncCanonicalOrigin returned false")
	}
	mu.Lock()
	defer mu.Unlock()
	if gotMethod != http.MethodPatch || gotPath != "/internal/config" || gotSecret != "sec-123" || gotOrigin != "https://mybox.tail00000.ts.net" {
		t.Fatalf("unexpected admin call: %s %s secret=%q origin=%q", gotMethod, gotPath, gotSecret, gotOrigin)
	}
}

func TestRevokeAllDevices_LiveAdminSocket(t *testing.T) {
	sockDir := shortTestSockDir(t, "agp-revall-")
	sockPath := filepath.Join(sockDir, "a.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}

	var mu sync.Mutex
	var deleted []string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(controller.LocalSecretHeader) != "sec-rev" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/internal/devices":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"devices":[{"id":"dev_1","name":"Phone 1"},{"id":"dev_2","name":"iPad"}]}`))
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/internal/devices/"):
				mu.Lock()
				deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/internal/devices/"))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"revoked":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cfg := &store.ConfigStore{DataDir: t.TempDir(), AdminSockPath: sockPath}
	client := controller.NewUnixAdminHTTPClient(sockPath, 1_000_000_000, 2_000_000_000)

	n, err := revokeAllDevices(cfg, client, "sec-rev")
	if err != nil {
		t.Fatalf("revokeAllDevices: %v", err)
	}
	if n != 2 {
		t.Fatalf("revoked count=%d want 2", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(deleted) != 2 || deleted[0] != "dev_1" || deleted[1] != "dev_2" {
		t.Fatalf("deleted=%v want [dev_1 dev_2]", deleted)
	}
}

func TestFormatGuide_Topics(t *testing.T) {
	for _, topic := range []string{"", "requirements", "first-connect", "disconnect", "security"} {
		out := FormatGuide(topic)
		if strings.TrimSpace(out) == "" {
			t.Fatalf("empty guide for topic %q", topic)
		}
	}
	full := FormatGuide("")
	for _, want := range []string{"pocketd setup", "pocketd connect", "pocketd disconnect", "pocketd disconnect --all"} {
		if !strings.Contains(full, want) {
			t.Fatalf("default guide missing %q", want)
		}
	}
}

func TestParsePortFlag(t *testing.T) {
	p, exp, rest, err := parsePortFlag([]string{"--all"}, 443)
	if err != nil || p != 443 || exp || len(rest) != 1 || rest[0] != "--all" {
		t.Fatalf("default: got (%d, %v, %v, %v)", p, exp, rest, err)
	}

	p, exp, rest, err = parsePortFlag([]string{"--port", "8443", "--bearer"}, 443)
	if err != nil || p != 8443 || !exp || len(rest) != 1 || rest[0] != "--bearer" {
		t.Fatalf("--port 8443: got (%d, %v, %v, %v)", p, exp, rest, err)
	}

	p, exp, rest, err = parsePortFlag([]string{"--port=9443"}, 443)
	if err != nil || p != 9443 || !exp || len(rest) != 0 {
		t.Fatalf("--port=9443: got (%d, %v, %v, %v)", p, exp, rest, err)
	}

	for _, bad := range [][]string{{"--port"}, {"--port", "0"}, {"--port", "70000"}, {"--port=abc"}} {
		if _, _, _, err := parsePortFlag(bad, 443); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}
