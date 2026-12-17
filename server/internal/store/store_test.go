package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

func TestEnsurePrivateDir_Sets0700(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits not enforced on Windows")
	}
	base := t.TempDir()
	target := filepath.Join(base, "private-dir")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	if err := EnsurePrivateDir(target); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("EnsurePrivateDir mode = %#o, want 0700", got)
	}
}

func TestWriteJSONAtomic_Writes0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sub")
	path := filepath.Join(dir, "state.json")

	payload := map[string]any{"hello": "world", "count": 42}
	if err := WriteJSONAtomic(path, payload); err != nil {
		t.Fatalf("WriteJSONAtomic: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("WriteJSONAtomic mode = %#o, want 0600", got)
		}
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if got := dirInfo.Mode().Perm(); got != 0o700 {
			t.Fatalf("parent dir mode = %#o, want 0700", got)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded["hello"] != "world" {
		t.Fatalf("unexpected decoded JSON: %v", decoded)
	}
}

func TestTryLock_SEC26_ExclusiveAndUnlock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "pocketd.lock")

	l1, err := TryLock(lockPath)
	if err != nil {
		t.Fatalf("first TryLock failed: %v", err)
	}

	// Second concurrent lock must fail with ErrLockHeld.
	l2, err := TryLock(lockPath)
	if !errors.Is(err, ErrLockHeld) {
		if l2 != nil {
			_ = l2.Unlock()
		}
		_ = l1.Unlock()
		t.Fatalf("second TryLock error = %v, want ErrLockHeld", err)
	}

	if err := l1.Unlock(); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}

	// After Unlock(), acquiring the lock again must succeed.
	l3, err := TryLock(lockPath)
	if err != nil {
		t.Fatalf("TryLock after Unlock failed: %v", err)
	}
	if err := l3.Unlock(); err != nil {
		t.Fatalf("l3 Unlock failed: %v", err)
	}
}

func TestLoadConfig_SEC15_SecretsMigrationAndEnvScrub(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "pocket-data")
	appDir := filepath.Join(tmp, "antigravity-app")
	pluginDir := filepath.Join(tmp, "plugin")

	t.Setenv("POCKETD_DATA_DIR", dataDir)
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", appDir)
	t.Setenv("POCKETD_PLUGIN_DIR", pluginDir)
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:41234")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "super-secret-ls-csrf")
	t.Setenv("POCKETD_KEEP_ENV", "")

	// Seed legacy settings.json containing vapidPrivateKey & ntfyBearerToken.
	if err := EnsurePrivateDir(dataDir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	legacySettings := `{
  "mobileApprovalMode": true,
  "approvalTimeoutSec": 45,
  "vapidPublicKey": "pub-key-123",
  "vapidPrivateKey": "legacy-vapid-priv-abc",
  "ntfyBearerToken": "legacy-ntfy-tok-xyz"
}
`
	if err := os.WriteFile(filepath.Join(dataDir, "settings.json"), []byte(legacySettings), 0o600); err != nil {
		t.Fatalf("write legacy settings.json: %v", err)
	}

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	// Verify ANTIGRAVITY_CSRF_TOKEN was captured into ConfigStore and scrubbed from process env.
	if cfg.CSRFToken != "super-secret-ls-csrf" {
		t.Fatalf("cfg.CSRFToken = %q, want super-secret-ls-csrf", cfg.CSRFToken)
	}
	if cfg.LSAddress != "127.0.0.1:41234" {
		t.Fatalf("cfg.LSAddress = %q, want 127.0.0.1:41234", cfg.LSAddress)
	}
	if got := os.Getenv("ANTIGRAVITY_CSRF_TOKEN"); got != "" {
		t.Fatalf("ANTIGRAVITY_CSRF_TOKEN was not scrubbed from os.Getenv: got %q", got)
	}
	if _, ok := os.LookupEnv("ANTIGRAVITY_CSRF_TOKEN"); ok {
		t.Fatalf("ANTIGRAVITY_CSRF_TOKEN still present in os.LookupEnv")
	}

	// Verify secrets.json exists with 0600 permissions and contains CSRFKey + migrated keys.
	if runtime.GOOS != "windows" {
		dataInfo, err := os.Stat(dataDir)
		if err != nil {
			t.Fatalf("stat dataDir: %v", err)
		}
		if dataInfo.Mode().Perm() != 0o700 {
			t.Fatalf("dataDir perm = %#o, want 0700", dataInfo.Mode().Perm())
		}
		secInfo, err := os.Stat(cfg.SecretsPath())
		if err != nil {
			t.Fatalf("stat secrets.json: %v", err)
		}
		if secInfo.Mode().Perm() != 0o600 {
			t.Fatalf("secrets.json perm = %#o, want 0600", secInfo.Mode().Perm())
		}
	}

	sec := cfg.Secrets()
	if len(sec.CSRFKey) != 64 {
		t.Fatalf("expected 64-char hex CSRFKey, got %q (len=%d)", sec.CSRFKey, len(sec.CSRFKey))
	}
	if sec.VAPIDPrivateKey != "legacy-vapid-priv-abc" {
		t.Fatalf("expected migrated VAPIDPrivateKey, got %q", sec.VAPIDPrivateKey)
	}
	if sec.NtfyBearerToken != "legacy-ntfy-tok-xyz" {
		t.Fatalf("expected migrated NtfyBearerToken, got %q", sec.NtfyBearerToken)
	}

	// Verify settings.json was rewritten without legacy secret keys.
	settingsRaw, err := os.ReadFile(cfg.SettingsPath())
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	if strings.Contains(string(settingsRaw), "legacy-vapid-priv-abc") || strings.Contains(string(settingsRaw), "vapidPrivateKey") {
		t.Fatalf("settings.json still contains migrated vapidPrivateKey:\n%s", string(settingsRaw))
	}
	if strings.Contains(string(settingsRaw), "legacy-ntfy-tok-xyz") || strings.Contains(string(settingsRaw), "ntfyBearerToken") {
		t.Fatalf("settings.json still contains migrated ntfyBearerToken:\n%s", string(settingsRaw))
	}
	if !cfg.Settings().MobileApprovalMode || cfg.Settings().ApprovalTimeoutSec != 45 {
		t.Fatalf("unexpected settings after load: %+v", cfg.Settings())
	}
}

func TestConfigStore_AdminSecretRotationAndPermCheck(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	t.Setenv("POCKETD_DATA_DIR", dataDir)
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", filepath.Join(t.TempDir(), "app"))

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	secret, err := cfg.RotateAdminSecret()
	if err != nil {
		t.Fatalf("RotateAdminSecret: %v", err)
	}
	if len(secret) != 64 {
		t.Fatalf("expected 64-char hex admin secret, got len=%d", len(secret))
	}

	readBack, err := cfg.ReadAdminSecret()
	if err != nil {
		t.Fatalf("ReadAdminSecret: %v", err)
	}
	if readBack != secret {
		t.Fatalf("ReadAdminSecret = %q, want %q", readBack, secret)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfg.AdminSecretPath())
		if err != nil {
			t.Fatalf("stat admin.secret: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("admin.secret perm = %#o, want 0600", info.Mode().Perm())
		}
		// Overly permissive mode must be rejected by ReadAdminSecret.
		if err := os.Chmod(cfg.AdminSecretPath(), 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if _, err := cfg.ReadAdminSecret(); err == nil {
			t.Fatalf("expected ReadAdminSecret to reject mode 0644")
		}
	}

	// Verify UpdateSettings clamps ApprovalTimeoutSec bounds.
	if err := cfg.UpdateSettings(func(s *model.HostSettings) {
		s.ApprovalTimeoutSec = 500
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if got := cfg.Settings().ApprovalTimeoutSec; got != 110 {
		t.Fatalf("expected clamped ApprovalTimeoutSec=110, got %d", got)
	}
}
