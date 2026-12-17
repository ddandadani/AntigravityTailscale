package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

const (
	DefaultListenAddr         = "127.0.0.1:7420"
	DefaultApprovalTimeoutSec = 90
	PluginDirName             = "antigravity-pocket"
)

// ConfigStore owns runtime paths, non-secret settings.json, and secret secrets.json (0600).
type ConfigStore struct {
	ListenAddr    string
	DataDir       string
	AppDataDir    string
	ConfigRootDir string
	BrainDir      string
	PluginDir     string
	AdminSockPath string
	LSAddress     string
	CSRFToken     string

	mu       sync.RWMutex
	settings model.HostSettings
	secrets  model.HostSecrets
}

// LoadConfig reads paths, environment bindings (immediately scrubbing sensitive LS env vars
// from the process environment so child processes cannot inherit them), settings, and secrets.
func LoadConfig() (*ConfigStore, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}

	dataDir := os.Getenv("POCKETD_DATA_DIR")
	if dataDir == "" {
		dataDir = filepath.Join(home, ".gemini", "antigravity-pocket")
	}

	appDataDir := os.Getenv("ANTIGRAVITY_APP_DATA_DIR")
	if appDataDir == "" {
		appDataDir = filepath.Join(home, ".gemini", "antigravity")
	}

	configRootDir := os.Getenv("POCKETD_CONFIG_ROOT")
	if configRootDir == "" {
		configRootDir = filepath.Join(home, ".gemini", "config")
	}

	pluginDir := os.Getenv("POCKETD_PLUGIN_DIR")
	if pluginDir == "" {
		pluginDir = filepath.Join(configRootDir, "plugins", PluginDirName)
	}

	listenAddr := os.Getenv("POCKETD_LISTEN")
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}

	if err := EnsurePrivateDir(dataDir); err != nil {
		return nil, err
	}

	adminSock := os.Getenv("POCKETD_ADMIN_SOCK")
	if adminSock == "" {
		adminSock = filepath.Join(dataDir, "admin.sock")
	}

	lsAddr := os.Getenv("ANTIGRAVITY_LS_ADDRESS")
	csrfTok := os.Getenv("ANTIGRAVITY_CSRF_TOKEN")

	// Defense-in-depth (C-2): scrub LS credentials from process env after reading.
	if os.Getenv("POCKETD_KEEP_ENV") != "1" {
		_ = os.Unsetenv("ANTIGRAVITY_CSRF_TOKEN")
	}

	cs := &ConfigStore{
		ListenAddr:    listenAddr,
		DataDir:       dataDir,
		AppDataDir:    appDataDir,
		ConfigRootDir: configRootDir,
		BrainDir:      filepath.Join(appDataDir, "brain"),
		PluginDir:     pluginDir,
		AdminSockPath: adminSock,
		LSAddress:     lsAddr,
		CSRFToken:     csrfTok,
		settings: model.HostSettings{
			MobileApprovalMode: false,
			ApprovalTimeoutSec: DefaultApprovalTimeoutSec,
			VAPIDSubject:       "mailto:pocket@antigravity.local",
		},
	}

	if err := cs.loadSettings(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := cs.loadSecrets(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if cs.secrets.CSRFKey == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		cs.secrets.CSRFKey = hex.EncodeToString(buf)
		if err := WriteJSONAtomic(cs.SecretsPath(), cs.secrets); err != nil {
			return nil, err
		}
	}
	return cs, nil
}

func (c *ConfigStore) SettingsPath() string { return filepath.Join(c.DataDir, "settings.json") }
func (c *ConfigStore) SecretsPath() string  { return filepath.Join(c.DataDir, "secrets.json") }
func (c *ConfigStore) DevicesPath() string  { return filepath.Join(c.DataDir, "devices.json") }
func (c *ConfigStore) AdminSecretPath() string {
	return filepath.Join(c.DataDir, "admin.secret")
}
func (c *ConfigStore) LockPath() string     { return filepath.Join(c.DataDir, "pocketd.lock") }
func (c *ConfigStore) PushSubsPath() string { return filepath.Join(c.DataDir, "push_subscriptions.json") }
func (c *ConfigStore) ACPStatePath() string { return filepath.Join(c.DataDir, "acp_sessions.json") }

func (c *ConfigStore) Settings() model.HostSettings {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s := c.settings
	if s.ApprovalTimeoutSec < 10 {
		s.ApprovalTimeoutSec = DefaultApprovalTimeoutSec
	}
	if s.ApprovalTimeoutSec > 110 {
		s.ApprovalTimeoutSec = 110
	}
	s.AllowedHosts = append([]string(nil), c.settings.AllowedHosts...)
	s.AllowedWorkspaceRoots = append([]string(nil), c.settings.AllowedWorkspaceRoots...)
	s.ApprovalToolMatchers = append([]string(nil), c.settings.ApprovalToolMatchers...)
	return s
}

func (c *ConfigStore) Secrets() model.HostSecrets {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.secrets
}

func (c *ConfigStore) UpdateSettings(fn func(*model.HostSettings)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn(&c.settings)
	if c.settings.ApprovalTimeoutSec < 10 {
		c.settings.ApprovalTimeoutSec = 10
	}
	if c.settings.ApprovalTimeoutSec > 110 {
		c.settings.ApprovalTimeoutSec = 110
	}
	return WriteJSONAtomic(c.SettingsPath(), c.settings)
}

func (c *ConfigStore) UpdateSecrets(fn func(*model.HostSecrets)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn(&c.secrets)
	return WriteJSONAtomic(c.SecretsPath(), c.secrets)
}

// RotateAdminSecret creates a fresh boot-ephemeral 256-bit local admin secret (mode 0600).
func (c *ConfigStore) RotateAdminSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(buf)
	if err := WriteAtomic(c.AdminSecretPath(), []byte(secret), 0o600); err != nil {
		return "", err
	}
	return secret, nil
}

// ReadAdminSecret verifies permissions (on Unix) and reads the current local admin secret.
func (c *ConfigStore) ReadAdminSecret() (string, error) {
	path := c.AdminSecretPath()
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("admin.secret has overly permissive file mode")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func (c *ConfigStore) loadSettings() error {
	data, err := os.ReadFile(c.SettingsPath())
	if err != nil {
		return err
	}
	// Migrate legacy plaintext secrets out of settings.json if present.
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(data, &raw)

	var s model.HostSettings
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s.ApprovalTimeoutSec < 10 || s.ApprovalTimeoutSec > 110 {
		s.ApprovalTimeoutSec = DefaultApprovalTimeoutSec
	}
	if s.VAPIDSubject == "" {
		s.VAPIDSubject = "mailto:pocket@antigravity.local"
	}
	c.settings = s

	migrated := false
	if v, ok := raw["vapidPrivateKey"]; ok {
		var key string
		if json.Unmarshal(v, &key) == nil && key != "" && c.secrets.VAPIDPrivateKey == "" {
			c.secrets.VAPIDPrivateKey = key
			migrated = true
		}
	}
	if v, ok := raw["ntfyBearerToken"]; ok {
		var tok string
		if json.Unmarshal(v, &tok) == nil && tok != "" && c.secrets.NtfyBearerToken == "" {
			c.secrets.NtfyBearerToken = tok
			migrated = true
		}
	}
	if migrated {
		_ = WriteJSONAtomic(c.SecretsPath(), c.secrets)
		_ = WriteJSONAtomic(c.SettingsPath(), c.settings)
	}
	return nil
}

func (c *ConfigStore) loadSecrets() error {
	data, err := os.ReadFile(c.SecretsPath())
	if err != nil {
		return err
	}
	var sec model.HostSecrets
	if err := json.Unmarshal(data, &sec); err != nil {
		return err
	}
	c.secrets = sec
	return nil
}
