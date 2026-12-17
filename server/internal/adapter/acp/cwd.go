package acp

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

var sensitiveHomeRelDirs = []string{
	".ssh",
	".gnupg",
	".aws",
	".kube",
	".docker",
	".netrc",
	".gemini",
	filepath.Join(".config", "gh"),
	filepath.Join(".config", "gcloud"),
	filepath.Join("Library", "Keychains"),
}

// ValidateCwd canonicalizes requested via EvalSymlinks, verifies it exists and is a directory,
// enforces allowedRoots (or $HOME subdirectories when allowedRoots is empty), and blocks
// sensitive credential directories and all of their descendants (case-folded on macOS/Windows).
func ValidateCwd(requested string, allowedRoots []string, dataDir string) (string, error) {
	raw := strings.TrimSpace(requested)
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("%w: cannot determine home directory", model.ErrForbidden)
	}
	if raw == "" {
		if len(allowedRoots) > 0 {
			raw = allowedRoots[0]
		} else {
			return "", fmt.Errorf("%w: workspace cwd is required", model.ErrBadRequest)
		}
	}
	if strings.HasPrefix(raw, "~/") {
		raw = filepath.Join(home, raw[2:])
	}

	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("%w: workspace directory does not exist", model.ErrBadRequest)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", model.ErrInvalidPath
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("%w: workspace path must be an existing directory", model.ErrBadRequest)
	}

	// Always block dataDir and sensitive credential directories & all descendants.
	if dataDir != "" {
		if dd, err := canonicalOrAbs(dataDir); err == nil && isSameOrDescendant(resolved, dd) {
			return "", fmt.Errorf("%w: workspace path is restricted", model.ErrForbidden)
		}
	}
	canonHome, _ := canonicalOrAbs(home)
	for _, rel := range sensitiveHomeRelDirs {
		blocked := filepath.Join(canonHome, rel)
		if isSameOrDescendant(resolved, blocked) {
			return "", fmt.Errorf("%w: workspace path is inside a restricted directory", model.ErrForbidden)
		}
	}

	// Enforce explicit allowedWorkspaceRoots when configured; otherwise require strict
	// descendant of $HOME (rejecting /etc, /, and $HOME root itself).
	if len(allowedRoots) > 0 {
		matched := false
		for _, root := range allowedRoots {
			canonRoot, err := canonicalOrAbs(root)
			if err != nil {
				continue
			}
			if isSameOrDescendant(resolved, canonRoot) {
				matched = true
				break
			}
		}
		if !matched {
			return "", fmt.Errorf("%w: workspace path is outside allowedWorkspaceRoots", model.ErrForbidden)
		}
		return resolved, nil
	}

	// Default policy: must be a strict subdirectory under $HOME (never $HOME root itself).
	if !isSameOrDescendant(resolved, canonHome) || samePath(resolved, canonHome) {
		return "", fmt.Errorf("%w: workspace must be a project directory under home or configured allowedWorkspaceRoots", model.ErrForbidden)
	}
	return resolved, nil
}

func canonicalOrAbs(p string) (string, error) {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Abs(r)
	}
	return filepath.Abs(p)
}

func samePath(a, b string) bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func isSameOrDescendant(target, ancestor string) bool {
	t := filepath.Clean(target)
	a := filepath.Clean(ancestor)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		t = strings.ToLower(t)
		a = strings.ToLower(a)
	}
	rel, err := filepath.Rel(a, t)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))
}

// BuildScrubbedEnv constructs a strict minimal environment allowlist for `agy acp` subprocesses,
// guaranteeing ANTIGRAVITY_CSRF_TOKEN, ANTIGRAVITY_LS_ADDRESS, and POCKETD_* are NEVER inherited.
func BuildScrubbedEnv() []string {
	allowKeys := []string{
		"HOME", "PATH", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
		"TMPDIR", "SHELL", "TERM", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
		// Windows essentials
		"SystemRoot", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "ComSpec",
	}
	env := make([]string, 0, len(allowKeys))
	for _, k := range allowKeys {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}
