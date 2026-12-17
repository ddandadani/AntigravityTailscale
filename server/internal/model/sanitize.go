package model

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	convIDRegex  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	modelIDRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$`)
	ansiRegex    = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
)

// IsValidConversationID enforces a strict allowlist rejecting ".", "..", and path separators.
func IsValidConversationID(id string) bool {
	if !convIDRegex.MatchString(id) {
		return false
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return false
	}
	return true
}

// NormalizeCode canonicalizes user-entered pairing codes.
func NormalizeCode(code string) string {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

// ComputeSAS derives a 6-character Short Authentication String (XXX-XXX)
// cryptographically bound to the pairing code, both nonces, and canonical host.
func ComputeSAS(code, serverNonce, clientNonce, canonicalHost string) string {
	mac := hmac.New(sha256.New, []byte(NormalizeCode(code)))
	_, _ = fmt.Fprintf(mac, "agp-sas-v2|%s|%s|%s", serverNonce, clientNonce, strings.ToLower(strings.TrimSpace(canonicalHost)))
	sum := mac.Sum(nil)
	encoded := strings.TrimRight(base32.StdEncoding.EncodeToString(sum[:4]), "=")
	if len(encoded) < 6 {
		encoded += "AAAAAA"
	}
	return encoded[:3] + "-" + encoded[3:6]
}

// SanitizeDisplayString strips ANSI escape sequences, Unicode bidirectional override
// characters (e.g. U+202E), zero-width joiners/spaces, and non-printable control chars.
func SanitizeDisplayString(in string) string {
	cleaned := ansiRegex.ReplaceAllString(in, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		// Reject bidi overrides/isolates & zero-width obfuscation characters
		if (r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) ||
			r == 0x200B || r == 0x200C || r == 0x200D || r == 0x200E || r == 0x200F ||
			r == 0xFEFF || r == 0x061C {
			continue
		}
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeArgs recursively strips deceptive control/bidi/ANSI chars from approval arguments.
func SanitizeArgs(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[SanitizeDisplayString(k)] = sanitizeAny(v)
	}
	return out
}

func sanitizeAny(v any) any {
	switch val := v.(type) {
	case string:
		return SanitizeDisplayString(val)
	case map[string]any:
		return SanitizeArgs(val)
	case []any:
		arr := make([]any, len(val))
		for i, item := range val {
			arr[i] = sanitizeAny(item)
		}
		return arr
	default:
		return v
	}
}

// NormalizeExecutionMode validates and normalizes an execution/approval mode string.
// Allowed values: "", "review" (default), "auto", "turbo".
func NormalizeExecutionMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case "", "default", "review":
		return "review", nil
	case "auto":
		return "auto", nil
	case "turbo":
		return "turbo", nil
	default:
		return "", fmt.Errorf("%w: unsupported mode %q", ErrBadRequest, raw)
	}
}

// ResolveModelSpec validates a model identifier and optionally composes a Gemini 4
// thinking-effort suffix (low | medium | high | xhigh).
func ResolveModelSpec(rawModel, rawThinking string) (string, error) {
	m := strings.TrimSpace(rawModel)
	t := strings.ToLower(strings.TrimSpace(rawThinking))
	if m == "" || strings.EqualFold(m, "default") {
		return "", nil
	}
	if !modelIDRegex.MatchString(m) {
		return "", fmt.Errorf("%w: invalid model identifier", ErrBadRequest)
	}
	if t == "" || t == "default" {
		return m, nil
	}
	switch t {
	case "low", "medium", "high", "xhigh":
	default:
		return "", fmt.Errorf("%w: unsupported thinking level %q", ErrBadRequest, rawThinking)
	}
	lower := strings.ToLower(m)
	// Carbon supports low/medium/high; Neon & Hydrogen support low/medium/high/xhigh.
	switch lower {
	case "gemini-4-carbon":
		if t == "xhigh" {
			t = "high"
		}
		return lower + "-" + t, nil
	case "gemini-4-neon", "gemini-4-hydrogen":
		return lower + "-" + t, nil
	default:
		// Tier aliases ("flash", "pro", "flash_lite") or already-suffixed custom IDs pass through cleanly.
		return m, nil
	}
}

// TruncateUTF8 safely truncates s to at most maxRunes Unicode runes without splitting multi-byte chars.
func TruncateUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	if maxRunes <= 3 {
		return string(r[:maxRunes])
	}
	return string(r[:maxRunes-3]) + "..."
}

// ValidateOptionDecision enforces strict consistency between an approval decision, an optional
// client-supplied optionId, the server's offered option list, and host-local allowAlways policy.
func ValidateOptionDecision(decision, optionID string, offered []ApprovalOption, allowAlways bool) (string, error) {
	if decision == "allow_always" && !allowAlways {
		return "", fmt.Errorf("%w: allow_always is disabled by host policy", ErrForbidden)
	}
	optID := strings.TrimSpace(optionID)
	if optID == "" {
		return "", nil
	}
	if len(offered) == 0 {
		return "", fmt.Errorf("%w: optionId supplied for request with no selectable options", ErrBadRequest)
	}
	for _, o := range offered {
		if o.ID != optID {
			continue
		}
		if o.Kind == "allow_always" && !allowAlways {
			return "", fmt.Errorf("%w: allow_always option is disabled by host policy", ErrForbidden)
		}
		switch decision {
		case "allow":
			if o.Kind != "allow_once" {
				return "", fmt.Errorf("%w: optionId kind %q does not match allow decision", ErrForbidden, o.Kind)
			}
		case "allow_always":
			if o.Kind != "allow_always" && o.Kind != "allow_once" {
				return "", fmt.Errorf("%w: optionId kind %q does not match allow_always decision", ErrForbidden, o.Kind)
			}
		case "deny":
			if o.Kind != "reject_once" && o.Kind != "reject_always" {
				return "", fmt.Errorf("%w: optionId kind %q does not match deny decision", ErrForbidden, o.Kind)
			}
		default:
			return "", fmt.Errorf("%w: optionId is not valid for decision %q", ErrBadRequest, decision)
		}
		return o.ID, nil
	}
	return "", fmt.Errorf("%w: unknown optionId", ErrBadRequest)
}

// ContainsSensitivePath recursively inspects decoded Go strings/maps/slices for any reference to
// Antigravity Pocket internals, brain transcripts, or user credential directories.
// Handles both POSIX and Windows separators cleanly without JSON-escaping artifacts.
func ContainsSensitivePath(values any, dataDir, appDataDir string) bool {
	home, _ := os.UserHomeDir()
	normSlash := func(p string) string {
		if p == "" {
			return ""
		}
		return strings.ToLower(strings.ReplaceAll(filepath.Clean(p), `\`, `/`))
	}

	normDataDir := normSlash(dataDir)
	normAppBrain := ""
	if appDataDir != "" {
		normAppBrain = normSlash(filepath.Join(appDataDir, "brain"))
	}
	normHome := normSlash(home)
	normGemini := ""
	if home != "" {
		normGemini = normSlash(filepath.Join(home, ".gemini"))
	}

	sensitiveSubstrings := []string{
		"antigravity-pocket",
		"admin.secret",
		"admin.sock",
		"secrets.json",
		"devices.json",
		".system_generated",
		"/.ssh",
		"/.gnupg",
		"/.aws",
		"/.kube",
		"/.docker",
		"/.netrc",
		"/.config/gh",
		"/.config/gcloud",
		"/.gemini/config",
		"/.gemini/antigravity",
		"library/keychains",
		"appdata/roaming/gnupg",
	}
	// Bare relative references that can appear inside shell commands (e.g. `cd ~ && cat .ssh/id_rsa`).
	sensitiveRelativeTokens := []string{
		".ssh/",
		".gnupg/",
		".aws/",
		".kube/",
		".docker/",
		".netrc",
		".gemini/",
	}

	checkString := func(raw string) bool {
		if raw == "" {
			return false
		}
		s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), `\`, `/`))
		for _, needle := range sensitiveSubstrings {
			if strings.Contains(s, needle) {
				return true
			}
		}
		for _, tok := range sensitiveRelativeTokens {
			if strings.Contains(s, tok) || strings.HasSuffix(s, strings.TrimSuffix(tok, "/")) {
				return true
			}
		}
		if normDataDir != "" && strings.Contains(s, normDataDir) {
			return true
		}
		if normAppBrain != "" && strings.Contains(s, normAppBrain) {
			return true
		}
		// Check expanded path ancestry: block both children inside dataDir/brain AND
		// parent-dir searches directly targeting ~/.gemini or the exact parent of dataDir.
		expanded := strings.TrimSpace(raw)
		if strings.HasPrefix(expanded, "~/") && home != "" {
			expanded = filepath.Join(home, expanded[2:])
		}
		if filepath.IsAbs(expanded) {
			clean := normSlash(expanded)
			if normDataDir != "" && (clean == normDataDir || strings.HasPrefix(clean, normDataDir+"/")) {
				return true
			}
			if normAppBrain != "" && (clean == normAppBrain || strings.HasPrefix(clean, normAppBrain+"/")) {
				return true
			}
			if normGemini != "" && (clean == normGemini || strings.HasPrefix(clean, normGemini+"/")) {
				return true
			}
			if normHome != "" && clean == normHome {
				// Searching or reading the entire home directory root would expose ~/.ssh & ~/.gemini.
				return true
			}
		}
		return false
	}

	var scan func(v any) bool
	scan = func(v any) bool {
		switch val := v.(type) {
		case string:
			return checkString(val)
		case []string:
			for _, s := range val {
				if checkString(s) {
					return true
				}
			}
		case map[string]any:
			for _, sub := range val {
				if scan(sub) {
					return true
				}
			}
		case []any:
			for _, sub := range val {
				if scan(sub) {
					return true
				}
			}
		}
		return false
	}
	return scan(values)
}

// TruncateHookArgs bounds oversized string fields in PreToolUse arguments so huge
// write_to_file payloads never exceed the 1 MiB HTTP cap or bloat WebSocket replay buffers.
func TruncateHookArgs(in map[string]any, maxFieldBytes int) map[string]any {
	if len(in) == 0 {
		return nil
	}
	if maxFieldBytes <= 0 {
		maxFieldBytes = 32 * 1024
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = truncateAny(v, maxFieldBytes)
	}
	return out
}

func truncateAny(v any, maxBytes int) any {
	switch val := v.(type) {
	case string:
		if len(val) > maxBytes {
			return fmt.Sprintf("%s... [truncated %d bytes]", val[:maxBytes], len(val)-maxBytes)
		}
		return val
	case map[string]any:
		return TruncateHookArgs(val, maxBytes)
	case []any:
		arr := make([]any, len(val))
		for i, item := range val {
			arr[i] = truncateAny(item, maxBytes)
		}
		return arr
	default:
		return v
	}
}
