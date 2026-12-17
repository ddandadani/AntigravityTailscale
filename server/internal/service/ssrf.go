package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

var blockedCIDRs = mustParsePrefixes(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10", // CGNAT / Tailscale IPv4
	"127.0.0.0/8",
	"169.254.0.0/16", // Link-local / Cloud metadata
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/32",
	"2001:db8::/32",
	"2002::/16",
	"fc00::/7", // ULA including Tailscale IPv6 fd7a:115c:a1e0::/48
	"fe80::/10",
	"fec0::/10",
	"ff00::/8",
)

var allowedWebPushHosts = []string{
	"web.push.apple.com",
	"*.push.apple.com",
	"fcm.googleapis.com",
	"android.googleapis.com",
	"updates.push.services.mozilla.com",
	"*.notify.windows.com",
}

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsBlockedIP returns true if ip (after unmapping IPv4-mapped IPv6!) is loopback,
// private, link-local, Tailscale CGNAT/ULA, unspecified, multicast, or special-use.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateOutboundHTTPSURL validates scheme=https, absence of userinfo, host presence,
// literal IP checks, and optional hostname allowlist matching.
func ValidateOutboundHTTPSURL(raw string, allowHostPatterns []string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return fmt.Errorf("%w: invalid URL length", model.ErrUnsafeURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: malformed URL", model.ErrUnsafeURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: only https URLs are permitted", model.ErrUnsafeURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: URL userinfo is not permitted", model.ErrUnsafeURL)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".ts.net") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("%w: forbidden destination host", model.ErrUnsafeURL)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip) {
			return fmt.Errorf("%w: blocked destination IP", model.ErrUnsafeURL)
		}
	}
	if len(allowHostPatterns) > 0 && !matchesHostAllowlist(host, allowHostPatterns) {
		return fmt.Errorf("%w: destination host not in allowlist", model.ErrUnsafeURL)
	}
	return nil
}

// ValidateWebPushEndpoint ensures Web Push subscription endpoints use https:// and belong
// strictly to known browser push providers (prevents Web Push SSRF).
func ValidateWebPushEndpoint(raw string) error {
	return ValidateOutboundHTTPSURL(raw, allowedWebPushHosts)
}

func matchesHostAllowlist(host string, patterns []string) bool {
	for _, pat := range patterns {
		pat = strings.ToLower(pat)
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".push.apple.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		} else if host == pat {
			return true
		}
	}
	return false
}

// NewSSRFSafeHTTPClient creates an HTTP client that disables env proxies, forbids redirects,
// and verifies the resolved destination IP in Dialer.Control (immune to DNS rebinding & IPv4-mapped IPv6).
func NewSSRFSafeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return model.ErrUnsafeURL
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || IsBlockedIP(addr) {
				return fmt.Errorf("%w: blocked dial target", model.ErrUnsafeURL)
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:                 nil, // Never allow HTTP_PROXY/HTTPS_PROXY SSRF bypass
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("outbound redirects are disabled")
		},
	}
}

// SafeDialContext helper exported for unit testing dial-time IP blocking directly.
func CheckDialAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || IsBlockedIP(addr) {
		return model.ErrUnsafeURL
	}
	return nil
}

// Compile-time unused context check guard
var _ context.Context
