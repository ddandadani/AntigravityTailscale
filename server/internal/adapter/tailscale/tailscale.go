package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

type statusJSON struct {
	BackendState string   `json:"BackendState"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	Self         struct {
		HostName string `json:"HostName"`
		DNSName  string `json:"DNSName"`
	} `json:"Self"`
}

// FindBinary locates the Tailscale CLI across PATH and standard OS bundle paths.
func FindBinary() (string, error) {
	if p, err := exec.LookPath("tailscale"); err == nil {
		return p, nil
	}
	var candidates []string
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates,
			"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
			"/opt/homebrew/bin/tailscale",
			"/usr/local/bin/tailscale",
		)
	case "windows":
		candidates = append(candidates,
			`C:\Program Files\Tailscale\tailscale.exe`,
			`C:\Program Files (x86)\Tailscale\tailscale.exe`,
		)
	default:
		candidates = append(candidates, "/usr/bin/tailscale", "/usr/local/bin/tailscale")
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("tailscale CLI not found")
}

// Inspect gathers Tailscale connection, Serve target, and Funnel exposure state.
func Inspect(ctx context.Context, listenAddr string) model.TailscaleInfo {
	bin, err := FindBinary()
	if err != nil {
		return model.TailscaleInfo{Installed: false, Error: err.Error()}
	}
	info := model.TailscaleInfo{Installed: true, BinaryPath: bin}

	cmd := exec.CommandContext(ctx, bin, "status", "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		info.Error = fmt.Sprintf("tailscale status failed: %s", msg)
		return info
	}
	parsed, err := ParseStatusJSON(stdout.Bytes())
	if err != nil {
		info.Error = fmt.Sprintf("parse tailscale status: %v", err)
		return info
	}
	info.BackendState = parsed.BackendState
	info.Running = parsed.Running
	info.HostName = parsed.HostName
	info.DNSName = parsed.DNSName
	info.TailscaleIPs = parsed.TailscaleIPs
	if info.DNSName != "" {
		info.HTTPSURL = "https://" + info.DNSName
	}

	serveCmd := exec.CommandContext(ctx, bin, "serve", "status", "--json")
	var serveOut bytes.Buffer
	serveCmd.Stdout = &serveOut
	if err := serveCmd.Run(); err == nil && serveOut.Len() > 0 {
		info.ServeActive, info.FunnelActive = ParseServeStatusJSON(serveOut.Bytes(), listenAddr)
	}
	return info
}

// ParseStatusJSON parses `tailscale status --json` output cleanly.
func ParseStatusJSON(raw []byte) (model.TailscaleInfo, error) {
	var st statusJSON
	if err := json.Unmarshal(raw, &st); err != nil {
		return model.TailscaleInfo{}, err
	}
	dns := strings.TrimSuffix(strings.TrimSpace(st.Self.DNSName), ".")
	return model.TailscaleInfo{
		BackendState: st.BackendState,
		Running:      strings.EqualFold(st.BackendState, "Running"),
		HostName:     st.Self.HostName,
		DNSName:      dns,
		TailscaleIPs: st.TailscaleIPs,
	}, nil
}

// ParseServeStatusJSON inspects `tailscale serve status --json` for both active proxy
// targeting listenAddr and whether Tailscale Funnel (public internet exposure) is enabled.
func ParseServeStatusJSON(raw []byte, listenAddr string) (serveActive bool, funnelActive bool) {
	var parsed struct {
		AllowFunnel map[string]bool `json:"AllowFunnel"`
	}
	if err := json.Unmarshal(raw, &parsed); err == nil {
		for _, allowed := range parsed.AllowFunnel {
			if allowed {
				funnelActive = true
				break
			}
		}
	}
	s := string(raw)
	if listenAddr == "" {
		serveActive = strings.Contains(s, "127.0.0.1") || strings.Contains(s, "localhost")
		return serveActive, funnelActive
	}
	if strings.Contains(s, listenAddr) {
		serveActive = true
		return serveActive, funnelActive
	}
	if _, port, ok := strings.Cut(listenAddr, ":"); ok && port != "" {
		serveActive = strings.Contains(s, ":"+port)
	}
	return serveActive, funnelActive
}

// FormatHTTPSURL formats a Tailnet HTTPS URL, omitting :443 for the default port.
func FormatHTTPSURL(dnsName string, port int) string {
	dns := strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if dns == "" {
		return ""
	}
	if port <= 0 || port == 443 {
		return "https://" + dns
	}
	return fmt.Sprintf("https://%s:%d", dns, port)
}

// EnableServe configures targeted Tailscale HTTPS:443 serving without enabling Funnel.
func EnableServe(ctx context.Context, listenAddr string) (string, error) {
	return EnableServeOnPort(ctx, listenAddr, 443)
}

// EnableServeOnPort configures targeted Tailscale HTTPS serving on the chosen port (default 443)
// without enabling Funnel or clobbering unrelated ports.
func EnableServeOnPort(ctx context.Context, listenAddr string, httpsPort int) (string, error) {
	if httpsPort <= 0 || httpsPort > 65535 {
		httpsPort = 443
	}
	bin, err := FindBinary()
	if err != nil {
		return "", err
	}
	target := listenAddr
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "http://" + target
	}
	cmd := exec.CommandContext(ctx, bin, "serve", "--bg", fmt.Sprintf("--https=%d", httpsPort), target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("tailscale serve failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// DisableServe turns off only the HTTPS:443 handler (never wipes unrelated serve config).
func DisableServe(ctx context.Context) (string, error) {
	return DisableServeOnPort(ctx, 443)
}

// DisableServeOnPort turns off only the specified HTTPS port handler (default 443).
func DisableServeOnPort(ctx context.Context, httpsPort int) (string, error) {
	if httpsPort <= 0 || httpsPort > 65535 {
		httpsPort = 443
	}
	bin, err := FindBinary()
	if err != nil {
		return "", err
	}
	out, err := exec.CommandContext(ctx, bin, "serve", fmt.Sprintf("--https=%d", httpsPort), "off").CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("tailscale serve off failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
