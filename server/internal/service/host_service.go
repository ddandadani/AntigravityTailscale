package service

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/acp"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/app"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/tailscale"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

// Version is overridden at release build time via -ldflags -X.
var Version = "0.2.0"

// HostService reports host status and strictly enforces the split between
// mobile-mutable settings and host-local-only security policies.
type HostService struct {
	cfg       *store.ConfigStore
	appClient *app.LSClient
	acpMgr    *acp.Manager
	auth      *AuthService
	approvals *ApprovalService
	events    model.EventPublisher
	wsCount   func() int
}

func NewHostService(
	cfg *store.ConfigStore,
	appClient *app.LSClient,
	acpMgr *acp.Manager,
	auth *AuthService,
	approvals *ApprovalService,
	events model.EventPublisher,
	wsCount func() int,
) *HostService {
	return &HostService{
		cfg:       cfg,
		appClient: appClient,
		acpMgr:    acpMgr,
		auth:      auth,
		approvals: approvals,
		events:    events,
		wsCount:   wsCount,
	}
}

func (h *HostService) SetHubHooks(events model.EventPublisher, wsCount func() int) {
	h.events = events
	h.wsCount = wsCount
}

type HostStatus struct {
	Version            string              `json:"version"`
	HostName           string              `json:"hostName"`
	ListenAddr         string              `json:"listenAddr"`
	AppConnected       bool                `json:"appConnected"`
	ACPAvailable       bool                `json:"acpAvailable"`
	ConnectedClients   int                 `json:"connectedClients"`
	PairedDevices      int                 `json:"pairedDevices"`
	PendingApprovals   int                 `json:"pendingApprovals"`
	MobileApprovalMode bool                `json:"mobileApprovalMode"`
	ApprovalTimeoutSec int                 `json:"approvalTimeoutSec"`
	AllowRemoteTurbo   bool                `json:"allowRemoteTurbo"`
	NtfyConfigured     bool                `json:"ntfyConfigured"`
	Tailscale          model.TailscaleInfo `json:"tailscale"`
}

func (h *HostService) Status(ctx context.Context) HostStatus {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	hostName, _ := os.Hostname()
	ts := tailscale.Inspect(ctx, h.cfg.ListenAddr)
	if ts.HostName != "" {
		hostName = ts.HostName
	}
	settings := h.cfg.Settings()
	clients := 0
	if h.wsCount != nil {
		clients = h.wsCount()
	}

	return HostStatus{
		Version:            Version,
		HostName:           hostName,
		ListenAddr:         h.cfg.ListenAddr,
		AppConnected:       h.appClient.Ping(ctx),
		ACPAvailable:       h.acpMgr.Available(),
		ConnectedClients:   clients,
		PairedDevices:      len(h.auth.ListDevices()),
		PendingApprovals:   len(h.approvals.List()),
		MobileApprovalMode: settings.MobileApprovalMode,
		ApprovalTimeoutSec: settings.ApprovalTimeoutSec,
		AllowRemoteTurbo:   settings.AllowRemoteTurbo,
		NtfyConfigured:     settings.NtfyTopicURL != "",
		Tailscale:          ts,
	}
}

// MobileSettingsPatch is the ONLY schema accepted on remote mobile PATCH /api/v1/host/settings.
// Unknown fields are strictly rejected via json.Decoder.DisallowUnknownFields() (SEC-11).
type MobileSettingsPatch struct {
	MobileApprovalMode *bool `json:"mobileApprovalMode"`
	ApprovalTimeoutSec *int  `json:"approvalTimeoutSec"`
}

func (h *HostService) UpdateMobileSettings(patch MobileSettingsPatch) (map[string]any, error) {
	if patch.ApprovalTimeoutSec != nil {
		v := *patch.ApprovalTimeoutSec
		if v < 10 || v > 110 {
			return nil, fmt.Errorf("%w: approvalTimeoutSec must be between 10 and 110", model.ErrBadRequest)
		}
	}
	if err := h.cfg.UpdateSettings(func(st *model.HostSettings) {
		if patch.MobileApprovalMode != nil {
			st.MobileApprovalMode = *patch.MobileApprovalMode
		}
		if patch.ApprovalTimeoutSec != nil {
			st.ApprovalTimeoutSec = *patch.ApprovalTimeoutSec
		}
	}); err != nil {
		return nil, err
	}
	st := h.cfg.Settings()
	resp := map[string]any{
		"mobileApprovalMode": st.MobileApprovalMode,
		"approvalTimeoutSec": st.ApprovalTimeoutSec,
	}
	if h.events != nil {
		h.events.Broadcast("host.status", resp)
	}
	return resp, nil
}

// HostLocalConfigPatch is accepted ONLY over the isolated local admin socket (`pocketd config set`).
type HostLocalConfigPatch struct {
	CanonicalOrigin          *string   `json:"canonicalOrigin,omitempty"`
	TailscaleHTTPSPort       *int      `json:"tailscaleHttpsPort,omitempty"`
	AllowedHosts             *[]string `json:"allowedHosts,omitempty"`
	RequireTailscaleUser     *string   `json:"requireTailscaleUser,omitempty"`
	AllowedWorkspaceRoots    *[]string `json:"allowedWorkspaceRoots,omitempty"`
	ApprovalToolMatchers     *[]string `json:"approvalToolMatchers,omitempty"`
	AllowRemoteAlwaysApprove *bool     `json:"allowRemoteAlwaysApprove,omitempty"`
	AllowRemoteTurbo         *bool     `json:"allowRemoteTurbo,omitempty"`
	RedactNotificationBody   *bool     `json:"redactNotificationBody,omitempty"`
	NtfyTopicURL             *string   `json:"ntfyTopicUrl,omitempty"`
	NtfyBearerToken          *string   `json:"ntfyBearerToken,omitempty"`
	DefaultACPModel          *string   `json:"defaultAcpModel,omitempty"`
	AgyBinary                *string   `json:"agyBinary,omitempty"`
	MobileApprovalMode       *bool     `json:"mobileApprovalMode,omitempty"`
	ApprovalTimeoutSec       *int      `json:"approvalTimeoutSec,omitempty"`
}

func (h *HostService) UpdateLocalConfig(patch HostLocalConfigPatch) (model.HostSettings, error) {
	if patch.NtfyTopicURL != nil && strings.TrimSpace(*patch.NtfyTopicURL) != "" {
		if err := ValidateOutboundHTTPSURL(*patch.NtfyTopicURL, nil); err != nil {
			return model.HostSettings{}, err
		}
	}
	if patch.TailscaleHTTPSPort != nil {
		if *patch.TailscaleHTTPSPort < 1 || *patch.TailscaleHTTPSPort > 65535 {
			return model.HostSettings{}, fmt.Errorf("%w: tailscaleHttpsPort must be between 1 and 65535", model.ErrBadRequest)
		}
	}
	if err := h.cfg.UpdateSettings(func(st *model.HostSettings) {
		if patch.CanonicalOrigin != nil {
			st.CanonicalOrigin = strings.TrimRight(strings.TrimSpace(*patch.CanonicalOrigin), "/")
		}
		if patch.TailscaleHTTPSPort != nil {
			st.TailscaleHTTPSPort = *patch.TailscaleHTTPSPort
		}
		if patch.AllowedHosts != nil {
			st.AllowedHosts = append([]string(nil), (*patch.AllowedHosts)...)
		}
		if patch.RequireTailscaleUser != nil {
			st.RequireTailscaleUser = strings.TrimSpace(*patch.RequireTailscaleUser)
		}
		if patch.AllowedWorkspaceRoots != nil {
			st.AllowedWorkspaceRoots = append([]string(nil), (*patch.AllowedWorkspaceRoots)...)
		}
		if patch.ApprovalToolMatchers != nil {
			st.ApprovalToolMatchers = append([]string(nil), (*patch.ApprovalToolMatchers)...)
		}
		if patch.AllowRemoteAlwaysApprove != nil {
			st.AllowRemoteAlwaysApprove = *patch.AllowRemoteAlwaysApprove
		}
		if patch.AllowRemoteTurbo != nil {
			st.AllowRemoteTurbo = *patch.AllowRemoteTurbo
		}
		if patch.RedactNotificationBody != nil {
			st.RedactNotificationBody = *patch.RedactNotificationBody
		}
		if patch.NtfyTopicURL != nil {
			st.NtfyTopicURL = strings.TrimSpace(*patch.NtfyTopicURL)
		}
		if patch.DefaultACPModel != nil {
			st.DefaultACPModel = strings.TrimSpace(*patch.DefaultACPModel)
		}
		if patch.AgyBinary != nil {
			st.AgyBinary = strings.TrimSpace(*patch.AgyBinary)
		}
		if patch.MobileApprovalMode != nil {
			st.MobileApprovalMode = *patch.MobileApprovalMode
		}
		if patch.ApprovalTimeoutSec != nil {
			st.ApprovalTimeoutSec = *patch.ApprovalTimeoutSec
		}
	}); err != nil {
		return model.HostSettings{}, err
	}
	if patch.NtfyBearerToken != nil {
		if err := h.cfg.UpdateSecrets(func(sec *model.HostSecrets) {
			sec.NtfyBearerToken = strings.TrimSpace(*patch.NtfyBearerToken)
		}); err != nil {
			return model.HostSettings{}, err
		}
	}
	return h.cfg.Settings(), nil
}
