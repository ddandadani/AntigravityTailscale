package model

import "time"

type ConversationSource string

const (
	SourceApp ConversationSource = "app"
	SourceACP ConversationSource = "acp"
)

type RunState string

const (
	RunStateIdle       RunState = "IDLE"
	RunStateRunning    RunState = "RUNNING"
	RunStateCancelling RunState = "CANCELLING"
	RunStateError      RunState = "ERROR"
)

type ConversationCaps struct {
	CanReply         bool `json:"canReply"`
	CanCancel        bool `json:"canCancel"`
	CanContinueInACP bool `json:"canContinueInAcp"`
	HasArtifacts     bool `json:"hasArtifacts"`
}

type Conversation struct {
	ID           string             `json:"id"`
	Source       ConversationSource `json:"source"`
	Title        string             `json:"title"`
	Summary      string             `json:"summary,omitempty"`
	ProjectID    string             `json:"projectId,omitempty"`
	Cwd          string             `json:"cwd,omitempty"`
	Model        string             `json:"model,omitempty"`
	Mode         string             `json:"mode,omitempty"`
	RunState     RunState           `json:"runState"`
	Pinned       bool               `json:"pinned"`
	Starred      bool               `json:"starred"`
	Archived     bool               `json:"archived"`
	Tags         []string           `json:"tags,omitempty"`
	CreatedAt    time.Time          `json:"createdAt"`
	UpdatedAt    time.Time          `json:"updatedAt"`
	Capabilities ConversationCaps   `json:"capabilities"`
}

// Project represents an Antigravity desktop workspace/project from ~/.gemini/config/projects/*.json.
type Project struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// SkillSummary represents a lightweight metadata entry parsed from a SKILL.md frontmatter header.
type SkillSummary struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Scope       string `json:"scope"` // "project", "global", or "plugin"
	Source      string `json:"source,omitempty"`
}

type ToolCallInfo struct {
	ID     string         `json:"id,omitempty"`
	Name   string         `json:"name"`
	Args   map[string]any `json:"args,omitempty"`
	Status string         `json:"status,omitempty"`
	Output string         `json:"output,omitempty"`
}

type MessageStep struct {
	StepIndex       int            `json:"stepIndex"`
	Role            string         `json:"role"` // "user", "assistant", "tool", "system"
	Content         string         `json:"content,omitempty"`
	Thinking        string         `json:"thinking,omitempty"`
	Model           string         `json:"model,omitempty"`
	ToolCalls       []ToolCallInfo `json:"toolCalls,omitempty"`
	ToolName        string         `json:"toolName,omitempty"`
	Status          string         `json:"status,omitempty"`
	Truncated       bool           `json:"truncated,omitempty"`
	InputTokens     int            `json:"inputTokens,omitempty"`
	OutputTokens    int            `json:"outputTokens,omitempty"`
	CacheReadTokens int            `json:"cacheReadTokens,omitempty"`
	CreatedAt       time.Time      `json:"createdAt"`
}

type Artifact struct {
	Path        string    `json:"path"`
	Name        string    `json:"name"`
	ContentType string    `json:"contentType"`
	SizeBytes   int64     `json:"sizeBytes"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type ApprovalOption struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"` // "allow_once", "allow_always", "reject_once"
}

type ApprovalRequest struct {
	ID             string           `json:"id"`
	Source         string           `json:"source"` // "hook" or "acp"
	ConversationID string           `json:"conversationId"`
	ToolName       string           `json:"toolName"`
	Args           map[string]any   `json:"args,omitempty"`
	Cwd            string           `json:"cwd,omitempty"`
	StepIdx        int              `json:"stepIdx,omitempty"`
	Options        []ApprovalOption `json:"options,omitempty"`
	CreatedAt      time.Time        `json:"createdAt"`
	ExpiresAt      time.Time        `json:"expiresAt"`
}

type ApprovalDecision struct {
	Decision string `json:"decision"` // "allow", "allow_always", "deny", "ask"
	OptionID string `json:"optionId,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type StreamDelta struct {
	ConversationID string         `json:"conversationId"`
	Kind           string         `json:"kind"` // "text", "thinking", "tool_call", "tool_call_update", "plan", "done", "error"
	Text           string         `json:"text,omitempty"`
	ToolCall       *ToolCallInfo  `json:"toolCall,omitempty"`
	Data           map[string]any `json:"data,omitempty"`
}

type StreamEvent struct {
	BootEpoch string    `json:"bootEpoch,omitempty"`
	Seq       uint64    `json:"seq"`
	Type      string    `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload"`
}

type AuthMode string

const (
	AuthModeCookie AuthMode = "cookie"
	AuthModeBearer AuthMode = "bearer"
)

// Device is persisted in devices.json (token hash only, never plaintext token).
type Device struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Platform      string    `json:"platform"`
	AuthMode      AuthMode  `json:"authMode"`
	TokenHash     string    `json:"tokenHash"`
	TailscaleUser string    `json:"tailscaleUser,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
	LastSeenAt    time.Time `json:"lastSeenAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

// PublicDevice is the safe projection returned by APIs.
type PublicDevice struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Platform      string    `json:"platform"`
	AuthMode      AuthMode  `json:"authMode"`
	TailscaleUser string    `json:"tailscaleUser,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
	LastSeenAt    time.Time `json:"lastSeenAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

type PairingChallenge struct {
	ChallengeID string    `json:"challengeId"`
	Code        string    `json:"code"`
	ServerNonce string    `json:"serverNonce"`
	AllowBearer bool      `json:"allowBearer"`
	AutoApprove bool      `json:"autoApprove"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

type PairStatus struct {
	ChallengeID   string    `json:"challengeId"`
	State         string    `json:"state"` // "waiting_scan", "pending_confirm", "approved", "denied", "expired"
	DeviceID      string    `json:"deviceId,omitempty"`
	DeviceName    string    `json:"deviceName,omitempty"`
	Platform      string    `json:"platform,omitempty"`
	TailscaleUser string    `json:"tailscaleUser,omitempty"`
	SAS           string    `json:"sas,omitempty"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

type TailscaleInfo struct {
	Installed    bool     `json:"installed"`
	BinaryPath   string   `json:"binaryPath,omitempty"`
	Running      bool     `json:"running"`
	BackendState string   `json:"backendState,omitempty"`
	HostName     string   `json:"hostName,omitempty"`
	DNSName      string   `json:"dnsName,omitempty"`
	TailscaleIPs []string `json:"tailscaleIps,omitempty"`
	HTTPSURL     string   `json:"httpsUrl,omitempty"`
	ServeActive  bool     `json:"serveActive"`
	FunnelActive bool     `json:"funnelActive"`
	Error        string   `json:"error,omitempty"`
}

// HostSettings holds non-secret persisted settings (settings.json).
// Host-local security policies are never mutable via mobile HTTP APIs.
type HostSettings struct {
	// Mobile-mutable fields
	MobileApprovalMode bool `json:"mobileApprovalMode"`
	ApprovalTimeoutSec int  `json:"approvalTimeoutSec"`

	// Host-local-only fields
	CanonicalOrigin          string   `json:"canonicalOrigin,omitempty"`
	TailscaleHTTPSPort       int      `json:"tailscaleHttpsPort,omitempty"`
	AllowedHosts             []string `json:"allowedHosts,omitempty"`
	RequireTailscaleUser     string   `json:"requireTailscaleUser,omitempty"`
	AllowedWorkspaceRoots    []string `json:"allowedWorkspaceRoots,omitempty"`
	ApprovalToolMatchers     []string `json:"approvalToolMatchers,omitempty"`
	AllowRemoteAlwaysApprove bool     `json:"allowRemoteAlwaysApprove"`
	AllowRemoteTurbo         bool     `json:"allowRemoteTurbo"`
	RedactNotificationBody   bool     `json:"redactNotificationBody"`
	NtfyTopicURL             string   `json:"ntfyTopicUrl,omitempty"`
	DefaultACPModel          string   `json:"defaultAcpModel,omitempty"`
	AgyBinary                string   `json:"agyBinary,omitempty"`
	VAPIDPublicKey           string   `json:"vapidPublicKey,omitempty"`
	VAPIDSubject             string   `json:"vapidSubject,omitempty"`
}

// HostSecrets holds secret material strictly separated into secrets.json (0600).
type HostSecrets struct {
	VAPIDPrivateKey string `json:"vapidPrivateKey,omitempty"`
	CSRFKey         string `json:"csrfKey,omitempty"`
	NtfyBearerToken string `json:"ntfyBearerToken,omitempty"`
}

type PushSubscription struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256dh string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
	DeviceID string `json:"deviceId,omitempty"`
}

type Notification struct {
	Title          string `json:"title"`
	Body           string `json:"body"`
	Category       string `json:"category"` // "approval", "done", "error", "security", "info"
	ConversationID string `json:"conversationId,omitempty"`
	ApprovalID     string `json:"approvalId,omitempty"`
	Priority       string `json:"priority,omitempty"` // "high", "default"
}
