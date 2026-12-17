export type ConversationSource = "app" | "acp";
export type RunState = "IDLE" | "RUNNING" | "CANCELLING" | "ERROR";
export type ExecutionMode = "review" | "auto" | "turbo";
export type ThinkingLevel = "low" | "medium" | "high" | "xhigh";

export interface ConversationCaps {
  canReply: boolean;
  canCancel: boolean;
  canContinueInAcp: boolean;
  hasArtifacts: boolean;
}

export interface Conversation {
  id: string;
  source: ConversationSource;
  title: string;
  summary?: string;
  projectId?: string;
  cwd?: string;
  model?: string;
  mode?: ExecutionMode | string;
  runState: RunState;
  pinned: boolean;
  starred: boolean;
  archived: boolean;
  tags?: string[];
  createdAt: string;
  updatedAt: string;
  capabilities: ConversationCaps;
}

export interface Project {
  id: string;
  name: string;
  path?: string;
}

export interface SkillSummary {
  name: string;
  description: string;
  scope: "project" | "global" | "plugin" | string;
  source?: string;
}

export interface ToolCallInfo {
  id?: string;
  name: string;
  args?: Record<string, unknown>;
  status?: string;
  output?: string;
}

export interface MessageStep {
  stepIndex: number;
  role: "user" | "assistant" | "tool" | "system";
  content?: string;
  thinking?: string;
  model?: string;
  toolCalls?: ToolCallInfo[];
  toolName?: string;
  status?: string;
  truncated?: boolean;
  createdAt: string;
}

export interface Artifact {
  path: string;
  name: string;
  contentType: string;
  sizeBytes: number;
  updatedAt: string;
}

export interface ApprovalOption {
  id: string;
  label: string;
  kind: string;
}

export interface ApprovalRequest {
  id: string;
  source: "hook" | "acp";
  conversationId: string;
  toolName: string;
  args?: Record<string, unknown>;
  cwd?: string;
  options?: ApprovalOption[];
  createdAt: string;
  expiresAt: string;
}

export interface HostInfo {
  version: string;
  hostName: string;
  listenAddr: string;
  appConnected: boolean;
  acpAvailable: boolean;
  connectedClients: number;
  pairedDevices: number;
  pendingApprovals: number;
  mobileApprovalMode: boolean;
  approvalTimeoutSec: number;
  allowRemoteTurbo?: boolean;
  ntfyConfigured: boolean;
  tailscale: {
    installed: boolean;
    running: boolean;
    dnsName?: string;
    httpsUrl?: string;
    serveActive: boolean;
    funnelActive?: boolean;
    error?: string;
  };
}

export interface StreamDelta {
  conversationId: string;
  kind: "text" | "thinking" | "tool_call" | "tool_call_update" | "plan" | "done" | "error";
  text?: string;
  toolCall?: ToolCallInfo;
  data?: Record<string, unknown>;
}

export interface StreamEvent {
  bootEpoch?: string;
  seq: number;
  type: string;
  timestamp: string;
  payload: unknown;
}
