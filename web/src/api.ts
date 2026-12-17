import type {
  ApprovalRequest,
  Artifact,
  Conversation,
  ExecutionMode,
  HostInfo,
  MessageStep,
  Project,
  SkillSummary,
  StreamEvent,
  ThinkingLevel,
} from "./types";

let csrfToken = "";
let bootEpoch = "";

export function getCSRFToken(): string {
  return csrfToken;
}

export function setCSRFToken(tok: string) {
  csrfToken = tok;
}

/**
 * Extracts `#pair=<CODE>` strictly from the URL fragment (never `?pair=` query param)
 * and immediately strips the fragment from browser history via history.replaceState.
 */
export function extractPairFragment(
  hash: string = window.location.hash,
  clearHistory: () => void = () => window.history.replaceState({}, "", window.location.pathname)
): string {
  const cleaned = hash.startsWith("#") ? hash.slice(1) : hash;
  const params = new URLSearchParams(cleaned);
  const code = (params.get("pair") || "").trim();
  if (code) {
    clearHistory();
  }
  return code;
}

export function generateClientNonce(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export class APIError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string>),
  };
  if (csrfToken && method !== "GET" && method !== "HEAD") {
    headers["X-Pocket-CSRF"] = csrfToken;
  }

  const resp = await fetch(path, {
    ...init,
    method,
    credentials: "same-origin",
    headers,
  });

  const text = await resp.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = {};
    }
  }

  if (resp.status === 401) {
    const code = typeof data.code === "string" ? data.code : "unauthorized";
    if (code !== "pending_confirmation") {
      csrfToken = "";
    }
    throw new APIError(401, code, (data.error as string) || "UNAUTHORIZED");
  }
  if (!resp.ok) {
    throw new APIError(
      resp.status,
      (data.code as string) || "error",
      (data.error as string) || `HTTP ${resp.status}`
    );
  }
  return data as T;
}

export interface SessionInfo {
  device: {
    id: string;
    name: string;
    platform: string;
  };
  authMode: string;
  csrfToken: string;
  bootEpoch: string;
}

export async function fetchSession(): Promise<SessionInfo> {
  const res = await request<SessionInfo>("/api/v1/session");
  csrfToken = res.csrfToken || "";
  bootEpoch = res.bootEpoch || "";
  return res;
}

export async function exchangePairingCode(code: string, deviceName: string) {
  const clientNonce = generateClientNonce();
  const res = await request<{
    status: "pending_confirm" | "approved";
    challengeId: string;
    sas: string;
    csrfToken?: string;
    hostName: string;
    version: string;
  }>("/api/v1/pair/exchange", {
    method: "POST",
    body: JSON.stringify({
      code,
      deviceName,
      platform: "pwa",
      clientNonce,
    }),
  });
  if (res.csrfToken) {
    csrfToken = res.csrfToken;
  }
  return res;
}

export async function logoutSession() {
  await request("/api/v1/session/logout", { method: "POST", body: "{}" });
  csrfToken = "";
}

export async function fetchHostInfo(): Promise<HostInfo> {
  return request<HostInfo>("/api/v1/host");
}

export async function updateMobileSettings(patch: {
  mobileApprovalMode?: boolean;
  approvalTimeoutSec?: number;
}) {
  return request<Record<string, unknown>>("/api/v1/host/settings", {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
}

export async function fetchProjects() {
  return request<{ projects: Project[] }>("/api/v1/projects");
}

export async function fetchSkills(projectId?: string) {
  const q = projectId ? `?projectId=${encodeURIComponent(projectId)}` : "";
  return request<{ skills: SkillSummary[] }>(`/api/v1/skills${q}`);
}

export async function fetchConversations(includeArchived = false) {
  return request<{
    conversations: Conversation[];
    appLive: boolean;
    acpAvailable: boolean;
  }>(`/api/v1/conversations?includeArchived=${includeArchived ? "true" : "false"}`);
}

export async function fetchConversationDetail(
  id: string,
  opts?: { beforeStep?: number; limit?: number }
) {
  const params = new URLSearchParams();
  if (opts?.beforeStep !== undefined) params.set("beforeStep", String(opts.beforeStep));
  if (opts?.limit !== undefined) params.set("limit", String(opts.limit));
  const qs = params.toString();
  return request<{
    conversation: Conversation;
    steps: MessageStep[];
    totalSteps: number;
    hasMore: boolean;
    artifacts: Artifact[];
  }>(`/api/v1/conversations/${encodeURIComponent(id)}${qs ? `?${qs}` : ""}`);
}

export async function fetchFullStep(id: string, stepIdx: number) {
  return request<{ step: MessageStep }>(
    `/api/v1/conversations/${encodeURIComponent(id)}/steps/${stepIdx}/full`
  );
}

export async function createConversation(input: {
  engine: "acp" | "app";
  title?: string;
  prompt?: string;
  projectId?: string;
  cwd?: string;
  model?: string;
  thinking?: ThinkingLevel;
  mode?: ExecutionMode;
}) {
  return request<{ conversation: Conversation }>("/api/v1/conversations", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function updateConversation(
  id: string,
  patch: { model?: string; thinking?: ThinkingLevel; mode?: ExecutionMode }
) {
  return request<{ conversation: Conversation }>(
    `/api/v1/conversations/${encodeURIComponent(id)}`,
    { method: "PATCH", body: JSON.stringify(patch) }
  );
}

export async function sendMessage(id: string, text: string) {
  return request<{ status: string }>(
    `/api/v1/conversations/${encodeURIComponent(id)}/messages`,
    { method: "POST", body: JSON.stringify({ text }) }
  );
}

export async function continueInACP(
  id: string,
  prompt: string,
  cwd?: string,
  opts?: { model?: string; thinking?: ThinkingLevel; mode?: ExecutionMode }
) {
  return request<{ conversation: Conversation }>(
    `/api/v1/conversations/${encodeURIComponent(id)}/continue-acp`,
    { method: "POST", body: JSON.stringify({ prompt, cwd, ...opts }) }
  );
}

export async function cancelConversation(id: string) {
  return request<{ status: string }>(
    `/api/v1/conversations/${encodeURIComponent(id)}/cancel`,
    { method: "POST", body: "{}" }
  );
}

export async function fetchArtifactText(convId: string, relPath: string): Promise<string> {
  const resp = await fetch(
    `/api/v1/conversations/${encodeURIComponent(convId)}/artifacts/${relPath
      .split("/")
      .map(encodeURIComponent)
      .join("/")}`,
    { credentials: "same-origin" }
  );
  if (!resp.ok) throw new Error(`Failed to fetch artifact (${resp.status})`);
  return resp.text();
}

export async function fetchApprovals() {
  return request<{ approvals: ApprovalRequest[] }>("/api/v1/approvals");
}

export async function resolveApproval(
  id: string,
  decision: "allow" | "allow_always" | "deny",
  optionId?: string
) {
  return request<{ resolved: string }>(`/api/v1/approvals/${encodeURIComponent(id)}`, {
    method: "POST",
    body: JSON.stringify({ decision, optionId }),
  });
}

export async function subscribeWebPush(): Promise<boolean> {
  if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
    throw new Error("Web Push requires iOS 16.4+ added to Home Screen (or a desktop browser).");
  }
  const perm = await Notification.requestPermission();
  if (perm !== "granted") {
    throw new Error("Notification permission was not granted.");
  }
  const reg = await navigator.serviceWorker.ready;
  const { publicKey } = await request<{ publicKey: string }>("/api/v1/push/vapid-public-key");
  const sub = await reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: urlBase64ToUint8Array(publicKey),
  });
  await request("/api/v1/push/subscribe", {
    method: "POST",
    body: JSON.stringify(sub.toJSON()),
  });
  return true;
}

export async function sendTestPush() {
  return request("/api/v1/push/test", { method: "POST", body: "{}" });
}

/**
 * Connects over same-origin WebSocket using the HttpOnly session cookie (NEVER `?token=`).
 */
export function connectEventStream(
  onEvent: (ev: StreamEvent) => void,
  onState: (connected: boolean) => void
): () => void {
  let ws: WebSocket | null = null;
  let closed = false;
  let lastSeq = 0;
  let retryTimer: number | null = null;

  const connect = () => {
    if (closed) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/api/v1/ws?epoch=${encodeURIComponent(
      bootEpoch
    )}&afterSeq=${lastSeq}`;
    ws = new WebSocket(url);
    ws.onopen = () => onState(true);
    ws.onmessage = (msg) => {
      try {
        const ev = JSON.parse(msg.data) as StreamEvent & { bootEpoch?: string };
        if (ev.bootEpoch && ev.bootEpoch !== bootEpoch) {
          bootEpoch = ev.bootEpoch;
          lastSeq = ev.seq || 0;
        } else if (ev.seq && ev.seq > lastSeq) {
          lastSeq = ev.seq;
        }
        onEvent(ev);
      } catch {
        // ignore malformed frames
      }
    };
    ws.onclose = (ev) => {
      onState(false);
      // 1008 Policy Violation indicates revoked/unauthorized session - stop reconnect storm.
      if (ev && ev.code === 1008) {
        closed = true;
        return;
      }
      if (!closed) {
        retryTimer = window.setTimeout(connect, 2500);
      }
    };
    ws.onerror = () => ws?.close();
  };

  connect();
  return () => {
    closed = true;
    if (retryTimer !== null) window.clearTimeout(retryTimer);
    ws?.close();
  };
}

function urlBase64ToUint8Array(base64String: string): ArrayBuffer {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const rawData = window.atob(base64);
  const out = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; i++) {
    out[i] = rawData.charCodeAt(i);
  }
  return out.buffer;
}
