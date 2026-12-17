import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCSRFToken } from "./api";
import type {
  ApprovalRequest,
  Artifact,
  Conversation,
  HostInfo,
  MessageStep,
  Project,
  SkillSummary,
} from "./types";
import { PocketApp } from "./ui";

interface RecordedFetch {
  url: string;
  method: string;
  credentials: RequestCredentials | undefined;
  headers: Record<string, string>;
  body: string | undefined;
}

class MockWebSocket {
  static instances: MockWebSocket[] = [];
  url: string;
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  close = vi.fn(() => {
    this.closed = true;
  });

  triggerOpen(): void {
    this.onopen?.();
  }

  emit(data: unknown): void {
    this.onmessage?.({ data: JSON.stringify(data) } as MessageEvent);
  }

  triggerClose(): void {
    this.closed = true;
    this.onclose?.();
  }
}

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function flushMicrotasks(ticks = 30): Promise<void> {
  for (let i = 0; i < ticks; i++) {
    await Promise.resolve();
  }
}

function findButtonByText(container: ParentNode, text: string): HTMLButtonElement | undefined {
  return Array.from(container.querySelectorAll<HTMLButtonElement>("button")).find(
    (b) => b.textContent?.trim() === text
  );
}

function findConvItem(root: ParentNode, title: string): HTMLButtonElement | undefined {
  return Array.from(root.querySelectorAll<HTMLButtonElement>(".conv-item")).find(
    (b) => b.querySelector(".conv-title")?.textContent === title
  );
}

function makeHost(overrides: Partial<HostInfo> = {}): HostInfo {
  return {
    version: "0.2.0",
    hostName: "DevMac",
    listenAddr: "127.0.0.1:7420",
    appConnected: true,
    acpAvailable: true,
    connectedClients: 1,
    pairedDevices: 1,
    pendingApprovals: 0,
    mobileApprovalMode: false,
    approvalTimeoutSec: 120,
    allowRemoteTurbo: false,
    ntfyConfigured: false,
    tailscale: { installed: true, running: true, serveActive: true },
    ...overrides,
  };
}

function makeConv(overrides: Partial<Conversation> = {}): Conversation {
  return {
    id: "conv-1",
    source: "acp",
    title: "ACP Chat",
    summary: "Default summary",
    runState: "IDLE",
    pinned: false,
    starred: false,
    archived: false,
    createdAt: "2026-12-16T10:00:00Z",
    updatedAt: "2026-12-16T10:05:00Z",
    capabilities: {
      canReply: true,
      canCancel: true,
      canContinueInAcp: false,
      hasArtifacts: false,
    },
    ...overrides,
  };
}

describe("PocketApp interactive flows", () => {
  let rafQueue: Map<number, FrameRequestCallback>;
  let nextRafId: number;
  let rafScheduleCount: number;
  let activeApps: PocketApp[];

  const flushRAF = () => {
    const entries = Array.from(rafQueue.entries());
    rafQueue.clear();
    for (const [, cb] of entries) {
      cb(performance.now());
    }
  };

  beforeEach(() => {
    vi.useFakeTimers();
    setCSRFToken("");
    document.documentElement.removeAttribute("data-theme");
    window.history.replaceState({}, "", "/");
    MockWebSocket.instances = [];
    activeApps = [];

    // Polyfill HTMLDialogElement for jsdom
    HTMLDialogElement.prototype.showModal = function () {
      this.setAttribute("open", "");
    };
    HTMLDialogElement.prototype.close = function () {
      this.removeAttribute("open");
    };

    // Deterministic requestAnimationFrame queue
    rafQueue = new Map();
    nextRafId = 1;
    rafScheduleCount = 0;
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      rafScheduleCount++;
      const id = nextRafId++;
      rafQueue.set(id, cb);
      return id;
    });
    vi.stubGlobal("cancelAnimationFrame", (id: number) => {
      rafQueue.delete(id);
    });
    vi.stubGlobal("WebSocket", MockWebSocket);
  });

  afterEach(() => {
    for (const app of activeApps) {
      app.destroy();
    }
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    setCSRFToken("");
    document.documentElement.removeAttribute("data-theme");
    document.body.innerHTML = "";
    window.history.replaceState({}, "", "/");
  });

  function setupTestEnv(options: {
    host?: HostInfo;
    projects?: Project[];
    skills?: SkillSummary[];
    conversations?: Conversation[];
    details?: Record<
      string,
      { conversation: Conversation; steps: MessageStep[]; artifacts: Artifact[]; hasMore?: boolean }
    >;
    fullSteps?: Record<string, MessageStep>;
    artifactsText?: Record<string, string>;
    approvals?: ApprovalRequest[];
    onCustomFetch?: (
      url: string,
      method: string,
      body: unknown
    ) => Response | Promise<Response> | undefined;
  } = {}) {
    let host = options.host ?? makeHost();
    const projects = options.projects ?? [];
    const skills = options.skills ?? [];
    const conversations = options.conversations ?? [];
    const details = options.details ?? {};
    const fullSteps = options.fullSteps ?? {};
    const artifactsText = options.artifactsText ?? {};
    const approvals = options.approvals ?? [];
    const fetchCalls: RecordedFetch[] = [];

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method || "GET").toUpperCase();
      const bodyStr = typeof init?.body === "string" ? init.body : undefined;
      fetchCalls.push({
        url,
        method,
        credentials: init?.credentials,
        headers: (init?.headers as Record<string, string>) || {},
        body: bodyStr,
      });

      if (options.onCustomFetch) {
        const parsed = bodyStr ? JSON.parse(bodyStr) : undefined;
        const custom = await options.onCustomFetch(url, method, parsed);
        if (custom) return custom;
      }

      if (url === "/api/v1/session") {
        return jsonResp({
          device: { id: "dev-1", name: "iPhone", platform: "pwa" },
          authMode: "cookie",
          csrfToken: "csrf-token-1",
          bootEpoch: "epoch-1",
        });
      }
      if (url === "/api/v1/host" && method === "GET") {
        return jsonResp(host);
      }
      if (url === "/api/v1/host/settings" && method === "PATCH") {
        const patch = bodyStr ? (JSON.parse(bodyStr) as Partial<HostInfo>) : {};
        host = { ...host, ...patch };
        return jsonResp(host);
      }
      if (url === "/api/v1/projects" && method === "GET") {
        return jsonResp({ projects });
      }
      if ((url === "/api/v1/skills" || url.startsWith("/api/v1/skills?")) && method === "GET") {
        return jsonResp({ skills });
      }
      if (url.startsWith("/api/v1/conversations?") && method === "GET") {
        return jsonResp({ conversations, appLive: true, acpAvailable: true });
      }
      if (url === "/api/v1/approvals" && method === "GET") {
        return jsonResp({ approvals });
      }
      const apprMatch = url.match(/^\/api\/v1\/approvals\/([^/]+)$/);
      if (apprMatch && method === "POST") {
        return jsonResp({ resolved: apprMatch[1] });
      }
      const fullStepMatch = url.match(/^\/api\/v1\/conversations\/([^/]+)\/steps\/(\d+)\/full$/);
      if (fullStepMatch && method === "GET") {
        const key = `${decodeURIComponent(fullStepMatch[1])}:${fullStepMatch[2]}`;
        return jsonResp({ step: fullSteps[key] });
      }
      const artMatch = url.match(/^\/api\/v1\/conversations\/([^/]+)\/artifacts\/(.+)$/);
      if (artMatch && method === "GET") {
        const key = `${decodeURIComponent(artMatch[1])}:${decodeURIComponent(artMatch[2])}`;
        return new Response(artifactsText[key] ?? "", { status: 200 });
      }
      const detailMatch = url.match(/^\/api\/v1\/conversations\/([^/?]+)(?:\?.*)?$/);
      if (detailMatch && method === "GET") {
        const id = decodeURIComponent(detailMatch[1]);
        const d = details[id];
        return jsonResp({
          conversation: d?.conversation ?? conversations.find((c) => c.id === id) ?? makeConv({ id }),
          steps: d?.steps ?? [],
          totalSteps: d?.steps.length ?? 0,
          hasMore: d?.hasMore ?? false,
          artifacts: d?.artifacts ?? [],
        });
      }
      if (url === "/api/v1/session/logout" && method === "POST") {
        return jsonResp({ ok: true });
      }
      return jsonResp({});
    });

    vi.stubGlobal("fetch", fetchMock);

    const root = document.createElement("div");
    document.body.appendChild(root);
    const app = new PocketApp(root);
    activeApps.push(app);

    const start = async () => {
      await app.start();
      await flushMicrotasks();
      const ws = MockWebSocket.instances[MockWebSocket.instances.length - 1];
      ws?.triggerOpen();
      return ws;
    };

    return { root, app, start, fetchCalls };
  }

  it("a) renders welcome starter cards, toggles engine, and creates a new conversation", async () => {
    const promptText = "Run the test suite and report any failures";
    const createdConv = makeConv({
      id: "conv-new",
      source: "acp",
      title: promptText,
    });

    const { root, start, fetchCalls } = setupTestEnv({
      details: {
        "conv-new": {
          conversation: createdConv,
          steps: [
            {
              stepIndex: 0,
              role: "user",
              content: promptText,
              createdAt: "2026-12-16T10:10:00Z",
            },
          ],
          artifacts: [],
        },
      },
      onCustomFetch: (url, method, body) => {
        if (url === "/api/v1/conversations" && method === "POST") {
          expect(body).toEqual({
            engine: "acp",
            prompt: promptText,
            model: "gemini-4-neon",
            thinking: "high",
            mode: "review",
          });
          return jsonResp({ conversation: createdConv });
        }
        return undefined;
      },
    });

    await start();

    expect(root.querySelector(".welcome h1")?.textContent).toBe("ANTIGRAVITY POCKET");
    const cards = root.querySelectorAll<HTMLButtonElement>(".starter-card");
    expect(cards).toHaveLength(4);

    const textarea = root.querySelector<HTMLTextAreaElement>(".composer-input")!;
    const sendBtn = findButtonByText(root.querySelector(".composer-row")!, "SEND")!;

    // Click starter card populates composer
    cards[1].click();
    expect(textarea.value).toBe(promptText);
    expect(textarea.placeholder).toBe("Start a new conversation...");

    // Toggle engine from app -> acp via composer-meta chip
    const engTag = Array.from(root.querySelectorAll<HTMLButtonElement>(".composer-meta .tag")).find(
      (b) => b.textContent === "engine: app"
    )!;
    engTag.click();
    expect(
      Array.from(root.querySelectorAll<HTMLButtonElement>(".composer-meta .tag")).some(
        (b) => b.textContent === "engine: acp"
      )
    ).toBe(true);

    // Submit new conversation
    sendBtn.click();
    await flushMicrotasks();

    const postCall = fetchCalls.find(
      (c) => c.url === "/api/v1/conversations" && c.method === "POST"
    );
    expect(postCall).toBeDefined();
    expect(postCall?.headers["X-Pocket-CSRF"]).toBe("csrf-token-1");
    expect(root.querySelector(".topbar-title")?.textContent).toBe(createdConv.title);
    expect(root.querySelector(".msg-user")?.textContent).toContain(promptText);
  });

  it("b) toggles drawer open/close, filters by mode, and live-searches conversations", async () => {
    const conversations: Conversation[] = [
      makeConv({
        id: "c1",
        source: "acp",
        title: "Fix auth bug",
        summary: "CSRF token handling",
        runState: "RUNNING",
        pinned: true,
      }),
      makeConv({
        id: "c2",
        source: "app",
        title: "Refactor parser",
        summary: "Markdown AST cleanup",
        runState: "IDLE",
        pinned: false,
      }),
      makeConv({
        id: "c3",
        source: "acp",
        title: "Deploy script",
        summary: "Tailscale funnel setup",
        runState: "IDLE",
        pinned: false,
      }),
    ];

    const { root, start } = setupTestEnv({ conversations });
    await start();

    const shell = root.querySelector(".shell")!;
    const openBtn = root.querySelector<HTMLButtonElement>(
      'button[aria-label="Open projects drawer"]'
    )!;
    const backdrop = root.querySelector<HTMLElement>(".backdrop")!;

    expect(shell.classList.contains("drawer-open")).toBe(false);
    openBtn.click();
    expect(shell.classList.contains("drawer-open")).toBe(true);
    openBtn.click();
    expect(shell.classList.contains("drawer-open")).toBe(false);
    openBtn.click();
    backdrop.click();
    expect(shell.classList.contains("drawer-open")).toBe(false);

    const visibleTitles = () =>
      Array.from(root.querySelectorAll<HTMLElement>(".conv-item .conv-title")).map(
        (el) => el.textContent
      );

    expect(visibleTitles()).toEqual(["Fix auth bug", "Refactor parser", "Deploy script"]);

    const clickFilter = (mode: string) => {
      root.querySelector<HTMLButtonElement>(`.filter-row .tag[data-filter="${mode}"]`)!.click();
    };

    clickFilter("running");
    expect(visibleTitles()).toEqual(["Fix auth bug"]);

    clickFilter("app");
    expect(visibleTitles()).toEqual(["Refactor parser"]);

    clickFilter("acp");
    expect(visibleTitles()).toEqual(["Fix auth bug", "Deploy script"]);

    clickFilter("pinned");
    expect(visibleTitles()).toEqual(["Fix auth bug"]);

    clickFilter("all");
    expect(visibleTitles()).toEqual(["Fix auth bug", "Refactor parser", "Deploy script"]);

    // Live search matches title and summary
    const searchInput = root.querySelector<HTMLInputElement>('.search-row input[type="search"]')!;
    searchInput.value = "markdown";
    searchInput.dispatchEvent(new Event("input", { bubbles: true }));
    expect(visibleTitles()).toEqual(["Refactor parser"]);

    searchInput.value = "nonexistent-query";
    searchInput.dispatchEvent(new Event("input", { bubbles: true }));
    expect(visibleTitles()).toEqual([]);
    expect(root.querySelector(".conv-list")?.textContent).toContain("NO MATCHING THREADS");
  });

  it("c) renders Desktop (app) steps, folds, loads full output, and continues into ACP", async () => {
    const appConv = makeConv({
      id: "app-1",
      source: "app",
      title: "Desktop Thread",
      capabilities: {
        canReply: false,
        canCancel: false,
        canContinueInAcp: true,
        hasArtifacts: false,
      },
    });
    const continuedConv = makeConv({
      id: "acp-cont-1",
      source: "acp",
      title: "Desktop Thread (ACP)",
      capabilities: {
        canReply: true,
        canCancel: true,
        canContinueInAcp: false,
        hasArtifacts: false,
      },
    });

    const appSteps: MessageStep[] = [
      {
        stepIndex: 0,
        role: "user",
        content: "Run diagnostics",
        createdAt: "2026-12-16T10:00:00Z",
      },
      {
        stepIndex: 1,
        role: "assistant",
        thinking: "Checking logs first...",
        content: "Running **shell** check now.",
        toolCalls: [{ id: "tc-1", name: "run_shell", args: { cmd: "go test ./..." } }],
        createdAt: "2026-12-16T10:01:00Z",
      },
      {
        stepIndex: 2,
        role: "tool",
        content: "PASS (truncated...)",
        truncated: true,
        createdAt: "2026-12-16T10:02:00Z",
      },
    ];

    const { root, start, fetchCalls } = setupTestEnv({
      conversations: [appConv],
      details: {
        "app-1": { conversation: appConv, steps: appSteps, artifacts: [] },
        "acp-cont-1": { conversation: continuedConv, steps: [], artifacts: [] },
      },
      fullSteps: {
        "app-1:2": {
          stepIndex: 2,
          role: "tool",
          content: "PASS ok all 42 tests in full detail",
          truncated: false,
          createdAt: "2026-12-16T10:02:00Z",
        },
      },
      onCustomFetch: (url, method, body) => {
        if (url === "/api/v1/conversations/app-1/continue-acp" && method === "POST") {
          expect(body).toEqual({
            prompt: "Follow up from phone",
            model: "gemini-4-neon",
            thinking: "high",
            mode: "review",
          });
          return jsonResp({ conversation: continuedConv });
        }
        return undefined;
      },
    });

    await start();

    // Open desktop conversation from drawer
    findConvItem(root, "Desktop Thread")!.click();
    await flushMicrotasks();

    const articles = Array.from(root.querySelectorAll<HTMLElement>(".feed-inner article.msg"));
    expect(articles).toHaveLength(2);
    expect(articles[0].classList.contains("msg-user")).toBe(true);
    expect(articles[0].textContent).toContain("Run diagnostics");
    expect(articles[1].querySelector(".msg-reply .md strong")?.textContent).toBe("shell");

    const assistantFolds = Array.from(articles[1].querySelectorAll<HTMLDetailsElement>("details.fold"));
    expect(assistantFolds).toHaveLength(2);
    expect(assistantFolds[0].classList.contains("fold-thinking")).toBe(true);
    expect(assistantFolds[0].open).toBe(false);
    expect(assistantFolds[0].querySelector("summary span")?.textContent).toBe(
      "[+] thinking · 22 chars"
    );
    expect(assistantFolds[0].querySelector("pre.fold-body")?.textContent).toBe(
      "Checking logs first..."
    );
    expect(assistantFolds[1].querySelector("summary span")?.textContent).toBe(
      "[+] tool: run_shell"
    );

    // Raw tool output step renders collapsed inside a trace-group, never wide open
    const traceGroup = root.querySelector<HTMLDetailsElement>(".feed-inner details.trace-group")!;
    expect(traceGroup).not.toBeNull();
    expect(traceGroup.open).toBe(false);
    const toolFold = traceGroup.querySelector<HTMLDetailsElement>("details.fold")!;
    expect(toolFold.open).toBe(false);

    // Click "LOAD FULL OUTPUT" on truncated tool step
    const loadFullBtn = findButtonByText(toolFold, "LOAD FULL OUTPUT")!;
    loadFullBtn.click();
    await flushMicrotasks();

    expect(
      fetchCalls.some((c) => c.url === "/api/v1/conversations/app-1/steps/2/full")
    ).toBe(true);
    const updatedTraceGroup = root.querySelector<HTMLDetailsElement>(".feed-inner details.trace-group")!;
    expect(updatedTraceGroup.textContent).toContain("PASS ok all 42 tests in full detail");
    expect(findButtonByText(updatedTraceGroup, "LOAD FULL OUTPUT")).toBeUndefined();

    // Submit in composer -> continues into ACP
    const textarea = root.querySelector<HTMLTextAreaElement>(".composer-input")!;
    expect(textarea.placeholder).toBe("Reply (continues in live ACP session)...");
    textarea.value = "Follow up from phone";
    textarea.dispatchEvent(new Event("input", { bubbles: true }));

    const sendBtn = findButtonByText(root.querySelector(".composer-row")!, "SEND")!;
    sendBtn.click();
    await flushMicrotasks();

    expect(
      fetchCalls.some(
        (c) => c.url === "/api/v1/conversations/app-1/continue-acp" && c.method === "POST"
      )
    ).toBe(true);
    expect(root.querySelector(".topbar-title")?.textContent).toBe("Desktop Thread (ACP)");
    expect(root.querySelector(".toast")?.textContent).toBe("Continued in live ACP session.");
  });

  it("d) coalesces 20 rapid ACP stream deltas into 1 rAF flush and clears on done", async () => {
    const acpConv = makeConv({
      id: "acp-1",
      source: "acp",
      title: "Live ACP",
      capabilities: {
        canReply: true,
        canCancel: true,
        canContinueInAcp: false,
        hasArtifacts: false,
      },
    });

    const { root, start, fetchCalls } = setupTestEnv({
      conversations: [acpConv],
      details: {
        "acp-1": { conversation: acpConv, steps: [], artifacts: [] },
      },
      onCustomFetch: (url, method, body) => {
        if (url === "/api/v1/conversations/acp-1/messages" && method === "POST") {
          expect(body).toEqual({ text: "Explain rAF batching" });
          return jsonResp({ status: "queued" });
        }
        return undefined;
      },
    });

    const ws = await start();
    findConvItem(root, "Live ACP")!.click();
    await flushMicrotasks();

    const textarea = root.querySelector<HTMLTextAreaElement>(".composer-input")!;
    textarea.value = "Explain rAF batching";
    textarea.dispatchEvent(new Event("input", { bubbles: true }));
    findButtonByText(root.querySelector(".composer-row")!, "SEND")!.click();
    await flushMicrotasks();

    expect(
      fetchCalls.some((c) => c.url === "/api/v1/conversations/acp-1/messages" && c.method === "POST")
    ).toBe(true);

    expect(root.querySelector(".feed-inner article.msg")).toBeNull();

    // Emit 20 rapid deltas (10 thinking + 10 text) before rAF fires
    for (let i = 0; i < 10; i++) {
      ws.emit({
        seq: i * 2 + 1,
        type: "stream.delta",
        timestamp: "2026-12-16T10:05:00Z",
        payload: { conversationId: "acp-1", kind: "thinking", text: `T${i} ` },
      });
      ws.emit({
        seq: i * 2 + 2,
        type: "stream.delta",
        timestamp: "2026-12-16T10:05:00Z",
        payload: { conversationId: "acp-1", kind: "text", text: `W${i} ` },
      });
    }

    // Must coalesce into 1 scheduled rAF and not touch live DOM until rAF runs
    expect(rafScheduleCount).toBe(1);
    expect(root.querySelector(".feed-inner article.msg")).toBeNull();

    // Single batched rAF flush creates and updates live streaming node (thinking collapsed by default)
    flushRAF();
    const liveNode = root.querySelector<HTMLElement>(".feed-inner article.msg.msg-assistant")!;
    expect(liveNode).not.toBeNull();
    expect(liveNode.querySelector(".msg-head strong")?.textContent).toBe("■ STREAMING");
    expect(liveNode.querySelector<HTMLDetailsElement>("details.fold-thinking")?.open).toBe(false);
    expect(liveNode.querySelector("details.fold-thinking pre.fold-body")?.textContent).toBe(
      "T0 T1 T2 T3 T4 T5 T6 T7 T8 T9 "
    );
    expect(liveNode.querySelector(".msg-reply .md")?.textContent).toBe(
      "W0 W1 W2 W3 W4 W5 W6 W7 W8 W9 "
    );
    expect(liveNode.querySelector(".stream-cursor")).not.toBeNull();

    // Finalized step + stream.delta done removes streaming node cleanly
    ws.emit({
      seq: 21,
      type: "message.step",
      timestamp: "2026-12-16T10:05:01Z",
      payload: {
        conversationId: "acp-1",
        step: {
          stepIndex: 0,
          role: "assistant",
          thinking: "T0 T1 T2 T3 T4 T5 T6 T7 T8 T9 ",
          content: "W0 W1 W2 W3 W4 W5 W6 W7 W8 W9 ",
          createdAt: "2026-12-16T10:05:01Z",
        },
      },
    });
    ws.emit({
      seq: 22,
      type: "stream.delta",
      timestamp: "2026-12-16T10:05:01Z",
      payload: { conversationId: "acp-1", kind: "done" },
    });

    expect(root.querySelector(".stream-cursor")).toBeNull();
    const finalized = root.querySelector<HTMLElement>(".feed-inner article.msg.msg-assistant")!;
    expect(finalized).not.toBeNull();
    expect(finalized.querySelector(".msg-head strong")?.textContent).toBe("■ ANTIGRAVITY");
    expect(finalized.querySelector(".msg-head span")?.textContent).toBe("#0");
  });

  it("e) tracks WebSocket bootEpoch and afterSeq across reconnects and resets afterSeq on epoch change", async () => {
    const { start } = setupTestEnv();
    const ws1 = await start();

    expect(ws1.url).toContain("/api/v1/ws?epoch=epoch-1&afterSeq=0");

    // Receive events advancing seq to 5
    ws1.emit({ seq: 1, type: "host.status", timestamp: "2026-12-16T10:00:00Z", payload: {} });
    ws1.emit({ seq: 5, type: "host.status", timestamp: "2026-12-16T10:00:01Z", payload: {} });

    // Disconnect and wait for 2500ms reconnect backoff
    ws1.triggerClose();
    await vi.advanceTimersByTimeAsync(2500);

    const ws2 = MockWebSocket.instances[1];
    expect(ws2).toBeDefined();
    expect(ws2.url).toContain("/api/v1/ws?epoch=epoch-1&afterSeq=5");

    // Daemon restarts with a new bootEpoch and lower seq -> afterSeq resets to new epoch's seq
    ws2.emit({
      seq: 1,
      bootEpoch: "epoch-2",
      type: "host.status",
      timestamp: "2026-12-16T10:01:00Z",
      payload: {},
    });
    ws2.triggerClose();
    await vi.advanceTimersByTimeAsync(2500);

    const ws3 = MockWebSocket.instances[2];
    expect(ws3).toBeDefined();
    expect(ws3.url).toContain("/api/v1/ws?epoch=epoch-2&afterSeq=1");

    // Epoch change with seq 0 resets afterSeq to 0
    ws3.emit({
      seq: 0,
      bootEpoch: "epoch-3",
      type: "host.status",
      timestamp: "2026-12-16T10:02:00Z",
      payload: {},
    });
    ws3.triggerClose();
    await vi.advanceTimersByTimeAsync(2500);

    const ws4 = MockWebSocket.instances[3];
    expect(ws4.url).toContain("/api/v1/ws?epoch=epoch-3&afterSeq=0");
  });

  it("f) handles approval.requested, [ ALLOW ONCE ] / [ DENY ] POSTs with X-Pocket-CSRF, and approval.resolved", async () => {
    const { root, start, fetchCalls } = setupTestEnv();
    const ws = await start();

    const strip = root.querySelector<HTMLButtonElement>(".approval-strip")!;
    expect(strip.classList.contains("hidden")).toBe(true);

    // 1) approval.requested updates strip; tapping strip opens approval dialog
    ws.emit({
      seq: 1,
      type: "approval.requested",
      timestamp: "2026-12-16T10:00:00Z",
      payload: {
        id: "appr-1",
        source: "acp",
        conversationId: "conv-1",
        toolName: "run_shell",
        args: { cmd: "npm test" },
        cwd: "/repo",
        createdAt: "2026-12-16T10:00:00Z",
        expiresAt: "2026-12-16T10:02:00Z",
      } satisfies ApprovalRequest,
    });

    expect(strip.classList.contains("hidden")).toBe(false);
    expect(strip.textContent).toBe("! 1 APPROVAL PENDINGrun_shell → [REVIEW]");

    strip.click();

    const dialogs = Array.from(root.querySelectorAll<HTMLDialogElement>("dialog.sheet"));
    const approvalDlg = dialogs[1];
    expect(approvalDlg.open).toBe(true);
    expect(approvalDlg.textContent).toContain("! TOOL APPROVALS (1)");
    expect(approvalDlg.textContent).toContain("TOOL: run_shell");
    expect(approvalDlg.textContent).toContain('"cmd": "npm test"');

    // Click [ ALLOW ONCE ]
    const allowBtn = findButtonByText(approvalDlg, "[ ALLOW ONCE ]")!;
    allowBtn.click();
    await flushMicrotasks();

    const allowCall = fetchCalls.find((c) => c.url === "/api/v1/approvals/appr-1");
    expect(allowCall?.method).toBe("POST");
    expect(allowCall?.headers["X-Pocket-CSRF"]).toBe("csrf-token-1");
    expect(JSON.parse(allowCall!.body!)).toEqual({ decision: "allow" });
    expect(strip.classList.contains("hidden")).toBe(true);
    expect(approvalDlg.open).toBe(false);

    // 2) Two approvals queued: Deny newest (appr-3), resolve remaining (appr-2) via WS approval.resolved
    ws.emit({
      seq: 2,
      type: "approval.requested",
      timestamp: "2026-12-16T10:01:00Z",
      payload: {
        id: "appr-2",
        source: "hook",
        conversationId: "conv-1",
        toolName: "write_file",
        args: { path: "a.txt" },
        createdAt: "2026-12-16T10:01:00Z",
        expiresAt: "2026-12-16T10:03:00Z",
      },
    });
    ws.emit({
      seq: 3,
      type: "approval.requested",
      timestamp: "2026-12-16T10:01:01Z",
      payload: {
        id: "appr-3",
        source: "acp",
        conversationId: "conv-1",
        toolName: "delete_file",
        args: { path: "b.txt" },
        createdAt: "2026-12-16T10:01:01Z",
        expiresAt: "2026-12-16T10:03:01Z",
      },
    });
    expect(strip.textContent).toBe("! 2 APPROVAL PENDINGdelete_file → [REVIEW]");

    strip.click();
    expect(approvalDlg.open).toBe(true);

    const denyBtn = findButtonByText(approvalDlg, "[ DENY ]")!;
    denyBtn.click();
    await flushMicrotasks();

    const denyCall = fetchCalls.find((c) => c.url === "/api/v1/approvals/appr-3");
    expect(denyCall).toBeDefined();
    expect(JSON.parse(denyCall!.body!)).toEqual({ decision: "deny" });
    expect(approvalDlg.open).toBe(true);
    expect(approvalDlg.textContent).toContain("write_file");

    ws.emit({
      seq: 4,
      type: "approval.resolved",
      timestamp: "2026-12-16T10:01:05Z",
      payload: { id: "appr-2" },
    });
    expect(strip.classList.contains("hidden")).toBe(true);
    expect(approvalDlg.open).toBe(false);
  });

  it("g) opens Artifacts dialog via FILES (N), renders markdown safely without XSS nodes, and switches artifacts", async () => {
    const conv = makeConv({
      id: "conv-art",
      title: "Artifact Demo",
      capabilities: {
        canReply: true,
        canCancel: false,
        canContinueInAcp: false,
        hasArtifacts: true,
      },
    });
    const artifacts: Artifact[] = [
      {
        path: "plan.md",
        name: "plan.md",
        contentType: "text/markdown",
        sizeBytes: 120,
        updatedAt: "2026-12-16T10:00:00Z",
      },
      {
        path: "docs/notes.md",
        name: "notes.md",
        contentType: "text/markdown",
        sizeBytes: 80,
        updatedAt: "2026-12-16T10:01:00Z",
      },
    ];

    const { root, start, fetchCalls } = setupTestEnv({
      conversations: [conv],
      details: {
        "conv-art": { conversation: conv, steps: [], artifacts },
      },
      artifactsText: {
        "conv-art:plan.md": "# Plan\n\n<script>alert(1)</script>\n\n[bad](javascript:alert(1))",
        "conv-art:docs/notes.md": "## Notes\n\n- Second artifact loaded",
      },
    });

    await start();
    findConvItem(root, "Artifact Demo")!.click();
    await flushMicrotasks();

    const artBtn = findButtonByText(root.querySelector(".topbar-right")!, "FILES (2)")!;
    expect(artBtn.classList.contains("hidden")).toBe(false);

    artBtn.click();
    await flushMicrotasks();

    const artifactsDlg = root.querySelectorAll<HTMLDialogElement>("dialog.sheet")[2];
    expect(artifactsDlg.open).toBe(true);
    expect(artifactsDlg.querySelector(".sheet-head span")?.textContent).toBe("ARTIFACTS (2)");
    expect(artifactsDlg.querySelector("h2")?.textContent).toBe("Plan");
    expect(artifactsDlg.querySelectorAll("script, a")).toHaveLength(0);
    expect(artifactsDlg.textContent).toContain("<script>alert(1)</script>");

    // Switch to second artifact
    const notesTab = Array.from(artifactsDlg.querySelectorAll<HTMLButtonElement>(".artifact-tabs .tag")).find(
      (c) => c.textContent === "notes.md"
    )!;
    notesTab.click();
    await flushMicrotasks();

    expect(
      fetchCalls.some((c) => c.url === "/api/v1/conversations/conv-art/artifacts/docs/notes.md")
    ).toBe(true);
    expect(artifactsDlg.querySelector("h3")?.textContent).toBe("Notes");
    expect(artifactsDlg.textContent).toContain("Second artifact loaded");
  });

  it("h) opens Settings dialog via SETTINGS, toggles Mobile Approval Mode, and signs out back to pairing screen", async () => {
    const { root, start, fetchCalls } = setupTestEnv();
    const ws = await start();

    const settingsBtn = findButtonByText(root.querySelector(".drawer-foot")!, "SETTINGS")!;
    settingsBtn.click();

    const settingsDlg = root.querySelectorAll<HTMLDialogElement>("dialog.sheet")[3];
    expect(settingsDlg.open).toBe(true);
    expect(settingsDlg.textContent).toContain("HOST: DevMac (pocketd 0.2.0)");

    // Toggle Mobile Approval Mode
    const toggleBtn = findButtonByText(settingsDlg, "OFF")!;
    toggleBtn.click();
    await flushMicrotasks();

    const patchCall = fetchCalls.find(
      (c) => c.url === "/api/v1/host/settings" && c.method === "PATCH"
    );
    expect(patchCall).toBeDefined();
    expect(patchCall?.headers["X-Pocket-CSRF"]).toBe("csrf-token-1");
    expect(JSON.parse(patchCall!.body!)).toEqual({ mobileApprovalMode: true });
    expect(findButtonByText(settingsDlg, "ON")).toBeDefined();

    // Click SIGN OUT & REVOKE DEVICE
    const signOutBtn = findButtonByText(settingsDlg, "SIGN OUT & REVOKE DEVICE")!;
    signOutBtn.click();
    await flushMicrotasks();

    const logoutCall = fetchCalls.find(
      (c) => c.url === "/api/v1/session/logout" && c.method === "POST"
    );
    expect(logoutCall).toBeDefined();
    expect(logoutCall?.headers["X-Pocket-CSRF"]).toBe("csrf-token-1");
    expect(ws.close).toHaveBeenCalled();
    expect(root.querySelector(".auth-wrap")).not.toBeNull();
    expect(root.textContent).toContain("PAIR THIS DEVICE");
  });

  it("i) groups conversations by project in drawer and creates a new thread inside a project", async () => {
    const projects: Project[] = [
      { id: "proj-alpha", name: "Alpha", path: "/work/alpha" },
      { id: "proj-beta", name: "BetaEmpty", path: "/work/beta" },
    ];
    const conversations: Conversation[] = [
      makeConv({
        id: "c-alpha",
        projectId: "proj-alpha",
        title: "Alpha API work",
      }),
      makeConv({
        id: "c-scratch",
        projectId: "outside-of-project",
        title: "Quick scratchpad",
      }),
    ];
    const createdInAlpha = makeConv({
      id: "c-alpha-2",
      projectId: "proj-alpha",
      source: "app",
      title: "New Alpha task",
    });

    const { root, start, fetchCalls } = setupTestEnv({
      projects,
      conversations,
      details: {
        "c-alpha-2": { conversation: createdInAlpha, steps: [], artifacts: [] },
      },
      onCustomFetch: (url, method, body) => {
        if (url === "/api/v1/conversations" && method === "POST") {
          expect(body).toEqual({
            engine: "app",
            prompt: "Build feature X in Alpha",
            projectId: "proj-alpha",
            model: "gemini-4-neon",
            thinking: "high",
            mode: "review",
          });
          return jsonResp({ conversation: createdInAlpha });
        }
        return undefined;
      },
    });

    await start();

    const groups = Array.from(root.querySelectorAll<HTMLElement>(".proj-group"));
    expect(groups).toHaveLength(3);
    expect(groups[0].querySelector(".proj-toggle")?.textContent).toBe("▾ Alpha (1)");
    expect(groups[0].querySelector(".conv-title")?.textContent).toBe("Alpha API work");
    expect(groups[1].querySelector(".proj-toggle")?.textContent).toBe("▾ BetaEmpty (0)");
    expect(groups[2].querySelector(".proj-toggle")?.textContent).toBe(
      "▾ Scratch / Outside Project (1)"
    );
    expect(groups[2].querySelector(".conv-title")?.textContent).toBe("Quick scratchpad");

    // Click + NEW inside Alpha project header
    const alphaNewBtn = groups[0].querySelector<HTMLButtonElement>(
      'button[aria-label="New thread in Alpha"]'
    )!;
    expect(alphaNewBtn.textContent).toBe("+ NEW");
    alphaNewBtn.click();
    await flushMicrotasks();

    expect(root.querySelector(".topbar-title")?.textContent).toBe("Alpha // NEW");
    expect(root.querySelector(".welcome h1")?.textContent).toBe("PROJECT // Alpha");
    expect(
      Array.from(root.querySelectorAll(".composer-meta .tag")).some(
        (el) => el.textContent === "proj: Alpha"
      )
    ).toBe(true);

    const textarea = root.querySelector<HTMLTextAreaElement>(".composer-input")!;
    textarea.value = "Build feature X in Alpha";
    textarea.dispatchEvent(new Event("input", { bubbles: true }));
    findButtonByText(root.querySelector(".composer-row")!, "SEND")!.click();
    await flushMicrotasks();

    const postCall = fetchCalls.find(
      (c) => c.url === "/api/v1/conversations" && c.method === "POST"
    );
    expect(postCall).toBeDefined();
    expect(JSON.parse(postCall!.body!)).toMatchObject({
      projectId: "proj-alpha",
      model: "gemini-4-neon",
      thinking: "high",
      mode: "review",
    });
    expect(root.querySelector(".topbar-title")?.textContent).toBe("Alpha / New Alpha task");
  });

  it("j) configures Model, Thinking (clamping XHIGH on Carbon), and Host-Gated Turbo in Session Config dialog", async () => {
    // 1. Host has allowRemoteTurbo = false
    const envLocked = setupTestEnv({
      host: makeHost({ allowRemoteTurbo: false }),
    });
    await envLocked.start();

    const modelBadge = Array.from(
      envLocked.root.querySelectorAll<HTMLButtonElement>(".composer-meta .tag")
    ).find((b) => b.textContent === "neon · high")!;
    modelBadge.click();

    const configDlg = envLocked.root.querySelectorAll<HTMLDialogElement>("dialog.sheet")[0];
    expect(configDlg.open).toBe(true);
    expect(configDlg.querySelector(".sheet-head span")?.textContent).toBe("NEW SESSION // CONFIG");

    // Select XHIGH on Neon first, then switch to CARBON -> XHIGH disabled & clamped to high
    findButtonByText(configDlg, "XHIGH")!.click();
    expect(
      Array.from(envLocked.root.querySelectorAll(".composer-meta .tag")).some(
        (b) => b.textContent === "neon · xhigh"
      )
    ).toBe(true);

    findButtonByText(configDlg, "CARBON (4)")!.click();
    const xhighBtn = findButtonByText(configDlg, "XHIGH")!;
    expect(xhighBtn.disabled).toBe(true);
    expect(xhighBtn.classList.contains("locked")).toBe(true);
    expect(
      Array.from(envLocked.root.querySelectorAll(".composer-meta .tag")).some(
        (b) => b.textContent === "carbon · high"
      )
    ).toBe(true);

    // Click TURBO [LOCK] -> stays review and shows warning toast
    const lockedTurboBtn = findButtonByText(configDlg, "TURBO [LOCK]")!;
    lockedTurboBtn.click();
    expect(
      Array.from(envLocked.root.querySelectorAll(".composer-meta .tag")).some(
        (b) => b.textContent === "mode: review"
      )
    ).toBe(true);
    expect(
      Array.from(envLocked.root.querySelectorAll(".composer-meta .tag")).some(
        (b) => b.textContent === "mode: turbo"
      )
    ).toBe(false);
    expect(envLocked.root.querySelector(".toast")?.textContent).toBe(
      "Locked on host. Run: pocketd config set allow-remote-turbo true"
    );

    // 2. Host has allowRemoteTurbo = true -> TURBO unlocks cleanly
    const envUnlocked = setupTestEnv({
      host: makeHost({ allowRemoteTurbo: true }),
    });
    await envUnlocked.start();

    const badge2 = Array.from(
      envUnlocked.root.querySelectorAll<HTMLButtonElement>(".composer-meta .tag")
    ).find((b) => b.textContent === "neon · high")!;
    badge2.click();

    const configDlg2 = envUnlocked.root.querySelectorAll<HTMLDialogElement>("dialog.sheet")[0];
    const turboBtn = findButtonByText(configDlg2, "TURBO")!;
    turboBtn.click();
    expect(
      Array.from(envUnlocked.root.querySelectorAll(".composer-meta .tag")).some(
        (b) => b.textContent === "mode: turbo"
      )
    ).toBe(true);
  });

  it("k) opens Skills dialog via /skills, displays scopes, and inserts skill prompt on tap", async () => {
    const skills: SkillSummary[] = [
      { name: "deploy-check", description: "Verify release checklist", scope: "project" },
      { name: "commit-lint", description: "Format commit messages", scope: "global" },
      { name: "citation-checker", description: "Audit paper citations", scope: "plugin" },
    ];

    const { root, start } = setupTestEnv({ skills });
    await start();

    const skillsBtn = findButtonByText(root.querySelector(".topbar-right")!, "/skills")!;
    skillsBtn.click();

    const configDlg = root.querySelectorAll<HTMLDialogElement>("dialog.sheet")[0];
    expect(configDlg.open).toBe(true);
    expect(configDlg.querySelector(".sheet-head span")?.textContent).toBe("SKILLS // CONFIG");
    expect(configDlg.textContent).toContain("AVAILABLE SKILLS (3)");

    const items = Array.from(configDlg.querySelectorAll<HTMLButtonElement>(".skill-item"));
    expect(items).toHaveLength(3);
    expect(items.map((i) => i.querySelector(".tag")?.textContent)).toEqual([
      "PROJECT",
      "GLOBAL",
      "PLUGIN",
    ]);
    expect(items[0].querySelector(".skill-name")?.textContent).toBe("/deploy-check");

    // Tap skill -> inserts into composer and closes dialog
    items[0].click();
    const textarea = root.querySelector<HTMLTextAreaElement>(".composer-input")!;
    expect(textarea.value).toBe("Use the deploy-check skill: ");
    expect(configDlg.open).toBe(false);
    expect(root.querySelector(".toast")?.textContent).toBe("Inserted skill: deploy-check");
  });

  it("l) toggles Pure Black / Pure White theme via LIGHT/DARK button without touching localStorage", async () => {
    const getItemSpy = vi.spyOn(Storage.prototype, "getItem");
    const setItemSpy = vi.spyOn(Storage.prototype, "setItem");

    const { root, start } = setupTestEnv();
    await start();

    const themeBtn = root.querySelector<HTMLButtonElement>(
      'button[aria-label="Toggle black and white theme"]'
    )!;
    expect(themeBtn.textContent).toBe("LIGHT");
    expect(document.documentElement.getAttribute("data-theme")).toBeNull();

    themeBtn.click();
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(themeBtn.textContent).toBe("DARK");

    themeBtn.click();
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(themeBtn.textContent).toBe("LIGHT");

    expect(getItemSpy).not.toHaveBeenCalled();
    expect(setItemSpy).not.toHaveBeenCalled();
  });

  it("m) groups consecutive thinking/tool steps collapsed, supports CLOSE buttons, trace toggle, and LOAD EARLIER STEPS", async () => {
    const conv = makeConv({ id: "conv-trace", source: "app", title: "Long Thread" });
    const latestSteps: MessageStep[] = [
      { stepIndex: 830, role: "user", content: "Check files", createdAt: "2026-12-16T10:00:00Z" },
      {
        stepIndex: 831,
        role: "assistant",
        thinking: "Reading multiple files to verify state.",
        toolCalls: [
          { id: "t1", name: "read_file", status: "done" },
          { id: "t2", name: "edit_file", status: "done" },
        ],
        createdAt: "2026-12-16T10:00:01Z",
      },
      { stepIndex: 832, role: "tool", content: "Applied 1 edit", createdAt: "2026-12-16T10:00:02Z" },
      { stepIndex: 833, role: "tool", content: "Line 1\nLine 2\nLine 3", createdAt: "2026-12-16T10:00:03Z" },
      {
        stepIndex: 834,
        role: "system",
        content: "Resuming from a compaction\nLarge internal state dump...",
        createdAt: "2026-12-16T10:00:03Z",
      },
      {
        stepIndex: 835,
        role: "assistant",
        thinking: "Summarizing result cleanly.",
        content: "All edits applied cleanly.",
        createdAt: "2026-12-16T10:00:04Z",
      },
    ];
    const earlierSteps: MessageStep[] = [
      { stepIndex: 829, role: "user", content: "Earlier prompt", createdAt: "2026-12-16T09:59:00Z" },
    ];

    const { root, start, fetchCalls } = setupTestEnv({
      conversations: [conv],
      details: {
        "conv-trace": { conversation: conv, steps: latestSteps, artifacts: [], hasMore: true },
      },
      onCustomFetch: (url, method) => {
        if (url === "/api/v1/conversations/conv-trace?beforeStep=830" && method === "GET") {
          return jsonResp({
            conversation: conv,
            steps: earlierSteps,
            totalSteps: 7,
            hasMore: false,
            artifacts: [],
          });
        }
        return undefined;
      },
    });

    await start();
    findConvItem(root, "Long Thread")!.click();
    await flushMicrotasks();

    // 1. Consecutive trace + system steps (#831..#834) collapse into 1 closed trace-group
    const groups = root.querySelectorAll<HTMLDetailsElement>("details.trace-group");
    expect(groups).toHaveLength(1);
    expect(groups[0].open).toBe(false);
    expect(groups[0].querySelector("summary span")?.textContent).toBe(
      "[+] trace · 1 system · 1 thought · 2 tools · 2 outputs"
    );
    expect(findButtonByText(groups[0], "CLOSE SYSTEM")).toBeDefined();

    // 2. Open trace group and close it via bottom CLOSE TRACE button
    groups[0].open = true;
    findButtonByText(groups[0], "CLOSE TRACE")!.click();
    expect(groups[0].open).toBe(false);

    // 3. Open assistant reply's thinking fold and close via CLOSE THINKING button
    const replyArticle = root.querySelectorAll<HTMLElement>(".feed-inner article.msg")[1];
    const thinkFold = replyArticle.querySelector<HTMLDetailsElement>("details.fold-thinking")!;
    expect(thinkFold.open).toBe(false);
    thinkFold.open = true;
    findButtonByText(thinkFold, "CLOSE THINKING")!.click();
    expect(thinkFold.open).toBe(false);
    expect(replyArticle.querySelector(".msg-reply")?.textContent).toContain(
      "All edits applied cleanly."
    );

    // 4. Toggle trace: on -> trace: off hides all trace groups and thinking folds while keeping reply text
    const traceBtn = findButtonByText(root.querySelector(".composer-meta")!, "trace: on")!;
    traceBtn.click();
    expect(root.querySelectorAll("details.trace-group")).toHaveLength(0);
    expect(root.querySelectorAll("details.fold")).toHaveLength(0);
    expect(root.querySelector(".feed-inner")?.textContent).toContain("All edits applied cleanly.");
    expect(findButtonByText(root.querySelector(".composer-meta")!, "trace: off")).toBeDefined();

    // Re-enable trace: off -> trace: on
    findButtonByText(root.querySelector(".composer-meta")!, "trace: off")!.click();
    expect(root.querySelectorAll("details.trace-group")).toHaveLength(1);

    // 5. LOAD EARLIER STEPS fetches ?beforeStep=830 and prepends step #829
    const loadOlderBtn = findButtonByText(root.querySelector(".feed-inner")!, "LOAD EARLIER STEPS")!;
    loadOlderBtn.click();
    await flushMicrotasks();

    expect(
      fetchCalls.some((c) => c.url === "/api/v1/conversations/conv-trace?beforeStep=830")
    ).toBe(true);
    expect(root.querySelector(".feed-inner")?.textContent).toContain("Earlier prompt");
    expect(findButtonByText(root.querySelector(".feed-inner")!, "LOAD EARLIER STEPS")).toBeUndefined();
  });

  it("n) switches model, thinking, and mode mid-chat (App & ACP) and pops up slash /skills while typing", async () => {
    const appConv = makeConv({
      id: "app-mid",
      source: "app",
      title: "General Greeting",
      capabilities: {
        canReply: false,
        canCancel: false,
        canContinueInAcp: true,
        hasArtifacts: false,
      },
    });
    const acpConv = makeConv({
      id: "acp-mid",
      source: "acp",
      title: "Live Coding",
      model: "gemini-4-neon-high",
      mode: "review",
    });
    const skills: SkillSummary[] = [
      { name: "deploy-check", description: "Verify release checklist", scope: "project" },
      { name: "citation-checker", description: "Audit citations", scope: "plugin" },
    ];

    const { root, start, fetchCalls } = setupTestEnv({
      conversations: [appConv, acpConv],
      skills,
      details: {
        "app-mid": {
          conversation: appConv,
          steps: [
            { stepIndex: 0, role: "user", content: "Hi", createdAt: "2026-12-16T10:00:00Z" },
            {
              stepIndex: 1,
              role: "assistant",
              model: "gemini-4-carbon-medium",
              content: "Hello!",
              createdAt: "2026-12-16T10:00:01Z",
            },
          ],
          artifacts: [],
        },
        "acp-mid": {
          conversation: acpConv,
          steps: [
            { stepIndex: 0, role: "user", content: "Start", createdAt: "2026-12-16T10:00:00Z" },
          ],
          artifacts: [],
        },
      },
      onCustomFetch: (url, method, body) => {
        if (url === "/api/v1/conversations/app-mid/continue-acp" && method === "POST") {
          expect(body).toEqual({
            prompt: "Use the deploy-check skill: check now",
            model: "gemini-4-hydrogen",
            thinking: "low",
            mode: "auto",
          });
          return jsonResp({ conversation: acpConv });
        }
        if (url === "/api/v1/conversations/acp-mid" && method === "PATCH") {
          const patch = body as { model?: string; thinking?: string; mode?: string };
          return jsonResp({
            conversation: {
              ...acpConv,
              model: `${patch.model}-${patch.thinking}`,
              mode: patch.mode ?? acpConv.mode,
            },
          });
        }
        return undefined;
      },
    });

    await start();

    // 1. Open active App chat -> composer badge syncs from assistant step model (carbon · medium)
    findConvItem(root, "General Greeting")!.click();
    await flushMicrotasks();

    const modelChip = findButtonByText(root.querySelector(".composer-meta")!, "carbon · medium")!;
    expect(modelChip).toBeDefined();
    modelChip.click();

    // SESSION // CONFIG shows Model, Thinking, and Mode even with existing messages!
    const configDlg = root.querySelectorAll<HTMLDialogElement>("dialog.sheet")[0];
    expect(configDlg.open).toBe(true);
    expect(configDlg.querySelector(".sheet-head span")?.textContent).toBe("SESSION // CONFIG");

    findButtonByText(configDlg, "HYDROGEN (fast)")!.click();
    findButtonByText(configDlg, "LOW")!.click();
    findButtonByText(configDlg, "AUTO")!.click();
    findButtonByText(configDlg, "DONE")!.click();

    expect(findButtonByText(root.querySelector(".composer-meta")!, "hydrogen · low")).toBeDefined();
    expect(findButtonByText(root.querySelector(".composer-meta")!, "APP · auto")).toBeDefined();

    // 2. Type "/" in composer -> inline slash skill popup appears and filters live
    const ta = root.querySelector<HTMLTextAreaElement>(".composer-input")!;
    const popup = root.querySelector<HTMLElement>(".skill-popup")!;
    expect(popup.classList.contains("hidden")).toBe(true);

    ta.value = "/";
    ta.setSelectionRange(1, 1);
    ta.dispatchEvent(new Event("input", { bubbles: true }));
    expect(popup.classList.contains("hidden")).toBe(false);
    expect(popup.querySelectorAll(".skill-item")).toHaveLength(2);

    ta.value = "/dep";
    ta.setSelectionRange(4, 4);
    ta.dispatchEvent(new Event("input", { bubbles: true }));
    expect(popup.querySelectorAll(".skill-item")).toHaveLength(1);
    expect(popup.querySelector(".skill-name")?.textContent).toBe("/deploy-check");

    // Press Enter to apply skill without submitting message yet
    ta.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    expect(ta.value).toBe("Use the deploy-check skill: ");
    expect(popup.classList.contains("hidden")).toBe(true);

    // Append text and send -> continue-acp receives updated model/thinking/mode
    ta.value += "check now";
    findButtonByText(root.querySelector(".composer-row")!, "SEND")!.click();
    await flushMicrotasks();

    expect(
      fetchCalls.some((c) => c.url === "/api/v1/conversations/app-mid/continue-acp")
    ).toBe(true);

    // 3. In active ACP session, changing model/thinking/mode sends PATCH /api/v1/conversations/:id
    const acpChip = findButtonByText(root.querySelector(".composer-meta")!, "neon · high")!;
    acpChip.click();
    findButtonByText(configDlg, "CARBON (4)")!.click();
    await flushMicrotasks();

    const patchCall = fetchCalls.find(
      (c) => c.url === "/api/v1/conversations/acp-mid" && c.method === "PATCH"
    );
    expect(patchCall).toBeDefined();
    expect(patchCall?.headers["X-Pocket-CSRF"]).toBe("csrf-token-1");
    expect(JSON.parse(patchCall!.body!)).toEqual({
      model: "gemini-4-carbon",
      thinking: "high",
      mode: "review",
    });

    // 4. Escape dismisses slash popup cleanly
    ta.value = "/cit";
    ta.setSelectionRange(4, 4);
    ta.dispatchEvent(new Event("input", { bubbles: true }));
    expect(popup.classList.contains("hidden")).toBe(false);
    ta.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(popup.classList.contains("hidden")).toBe(true);
  });
});
