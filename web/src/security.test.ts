import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  APIError,
  connectEventStream,
  exchangePairingCode,
  extractPairFragment,
  fetchArtifactText,
  fetchConversations,
  fetchSession,
  getCSRFToken,
  sendMessage,
  setCSRFToken,
  updateMobileSettings,
} from "./api";
import { renderMarkdown } from "./markdown";
import { PocketApp } from "./ui";

const here = path.dirname(fileURLToPath(import.meta.url));
const swPath = path.resolve(here, "../public/sw.js");

function stripComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|\s)\/\/.*$/gm, "$1");
}

function jsonResponse(body: unknown, status = 200): Response {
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

describe("security controls", () => {
  beforeEach(() => {
    setCSRFToken("");
    window.history.replaceState({}, "", "/");
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    setCSRFToken("");
    document.body.innerHTML = "";
    window.history.replaceState({}, "", "/");
  });

  describe("pairing fragment extraction", () => {
    it("extracts #pair= code and immediately wipes fragment via history.replaceState", () => {
      window.history.replaceState({}, "", "/app?foo=1#pair=ABCD-EFGH-IJKL-MNOP");
      const replaceSpy = vi.spyOn(window.history, "replaceState");

      const code = extractPairFragment();

      expect(code).toBe("ABCD-EFGH-IJKL-MNOP");
      expect(replaceSpy).toHaveBeenCalledTimes(1);
      expect(replaceSpy).toHaveBeenCalledWith({}, "", "/app");
      expect(window.location.hash).toBe("");
    });

    it("ignores ?pair= query parameters and does not call replaceState when fragment has no pair", () => {
      window.history.replaceState({}, "", "/?pair=LEAKED-QUERY-CODE");
      const replaceSpy = vi.spyOn(window.history, "replaceState");

      const code = extractPairFragment();

      expect(code).toBe("");
      expect(replaceSpy).not.toHaveBeenCalled();
    });

    it("handles multi-param fragments and ignores whitespace-only pair codes", () => {
      const clearA = vi.fn();
      expect(extractPairFragment("#v=1&pair=WXYZ-1234", clearA)).toBe("WXYZ-1234");
      expect(clearA).toHaveBeenCalledTimes(1);

      const clearB = vi.fn();
      expect(extractPairFragment("#pair=%20%20%20", clearB)).toBe("");
      expect(clearB).not.toHaveBeenCalled();
    });
  });

  describe("static source security audit", () => {
    it("contains ZERO unsafe DOM/storage/eval sinks across all non-test .ts files in web/src", () => {
      const files = readdirSync(here).filter(
        (f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.endsWith(".d.ts")
      );
      expect(files.sort()).toEqual([
        "api.ts",
        "main.ts",
        "markdown.ts",
        "state.ts",
        "types.ts",
        "ui.ts",
      ]);

      const forbidden = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "localStorage",
        "sessionStorage",
      ];

      for (const file of files) {
        const raw = readFileSync(path.join(here, file), "utf8");
        const codeOnly = stripComments(raw);
        for (const token of forbidden) {
          expect(codeOnly, `${file} must not contain ${token}`).not.toContain(token);
        }
      }
    });

    it("verifies web/public/sw.js never caches /api/ requests", () => {
      const swSource = readFileSync(swPath, "utf8");
      const shellMatch = swSource.match(/STATIC_SHELL\s*=\s*\[([^\]]+)\]/);
      expect(shellMatch).not.toBeNull();
      expect(shellMatch![1]).not.toContain("/api/");

      const apiBypassIdx = swSource.indexOf('url.pathname.startsWith("/api/")');
      const respondWithIdx = swSource.indexOf("event.respondWith(");
      expect(apiBypassIdx).toBeGreaterThan(-1);
      expect(respondWithIdx).toBeGreaterThan(apiBypassIdx);
      expect(swSource).toContain('if (url.pathname.startsWith("/api/")) return;');
    });
  });

  describe("markdown XSS neutralization", () => {
    it("neutralizes script, img onerror, svg onload, and dangerous link schemes", () => {
      const payloads = [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "[x](javascript:alert(1))",
        "[x](data:text/html,<script>)",
        "[x](vbscript:msgbox(1))",
        "[x](  JaVaScRiPt:alert(1)  )",
      ];

      const container = document.createElement("div");
      container.appendChild(renderMarkdown(payloads.join("\n\n")));

      expect(container.querySelectorAll("script, img, svg, iframe, object, embed, a")).toHaveLength(
        0
      );
      expect(container.textContent).toContain("<script>alert(1)</script>");
      expect(container.textContent).toContain("<img src=x onerror=alert(1)>");
      expect(container.textContent).toContain("<svg onload=alert(1)>");
      expect(container.textContent).toContain("x");
    });
  });

  describe("api.ts transport and CSRF protections", () => {
    it("uses credentials: same-origin on fetches and sends X-Pocket-CSRF only on mutating requests", async () => {
      const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes("/artifacts/")) {
          return new Response("# Hello", { status: 200 });
        }
        return jsonResponse({ ok: true, conversations: [] });
      });
      vi.stubGlobal("fetch", fetchMock);

      setCSRFToken("csrf-secret-123");

      await fetchConversations(false);
      await sendMessage("conv-1", "hi");
      await updateMobileSettings({ mobileApprovalMode: true });
      await fetchArtifactText("conv-1", "plan.md");

      expect(fetchMock).toHaveBeenCalledTimes(4);

      const getCall = fetchMock.mock.calls[0][1]!;
      expect(getCall.credentials).toBe("same-origin");
      expect(getCall.method).toBe("GET");
      expect((getCall.headers as Record<string, string>)["X-Pocket-CSRF"]).toBeUndefined();

      const postCall = fetchMock.mock.calls[1][1]!;
      expect(postCall.credentials).toBe("same-origin");
      expect(postCall.method).toBe("POST");
      expect((postCall.headers as Record<string, string>)["X-Pocket-CSRF"]).toBe("csrf-secret-123");

      const patchCall = fetchMock.mock.calls[2][1]!;
      expect(patchCall.credentials).toBe("same-origin");
      expect(patchCall.method).toBe("PATCH");
      expect((patchCall.headers as Record<string, string>)["X-Pocket-CSRF"]).toBe("csrf-secret-123");

      const artifactCall = fetchMock.mock.calls[3][1]!;
      expect(artifactCall.credentials).toBe("same-origin");
    });

    it("clears in-memory CSRF token on 401 unauthorized but preserves it on 401 pending_confirmation", async () => {
      setCSRFToken("csrf-keep");
      vi.stubGlobal(
        "fetch",
        vi
          .fn<typeof fetch>()
          .mockResolvedValueOnce(
            jsonResponse({ code: "pending_confirmation", error: "Confirm SAS" }, 401)
          )
          .mockResolvedValueOnce(jsonResponse({ code: "unauthorized", error: "Expired" }, 401))
      );

      await expect(fetchSession()).rejects.toMatchObject({
        status: 401,
        code: "pending_confirmation",
      });
      expect(getCSRFToken()).toBe("csrf-keep");

      await expect(fetchSession()).rejects.toBeInstanceOf(APIError);
      expect(getCSRFToken()).toBe("");
    });

    it("connectEventStream connects with ?epoch=&afterSeq= and never puts ?token= in the WS URL", () => {
      const urls: string[] = [];
      class FakeWS {
        onopen: (() => void) | null = null;
        onmessage: ((ev: MessageEvent) => void) | null = null;
        onclose: (() => void) | null = null;
        onerror: (() => void) | null = null;
        close = vi.fn();
        constructor(url: string) {
          urls.push(url);
        }
      }
      vi.stubGlobal("WebSocket", FakeWS);

      const stop = connectEventStream(
        () => {},
        () => {}
      );
      stop();

      expect(urls).toHaveLength(1);
      const parsed = new URL(urls[0]);
      expect(parsed.pathname).toBe("/api/v1/ws");
      expect(parsed.searchParams.has("epoch")).toBe(true);
      expect(parsed.searchParams.get("afterSeq")).toBe("0");
      expect(parsed.searchParams.has("token")).toBe(false);
      expect(urls[0]).not.toContain("token=");
    });

    it("exchangePairingCode sends platform=pwa and a 32-char hex clientNonce", async () => {
      const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
        jsonResponse({
          status: "pending_confirm",
          challengeId: "ch-1",
          sas: "123-456",
          hostName: "mac",
          version: "0.2.0",
        })
      );
      vi.stubGlobal("fetch", fetchMock);

      await exchangePairingCode("ABCD-EFGH", "Test Phone");

      const [, init] = fetchMock.mock.calls[0];
      const payload = JSON.parse(String(init?.body));
      expect(payload.code).toBe("ABCD-EFGH");
      expect(payload.deviceName).toBe("Test Phone");
      expect(payload.platform).toBe("pwa");
      expect(payload.clientNonce).toMatch(/^[0-9a-f]{32}$/);
    });
  });

  describe("two-phase pairing UI flow", () => {
    it("pre-fills #pair= fragment, submits exchange, shows pending SAS, and enters shell once session succeeds", async () => {
      vi.useFakeTimers();
      window.history.replaceState({}, "", "/#pair=PAIR-CODE-9999");

      class FakeWS {
        onopen: (() => void) | null = null;
        onmessage: ((ev: MessageEvent) => void) | null = null;
        onclose: (() => void) | null = null;
        onerror: (() => void) | null = null;
        close = vi.fn();
      }
      vi.stubGlobal("WebSocket", FakeWS);

      let sessionApproved = false;
      const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = String(input);
        if (url === "/api/v1/session") {
          if (!sessionApproved) {
            return jsonResponse({ code: "unauthorized", error: "UNAUTHORIZED" }, 401);
          }
          return jsonResponse({
            device: { id: "dev-1", name: "iPhone Browser", platform: "pwa" },
            authMode: "cookie",
            csrfToken: "csrf-live-1",
            bootEpoch: "ep-1",
          });
        }
        if (url === "/api/v1/pair/exchange") {
          return jsonResponse({
            status: "pending_confirm",
            challengeId: "ch-42",
            sas: "741-852",
            hostName: "DaniBook",
            version: "0.2.0",
          });
        }
        if (url === "/api/v1/host") {
          return jsonResponse({
            version: "0.2.0",
            hostName: "DaniBook",
            listenAddr: "127.0.0.1:7420",
            appConnected: true,
            acpAvailable: true,
            connectedClients: 1,
            pairedDevices: 1,
            pendingApprovals: 0,
            mobileApprovalMode: false,
            approvalTimeoutSec: 120,
            ntfyConfigured: false,
            tailscale: { installed: true, running: true, serveActive: true },
          });
        }
        if (url.startsWith("/api/v1/conversations")) {
          return jsonResponse({ conversations: [], appLive: true, acpAvailable: true });
        }
        if (url === "/api/v1/approvals") {
          return jsonResponse({ approvals: [] });
        }
        return jsonResponse({});
      });
      vi.stubGlobal("fetch", fetchMock);

      const root = document.createElement("div");
      document.body.appendChild(root);

      const app = new PocketApp(root);
      expect(window.location.hash).toBe("");

      await app.start();

      const codeInput = root.querySelector<HTMLInputElement>('input[name="code"]');
      expect(codeInput?.value).toBe("PAIR-CODE-9999");

      const form = root.querySelector<HTMLFormElement>("form.auth-card")!;
      form.dispatchEvent(new Event("submit", { cancelable: true, bubbles: true }));
      await flushMicrotasks();

      expect(root.textContent).toContain("CONFIRM ON LAPTOP");
      expect(root.querySelector(".sas-box")?.textContent).toBe("741-852");

      const exchangeCall = fetchMock.mock.calls.find(([u]) => u === "/api/v1/pair/exchange");
      expect(exchangeCall).toBeDefined();
      const body = JSON.parse(String(exchangeCall![1]?.body));
      expect(body.platform).toBe("pwa");
      expect(body.clientNonce).toMatch(/^[0-9a-f]{32}$/);

      // Laptop user approves SAS -> next poll succeeds and transitions into authenticated shell
      sessionApproved = true;
      await vi.advanceTimersByTimeAsync(1500);
      await flushMicrotasks();

      expect(root.querySelector(".shell")).not.toBeNull();
      expect(root.querySelector(".auth-wrap")).toBeNull();
      expect(root.querySelector(".welcome h1")?.textContent).toBe("ANTIGRAVITY POCKET");

      app.destroy();
    });
  });
});
