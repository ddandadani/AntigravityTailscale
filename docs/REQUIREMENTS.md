# Software Requirements Specification (SRS) - Antigravity Pocket

**Version:** 2.0 (Hardened after independent security & architecture audit)  
**Target Distribution:** Open-Source GitHub Repository (Single Go Binary + Embedded Browser PWA + Antigravity Plugin; Zero Xcode / Zero App Store Dependency)

---

## 1. Product Vision & "Scan QR → Done" Browser-Only Model

### Why Browser-Only (No Native iOS App) for GitHub Core
Shipping an open-source self-hosted tool as a native iOS app forces users to own a Mac, install Xcode, and either pay \$99/yr for an Apple Developer account or re-sign every 7 days. By building **Antigravity Pocket** as a **single-binary Go server + Antigravity plugin with an embedded mobile-first PWA**, anyone on macOS, Linux, or Windows can install it in minutes and connect from **iPhone, Android, iPad, or desktop browsers** with zero App Store friction.

### Two-Phase "Scan QR → Confirm on Laptop → Done" Flow
1. **Laptop Setup (one-time):** User builds or downloads `pocketd`, runs `pocketd install` (installs plugin + sidecar + hooks), and runs `pocketd tailscale enable` (exposes `127.0.0.1:7420` privately via `tailscale serve` at `https://<laptop>.<tailnet>.ts.net`, refusing to run if Tailscale **Funnel** is enabled).
2. **Phase 1 - QR Scan (`#pair=` Fragment):** User runs `pocketd pair` on the laptop. The CLI registers a short-lived challenge on the isolated admin socket and displays:
 - A **QR code** encoding `https://<laptop>.<tailnet>.ts.net/#pair=<ONE_TIME_CODE>` (URL **fragment** `#`, never query `?`, so it never enters HTTP request lines, proxy logs, or `Referer` headers).
 - A host-bound pre-exchange fingerprint derived from `(canonicalHost, code)` so the phone can confirm host identity before submitting.
3. **Phase 2 - Pending Enrollment & Laptop TTY Confirmation:**
 - The phone opens the URL, immediately strips `#pair=...` via `history.replaceState`, and posts `{code, deviceName, clientNonce}` to `POST /api/v1/pair/exchange` over Tailscale HTTPS.
 - The daemon creates a **pending** device record (not yet authorized - its cookie returns `401` until approved!) and returns a **6-character Short Authentication String (SAS)** computed as `trunc(HMAC-SHA256(code, serverNonce || clientNonce || canonicalHost))`.
 - `pocketd pair` polls the admin socket, displays the incoming device name, Tailscale login/node, and SAS (`4F7-2KQ`), and prompts `Approve pairing? [y/N]`.
 - Upon `y`, the pending device activates, existing paired devices receive a `"New device paired"` security alert, and the phone's `__Host-agp_session` cookie + per-session CSRF token immediately unlock `/api/v1/*`. *(For automated tests only, an explicit non-default `--auto-approve` flag is supported on the local admin socket.)*
4. **iOS Home-Screen PWA Note (Cookie Jar Isolation):**
 - On iOS 16.4+, Safari and Home-Screen standalone web apps (`Share → Add to Home Screen`) have **separate cookie jars**, and the iPhone Camera always opens QR links in Safari.
 - Therefore, the PWA supports **both**: (a) direct Safari QR pairing (`#pair=`), and (b) **in-PWA manual pairing** (tap **Share → Add to Home Screen** first, open the full-screen icon, and type/paste the pairing code from `pocketd pair`) so standalone Home-Screen users get both the full-screen Gemini-style experience and iOS **VAPID Web Push** lock-screen notifications cleanly.

---

## 2. Functional Requirements

### 2.1 Setup, Discovery & Diagnostics
- **FR-01 (Plugin Installation):** `pocketd install` shall install a valid Antigravity plugin (`plugin.json`, `sidecars/pocket-bridge/sidecar.json`, `hooks.json`, `skills/pocket-control/SKILL.md`, `assets/logo.svg`, and atomically copied `pocketd` binary) into `~/.gemini/config/plugins/antigravity-pocket` using OS-correct quoting for `hooks.json`.
- **FR-02 (Safe Tailscale Serving & Funnel Refusal):** `pocketd tailscale enable` shall expose `127.0.0.1:<port>` using targeted `tailscale serve` configuration, `pocketd tailscale disable` shall run targeted `tailscale serve --https=443 off` (never destructive `tailscale serve reset`), and both `pocketd doctor` and `pocketd serve` shall detect Tailscale **Funnel** (`AllowFunnel: true`) and refuse/warn to uphold zero public exposure.
- **FR-03 (Diagnostics & Host Config CLI):** `pocketd doctor` shall verify Tailscale, `tailscale serve`, Funnel absence, Antigravity `brain/`, `ConversationService`, `agy` CLI, plugin status, daemon health, and paired devices. `pocketd config get|set` shall manage host-local security policy through the daemon's admin socket (or under exclusive file lock when stopped) so changes take effect immediately without being overwritten.

### 2.2 Pairing, Session Lifecycle & Instant Revocation
- **FR-04 (Two-Phase Fragment Pairing):** `pocketd pair` shall mint an 80-bit single-use challenge (5-minute TTL, max 5 failures globally) via the isolated admin socket, emit only `https://<canonicalHost>/#pair=<code>` in the QR payload, and require explicit laptop TTY confirmation of the HMAC-derived SAS before activating the device.
- **FR-05 (Hardened Browser Sessions & Explicit Auth Modes):**
 - Browser PWAs shall authenticate strictly via `__Host-agp_session` (`HttpOnly; Secure; SameSite=Strict; Path=/`, no `Domain`; plain `agp_session` without `Secure` permitted ONLY on direct non-proxied loopback development HTTP) paired with a restart-stable per-session `X-Pocket-CSRF` header (`HMAC-SHA256(csrfKey, "csrf:" || sessionHash)`).
 - Session lifecycle: explicit server-side absolute expiry (30 days) and idle expiry (7 days) with sliding renewal, plus `POST /api/v1/session/logout` (CSRF-protected) that invalidates the session server-side, disconnects its WebSockets, purges its push subscriptions, and clears the cookie.
 - Non-browser Bearer tokens shall ONLY be issued when explicitly opted in by the laptop operator at `pocketd pair --bearer` (never chosen by the remote client, never returned for `platform: "pwa"`). Requests carrying **both** Cookie and `Authorization: Bearer` shall be rejected (`400`/`401`).
- **FR-06 (Single-Writer Live Device Revocation):** `pocketd devices list|revoke <id>` shall route through the daemon's admin socket (`/internal/devices`). Revoking a device via CLI or authenticated API shall atomically remove it from memory & `devices.json`, immediately disconnect its open WebSocket connections, invalidate its sessions, and purge its push subscriptions from `push_subscriptions.json`.

### 2.3 Antigravity App Conversation Sync & Management
- **FR-07 (Unified Conversation Listing):** `GET /api/v1/conversations` shall aggregate desktop Antigravity App conversations (`ConversationService/ListConversations`, falling back to bounded disk scan of `brain/` if LS is unavailable) and interactive ACP sessions.
- **FR-08 (Bounded Live Transcript Tailing & Pagination):** The watcher shall tail active `transcript.jsonl` files via `fsnotify` (capped at the 8 most recently modified conversations with no root `brain/` `kqueue` watch to keep macOS FDs ~20–30 and prevent `EMFILE` FD exhaustion, paired with a lightweight 2s `ReadDir`/`stat` sweep). JSONL lines shall be capped at **16 MiB** (skipping oversized lines cleanly with a `truncated: true` placeholder without OOM). `GET /api/v1/conversations/{id}` shall support step pagination (`?afterStep=&limit=`).
- **FR-09 (Streaming Untruncated Step Read):** `GET /api/v1/conversations/{id}/steps/{stepIdx}/full` shall stream `transcript_full.jsonl` line-by-line (never loading the entire file into memory) with a 16 MiB single-step cap and concurrency semaphore.
- **FR-10 (Kernel-Confined Artifact Serving):** `GET /api/v1/conversations/{id}/artifacts` and `/artifacts/{path...}` shall validate `id` against `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (explicitly rejecting `.` and `..`), open files exclusively through Go's **`os.OpenRoot`** (eliminating symlink TOCTOU), reject non-regular files (blocking FIFOs/devices) and hard links (`Nlink > 1`), block dot-paths/`scratch`/`browser_sandbox`, cap reads at **10 MiB**, and serve strictly via an inline MIME allowlist with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`.
- **FR-11 (Desktop Thread Actions):** Support creating desktop App conversations with an initial prompt (`CreateConversation`), updating annotations (`UpdateConversation`), and deleting (`DeleteConversation`).

### 2.4 Interactive Multi-Turn Mobile Chat (`agy acp`)
- **FR-12 (Hardened ACP Subprocess Pool):** Manage `agy acp` JSON-RPC 2.0 subprocesses with scrubbed allowlisted `cmd.Env` (ZERO `ANTIGRAVITY_*` / `POCKETD_*` vars), per-session singleflight startup, reserved `MaxActiveProcesses = 8` cap, process-group cleanup (`Setpgid` + group kill on Unix), 30-minute idle reaping, and persistent session history.
- **FR-13 (Continue-in-ACP Handoff & CWD Allowlist):** Support `POST /api/v1/conversations/{id}/continue-acp` with `cwd` canonicalized via `EvalSymlinks` and strictly validated against host-local `allowedWorkspaceRoots` (re-validated on `session/load`, blocking sensitive credential directories and all their descendants case-insensitively on macOS/Windows).
- **FR-14 (Pluggable Reply Adapter Seam):** Keep engine adapters behind narrow interfaces so a future official `ConversationService/SendMessage` RPC plugs in with zero controller/view changes.

### 2.5 Lifecycle Hooks, Remote Approvals & Push Notifications
- **FR-15 (Agent-Safe Hook Interception & Fail-Safe Semantics):**
 - `pocketd hook pre-tool-use` shall **ALWAYS** return `{"decision":"ask"}` if any tool argument resolves under `dataDir` (`~/.gemini/antigravity-pocket`), `brain/*/.system_generated`, or sensitive credential paths - even when the tool is on the read-only list (`read_file`/`view_file`).
 - For normal read-only tools or when `mobileApprovalMode == false`, the hook exits in `<5ms` with `{}`.
 - If `pocketd serve` is unreachable while local `settings.json` has `mobileApprovalMode == true`, the hook returns `{"decision":"ask"}` (preventing silent auto-run bypass during a daemon crash); otherwise it fails open cleanly with `{}`.
 - Before posting to the admin socket, `pocketd hook` caps `stdin` (16 MiB) and truncates oversized `toolCall.args` strings (>32 KiB) so large `write_to_file` payloads never fail with `413` and silently bypass approvals. Any daemon response is strictly schema-validated before printing to stdout.
- **FR-16 (Unified Tool Approval Queue):** Approvals from `PreToolUse` hooks and ACP `session/request_permission` share one bounded broker (max 64 pending). Hook approvals expose `allow` and `deny`; `allow_always` is only permitted on ACP requests when host-local `allowRemoteAlwaysApprove` is enabled. On timeout/cancellation, the broker prioritizes an in-flight decision if already delivered or atomically returns `409 Conflict` to late mobile resolves and `{"decision":"ask"}` to the hook.
- **FR-17 (SSRF-Hardened Push Notifications):** Auto-generate local VAPID keys stored in `secrets.json` (`0600`), restrict Web Push endpoints to `https://` + allowlisted browser push domains + SSRF-safe `HTTPClient`, cap subscriptions (4/device, 32 total), cascade-delete subscriptions on device revocation, and support optional host-local `ntfy` webhooks with generic lock-screen text mode (`redactNotificationBody`).

### 2.6 MVC Decoupling & View Independence
- **FR-18 (Clean View Separation):** The `web/` PWA communicates strictly over `/api/v1` REST + WSS and can be styled/redesigned (e.g., Gemini-iOS fluid UX) independently of all backend Model, Store, Adapter, Service, and Controller layers.

---

## 3. Non-Functional Requirements

| ID | Category | Requirement |
| :--- | :--- | :--- |
| **NFR-01** | **Zero Public Exposure** | Loopback-only HTTP (`127.0.0.1:7420`), Tailscale-only HTTPS, explicit Tailscale Funnel refusal. |
| **NFR-02** | **Defense-in-Depth Auth** | Host allowlist (anti-DNS-rebinding), canonical Origin check, `__Host-` `HttpOnly` cookie, per-session CSRF, `Sec-Fetch-Site: same-origin`, Tailscale identity binding, and two-phase laptop pairing confirmation. |
| **NFR-03** | **Least Privilege & Single Writer** | Exclusive `flock` (`pocketd.lock`) guarantees `pocketd serve` is the single writer; host-local security configs (`requireTailscaleUser`, `allowedWorkspaceRoots`, `agyBinary`, `ntfyTopicUrl`, `allowRemoteAlwaysApprove`) are immutable from remote mobile APIs (`DisallowUnknownFields` rejects unknown fields). |
| **NFR-04** | **Single-Binary Portability** | Static Go binary (`CGO_ENABLED=0`) with embedded PWA via `//go:embed`. |
| **NFR-05** | **Ordered Graceful Shutdown** | On `SIGINT`/`SIGTERM`: stop accepting → resolve pending approvals with `ask` → send WS close frames → cancel & kill ACP process groups → flush stores → remove `admin.sock` → wait for HTTP drain. |
| **NFR-06** | **Bounded Resources** | 1 MiB JSON body cap, 16 MiB line cap, 10 MiB artifact cap, 16 max WS clients, 8 max ACP processes, 8 max `fsnotify` watches, bounded WS replay ring (2 MiB / 128 events), bounded notification worker pool. |
| **NFR-07** | **Low Latency** | `<150ms` delta propagation; `<5ms` local hook bypass when inactive. |
| **NFR-08** | **Redacted Audit Logging & Safe Errors** | Structured JSON audit logs redact secrets/tokens/codes; HTTP error responses return stable error codes without leaking internal filesystem paths or raw upstream bodies. |
| **NFR-09** | **Documented Interfaces Only** | Uses only official Antigravity interfaces (`ConversationService`, `hooks.json`, `sidecar.json`, `transcript.jsonl`, `agy acp`). |
| **NFR-10** | **Adversarial & Mutation-Verified Tests** | 100% pass under `go test -race`, fuzzing, `goleak` goroutine-leak checks, all `SEC-01`–`SEC-26` adversarial tests (mutation-verified to fail when controls are disabled), and frontend Vitest suite. |
