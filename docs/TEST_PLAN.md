# Comprehensive Test Plan & Verification Matrix - Antigravity Pocket

**Version:** 2.0 (Security, Concurrency, Fuzz & Frontend Verification Matrix)

---

## 1. Testing Pyramid & Verification Discipline

Every test suite is **hermetic, deterministic, and race-checked** (`go test -race -count=1 ./...`), requiring zero live Tailscale daemon or internet access.

| Layer | Scope | Tooling | Exit Gate |
| :--- | :--- | :--- | :--- |
| **1. Unit Tests** | Models, `store.WriteAtomic` + `flock`, Auth 2-phase pairing/SAS/Cookie/CSRF/RateLimit, SSRF dialer (`Unmap`), `os.OpenRoot` artifacts, Transcript parser (16 MiB cap), ACP JSON-RPC | `go test -race ./...` | All packages green, ≥ 85% coverage on core packages |
| **2. Adversarial Security Tests** | 26 explicit security tests (`SEC-01`–`SEC-26`) covering every STRIDE threat (`T-01`–`T-14`) | `go test -race ./internal/...` | 100% pass + **mutation-verified** (confirm disabling each guard breaks its `SEC-*` test) |
| **3. End-to-End Integration & Shutdown Tests** | Wired MVC stack (short-path `admin.sock` under macOS 104-byte `sun_path`, Tailnet HTTP+WS server, Mock LS, Mock `agy acp` subprocess, `fsnotify` watcher, ordered shutdown) | `go test -race ./...` across `ubuntu-latest`, `macos-latest`, `windows-latest` | Zero data races, cross-platform green |
| **4. Concurrency Stress & Fuzz Tests** | Parallel WS connect/broadcast/revoke storms, parallel ACP cap contention, `FuzzParseTranscriptLine`, `FuzzArtifactPath` | `go test -race` + `go test -fuzz=... -fuzztime=5s` | Zero races, zero panics |
| **5. Frontend Security, UI & Performance Tests** | `#pair=` fragment wipe, static zero-`innerHTML`/`localStorage` audit, Markdown DOM renderer + XSS safety, Projects/Model+Thinking+Mode/Skills/Theme/drawer/trace-collapse/pagination/streaming (`rAF` coalescing)/approvals/artifacts/settings dialogs, and production bundle-size budgets (`<48 KB` JS / `<16 KB` CSS raw) | `npm run build && npm test` (Vitest - 44 tests across 5 files) | 100% pass, zero `innerHTML`, bundle under budget |

---

## 2. Adversarial Security Verification Matrix (`SEC-01`–`SEC-26`)

| ID | Threat | Test Assertion |
| :--- | :--- | :--- |
| **SEC-01** | `T-01` | Cookie-auth WS upgrade with `Origin: https://evil.example`, `Origin: https://other.tailnet.ts.net`, `Origin: null`, missing `Origin`, or `Sec-Fetch-Site: same-site`/`cross-site` → **403**. Exact canonical `Origin` + `Sec-Fetch-Site: same-origin` → **101**. |
| **SEC-02** | `T-02` | `pair/exchange` sets `__Host-agp_session` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, no `Domain`) over Tailscale/TLS (fail-closed `Secure`), omits `bearerToken` for `platform:"pwa"`; `?token=` query param on `/ws` or `/host` → **401**. |
| **SEC-03** | `T-02` | `GET /` sets `Content-Security-Policy` with `script-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, plus `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`. |
| **SEC-04** | `T-03` | Cookie-auth `POST`/`PATCH`/`DELETE` missing `X-Pocket-CSRF`, wrong `X-Pocket-CSRF`, `Content-Type: text/plain`, or `Sec-Fetch-Site: same-site` → **403/415**. Valid `X-Pocket-CSRF` (surviving simulated restart via persisted `csrfKey`) → **200/201/202**. |
| **SEC-05** | `T-04` | Replay valid pairing code → **401**. 5 bad guesses rapidly → 6th returns **429** AND previously valid challenge is burned (subsequent valid code → **401**). |
| **SEC-06** | `T-05` | Requesting `/internal/*` on Tailnet port `7420` returns **404**. Admin Unix socket requires valid boot-ephemeral `X-Pocket-Local-Secret` (**401** if wrong/missing) and rejects proxy headers (**403**). |
| **SEC-07** | `T-06` | Artifact symlink `escape.md -> /tmp/outside`, symlinked directory component, `../`, `%2e%2e`, `.system_generated/logs/transcript.jsonl`, and >10 MiB file → **400/403/413**. |
| **SEC-08** | `T-06` | `evil.svg`, `evil.html`, `evil.xhtml`, `evil.xml`, `evil.js` served with `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`, and `application/octet-stream` (never executable active MIME). |
| **SEC-09** | `T-07` | Outbound SSRF validator/dialer blocks `http://`, `127.0.0.1`, `0.0.0.0`, `169.254.169.254`, `100.64.0.1`, `10.0.0.1`, `[::1]`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `fd7a:115c:a1e0::1`, and HTTP 302 redirects to loopback. |
| **SEC-10** | `T-08` | ACP `cwd` outside `allowedWorkspaceRoots`, `/etc`, `~/.ssh`, `~/.ssh/sub`, `~/.gemini`, `~/.SSH` (case-folded), nonexistent dir, or symlink escaping root → **400/403**; re-checked on `session/load`. |
| **SEC-11** | `T-09` | Mobile `PATCH /api/v1/host/settings` with unknown/host-local fields (`requireTailscaleUser`, `agyBinary`, `ntfyTopicUrl`, `allowedWorkspaceRoots`, `allowRemoteAlwaysApprove`) is strictly **rejected (400)** via `DisallowUnknownFields()` and never modifies disk. |
| **SEC-12** | `T-10` | `POST` >1 MiB body → **413**. Opening 17th concurrent WS exceeds `MaxWSClients=16` → **429/503**. |
| **SEC-13** | `T-11` | `PreToolUse` sanitizes ANSI escape sequences, Unicode bidi overrides (`\u202E`), and zero-width chars; unresponded timeout returns `{"decision":"ask"}` and late mobile resolve returns **409**. |
| **SEC-14** | `T-12` | `pocketd hook` when daemon is stopped: returns `{}` if `mobileApprovalMode=false` and `{"decision":"ask"}` if `mobileApprovalMode=true`. |
| **SEC-15** | `T-13` | `dataDir` is `0700`; `secrets.json`, `devices.json`, `admin.secret`, `admin.sock` are `0600`; zero plaintext tokens in `devices.json`; error responses contain no host file paths. |
| **SEC-16** | `T-04`, `T-13` | **Live CLI Revocation & Config + `X-Forwarded-For` Rate Keying:** Revoking via `/internal/devices/{id}` while daemon runs immediately rejects HTTP (**401**), drops WS, purges push subs, and stays revoked after a new pairing. Rightmost `X-Forwarded-For` IP buckets peers independently and resists leftmost spoofing. |
| **SEC-17** | `T-04`, `T-08` | **Cross-Site Pairing DoS + ACP Env Scrubbing:** `POST /api/v1/pair/exchange` with `text/plain`, cross-site `Origin`, or wrong `Tailscale-User-Login` returns **403/415** without burning active challenges. Mock `agy acp` dumps env and asserts ZERO `ANTIGRAVITY_CSRF_TOKEN`, `ANTIGRAVITY_LS_ADDRESS`, or `POCKETD_*`. |
| **SEC-18** | `T-02`, `T-04` | **Two-Phase Pending Pairing + Auth Precedence + Logout:** Pending device cookie returns **401** until laptop confirms via `/internal/pair/confirm`; timeout burns pending device. Cookie + Bearer together → **400/401**. `POST /api/v1/session/logout` revokes session server-side, drops WS, and clears cookie. |
| **SEC-19** | `T-11` | **Agent-as-Adversary Guard:** `PreToolUse` for `read_file`/`view_file` targeting `dataDir/admin.secret`, `brain/.../.system_generated`, or `~/.ssh/id_ed25519` ALWAYS returns `{"decision":"ask"}` regardless of read-only allowlist. |
| **SEC-20** | `T-01`, `T-14` | **Host Allowlist (DNS Rebinding) & Funnel Guard:** Request with `Host: evil.example:7420` + matching `Origin: http://evil.example:7420` → **403**. Tailscale Funnel (`AllowFunnel: true`) detected and rejected. |
| **SEC-21** | `T-06`, `T-10` | **Artifact `convID="."`, `scratch/`, Non-Regular Files, & Giant JSONL Lines:** `convID="."` rejected; `scratch/` and `browser_sandbox/` rejected by `ReadArtifact`; FIFO/hardlink rejected; 18 MiB JSONL line skipped cleanly without OOM. |
| **SEC-22** | `T-07`, `T-13` | **Web Push SSRF & Revoke Cascade:** `POST /api/v1/push/subscribe` rejects non-allowlisted / loopback / IPv6-mapped endpoints and enforces cap (4/device); device revocation removes all its push subscriptions. |
| **SEC-23** | `T-01`, `T-03` | **Sibling `*.ts.net`, `null`, & Missing Origin Matrix:** Comprehensive table-driven matrix verifying cookie-auth mutations & WS reject `same-site`, `null`, empty, and sibling `*.ts.net` origins. |
| **SEC-24** | `T-12` | **Hung Daemon & Malformed Hook 200 Body:** Hook client enforces dial/read guards and rejects non-schema `200 OK` HTML/garbage from a local port squatter cleanly. |
| **SEC-25** | `T-08` | **Parallel ACP Cap Contention & Process-Group Kill:** 16 concurrent spawns enforce `MaxActiveProcesses=8` without leaking; `Shutdown()` kills grandchild processes in the ACP process group. |
| **SEC-26** | `T-05` | **Second Daemon Instance Lock Guard:** Starting a second daemon on the same `dataDir` fails cleanly on `pocketd.lock` without unlinking or stealing the live `admin.sock`. |

---

## 3. Functional, Integration & Frontend Test Cases

- **FUNC-01:** End-to-end 2-phase QR pairing → laptop confirm → cookie+CSRF API calls → WS streaming + boot-epoch `afterSeq` replay → logout.
- **FUNC-02:** Mock Antigravity `ConversationService` CRUD + graceful disk fallback.
- **FUNC-03:** Transcript parser (>128KB normal lines, 18 MiB capped line, `<USER_REQUEST>` extraction, double-encoded tool args, `fsnotify` incremental append, truncation reset, streaming `ReadFullStep`, 8-dir watcher cap).
- **FUNC-04:** Mock `agy acp` subprocess lifecycle (`initialize`, `session/new`, `session/prompt`, `session/update`, `session/request_permission`, `session/cancel`, `session/load`, `continue-acp`).
- **FUNC-05:** Smart read-only hook bypass (`<5ms` for safe reads when not targeting sensitive paths) + oversized `write_to_file` (>1.5 MiB) arg truncation before posting to admin socket.
- **FUNC-06:** VAPID key generation in `secrets.json`, `410 Gone` subscription auto-pruning, and `pocketd pair` CLI QR payload verification (`https://.../#pair=` only).
- **FUNC-07:** Ordered graceful shutdown (answers pending hook approval with `ask`, closes WS, kills ACP process groups, unlinks `admin.sock`, zero goroutine leaks).
- **FUNC-08:** Host-local config RPC (`/internal/config`) persists across subsequent mobile `PATCH /api/v1/host/settings`.
- **PERF-01 (Go `controller/perf_test.go`):** Pooled HTTP Gzip compression on static assets & JSON APIs, `Vary: Accept-Encoding`, `q=0` bypass, `Cache-Control: public, max-age=31536000, immutable` on hashed `/assets/*`, `no-cache` on `index.html`, BREACH bypass on `/api/v1/session`, and WebSocket upgrade compatibility with `Accept-Encoding: gzip`.
- **Frontend Vitest Suite (44 tests across 5 files):**
 - `security.test.ts` (11 tests): `#pair=` fragment wipe, static zero-`innerHTML`/`localStorage` audit across all non-test `.ts` files, `sw.js` API bypass check, XSS neutralization, `credentials: "same-origin"` + `X-Pocket-CSRF`, WS no-`?token=`, and two-phase pairing flow.
 - `state.test.ts` (8 tests): `groupConversationsByProject` ordering/fallbacks and `formatModelBadge` (including Carbon `xhigh` -> `high` clamping).
 - `markdown.test.ts` (6 tests): headings, inline formatting & nested code-in-bold, lists/gaps/hr/blockquotes, safe vs unsafe link schemes, fenced code blocks + clipboard Copy button.
 - `app.test.ts` (13 tests): welcome starter chips & engine switch, Projects drawer grouping + create-in-project, Model/Thinking/host-gated Turbo config `<dialog>`, Skills tap-to-insert `<dialog>`, Pure Black/White theme toggle, grouped collapsed traces (`thinking`/`tool`/`system`) + close buttons + `trace: on/off` toggle + `LOAD EARLIER STEPS` pagination + `continue-acp`, 20-chunk `rAF`-coalesced live streaming, WS `bootEpoch`/`afterSeq` reconnects, Approval/Artifacts/Settings native `<dialog>` sheets.
 - `perf.test.ts` (6 tests): production bundle-size ceilings (JS `< 48 KB` raw / `< 15 KB` gzip, CSS `< 16 KB` raw / `< 4.5 KB` gzip, `index.html < 2 KB`), zero React runtime symbols, `content-visibility: auto`, `prefers-reduced-motion`, and Pure Black `#000000` / Pure White `#ffffff` theme tokens.
