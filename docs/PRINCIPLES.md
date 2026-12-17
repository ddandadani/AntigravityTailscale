# Engineering & Design Principles - Antigravity Pocket

Antigravity Pocket is deliberately built as a **small, fast, security-first companion** to Google Antigravity - not a bloated port of the full desktop IDE to a phone browser. Every architectural, UI, and dependency decision follows the five principles below.

---

## 1. Security First (Zero Public Surface, Fail-Closed Defaults)

- **Private Tailnet Only:** `pocketd` binds strictly to `127.0.0.1:7420`, exposes HTTPS privately via `tailscale serve --https=443`, and **refuses to start** if Tailscale Funnel (`AllowFunnel: true`) is active.
- **Physical Isolation of Control Planes:** Privileged local CLI and hook endpoints (`/internal/*`) are never mounted on the Tailnet HTTP listener. They exist solely on a mode-`0600` Unix domain socket (`admin.sock`) inside a `0700` data directory guarded by `flock`, peer-UID verification (`LOCAL_PEERCRED` / `SO_PEERCRED`), and a boot-ephemeral 256-bit secret.
- **Two-Phase Trust:** Scanning a QR code (`#pair=` URL fragment, wiped immediately via `history.replaceState`) never grants access on its own. The laptop operator must confirm the matching 6-character HMAC SAS (`[y/N]`) on a local TTY.
- **Host-Gated Escalation:** Security-sensitive host policies (`requireTailscaleUser`, `allowedWorkspaceRoots`, `allowRemoteAlwaysApprove`, `allowRemoteTurbo`) cannot be mutated over mobile HTTP (`DisallowUnknownFields()` returns `400`). Remote `turbo` mode defaults to **locked** and always fails closed on sensitive paths (`admin.secret`, `~/.ssh`, `.system_generated`, etc.).
- **Structural XSS Immunity:** The frontend uses **zero `innerHTML`**, **zero `localStorage` tokens**, strict `Content-Security-Policy`, and `HttpOnly; Secure; SameSite=Strict` cookies (`__Host-agp_session`) with restart-stable `X-Pocket-CSRF` headers.

See [SECURITY.md](SECURITY.md) for the complete STRIDE threat model (`T-01`–`T-14`).

---

## 2. Blazing Speed & Tiny Footprint (Host + Phone)

A companion daemon that runs alongside your IDE all day must stay nearly invisible:

| Target | Engineering Budget | How We Achieve It |
| :--- | :--- | :--- |
| **Host CPU (idle)** | **< 0.5%** | Event-driven `fsnotify` on at most 8 active threads + lightweight 2s `ReadDir` sweep |
| **Host Memory (RSS)** | **~20 MB** | Single statically linked Go binary (`CGO_ENABLED=0`), zero Electron/Node runtime on host |
| **Host Open FDs** | **~20–30 FDs** | Never attaches macOS `kqueue` to the 100+ entry `brain/` root; caps live watches at `8` |
| **Binary Size** | **~8–9 MB** | `-trimpath -ldflags="-s -w"` stripped static binary embedding the entire web UI |
| **Mobile Web Load** | **~16 KB gzipped** | Zero frontend frameworks (no React/Vue/runtime), pure HTML + CSS + Vanilla TS, pooled Go Gzip (excluding token endpoints against BREACH), 1-year `immutable` caching on `/assets/*` |
| **Mobile Streaming** | **120Hz smooth** | `requestAnimationFrame` delta coalescing (max 1 DOM update/frame), `content-visibility: auto`, GPU-only `transform` drawer transitions, zero heavy animations |

---

## 3. Clean MVC & Modularity (Easy to Understand & Change)

Both backend and frontend follow strict separation of concerns so any layer can be replaced without ripple effects:

### Go Backend (`server/internal/`)
- **`model/`** - Pure domain structs (`Conversation`, `Project`, `SkillSummary`, `ApprovalRequest`), typed errors, sanitizers, and dependency-inversion port interfaces (`EventPublisher`, `PermissionPrompter`, `Notifier`). Imports **nothing** internal.
- **`store/`** - Atomic persistence (`WriteAtomic` + `flock`), `settings.json`, `secrets.json`, `devices.json`.
- **`adapter/`** - External I/O strictly isolated behind clean adapters:
 - `adapter/app/` - Antigravity `ConversationService`, `transcript.jsonl`, `os.OpenRoot` artifacts, `projects.go`, `skills.go`, `watcher.go`.
 - `adapter/acp/` - Interactive `agy acp` JSON-RPC subprocess manager with scrubbed env and process-group cleanup.
 - `adapter/tailscale/` - Dynamic Tailscale CLI discovery (`status --json`, targeted `serve`).
- **`service/`** - Pure business logic (`AuthService`, `ConversationService`, `ApprovalService`, `HostService`, `HookService`, `NotificationService`).
- **`controller/`** - HTTP/WebSocket routing (`Router`), security & Gzip middleware, and isolated `AdminServer`.

### Vanilla TypeScript Frontend (`web/src/`)
- **`theme.css`** - **All colors, borders, radii, and fonts in one ~65-line file.**
- **`styles.css`** - Flat monochrome layout primitives (`0px` corners, hairline borders, inverted keycaps).
- **`state.ts`** - Frontend **Model**: selectable model/thinking/mode catalogs and pure project-grouping functions.
- **`api.ts`** - **Transport**: same-origin cookie + CSRF fetch wrapper and `bootEpoch`/`afterSeq` WebSocket client.
- **`markdown.ts`** - Pure DOM (`DocumentFragment`) Markdown renderer with zero `innerHTML`.
- **`ui.ts`** - **View/Controller**: targeted DOM rendering (`PocketApp`) and native `<dialog>` sheets.

---

## 4. Effortless UI Customization Guide

Want to change the look, palette, typography, or layout yourself? You don't need to learn a framework or wrestle with build pipelines:

1. **Change colors, corners, or font in 30 seconds:**
   Edit [web/src/theme.css](../web/src/theme.css):
 - Swap `--bg`, `--surface`, `--text`, `--inv-bg`, `--inv-text` for any custom palette (e.g., off-white paper, green phosphor, amber terminal, or subtle rounded corners via `--radius: 4px;`).
 - Switch `--font-body` to `-apple-system, BlinkMacSystemFont, system-ui, sans-serif` if you prefer sans-serif body text with monospace controls.
2. **Edit models, thinking levels, or starter prompts:**
   Edit the plain constant arrays (`MODEL_OPTIONS`, `THINKING_OPTIONS`, `STARTER_PROMPTS`) in [web/src/state.ts](../web/src/state.ts).
3. **Rebuild & verify in < 1 second:**
   ```bash
   cd web && npm run build && npm test
   cd .. && make build && ./bin/pocketd install
   ```
   *(Security guardrails stay enforced automatically: `web/src/security.test.ts` fails CI if `innerHTML` or `localStorage` is accidentally introduced, and `web/src/perf.test.ts` catches bundle bloat.)*

---

## 5. Dual Distribution & Verification Discipline

- **Prebuilt Cross-Platform Binaries + Compile-From-Source:** Every tagged release (`v*`) builds ~8–9 MB static binaries (`CGO_ENABLED=0`) for **macOS (Apple Silicon & Intel)**, **Linux (amd64 & arm64)**, and **Windows (amd64)** via [.goreleaser.yml](../.goreleaser.yml) with SHA256 `checksums.txt`. Users who prefer zero-trust local builds (or want to avoid macOS Gatekeeper on unsigned downloads) can compile the entire app from source in seconds with `make build`.
- **Intentional Scope:** Pocket exposes what makes remote check-ins genuinely useful - **Projects, Conversations, Model/Thinking/Mode selection, Skills, Artifacts, and Mobile Tool Approvals** - and intentionally omits heavy desktop-only IDE surfaces.
- **Deterministic Tests:** Every security control (`SEC-01`–`SEC-26`), functional flow, fuzz target, performance budget, and UI interaction is tested hermetically in CI (`go test -race` + Vitest).
