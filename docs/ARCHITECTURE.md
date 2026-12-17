# System Architecture & MVC Design - Antigravity Pocket

**Version:** 2.0 (Hardened after independent security & architecture audit - zero import cycles, dedicated admin socket, ordered shutdown)

---

## 1. Layered MVC Architecture & Dependency Inversion

All dependencies point strictly **inward** toward `internal/model` and narrow port interfaces - zero circular imports (`adapter` never imports `service`; `service` never imports `controller`):

```mermaid
flowchart TD
    subgraph View["View Layer (web/ - Embedded Browser PWA)"]
        UI["Mobile-First Browser PWA (Zero-Framework TS + CSS)"]
        SW["Service Worker (VAPID Web Push)"]
    end

    subgraph Controller["Controller Layer (server/internal/controller/)"]
        MW["Middleware Chain (HostAllowlist, CSP/Headers, MaxBytes, RateLimit, CanonicalOrigin, Auth/CSRF)"]
        AdminMW["Admin Listener (admin.sock 0600 + Ephemeral Local Secret)"]
        AuthC["AuthController"]
        ConvC["ConversationController"]
        ApprC["ApprovalController"]
        HostC["HostController"]
        HookC["HookController"]
        WSC["WSController + Hub (implements EventPublisher & SessionTerminator)"]
    end

    subgraph Service["Service Layer (server/internal/service/)"]
        AuthS["AuthService (2-Phase Pairing, Lockout, Sessions, Instant Revoke)"]
        ConvS["ConversationService (App + ACP Facade, CWD Allowlist, Continue-in-ACP)"]
        ApprS["ApprovalService (Unified Broker, implements PermissionPrompter)"]
        HookS["HookService (Agent-Adversary Guard, PreToolUse/Stop Logic)"]
        HostS["HostService (Diagnostics, Funnel Guard, Scoped Settings)"]
        NotifS["NotificationService (SSRF-Safe VAPID Push & Host-Local Webhooks)"]
    end

    subgraph Ports["Ports & Domain Model (server/internal/model/ & internal/store/)"]
        Dom["Domain Models, Ports (EventPublisher, SessionTerminator, PermissionPrompter), Errors"]
        Store["Single-Writer Atomic 0600 Store (flock, settings.json, secrets.json, devices.json)"]
    end

    subgraph Adapters["Adapters (server/internal/adapter/)"]
        AppA["AppAdapter (ConversationService RPC, Bounded Watcher, os.OpenRoot Artifacts)"]
        ACPA["ACPAdapter (Scrubbed-Env agy acp Pool, Singleflight, Process-Group Kill)"]
        TSA["TailscaleAdapter (CLI Discovery, Targeted Serve, Funnel Check)"]
    end

    UI <-->|"HTTPS + WSS + __Host-agp_session + X-Pocket-CSRF"| MW
    SW <-->|"RFC 8291 Web Push (Allowlisted Push Hosts)"| NotifS
    MW --> AuthC & ConvC & ApprC & HostC & WSC
    AdminMW --> HookC & AuthC & HostC
    AuthC --> AuthS
    ConvC --> ConvS
    ApprC --> ApprS
    HostC --> HostS & NotifS
    HookC --> HookS
    HookS --> ApprS & NotifS
    AuthS & ConvS & ApprS & HookS & HostS & NotifS --> Dom & Store
    ConvS --> AppA & ACPA
    HostS --> TSA & AppA & ACPA
    ACPA -. "depends only on model.PermissionPrompter" .-> Dom
    AuthS & ConvS & ApprS -. "depends only on model.EventPublisher / SessionTerminator" .-> Dom
```

### Key MVC Boundary Hardening
1. **No Adapter → Service Cycle:** `adapter/acp` depends strictly on `model.PermissionPrompter` (a 1-method interface), wired to `service.ApprovalService` inside `cmd/pocketd/main.go`.
2. **No Controller → Controller Calls:** `HookController` delegates to `service.HookService`, which emits events via `model.EventPublisher` (implemented by `controller.Hub`) and triggers push alerts via `service.NotificationService`.
3. **Single-Writer Daemon via `flock` + Admin Socket:** `pocketd serve` holds an exclusive non-blocking `flock` on `~/.gemini/antigravity-pocket/pocketd.lock` for its entire lifetime. Local CLI commands (`pocketd pair`, `pocketd devices list|revoke`, `pocketd config get|set`, `pocketd hook`) call the isolated admin socket (`/internal/*`); offline disk fallback is permitted ONLY if the CLI acquires `pocketd.lock`.
4. **Separated Secrets Storage:** `settings.json` holds non-secret user configuration, while VAPID private keys, CSRF HMAC keys, and optional `ntfyBearerToken` live strictly in `secrets.json` (`0600`) so users never accidentally commit secrets into dotfile repos.

---

## 2. Network Topology & Trust Boundaries (Physical Admin Isolation)

```mermaid
flowchart LR
    subgraph Z0["Zone 0: Public Internet (BLOCKED)"]
        Ext["Internet Scanners / Malicious Web Tabs"]
    end

    subgraph Z1["Zone 1: Tailscale WireGuard Mesh"]
        Sibling["Sibling *.ts.net Peer (Same-Site Threat!)"]
        Phone["User iPhone (Safari / Standalone PWA)"]
    end

    subgraph Z2["Zone 2: Laptop Host - Two Isolated Listeners"]
        TSServe["tailscale serve (HTTPS :443 -> 127.0.0.1:7420)"]
        PublicHTTP["Public/Tailnet HTTP+WS Mux (127.0.0.1:7420 - ZERO /internal/* routes!)"]
        AdminSock["Isolated Admin Unix Socket (dataDir/admin.sock 0600 + Ephemeral Secret)"]
        LocalCLI["pocketd pair / hook / devices / config"]
    end

    subgraph Z3["Zone 3: Antigravity Host Runtime"]
        AGApp["Antigravity Desktop App (LS + brain/)"]
        AgyACP["agy acp Subprocess Pool (Scrubbed Env + Process Groups)"]
    end

    Ext -. "No Public Port + Funnel Refused + Host Allowlist" .-> TSServe
    Sibling -. "Blocked by __Host- Cookie + Sec-Fetch-Site: same-origin + Canonical Origin" .-> TSServe
    Phone <-->|"TLS + __Host-agp_session + X-Pocket-CSRF"| TSServe
    TSServe <-->|"Loopback HTTP"| PublicHTTP
    LocalCLI <-->|"Unix Socket + Peer-UID + Boot-Ephemeral Secret"| AdminSock
    PublicHTTP <-->|"Connect HTTP+JSON + os.OpenRoot"| AGApp
    PublicHTTP <-->|"JSON-RPC 2.0 stdio (NO ANTIGRAVITY_CSRF_TOKEN!)"| AgyACP
```

---

## 3. Core Sequence Diagrams

### 3.1 Two-Phase QR Pairing with Laptop TTY Confirmation & HMAC SAS

```mermaid
sequenceDiagram
    participant CLI as pocketd pair (Laptop TTY)
    participant Admin as Admin Socket (admin.sock 0600)
    participant Tailnet as Tailnet HTTP (127.0.0.1:7420)
    participant Browser as iPhone Safari / PWA

    CLI->>Admin: POST /internal/pair/create {allowBearer: false}
    Admin-->>CLI: {challengeId, code, serverNonce, canonicalUrl, expiresAt}
    CLI-->>CLI: Print QR: https://<host>.ts.net/#pair=CODE + await phone scan

    Browser->>Tailnet: GET / (Fragment #pair=CODE never leaves browser!)
    Tailnet-->>Browser: Embedded PWA + Strict CSP (connect-src 'self')
    Browser->>Browser: Extract #pair=CODE, history.replaceState("/"), generate clientNonce
    Browser->>Tailnet: POST /api/v1/pair/exchange {code, deviceName, clientNonce}
    Note over Tailnet: Validates Host allowlist, Origin, Content-Type, requireTailscaleUser, RateLimit
    Tailnet-->>Browser: Set-Cookie: __Host-agp_session=<tok>; HttpOnly; Secure; SameSite=Strict; Path=/<br/>Body: {status:"pending", sas:"4F7-2KQ", csrfToken}

    loop Poll Until Approved or Timed Out
        CLI->>Admin: GET /internal/pair/status/{challengeId}
        Admin-->>CLI: {state:"pending_confirm", deviceName, tailscaleUser, sas:"4F7-2KQ"}
    end
    CLI-->>CLI: Prompt operator: Approve "iPhone" (SAS 4F7-2KQ)? [y/N]
    CLI->>Admin: POST /internal/pair/confirm {challengeId, approve: true}
    Admin->>Admin: Activate device + broadcast/push "New device paired" alert to existing devices
    Browser->>Tailnet: WSS /api/v1/ws (Origin==canonicalOrigin, Sec-Fetch-Site==same-origin)
    Tailnet-->>Browser: 101 Switching Protocols + {bootEpoch, seq}
```

### 3.2 Agent-Safe `PreToolUse` Hook Flow

```mermaid
sequenceDiagram
    participant AG as Antigravity App
    participant Hook as pocketd hook pre-tool-use
    participant Admin as Admin Socket (admin.sock)
    participant Phone as iPhone PWA

    AG->>Hook: stdin JSON (capped 16 MiB)
    Hook->>Hook: Check if any arg touches dataDir, .system_generated, or credential paths
    alt Sensitive Path Detected (Agent-as-Adversary Guard)
        Hook-->>AG: stdout: {"decision":"ask","reason":"Sensitive host config path requires desktop confirmation"}
    else Normal Tool Call
        Hook->>Hook: Truncate oversized arg values (>32 KiB) so payload stays <1 MiB
        Hook->>Admin: POST /internal/hook/pre-tool-use (300ms dial timeout)
        alt Daemon Unreachable
            Hook->>Hook: Inspect local settings.json
            Hook-->>AG: mobileApprovalMode ? {"decision":"ask"} : {}
        else MobileApprovalMode OFF or Safe Read-Only Tool
            Admin-->>Hook: {} (<5ms)
            Hook-->>AG: {}
        else MobileApprovalMode ON
            Admin->>Phone: WSS approval.requested + SSRF-safe VAPID Push
            alt Mobile Responds (Allow/Deny) Before Timeout
                Phone->>Admin: POST /api/v1/approvals/{id} (Cookie + X-Pocket-CSRF)
                Admin-->>Hook: Strict-schema {"decision":"allow"|"deny","reason":"..."}
                Hook-->>AG: Validated protojson decision
            else Timeout
                Admin-->>Hook: {"decision":"ask","reason":"Mobile approval timed out"}
                Hook-->>AG: {"decision":"ask","reason":"Mobile approval timed out"}
            end
        end
    end
```

---

## 4. Ordered Graceful Shutdown Specification

On `SIGINT` or `SIGTERM`, `pocketd serve` executes strictly in this order (verified by `goleak` tests):
1. **Stop Accepting New Requests:** Close listening sockets for both the Tailnet HTTP server and the Admin Unix socket.
2. **Resolve Pending Approvals Deterministically:** Signal `ApprovalService.Shutdown()` to answer all in-flight `PreToolUse` hook waits with `{"decision":"ask","reason":"pocketd shutting down"}` and cancel pending ACP permission waits before connections drop.
3. **Close Active WebSockets:** Call `Hub.Shutdown()` to send RFC 6455 close frames (`CloseGoingAway`) and wait for pump goroutines to exit (since `http.Server.Shutdown` ignores hijacked connections).
4. **Terminate ACP Subprocess Groups:** Cancel active turns, send `SIGTERM` (then `SIGKILL` after 3s) to each ACP subprocess **process group** (`-pgid` on Unix), and flush `acp_sessions.json`.
5. **Drain HTTP & Background Workers:** Wait for `httpSrv.Shutdown(ctx)`, `adminSrv.Shutdown(ctx)`, `Watcher.Run(ctx)`, and the bounded `NotificationService` worker pool to complete.
6. **Cleanup Socket & Lock:** Remove `admin.sock`, release `pocketd.lock`, and exit `0`.

---

## 5. Target Package Layout (`server/`)

```text
server/
├── cmd/pocketd/main.go               # Thin CLI + DI wiring + ordered shutdown
└── internal/
    ├── model/                        # Pure domain structs, errors, ports, validators
    ├── store/                        # Atomic 0600 writes (temp+Chmod+Sync+Rename+dirSync), flock, secrets.json
    ├── adapter/
    │   ├── app/                      # ConversationService RPC, capped-watch fsnotify tailer, os.OpenRoot artifacts
    │   ├── acp/                      # Scrubbed-env agy acp pool, singleflight, Setpgid group kill, idle reaper
    │   └── tailscale/                # Cross-platform CLI, targeted serve on/off, Funnel detector
    ├── service/
    │   ├── auth_service.go           # 2-phase pairing, SAS, rate limit/breaker, __Host- cookie, CSRF, revoke cascade
    │   ├── approval_service.go       # Bounded broker, priority tie-break, agent-adversary path guard
    │   ├── conversation_service.go   # Unified App+ACP facade, canonical CWD allowlist, Continue-in-ACP
    │   ├── hook_service.go           # PreToolUse & Stop/Event orchestration
    │   ├── host_service.go           # Diagnostics, Funnel refusal, strict local-vs-mobile settings split
    │   └── notification_service.go   # SSRF-safe HTTPClient, Web Push host allowlist, bounded worker pool
    ├── controller/
    │   ├── middleware.go             # Host allowlist, CSP/headers, MaxBytes, RateLimit, CanonicalOrigin, Auth+CSRF
    │   ├── hub.go                    # Boot-epoch WS hub, device-scoped revocation disconnect, capped replay bytes
    │   ├── admin_server.go           # Isolated admin.sock (0600 + peer UID check) / Windows AF_UNIX + boot secret
    │   ├── auth_controller.go
    │   ├── conversation_controller.go
    │   ├── approval_controller.go
    │   ├── host_controller.go
    │   ├── hook_controller.go
    │   └── router.go
    └── view/                         # //go:embed all:dist (compiled web/ PWA)
```
