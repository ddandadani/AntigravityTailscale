# Antigravity Pocket

Access **Google Antigravity** running on your laptop from your phone's browser over your private **Tailscale** network. No cloud relays, no port forwarding, and no App Store setup.

Just a single ~8 MB Go binary (`pocketd`) with a fast, black-and-white terminal web UI built in.

<p align="center">
  <img src="docs/screenshots/chat-dark.png" width="260" alt="Pure Black dark mode chat view" />
  <img src="docs/screenshots/chat-light.png" width="260" alt="Pure White light mode with approval banner and collapsible trace" />
  <img src="docs/screenshots/projects-drawer.png" width="260" alt="Projects drawer with live status badges" />
</p>

---

## What It Does

- **Projects & live threads:** Browse conversations grouped by project, read live updates from Antigravity App, or start and reply to interactive mobile sessions.
- **Clean mobile reading:** Thinking blocks, tool calls, tool outputs, and internal system logs collapse automatically into compact trace bars, plus a 1-tap `trace: on/off` toggle when you only want prompts and replies.
- **Model, thinking & skills:** Pick model, thinking effort, execution mode (`review` / `auto` / host-gated `turbo`), and browse or insert Antigravity skills right from your phone.
- **Remote tool approvals:** Review and approve or deny sensitive tool actions from your phone (with optional iOS Web Push or `ntfy` alerts).
- **Fast & easy to restyle:** Zero-framework TypeScript/HTML/CSS frontend (~18 KB gzipped total) in pure black (`#000000`) and pure white (`#FFFFFF`). Edit one file ([web/src/theme.css](web/src/theme.css)) to customize colors, fonts, or borders.

---

## Quick Start

### Prerequisites
- [Google Antigravity](https://antigravity.google) installed on your laptop
- [Tailscale](https://tailscale.com/download) signed in on both your laptop and phone (with MagicDNS + HTTPS enabled)
- *(Optional, for interactive multi-turn replies)* Antigravity CLI (`agy`):
  ```bash
  brew install --cask antigravity-cli   # macOS
  # or: curl -fsSL https://antigravity.google/cli/install.sh | bash
  ```

### 1. Install `pocketd`

**Build from source** (Go 1.25+ and Node.js 20+, ~5 seconds):
```bash
git clone https://github.com/ddandadani/AntigravityTailscale.git
cd AntigravityTailscale
make build
./bin/pocketd install
```

*(Or download a prebuilt binary for macOS, Linux, or Windows from **GitHub Releases**, verify `checksums.txt`, and run `./pocketd install`.)*

### 2. Enable the Plugin
Open **Antigravity -> Plugins -> Installed** and enable **Antigravity Pocket**.  
*(Tip: turn on **Keep computer awake** in Antigravity settings when stepping away from your laptop.)*

### 3. Setup & Connect Your Phone
```bash
./bin/pocketd setup
./bin/pocketd connect
```
Scan the QR code on your phone, verify the 6-character code matches your laptop terminal, and press `y`.  
*(On iPhone, you can also tap **Share -> Add to Home Screen** to open it like a full-screen app.)*

> Running other web apps on Tailscale? Pass a custom port: `pocketd setup --port 8443` and `pocketd connect --port 8443`.

---

## Everyday Commands

| Command | What it does |
| :--- | :--- |
| `pocketd setup [--port <port>]` | One-time setup: checks prerequisites and enables private Tailscale HTTPS (default `443`) |
| `pocketd connect [--port <port>]` | Prints a pairing QR code and waits for your laptop SAS confirmation (`[y/N]`) |
| `pocketd disconnect [<id> \| --all]` | Immediately cuts Tailscale access, revokes one device, or revokes all devices (`--all`) |
| `pocketd status` | Shows Tailnet URL, daemon health, and paired devices |
| `pocketd guide [topic]` | Built-in terminal help (`requirements`, `first-connect`, `disconnect`, `security`) |

---

## Security at a Glance

- **Private to your tailnet:** Listens strictly on `127.0.0.1:7420` behind `tailscale serve` and refuses to run if Tailscale **Funnel** (public internet exposure) is enabled.
- **Two-phase pairing:** QR codes pass the pairing token in a URL `#pair=` fragment (never logged in URLs) and require explicit 6-character SAS confirmation on your laptop before a session becomes active.
- **Hardened browser & host isolation:** `__Host-` `HttpOnly` `SameSite=Strict` cookies, CSRF + Origin + `Sec-Fetch-Site` + Host allowlist checks, isolated `0600` admin IPC socket, `os.OpenRoot` artifact confinement, and fail-closed `PreToolUse` protection for sensitive paths.
- **Tested across Linux, macOS & Windows:** 44 frontend Vitest tests (`security`, `markdown`, `state`, `app`, `perf`) and Go `-race` tests + fuzzers.

---

## Documentation

- [docs/PRINCIPLES.md](docs/PRINCIPLES.md): Design philosophy, performance budgets, and UI customization guide
- [docs/SECURITY.md](docs/SECURITY.md): Threat model (STRIDE), attack surface, and security controls
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): MVC structure, adapters, and system diagrams
- [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md): Functional and non-functional requirements
- [docs/TEST_PLAN.md](docs/TEST_PLAN.md): Security, functional, fuzz, and frontend test coverage

---

## License

MIT (see [LICENSE](LICENSE)).
