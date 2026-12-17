# Antigravity Pocket Plugin

This plugin bundles:

- **Managed Sidecar (`pocket-bridge`)**: Launches `pocketd serve` automatically on `127.0.0.1:7420` whenever Antigravity App is open.
- **Lifecycle Hooks (`hooks.json`)**: Streams turn completions (`Stop`, `PostInvocation`, `SessionStart`) and optionally pauses write/terminal tool calls (`PreToolUse`) for remote approval on your iPhone.
- **Control Skill (`pocket-control`)**: Lets you ask Antigravity directly to run diagnostics (`pocketd doctor`) or show a fresh pairing QR code (`pocketd pair`).

See the repository root `README.md` for full Tailscale and iPhone setup instructions.
