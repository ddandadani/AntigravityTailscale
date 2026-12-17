---
name: pocket-control
description: Check Antigravity Pocket status, list paired devices, toggle mobile tool approval mode, inspect security config, or print the built-in terminal guide.
---

# Antigravity Pocket - Status, Settings & Diagnostics

Use this skill when the user asks for Pocket status, troubleshooting, security policy configuration, or mobile approval settings.

## Binary Path
Use `pocketd` if on `PATH`, otherwise `~/.gemini/config/plugins/antigravity-pocket/bin/pocketd`.

## Common Commands

- **Full status + paired devices list:**
  ```bash
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd status
  ```
- **Built-in how-to guide (optional topics: `requirements`, `first-connect`, `disconnect`, `security`):**
  ```bash
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd guide
  ```
- **Inspect or update host-local security policy (live via isolated `admin.sock`):**
  ```bash
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd config get
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd config set require-tailscale-user you@example.com
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd config set allowed-workspace-roots /path/to/projects
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd config set mobile-approval-mode true
  ```

## Notes
- For first-time setup use `pocket-setup`; for connecting a new device use `pocket-connect`; for cutting access or revoking devices use `pocket-disconnect`.
- Mobile tool approvals only pause desktop tool calls when `mobileApprovalMode` is enabled.
