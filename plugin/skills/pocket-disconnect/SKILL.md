---
name: pocket-disconnect
description: Cut the Antigravity Pocket remote connection or revoke paired mobile devices immediately. Use when the user asks to disconnect, cut access, lock out phones, or revoke a device.
---

# Antigravity Pocket - Cut Connection & Revoke Devices

Use this skill when the user wants to pause remote Tailscale access, kick a specific phone, or trigger a full kill switch.

## Binary Path
Use `pocketd` if on `PATH`, otherwise `~/.gemini/config/plugins/antigravity-pocket/bin/pocketd`.

## Actions (Pick the Level Matching User Intent)

- **Cut Tailscale network access immediately (default - keeps devices paired for later):**
  ```bash
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd disconnect
  ```
- **Revoke one specific paired device (drops live WebSocket & invalidates session cookie immediately):**
  First check device IDs with `pocketd status` (or `pocketd devices list`), then run:
  ```bash
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd disconnect <device-id>
  ```
- **Full kill switch (revoke ALL paired devices AND cut Tailscale HTTPS access):**
  ```bash
  ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd disconnect --all
  ```

## Verification
After running the disconnect command, confirm the cut succeeded with:
```bash
~/.gemini/config/plugins/antigravity-pocket/bin/pocketd status
```
Remind the user they can re-enable private Tailscale access anytime with `pocketd setup` (or disable the plugin completely in Antigravity App -> Plugins -> Installed to stop the local sidecar).
