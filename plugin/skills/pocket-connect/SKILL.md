---
name: pocket-connect
description: Connect or pair a new phone or mobile browser to Antigravity Pocket over Tailscale. Use when the user asks to connect a new device, pair their phone, or print a new QR code.
---

# Antigravity Pocket - Connect a New Device

Use this skill when the user wants to connect a new phone, tablet, or browser to Antigravity Pocket.

## Binary Path
Use `pocketd` if on `PATH`, otherwise `~/.gemini/config/plugins/antigravity-pocket/bin/pocketd`.

## Procedure

1. **Verify bridge health & Tailscale first:**
   ```bash
   ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd status
   ```
   If `tailscale serve` is off, tell the user `pocketd connect` will re-enable private Tailscale HTTPS serving automatically (while refusing public Funnel).

2. **Have the user run `connect` in an interactive terminal:**
   Two-phase pairing requires the laptop operator to verify the 6-character SAS and press `y` on a local TTY (never bypass or pass `--auto-approve` unless the user explicitly asks for it). Give the user the exact command to run in Terminal:
   ```bash
   ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd connect
   ```
   *(Or simply `pocketd connect` if symlinked on `PATH`.)*

3. **Remind them of the two phone options:**
 - **Quickest (Safari/Chrome):** Scan the terminal QR code -> tap **Pair This Device** -> match the 6-char SAS -> press `y` in Terminal.
 - **Full-screen PWA + iOS Push alerts:** Open the Tailnet HTTPS URL printed by `pocketd connect` in iPhone Safari -> **Share -> Add to Home Screen** -> open the Home Screen icon -> enter the pairing code -> match SAS -> press `y`.
