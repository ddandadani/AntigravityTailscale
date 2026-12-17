---
name: pocket-setup
description: Guided first-time setup and how-to walkthrough for Antigravity Pocket. Use when the user asks what they need, how to set up Tailscale/Pocket, or how to connect their phone for the first time.
---

# Antigravity Pocket - First-Time Setup & How-To

Use this skill when the user asks how Antigravity Pocket works, what prerequisites they need, or how to connect their phone for the first time.

## Binary Path
Use `pocketd` if on `PATH`, otherwise `~/.gemini/config/plugins/antigravity-pocket/bin/pocketd`.

## Procedure

1. **Run the automated first-time setup check:**
   ```bash
   ~/.gemini/config/plugins/antigravity-pocket/bin/pocketd setup
   ```
   This verifies Tailscale is installed & running, refuses public Tailscale Funnel, enables private `tailscale serve --https=443 -> 127.0.0.1:7420`, allowlists the machine's dynamic Tailnet origin, and checks Antigravity App & optional `agy` CLI.

2. **Walk the user through the 4 essentials clearly and concisely:**
 - **What you need:** Google Antigravity App open on the laptop, Tailscale signed in on both laptop and phone (MagicDNS + HTTPS enabled), and your phone's browser (no App Store install required).
 - **Keep laptop awake:** Enable **Antigravity Settings -> App Settings -> Keep computer awake** when stepping away.
 - **First connect (interactive terminal):** Ask the user to run `pocketd connect` in their laptop terminal, scan the QR code with their phone (or open their Tailnet HTTPS URL in iPhone Safari -> **Share -> Add to Home Screen** first for full-screen mode + iOS Web Push alerts), verify the 6-character SAS matches, and press `y`.
 - **Optional live replies from phone:** Install the Antigravity CLI (`brew install --cask antigravity-cli`) to unlock multi-turn interactive ACP chats from mobile.

3. **Terminal quick reference:** The user can view the built-in guide anytime via `pocketd guide [requirements|first-connect|disconnect|security]`.
