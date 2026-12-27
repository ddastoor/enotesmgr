# eNotesMgr Companion (Manifest V3 Chrome Extension)

A standalone, **Zero-OAuth** Manifest V3 browser companion for **eNotesMgr**. It detects the active tab's domain to focus or open your live eNotesMgr vault pre-filtered via client-side `#q=<domain>`, and offers explicit 1-click login form filling from either the toolbar popup or a persistent Chrome Side Panel (`Alt+Shift+E`).

---

## Install Locally in 3 Steps

1. Open `chrome://extensions` in Google Chrome (or any Chromium-based browser).
2. Enable **Developer mode** using the toggle in the top-right corner.
3. Click **Load unpacked** and select this `chrome-extension/` folder.

Pin **eNotesMgr Companion** to your toolbar for instant popup access, or press **`Alt+Shift+E`** (or click **Side Panel** inside the popup) to keep it docked beside your tabs.

---

## Permissions Justification

This extension follows strict least-privilege Manifest V3 principles and never requests broad mandatory `<all_urls>` access:

| Permission | Scope | Why It Is Needed |
| --- | --- | --- |
| `tabs` | Active tab URL lookup & vault tab focus | Reads the active tab's hostname so you can jump straight to `#q=<domain>` in eNotesMgr, and focuses an already-open eNotesMgr tab instead of opening duplicates. |
| `scripting` | Programmatic injection on explicit click | Injects `content/autofill.js` into the active tab only after you click **Fill Login Form** and approve access for that specific site. |
| `sidePanel` | Persistent companion workspace | Allows opening the docked Side Panel via the popup's **Side Panel** button or the `Alt+Shift+E` shortcut so it stays open while switching between eNotesMgr and login tabs. |
| `storage` | Local settings only | Stores your configured eNotesMgr Vault URL (default: `https://ddastoor.github.io/enotesmgr/www/`) in `chrome.storage.local`. Credentials are **never** written to storage. |
| `optional_host_permissions` (`https://*/*`, `http://*/*`) | Requested **per-origin** at click time | Chrome prompts only for the single active site's origin (for example `https://github.com/*`) when you explicitly click **Fill Login Form**. You can revoke access for any site in one click from the popup or Side Panel. |

---

## Zero-OAuth & Zero-Knowledge Security Model

- **Zero Google Cloud OAuth setup required:** Unlike extensions that use `chrome.identity`, eNotesMgr Companion does not require registering an extension OAuth Client ID, adding a Chrome Web Store key, or granting Google Drive scopes to the extension. All Google Drive OAuth, Master Password unlocking, and libsodium decryption stay strictly inside your existing eNotesMgr web app tab.
- **Client-side `#q=<domain>` deep links:** Domain queries are placed in the URL fragment (`#q=...`), which browsers never transmit in HTTP requests to GitHub Pages or static hosts.
- **Zero credential persistence or telemetry:** Username and password inputs in the popup/Side Panel live solely in ephemeral DOM memory, are never logged or saved to `chrome.storage`, and are wiped immediately after each fill attempt and whenever the panel closes.
- **Isolated-world injection:** `content/autofill.js` runs in Chrome's isolated content-script world, fills only visible editable login inputs via native `HTMLInputElement.prototype` value setters (compatible with React, Vue, Angular, and vanilla forms), and renders its confirmation toast inside an isolated Shadow DOM container.

---

## Custom Vault URL / Local Development

Expand **Vault URL Settings** inside the popup or Side Panel to point the companion at a custom self-hosted domain or local dev server (for example `http://localhost:8000/www/`). Click **Reset Default** anytime to return to `https://ddastoor.github.io/enotesmgr/www/`.
