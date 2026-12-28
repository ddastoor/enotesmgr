# eNotesMgr Companion v2 (Manifest V3 Chrome Extension)

A standalone, **Zero-OAuth** Manifest V3 browser companion for **eNotesMgr**. When your eNotesMgr tab is unlocked in the same browser profile, the companion offers inline **🔒** click-to-fill login suggestions right inside website login fields, 1-click fill from the toolbar popup or persistent Side Panel (`Alt+Shift+E`), and automatic **30-second self-clearing 2FA code copy**.

---

## Install on PC in 5 Steps

1. **Download & Extract:** Download `eNotesMgr-Companion-Chrome.zip` and extract the `eNotesMgr-Companion` folder to a permanent folder on your computer (do not delete this folder after installing).
2. **Open Chrome Extensions:** In Google Chrome (or Edge, Brave, or another Chromium browser), navigate to `chrome://extensions` and toggle **Developer mode** ON in the top-right corner.
3. **Load Unpacked:** Click **Load unpacked** and choose the extracted `eNotesMgr-Companion` folder (or `chrome-extension/` if installing directly from this repository).
4. **Pin & Open Side Panel:** Click the Chrome toolbar puzzle icon and pin **eNotesMgr Companion** for quick popup access. Press **`Alt+Shift+E`** (or click **Side Panel** inside the popup) anytime to dock it beside your browsing tabs.
5. **Unlock & Fill:** Open and unlock your **eNotesMgr** tab (`https://ddastoor.github.io/enotesmgr/www/`), then visit any website login page. Focus a login input to see the subtle **🔒** icon and pick a matching login to fill — or use **Matching Logins** in the popup / Side Panel.

---

## Inline Suggestions & 2FA Workflow

- **Click-to-Fill Only (Zero Silent Autofill):** Focusing a visible login field queries metadata only (`noteTitle`, `username`, domain/title match type, and whether 2FA exists). No password or 2FA code ever leaves your eNotesMgr tab until you explicitly click a suggestion or press `Enter` on a highlighted option.
- **Exact Domain vs. Title Matches:** Exact-domain matches appear first. Title-only fallback matches are clearly separated beneath a **⚠ Verify domain (title match)** warning header so you never accidentally fill credentials onto a lookalike domain.
- **Automatic 30-Second Self-Clearing 2FA:** If a selected login includes a TOTP secret in eNotesMgr, its live 6-digit code is copied to your clipboard automatically and verified after 30 seconds — clearing the clipboard **only** if it still contains that code (never clobbering unrelated text you copied afterward).
- **Per-Site Pause Toggle:** Click **Pause on this site** inside the inline dropdown (or toggle **Pause inline icon on `<domain>`** in the popup / Side Panel) to hide the inline **🔒** icon on any site while keeping popup and Side Panel lookup available.
- **Instant Lock Wipe:** Locking or signing out of your eNotesMgr tab immediately broadcasts a lock event that clears open inline dropdowns, popup/Side Panel match lists, and transient password inputs.

---

## Permissions Justification

This extension enforces least-privilege Manifest V3 principles and never requests `<all_urls>` or `chrome.identity`:

| Permission | Scope | Why It Is Needed |
| --- | --- | --- |
| `tabs` | Active tab hostname & vault tab discovery | Reads the active tab's hostname to query matching logins, focuses an existing eNotesMgr tab without duplicates, and deep-links `#q=<domain>`. |
| `scripting` | Top-frame autofill & custom vault bridge injection | Injects `content/autofill.js` on explicit click from the popup or Side Panel, and attaches `content/vault-bridge.js` when a custom self-hosted HTTPS vault URL is configured. |
| `sidePanel` | Persistent companion workspace | Opens the docked Chrome Side Panel via the popup button or `Alt+Shift+E` so it stays open while switching tabs. |
| `storage` | Local preferences only | Saves only your configured eNotesMgr Vault URL and your per-site `mutedDomains` list in `chrome.storage.local`. Credentials and TOTP codes are **never** stored. |
| `host_permissions` (`https://*/*`, `http://127.0.0.1/*`, `http://localhost/*`) | HTTPS login pages & local dev testing | Enables the top-frame `content/inline-suggest.js` closed Shadow DOM dropdown on HTTPS websites and connects `content/vault-bridge.js` to eNotesMgr tabs. |
| `optional_host_permissions` (`http://*/*`) | Optional per-origin plain HTTP fallback | Allows explicitly approving a specific non-localhost `http://` LAN/intranet origin on click for manual autofill, revocable anytime in one click. |

---

## Zero-OAuth & Zero-Knowledge Security Model

- **Zero Google Cloud OAuth setup:** All Google Drive OAuth, Master Password derivation, and libsodium decryption remain exclusively inside your existing eNotesMgr web app tab.
- **Same-origin nonce-authenticated bridge:** `content/vault-bridge.js` communicates strictly in the top frame (`window.top === window`) via same-origin `window.postMessage` using a per-unlock random nonce that rotates on lock/unlock.
- **Closed Shadow DOM isolation:** `content/inline-suggest.js` renders its **🔒** badge, suggestion dropdown, and confirmation toast inside `attachShadow({ mode: "closed" })`, preventing host page scripts or stylesheets from inspecting or tampering with suggestions.
- **Top-frame & honeypot protection:** Both content scripts refuse cross-origin iframes (`all_frames: false` + `window.top === window`) and reject hidden, disabled, read-only, `aria-hidden`, clipped, zero-opacity, offscreen, or tiny (`< 16×12px`) honeypot trap inputs.
- **Zero telemetry, zero network requests, zero credential persistence:** The extension makes zero external network requests (`fetch`/`XMLHttpRequest` forbidden), never logs secrets, and zeroes local secret variables immediately after filling.

---

## Custom Vault URL / Local Development

Expand **Vault URL Settings** inside the popup or Side Panel to point the companion at a self-hosted HTTPS domain or local dev server (for example `http://localhost:8000/www/`). Click **Reset Default** anytime to return to `https://ddastoor.github.io/enotesmgr/www/`.
