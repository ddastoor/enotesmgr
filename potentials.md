# Potential Future Features (`potentials.md`)

A curated backlog of future feature and architecture ideas for **eNotesMgr** — preserving its core principles: **zero-knowledge client-side encryption** (WASM `libsodium` + WebCrypto), **zero custom backend servers** (static GitHub Pages + Google Drive `appDataFolder`), and **offline-first reliability**.

> **Status:** Items **#1–#20** and **Bonus A & B** are implemented in Waves 1–4 on `feature/phase3-potentials`; **#21–#28** are newly added Round 2 backlog candidates (not yet scheduled or implemented). Each item notes its real-world benefit, zero-knowledge & feasibility assessment, existing modules it can reuse, and honest caveats.

---

## Quick Index

| # | Idea | Category | Core Reuse / Tech |
| :-: | :--- | :--- | :--- |
| 1 | Android "Share To eNotesMgr" (PWA Web Share Target) | Daily Productivity & Portability | `manifest.json`, `sw.js` |
| 2 | One-Tap Actionable Links + "Copy Password & Open Site" | Daily Productivity & Portability | Quick-Copy, `clipboard.js` |
| 3 | Scan-to-Another-Device QR Transfer & Guest Wi-Fi QR | Daily Productivity & Portability | `www/js/lib/qr.js` |
| 4 | Safe Calendar Reminder Export (`.ics`) + Private Expiry Radar | Daily Productivity & Portability | Encrypted `settings.json` |
| 5 | Built-In Live 2FA Codes Inside Notes | Daily Productivity & Portability | `www/js/lib/totp.js` |
| 6 | Browser-Native Full Encrypted Vault Backup & Local CSV Import | Daily Productivity & Portability | `crypto.js`, `settings.js` |
| 7 | Fingerprint / Passkey / YubiKey Unlock Inside Chrome (WebAuthn PRF) | Hardware Security & Capture | WebAuthn PRF, `localVault.js` |
| 8 | Direct Camera Document Scanner + Auto EXIF-Strip & Compress | Hardware Security & Capture | `<input capture>`, `<canvas>` |
| 9 | Encrypted Single-Note "Dead Drop" Share (For WhatsApp / Email) | Hardware Security & Capture | `crypto.js` / `crypto.wasm` |
| 10 | Direct Encrypted Voice Memo Recorder (`🎙️`) | Hardware Security & Capture | `MediaRecorder` API |
| 11 | Android Home Screen Quick Shortcuts | Hardware Security & Capture | `manifest.json` `shortcuts` |
| 12 | Companion Browser Bookmarklet / URL Deep-Link (`#q=domain`) | Desktop, Hygiene & Recovery | URL hash routing, MV3 (opt.) |
| 13 | Privacy-Safe Breached & Reused Password Audit (HIBP k-Anonymity) | Desktop, Hygiene & Recovery | WebCrypto `SHA-1`, HIBP range |
| 14 | Smart Banking / Card Copy Formatting | Desktop, Hygiene & Recovery | Quick-Copy, `clipboard.js` |
| 15 | Colored Line-by-Line Diff in Drive Revision History (`🕒`) | Desktop, Hygiene & Recovery | `drive.js`, `ⓘ Note Info` |
| 16 | Printable Emergency Paper Recovery Sheet + Shoulder-Surfing Mode | Desktop, Hygiene & Recovery | `window.print()`, `qr.js` |
| 17 | 30-Day Encrypted Trash / Undo-Delete Safety Net | Data Safety & Multi-Vault | Encrypted Drive metadata |
| 18 | Cross-Note Links (`[[Note Name]]`) + Backlinks | Data Safety & Multi-Vault | Read-Only parser, `ⓘ Note Info` |
| 19 | Smart Deep Links (UPI / Maps) & Local Card-Number Luhn Check | Data Safety & Multi-Vault | URI allowlist, local Luhn |
| 20 | Multi-Account / Multi-Vault Switcher (Personal + Work / Family) | Data Safety & Multi-Vault | Isolated `localVault.js` DBs |
| **A** | **Bonus:** Desktop Split-View Sidebar (`>= 1024px`) | Architecture & UX | Responsive CSS, note index |
| **B** | **Bonus:** Encrypted Offline Edit Outbox | Architecture & UX | IndexedDB queue, Drive diff |
| 21 | Sticky "Connect & Sync Google" Bar Inside Settings | Round 2 — Convenience | `settings.js`, `google.js` |
| 22 | Selective Offline Caching ("Pinned / Selected Notes Only" vs. All Notes) | Round 2 — Convenience | `settings.js`, `localVault.js` |
| 23 | Encrypted Unsaved Draft Recovery (Crash / Background Eviction Safety) | Round 2 — Convenience | `localVault.js`, `crypto.js`, `main.js` |
| 24 | 2-Step Mobile Login Relay ("Next: Copy Password" Floating Thumb Bar) | Round 2 — Convenience | Quick-Copy, `main.js`, `clipboard.js` |
| 25 | In-Note "Jump to Section" Table of Contents (`📑`) | Round 2 — Convenience | `main.js`, `smartNote.js` |
| 26 | Duplicate Note + "Split Selection Into New Note" | Round 2 — Convenience | `main.js`, `drive.js`, `ⓘ Note Info` |
| 27 | Note List Sort (`A–Z` · `Recently Modified` · `Recent`) & Bulk Organization | Round 2 — Convenience | `searchDialog.js`, `meta.js`, Sidebar |
| 28 | PC Hands-Free Quick-Copy Keyboard Shortcuts (`Q` + `1–9` Keys) | Round 2 — Convenience | `main.js`, `clipboard.js`, `totp.js` |

---

## Daily Productivity & Portability (1–6)

### 1. Android "Share To eNotesMgr" (PWA Web Share Target)
- **What it does:** Declares `share_target` in `www/manifest.json` paired with a local Service Worker (`www/sw.js`) POST handler so eNotesMgr appears in Android's native Share sheet. Sharing text, URLs, PDFs, or screenshots from WhatsApp, Gmail, or Chrome hands the payload into eNotesMgr to create or append to a note.
- **Real-world benefit:** Eliminates tedious copy-paste / save-to-Downloads / re-upload loops when capturing receipts, policy PDFs, or links on mobile.
- **Zero-knowledge & feasibility:** 100% client-side with zero backend servers. The Service Worker intercepts the local POST, stages the shared payload strictly in memory / ephemeral local handoff until the user unlocks the vault and encrypts it to Drive, and immediately purges the staging payload on save or cancel.
- **Caveats:** Requires installing eNotesMgr as a PWA on Android Chrome; Web Share Target is not available in regular browser tabs or on iOS Safari.

### 2. One-Tap Actionable Links + "Copy Password & Open Site" in Quick-Copy
- **What it does:** Recognizes URLs, email addresses, and phone numbers in Read-Only / Quick-Copy mode and renders safe action buttons (`↗ Open`, `📞 Call`, `✉️ Mail`), plus a 1-tap **"Copy Password & Open Site"** combo action on credential notes.
- **Real-world benefit:** Cuts login friction in half — one tap copies the password (with the existing 30-second auto-clear timer in `www/js/lib/clipboard.js`) and opens the login page immediately.
- **Zero-knowledge & feasibility:** Strictly allowlist safe URI schemes only (`https://`, `http://`, `mailto:`, `tel:`), rejecting `javascript:`, `data:`, `vbscript:`, etc. so there is zero XSS risk. External links always open with `noopener,noreferrer` and only on explicit user tap.
- **Caveats:** Some mobile browsers throttle `window.open` if delayed after async clipboard writes, so clipboard write + tab open must stay synchronously tied to the user gesture.

### 3. Scan-to-Another-Device QR Transfer & Guest Wi-Fi QR
- **What it does:** Reuses the existing local QR encoder (`www/js/lib/qr.js`) to add:
  1. A QR button on any Quick-Copy row to beam a password/value from your phone screen to a smart TV, work PC, or tablet.
  2. Standard `WIFI:T:WPA;S:<ssid>;P:<password>;;` QR generation for Wi-Fi blocks so guests can join by scanning the phone screen.
- **Real-world benefit:** Transfers long random passwords across air-gapped or untrusted devices with zero manual typing and zero clipboard traces on the receiving machine.
- **Zero-knowledge & feasibility:** 100% offline/local SVG/canvas rendering using existing `qr.js` — never calls any third-party QR web service.
- **Caveats:** Anyone physically viewing the screen can scan the displayed QR; render only on explicit tap, hide on window blur/lock, and properly escape special characters (`;`, `:`, `\`, `,`) in Wi-Fi SSIDs/passwords.

### 4. Safe Calendar Reminder Export (`.ics`) + Private Expiry Radar
- **What it does:** Parses encrypted expiry lines inside notes (e.g., `Expires: YYYY-MM-DD`) and tracks lightweight expiry metadata inside encrypted `settings.json`, surfacing a private **"Expiring Soon"** badge/filter right after unlock. Includes an optional 1-tap `.ics` calendar export for reminders.
- **Real-world benefit:** Never miss a passport, driver's license, insurance policy, credit card, or domain renewal — while keeping sensitive details locked inside eNotesMgr.
- **Zero-knowledge & feasibility:** All expiry dates remain encrypted inside Drive `appDataFolder`. Exported `.ics` files are generated locally via a Blob download and contain **only** a generic, user-editable title (e.g., `"Renew Passport"`) and date — zero passport numbers, account numbers, or note contents ever leave the vault.
- **Caveats:** Reminders in an external calendar are static snapshots; if an expiry date is updated in eNotesMgr later, the user must re-export or update the calendar event manually.

### 5. Built-In Live 2FA Codes Inside Notes
- **What it does:** Reuses the existing RFC 6238 WebCrypto HMAC-SHA1 implementation (`www/js/lib/totp.js`) to detect `otpauth://totp/...` URIs or `TOTP:` secret lines inside notes and render live 6-digit codes, a 30-second countdown indicator, and a 1-tap Copy button right inside Read-Only / Quick-Copy mode.
- **Real-world benefit:** Convenient single-screen login flow for secondary, utility, or shared household accounts without jumping between apps.
- **Zero-knowledge & feasibility:** Pure local WebCrypto calculation in RAM; zero network requests and full compatibility with existing encryption.
- **Honest security caveat:** Keeping passwords and TOTP secrets in the same vault weakens true two-factor separation for critical accounts. **Always keep eNotesMgr's own TOTP 2FA and ultra-high-stakes accounts (primary Google account, banking, brokerage) in a separate authenticator app (e.g., Google Authenticator)**, and treat in-note TOTP as a convenience option for lower-risk accounts.

### 6. Browser-Native Full Encrypted Vault Backup & Local CSV Import
- **What it does:**
  1. **1-Tap Encrypted Vault Backup:** Downloads a complete encrypted archive of all vault notes, attachments, and metadata straight from `Settings` (no Node.js CLI / `www/enotesmgr-export-cli.js` required) for offline / USB disaster recovery.
  2. **Local CSV Importer:** Imports CSV exports from Chrome, Bitwarden, 1Password, or KeePass entirely in browser RAM with an interactive field-mapping preview before encrypting and uploading to Google Drive.
- **Real-world benefit:** Makes disaster-recovery backups effortless for non-technical usage and lowers migration friction from other password managers.
- **Zero-knowledge & feasibility:** Both export packaging and CSV parsing happen 100% locally in memory; backups stay encrypted with the user's vault keys and never touch third-party servers.
- **Caveats:** Users must securely delete the plaintext CSV generated by their old password manager immediately after import. Very large attachment vaults should chunk/stream cleanly to avoid mobile browser memory spikes.

---

## Hardware Security, Capture & Mobile PWA Ergonomics (7–11)

### 7. Fingerprint / Passkey / YubiKey Unlock Inside Chrome (WebAuthn PRF)
- **What it does:** Opt-in hardware-backed key derivation using the **WebAuthn PRF (`prf`) extension** (Android fingerprint/biometrics, macOS Touch ID, Windows Hello, or YubiKey `hmac-secret`) to wrap/unwrap `file_password` locally inside IndexedDB (`www/js/lib/localVault.js`), or serve as hardware 2FA — all directly in Chrome with no native Android APK needed.
- **Real-world benefit:** Fast, phishing-resistant biometric or hardware-key unlock on trusted devices without sacrificing zero-knowledge encryption.
- **Zero-knowledge & feasibility:** The authenticator's PRF output stays strictly local to derive an AES-GCM wrapping key in RAM and never leaves the device. The Master Password (and Recovery Code) always remain the canonical vault recovery path.
- **Caveats:** WebAuthn PRF support is strong in modern Chrome/Chromium on Android and desktop with compatible passkey providers or FIDO2 keys, but uneven across older browsers/OSes — must remain strictly opt-in with runtime capability detection and seamless Master Password fallback.

### 8. Direct Camera Document Scanner + Auto EXIF-Strip & Compress
- **What it does:** Uses `<input type="file" accept="image/*" capture="environment">` to capture ID cards, receipts, or physical documents straight from the camera, then re-encodes the image through an in-browser `<canvas>` before encrypting and uploading.
- **Real-world benefit:** Strips hidden EXIF/GPS/device metadata automatically and shrinks 5–8 MB phone photos into crisp, legible ~250 KB JPEGs — saving Drive storage and speeding up Trusted Device offline sync.
- **Zero-knowledge & feasibility:** Entire pipeline (capture → resize/re-encode → strip EXIF → encrypt via `crypto.js`) runs locally in browser RAM.
- **Caveats:** Depending on the Android OEM camera app, the OS may briefly hold a temporary file during camera handoff; re-encoding via `<canvas>` guarantees the saved encrypted attachment itself contains zero EXIF/GPS metadata.

### 9. Encrypted Single-Note "Dead Drop" Share (For WhatsApp / Email)
- **What it does:** Packages a single note into a compact, self-contained `.html` file encrypted via existing WASM `libsodium` (`www/js/crypto/crypto.js` + `crypto.wasm`) using a **separate, one-time share passphrase** (never the user's Master Password or `file_password`).
- **Real-world benefit:** Securely send Wi-Fi credentials, travel docs, or emergency instructions to family or colleagues over WhatsApp/email. The recipient simply opens the `.html` file offline in any browser and enters the passphrase (sent out-of-band via voice/SMS) — zero account, server, or app install needed.
- **Zero-knowledge & feasibility:** Reuses the exact audited `libsodium` crypto primitives already bundled in eNotesMgr; zero server involvement and zero exposure of vault keys.
- **Caveats:** Some email providers block or warn on `.html` attachments (messaging apps like WhatsApp or wrapping inside a `.zip` work reliably), and once decrypted on the recipient's device, the note cannot be remotely revoked.

### 10. Direct Encrypted Voice Memo Recorder (`🎙️`)
- **What it does:** Uses the browser `MediaRecorder` API to capture audio in RAM and encrypt it straight into a note attachment on Google Drive.
- **Real-world benefit:** Sensitive spoken notes (medical/legal notes, quick private ideas, verbal reminders) never land in the phone's unencrypted Voice Recorder app or get automatically synced to unencrypted cloud backups.
- **Zero-knowledge & feasibility:** Audio chunks stay in memory until encrypted with the vault key; playback decrypts into an ephemeral in-memory Blob URL revoked on close/lock.
- **Caveats:** Requires careful MIME/codec fallback (`audio/webm;codecs=opus` on Chrome/Android vs. `audio/mp4` on Safari) and a practical duration/size cap so mobile RAM and offline cache stay responsive.

### 11. Android Home Screen Quick Shortcuts (`manifest.json` `shortcuts`)
- **What it does:** Adds `shortcuts` entries to `www/manifest.json` so long-pressing the installed eNotesMgr PWA icon on the Android Home Screen offers direct jumps into **Quick Search**, **New Note**, or **Password Generator** immediately upon unlock.
- **Real-world benefit:** Saves taps during the three most frequent daily actions on mobile.
- **Zero-knowledge & feasibility:** Pure declarative manifest metadata + tiny hash/query intent handler in `app.js` / `main.js`. Never bypasses the Master Password / TOTP lock gate — it simply executes the target action once the vault is unlocked.
- **Caveats:** Supported on installed PWAs on Android Chrome and desktop Chromium; ignored harmlessly on browsers without PWA shortcut support.

---

## Desktop Workflows, Vault Hygiene & Disaster Recovery (12–16)

### 12. Companion Browser Bookmarklet / URL Deep-Link (`#q=domain`)
- **What it does:** Adds client-side URL hash support (`#q=<domain>`) paired with a 1-line PC browser bookmarklet that opens or focuses eNotesMgr pre-filtered to the current site's hostname. Optionally lays groundwork for a future local, zero-server Manifest V3 Chrome Extension for 1-click autofill.
- **Real-world benefit:** Near-instant credential lookup on desktop without manually typing domain names into search.
- **Zero-knowledge & feasibility:** Fragment (`#...`) parameters stay strictly client-side and are never transmitted in HTTP requests to GitHub Pages. Clear the hash immediately after applying the filter so domain queries don't linger in browser history.
- **Caveats:** Browser popup blockers can block `window.open` if the bookmarklet is not invoked directly by click; a full autofill extension would require separate Chrome Web Store or unpacked-local distribution and careful origin verification.

### 13. Privacy-Safe Breached & Reused Password Audit (HIBP k-Anonymity)
- **What it does:** An opt-in **Vault Hygiene** tool inside `Settings` that:
  1. **100% locally** flags reused passwords across notes and weak/short passwords.
  2. **Optionally** checks passwords against the Have I Been Pwned API using strict **k-Anonymity**: computes `SHA-1` locally via WebCrypto, sends **only the first 5 hex characters** to `https://api.pwnedpasswords.com/range/XXXXX`, and checks matching suffixes locally in RAM.
- **Real-world benefit:** Surfaces silent security risks (reused logins or credentials exposed in third-party breaches) before an account takeover happens.
- **Zero-knowledge & feasibility:** Zero automatic or background network calls — strictly opt-in behind an explicit user confirmation explaining the outbound k-Anonymity range request. Full passwords and full hashes never leave browser memory (add `Add-Padding: true` header for extra response-size privacy).
- **Caveats:** Requires clear UX separation between the 100% offline reuse/strength scan and the optional online HIBP check, plus rate-limit friendly batching for large vaults.

### 14. Smart Banking / Card Copy Formatting
- **What it does:** Enhances Read-Only / Quick-Copy rendering to visually group credit/debit card numbers and long bank account numbers into clean 4-digit chunks (e.g., `4111 1111 1111 1111`) while copying raw, unspaced digits (`4111111111111111`) on tap.
- **Real-world benefit:** Effortless visual verification without breaking banking/checkout paste inputs that reject spaces.
- **Zero-knowledge & feasibility:** Purely client-side formatting and copy transformation in `main.js` / `clipboard.js`; zero storage format changes required.
- **Caveats:** Heuristics should avoid mis-formatting phone numbers, dates, or arbitrary numeric codes — trigger only on recognized card/account label patterns or clean 13–19 digit card candidates.

### 15. Colored Line-by-Line Diff in Drive Revision History (`🕒`)
- **What it does:** Renders a red/green line-by-line diff comparing any historical Google Drive revision against the current note right inside `ⓘ Note Info → Revisions` before restoring.
- **Real-world benefit:** Prevents blind restores by letting you see exactly what was added, changed, or accidentally deleted across past edits.
- **Zero-knowledge & feasibility:** Uses existing Drive revision decryption in RAM paired with a tiny zero-dependency LCS line-diff utility.
- **Caveats:** Sensitive Notes must continue requiring their per-note password before decrypting or diffing historical revisions, preserving existing isolation.

### 16. Printable Emergency Paper Recovery Sheet + Shoulder-Surfing Mode
- **What it does:** Two complementary real-world safety tools:
  1. **Printable Emergency Paper Recovery Sheet:** 1-tap clean local `window.print()` disaster-recovery kit showing the Google account email, Recovery Code, and optional TOTP backup QR (via local `qr.js`) formatted to fit neatly inside a physical safe or lockbox.
  2. **Shoulder-Surfing / Travel Mode:** 1-tap privacy toggle that masks/obscures other note titles in lists, forces all Quick-Copy values hidden, and performs silent copies without showing plaintext snippets when unlocking in public places (airports, cafes, offices).
- **Real-world benefit:** Covers both worst-case account-recovery disasters and everyday physical privacy threats.
- **Zero-knowledge & feasibility:** Both run 100% locally using `@media print` CSS and in-memory UI state; zero external transmission.
- **Caveats:** Warn users to print the recovery sheet only on a trusted local printer (never cloud print queues or shared office printers) and close the print preview immediately afterward.

---

## Data Safety, Knowledge Linking & Multi-Vault Scale (17–20)

### 17. 30-Day Encrypted Trash / Undo-Delete Safety Net
- **What it does:** Changes note deletion to soft-delete into an encrypted **Trash** state (recording a deletion timestamp in encrypted metadata) with 1-tap **Restore** or **Delete Forever**, and automatic permanent purge after 30 days.
- **Real-world benefit:** Google Drive's hidden `appDataFolder` is **not** exposed in Google Drive's web Trash UI, so accidental deletion today is immediately permanent unless restored from an external backup. Encrypted Trash eliminates that single-misclick catastrophe.
- **Zero-knowledge & feasibility:** Trashed notes stay encrypted with the exact same keys as live notes and are hidden from normal search/Quick-Copy unless explicitly browsing Trash.
- **Caveats:** Must cleanly update Trusted Device local cache (`localVault.js`) and encrypted note index so trashed notes don't count toward active search hits or sync drift.

### 18. Cross-Note Links (`[[Note Name]]`) + Backlinks
- **What it does:** Parses inline `[[Note Name]]` references into clickable jump links in Read-Only mode, and displays a **"Linked From"** backlinks list inside `ⓘ Note Info`.
- **Real-world benefit:** Connects related records naturally (e.g., linking a Bank Account note to its Credit Cards, Nominee Details, and Tax Filing notes) without duplicating data.
- **Zero-knowledge & feasibility:** Link matching and backlink indexing happen entirely in RAM from already-decrypted notes/titles. Linking to a Sensitive Note cleanly prompts for its per-note password instead of exposing any preview.
- **Caveats:** Renaming a target note should either prompt to update referencing `[[...]]` links or optionally support stable ID-backed links to avoid broken references.

### 19. Smart Deep Links (UPI / Maps) & Local Card-Number Luhn Typo Check
- **What it does:**
  1. **UPI Deep Links:** Detects UPI IDs (e.g., `name@bank`) in Read-Only / Quick-Copy mode and offers a 1-tap `upi://pay?pa=...` launch into GPay / PhonePe / Paytm on mobile.
  2. **Maps Links for Addresses:** Offers an explicit-tap Google Maps link on address lines (zero background geocoding or network calls).
  3. **Local Card Luhn Typo Check:** Runs the Luhn checksum locally while editing 13–19 digit card numbers and displays a gentle non-blocking warning if a digit was mistyped.
- **Real-world benefit:** Turns stored payment/address records into actionable mobile shortcuts and catches fat-finger card entry errors before you need the card at checkout.
- **Zero-knowledge & feasibility:** Strictly allowlist `upi://` and `https://www.google.com/maps/search/?api=1&query=...` with proper URI encoding and explicit user tap only; Luhn check is ~10 lines of pure local math.
- **Caveats:** Only show UPI/Maps triggers on clear patterns to avoid false positives; never auto-prefetch map thumbnails or contact external APIs in the background.

### 20. Multi-Account / Multi-Vault Switcher (Personal + Work / Family)
- **What it does:** Supports switching between multiple isolated Trusted Device vault profiles in the same browser (e.g., Personal Google account + Work or Family shared vault), each with its own encrypted IndexedDB namespace, Master Password, and optional TOTP 2FA.
- **Real-world benefit:** Cleanly separates personal secrets from work or shared family records without juggling Chrome profiles or incognito windows.
- **Zero-knowledge & feasibility:** Strictly partitions IndexedDB stores in `www/js/lib/localVault.js` by account/vault ID and performs a full in-memory key/state wipe (`state.js`) on every switch so zero plaintext or key material can leak across vaults.
- **Caveats:** Requires careful Google OAuth account hinting (`login_hint`), clear persistent visual badging of the active vault so notes aren't saved to the wrong account, and thorough multi-account browser harness testing.

---

## Bonus Architecture & Productivity Ideas

### Bonus A. Desktop Split-View Sidebar (`>= 1024px`)
- **What it does:** On wide desktop screens (`>= 1024px`), displays a collapsible left sidebar with **Pinned notes**, **Tag filter chips**, and **instant search** alongside the main note viewer/editor — with **zero layout change on mobile**.
- **Real-world benefit:** Turns desktop/laptop sessions into a fast, keyboard-friendly workspace without sacrificing mobile's clean single-column focus.
- **Zero-knowledge & feasibility:** Pure responsive CSS + UI layout layer reusing the existing decrypted in-memory note index, pin flags, and tag metadata.
- **Caveats:** Keep the sidebar collapsible so users on narrow split-screen laptop windows can still maximize editor real estate; respect Shoulder-Surfing Mode (#16) if enabled.

### Bonus B. Encrypted Offline Edit Outbox
- **What it does:** An opt-in encrypted local write queue stored in IndexedDB (`www/js/lib/localVault.js`) allowing users to edit or create notes completely offline (e.g., on flights or in dead zones) in Trusted Device mode. When online again, queued writes sync to Google Drive with conflict detection and a side-by-side diff if the remote note changed in the meantime.
- **Real-world benefit:** Upgrades Trusted Device mode from offline read-only access to true offline read/write resilience without risking silent data loss.
- **Zero-knowledge & feasibility:** Queued deltas/payloads are encrypted with `file_password` before touching IndexedDB, never stored in plaintext. Conflict checks compare remote Drive `md5Checksum` / `modifiedTime` before committing.
- **Caveats:** Significantly higher state-machine complexity (offline create/edit/delete ordering, rename collisions, Sensitive Note password handling, retry/backoff, and conflict resolution UX). Should remain strictly opt-in and backed by comprehensive failure-injection browser tests.

---

## Round 2 — Day-to-Day Convenience Backlog (#21–#28)

### 21. Sticky "Connect & Sync Google" Bar Inside Settings
- **What it does:** Upgrades the static top offline notice (`#set-offline-notice`) in `www/js/pages/settings.js` into a sticky top bar (`position: sticky`) paired with a direct 1-tap **Connect & Sync Google** button. When scrolling down to TOTP, Passkey/WebAuthn, Security, or Vault Backup sections while offline, the notice stays visible so disabled controls are immediately explained and reconnection takes one tap without leaving Settings.
- **Real-world benefit:** Eliminates confusion over why lower Settings controls are disabled while offline, and avoids backing out to the main screen just to reconnect Google Drive.
- **Zero-knowledge & feasibility:** Pure UI/CSS enhancement in `www/js/pages/settings.js` and `www/css/` reusing the existing Google OAuth reconnect flow (`www/js/lib/google.js`, `syncVaultFromDrive` in `www/js/lib/localVault.js`, and `state.mode === "offline"`). Zero changes to encryption or storage format.
- **Caveats:** Must keep compact height and clean scroll margins on narrow mobile viewports so the sticky bar never obscures focused form inputs or modal dialogs.

### 22. Selective Offline Caching ("Pinned / Selected Notes Only" vs. All Notes)
- **What it does:** Adds an offline cache scope setting in `www/js/pages/settings.js` and `www/js/lib/localVault.js` letting users choose between caching **All Eligible Notes** (`<= maxFileMb`, current default) or **Pinned Notes Only** (or explicitly selected notes) on a Trusted Device.
- **Real-world benefit:** Minimizes local device storage footprint, accelerates initial and incremental mobile syncs on flaky cellular connections, and reduces which encrypted blobs reside on a phone when travelling.
- **Zero-knowledge & feasibility:** Reuses the existing encrypted pin/metadata store (`www/js/lib/meta.js`), `offline_max_file_mb` preference plumbing in encrypted `settings.json`, and `syncVaultFromDrive` filtering in `www/js/lib/localVault.js`. Uncached notes remain discoverable in the encrypted note index with an "Online only" indicator until reconnected.
- **Caveats:** Switching from All Notes to Pinned/Selected Only must immediately evict newly excluded note blobs from IndexedDB; pinning or unpinning a note while online should trigger incremental fetch/prune cleanly.

### 23. Encrypted Unsaved Draft Recovery (Crash / Background Eviction Safety)
- **What it does:** Periodically (~10s interval/debounce) snapshots unsaved editor text into an encrypted local IndexedDB auto-draft record in `www/js/lib/localVault.js`, double-encrypted with `file_password` + the per-account non-extractable `device_key`, and wiped immediately on **Save**, **Discard**, or explicit **Logout**. If Android kills Chrome in the background or inactivity timeout fires mid-edit, reopening the note offers **"Recover unsaved draft? [Restore Draft] [Discard]"**.
- **Real-world benefit:** Prevents painful data loss when composing or editing long notes on mobile browsers that aggressively evict background tabs or when inactivity lock triggers before tapping Save.
- **Zero-knowledge & feasibility:** Reuses the exact double-encryption architecture already built for `offline_outbox` in `www/js/lib/localVault.js` (`www/js/crypto/crypto.js` + non-extractable WebCrypto AES-256-GCM `device_key`) and editor dirty-state tracking in `www/js/pages/main.js`. Plaintext drafts never touch `localStorage`, `sessionStorage`, or unencrypted IndexedDB.
- **Caveats:** Sensitive Notes must either opt out of auto-drafting or encrypt drafts with the per-note Sensitive password (never solely `file_password`) to preserve isolation; Panic/Duress wipes and remote device revocation must also purge stored drafts.

### 24. 2-Step Mobile Login Relay ("Next: Copy Password" Floating Thumb Bar)
- **What it does:** In Quick-Copy mode (`www/js/pages/main.js`), tapping **Copy** on a `Username:` / `Email:` / `Login:` row pins a large, thumb-reachable **"Next: Tap to Copy Password"** bar at the bottom of the screen (and advances to **"Next: Tap to Copy 2FA Code"** if the note contains a live TOTP entry).
- **Real-world benefit:** Turns multi-step mobile logins into a single blind thumb tap when switching back from a banking or login app, avoiding tiny row targets on small screens.
- **Zero-knowledge & feasibility:** Pure ephemeral in-memory UI state in `www/js/pages/main.js`, reusing Quick-Copy field detection (`www/js/lib/smartNote.js`), the existing 30-second auto-clearing clipboard helper (`www/js/lib/clipboard.js`), and live TOTP calculation (`www/js/lib/totp.js`).
- **Caveats:** Never auto-copy on `visibilitychange` (clipboard writes must stay tied to an explicit user tap); clear the floating bar immediately on note close, lock, or Shoulder-Surfing Mode reset, and never render plaintext secrets in the bar label.

### 25. In-Note "Jump to Section" Table of Contents (`📑`)
- **What it does:** Adds a compact `📑` heading dropdown in Read-Only (and Edit) mode listing detected bold, `##`, and `===` section titles inside long multi-account or reference notes so users can jump straight to a section in 1 tap without typing into Find.
- **Real-world benefit:** Makes navigating long grouped notes (e.g., Insurance policies, Tax records, or multi-service account lists) instantaneous on both mobile and desktop.
- **Zero-knowledge & feasibility:** Pure client-side parsing in RAM reusing the Read-Only rendering pipeline in `www/js/pages/main.js` and `www/js/lib/smartNote.js`; zero storage format or metadata changes required.
- **Caveats:** Only render the `📑` dropdown when a note contains at least 2–3 detected headings so short notes stay uncluttered, and keep heading heuristics conservative to avoid false positives on ordinary punctuation lines.

### 26. Duplicate Note + "Split Selection Into New Note"
- **What it does:** Adds two focused note-refactoring actions:
  1. **Duplicate Note** inside `ⓘ Note Info` for one-tap cloning of templates, recurring checklists, or similar account setups.
  2. **Extract Selection to New Note** in Edit mode to split highlighted text out of an overgrown mega-note into a separate normal or Sensitive Note (optionally leaving behind a `[[New Note]]` cross-note link) without manual copy/paste dances.
- **Real-world benefit:** Makes it effortless to reuse note templates and split sprawling notes into clean, separately searchable or Sensitive-protected notes as a vault grows.
- **Zero-knowledge & feasibility:** Reuses existing note creation, encryption, and Drive upload flows in `www/js/pages/main.js`, `www/js/drive.js`, `www/js/lib/sensitiveNote.js`, and `www/js/lib/meta.js` (respecting the offline edit outbox when enabled).
- **Caveats:** Always persist the newly extracted note to Drive (or outbox) **before** removing the selected text from the source note so an interrupted save cannot drop data; duplicating or extracting into a Sensitive Note must explicitly confirm per-note password setup.

### 27. Note List Sort (`A–Z` · `Recently Modified` · `Recent`) & Bulk Organization
- **What it does:** Adds a sort toggle (**`A–Z`** · **`Recently Modified`** · **`Recent`**) to both the Search dialog (`www/js/lib/searchDialog.js`) and Desktop Split-View Sidebar (`www/js/pages/main.js`), paired with a **Select Multiple** batch mode to bulk-tag, bulk-pin, or bulk-move notes to Trash in a single operation.
- **Real-world benefit:** Surfaces freshly edited or frequently opened notes immediately and removes tedious one-by-one cleanup across dozens of notes — especially helpful right after CSV imports.
- **Zero-knowledge & feasibility:** Sorting runs 100% locally in RAM over already-decrypted note titles, Drive `modifiedTime`, and local recent-open timestamps; bulk tag/pin/trash updates coalesce into a single encrypted `www/js/lib/meta.js` / `settings.json` write rather than per-note Drive requests.
- **Caveats:** Keep Pinned note precedence intuitive under each sort mode and require an explicit confirmation summary showing the exact affected count before bulk-moving notes to Trash.

### 28. PC Hands-Free Quick-Copy Keyboard Shortcuts (`Q` + `1–9` Keys)
- **What it does:** On desktop keyboards, pressing **`Q`** enters Quick-Copy mode and pressing **`1`–`9`** copies Row 1 (e.g., Username), Row 2 (Password), Row 3 (Live 2FA code), etc. directly to the 30-second auto-clearing clipboard without touching the mouse, displaying subtle `[1]`–`[9]` keycap hints beside each row.
- **Real-world benefit:** Delivers fast, hands-free desktop logins straight from keyboard muscle memory with zero browser extension required.
- **Zero-knowledge & feasibility:** Pure client-side keyboard handler in `www/js/pages/main.js` reusing existing Quick-Copy row indexing, `www/js/lib/clipboard.js` (30s auto-clear), and `www/js/lib/totp.js` (computing fresh 2FA codes at keypress time).
- **Caveats:** Strictly suppress shortcuts whenever focus is inside `<input>`, `<textarea>`, `[contenteditable]`, Edit mode, or an open dialog, and ignore modified chords (`Ctrl`/`Cmd`/`Alt`) to avoid colliding with browser tab-switching shortcuts.
