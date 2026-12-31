# Potential Future Features (`potentials.md`)

A curated backlog of future feature and architecture ideas for **eNotesMgr** — preserving its core principles: **zero-knowledge client-side encryption** (WASM `libsodium` + WebCrypto), **zero custom backend servers** (static GitHub Pages + Google Drive `appDataFolder`), and **offline-first reliability**.

> **Status:** Items **#1–#20** and **Bonus A & B** are implemented in Waves 1–4; **#21–#28** are implemented in Wave 6; **#29–#34** are implemented in Wave 7; and **#35–#36** are implemented in Wave 8 on `feature/phase3-potentials`. The **Future / Native Android Backlog** section tracks system-level native Android autofill parked until the native Android branch is revived. Each item notes its real-world benefit, zero-knowledge & feasibility assessment, existing modules it can reuse, and honest caveats.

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
| 21 | Sticky "Connect & Sync Google" Bar Inside Settings *(Wave 6 — Implemented)* | Round 2 — Convenience | `settings.js`, `google.js` |
| 22 | Selective Offline Caching ("Pinned / Selected Notes Only" vs. All Notes) *(Wave 6 — Implemented)* | Round 2 — Convenience | `settings.js`, `localVault.js` |
| 23 | Encrypted Unsaved Draft Recovery (Crash / Background Eviction Safety) *(Wave 6 — Implemented)* | Round 2 — Convenience | `localVault.js`, `crypto.js`, `main.js` |
| 24 | 2-Step Mobile Login Relay ("Next: Copy Password" Floating Thumb Bar) *(Wave 6 — Implemented)* | Round 2 — Convenience | Quick-Copy, `main.js`, `clipboard.js` |
| 25 | In-Note "Jump to Section" Table of Contents (`📑`) *(Wave 6 — Implemented)* | Round 2 — Convenience | `main.js`, `smartNote.js` |
| 26 | Duplicate Note + "Split Selection Into New Note" *(Wave 6 — Implemented)* | Round 2 — Convenience | `main.js`, `drive.js`, `ⓘ Note Info` |
| 27 | Note List Sort (`A–Z` · `Recently Modified` · `Recent`) & Bulk Organization *(Wave 6 — Implemented)* | Round 2 — Convenience | `searchDialog.js`, `meta.js`, Sidebar |
| 28 | PC Hands-Free Quick-Copy Keyboard Shortcuts (`Q` + `1–9` Keys) *(Wave 6 — Implemented)* | Round 2 — Convenience | `main.js`, `clipboard.js`, `totp.js` |
| 29 | Numbered Character-Position Viewer (`#123` Grid) *(Wave 7 — Implemented)* | Round 2 — Convenience | Quick-Copy, `main.js`, `smartNote.js` |
| 30 | 1-Tap "Rotate Password" With Automatic Old-Password Safety Line *(Wave 7 — Implemented)* | Round 2 — Convenience | `pwgen.js`, `main.js`, `smartNote.js` |
| 31 | In-RAM Encrypted PDF & Front/Back ID Viewer *(Wave 7 — Implemented)* | Round 2 — Convenience | `drive.js`, `localVault.js`, `fileType.js` |
| 32 | One-Tap Timestamped "Quick Scratchpad / Inbox" Note *(Wave 7 — Implemented)* | Round 2 — Convenience | `manifest.json`, `menu.js`, `main.js` |
| 33 | Duplicate / Overlapping Login Detector (Vault Hygiene) *(Wave 7 — Implemented)* | Round 2 — Convenience | `duplicateAudit.js`, `diff.js`, `settings.js` |
| 34 | Custom Encrypted Templates *(Wave 7 — Implemented)* | Round 2 — Convenience | `templates.js`, `settings.json`, `sanitize.js` |
| 35 | Free-Flowing Note → Login Template Converter *(Wave 8 — Implemented)* | Wave 8 — Conversion & Autofill | `loginParser.js`, `templates.js`, `main.js` |
| 36 | Live PC Chrome Inline Autofill & Extension ZIP *(Wave 8 — Implemented)* | Wave 8 — Conversion & Autofill | `extensionBridge.js`, `loginParser.js`, MV3 |
| **F1** | **Future / Native Android:** Native Android `AutofillService` *(Parked)* | Future / Native Android Backlog | Android `AutofillService`, BiometricPrompt |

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

## Round 2 — Day-to-Day Convenience (#21–#34 — Implemented in Waves 6 & 7)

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

### 29. Numbered Character-Position Viewer (`#123` Grid)
- **What it does:** Adds a 1-tap `#123` button on any Quick-Copy row in `www/js/pages/main.js` that displays the value's characters in a monospace indexed grid (`1:K` `2:9` `3:m` …) for 10 seconds, automatically hiding on timer expiry, window blur, note close, or vault lock.
- **Real-world benefit:** Eliminates finger-counting mistakes on banking partial-character prompts ("enter 3rd, 7th, 11th chars") and makes accurately reading aloud 16-digit account, IFSC, or passport numbers fast and error-free.
- **Zero-knowledge & feasibility:** Pure ephemeral in-memory DOM rendering inside `www/js/pages/main.js`, reusing Quick-Copy value extraction (`www/js/lib/smartNote.js`) and existing auto-hide/blur listeners with zero clipboard writes, storage changes, or network requests.
- **Caveats:** Visually exposes characters on screen while the 10-second grid is open — must require an explicit user tap, stay suppressed or warn under Shoulder-Surfing Mode (#16), distinguish visually ambiguous glyphs (`0`/`O`, `1`/`l`/`I`) using a clear slashed-zero monospace font, and index Unicode code points/graphemes cleanly.

### 30. 1-Tap "Rotate Password" With Automatic Old-Password Safety Line
- **What it does:** Adds a **Rotate Password** action on `Password:` lines in Edit mode (`www/js/pages/main.js`) that generates a strong replacement via `www/js/lib/pwgen.js`, swaps it into the active `Password:` line, and automatically appends `Previous (YYYY-MM-DD): ||<old>||` safely masked at the bottom of the note until confirmed and deleted.
- **Real-world benefit:** Prevents locking yourself out when a website rejects a new password, times out, or drops a session mid-update after the old password has already been overwritten.
- **Zero-knowledge & feasibility:** Reuses the existing CSPRNG password generator (`www/js/lib/pwgen.js`), inline `||...||` secret masking (`www/js/lib/smartNote.js`), and standard encrypted note save flow in `www/js/pages/main.js` — 100% client-side in RAM with zero extra metadata schema required.
- **Caveats:** Clearly distinguish `Previous (YYYY-MM-DD):` lines so Quick-Copy and Breach/Reuse Audits (#13) do not confuse historical fallback entries with the active credential, and surface a gentle reminder to delete stale fallback lines once the password change is confirmed.

### 31. In-RAM Encrypted PDF & Front/Back ID Viewer
- **What it does:** Renders encrypted PDF attachments (visas, boarding passes, policies) and paired front/back ID image scans directly inside eNotesMgr in RAM — including a side-by-side or quick-flip front/back view — without writing unencrypted decrypted copies to Android `Downloads/`.
- **Real-world benefit:** Lets you pull up boarding passes, ID cards, or policy PDFs at airports, hotels, or banks on mobile without leaving plaintext documents stranded in device downloads or photo galleries.
- **Zero-knowledge & feasibility:** Decrypts attachment bytes from Google Drive (`www/js/drive.js`) or the Trusted Device IndexedDB cache (`www/js/lib/localVault.js`) strictly in browser memory via `www/js/crypto/crypto.js` and `www/js/lib/fileType.js`, rendering images via revoked ephemeral Blob URLs / `<canvas>` and PDFs via a bundled local zero-network PDF renderer (never external viewers or cloud previews), purging object URLs and buffers immediately on close, blur, or vault lock.
- **Caveats:** Android Chrome does not reliably render inline `application/pdf` inside `<iframe>` or `<embed>`, so true cross-platform mobile PDF viewing requires bundling a local static viewer (e.g., `pdf.js` canvas rendering), which increases PWA/Service Worker cache size and requires page-by-page memory limits for large multi-page PDFs.

### 32. One-Tap Timestamped "Quick Scratchpad / Inbox" Note
- **What it does:** Adds a 1-tap Menu action (`www/js/pages/menu.js`) and Android Home Screen Shortcut (`www/manifest.json`) that jumps straight into a designated inbox note in Edit mode with the cursor placed on a fresh timestamped line (`YYYY-MM-DD HH:MM — `).
- **Real-world benefit:** Delivers zero-friction mobile capture while walking — jotting down confirmation codes, gate numbers, or private reminders in a single tap without searching for a note, entering Edit mode, scrolling down, and typing the date.
- **Zero-knowledge & feasibility:** Stores only the designated inbox note's ID inside encrypted `settings.json` and reuses existing PWA shortcut deep-link intent handling (`www/js/app.js`, `www/manifest.json`), note editing in `www/js/pages/main.js`, and the Encrypted Offline Edit Outbox when enabled. Always enforces the full Master Password / Passkey / TOTP unlock gate first.
- **Caveats:** Must gracefully recover if the designated inbox note was renamed, moved to Trash, deleted, or marked as a Sensitive Note (falling back to creating/re-selecting an inbox note or prompting for the per-note password), and handle offline launches cleanly.

### 33. Duplicate / Overlapping Login Detector (Vault Hygiene)
- **What it does:** Extends the local **Vault Hygiene** suite (`www/js/lib/breachAudit.js`, `www/js/pages/settings.js`) with a RAM-only scan that flags notes sharing the same normalized website domain, username, or near-duplicate titles (e.g., after CSV imports) and opens the existing side-by-side comparison viewer (`www/js/lib/diff.js`) to merge fields or move stale copies to Trash.
- **Real-world benefit:** Resolves confusing duplicate credentials ("which of these three bank or shopping notes has my current password?") so Quick-Copy and search consistently return one authoritative entry.
- **Zero-knowledge & feasibility:** Runs 100% locally in browser RAM over already-decrypted notes and `www/js/lib/smartNote.js` field parsing — zero outbound network calls, reusing existing LCS line-diff rendering (`www/js/lib/diff.js`) and 30-day Encrypted Trash (#17) for safe cleanup.
- **Caveats:** Sensitive Notes remain locked and excluded from body scanning unless explicitly unlocked by the user; domain normalization should avoid false-positive grouping on distinct multi-tenant subdomains or intentionally separate accounts on the same site (e.g., Personal vs. Work).

### 34. Custom Encrypted Templates
- **What it does:** Extends the note template system (`www/js/lib/templates.js`) to allow saving any clean note skeleton as a reusable **Custom Template** (e.g., *Insurance Policy*, *Tax Checklist*, *Medical Visit*) stored encrypted inside `settings.json` alongside the 5 built-in templates in `templates.js`.
- **Real-world benefit:** Lets users standardize their own recurring personal, financial, or travel record structures without manually duplicating and scrubbing filled-in notes every time.
- **Zero-knowledge & feasibility:** Serializes custom template titles, descriptions, and sanitized HTML skeletons (`www/js/lib/sanitize.js`) directly inside encrypted `settings.json` on Google Drive (`appDataFolder`) and Trusted Device offline cache (`www/js/lib/localVault.js`), extending `showTemplatePickerModal` in `www/js/lib/templates.js` with save, rename, and delete controls.
- **Caveats:** Enforce sensible count and per-template size limits so `settings.json` stays fast to decrypt and sync, warn users before saving a template if real secrets appear un-scrubbed (offering to blank masked/password values automatically), and always pass custom templates through `sanitize.js` on save and insertion.

---

## Wave 8 — Login Conversion & Live PC Browser Autofill (#35–#36 — Implemented)

### 35. Free-Flowing Note → Login Template Converter
- **What it does:** Parses legacy free-flowing notes (plain text, rich HTML, `<div>`/`<p>`/`<br>`/`<li>`, HTML tables, and multi-login blocks) via `www/js/lib/loginParser.js` into standardized **Login Template** structure (`Website:`, `Username:`, masked `<span class="secret-mask">` `Password:`, and optional `TOTP:`), backed by a single-note preview/edit converter and a batch conversion wizard that automatically skips already-structured Login Templates.
- **Real-world benefit:** Upgrades years of unstructured password notes into clean, domain-indexed Login Templates in seconds without manual copy-paste or risking lost banking/recovery data — immediately powering smart `#q=<domain>` search, Quick-Copy, and live autofill.
- **Zero-knowledge & feasibility:** 100% local pure-ESM HTML/block parser + strict allowlist sanitizer running in browser RAM with zero network calls. Strictly skips locked Sensitive Notes and binary attachments, excludes non-password secrets (`Previous password`, `2FA`/`Recovery`/`Backup`, `Card`/`CVV`/`Card PIN`/`ATM PIN`, `PAN`, `Passport`, `SSN`, `Aadhaar`, `IFSC`, `Account Number`, `Routing`) and placeholders (`••••`/`****`/`your-password`/`<password>`), and preserves **100% of every unconsumed line/block** (including raster `<img>` embeds, safe links, IFSC codes, customer-care numbers, security Q&As, and `Previous password` archives) verbatim under `Notes:`.
- **Caveats:** Unusual multi-account layouts benefit from a quick pass in the editable conversion preview before saving; batch conversion writes standard encrypted note updates to Drive (or the offline edit outbox), so very large vaults should convert incrementally.

### 36. Live PC Chrome Inline Autofill & Extension ZIP
- **What it does:** Pairs a zero-secret, session-scoped `window.postMessage` bridge (`www/js/lib/extensionBridge.js`) inside eNotesMgr with a local, downloadable **Manifest V3 Chrome Companion Extension ZIP** (`chrome-extension/`) that detects desktop login forms, queries matching vault entries via public-suffix-aware anti-phishing domain matching (plus explicit user confirmation for title-brand fallback matches), and fills username, password, and live 6-digit TOTP codes inline.
- **Real-world benefit:** Brings one-click desktop browser autofill straight from an unlocked eNotesMgr tab without handing passwords to browser cloud sync or introducing any third-party backend server.
- **Zero-knowledge & feasibility:** Zero secrets are ever cached in `chrome.storage` or sent during discovery: `ENOTESMGR_QUERY_MATCHES` returns metadata-only ephemeral RAM tokens (`matchId`, `noteTitle`, `username`, `domain`, `matchType`, `hasPassword`, `hasTotp`), while `ENOTESMGR_FETCH_CREDENTIAL` enforces exact same-origin/source verification, a 128-bit cryptographic `sessionNonce`, unlocked vault state, and strict eTLD+1 anti-phishing validation (rejecting punycode `xn--`, non-loopback raw IPs, subdomain/suffix lookalikes, and unconfirmed title matches). Live 6-digit TOTP codes are computed locally (never exporting raw Base32 seeds), and locking the vault immediately purges all RAM match tokens, rotates the `sessionNonce`, and broadcasts `ENOTESMGR_VAULT_LOCKED`.
- **Caveats:** Desktop Chrome/Chromium only (loaded unpacked from the Settings extension ZIP or local folder); requires an unlocked eNotesMgr tab in the same browser profile, strictly skips locked Sensitive Notes, and never autofills cross-origin untrusted iframes.

---

## Future / Native Android Backlog

### F1. Native Android `AutofillService` (System-Level App Autofill — Parked)
- **What it does:** Implements Android's native `android.service.autofill.AutofillService` API inside a dedicated native Android companion app so eNotesMgr can autofill credentials directly inside **native third-party Android apps** (such as Instagram, banking apps, and non-browser login screens) as well as Android Chrome, backed by Android `BiometricPrompt` unlock and verified app package matching (`androidapp://` + Digital Asset Links).
- **Real-world benefit:** Closes the mobile autofill gap where browser PWAs and desktop Chrome extensions cannot inject credentials into native Android applications like Instagram or native banking apps.
- **Zero-knowledge & feasibility:** Would reuse eNotesMgr's exact zero-knowledge encrypted Google Drive `appDataFolder` / `libsodium` vault format and `loginParser.js` domain/brand matching rules, keeping decryption keys strictly in Android Keystore / RAM with zero third-party relay servers.
- **Status & caveats:** **Parked until the native Android branch is revived.** Web PWAs cannot register as an Android system `AutofillService`, so shipping this requires reviving and maintaining a signed native Android APK/AAB codebase, Play Store or side-load distribution, and native `libsodium` + Google Sign-In plumbing alongside the static PWA.

