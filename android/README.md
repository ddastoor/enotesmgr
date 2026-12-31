# eNotesMgr Android (`com.ddastoor.enotesmgr`)

Native Kotlin + Jetpack Compose Android client for **eNotesMgr**, engineered with **100% vault compatibility** with the eNotesMgr web app ([https://ddastoor.github.io/enotesmgr/](https://ddastoor.github.io/enotesmgr/)), full 36-feature Web parity (Waves 1–3), native Android OS integrations (Wave 4), Beyond-Bitwarden hardware-backed security shields, and R8-hardened CI release signing (Wave 5).

- **Application ID / Package Name:** `com.ddastoor.enotesmgr`
- **Minimum SDK:** Android 8.0 (API 26)
- **Compile / Target SDK:** Android 15 (API 35)
- **Supported Native ABIs:** `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64` (dead legacy JNA ABIs stripped via `ndk.abiFilters`)
- **Language & Stack:** Kotlin 2.1, Jetpack Compose (Material 3), Coroutines, Room v2, OkHttp, `kotlinx.serialization`, Lazysodium (native C `libsodium`), `androidx.biometric`, `androidx.autofill`

---

## 1. Architecture & Complete Wave 1–4 Feature Parity

eNotesMgr Android is a zero-knowledge client that reads and writes the **exact same encrypted Google Drive `appDataFolder` vault** and **exact same cryptographic wire format** as the web app at `https://ddastoor.github.io/enotesmgr/`. Notes created, edited, tagged, pinned, or protected on either client open seamlessly on the other with no conversion or migration step.

### Wave 1–4 Capability Summary

- **Wave 1 — Core Vault, Lossless Sync & Free-Flowing Editor:** Lossless 28-key `settings.json` serialization (`SettingsJsonSerializer`) preserving unknown future web/CLI fields; Room v2 offline cache with encrypted edit drafts and parallel bounded Drive sync; free-flowing rich-text editor (`HtmlCodec`, `RichTextModel`); and core Beyond-Bitwarden hardware security shields.
- **Wave 2 — Smart Notes, Media/PDF, Audits & Vault Tools:** Smart note action parser (`SmartNoteParser`) with 1-tap copy, char-grid password peek, and 1-tap password rotation; camera/photo capture & encrypted media attachments (`MediaCaptureHelper`); zero-disk in-RAM PDF viewer (`InRamPdfHelper`, `PdfViewerSheet`) and ID Card viewer (`IdCardViewerDialog`); line diff (`LineDiff`); HIBP k-anonymity Breach Audit (`BreachAudit`) & Duplicate Audit (`DuplicateAudit`); Expiry Radar (`ExpiryRadar`); Scratchpad; Custom Templates (`NoteTemplates`); and self-contained encrypted HTML Dead Drop export (`DeadDropBuilder`).
- **Wave 3 — Multi-Vault, Offline Outbox, Backups, Lockout/Duress & PC-Only Admin Enforcement:** Multi-vault workspace management; offline write outbox with deterministic conflict reconciliation (`LocalVaultDatabase` v2 + `LocalVaultRepository`); full encrypted vault backup/restore (`VaultBackupCodec`) & CSV importer (`CsvImporter`); brute-force progressive lockout & duress wipe (`LockoutManager`); smart unlabeled/interactive login converter (`LoginParser`, `LoginConverterDialogs`); and **PC-Only Trusted Devices Admin Console enforcement** (`DeviceConsolePolicy`: Android honors revocation/trust policies while keeping administrative device management strictly PC/Web-only).
- **Wave 4 — Native Android OS Integrations:** System-wide Android `AutofillService` (`ENotesMgrAutofillService`, `AutofillStructureParser`, `AutofillCandidateMatcher`, `AutofillAuthActivity`, `AutofillSessionBridge`) with Android 11+ Inline Keyboard Suggestion Chips (`androidx.autofill`); Android Share Target (`ACTION_SEND` for plain text, images, and PDFs; `ACTION_SEND_MULTIPLE` for images via `ShareIntentParser`); and Launcher App Shortcuts (`res/xml/shortcuts.xml`: New Note, Search, Scratchpad, Lock Now).

### Layered Module Structure (`android/app/src/main/java/com/ddastoor/enotesmgr/`)

| Package | Responsibility |
| --- | --- |
| `autofill/` | Native Android `ENotesMgrAutofillService`, `AutofillStructureParser`, `AutofillCandidateMatcher`, `AutofillAuthActivity`, and `AutofillSessionBridge` (including Android 11+ Inline Keyboard Chips). |
| `core/crypto/` | `SodiumCryptoEngine` (native C `libsodium` via Lazysodium + JNA), `PasswordRules`, and `SensitiveNote` per-note secondary encryption helpers. |
| `core/richtext/` | `HtmlCodec` and `RichTextModel` preserving rich-text interoperability with the web editor. |
| `core/smart/`, `core/login/` | `SmartNoteParser` (1-tap actions, char-grid peek, 1-tap rotate) and `LoginParser` (smart unlabeled/interactive login converter). |
| `core/media/`, `core/pdf/` | `MediaCaptureHelper` (camera/photo capture) and `InRamPdfHelper` (in-memory PDF rendering without cleartext disk spills). |
| `core/audit/`, `core/expiry/`, `core/diff/` | `BreachAudit` (HIBP k-anonymity), `DuplicateAudit`, `ExpiryRadar`, and `LineDiff`. |
| `core/totp/`, `core/pwgen/`, `core/templates/` | `TotpEngine` (RFC 6238), `QrGenerator`, Diceware/character `PasswordGenerator`, and built-in/custom `NoteTemplates`. |
| `core/backup/`, `core/deaddrop/`, `core/export/` | `VaultBackupCodec`, `CsvImporter`, `DeadDropBuilder` (encrypted standalone HTML share), and `NoteExport`. |
| `core/lockout/`, `core/device/`, `core/share/` | `LockoutManager` (progressive brute-force lockout & duress wipe), `DeviceConsolePolicy` (PC-Only Trusted Devices Admin Console enforcement), and `ShareIntentParser`. |
| `data/auth/` | `GoogleDriveAuthManager` using Google Play Services Identity `AuthorizationClient` for `drive.appdata`; OAuth tokens remain strictly in memory and are never persisted to disk. |
| `data/drive/`, `data/network/` | `DriveApiClient` (Drive REST API v3 over OkHttp `MODERN_TLS` with `.cache(null)`), single-flight HTTP 401 refresh, parallel bounded sync, look-twice folder discovery, and `NetworkMonitor`. |
| `data/local/` | `LocalVaultDatabase` (Room v2 with `MIGRATION_1_2`, offline drafts, outbox, and lockout tables) and `LocalVaultRepository`, wrapped at rest via Android Keystore (`aksv1:` AES-256-GCM envelope). |
| `data/model/` | `VaultModels`, `SettingsJsonSerializer`, and `VaultJson` enforcing lossless 28-key canonical JSON parity (`settings.json`, `config.json`, Drive `appProperties`). |
| `security/` | `AndroidKeystoreManager`, `BiometricAuthHelper`, `SecureClipboardManager`, `SessionSecurityController`, `ScreenProtectionMonitor`, and `IntegrityChecker`. |
| `ui/`, `viewmodel/` | Material 3 Jetpack Compose screens (`MainScreen`, `SmartNoteSheets`, `SettingsScreen`, `AuthScreens`, `SearchDialog`, `ToolsScreens`, Wave 2–4 dialogs, `PdfViewerSheet`, `IdCardViewerDialog`) and `VaultViewModel`. |

### Google Drive `appDataFolder` Vault Layout

Both web and Android store vault files inside the hidden per-app `appDataFolder` scope (`https://www.googleapis.com/auth/drive.appdata`):

```text
appDataFolder/
└── eNotes Manager/
    ├── Config/
    │   ├── config.json          # Encrypted vault file-password configuration
    │   └── settings.json        # Encrypted preferences (28-key lossless schema: timeouts, theme, pinned_ids, note_tags, totp, trusted devices, etc.)
    ├── Entries/
    │   └── <note-files>         # Individually encrypted note payloads + Drive appProperties metadata
    └── Recovery/
        ├── <recovery-files>     # Encrypted recovery entries
        └── one-or-no-recovery-files-left-dont-ask-marker-file
```

- **Drive `appProperties` parity:** Entries carry the exact same custom properties as `www/js/lib/meta.js` (`DateTimeCreated`, `DateTimeModified`, `CreationMethod="app"`, `FileType`).
- **Lossless 28-key JSON parity:** `SettingsJsonSerializer` and `VaultJson` preserve unknown future keys round-trip, omit unset optional/null fields, and serialize `settings.json` identically to the web and CLI clients.

### Cryptographic Wire Format (Byte-for-Byte Parity with `www/js/crypto/crypto.wasm`)

Every encrypted payload matches the web WASM format byte for byte:

```text
Base64( salt[16] || nonce[24] || crypto_secretbox_easy(utf8_plaintext, nonce, key) )
```

| Parameter | Specification |
| --- | --- |
| **KDF** | Argon2id v1.3 (`PWHASH_ALG_ARGON2ID13`) |
| **Argon2id Cost** | `opslimit = 2`, `memlimit = 64 MiB` (`67,108,864` bytes) |
| **Salt / Nonce / Key / MAC** | `16` bytes salt, `24` bytes nonce, `32` bytes derived key, `16` bytes Poly1305 MAC (`56`-byte header/MAC overhead) |
| **Cipher** | XSalsa20-Poly1305 (`crypto_secretbox_easy` / `crypto_secretbox_open_easy`) |
| **Write Verification** | `encryptVerified()` performs a mandatory decrypt round-trip and plaintext equality check before persisting or uploading |

---

## 2. Beyond-Bitwarden Android-Native Security Hardening

| Security Control | Implementation & Guarantees |
| --- | --- |
| **Screenshot, Recents & Screen-Recording Protection** | Sets `WindowManager.LayoutParams.FLAG_SECURE` to block screenshots, screen recording, casting to non-secure displays, and Recents app-switcher thumbnails, paired with a Privacy Curtain overlay (`SessionSecurityController`) and Android 14+ `DETECT_SCREEN_RECORDING` runtime monitoring (`ScreenProtectionMonitor`). *(Note: `ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS` temporarily remains `false` during active phone testing so testers can capture screenshots — while live screen-recording/cast protection and all other Beyond-Bitwarden shields remain active — until explicitly flipped back to `true` before merging to `main`.)* |
| **StrongBox / Android Keystore AES-256-GCM + Class-3 Biometrics** | `AndroidKeystoreManager` generates hardware-backed 256-bit AES-GCM keys (12-byte randomized IV, 128-bit auth tag), preferring StrongBox Secure Element on Android 9+ with automatic TEE fallback (`enotesmgr_device_wrap_v1` for local blob wrapping and `enotesmgr_biometric_v1` for biometric unlock). `BiometricAuthHelper` enforces Class-3 `BIOMETRIC_STRONG` bound to `BiometricPrompt.CryptoObject` with per-use authentication (`timeout = 0` on API 30+, `-1` on API 26–29), explicit user confirmation (`setConfirmationRequired(true)`), and `setInvalidatedByBiometricEnrollment(true)`. |
| **Sensitive Clipboard (`EXTRA_IS_SENSITIVE`) + 30s Auto-Wipe** | `SecureClipboardManager` marks copied secrets with `ClipDescription.EXTRA_IS_SENSITIVE` (Android 13+ / compat key on older versions) so OS clipboard previews hide plaintext, runs a wall-clock (`SystemClock.elapsedRealtime()`) 30-second auto-wipe, and wipes active secrets immediately when the vault locks (`clearOnLock()`). |
| **Incognito Keyboard (`IME_FLAG_NO_PERSONALIZED_LEARNING`)** | Sensitive inputs (master password, note passwords, secret fields) set `EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING` so IMEs never learn typed secrets or sync keystroke telemetry. |
| **Anti-Tapjacking (`filterTouchesWhenObscured` + `HIDE_OVERLAY_WINDOWS`)** | Views drop obscured touch input (`filterTouchesWhenObscured = true`), and Android 12+ activities enable `Window.setHideOverlayWindows(true)` to block non-system overlays over sensitive screens. |
| **Brute-Force Lockout, Duress Wipe & PC-Only Admin Console** | `LockoutManager` enforces progressive backoff and optional duress wipe; `DeviceConsolePolicy` enforces trusted-device revocation policies on mobile while restricting administrative device console controls strictly to PC/Web sessions. |
| **Zero-Disk PDF & Media Handling + Backup Exclusion** | `InRamPdfHelper` renders encrypted PDFs in memory without cleartext storage spills. `AndroidManifest.xml` enforces `android:allowBackup="false"` with `res/xml/data_extraction_rules.xml` and `res/xml/backup_rules.xml` excluding all domains from cloud backup and device transfer. |
| **TLS-Only Network Security Config (Blocks User MITM CAs)** | `android:usesCleartextTraffic="false"` and `res/xml/network_security_config.xml` (`cleartextTrafficPermitted="false"`, trusting only `<certificates src="system" />`) reject cleartext HTTP and user-installed MITM proxy certificates. `DriveApiClient` enforces OkHttp `ConnectionSpec.MODERN_TLS`, disables disk caching (`.cache(null)`), and keeps OAuth access tokens strictly in volatile memory. |
| **Runtime Integrity Checker (Root / Frida / Xposed / Debugger)** | `IntegrityChecker` inspects `Build.TAGS` (`test-keys`), `su` / Magisk / KernelSU / Superuser paths, `Debug.isDebuggerConnected()` / `waitingForDebugger()`, and `/proc/self/maps` for `frida`, `xposed`, `lsposed`, and `substrate` artifacts. |
| **Off-UI-Thread Native C `libsodium` + Buffer Zeroization** | All Argon2id (64 MiB) and XSalsa20-Poly1305 operations execute off the UI thread via native C `libsodium` (`lazysodium-android` + JNA). `SodiumCryptoEngine` zeroes temporary `CharArray` passwords, UTF-8 password bytes, derived 32-byte keys, and plaintext buffers inside `finally` blocks. |
| **R8 Release Hardening, ABI Trimming & v2+v3 Signing** | Release builds enable full R8 minification (`isMinifyEnabled = true`), resource shrinking (`isShrinkResources = true`), ABI filtering (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`), hardened keep rules in `app/proguard-rules.pro` (JNA, Lazysodium, `kotlinx.serialization` + `KSerializer`, Room v2, `FileProvider`, `AutofillService`, Play Services Auth), `android.util.Log.v/d/i` stripping, and explicit APK Signature Scheme v2 + v3 signing. |
| **Doze-Safe Wall-Clock Session Auto-Lock** | `SessionSecurityController` tracks inactivity (`60–3600s`, default `300s`), background lock delay, and sensitive-note auto-re-lock (default `30s`) against monotonic `SystemClock.elapsedRealtime()` timestamps so device sleep/Doze never extends sessions past expiry. |

---

## 3. One-Time Permanent Signing Keystore & GCP Project `404699677771` Setup (3 Steps)

### Why the Android OAuth Client ID MUST Be in Project `404699677771`

Google Drive isolates each application's hidden `appDataFolder` **strictly by Google Cloud Project**:

- The eNotesMgr web app (`https://ddastoor.github.io/enotesmgr/`) authenticates with Web OAuth Client ID `404699677771-aljb7q3d6789dh535g5r7piu3b2fdabf.apps.googleusercontent.com` inside **Google Cloud Project `404699677771`**.
- Registering your Android OAuth Client ID inside any other project creates a **separate, empty `appDataFolder`** that cannot see your existing web vault.
- Google Play Services Identity (`AuthorizationClient`) matches Android apps automatically by `(packageName = "com.ddastoor.enotesmgr", signingCertificateSHA1)` — no Android Client ID is hardcoded in Kotlin source code.

> **Security Warning:** **NEVER** commit `.keystore`, `.jks`, or signing passwords to Git or paste them in issues/logs. `.gitignore` already excludes `*.keystore` and `*.jks`. Keep your permanent keystore outside the repository and back it up in an encrypted vault — losing it prevents in-place APK upgrades and changes your OAuth `SHA-1`.

### Step 1: Generate a Permanent PKCS12 Release Keystore & Base64-Encode It

Run once on your trusted local machine (outside the git repository):

```bash
mkdir -p ~/secrets
keytool -genkeypair -v \
  -keystore ~/secrets/enotesmgr-release.keystore \
  -storetype PKCS12 \
  -keyalg RSA \
  -keysize 4096 \
  -validity 10000 \
  -alias enotesmgr-release
```

Encode the keystore file to a single-line base64 string for GitHub Actions:

```bash
# Linux
base64 -w 0 ~/secrets/enotesmgr-release.keystore

# macOS
base64 -i ~/secrets/enotesmgr-release.keystore | tr -d '\n'
```

### Step 2: Add the 4 GitHub Repository Secrets

In GitHub, open **Settings -> Secrets and variables -> Actions -> New repository secret** and add:

| GitHub Secret | Value |
| --- | --- |
| `ENOTESMGR_KEYSTORE_B64` | Single-line base64 output of `enotesmgr-release.keystore` from Step 1 |
| `ENOTESMGR_KEYSTORE_PASSWORD` | Keystore password chosen in Step 1 |
| `ENOTESMGR_KEY_ALIAS` | Key alias (e.g. `enotesmgr-release`) |
| `ENOTESMGR_KEY_PASSWORD` | Key password (same as store password for PKCS12) |

### Step 3: Copy the CI-Printed `SHA-1` Fingerprint & Register in GCP Project `404699677771`

1. Trigger (or inspect the latest run of) the **Android APK Build & Verify** workflow (`.github/workflows/android-apk.yml`).
2. Open the workflow run's **Summary** tab (or the rolling **`android-latest`** GitHub Release notes) — the `apksigner verify --verbose --print-certs` step prints copy-paste-ready uppercase colon-formatted `SHA-1` and `SHA-256` fingerprints for the signed Release APK (`eNotesMgr-release.apk`). When all 4 signing secrets are configured, CI retires Debug APK assembly/uploads so only the signed Release APK is distributed; on unsigned fallback runs, the Debug APK `SHA-1` is printed instead.
   - You can also inspect locally with `apksigner verify --verbose --print-certs app-release.apk` or `keytool -list -v -keystore ~/secrets/enotesmgr-release.keystore -alias enotesmgr-release`.
3. Open [Google Cloud Console](https://console.cloud.google.com/) and switch to **Project `404699677771`**.
4. Confirm **Google Drive API** is enabled under **APIs & Services -> Enabled APIs & services**.
5. Go to **APIs & Services -> Credentials -> + Create Credentials -> OAuth client ID**:
   - **Application type:** `Android`
   - **Name:** `eNotesMgr Android (Release)` (and optionally a second entry `eNotesMgr Android (Debug)` using the Debug `SHA-1`)
   - **Package name:** `com.ddastoor.enotesmgr`
   - **SHA-1 certificate fingerprint:** paste the exact `SHA-1` printed by CI (e.g. `AA:BB:CC:...`)
6. Under **APIs & Services -> OAuth consent screen** (or **Google Auth Platform -> Audience**) in project `404699677771`, confirm the `https://www.googleapis.com/auth/drive.appdata` scope is listed and — if publishing status is `Testing` — add your Google account email(s) under **Test users**.

> **Troubleshooting `DEVELOPER_ERROR` (status code `10`):** Allow a few minutes for Play Services propagation, then verify the installed APK's `SHA-1` (via `apksigner verify --print-certs`) and package name `com.ddastoor.enotesmgr` match the Android OAuth Client ID registered in project `404699677771`.

---

## 4. Local Build, Test, Lint, Signing & Sideload

### Prerequisites

- **JDK 17 or JDK 21** (CI uses Eclipse Temurin JDK 21)
- **Android SDK** with **Android 15 (API 35)** platform & build-tools (`ANDROID_HOME` configured, or open `android/` in Android Studio)
- **ADB** (`platform-tools`) for sideloading onto a physical device or emulator

Run Gradle commands from `android/`:

```bash
cd android

# Full verification: JVM unit tests + Android Lint + Debug APK + R8 Release APK
./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease --stacktrace
```

- **Unit test report:** `android/app/build/reports/tests/testDebugUnitTest/index.html`
- **Android Lint report:** `android/app/build/reports/lint-results-debug.html`
- **Debug APK:** `android/app/build/outputs/apk/debug/app-debug.apk`
- **Release APK (unsigned):** `android/app/build/outputs/apk/release/app-release-unsigned.apk`
- **Release APK (signed):** `android/app/build/outputs/apk/release/app-release.apk`
- **R8 mapping file:** `android/app/build/outputs/mapping/release/mapping.txt`

### Local Signed Release Build (Interactive Shell — No History Leaks)

`android/app/build.gradle.kts` enables v2+v3 signing when all four signing environment variables are set, fails fast with a `GradleException` if `ENOTESMGR_KEYSTORE_PATH` is set to a missing file or any of the remaining 3 signing variables is omitted, and optionally accepts `ENOTESMGR_VERSION_CODE` (integer `>= 1`, fallback `1`) and `ENOTESMGR_VERSION_NAME` (non-empty string, fallback `"1.0.0"`):

```bash
export ENOTESMGR_KEYSTORE_PATH="$HOME/secrets/enotesmgr-release.keystore"
export ENOTESMGR_KEY_ALIAS="enotesmgr-release"
read -r -s -p "Keystore password: " ENOTESMGR_KEYSTORE_PASSWORD && echo
export ENOTESMGR_KEYSTORE_PASSWORD
export ENOTESMGR_KEY_PASSWORD="$ENOTESMGR_KEYSTORE_PASSWORD"
# Optional monotonic version overrides (CI sets 100 + run_number / 1.0.<run_number>):
# export ENOTESMGR_VERSION_CODE="101"
# export ENOTESMGR_VERSION_NAME="1.0.1"

cd android
./gradlew assembleRelease --stacktrace
```

Verify the signature and print fingerprints with `apksigner`:

```bash
APKSIGNER="$(ls -d "$ANDROID_HOME"/build-tools/*/apksigner | sort -V | tail -n1)"
"$APKSIGNER" verify --verbose --print-certs android/app/build/outputs/apk/release/app-release.apk
```

### Sideload via ADB

```bash
adb devices

# Sideload signed release APK (recommended)
adb install -r android/app/build/outputs/apk/release/app-release.apk

# Or sideload debug APK
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

> **Switching between Debug and Release APKs:** Debug and release builds share package name `com.ddastoor.enotesmgr` with different certificates. If `adb install` reports `INSTALL_FAILED_UPDATE_INCOMPATIBLE`, uninstall first (`adb uninstall com.ddastoor.enotesmgr`) and install again.

---

## 5. Continuous Integration & Automated Rolling GitHub Release (`android-latest`)

The workflow [`.github/workflows/android-apk.yml`](../.github/workflows/android-apk.yml) (`permissions: contents: write`) runs automatically on `push` and `pull_request` to `main` and `feature/phase3-potentials` (when `android/**` or `.github/workflows/android-apk.yml` changes) as well as manual `workflow_dispatch`:

1. Sets up **JDK 21 (Eclipse Temurin)** and Gradle caching via `gradle/actions/setup-gradle@v4`.
2. Computes monotonic CI release versioning (`ENOTESMGR_VERSION_CODE = 100 + github.run_number`, `ENOTESMGR_VERSION_NAME = 1.0.<run_number>`) so every signed Release APK upgrades in-place seamlessly without uninstalling.
3. Decodes the permanent PKCS12 keystore (`ENOTESMGR_KEYSTORE_B64`) into `$RUNNER_TEMP/enotesmgr-release.keystore` (`chmod 600`) when all 4 signing secrets are configured and validates the keystore/alias via `keytool -list -storepass:env` with zero password exposure. If secrets are not yet configured (e.g. fork PRs), writes the 3-step signing guide to `$GITHUB_STEP_SUMMARY` and continues cleanly in unsigned fallback mode.
4. Builds and verifies:
   - **When signed:** runs `./gradlew testDebugUnitTest lintDebug assembleRelease --stacktrace` (retiring `assembleDebug` so there is zero Debug vs. Release APK confusion while still executing all JVM/Robolectric tests and Android Lint), verifies v2 + v3 signatures via `apksigner verify --verbose --print-certs`, publishes `eNotesMgr-release.apk` + `eNotesMgr-release.apk.sha256`, and prints copy-paste-ready `SHA-1` & `SHA-256` fingerprints for GCP Project `404699677771` into logs and `$GITHUB_STEP_SUMMARY`.
   - **When unsigned (fallback):** runs `./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease --stacktrace`, verifies `app-debug.apk`, and confirms `app-release-unsigned.apk` is present.
5. Uploads downloadable workflow artifacts:
   - **Always:** `android-test-and-lint-reports`
   - **When signed:** `eNotesMgr-release-signed-apk` (`eNotesMgr-release.apk` + `eNotesMgr-release.apk.sha256`) and `eNotesMgr-release-r8-mapping`
   - **When unsigned:** `eNotesMgr-debug-apk` and `eNotesMgr-release-unsigned-apk`
6. **Publishes / updates the rolling `android-latest` GitHub Release** (on `push` and `workflow_dispatch` when signed) with `eNotesMgr-release.apk`, `eNotesMgr-release.apk.sha256`, and full version/fingerprint/checksum release notes at the permanent direct download URL:
   - **Signed Release APK:** [`https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk`](https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk)
   - **SHA-256 Checksum:** [`https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk.sha256`](https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk.sha256)
   - *(Uninstall any earlier Debug APK once before installing the signed Release APK; all subsequent signed Releases upgrade in-place automatically.)*
7. Runs an `if: always()` cleanup step removing `$RUNNER_TEMP/enotesmgr-release.keystore`.
