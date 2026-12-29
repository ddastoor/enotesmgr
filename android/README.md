# eNotesMgr Android (`com.ddastoor.enotesmgr`)

Native Kotlin + Jetpack Compose Android client for **eNotesMgr**, engineered with 100% vault compatibility with the eNotesMgr web app ([https://ddastoor.github.io/enotesmgr/](https://ddastoor.github.io/enotesmgr/)) and Android-native hardware-backed security hardening.

- **Application ID / Package Name:** `com.ddastoor.enotesmgr`
- **Minimum SDK:** Android 8.0 (API 26)
- **Compile / Target SDK:** Android 15 (API 35)
- **Language & UI:** Kotlin 2.1, Jetpack Compose (Material 3), Coroutines, Room, OkHttp, Lazysodium (native C `libsodium`)

---

## 1. Architecture & 100% Vault Compatibility

eNotesMgr Android is a zero-knowledge client that reads and writes the **exact same encrypted Google Drive `appDataFolder` vault** and **exact same cryptographic wire format** as the web app at `https://ddastoor.github.io/enotesmgr/`. Notes created, edited, tagged, pinned, or protected on either client open seamlessly on the other with no conversion or migration step.

### Layered Module Structure (`android/app/src/main/java/com/ddastoor/enotesmgr/`)

| Package | Responsibility |
| --- | --- |
| `core/crypto/` | `SodiumCryptoEngine` (native C `libsodium` via Lazysodium + JNA), `PasswordRules`, and `SensitiveNote` per-note secondary encryption helpers. |
| `core/richtext/` | `HtmlCodec` and `RichTextModel` preserving rich-text interoperability with the web editor. |
| `core/totp/` | `TotpEngine` (RFC 6238 TOTP) and `QrGenerator` matching web `settings.json` TOTP configuration. |
| `core/pwgen/`, `core/templates/`, `core/export/` | Diceware / character password generator, note templates, and encrypted/plain note export helpers. |
| `data/auth/` | `GoogleDriveAuthManager` using Google Play Services Identity `AuthorizationClient` for `drive.appdata`; OAuth tokens remain strictly in memory and are never persisted to disk. |
| `data/drive/` | `DriveApiClient` (Drive REST API v3 over OkHttp `MODERN_TLS` with `.cache(null)`), single-flight HTTP 401 refresh, look-twice folder discovery & duplicate-folder disambiguation, and session-scoped `upsertIdCache`. |
| `data/local/` | `LocalVaultDatabase` (Room) and `LocalVaultRepository` for offline encrypted vault caching and device settings, wrapped at rest via Android Keystore (`aksv1:` AES-256-GCM envelope). |
| `data/model/` | `VaultModels` and `VaultJson` enforcing canonical JSON parity (`settings.json`, `config.json`, Drive `appProperties`). |
| `security/` | `AndroidKeystoreManager`, `BiometricAuthHelper`, `SecureClipboardManager`, `SessionSecurityController`, and `IntegrityChecker`. |

### Google Drive `appDataFolder` Vault Layout

Both web and Android store vault files inside the hidden per-app `appDataFolder` scope (`https://www.googleapis.com/auth/drive.appdata`):

```text
appDataFolder/
└── eNotes Manager/
    ├── Config/
    │   ├── config.json          # Encrypted vault file-password configuration
    │   └── settings.json        # Encrypted preferences (timeouts, theme, pinned_ids, note_tags, totp)
    ├── Entries/
    │   └── <note-files>         # Individually encrypted note payloads + Drive appProperties metadata
    └── Recovery/
        ├── <recovery-files>     # Encrypted recovery entries
        └── one-or-no-recovery-files-left-dont-ask-marker-file
```

- **Drive `appProperties` parity:** Entries carry the exact same custom properties as `www/js/lib/meta.js` (`DateTimeCreated`, `DateTimeModified`, `CreationMethod="app"`, `FileType`).
- **Canonical JSON parity:** `VaultJson` ignores unknown future keys safely, omits unset optional/null fields, and serializes `settings.json` identically to the web and CLI clients.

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

## 2. Android-Native Security Hardening

| Security Control | Implementation & Guarantees |
| --- | --- |
| **Screenshot & Recents Protection (`FLAG_SECURE`)** | Sets `WindowManager.LayoutParams.FLAG_SECURE` to block screenshots, screen recording, casting to non-secure displays, and Recents app-switcher thumbnails, paired with a Privacy Curtain overlay triggered by `SessionSecurityController` when backgrounded. |
| **StrongBox / Android Keystore AES-256-GCM + Class-3 Biometrics** | `AndroidKeystoreManager` generates hardware-backed 256-bit AES-GCM keys (12-byte randomized IV, 128-bit auth tag), preferring StrongBox Secure Element on Android 9+ with automatic TEE fallback (`enotesmgr_device_wrap_v1` for local blob wrapping and `enotesmgr_biometric_v1` for biometric unlock). `BiometricAuthHelper` strictly enforces Class-3 `BIOMETRIC_STRONG` bound to `BiometricPrompt.CryptoObject` with per-use authentication (`timeout = 0` on API 30+, `-1` on API 26–29), explicit user confirmation (`setConfirmationRequired(true)`), and `setInvalidatedByBiometricEnrollment(true)` so newly enrolled biometrics permanently invalidate the key (`BiometricKeyInvalidatedException`). |
| **Sensitive Clipboard (`EXTRA_IS_SENSITIVE`) + 30s Auto-Wipe** | `SecureClipboardManager` marks copied secrets with `ClipDescription.EXTRA_IS_SENSITIVE` (Android 13+ / compat key on older versions) so OS clipboard previews hide the plaintext, runs a wall-clock (`SystemClock.elapsedRealtime()`) 30-second countdown auto-wipe (`clearPrimaryClip()`), and immediately wipes active secrets when the vault locks (`clearOnLock()`). |
| **Incognito Keyboard (`IME_FLAG_NO_PERSONALIZED_LEARNING`)** | Sensitive inputs (master password, note passwords, secret fields) set `EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING` to instruct IMEs not to learn typed secrets, build predictive dictionaries, or sync keystroke telemetry. |
| **Anti-Tapjacking (`filterTouchesWhenObscured` + `setHideOverlayWindows`)** | Views drop touch input whenever obscured by another window (`filterTouchesWhenObscured = true`), and Android 12+ activities enable `Window.setHideOverlayWindows(true)` to block non-system overlays from drawing over sensitive screens. |
| **Backup & Device-Transfer Exclusion** | `AndroidManifest.xml` enforces `android:allowBackup="false"` along with `res/xml/data_extraction_rules.xml` (Android 12+) and `res/xml/backup_rules.xml` (Android 11 and below), excluding `root`, `file`, `database`, `sharedpref`, and `external` domains from both Google cloud backup and device-to-device transfer. |
| **TLS-Only Network Security Config (Blocks User MITM CAs)** | `android:usesCleartextTraffic="false"` and `res/xml/network_security_config.xml` (`cleartextTrafficPermitted="false"`, trusting only `<certificates src="system" />`) reject cleartext HTTP and user-installed MITM proxy certificates. `DriveApiClient` additionally enforces OkHttp `ConnectionSpec.MODERN_TLS`, disables HTTP disk caching (`.cache(null)`), and keeps OAuth access tokens strictly in volatile memory. |
| **Runtime Integrity Checker (Root / Frida / Xposed / Debugger)** | `IntegrityChecker` inspects `Build.TAGS` (`test-keys`), common `su` / Magisk / KernelSU / Superuser paths, `Debug.isDebuggerConnected()` / `waitingForDebugger()`, and `/proc/self/maps` for `frida`, `xposed`, `lsposed`, and `substrate` instrumentation artifacts. |
| **Off-UI-Thread Native C `libsodium` + Buffer Zeroization** | All Argon2id (64 MiB) and XSalsa20-Poly1305 operations execute off the UI thread via native C `libsodium` (`lazysodium-android` + JNA). `SodiumCryptoEngine` explicitly zeroes temporary `CharArray` passwords, UTF-8 password bytes, derived 32-byte keys, and plaintext buffers inside `finally` blocks. |
| **R8 Release Hardening** | Release builds enable full R8 minification (`isMinifyEnabled = true`), resource shrinking (`isShrinkResources = true`), scoped keep rules in `app/proguard-rules.pro` (JNA, Lazysodium, `kotlinx.serialization`, Room, Play Services Auth), and `-assumenosideeffects` stripping of `android.util.Log.v/d/i` calls. |
| **Doze-Safe Wall-Clock Session Auto-Lock** | `SessionSecurityController` tracks inactivity (`60–3600s`, default `300s`), background lock delay, and sensitive-note auto-re-lock (default `30s`) against monotonic `SystemClock.elapsedRealtime()` timestamps so device sleep/Doze never extends sessions past expiry. |

---

## 3. Google Cloud Console Setup (Project `404699677771`)

### Why the Android OAuth Client ID MUST Be in Project `404699677771`

Google Drive isolates each application's hidden `appDataFolder` **strictly by Google Cloud Project**.

- The eNotesMgr web app (`https://ddastoor.github.io/enotesmgr/`) authenticates with Web OAuth Client ID `404699677771-aljb7q3d6789dh535g5r7piu3b2fdabf.apps.googleusercontent.com`, which belongs to **Google Cloud Project `404699677771`**.
- If you register the Android OAuth Client ID inside any other Google Cloud project, Android will be assigned a **separate, empty `appDataFolder`** and will not see your existing web vault (and notes saved on Android will not appear on the web).
- Registering the Android OAuth Client ID inside **project `404699677771`** links `com.ddastoor.enotesmgr` + your signing certificate SHA-1 to the exact same `appDataFolder` vault as the web app.
- Google Play Services Identity (`AuthorizationClient`) matches Android apps automatically using `(packageName, signingCertificateSHA1)` — you do **not** need to hardcode an Android Client ID into the Kotlin source code.

### Step 1: Extract Your Signing Certificate SHA-1 Fingerprints

You will typically register **two** Android OAuth Client IDs inside project `404699677771` (both using package name `com.ddastoor.enotesmgr`): one for your **debug** keystore and one for your **release** keystore.

#### Debug SHA-1 (`~/.android/debug.keystore`)

> **Tip:** If `~/.android/debug.keystore` does not exist yet on your workstation, run `./gradlew assembleDebug` once inside `android/` to have the Android Gradle Plugin generate it automatically.

```bash
keytool -list -v \
  -keystore ~/.android/debug.keystore \
  -alias androiddebugkey \
  -storepass android \
  -keypass android
```

#### Release SHA-1 (your release keystore)

```bash
keytool -list -v \
  -keystore /path/to/enotesmgr-release.keystore \
  -alias enotesmgr-release
```

From the output of each command, copy the `SHA1:` fingerprint (20 colon-separated hex pairs, e.g. `AA:BB:CC:DD:...`).

> You can also inspect all active build variant fingerprints with `./gradlew signingReport` from the `android/` directory.

### Step 2: Create the Android OAuth Client ID in Project `404699677771`

1. Open [Google Cloud Console](https://console.cloud.google.com/) and switch the active project to **`404699677771`** (the same project hosting the web Client ID `404699677771-aljb7q3d6789dh535g5r7piu3b2fdabf.apps.googleusercontent.com`).
2. Confirm **Google Drive API** is enabled under **APIs & Services -> Enabled APIs & services**.
3. Go to **APIs & Services -> Credentials**.
4. Click **+ Create Credentials -> OAuth client ID**.
5. For **Application type**, select **Android**.
6. Fill in the fields:
   - **Name:** `eNotesMgr Android (Debug)` (or `eNotesMgr Android (Release)`)
   - **Package name:** `com.ddastoor.enotesmgr`
   - **SHA-1 certificate fingerprint:** paste the `SHA1` value from Step 1
7. Click **Create**.
8. Repeat steps 4–7 for your release keystore SHA-1 so both debug and signed release builds can access your shared vault.

> **Note:** Allow a few minutes after creating or updating an Android OAuth Client ID for Google Play Services to propagate the registration. If sign-in fails with `DEVELOPER_ERROR` (status code `10`), double-check that the exact APK signing certificate SHA-1 and package name `com.ddastoor.enotesmgr` are registered in project `404699677771`.

### Step 3: OAuth Consent Screen & Test Users

1. Open **APIs & Services -> OAuth consent screen** (or **Google Auth Platform -> Audience** in the updated Cloud Console navigation) inside project `404699677771`.
2. Confirm the `https://www.googleapis.com/auth/drive.appdata` scope is configured.
3. **If the publishing status is still `Testing`:** under **Test users**, add every Google account email address that will sign in to the Android app. Accounts not listed as Test Users will be rejected with `Error 403: access_denied` until added or until the app is published to **In production**.

---

## 4. Build, Test, Lint & Sideload

### Prerequisites

- **JDK 17 or JDK 21** (CI uses Eclipse Temurin JDK 21; Android Studio's bundled JetBrains Runtime works out of the box)
- **Android SDK** with **Android 15 (API 35)** platform & build-tools (`ANDROID_HOME` configured, or open `android/` in Android Studio)
- **ADB** (`platform-tools`) for installing APKs onto a physical device or emulator

All Gradle commands below are run from the `android/` directory:

```bash
cd android
```

### Run JVM Unit Tests

Runs crypto byte-parity tests (`CryptoInteropTest`), Drive sync & offline cache tests (`DriveAndVaultSyncTest`), security layer tests (`SecurityLayerTest`), TOTP/QR tests (`TotpAndQrTest`), password generator/recovery tests, and rich-text/export tests:

```bash
./gradlew testDebugUnitTest
```

HTML test report: `android/app/build/reports/tests/testDebugUnitTest/index.html`

### Run Android Lint

```bash
./gradlew lintDebug
```

HTML lint report: `android/app/build/reports/lint-results-debug.html`

### Build Debug & Release APKs

```bash
# Debug APK (signed with ~/.android/debug.keystore)
./gradlew assembleDebug
# Output: app/build/outputs/apk/debug/app-debug.apk

# Release APK (R8 minified & resource-shrunk)
./gradlew assembleRelease
# Output (when signing env vars are set):   app/build/outputs/apk/release/app-release.apk
# Output (when signing env vars are unset): app/build/outputs/apk/release/app-release-unsigned.apk
```

### Sideload onto an Android Device via ADB

1. Enable **Developer options** and **USB debugging** on your Android device and connect via USB (or start an Android emulator with Google Play Services).
2. Verify the device is visible:
   ```bash
   adb devices
   ```
3. Install the debug or signed release APK:
   ```bash
   # Sideload debug build
   adb install -r app/build/outputs/apk/debug/app-debug.apk

   # Or sideload signed release build
   adb install -r app/build/outputs/apk/release/app-release.apk
   ```

> **Switching between Debug and Release APKs:** Debug and release builds share package name `com.ddastoor.enotesmgr` but use different signing certificates. If `adb install` fails with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`, uninstall the existing build first (`adb uninstall com.ddastoor.enotesmgr`) and re-run `adb install`.

---

## 5. Release Keystore Creation & Signing

> **Security Warning:** **NEVER** commit `.keystore`, `.jks`, or signing passwords to Git or share them in logs/issues. The repository `.gitignore` already excludes `*.keystore` and `*.jks` — keep your release keystore outside the repository directory and back it up securely (e.g., encrypted offline storage / password manager). Losing your keystore prevents updating existing installations in place and changes your OAuth SHA-1 fingerprint.

### Create a New Release Keystore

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

After generating the keystore:
1. Extract its SHA-1 fingerprint using the release `keytool -list -v` command in [Section 3](#step-1-extract-your-signing-certificate-sha-1-fingerprints).
2. Register that SHA-1 as an Android OAuth Client ID for `com.ddastoor.enotesmgr` inside GCP project **`404699677771`**.

### Build a Signed Release APK

`android/app/build.gradle.kts` automatically configures the `release` signing config when all four environment variables are set:

| Environment Variable | Description |
| --- | --- |
| `ENOTESMGR_KEYSTORE_PATH` | Absolute path to your `.keystore` / `.jks` file |
| `ENOTESMGR_KEYSTORE_PASSWORD` | Keystore store password |
| `ENOTESMGR_KEY_ALIAS` | Key alias inside the keystore (e.g. `enotesmgr-release`) |
| `ENOTESMGR_KEY_PASSWORD` | Password for the key alias (same as store password for PKCS12) |

Example interactive shell build (avoids storing passwords in shell history):

```bash
export ENOTESMGR_KEYSTORE_PATH="$HOME/secrets/enotesmgr-release.keystore"
export ENOTESMGR_KEY_ALIAS="enotesmgr-release"
read -r -s -p "Keystore password: " ENOTESMGR_KEYSTORE_PASSWORD && echo
export ENOTESMGR_KEYSTORE_PASSWORD
export ENOTESMGR_KEY_PASSWORD="$ENOTESMGR_KEYSTORE_PASSWORD"

cd android
./gradlew assembleRelease
```

The signed, R8-hardened APK is written to:

```text
android/app/build/outputs/apk/release/app-release.apk
```

If any of the four `ENOTESMGR_KEYSTORE_*` variables is unset or blank, `./gradlew assembleRelease` still runs full R8 optimization and produces `android/app/build/outputs/apk/release/app-release-unsigned.apk`.

---

## 6. Continuous Integration (GitHub Actions)

The workflow [`.github/workflows/android-apk.yml`](../.github/workflows/android-apk.yml) runs automatically on pushes and pull requests touching `android/**` (and on manual `workflow_dispatch`):

1. Sets up **JDK 21 (Eclipse Temurin)** and Gradle caching via `gradle/actions/setup-gradle@v4`.
2. Executes `./gradlew testDebugUnitTest` and `./gradlew lintDebug`.
3. Builds both `app-debug.apk` and `app-release-unsigned.apk` via `./gradlew assembleDebug assembleRelease`.
4. Uploads both APKs and the unit test / Android Lint reports as downloadable GitHub Actions artifacts.
