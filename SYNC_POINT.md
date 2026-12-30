# eNotesMgr — Complete Sync Point & Linux Handoff (`feature/phase3-potentials`)

> **Date:** 2026-12-30  
> **Active Branch:** `feature/phase3-potentials`  
> **Status:** 100% GREEN locally on Web (`14/14` suites, `enotesmgr-shell-v19`) and Native Android (`261/261` JVM + Real-Skia Robolectric Compose UI tests across `23` suites, `0` warnings, `0` Android Lint errors). Ready to immediately resume on Linux with the **Bulletproof Android Autofill ANR & Instagram Hardening** task below.

---

## 1. Git State & Branch Safety Map

### Active Branch & Commit Chain (`feature/phase3-potentials`)
| Commit | Scope | Summary |
|---|---|---|
| *(HEAD — next commit)* | Docs | `docs: add complete Linux handoff SYNC_POINT.md with Autofill ANR hardening blueprint` |
| `57e0205` | Native Android (`android/`) | WYSIWYG editor, inline edit images, 3-mode unlock, multi-account picker, full shoulder-surfing, image save/paste, share-to-sensitive, sync chip & 28 real-Skia Robolectric UI tests (37 files) |
| `ce6ff22` | PC Web & Mobile Web (`www/`, `tests/`) | `v19` zero raw-pipe WYSIWYG, fullscreen image save, share-to-sensitive + custom title, main-screen sync offline & multi-account parity (20 files) |
| `108edc4` | CI (`.github/workflows/android-apk.yml`) | Support Android Build Tools 36+ `apksigner` certificate digest format |
| `e59a5dc` | Native Android + CI | Wave 5 R8 hardening, 4 clean ABI filters, v2+v3 release signing CI & setup docs |

### Protected Untouched Branches (DO NOT TOUCH)
| Branch | HEAD | Protection Rule |
|---|---|---|
| `main` | `c0e5f7c` | Live GitHub Pages production vault. **NEVER** commit directly, force-push, or merge into `main` without explicit owner approval (and a full `node tests/run-all.mjs` + Android Gradle pass first). |
| `feature/trusted-offline-totp-readonly` | `092840d` | Frozen reference branch — leave untouched. |
| `feature/android-native-app` | `738ddfd` | Frozen reference branch — leave untouched. |

- **Never force-push or rewrite `feature/phase3-potentials`** — always add new commits on top so the owner can cleanly run `git pull`.

---

## 2. Standing User Instructions, Preferences & Guardrails

1. **Three-Platform Sync & Interop (`CLAUDE.md`):**
   - Every feature and bug fix MUST stay synced across **PC Web**, **Mobile Web PWA**, and **Native Android (`android/`)** with 100% 3-way Google Drive `appDataFolder` interoperability:
     - Identical cryptographic format (Argon2id + XSalsa20-Poly1305) and Drive folder layout.
     - Lossless `settings.json` read-merge-write preserving unknown keys across platforms.
     - Lossless HTML rich-text round-trip across all three platforms.
2. **Universal `/swarm` Mode & Non-Blocking Orchestrator (`~/.gemini/GEMINI.md`):**
   - Default to `/swarm` mode for every prompt; delegate substantive edits, builds, commands, research, and tests to background subagents (`Model: "inherit"`, `Workspace: "inherit"`).
   - Never terminate or abandon in-flight subagents when an immediate follow-up prompt arrives.
3. **Mandatory Extensive Real Testing & Fix-Before-Release Gate (`~/.gemini/GEMINI.md`):**
   - Every change MUST include extensive automated tests covering **happy paths + error/fault paths + proactive tricky edge cases**.
   - **Never rely on ViewModel-boolean-only tests for UI changes!** Always exercise real rendered UI geometry and behavior:
     - **Android:** Robolectric Native Skia Compose UI tests (`NarrowPhoneUiLayoutTest.kt`, `360dp × 640dp` at `1.3x` font scale — verify `lineCount`, no clipping/overflow, real clicks/menus/dialogs).
     - **Web:** Playwright Chromium rendered tests at both `360×640` mobile and `1280×800` desktop via the parallel runner `node tests/run-all.mjs`.
   - Treat every test failure, compiler warning, Android Lint warning/error, CSP violation, console/pageerror, or regression as a release blocker.
4. **Branding Guardrail (Zero Bare Brand Name):**
   - Always use **`eNotesMgr`** (or **`eNotes Manager`**). Zero bare occurrences anywhere in app code, Android, tests, or docs:
     ```bash
     rg -n -P 'e[N]otes(?!Mgr| Manager)' android/ www/ CLAUDE.md SYNC_POINT.md .github/workflows/android-apk.yml
     ```
     *(Only the pre-existing `www/enotesmgr-export-cli.js` line 2 build header from `main` is excluded; never edit `www/enotesmgr-export-cli.js` by hand.)*
5. **Locked Files (0 Bytes Diff Allowed):**
   - Do **NOT** modify the 9 `CORE_FORMAT_CODE` files or `www/js/lib/noteExport.js`:
     - `www/js/crypto/crypto.wasm`
     - `www/js/lib/meta.js`
     - `www/js/driveConfig.js` *(and OAuth `CLIENT_ID` in `www/js/lib/google.js`)*
     - `www/js/lib/fileType.js`
     - `www/js/flow.js`
     - `www/js/lib/recovery.js`
     - `www/js/lib/recoveryReminder.js`
     - `www/js/lib/resetMasterPassword.js`
     - `www/js/lib/recoveryCodes.js`
     - `www/js/lib/noteExport.js`
   - Always run `node src/export/verify.mjs` before committing/pushing.
6. **Android K2 FIR Lint & Security Architecture Rules:**
   - Keep **`< 10` local `var`s per `@Composable`** (extract `@Stable` state holder classes to stay clean under Kotlin K2 FIR / Compose compiler & Lint).
   - **Zero `rememberSaveable`** on decrypted note contents, passwords, TOTP secrets, or sensitive state.
   - **Zero `WebView`** anywhere in `android/`.
   - **Never run concurrent `./gradlew` commands** in `android/` (prevents daemon/lock contention).
   - **Preserve exact `AppContainer` backing field names** (or reflection compatibility) for the **5** `Unsafe.allocateInstance` reflection test harnesses:
     - `android/app/src/test/java/com/ddastoor/enotesmgr/AutofillServiceTest.kt`
     - `android/app/src/test/java/com/ddastoor/enotesmgr/VaultViewModelFlowTest.kt`
     - `android/app/src/test/java/com/ddastoor/enotesmgr/Wave2IntegrationTest.kt`
     - `android/app/src/test/java/com/ddastoor/enotesmgr/Wave3IntegrationTest.kt`
     - `android/app/src/test/java/com/ddastoor/enotesmgr/AndroidParityFeaturesTest.kt`
7. **PC-Only Trusted Devices Admin Console:**
   - Native Android and Mobile Web ALWAYS block the Admin Console unless the RAM-only Recovery Code / Override `.key` Escape Hatch is passed; Android MUST NEVER persist its device ID to `admin_device_ids`.
8. **Temporary Screenshot Policy (REVERT BEFORE FINAL RELEASE):**
   - `ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS = false` in `android/app/src/main/java/com/ddastoor/enotesmgr/security/ScreenProtectionMonitor.kt` (line 69) is **temporarily `false`** so the user can capture and share screenshots during testing.
   - **100% of all other Beyond-Bitwarden shields remain active:** live screen recording/cast Privacy Curtain & `FLAG_SECURE`, anti-tapjacking (`filterTouchesWhenObscured`), incognito keyboard, 30-second sensitive clipboard auto-wipe, StrongBox/TEE hardware Keystore wrapping, tamper hard-block, PC-only Admin Console, and Autofill security shields.
   - **Once user confirms testing is finished:** flip `DEFAULT_BLOCK_SCREENSHOTS` back to `true`, verify `BeyondBitwardenShieldsTest.kt`, and re-run full Android tests.
9. **Permanent PKCS12 Release Signing, Monotonic CI Versioning & Automated `android-latest` GitHub Release (GCP Project `404699677771`):**
   - Web OAuth Client ID: `404699677771-aljb7q3d6789dh535g5r7piu3b2fdabf.apps.googleusercontent.com`
   - Android Package Name: `com.ddastoor.enotesmgr` — Android OAuth Client ID **must** be registered inside **GCP Project `404699677771`** so Android shares the exact same Google Drive `appDataFolder` as Web.
   - 4 GitHub Repository Secrets for permanent PKCS12 v2+v3 signed Release APKs in `.github/workflows/android-apk.yml`:
     - `ENOTESMGR_KEYSTORE_B64`
     - `ENOTESMGR_KEYSTORE_PASSWORD`
     - `ENOTESMGR_KEY_ALIAS`
     - `ENOTESMGR_KEY_PASSWORD`
   - **Monotonic CI `versionCode` for In-Place Upgrades:** `android/app/build.gradle.kts` reads optional `ENOTESMGR_VERSION_CODE` (`>= 1`, default `1`) and `ENOTESMGR_VERSION_NAME` (default `"1.0.0"`). Signed CI runs pass `ENOTESMGR_VERSION_CODE = 100 + github.run_number` and `ENOTESMGR_VERSION_NAME = 1.0.<run_number>`, ensuring seamless in-place Release APK upgrades without uninstalling (after a one-time uninstall of any earlier Debug APK).
   - **Automated Rolling GitHub Release (`android-latest`):** On `push` and `workflow_dispatch` when signing secrets are present, `.github/workflows/android-apk.yml` (`permissions: contents: write`) retires `assembleDebug` / `eNotesMgr-debug-apk` (running `testDebugUnitTest lintDebug assembleRelease`), verifies v2+v3 signatures, generates `eNotesMgr-release.apk` + `eNotesMgr-release.apk.sha256`, and updates the rolling `android-latest` GitHub Release at:
     - `https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk`

---

## 3. Complete Inventory of Completed & Verified Work

### A. PC Web & Mobile Web (`www/` + `tests/` — Commit `ce6ff22`, `enotesmgr-shell-v19`)
**Verification:** `14/14` Node + Playwright Chromium suites PASS, `node src/export/verify.mjs` PASS, `0` CSP violations, `0` `pageerror`s, `0` edits to locked files.

| Feature | Key Files | Coverage |
|---|---|---|
| Zero raw `\|\|...\|\|` in CSV import & templates | `www/js/lib/csvImport.js`, `www/js/lib/templates.js` | `tests/phase3-wave3.test.mjs`, `tests/phase4-wave7.test.mjs`, `tests/browser/phase3-wave3.test.cjs` |
| Full-Screen Image Save (PC lightbox + Mobile popup + Paired ID Card Viewer; 1-tap & long-press + Sensitive confirm) | `www/js/pages/main.js`, `www/js/lib/pdfViewer.js`, `www/css/styles.css` | `tests/browser/phase4-wave7.test.cjs` |
| Clipboard image paste EXIF-strip when `strip_gallery_exif` enabled | `www/js/pages/main.js` | `tests/browser/phase4-wave7.test.cjs` |
| Share Target → Regular or Sensitive Note + empty custom Note Title (no forced default name) | `www/js/pages/main.js`, `www/sw.js` (`v19`) | `tests/browser/phase3-wave4.test.cjs` |
| Main-Screen 1-tap `#btn-sync-offline` icon + rendered `360×640` mobile & `1280×800` desktop geometry | `www/js/pages/main.js`, `www/css/styles.css` | `tests/browser/offline-trusted.test.cjs` |
| Multi-Account parity (`select_account`, Settings `#btn-switch-vault`, Online Unlock email + `"Use another Google account"`, Login notices) | `www/js/pages/login.js`, `www/js/pages/masterPassword.js`, `www/js/pages/menu.js`, `www/js/pages/settings.js` | `tests/browser/new-user.test.cjs`, `tests/browser/device-console.test.cjs`, `tests/browser/offline-trusted.test.cjs`, `tests/browser/real-world-stress.test.cjs` |

### B. Native Android (`android/` — Commit `57e0205`)
**Verification:** **261 / 261** JVM + Real-Skia Robolectric Compose UI tests PASS across **23 suites**, `0` Kotlin compiler warnings, `0` Android Lint errors/code warnings, Debug APK `26M` & R8 Release APK `6.1M`, 4 clean ABIs only (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`), `0` `ComponentActivity` leaks.

| Feature | Key Files | Coverage |
|---|---|---|
| True WYSIWYG rich-text free-flowing editor (zero raw `**`/`###`/`\|\|`/`[ ]`) + zero raw `\|\|...\|\|` in CSV/Templates | `core/richtext/RichTextSpanDocument.kt`, `ui/main/WysiwygRichTextVisualTransformation.kt`, `ui/main/MainScreen.kt`, `core/backup/CsvImporter.kt`, `core/templates/NoteTemplates.kt` | `WysiwygRichTextEditorTest.kt`, `SmartNoteAndAuditTest.kt`, `NarrowPhoneUiLayoutTest.kt` |
| Inline full-width images & inline audio inside Android Edit Mode (no bottom attachment strip) + fixed single-lock `"Sensitive"` / `"Sensitive Upload"` chips | `ui/main/MainScreen.kt`, `ui/main/SmartNoteSheets.kt`, `ui/components/SecureInputs.kt` | `NarrowPhoneUiLayoutTest.kt`, `AndroidParityFeaturesTest.kt` |
| Native Android clipboard image paste (toolbar `Paste` + Compose `Modifier.contentReceiver`, EXIF-stripped, SVG-rejected, regular & unlocked Sensitive Notes) | `ui/main/MainScreen.kt`, `core/media/MediaCaptureHelper.kt`, `viewmodel/VaultViewModel.kt` | `AndroidParityFeaturesTest.kt`, `VaultViewModelFlowTest.kt` |
| Full-Screen Image Save to phone file system (1-tap Save + long-press Save + Sensitive confirm) | `core/media/MediaCaptureHelper.kt` (`buildImageExport`), `viewmodel/VaultViewModel.kt` (`exportImageDataUrl`), `ui/viewer/IdCardViewerDialog.kt`, `ui/main/MainScreen.kt` (`FullscreenImageZoomDialog`) | `AndroidParityFeaturesTest.kt`, `NarrowPhoneUiLayoutTest.kt` |
| Share Target → Regular or Sensitive Note + empty custom Note Title + Autofill exclusion | `MainActivity.kt`, `ui/tools/Wave4Dialogs.kt`, `viewmodel/VaultViewModel.kt` | `AndroidParityFeaturesTest.kt`, `NarrowPhoneUiLayoutTest.kt` |
| 3-Option `VaultUnlockMode` (`Master Password only` / `Biometrics` / `Both`, closing both single-factor bypasses in `UnlockScreen`/`VaultViewModel` & `AutofillAuthActivity` + key-invalidation recovery) | `data/model/VaultModels.kt`, `data/local/LocalVaultRepository.kt`, `ui/auth/AuthScreens.kt`, `ui/settings/SettingsScreen.kt`, `autofill/AutofillAuthActivity.kt`, `viewmodel/VaultViewModel.kt` | `UnlockModeTest.kt`, `VaultViewModelFlowTest.kt`, `NarrowPhoneUiLayoutTest.kt` |
| Multi-Account Google Picker (`AccountManager.newChooseAccountIntent` + `AuthorizationRequest.Builder.setAccount(Account)`) + Account #2 reconnect, 401 refresh, `"online:<email>"` lockout/duress isolation, Login/Unlock/Main/Settings switcher | `data/auth/GoogleDriveAuthManager.kt`, `MainActivity.kt`, `ui/auth/AuthScreens.kt`, `ui/settings/SettingsScreen.kt`, `viewmodel/VaultViewModel.kt` | `VaultViewModelFlowTest.kt`, `LockoutBackupAndAdminConsoleTest.kt`, `Wave3IntegrationTest.kt`, `NarrowPhoneUiLayoutTest.kt` |
| Full Web-parity Shoulder-Surfing Mode (clickable ON banner, `"••••••"` inactive titles in Dropdown/Sidebar/Backlinks/SearchDialog, hidden tags/RAM snippets, blocked `.secret-mask` reveal, full Quick-Copy masking & generic `"Copied"`, deferred `#123` countdown) | `ui/main/MainScreen.kt`, `ui/search/SearchDialog.kt`, `ui/tools/ToolsScreens.kt`, `ui/tools/Wave2ToolsDialogs.kt`, `ui/tools/Wave3Dialogs.kt`, `viewmodel/VaultUiState.kt`, `viewmodel/VaultViewModel.kt` | `AndroidParityFeaturesTest.kt`, `NarrowPhoneUiLayoutTest.kt` |
| Quick Scratchpad `"Scratchpad"` naming parity (`resolveScratchpadEntry`) + Main-Screen 1-tap `"Sync Offline"` chip | `viewmodel/VaultViewModel.kt`, `ui/main/MainScreen.kt` | `AndroidParityFeaturesTest.kt`, `NarrowPhoneUiLayoutTest.kt` |
| Temporary `DEFAULT_BLOCK_SCREENSHOTS = false` (all other shields active) + Play Services error code & live APK SHA-1 diagnostics | `security/ScreenProtectionMonitor.kt`, `data/auth/GoogleDriveAuthManager.kt`, `ui/auth/AuthScreens.kt` | `BeyondBitwardenShieldsTest.kt` |
| **28 Real Rendered Robolectric Native Skia Compose UI Tests** (`360dp × 640dp`, `1.3x` font scale, incl. `StatusBadge` `lineCount == 1` & zero visual overflow) | `android/app/src/test/java/com/ddastoor/enotesmgr/ui/NarrowPhoneUiLayoutTest.kt`, `android/app/build.gradle.kts` | `NarrowPhoneUiLayoutTest.kt` (28/28 PASS) |

---

## 4. EXACT NEXT TASK TO RESUME IMMEDIATELY ON LINUX — Bulletproof Android Autofill ANR & Instagram Hardening

### User-Reported Symptom
Android Autofill in Instagram works intermittently, then freezes the OS/app with an Android ANR dialog:
> **"eNotesMgr isn't responding — Kill or Wait"**

### All 8 Confirmed Root Causes (Verified Against Current Source)

1. **Synchronous Main-Thread `ENotesMgrAutofillService` + Blocking Room IPC + Missing Cancellation/Timeouts**
   - File: `android/app/src/main/java/com/ddastoor/enotesmgr/autofill/ENotesMgrAutofillService.kt` (`onFillRequest` L46, L63, L97; `onSaveRequest` L195, L202, L209)
   - Runs 100% synchronously on the Android Main Thread:
     - `runBlocking(Dispatchers.IO) { container.localVaultRepository.isAutofillSavePromptEnabled() }` stalls the Main Thread on Room SQLite I/O.
     - Synchronous `IntegrityChecker.assessGraduated(this, hardBlockRootAndUsb = false)` on Main Thread.
     - Synchronous `AssistStructure` traversal + synchronous `bridge.matchForRequest(...)` O(N) HTML re-parse.
     - Creates up to 10 `PendingIntent.getActivity(...)` Binder IPCs with incrementing/leaking request codes.
     - Missing `CancellationSignal.setOnCancelListener`, missing `onDisconnected()` / `onDestroy()` job cancellation, missing strict `< 2.5s` deadline guard, and missing single-shot `AtomicBoolean` callback guard (risking double-callback or hung framework wait).
2. **Heavy Synchronous `IntegrityChecker.assessGraduated` on Main Thread**
   - File: `android/app/src/main/java/com/ddastoor/enotesmgr/security/IntegrityChecker.kt` (L211, L460, L525, L540, L549)
   - Reads the entire `/proc/self/maps` via `File("/proc/self/maps").readText()` and scans it 5×, reads `/proc/self/status`, executes 11 root `File.exists()` syscalls, runs `Class.forName` Xposed checks + stack inspection, `Settings.Global` IPC, and `AccessibilityManager` + `PackageManager.loadLabel(...)` Binder IPCs — all synchronously on the Main Thread even when the caller only needs hard-tamper blocking (`hardBlockRootAndUsb = false`).
3. **Eager Heavy Cold-Start Initialization in `ENotesMgrApp` & `AppContainer` on AutofillService Bind**
   - Files: `android/app/src/main/java/com/ddastoor/enotesmgr/ENotesMgrApp.kt`, `android/app/src/main/java/com/ddastoor/enotesmgr/AppContainer.kt`
   - When Android cold-starts the process solely to bind `ENotesMgrAutofillService`, `AppContainer(this)` eagerly runs on the Main Thread:
     - `LazySodiumAndroid(SodiumAndroid())` JNA/JNI library load (**300–1500 ms** on real devices).
     - Eager `DriveApiClient()` (`OkHttpClient` TLS/Conscrypt init).
     - Eager `LocalVaultDatabase.getInstance(appContext)` + `LocalVaultRepository`.
     - Eager `NetworkMonitor(appContext)` & `ScreenProtectionMonitor(appContext).startDisplayMonitoring()`.
   - **Constraint:** Preserve exact `AppContainer` field names / reflection compatibility for all 5 `Unsafe.allocateInstance` test harnesses!
4. **Zero Pre-Parsed Login Index — Repeated O(N) HTML & Multi-MB Base64 Photo Scanning**
   - Files: `android/app/src/main/java/com/ddastoor/enotesmgr/autofill/AutofillSessionBridge.kt`, `android/app/src/main/java/com/ddastoor/enotesmgr/autofill/AutofillCandidateMatcher.kt`
   - Every fill request re-parses HTML across the entire decrypted vault from scratch — and `AutofillAuthActivity.populatePickerFromBridge` (L878) invokes it **TWICE synchronously on the Main Thread**. Notes with multi-MB inline `data:image/...` base64 photos are regex-scanned 5× per fill request.
5. **`AutofillAuthActivity` Main-Thread Stalls, Sequential 64 MiB Argon2id Storm, Duplicate LazyColumn Key Crash & Biometric Re-Entrancy**
   - File: `android/app/src/main/java/com/ddastoor/enotesmgr/autofill/AutofillAuthActivity.kt` (L267, L297, L359–392, L495, L635, L871–878)
   - `tryInstantFillWithTotp()`, `bootstrapSession()`, and `keystoreManager.prepareBiometricDecryptCipher(iv)` run synchronously on the Main Thread (Keystore HAL Binder IPC + integrity check).
   - Sequential 64 MiB Argon2id full-vault decryption on `Dispatchers.IO` causes a **12–45 second stall** with zero Tier-1 target-title prioritization (e.g. decrypting `"Instagram"` note first!) and zero progress indicator UI.
   - `LazyColumn` uses non-unique composite key `"${it.entryId}_${it.username}_${it.displayTitle}"` — duplicate login rows inside a single note crash Compose with `IllegalArgumentException: Key was already used`.
   - Missing biometric prompt re-entrancy guard (rapid tap/resume can double-launch `BiometricPrompt`).
   - Missing cold-start inactivity auto-lock check before serving cached unlocked state.
6. **`AutofillStructureParser` Instagram Multi-Window & Hidden Litho Subtree Exhaustion**
   - File: `android/app/src/main/java/com/ddastoor/enotesmgr/autofill/AutofillStructureParser.kt` (L149 `MAX_TRAVERSAL_NODES = 2500`, L262–284, L367 `windows.firstOrNull`, L409)
   - `windows.firstOrNull` selects Instagram's background feed window instead of the topmost focused login modal/bottom-sheet window.
   - Does not prune `View.GONE` / `View.INVISIBLE` Litho/RecyclerView subtrees, so Instagram's deep hidden DOM exhausts `MAX_TRAVERSAL_NODES = 2500` before ever reaching the visible username/password fields!
   - Allocates per-node `LinkedHashMap`s and recompiles regexes during traversal; has no `isCancelled: () -> Boolean` cooperative abort hook.
7. **`VaultViewModel` Delayed Autofill Bridge Unlock & Main-Thread Save-Prompt Matching**
   - File: `android/app/src/main/java/com/ddastoor/enotesmgr/viewmodel/VaultViewModel.kt` (`hydrateAutofillBridgeFromLocalCache` L13023–13074; `checkPendingAutofillSavePrompt` L12492–12495)
   - Delays setting `bridge.isUnlocked = true` until **every single note** in the vault finishes decrypting — if the user switches to Instagram mid-hydration, `AutofillAuthActivity` sees a locked bridge and launches a **duplicate parallel Argon2id decryption storm**!
   - `checkPendingAutofillSavePrompt()` executes `AutofillCandidateMatcher.findExistingNoteForSave(...)` synchronously on the Main Thread during `MainActivity.onResume`.
8. **Manifest `noHistory="true"`, API 28+ Save BAL Block & `ProcessLifecycleOwner` Autofill-Return Wipe Race**
   - Files: `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/java/com/ddastoor/enotesmgr/autofill/ENotesMgrAutofillService.kt` (`onSaveRequest`), `android/app/src/main/java/com/ddastoor/enotesmgr/ENotesMgrApp.kt`
   - `AutofillAuthActivity` declares `android:noHistory="true"`, which causes the OS to prematurely destroy the activity when system biometric sheets or overlays appear.
   - `onSaveRequest` calls direct `startActivity(...)` from a background service, which Android 10+ Background Activity Launch (BAL) restrictions silently block — must return `callback.onSuccess(pendingIntent.intentSender)` on API 28+.
   - Returning from `AutofillAuthActivity` back to Instagram triggers `ProcessLifecycleOwner.onStop()`, which can wipe the volatile `AutofillSessionBridge` right before the autofill response / TOTP follow-up completes.

---

### Complete 6-Part Fix Design

1. **Part 1 — Non-Blocking, Deadline-Bounded `ENotesMgrAutofillService`:**
   - Dedicated `serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)`.
   - Zero `runBlocking` anywhere in `ENotesMgrAutofillService.kt`! Cache `savePromptEnabled` in an `@Volatile` / `AtomicBoolean` (refreshed asynchronously from `LocalVaultRepository` and updated on Settings toggle).
   - Wrap `onFillRequest` in a coroutine launched on `serviceScope` with:
     - Single-shot `AtomicBoolean(false)` callback wrapper (`completeOnce`) guaranteeing `callback.onSuccess(...)` or `callback.onFailure(...)` is invoked at most once.
     - `CancellationSignal.setOnCancelListener { job.cancel() }` + `onDisconnected()` / `onDestroy()` cancellation of all active fill/save jobs.
     - Strict **`< 2500 ms`** timeout via `withTimeoutOrNull(2400L)` (gracefully returning `callback.onSuccess(null)` on timeout rather than ever blocking the framework or causing an ANR).
     - Bounded deterministic `PendingIntent` request codes (`FLAG_UPDATE_CURRENT or FLAG_IMMUTABLE`, capped per-slot range, never leaking monotonic integers).
   - In `onSaveRequest`: run off-Main-Thread with `completeOnce`, and on API 28+ pass `callback.onSuccess(pendingIntent.intentSender)` (eliminating Android BAL drops) with safe fallback on API 26–27.

2. **Part 2 — Streaming, Cached `IntegrityChecker.assessHardTamperFast(context)`:**
   - Add `assessHardTamperFast(context: Context): TamperAssessment` specifically for hot paths (`ENotesMgrAutofillService`, `AutofillAuthActivity` instant-fill):
     - Stream `/proc/self/maps` line-by-line via `BufferedReader` in a **single pass** (zero full-file `readText()`, early exit on first match).
     - Skip root `File.exists()` loop, `Settings.Global` IPC, `AccessibilityManager`, and `PackageManager.loadLabel` IPC when only hard-tamper (Frida/Xposed/TracerPid/debugger) is required.
     - Add a thread-safe **5-second TTL cache** so burst Autofill requests (e.g. Instagram firing 5–10 fill requests per second while typing/focusing) hit RAM in `< 0.1 ms`.

3. **Part 3 — Lazy Cold-Start `AppContainer` (Preserving All 5 Reflection Harnesses):**
   - Defer heavy Main-Thread work out of `AppContainer(context)` construction so cold-starting `ENotesMgrAutofillService` finishes `Application.onCreate()` in `< 30 ms`:
     - Lazily initialize `SodiumCryptoEngine(LazySodiumAndroid(SodiumAndroid()))`, `DriveApiClient`, `NetworkMonitor`, and `ScreenProtectionMonitor` display monitoring (e.g., via lazy internal providers or deferred background warm-up when `MainActivity` launches, while keeping public property names and reflection-injected backing field compatibility intact for all 5 `Unsafe.allocateInstance` tests — verify ALL 5 suites!).

4. **Part 4 — Lock-Free Pre-Parsed Media-Stripped Index in `AutofillSessionBridge`:**
   - Introduce `IndexedAutofillEntry` (pre-extracted note ID, title, normalized host/domain tokens, parsed `AutofillLoginCandidate` list, TOTP URI, sensitive flag exclusion — with all `data:image/...`, `data:audio/...`, `data:application/...` base64 blobs stripped ONCE at index build time!).
   - Store the immutable index snapshot in an `AtomicReference<AutofillIndexSnapshot>` for completely lock-free O(1) reads on fill requests.
   - `bridge.matchForRequest(...)` queries only `IndexedAutofillEntry` (target: **`< 10 ms`** across 200 notes with multi-MB embedded images, zero HTML re-parsing on fill, Sensitive Notes strictly excluded).
   - Support **incremental upsert** (`upsertIndexedNote(...)` / `publishUnlockedPartial(...)`) so Tier-1 matches are immediately queryable while remaining notes hydrate in the background.

5. **Part 5 — Instagram-Proof `AutofillStructureParser`:**
   - **Window selection:** Iterate `structure.windowNodeCount` in **reverse (topmost-first)** order, preferring the focused window / topmost window containing editable autofillable login fields over background feed windows!
   - **Early hidden-subtree pruning:** Immediately skip any `ViewNode` where `visibility == View.GONE || visibility == View.INVISIBLE` (or non-interactive offscreen container) BEFORE incrementing `visitedNodes` or recursing into its children — preventing Instagram's hidden Litho trees from starving `MAX_TRAVERSAL_NODES`.
   - Pre-compile all `Regex` instances in `companion object`, eliminate per-node `LinkedHashMap` allocations, and accept an `isCancelled: () -> Boolean = { false }` callback checked every N nodes to abort immediately on `CancellationSignal` or timeout.

6. **Part 6 — Off-Main-Thread `AutofillAuthActivity`, Tier-1 Target-First Hydration & Lifecycle Safety:**
   - Move `tryInstantFillWithTotp`, `bootstrapSession`, `prepareBiometricDecryptCipher`, and `populatePickerFromBridge` off the Main Thread (`lifecycleScope.launch(Dispatchers.Default)` with Main-thread UI state updates only).
   - **Shared Deduplicated Hydration Coordinator** (in `AppContainer` / `AutofillSessionBridge`):
     - If `VaultViewModel` is already hydrating or hydrated, `AutofillAuthActivity` attaches to the in-flight `Deferred`/progress flow instead of spawning a duplicate Argon2id storm.
     - **Tier-1 Target-First Prioritization:** Score encrypted note filenames/titles against the calling app's domain/package/label (e.g. `"instagram"`) FIRST, decrypt Tier-1 matches immediately, publish them into `AutofillSessionBridge` (marking `isUnlocked = true` as soon as master key is verified + Tier-1 checked), and hydrate remaining notes via bounded **`Dispatchers.Default.limitedParallelism(2)`** while showing a clean non-blocking progress indicator (`"Unlocking matching logins… X/Y"`).
   - Replace duplicate-prone `LazyColumn` key with `itemsIndexed(candidates, key = { idx, item -> "${idx}_${item.entryId}_${item.username}" })`.
   - Add an `AtomicBoolean` biometric prompt re-entrancy guard.
   - Remove `android:noHistory="true"` from `AutofillAuthActivity` in `AndroidManifest.xml` (explicitly `finish()` on completion/cancel instead so biometric overlays never kill the activity).
   - Add cold-start inactivity auto-lock check before trusting an unlocked bridge.
   - Add a brief **autofill-return grace window** in `SessionSecurityController` / `ENotesMgrApp` (e.g. when `AutofillAuthActivity` returns a fill dataset + TOTP copy to Instagram) so `ProcessLifecycleOwner.onStop()` does not race-wipe the autofill dataset before delivery.
   - Move `VaultViewModel.checkPendingAutofillSavePrompt()`'s `AutofillCandidateMatcher.findExistingNoteForSave(...)` off the Main Thread onto `Dispatchers.Default`.

---

### Complete 5-Category Exhaustive Test Plan (Mandatory Before Committing Autofill Fix)

1. **Category 1 — Main-Thread Latency & Zero-`runBlocking` Tests:**
   - Verify `ENotesMgrAutofillService.onFillRequest` and `onSaveRequest` return on the caller thread in **`< 50 ms`** even when Room/integrity/index work is artificially delayed.
   - Static/source guard test confirming zero `runBlocking` in `ENotesMgrAutofillService.kt` and `AutofillAuthActivity.kt`.
2. **Category 2 — Burst, Cancellation, Timeout & Concurrency Stress Tests:**
   - 20-request rapid burst on `ENotesMgrAutofillService` (verifying bounded PendingIntent request codes, zero callback double-fire, zero deadlocks).
   - `CancellationSignal.cancel()` mid-traversal aborts parser cleanly and never invokes callback twice.
   - Strict `< 2.5s` deadline timeout test (simulated stalled worker returns cleanly without hanging).
   - `onDisconnected()` & `onDestroy()` cleanly cancel all in-flight jobs.
   - 8-thread concurrent read/write stress test on `AutofillSessionBridge`'s lock-free `IndexedAutofillEntry` snapshot (`AtomicReference`).
3. **Category 3 — Instagram Deep Hidden-Subtree & Multi-Window Parser Tests:**
   - Synthetic 5,000-node tree with 4,500 `GONE`/`INVISIBLE` Litho nodes preceding the visible username/password fields — confirm pruning finds login fields fast (`< 50 ms`) without hitting `MAX_TRAVERSAL_NODES`.
   - Multi-window `AssistStructure` test: background feed window (index 0) + topmost focused login modal/sheet window (index 1) — confirm parser selects the topmost modal login fields.
4. **Category 4 — Large Vault + Multi-MB Embedded Media Performance Tests:**
   - 200-note vault including multi-MB `data:image/jpeg;base64,...` embedded photos — confirm indexed `matchForRequest` runs in **`< 10 ms`** and strictly excludes Sensitive Notes.
5. **Category 5 — Tier-1 Target-First Decryption, Picker Crash Fix, Streaming Tamper & API 28+ Save Tests:**
   - Tier-1 `"Instagram"`-first ordering test: verify `"Instagram"` note decrypts and surfaces FIRST before 50 unrelated notes, and shared coordinator deduplicates concurrent `VaultViewModel` + `AutofillAuthActivity` hydration.
   - Real Robolectric Compose UI test in `AutofillAuthActivity` / `NarrowPhoneUiLayoutTest` with **duplicate login entries** (same `entryId`, `username`, `displayTitle`) — confirm zero `LazyColumn` duplicate-key crash!
   - Streaming `IntegrityChecker.assessHardTamperFast` test (single-pass `/proc/self/maps` parsing + 5s TTL cache hit + hard-tamper detection).
   - `onSaveRequest` API 28+ `callback.onSuccess(intentSender)` test (no direct BAL `startActivity`).

---

## 5. Exact Linux Verification Commands & Post-Testing Finalization Checklist

### Linux Verification Commands
```bash
# 1. Switch/sync branch cleanly
git fetch origin
git switch feature/phase3-potentials
git pull --ff-only origin feature/phase3-potentials

# 2. Export CLI drift check & branding/locked-file guardrails
node src/export/verify.mjs
rg -n -P 'e[N]otes(?!Mgr| Manager)' android/ www/ CLAUDE.md SYNC_POINT.md .github/workflows/android-apk.yml
git diff --name-only origin/main -- www/js/lib/noteExport.js www/js/crypto/crypto.wasm www/js/lib/meta.js www/js/lib/fileType.js www/js/lib/recovery.js www/js/lib/recoveryReminder.js www/js/lib/resetMasterPassword.js www/js/lib/recoveryCodes.js

# 3. Web full parallel suite (Node + Playwright Chromium mobile 360x640 & desktop 1280x800)
node tests/run-all.mjs

# 4. Android full verification (NEVER run concurrent ./gradlew processes!)
cd android && ./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease --stacktrace
```

### Post-Testing Finalization Checklist (Before Merging to `main`)
- [ ] Complete and verify **Bulletproof Android Autofill ANR & Instagram Hardening** (all 6 parts + 5 test categories + real Instagram smoke test on phone).
- [ ] Once user confirms phone testing is finished, flip `ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS` in `android/app/src/main/java/com/ddastoor/enotesmgr/security/ScreenProtectionMonitor.kt` back from `false` to **`true`** (it remains `false` during phone testing until explicitly requested) and verify `BeyondBitwardenShieldsTest.kt`.
- [ ] Verify permanent PKCS12 release signing secrets (`ENOTESMGR_KEYSTORE_B64`, `ENOTESMGR_KEYSTORE_PASSWORD`, `ENOTESMGR_KEY_ALIAS`, `ENOTESMGR_KEY_PASSWORD`), GCP Project `404699677771` Release `SHA-1` registration for `com.ddastoor.enotesmgr`, monotonic CI `versionCode` (`100 + run_number`) in-place upgrade, and automated `android-latest` GitHub Release publishing (`https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk`).
- [ ] Only when the user explicitly requests merging to `main`: update from `origin/main`, merge `feature/phase3-potentials`, run the **full** Web suite (`node tests/run-all.mjs`) AND full Android Gradle suite (`testDebugUnitTest lintDebug assembleDebug assembleRelease`), push `main`, and verify GitHub Pages + GitHub Actions are 100% green.

---

## 6. Ready-to-Paste Resume Prompt for Linux `agy`

```text
Read SYNC_POINT.md and CLAUDE.md in /home/antigravity/ddastoor/enotesmgr (branch feature/phase3-potentials).
Using /swarm mode, immediately implement and exhaustively verify Section 4 ("Bulletproof Android Autofill ANR & Instagram Hardening"):
1. Implement all 6 parts of the ANR fix design across ENotesMgrAutofillService.kt, IntegrityChecker.kt, ENotesMgrApp.kt, AppContainer.kt (preserving all 5 Unsafe.allocateInstance reflection test harnesses!), AutofillSessionBridge.kt, AutofillCandidateMatcher.kt, AutofillStructureParser.kt, AutofillAuthActivity.kt, AndroidManifest.xml, SessionSecurityController.kt, and VaultViewModel.kt.
2. Add all 5 exhaustive test categories (Main-thread < 50ms & zero-runBlocking, 20-request burst + CancellationSignal + 2.5s timeout + 8-thread concurrency stress, 5,000-node hidden-subtree & multi-window Instagram parser tests, 200-note + multi-MB embedded image < 10ms indexed match tests, Tier-1 Instagram-first decryption + Sensitive Note exclusion + duplicate-key Robolectric Compose picker + streaming assessHardTamperFast + API 28+ IntentSender save).
3. Run full Android verification (./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease --stacktrace), zero warnings/lint errors, branding & locked-file guardrails, commit cleanly on feature/phase3-potentials, push, and verify live GitHub Actions Android APK CI + artifact SHA-1 are 100% green.
```
