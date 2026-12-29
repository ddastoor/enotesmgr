package com.ddastoor.enotesmgr.viewmodel

import android.content.Context
import android.content.Intent
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.AppContainer
import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.newBlockId
import com.ddastoor.enotesmgr.core.totp.QrGenerator
import com.ddastoor.enotesmgr.core.totp.TotpEngine
import com.ddastoor.enotesmgr.data.auth.AuthResult
import com.ddastoor.enotesmgr.data.drive.DriveApiException
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.ONE_RECOVERY_LEFT_MARKER
import com.ddastoor.enotesmgr.data.model.SETTINGS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TotpConfig
import com.ddastoor.enotesmgr.data.model.TrustedDeviceMeta
import com.ddastoor.enotesmgr.data.model.VaultFolders
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.model.VaultManifest
import com.ddastoor.enotesmgr.security.BiometricAuthHelper
import com.ddastoor.enotesmgr.security.BiometricKeyInvalidatedException
import com.ddastoor.enotesmgr.security.GraduatedThreatAssessment
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SessionSecurityController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.util.Arrays
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher

/**
 * Single authoritative state & business-logic ViewModel for eNotesMgr covering:
 * - Online & Offline trusted-device boot, Google Drive OAuth, new-user setup, and recovery-code reset
 * - Hardware StrongBox/TEE Class-3 Biometric enrollment and quick-unlock
 * - Automatic silent reconnect & incremental offline vault sync with remote revocation (`device_epoch`
 *   and per-device `trusted_devices.*.revokedAt`) and key-rotation / remote TOTP verification
 * - Read-Only / Edit mode rich-text workspace, SHA-256 dirty detection, Undo/Redo, Quick-Copy,
 *   In-Note Find, temporary secret reveals (10s auto-re-hide), templates, media embeds, pins & tags,
 *   Drive version history, RAM-only full-text search, and local export / sensitive file decryption
 * - Graduated device integrity shields (unconditional tampering hard-block + configurable Root/USB/Overlay
 *   hard-block) and temporary 5-minute screenshot allowance with live countdown & capture override
 * - Settings (lossless read-merge-write across all 28+ keys + unknown future keys), TOTP 2FA,
 *   Master Password change, Revoke All Trusted Devices, Recovery code rotation, and Danger Zone wipe.
 */
class VaultViewModel(
    private val container: AppContainer,
) : ViewModel() {

    private val appContext = container.appContext
    private val crypto = container.cryptoEngine
    private val keystore = container.keystoreManager
    private val driveApi = container.driveApiClient
    private val authManager = container.googleDriveAuthManager
    private val localVault = container.localVaultRepository
    private val clipboard = container.clipboardManager
    private val networkMonitor = container.networkMonitor
    private val integrityChecker = container.integrityChecker
    private val screenProtection = container.screenProtectionMonitor
    private val sessionSecurity = container.sessionSecurity

    internal var graduatedIntegrityEvaluator: (hardBlockRootAndUsb: Boolean) -> GraduatedThreatAssessment =
        { hardBlock -> integrityChecker.assessGraduated(appContext, hardBlock) }

    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    // ---- Volatile RAM-only secrets (NEVER exposed in VaultUiState) -----------

    private var filePasswordChars: CharArray? = null
    private var currentNotePasswordChars: CharArray? = null

    private var vaultFolders: VaultFolders? = null
    private var cachedBiometricIvB64: String? = null
    private var pendingAuthForReconnect: Boolean = false
    private var initialized: Boolean = false

    // ---- Editor snapshot & Undo/Redo stacks ----------------------------------

    private var savedContentHtml: String? = null
    private var savedContentHash: String? = null
    private val undoStack = ArrayDeque<List<NoteBlock>>()
    private val redoStack = ArrayDeque<List<NoteBlock>>()
    private val secretRevealJobs = HashMap<String, Job>()
    private var ramSearchJob: Job? = null

    // ---- Pending multi-step interactive flows (secrets kept out of UiState) --

    private data class PendingOnlineUnlockContext(
        val filePassword: CharArray,
        val configCipher: String,
        val settingsCipher: String?,
        val settings: SettingsJson,
        val trustDevice: Boolean,
    )

    private data class PendingOfflineUnlockContext(
        val filePassword: CharArray,
        val meta: TrustedDeviceMeta,
        val settings: SettingsJson,
        val manifest: VaultManifest,
    )

    private data class PendingRecoveryContext(
        val matchedFile: DriveFileEntry,
        val allRecoveryFiles: List<DriveFileEntry>,
        val filePassword: CharArray,
        val currentSettings: SettingsJson?,
        val currentSettingsCipher: String?,
    )

    private data class PendingReconnectContext(
        val meta: TrustedDeviceMeta?,
        val driveConfigCipher: String,
        val driveSettingsCipher: String?,
        val driveSettings: SettingsJson?,
    )

    private data class PendingRecoveryCommitContext(
        val oldFiles: List<DriveFileEntry>,
        val fromSetup: Boolean,
        val fromReset: Boolean,
        val usedRecoveryFileId: String? = null,
    )

    private data class PendingSensitiveOpenContext(
        val entry: DriveFileEntry,
        val wrappedPayload: String,
        val approxBytes: Long?,
    )

    private data class PendingReplaceAccountContext(
        val source: ReplaceAccountSource,
        val configCipher: String? = null,
        val settingsCipher: String? = null,
        val settings: SettingsJson? = null,
        val totpEnabled: Boolean = false,
    )

    private var pendingOnlineUnlock: PendingOnlineUnlockContext? = null
    private var pendingOfflineUnlock: PendingOfflineUnlockContext? = null
    private var pendingRecovery: PendingRecoveryContext? = null
    private var pendingReconnect: PendingReconnectContext? = null
    private var pendingRecoveryCommit: PendingRecoveryCommitContext? = null
    private var pendingSensitiveOpen: PendingSensitiveOpenContext? = null
    private var pendingReplaceAccount: PendingReplaceAccountContext? = null
    private var onlineTotpFailedAttempts: Int = 0

    private val reconnectMutex = Mutex()
    private val authOpMutex = Mutex()

    init {
        container.setSessionCallbacks(
            onLockVault = { lockNow() },
            onRelockSensitiveNote = { relockSensitiveNote() },
        )

        viewModelScope.launch {
            sessionSecurity.isPrivacyCurtainVisible.collect { visible ->
                _uiState.update { it.copy(isPrivacyCurtainVisible = visible) }
            }
        }

        viewModelScope.launch {
            screenProtection.state.collect { protectionState ->
                if (protectionState.isScreenCaptured) {
                    cancelSecretRevealTimers()
                }
                _uiState.update { cur ->
                    cur.copy(
                        screenProtection = protectionState,
                        openNote = if (protectionState.isScreenCaptured) {
                            cur.openNote?.copy(revealedSecretKeys = emptySet())
                        } else {
                            cur.openNote
                        },
                    )
                }
            }
        }

        viewModelScope.launch {
            clipboard.countdown.collect { countdown ->
                _uiState.update { it.copy(clipboardCountdown = countdown) }
            }
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isOnline = networkMonitor.isOnline.value) }
            networkMonitor.isOnline.drop(1).collect { online ->
                _uiState.update { it.copy(isOnline = online) }
                val state = _uiState.value
                if (
                    online &&
                    filePasswordChars != null &&
                    state.mode == VaultMode.OFFLINE &&
                    (state.screen == VaultScreen.MAIN || state.screen == VaultScreen.SETTINGS)
                ) {
                    connectAndSyncOnline(appContext, silentOnly = true)
                }
            }
        }
    }

    // ---- Boot & Initialization ----------------------------------------------

    fun initialize(force: Boolean = false) {
        if (initialized && !force) return
        initialized = true

        viewModelScope.launch {
            _uiState.update { it.copy(isInitializing = true, inlineError = null) }

            val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(LocalSecurityPrefs())
            val assessment = evaluateDeviceIntegrity(localPrefs.blockOnRootTamper)
            val report = assessment.toLegacyIntegrityReport()
            val bioAvailable = BiometricAuthHelper.isStrongBiometricAvailable(appContext)

            _uiState.update {
                it.copy(
                    threatAssessment = assessment,
                    integrityReport = report,
                    localSecurityPrefs = localPrefs,
                    biometricAvailable = bioAvailable,
                    screenProtection = screenProtection.state.value,
                    integrityBannerDismissed = if (assessment.isHardBlocked) false else it.integrityBannerDismissed,
                )
            }

            if (assessment.isHardBlocked) {
                _uiState.update {
                    it.copy(
                        isInitializing = false,
                        screen = VaultScreen.ROOT_BLOCKED,
                    )
                }
                return@launch
            }

            val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            if (meta != null && meta.configCipher.isNotBlank()) {
                if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                    val ttlDays = meta.ttlDays
                    runCatching { localVault.forgetDevice() }
                    cachedBiometricIvB64 = null
                    _uiState.update {
                        it.copy(
                            isInitializing = false,
                            screen = VaultScreen.LOGIN,
                            mode = VaultMode.ONLINE,
                            hasTrustedDeviceMeta = false,
                            trustedDevice = false,
                            trustedAccountEmail = null,
                            biometricEnrolled = false,
                            loginNotice = "Offline access on this device expired after $ttlDays days without Google sign-in. Please sign in with Google.",
                        )
                    }
                    return@launch
                }

                val hasBio = hasValidBiometricEnrollment(meta)
                cachedBiometricIvB64 = if (hasBio) meta.biometricIv else null
                _uiState.update {
                    it.copy(
                        isInitializing = false,
                        screen = VaultScreen.UNLOCK,
                        mode = VaultMode.OFFLINE,
                        hasTrustedDeviceMeta = true,
                        trustedDevice = true,
                        trustedAccountEmail = meta.accountEmail,
                        userEmail = meta.accountEmail,
                        username = meta.username,
                        fullName = meta.fullName,
                        lastSyncAt = meta.lastSyncAt,
                        biometricEnrolled = hasBio,
                        defaultTrustDeviceChecked = true,
                    )
                }
                return@launch
            }

            cachedBiometricIvB64 = null
            _uiState.update {
                it.copy(
                    isInitializing = false,
                    screen = VaultScreen.LOGIN,
                    mode = VaultMode.ONLINE,
                    hasTrustedDeviceMeta = false,
                    trustedDevice = false,
                    trustedAccountEmail = null,
                    biometricEnrolled = false,
                )
            }
        }
    }

    // ---- Google Drive Auth --------------------------------------------------

    fun startGoogleSignIn(context: Context) {
        viewModelScope.launch {
            if (!authOpMutex.tryLock()) return@launch
            try {
                pendingAuthForReconnect = false
                _uiState.update {
                    it.copy(
                        busyMessage = "Signing in with Google...",
                        inlineError = null,
                        loginNotice = null,
                    )
                }
                sessionSecurity.suspendTimers()
                val result = try {
                    authManager.authorize(context)
                } finally {
                    sessionSecurity.resumeTimers()
                }
                when (result) {
                    is AuthResult.Authorized -> {
                        onGoogleTokenAcquiredInternal(result.accessToken)
                    }
                    is AuthResult.NeedsResolution -> {
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                pendingAuthIntent = result.pendingIntent,
                            )
                        }
                    }
                    is AuthResult.Failed -> {
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                inlineError = result.message,
                            )
                        }
                    }
                }
            } finally {
                authOpMutex.unlock()
            }
        }
    }

    fun consumePendingAuthIntent() {
        _uiState.update { it.copy(pendingAuthIntent = null) }
    }

    fun onGoogleResolutionResult(context: Context, data: Intent?) {
        viewModelScope.launch {
            val token = authManager.parseResolutionIntent(context, data)
            val wasReconnect = pendingAuthForReconnect
            pendingAuthForReconnect = false

            if (token.isNullOrBlank()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        inlineError = if (!wasReconnect) {
                            "Google sign-in was cancelled or failed. Please try again."
                        } else {
                            null
                        },
                        toastMessage = if (wasReconnect) {
                            "Google sign-in was cancelled. Staying in offline mode."
                        } else {
                            null
                        },
                    )
                }
                return@launch
            }

            if (wasReconnect) {
                completeOnlineReconnectWithToken(token, silentOnly = false)
            } else {
                onGoogleTokenAcquired(token)
            }
        }
    }

    fun onGoogleTokenAcquired(token: String) {
        viewModelScope.launch {
            onGoogleTokenAcquiredInternal(token)
        }
    }

    private suspend fun onGoogleTokenAcquiredInternal(token: String) {
        driveApi.accessToken = token
        driveApi.clearFileIdCache()
        installAccountVerifiedRefreshHandler()

        _uiState.update {
            it.copy(
                busyMessage = "Connecting to Google Drive...",
                inlineError = null,
                loginNotice = null,
                mode = VaultMode.ONLINE,
            )
        }

        try {
            val userInfo = driveApi.getUserInfo()
            val folders = driveApi.ensureFolders()
            vaultFolders = folders

            _uiState.update {
                it.copy(
                    userEmail = userInfo.emailAddress,
                    username = userInfo.username,
                    fullName = userInfo.displayName,
                )
            }

            val isNew = driveApi.isNewUser(folders.config)
            if (!isNew) {
                val trustedForAccount = runCatching {
                    localVault.isDeviceTrustedFor(userInfo.emailAddress)
                }.getOrDefault(false)
                val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
                val bioEnrolled = trustedForAccount && hasValidBiometricEnrollment(meta)
                cachedBiometricIvB64 = if (bioEnrolled) meta?.biometricIv else null

                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        mode = VaultMode.ONLINE,
                        screen = VaultScreen.UNLOCK,
                        defaultTrustDeviceChecked = trustedForAccount,
                        biometricEnrolled = bioEnrolled,
                        inlineError = null,
                    )
                }
                return
            }

            // No config.json after look-twice: inspect existing data so we never create
            // a competing config.json next to existing notes or recovery codes.
            val entries = driveApi.listChildren(folders.entries)
            val recoveryFiles = driveApi.listChildren(folders.recovery)
                .filter { it.name != ONE_RECOVERY_LEFT_MARKER }

            when {
                recoveryFiles.isNotEmpty() -> {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            mode = VaultMode.ONLINE,
                            screen = VaultScreen.UNLOCK,
                            alertDialog = AlertDialogState(
                                title = "Config file missing",
                                message = "Your eNotesMgr data was found in Google Drive, but its config file is missing or couldn't be read. " +
                                    "Nothing has been changed. If this was a temporary Google Drive problem, simply log in again. " +
                                    "Otherwise, enter one of your recovery codes on the next screen: it restores access to all your notes.",
                            ),
                        )
                    }
                }
                entries.isNotEmpty() -> {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            pendingMissingConfigDecision = PendingMissingConfigDecision(
                                noteCount = entries.size,
                            ),
                        )
                    }
                }
                else -> {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            mode = VaultMode.ONLINE,
                            screen = VaultScreen.SETUP,
                            inlineError = null,
                        )
                    }
                }
            }
        } catch (e: Exception) {
            driveApi.accessToken = null
            vaultFolders = null
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    inlineError = "Could not access your Google Drive. Please try logging in again.",
                    alertDialog = AlertDialogState(
                        title = "Connection error",
                        message = "Could not access your Google Drive (${e.message ?: "network error"}). Please try logging in again.",
                    ),
                )
            }
        }
    }

    fun confirmSetupOverOrphanedNotes() {
        _uiState.update {
            it.copy(
                pendingMissingConfigDecision = null,
                mode = VaultMode.ONLINE,
                screen = VaultScreen.SETUP,
            )
        }
    }

    fun switchToOfflineUnlock() {
        viewModelScope.launch {
            val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            if (meta == null || meta.configCipher.isBlank()) {
                _uiState.update { it.copy(hasTrustedDeviceMeta = false) }
                return@launch
            }
            if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                val ttl = meta.ttlDays
                runCatching { localVault.forgetDevice() }
                cachedBiometricIvB64 = null
                _uiState.update {
                    it.copy(
                        hasTrustedDeviceMeta = false,
                        trustedDevice = false,
                        biometricEnrolled = false,
                        screen = VaultScreen.LOGIN,
                        loginNotice = "Offline access on this device expired after $ttl days without Google sign-in. Please sign in with Google.",
                    )
                }
                return@launch
            }
            val bioEnrolled = hasValidBiometricEnrollment(meta)
            cachedBiometricIvB64 = if (bioEnrolled) meta.biometricIv else null
            driveApi.accessToken = null
            _uiState.update {
                it.copy(
                    mode = VaultMode.OFFLINE,
                    screen = VaultScreen.UNLOCK,
                    userEmail = meta.accountEmail,
                    username = meta.username,
                    fullName = meta.fullName,
                    lastSyncAt = meta.lastSyncAt,
                    biometricEnrolled = bioEnrolled,
                    inlineError = null,
                )
            }
        }
    }

    fun switchToOnlineLogin() {
        driveApi.accessToken = null
        clearPendingUnlockContexts()
        _uiState.update {
            it.copy(
                mode = VaultMode.ONLINE,
                screen = VaultScreen.LOGIN,
                inlineError = null,
                pendingTotpChallenge = null,
                pendingRecoveryReset = null,
            )
        }
    }

    // ---- New User Setup -----------------------------------------------------

    fun completeSetup(
        masterPassword: String,
        confirmPassword: String,
        trustDevice: Boolean,
    ) {
        val ruleError = PasswordRules.validateMasterPassword(masterPassword)
        if (ruleError != null) {
            _uiState.update { it.copy(inlineError = ruleError) }
            return
        }
        if (masterPassword != confirmPassword) {
            _uiState.update { it.copy(inlineError = "The two passwords do not match.") }
            return
        }
        val folders = vaultFolders
        if (folders == null) {
            _uiState.update { it.copy(inlineError = "Google Drive session is not ready. Please sign in again.") }
            return
        }

        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch
            _uiState.update { it.copy(busyMessage = "Setting up your account...", inlineError = null) }
            val masterChars = masterPassword.toCharArray()
            val generatedFilePassword = UUID.randomUUID().toString()
            val fpChars = generatedFilePassword.toCharArray()
            try {
                val configObj = ConfigJson(file_password = generatedFilePassword)
                val configJsonStr = VaultJson.encodeToString(ConfigJson.serializer(), configObj)
                val initialSettings = SettingsJson()
                val settingsJsonStr = initialSettings.toCanonicalJsonString()

                val (configCipher, settingsCipher) = withContext(Dispatchers.Default) {
                    val cCipher = crypto.encryptVerified(configJsonStr, masterChars)
                    val sCipher = crypto.encryptVerified(settingsJsonStr, fpChars)
                    cCipher to sCipher
                }

                val cfgMeta = NoteExport.appMetaProps("config")
                val setMeta = NoteExport.appMetaProps("settings")
                driveApi.upsertTextFile(
                    name = CONFIG_FILE_NAME,
                    content = configCipher,
                    parentId = folders.config,
                    appProperties = cfgMeta.create,
                    updateAppProperties = cfgMeta.update,
                )
                driveApi.upsertTextFile(
                    name = SETTINGS_FILE_NAME,
                    content = settingsCipher,
                    parentId = folders.config,
                    appProperties = setMeta.create,
                    updateAppProperties = setMeta.update,
                )

                setFilePassword(fpChars.copyOf())
                applySettingsToSession(initialSettings)
                sessionSecurity.startSession()

                // Generate 10 uniform 16-digit recovery codes right away.
                _uiState.update { it.copy(busyMessage = "Generating recovery codes...") }
                val generatedCodes = runCatching {
                    createRecoveryCodesOnDrive(folders.recovery, configJsonStr)
                }.getOrNull()

                // Initialize offline vault if requested.
                var trustedNow = false
                var syncedAtNow: Long? = null
                if (trustDevice) {
                    runCatching {
                        localVault.forgetDevice()
                        val now = System.currentTimeMillis()
                        val currentState = _uiState.value
                        localVault.saveTrustedConfigAndSettings(
                            accountEmail = currentState.userEmail,
                            username = currentState.username,
                            fullName = currentState.fullName,
                            configCipher = configCipher,
                            settingsCipher = settingsCipher,
                            ttlDays = LocalVaultRepository.resolveTtlDays(initialSettings),
                            maxFileMb = LocalVaultRepository.resolveMaxOfflineFileMb(initialSettings),
                            deviceEpoch = initialSettings.device_epoch ?: 0,
                            totpEnabled = false,
                            lastSyncAt = now,
                        )
                        localVault.writeEncryptedManifest(
                            manifest = VaultManifest(
                                schemaVersion = 1,
                                syncedAt = now,
                                totpEnabled = false,
                                entries = emptyList(),
                            ),
                            filePassword = requireFilePassword(),
                        )
                        trustedNow = true
                        syncedAtNow = now
                    }
                }

                val usernameNow = _uiState.value.username
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        mode = VaultMode.ONLINE,
                        settings = initialSettings,
                        trustedDevice = trustedNow,
                        hasTrustedDeviceMeta = trustedNow || it.hasTrustedDeviceMeta,
                        trustedAccountEmail = if (trustedNow) it.userEmail else it.trustedAccountEmail,
                        lastSyncAt = syncedAtNow,
                        entries = emptyList(),
                        openNote = null,
                        totpVerified = false,
                    )
                }

                if (generatedCodes != null) {
                    pendingRecoveryCommit = PendingRecoveryCommitContext(
                        oldFiles = generatedCodes.second,
                        fromSetup = true,
                        fromReset = false,
                    )
                    _uiState.update {
                        it.copy(
                            screen = VaultScreen.RECOVERY_CODES,
                            recoveryCodesFlow = RecoveryCodesFlowState(
                                codes = generatedCodes.first,
                                oldFilesCount = generatedCodes.second.size,
                                filename = PasswordRules.recoveryCodesFilename(usernameNow),
                                mandatory = true,
                                fromSetup = true,
                            ),
                        )
                    }
                } else {
                    _uiState.update {
                        it.copy(
                            screen = VaultScreen.MAIN,
                            mandatoryRecoveryReminder = MandatoryRecoveryReminder(remainingCount = 0),
                        )
                    }
                }
            } catch (e: Exception) {
                val msg = if (e.message == "ENCRYPT_VERIFY_FAILED") {
                    "Could not securely create your account (encryption self-check failed). Please try again."
                } else {
                    "Something went wrong creating your account. Please try again."
                }
                _uiState.update { it.copy(busyMessage = null, inlineError = msg) }
            } finally {
                Arrays.fill(masterChars, '\u0000')
                Arrays.fill(fpChars, '\u0000')
            }
        }
    }

    // ---- Unlock (Online / Offline / Recovery Code) --------------------------

    fun unlockWithMasterPassword(
        input: String,
        trustDevice: Boolean = _uiState.value.defaultTrustDeviceChecked,
    ) {
        if (input.isEmpty()) return
        val mode = _uiState.value.mode
        if (mode == VaultMode.OFFLINE) {
            unlockOfflineWithMasterPassword(input)
        } else {
            unlockOnlineWithInput(input, trustDevice)
        }
    }

    private fun unlockOnlineWithInput(input: String, trustDevice: Boolean) {
        val folders = vaultFolders
        if (folders == null) {
            _uiState.update { it.copy(inlineError = "Google Drive session is not ready. Please sign in again.") }
            return
        }

        if (PasswordRules.isRecoveryCodeFormat(input)) {
            startRecoveryCodeUnlock(input, folders)
            return
        }

        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch
            _uiState.update { it.copy(busyMessage = "Unlocking...", inlineError = null) }
            val masterChars = input.toCharArray()
            try {
                val loaded = loadConfigJsonSafe(folders, masterChars)
                val fpChars = loaded.config.file_password.toCharArray()

                // Fail-closed settings.json loading so TOTP can never be silently dropped.
                val settingsFile = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
                var settings = SettingsJson()
                var settingsCipher: String? = null
                if (settingsFile != null) {
                    val dlCipher = try {
                        driveApi.downloadText(settingsFile.id)
                    } catch (e: Exception) {
                        Arrays.fill(fpChars, '\u0000')
                        throw IllegalStateException("SETTINGS_LOAD_FAILED", e)
                    }
                    val decryptedSettings = withContext(Dispatchers.Default) {
                        runCatching {
                            val plain = crypto.decryptData(dlCipher, fpChars)
                            VaultJson.decodeFromString(SettingsJson.serializer(), plain)
                        }.getOrNull()
                    }
                    if (decryptedSettings != null) {
                        settings = decryptedSettings
                        settingsCipher = dlCipher
                    } else {
                        // Only tolerate unreadable settings.json when duplicate config.json copies
                        // exist and another opened key decrypts settings.json without TOTP enabled.
                        val matchedNonTotpOther = withContext(Dispatchers.Default) {
                            loaded.otherOpenedKeys.any { otherKey ->
                                val otherChars = otherKey.toCharArray()
                                try {
                                    val plain = crypto.decryptData(dlCipher, otherChars)
                                    val parsed = VaultJson.decodeFromString(SettingsJson.serializer(), plain)
                                    parsed.totp?.enabled != true
                                } catch (_: Exception) {
                                    false
                                } finally {
                                    Arrays.fill(otherChars, '\u0000')
                                }
                            }
                        }
                        if (matchedNonTotpOther) {
                            settings = SettingsJson()
                            settingsCipher = null
                        } else {
                            Arrays.fill(fpChars, '\u0000')
                            throw IllegalStateException("SETTINGS_LOAD_FAILED")
                        }
                    }
                }

                val totpCfg = settings.totp
                if (totpCfg != null && totpCfg.enabled) {
                    if (totpCfg.secret.isBlank()) {
                        Arrays.fill(fpChars, '\u0000')
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                inlineError = "Two-Factor Authentication settings are invalid. Please use a recovery code to restore access.",
                            )
                        }
                        return@launch
                    }
                    clearPendingUnlockContexts()
                    onlineTotpFailedAttempts = 0
                    pendingOnlineUnlock = PendingOnlineUnlockContext(
                        filePassword = fpChars,
                        configCipher = loaded.configCipher,
                        settingsCipher = settingsCipher,
                        settings = settings,
                        trustDevice = trustDevice,
                    )
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            pendingTotpChallenge = PendingTotpChallenge(
                                isOffline = false,
                                forReconnect = false,
                                remainingAttempts = LocalVaultRepository.MAX_FAILED_TOTP_ATTEMPTS,
                            ),
                        )
                    }
                    return@launch
                }

                finalizeOnlineUnlock(
                    filePassword = fpChars,
                    configCipher = loaded.configCipher,
                    settingsCipher = settingsCipher,
                    settings = settings,
                    trustDevice = trustDevice,
                    totpVerified = false,
                )
            } catch (e: Exception) {
                val msg = when (e.message) {
                    "DECRYPT_FAILED" -> "Decryption failed. Please check your master password."
                    "NO_CONFIG" -> "Your config file is missing. Enter one of your recovery codes to restore access to your notes."
                    "SETTINGS_LOAD_FAILED" -> "Could not load your encrypted settings from Google Drive. Please try again."
                    else -> "Something went wrong. Please try again."
                }
                _uiState.update { it.copy(busyMessage = null, inlineError = msg) }
            } finally {
                Arrays.fill(masterChars, '\u0000')
            }
        }
    }

    private suspend fun finalizeOnlineUnlock(
        filePassword: CharArray,
        configCipher: String,
        settingsCipher: String?,
        settings: SettingsJson,
        trustDevice: Boolean,
        totpVerified: Boolean,
    ) {
        val folders = vaultFolders ?: run {
            Arrays.fill(filePassword, '\u0000')
            return
        }

        setFilePassword(filePassword)
        applySettingsToSession(settings)
        sessionSecurity.startSession()

        val currentState = _uiState.value
        val existingMeta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
        val trustedForThis = existingMeta != null &&
            existingMeta.configCipher.isNotBlank() &&
            sameEmail(existingMeta.accountEmail, currentState.userEmail)
        val revokedRemotely = trustedForThis && (
            LocalVaultRepository.isDeviceEpochRevoked(existingMeta, settings) ||
                runCatching { localVault.isDeviceRevoked(settings).revoked }.getOrDefault(false)
            )

        var trustedNow = false
        var lastSyncNow: Long? = null
        var syncNotice: String? = null
        var needReplacePrompt: PendingReplaceTrustedAccount? = null
        var syncedEntries: List<DriveFileEntry>? = null

        if (trustDevice) {
            if (
                existingMeta != null &&
                existingMeta.accountEmail.isNotBlank() &&
                !sameEmail(existingMeta.accountEmail, currentState.userEmail)
            ) {
                pendingReplaceAccount = PendingReplaceAccountContext(
                    source = ReplaceAccountSource.UNLOCK,
                    configCipher = configCipher,
                    settingsCipher = settingsCipher,
                    settings = settings,
                    totpEnabled = settings.totp?.enabled == true,
                )
                needReplacePrompt = PendingReplaceTrustedAccount(
                    existingEmail = existingMeta.accountEmail,
                    newEmail = currentState.userEmail,
                    source = ReplaceAccountSource.UNLOCK,
                )
            } else {
                try {
                    if (revokedRemotely) {
                        localVault.forgetDevice()
                        cachedBiometricIvB64 = null
                    }
                    _uiState.update { it.copy(busyMessage = "Syncing offline vault...") }
                    val remoteEntries = driveApi.listChildrenForSync(folders.entries)
                    val syncResult = localVault.syncVaultFromDrive(
                        filePassword = requireFilePassword(),
                        configCipher = configCipher,
                        settingsCipher = settingsCipher,
                        settingsJson = settings,
                        accountEmail = currentState.userEmail,
                        username = currentState.username,
                        fullName = currentState.fullName,
                        entriesList = remoteEntries,
                        downloadFn = { id, entry -> driveApi.downloadTextWithSizeHint(id, entry.size) },
                        downloadWithRateLimitFn = { id, entry, onRateLimit ->
                            driveApi.downloadTextWithSizeHint(id, entry.size, onRateLimit)
                        },
                        onProgress = { progress ->
                            _uiState.update { it.copy(syncProgress = progress) }
                        },
                        totpEnabled = settings.totp?.enabled == true,
                    )
                    syncedEntries = syncResult.manifest.entries
                    trustedNow = true
                    lastSyncNow = System.currentTimeMillis()
                    if (revokedRemotely) {
                        syncNotice = "This device was revoked remotely — refreshed offline cache."
                    }
                } catch (_: Exception) {
                    trustedNow = !revokedRemotely && trustedForThis
                    lastSyncNow = if (trustedNow) existingMeta?.lastSyncAt else null
                    syncNotice = "Could not finish syncing offline vault right now. Retry from Settings."
                }
            }
        } else if (revokedRemotely || trustedForThis) {
            runCatching { localVault.forgetDevice() }
            cachedBiometricIvB64 = null
            trustedNow = false
            lastSyncNow = null
        }

        val entries = syncedEntries
            ?: runCatching { driveApi.listChildrenForSync(folders.entries) }.getOrDefault(emptyList())
        val updatedMeta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
        val bioEnrolled = trustedNow && hasValidBiometricEnrollment(updatedMeta)
        cachedBiometricIvB64 = if (bioEnrolled) updatedMeta?.biometricIv else null

        _uiState.update {
            it.copy(
                busyMessage = null,
                syncProgress = null,
                screen = VaultScreen.MAIN,
                mode = VaultMode.ONLINE,
                settings = settings,
                totpVerified = totpVerified,
                trustedDevice = trustedNow,
                hasTrustedDeviceMeta = updatedMeta != null && updatedMeta.configCipher.isNotBlank(),
                trustedAccountEmail = updatedMeta?.accountEmail,
                biometricEnrolled = bioEnrolled,
                lastSyncAt = lastSyncNow,
                entries = entries,
                openNote = null,
                inlineError = null,
                toastMessage = syncNotice ?: it.toastMessage,
                pendingReplaceTrustedAccount = needReplacePrompt,
            )
        }

        checkMandatoryRecoveryReminder(folders.recovery)
    }

    fun confirmReplaceTrustedAccount(replace: Boolean) {
        val ctx = pendingReplaceAccount ?: return
        pendingReplaceAccount = null
        _uiState.update { it.copy(pendingReplaceTrustedAccount = null) }
        if (!replace) return

        viewModelScope.launch {
            val folders = vaultFolders ?: return@launch
            val fp = filePasswordChars ?: return@launch
            _uiState.update { it.copy(busyMessage = "Syncing offline vault...", isSyncing = true) }
            try {
                localVault.forgetDevice()
                cachedBiometricIvB64 = null
                val cfgCipher = ctx.configCipher ?: run {
                    val cf = driveApi.findChild(folders.config, CONFIG_FILE_NAME)
                        ?: throw IllegalStateException("Missing config.json in Google Drive")
                    driveApi.downloadText(cf.id)
                }
                val setCipher = ctx.settingsCipher ?: run {
                    val sf = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
                    sf?.let { driveApi.downloadText(it.id) }
                }
                val effectiveSettings = ctx.settings ?: _uiState.value.settings
                val remoteEntries = driveApi.listChildrenForSync(folders.entries)
                val state = _uiState.value
                val syncResult = localVault.syncVaultFromDrive(
                    filePassword = fp,
                    configCipher = cfgCipher,
                    settingsCipher = setCipher,
                    settingsJson = effectiveSettings,
                    accountEmail = state.userEmail,
                    username = state.username,
                    fullName = state.fullName,
                    entriesList = remoteEntries,
                    downloadFn = { id, entry -> driveApi.downloadTextWithSizeHint(id, entry.size) },
                    downloadWithRateLimitFn = { id, entry, onRateLimit ->
                        driveApi.downloadTextWithSizeHint(id, entry.size, onRateLimit)
                    },
                    onProgress = { progress ->
                        _uiState.update { it.copy(syncProgress = progress) }
                    },
                    totpEnabled = effectiveSettings.totp?.enabled == true,
                )
                val now = System.currentTimeMillis()
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        syncProgress = null,
                        trustedDevice = true,
                        hasTrustedDeviceMeta = true,
                        trustedAccountEmail = state.userEmail,
                        biometricEnrolled = false,
                        lastSyncAt = now,
                        entries = syncResult.manifest.entries,
                        toastMessage = "Offline cache synced",
                    )
                }
                refreshHygieneStats()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        syncProgress = null,
                        alertDialog = AlertDialogState(
                            title = "Offline sync failed",
                            message = "Could not sync offline cache right now. Please try again.",
                        ),
                    )
                }
            }
        }
    }

    private fun unlockOfflineWithMasterPassword(password: String) {
        if (PasswordRules.isRecoveryCodeFormat(password)) {
            _uiState.update {
                it.copy(
                    inlineError = "Recovery codes require an internet connection. Tap Sign in with Google first.",
                )
            }
            return
        }

        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch
            _uiState.update { it.copy(busyMessage = "Unlocking...", inlineError = null) }
            val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            if (meta == null || meta.configCipher.isBlank()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        hasTrustedDeviceMeta = false,
                    )
                }
                return@launch
            }
            if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                val ttlDays = meta.ttlDays
                runCatching { localVault.forgetDevice() }
                cachedBiometricIvB64 = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        hasTrustedDeviceMeta = false,
                        trustedDevice = false,
                        biometricEnrolled = false,
                        loginNotice = "Offline access on this device expired after $ttlDays days without Google sign-in. Please sign in with Google.",
                    )
                }
                return@launch
            }

            val pwdChars = password.toCharArray()
            val decodedConfig = try {
                withContext(Dispatchers.Default) {
                    runCatching {
                        val plain = crypto.decryptData(meta.configCipher, pwdChars)
                        val cfg = VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                        cfg.takeIf { it.file_password.isNotBlank() }
                    }.getOrNull()
                }
            } finally {
                Arrays.fill(pwdChars, '\u0000')
            }

            if (decodedConfig == null) {
                val (attempts, wiped) = localVault.recordFailedMasterAttempt()
                if (wiped) {
                    cachedBiometricIvB64 = null
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            screen = VaultScreen.LOGIN,
                            mode = VaultMode.ONLINE,
                            hasTrustedDeviceMeta = false,
                            trustedDevice = false,
                            biometricEnrolled = false,
                            loginNotice = "Offline vault cleared after ${LocalVaultRepository.MAX_FAILED_MASTER_ATTEMPTS} failed unlock attempts.",
                            alertDialog = AlertDialogState(
                                title = "Offline vault cleared",
                                message = "Too many failed attempts. Offline data on this device was cleared. Please sign in with Google.",
                            ),
                        )
                    }
                } else {
                    val remaining = LocalVaultRepository.MAX_FAILED_MASTER_ATTEMPTS - attempts
                    val errText = if (attempts >= 7) {
                        "Wrong master password. $remaining attempts remaining before offline data on this device is cleared."
                    } else {
                        "Wrong master password."
                    }
                    _uiState.update { it.copy(busyMessage = null, inlineError = errText) }
                }
                return@launch
            }

            localVault.resetFailedMasterAttempts()
            val fpChars = decodedConfig.file_password.toCharArray()
            continueOfflineUnlockWithFilePassword(meta = meta, filePassword = fpChars)
        }
    }

    private suspend fun continueOfflineUnlockWithFilePassword(
        meta: TrustedDeviceMeta,
        filePassword: CharArray,
    ) {
        // Fail-closed decryption of cached settings.json (if present).
        var settings = SettingsJson()
        if (!meta.settingsCipher.isNullOrBlank()) {
            val parsedSettings = withContext(Dispatchers.Default) {
                runCatching {
                    val plain = crypto.decryptData(meta.settingsCipher, filePassword)
                    VaultJson.decodeFromString(SettingsJson.serializer(), plain)
                }.getOrNull()
            }
            if (parsedSettings == null) {
                Arrays.fill(filePassword, '\u0000')
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Could not decrypt offline settings. Please sign in with Google to re-sync.",
                    )
                }
                return
            }
            settings = parsedSettings
        }

        // Fail-closed decryption of vault_manifest.
        val manifest = withContext(Dispatchers.Default) {
            runCatching { localVault.readDecryptedManifest(filePassword) }.getOrNull()
        }
        if (manifest == null) {
            Arrays.fill(filePassword, '\u0000')
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    inlineError = "Could not decrypt offline vault. Please sign in with Google to re-sync.",
                )
            }
            return
        }

        // Cross-check TOTP integrity across settings, metadata hint, and manifest.
        val totpRequired = (settings.totp?.enabled == true) ||
            meta.totpEnabledHint ||
            manifest.totpEnabled
        if (totpRequired) {
            if (settings.totp?.secret.isNullOrBlank()) {
                Arrays.fill(filePassword, '\u0000')
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Two-Factor Authentication data is missing or invalid. Please sign in with Google.",
                    )
                }
                return
            }
            clearPendingUnlockContexts()
            pendingOfflineUnlock = PendingOfflineUnlockContext(
                filePassword = filePassword,
                meta = meta,
                settings = settings,
                manifest = manifest,
            )
            val remaining = (LocalVaultRepository.MAX_FAILED_TOTP_ATTEMPTS - meta.failedTotpAttempts)
                .coerceAtLeast(1)
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    pendingTotpChallenge = PendingTotpChallenge(
                        isOffline = true,
                        forReconnect = false,
                        remainingAttempts = remaining,
                    ),
                )
            }
            return
        }

        enterOfflineMain(
            filePassword = filePassword,
            meta = meta,
            settings = settings,
            manifest = manifest,
            totpVerified = false,
        )
    }

    private fun enterOfflineMain(
        filePassword: CharArray,
        meta: TrustedDeviceMeta,
        settings: SettingsJson,
        manifest: VaultManifest,
        totpVerified: Boolean,
    ) {
        setFilePassword(filePassword)
        applySettingsToSession(settings)
        sessionSecurity.startSession()

        val bioEnrolled = hasValidBiometricEnrollment(meta)
        cachedBiometricIvB64 = if (bioEnrolled) meta.biometricIv else null

        _uiState.update {
            it.copy(
                busyMessage = null,
                screen = VaultScreen.MAIN,
                mode = VaultMode.OFFLINE,
                trustedDevice = true,
                hasTrustedDeviceMeta = true,
                trustedAccountEmail = meta.accountEmail,
                userEmail = meta.accountEmail,
                username = meta.username,
                fullName = meta.fullName,
                lastSyncAt = meta.lastSyncAt,
                settings = settings,
                totpVerified = totpVerified,
                biometricEnrolled = bioEnrolled,
                entries = manifest.entries,
                openNote = null,
                inlineError = null,
            )
        }

        if (networkMonitor.isOnline.value) {
            connectAndSyncOnline(appContext, silentOnly = true)
        }
    }

    // ---- TOTP Challenge Submission (Online, Offline, Reconnect) -------------

    fun submitTotpCode(code: String) {
        val challenge = _uiState.value.pendingTotpChallenge ?: return
        val normalized = code.replace(Regex("[\\s-]+"), "")

        viewModelScope.launch {
            val totpCfg: TotpConfig? = when {
                challenge.forReconnect -> pendingReconnect?.driveSettings?.totp
                challenge.isOffline -> pendingOfflineUnlock?.settings?.totp
                else -> pendingOnlineUnlock?.settings?.totp
            }
            if (totpCfg == null || totpCfg.secret.isBlank()) {
                cancelTotpChallenge()
                return@launch
            }

            val valid = runCatching {
                TotpEngine.verifyTotp(
                    secret = totpCfg.secret,
                    code = normalized,
                    period = totpCfg.period.takeIf { it > 0 } ?: TotpEngine.DEFAULT_TOTP_PERIOD,
                    digits = totpCfg.digits.takeIf { it in 1..10 } ?: TotpEngine.DEFAULT_TOTP_DIGITS,
                )
            }.getOrDefault(false)

            if (valid) {
                if (challenge.isOffline || challenge.forReconnect) {
                    runCatching { localVault.resetFailedTotpAttempts() }
                }
                _uiState.update { it.copy(pendingTotpChallenge = null) }

                when {
                    challenge.forReconnect -> {
                        val ctx = pendingReconnect ?: return@launch
                        pendingReconnect = null
                        _uiState.update { it.copy(totpVerified = true) }
                        finishOnlineReconnectSync(ctx)
                    }
                    challenge.isOffline -> {
                        val ctx = pendingOfflineUnlock ?: return@launch
                        pendingOfflineUnlock = null
                        enterOfflineMain(
                            filePassword = ctx.filePassword,
                            meta = ctx.meta,
                            settings = ctx.settings,
                            manifest = ctx.manifest,
                            totpVerified = true,
                        )
                    }
                    else -> {
                        val ctx = pendingOnlineUnlock ?: return@launch
                        pendingOnlineUnlock = null
                        finalizeOnlineUnlock(
                            filePassword = ctx.filePassword,
                            configCipher = ctx.configCipher,
                            settingsCipher = ctx.settingsCipher,
                            settings = ctx.settings,
                            trustDevice = ctx.trustDevice,
                            totpVerified = true,
                        )
                    }
                }
                return@launch
            }

            val attempts: Int
            val lockedOut: Boolean
            if (challenge.isOffline || challenge.forReconnect) {
                val (a, l) = localVault.recordFailedTotpAttempt()
                attempts = a
                lockedOut = l
            } else {
                onlineTotpFailedAttempts++
                attempts = onlineTotpFailedAttempts
                lockedOut = attempts >= LocalVaultRepository.MAX_FAILED_TOTP_ATTEMPTS
            }

            if (lockedOut) {
                _uiState.update { it.copy(pendingTotpChallenge = null) }
                clearPendingUnlockContexts()
                if (challenge.forReconnect) {
                    driveApi.accessToken = null
                    _uiState.update {
                        it.copy(
                            alertDialog = AlertDialogState(
                                title = "Two-Factor Authentication",
                                message = "Too many invalid authenticator codes. Please sign in again later.",
                            ),
                        )
                    }
                    logout(forceLogin = true)
                } else {
                    _uiState.update {
                        it.copy(
                            alertDialog = AlertDialogState(
                                title = "Two-Factor Authentication",
                                message = "Too many invalid 2FA codes. Please unlock again.",
                            ),
                        )
                    }
                    logout(forceLogin = !challenge.isOffline)
                }
            } else {
                val remaining = (LocalVaultRepository.MAX_FAILED_TOTP_ATTEMPTS - attempts).coerceAtLeast(1)
                _uiState.update {
                    it.copy(
                        pendingTotpChallenge = challenge.copy(
                            remainingAttempts = remaining,
                            error = "Invalid 6-digit code ($remaining attempts remaining).",
                        ),
                    )
                }
            }
        }
    }

    fun cancelTotpChallenge() {
        val wasReconnect = _uiState.value.pendingTotpChallenge?.forReconnect == true
        _uiState.update { it.copy(pendingTotpChallenge = null) }
        clearPendingUnlockContexts()
        if (wasReconnect) {
            driveApi.accessToken = null
            _uiState.update { it.copy(isSyncing = false, busyMessage = null) }
        }
    }

    // ---- Recovery Code Unlock & Master Password Reset -----------------------

    private fun startRecoveryCodeUnlock(code: String, folders: VaultFolders) {
        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch
            _uiState.update { it.copy(busyMessage = "Checking recovery codes...", inlineError = null) }
            val codeChars = code.toCharArray()
            try {
                val recoveryFiles = driveApi.listChildren(folders.recovery)
                    .filter { it.name != ONE_RECOVERY_LEFT_MARKER }
                if (recoveryFiles.isEmpty()) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            alertDialog = AlertDialogState(
                                title = "No recovery codes",
                                message = "Sorry, you're out of luck - you don't have any recovery codes left. Try your best to remember your master password!!",
                            ),
                        )
                    }
                    logout(forceLogin = true)
                    return@launch
                }

                _uiState.update { it.copy(busyMessage = "Verifying recovery code...") }
                var matchedFile: DriveFileEntry? = null
                var matchedConfig: ConfigJson? = null
                for (file in recoveryFiles) {
                    val cipher = driveApi.downloadText(file.id)
                    val parsed = withContext(Dispatchers.Default) {
                        runCatching {
                            val plain = crypto.decryptData(cipher, codeChars)
                            VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                                .takeIf { it.file_password.isNotBlank() }
                        }.getOrNull()
                    }
                    if (parsed != null) {
                        matchedFile = file
                        matchedConfig = parsed
                        break
                    }
                }

                if (matchedFile == null || matchedConfig == null) {
                    _uiState.update {
                        it.copy(busyMessage = null, inlineError = "Invalid recovery code.")
                    }
                    return@launch
                }

                val fpChars = matchedConfig.file_password.toCharArray()
                var currentSettings: SettingsJson? = null
                var currentSettingsCipher: String? = null
                runCatching {
                    val sf = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
                    if (sf != null) {
                        val sc = driveApi.downloadText(sf.id)
                        val dec = withContext(Dispatchers.Default) {
                            val plain = crypto.decryptData(sc, fpChars)
                            VaultJson.decodeFromString(SettingsJson.serializer(), plain)
                        }
                        currentSettings = dec
                        currentSettingsCipher = sc
                    }
                }

                clearPendingUnlockContexts()
                pendingRecovery = PendingRecoveryContext(
                    matchedFile = matchedFile,
                    allRecoveryFiles = recoveryFiles,
                    filePassword = fpChars,
                    currentSettings = currentSettings,
                    currentSettingsCipher = currentSettingsCipher,
                )

                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        pendingRecoveryReset = PendingRecoveryReset(
                            remainingCodesAfterUse = (recoveryFiles.size - 1).coerceAtLeast(0),
                            totpCurrentlyEnabled = currentSettings?.totp?.enabled == true,
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(busyMessage = null, inlineError = "Something went wrong. Please try again.")
                }
            } finally {
                Arrays.fill(codeChars, '\u0000')
            }
        }
    }

    fun confirmRecoveryPasswordReset(
        newMasterPassword: String,
        confirmMasterPassword: String,
        disableTotp: Boolean,
    ) {
        val ctx = pendingRecovery ?: return
        val folders = vaultFolders ?: return

        val ruleError = PasswordRules.validateMasterPassword(newMasterPassword)
        if (ruleError != null) {
            _uiState.update {
                it.copy(pendingRecoveryReset = it.pendingRecoveryReset?.copy(error = ruleError))
            }
            return
        }
        if (newMasterPassword != confirmMasterPassword) {
            _uiState.update {
                it.copy(
                    pendingRecoveryReset = it.pendingRecoveryReset?.copy(
                        error = "The two passwords do not match.",
                    ),
                )
            }
            return
        }

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Resetting master password...",
                    pendingRecoveryReset = it.pendingRecoveryReset?.copy(error = null),
                )
            }
            val newMasterChars = newMasterPassword.toCharArray()
            try {
                val configJsonStr = VaultJson.encodeToString(
                    ConfigJson.serializer(),
                    ConfigJson(file_password = String(ctx.filePassword)),
                )
                val newConfigCipher = withContext(Dispatchers.Default) {
                    crypto.encryptVerified(configJsonStr, newMasterChars)
                }
                val cfgMeta = NoteExport.appMetaProps("config")
                driveApi.upsertTextFile(
                    name = CONFIG_FILE_NAME,
                    content = newConfigCipher,
                    parentId = folders.config,
                    appProperties = cfgMeta.create,
                    updateAppProperties = cfgMeta.update,
                )

                var updatedSettings = ctx.currentSettings
                var updatedSettingsCipher = ctx.currentSettingsCipher
                if (disableTotp && ctx.currentSettings != null) {
                    val nextSettings = ctx.currentSettings.copy(totp = null)
                    val nextCipher = withContext(Dispatchers.Default) {
                        crypto.encryptVerified(nextSettings.toCanonicalJsonString(), ctx.filePassword)
                    }
                    val setMeta = NoteExport.appMetaProps("settings")
                    driveApi.upsertTextFile(
                        name = SETTINGS_FILE_NAME,
                        content = nextCipher,
                        parentId = folders.config,
                        appProperties = setMeta.create,
                        updateAppProperties = setMeta.update,
                    )
                    updatedSettings = nextSettings
                    updatedSettingsCipher = nextCipher
                }

                // Update local trusted cache if this device is trusted for this account.
                val email = _uiState.value.userEmail
                if (email.isNotBlank() && runCatching { localVault.isDeviceTrustedFor(email) }.getOrDefault(false)) {
                    runCatching {
                        localVault.cacheUpdatedConfig(
                            filePassword = ctx.filePassword,
                            configCipher = newConfigCipher,
                            settingsCipher = if (disableTotp) updatedSettingsCipher else null,
                            settingsJson = if (disableTotp) updatedSettings else null,
                            totpEnabled = if (disableTotp) false else null,
                        )
                    }
                }

                val remainingAfterUse = ctx.allRecoveryFiles.size - 1
                _uiState.update { it.copy(pendingRecoveryReset = null) }

                if (remainingAfterUse <= 1) {
                    // Must generate 10 new recovery codes BEFORE exhausting the used recovery file!
                    setFilePassword(ctx.filePassword.copyOf())
                    pendingRecovery = null
                    Arrays.fill(ctx.filePassword, '\u0000')

                    _uiState.update { it.copy(busyMessage = "Generating new recovery codes...") }
                    val generated = runCatching {
                        createRecoveryCodesOnDrive(folders.recovery, configJsonStr)
                    }.getOrNull()

                    if (generated != null) {
                        pendingRecoveryCommit = PendingRecoveryCommitContext(
                            oldFiles = generated.second,
                            fromSetup = false,
                            fromReset = true,
                            usedRecoveryFileId = ctx.matchedFile.id,
                        )
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                screen = VaultScreen.RECOVERY_CODES,
                                recoveryCodesFlow = RecoveryCodesFlowState(
                                    codes = generated.first,
                                    oldFilesCount = generated.second.size,
                                    filename = PasswordRules.recoveryCodesFilename(_uiState.value.username),
                                    mandatory = true,
                                    fromReset = true,
                                ),
                            )
                        }
                    } else {
                        // Generation failed: do NOT delete the used recovery file so user is never locked out.
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                alertDialog = AlertDialogState(
                                    title = "Master password reset",
                                    message = "Your master password has been reset. New recovery codes could not be generated, " +
                                        "so the recovery code you just used was NOT used up and still works. " +
                                        "Please generate new recovery codes after you log in.",
                                ),
                            )
                        }
                        logout(forceLogin = true)
                    }
                    return@launch
                }

                // >= 2 codes remaining: exhaust used code and return to login.
                var exhausted = true
                try {
                    driveApi.deleteFile(ctx.matchedFile.id)
                } catch (delErr: Exception) {
                    if (delErr !is DriveApiException || delErr.statusCode != 404) {
                        exhausted = false
                    }
                }

                pendingRecovery = null
                Arrays.fill(ctx.filePassword, '\u0000')

                val msg = if (exhausted) {
                    "Recovery code used successfully and exhausted. Your master password has been reset. You can now use your new master password to login."
                } else {
                    "Your master password has been reset. You can now use your new master password to login. However, this recovery code could not be marked as used, so please regenerate your recovery codes after logging in."
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(title = "Master password reset", message = msg),
                    )
                }
                logout(forceLogin = true)
            } catch (e: Exception) {
                val msg = if (e.message == "ENCRYPT_VERIFY_FAILED") {
                    "Could not securely reset your password (encryption self-check failed). Your old config was left untouched and your recovery code was not used up."
                } else {
                    "Something went wrong resetting your password. Your recovery code was not used up - please try again."
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        pendingRecoveryReset = null,
                        alertDialog = AlertDialogState(title = "Reset failed", message = msg),
                    )
                }
                logout(forceLogin = true)
            } finally {
                Arrays.fill(newMasterChars, '\u0000')
            }
        }
    }

    fun cancelRecoveryReset() {
        _uiState.update { it.copy(pendingRecoveryReset = null) }
        logout(forceLogin = true)
    }

    // ---- Hardware Biometric Quick-Unlock & Enrollment -----------------------

    /**
     * Prepares a Class-3 biometric decryption [Cipher] for `BiometricPrompt.CryptoObject`.
     * If Android permanently invalidated the Keystore key (e.g., new fingerprint enrolled),
     * wipes the stale key & wrapped blob and prompts the user to unlock with their Master Password.
     */
    fun prepareBiometricUnlockCipher(): Cipher? {
        val ivB64 = cachedBiometricIvB64
        if (ivB64.isNullOrBlank()) {
            _uiState.update {
                it.copy(
                    biometricEnrolled = false,
                    inlineError = "Biometric unlock is not enabled on this device. Please use your Master Password.",
                )
            }
            return null
        }

        return try {
            val iv = Base64.getDecoder().decode(ivB64)
            keystore.prepareBiometricDecryptCipher(iv)
        } catch (_: BiometricKeyInvalidatedException) {
            handleBiometricKeyInvalidated()
            null
        } catch (_: KeyPermanentlyInvalidatedException) {
            handleBiometricKeyInvalidated()
            null
        } catch (_: Exception) {
            handleBiometricKeyInvalidated()
            null
        }
    }

    private fun handleBiometricKeyInvalidated() {
        runCatching { keystore.deleteBiometricKey() }
        cachedBiometricIvB64 = null
        viewModelScope.launch {
            runCatching { localVault.clearBiometricWrappedFilePassword() }
        }
        _uiState.update {
            it.copy(
                biometricEnrolled = false,
                inlineError = "Biometric unlock was reset because device fingerprints or lock screen changed. Please unlock with your Master Password.",
            )
        }
    }

    fun completeBiometricUnlock(
        authenticatedCipher: Cipher,
        masterPasswordInput: String? = null,
    ) {
        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch
            _uiState.update { it.copy(busyMessage = "Unlocking with biometrics...", inlineError = null) }
            val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            if (meta == null || meta.configCipher.isBlank()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        hasTrustedDeviceMeta = false,
                        biometricEnrolled = false,
                    )
                }
                return@launch
            }
            if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                val ttl = meta.ttlDays
                runCatching { localVault.forgetDevice() }
                cachedBiometricIvB64 = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        hasTrustedDeviceMeta = false,
                        trustedDevice = false,
                        biometricEnrolled = false,
                        loginNotice = "Offline access on this device expired after $ttl days without Google sign-in. Please sign in with Google.",
                    )
                }
                return@launch
            }

            val wrappedB64 = meta.biometricWrappedFilePassword
            if (wrappedB64.isNullOrBlank()) {
                handleBiometricKeyInvalidated()
                _uiState.update { it.copy(busyMessage = null) }
                return@launch
            }

            val decryptedBytes: ByteArray = try {
                val wrappedBytes = Base64.getDecoder().decode(wrappedB64)
                keystore.decryptWithCipher(authenticatedCipher, wrappedBytes)
            } catch (_: Exception) {
                handleBiometricKeyInvalidated()
                _uiState.update { it.copy(busyMessage = null) }
                return@launch
            }

            val fpChars: CharArray = try {
                utf8BytesToCharArray(decryptedBytes)
            } finally {
                Arrays.fill(decryptedBytes, 0.toByte())
            }

            // Optional hardened 2-factor local unlock: require Master Password alongside biometrics.
            val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            if (localPrefs.requireMasterWithBiometrics) {
                if (masterPasswordInput.isNullOrEmpty()) {
                    Arrays.fill(fpChars, '\u0000')
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            inlineError = "Enter your Master Password along with biometric verification.",
                        )
                    }
                    return@launch
                }
                val mpChars = masterPasswordInput.toCharArray()
                val matches = try {
                    withContext(Dispatchers.Default) {
                        runCatching {
                            val plain = crypto.decryptData(meta.configCipher, mpChars)
                            val cfg = VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                            val cfgChars = cfg.file_password.toCharArray()
                            try {
                                cfgChars.contentEquals(fpChars)
                            } finally {
                                Arrays.fill(cfgChars, '\u0000')
                            }
                        }.getOrDefault(false)
                    }
                } finally {
                    Arrays.fill(mpChars, '\u0000')
                }
                if (!matches) {
                    Arrays.fill(fpChars, '\u0000')
                    val (attempts, wiped) = localVault.recordFailedMasterAttempt()
                    if (wiped) {
                        cachedBiometricIvB64 = null
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                screen = VaultScreen.LOGIN,
                                hasTrustedDeviceMeta = false,
                                trustedDevice = false,
                                biometricEnrolled = false,
                                loginNotice = "Offline vault cleared after ${LocalVaultRepository.MAX_FAILED_MASTER_ATTEMPTS} failed unlock attempts.",
                            )
                        }
                    } else {
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                inlineError = "Wrong master password (${LocalVaultRepository.MAX_FAILED_MASTER_ATTEMPTS - attempts} attempts remaining).",
                            )
                        }
                    }
                    return@launch
                }
                localVault.resetFailedMasterAttempts()
            }

            continueOfflineUnlockWithFilePassword(meta = meta, filePassword = fpChars)
        }
    }

    fun prepareBiometricEnrollCipher(): Cipher {
        return keystore.prepareBiometricEncryptCipher()
    }

    fun completeBiometricEnroll(authenticatedCipher: Cipher) {
        viewModelScope.launch {
            val fp = filePasswordChars
            if (fp == null) {
                _uiState.update { it.copy(inlineError = "Unlock your vault first to enable biometrics.") }
                return@launch
            }
            val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            if (meta == null || !sameEmail(meta.accountEmail, _uiState.value.userEmail)) {
                _uiState.update {
                    it.copy(
                        alertDialog = AlertDialogState(
                            title = "Trusted device required",
                            message = "Enable \"Trust this device & Sync\" first before activating Biometric Quick-Unlock.",
                        ),
                    )
                }
                return@launch
            }

            val fpBytes = charArrayToUtf8Bytes(fp)
            try {
                val (iv, ciphertext) = keystore.encryptWithCipher(authenticatedCipher, fpBytes)
                val encoder = Base64.getEncoder()
                val ivB64 = encoder.encodeToString(iv)
                val wrappedB64 = encoder.encodeToString(ciphertext)
                val saved = localVault.saveBiometricWrappedFilePassword(wrappedB64, ivB64)
                if (saved) {
                    cachedBiometricIvB64 = ivB64
                    _uiState.update {
                        it.copy(
                            biometricEnrolled = true,
                            toastMessage = "Biometric Quick-Unlock enabled",
                        )
                    }
                    refreshHygieneStats()
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        alertDialog = AlertDialogState(
                            title = "Biometric enrollment failed",
                            message = e.message ?: "Could not enroll biometric unlock.",
                        ),
                    )
                }
            } finally {
                Arrays.fill(fpBytes, 0.toByte())
            }
        }
    }

    fun disableBiometricUnlock() {
        viewModelScope.launch {
            runCatching { keystore.deleteBiometricKey() }
            runCatching { localVault.clearBiometricWrappedFilePassword() }
            cachedBiometricIvB64 = null
            _uiState.update {
                it.copy(
                    biometricEnrolled = false,
                    toastMessage = "Biometric Quick-Unlock disabled",
                )
            }
            refreshHygieneStats()
        }
    }

    // ---- Automatic Silent Reconnect & Online Sync ---------------------------

    fun connectAndSyncOnline(context: Context, silentOnly: Boolean = false) {
        viewModelScope.launch {
            if (filePasswordChars == null) return@launch
            if (!reconnectMutex.tryLock()) return@launch
            try {
                val currentMode = _uiState.value.mode
                if (currentMode == VaultMode.ONLINE) {
                    syncOnlineVaultNow(silentOnly = silentOnly)
                    return@launch
                }

                _uiState.update {
                    it.copy(
                        isSyncing = true,
                        busyMessage = if (!silentOnly) "Connecting to Google Drive..." else null,
                    )
                }
                sessionSecurity.suspendTimers()
                val authResult = try {
                    authManager.authorize(context)
                } finally {
                    sessionSecurity.resumeTimers()
                }

                when (authResult) {
                    is AuthResult.Authorized -> {
                        completeOnlineReconnectWithTokenLocked(authResult.accessToken, silentOnly)
                    }
                    is AuthResult.NeedsResolution -> {
                        if (!silentOnly) {
                            pendingAuthForReconnect = true
                            _uiState.update {
                                it.copy(
                                    busyMessage = null,
                                    isSyncing = false,
                                    pendingAuthIntent = authResult.pendingIntent,
                                )
                            }
                        } else {
                            _uiState.update { it.copy(busyMessage = null, isSyncing = false) }
                        }
                    }
                    is AuthResult.Failed -> {
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                isSyncing = false,
                                toastMessage = if (!silentOnly) {
                                    "Could not connect to Google Drive. Staying in offline mode."
                                } else {
                                    it.toastMessage
                                },
                            )
                        }
                    }
                }
            } finally {
                reconnectMutex.unlock()
            }
        }
    }

    private suspend fun completeOnlineReconnectWithToken(token: String, silentOnly: Boolean) {
        reconnectMutex.withLock {
            completeOnlineReconnectWithTokenLocked(token, silentOnly)
        }
    }

    private suspend fun completeOnlineReconnectWithTokenLocked(token: String, silentOnly: Boolean) {
        val fp = filePasswordChars ?: return
        driveApi.accessToken = token
        driveApi.clearFileIdCache()
        installAccountVerifiedRefreshHandler()

        if (!silentOnly) {
            _uiState.update { it.copy(busyMessage = "Verifying vault...", isSyncing = true) }
        }

        try {
            val userInfo = driveApi.getUserInfo()
            val expectedEmail = _uiState.value.userEmail
            if (!sameEmail(userInfo.emailAddress, expectedEmail)) {
                driveApi.accessToken = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        alertDialog = if (!silentOnly) {
                            AlertDialogState(
                                title = "Account mismatch",
                                message = "Signed-in Google account (${userInfo.emailAddress.ifBlank { "unknown" }}) " +
                                    "does not match the offline vault account ($expectedEmail). Staying in offline mode.",
                            )
                        } else {
                            it.alertDialog
                        },
                    )
                }
                return
            }

            if (userInfo.displayName.isNotBlank()) {
                _uiState.update { it.copy(fullName = userInfo.displayName) }
            }

            val folders = driveApi.ensureFolders()
            vaultFolders = folders

            val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            val configFiles = driveApi.findChildren(folders.config, CONFIG_FILE_NAME)
            val settingsFile = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)

            val driveConfigCipher: String? = when (configFiles.size) {
                0 -> null
                1 -> driveApi.downloadText(configFiles[0].id)
                else -> {
                    val ciphers = configFiles.map { driveApi.downloadText(it.id) }
                    ciphers.firstOrNull { meta != null && it == meta.configCipher } ?: ciphers.firstOrNull()
                }
            }
            val driveSettingsCipher = settingsFile?.let { driveApi.downloadText(it.id) }

            if (driveConfigCipher == null) {
                runCatching { localVault.forgetDevice() }
                cachedBiometricIvB64 = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        alertDialog = AlertDialogState(
                            title = "Vault not found",
                            message = "Your eNotesMgr configuration file was not found on Google Drive. " +
                                "This device's offline cache has been cleared — please sign in again.",
                        ),
                    )
                }
                logout(forceLogin = true)
                return
            }

            // Fail-closed Drive settings.json decryption: failure means key rotated remotely!
            var driveSettings: SettingsJson? = null
            if (driveSettingsCipher != null) {
                driveSettings = withContext(Dispatchers.Default) {
                    runCatching {
                        val plain = crypto.decryptData(driveSettingsCipher, fp)
                        VaultJson.decodeFromString(SettingsJson.serializer(), plain)
                    }.getOrNull()
                }
                if (driveSettings == null) {
                    runCatching { localVault.forgetDevice() }
                    cachedBiometricIvB64 = null
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            isSyncing = false,
                            alertDialog = AlertDialogState(
                                title = "Encryption key changed",
                                message = "Your vault encryption key changed on Google Drive. Please sign in again.",
                            ),
                        )
                    }
                    logout(forceLogin = true)
                    return
                }
            }

            // Remote revocation kill switch (device_epoch + per-device revokedAt) — ALWAYS enforced even during silent reconnect!
            val revokedRemotely = LocalVaultRepository.isDeviceEpochRevoked(meta, driveSettings) ||
                runCatching { localVault.isDeviceRevoked(driveSettings).revoked }.getOrDefault(false)
            if (revokedRemotely) {
                runCatching { localVault.forgetDevice() }
                cachedBiometricIvB64 = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        alertDialog = AlertDialogState(
                            title = "Device revoked",
                            message = "This device was revoked from another session. Offline data on this device has been cleared.",
                        ),
                    )
                }
                logout(forceLogin = true)
                return
            }

            val reconnectCtx = PendingReconnectContext(
                meta = meta,
                driveConfigCipher = driveConfigCipher,
                driveSettingsCipher = driveSettingsCipher,
                driveSettings = driveSettings,
            )

            // Remote Master Password / config.json change check.
            if (meta != null && meta.configCipher.isNotBlank() && driveConfigCipher != meta.configCipher) {
                if (silentOnly) {
                    driveApi.accessToken = null
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            isSyncing = false,
                            toastMessage = "Master password changed on Drive — tap Connect & Sync to verify.",
                        )
                    }
                    return
                }
                pendingReconnect = reconnectCtx
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        pendingReconnectMasterVerify = PendingReconnectMasterVerify(),
                    )
                }
                return
            }

            continueReconnectAfterConfigCheck(reconnectCtx, silentOnly)
        } catch (_: Exception) {
            driveApi.accessToken = null
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    toastMessage = if (!silentOnly) {
                        "Could not sync with Google Drive. Staying in offline mode."
                    } else {
                        it.toastMessage
                    },
                )
            }
        }
    }

    fun submitReconnectMasterPassword(masterPassword: String) {
        val ctx = pendingReconnect ?: return
        val fp = filePasswordChars ?: return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Verifying...",
                    pendingReconnectMasterVerify = it.pendingReconnectMasterVerify?.copy(error = null),
                )
            }
            val mpChars = masterPassword.toCharArray()
            val remoteConfig = try {
                withContext(Dispatchers.Default) {
                    runCatching {
                        val plain = crypto.decryptData(ctx.driveConfigCipher, mpChars)
                        VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                            .takeIf { it.file_password.isNotBlank() }
                    }.getOrNull()
                }
            } finally {
                Arrays.fill(mpChars, '\u0000')
            }

            if (remoteConfig == null) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        pendingReconnectMasterVerify = PendingReconnectMasterVerify(
                            error = "Incorrect master password. Please try again.",
                        ),
                    )
                }
                return@launch
            }

            val remoteFpChars = remoteConfig.file_password.toCharArray()
            val sameKey = try {
                remoteFpChars.contentEquals(fp)
            } finally {
                Arrays.fill(remoteFpChars, '\u0000')
            }

            if (!sameKey) {
                pendingReconnect = null
                runCatching { localVault.forgetDevice() }
                cachedBiometricIvB64 = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        pendingReconnectMasterVerify = null,
                        alertDialog = AlertDialogState(
                            title = "Encryption key changed",
                            message = "Your vault encryption key changed on Google Drive. Please sign in again.",
                        ),
                    )
                }
                logout(forceLogin = true)
                return@launch
            }

            _uiState.update { it.copy(pendingReconnectMasterVerify = null) }
            continueReconnectAfterConfigCheck(ctx, silentOnly = false)
        }
    }

    fun cancelReconnectMasterVerify() {
        pendingReconnect = null
        driveApi.accessToken = null
        _uiState.update {
            it.copy(
                pendingReconnectMasterVerify = null,
                busyMessage = null,
                isSyncing = false,
            )
        }
    }

    private suspend fun continueReconnectAfterConfigCheck(
        ctx: PendingReconnectContext,
        silentOnly: Boolean,
    ) {
        val driveTotp = ctx.driveSettings?.totp
        val driveTotpEnabled = driveTotp?.enabled == true
        val localTotpSecret = _uiState.value.settings.totp?.secret

        if (driveTotpEnabled && (!_uiState.value.totpVerified || driveTotp?.secret != localTotpSecret)) {
            if (driveTotp?.secret.isNullOrBlank()) {
                driveApi.accessToken = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        alertDialog = if (!silentOnly) {
                            AlertDialogState(
                                title = "Two-Factor Authentication",
                                message = "Two-factor authentication configuration on Google Drive is invalid. Staying in offline mode.",
                            )
                        } else {
                            it.alertDialog
                        },
                    )
                }
                return
            }
            if (silentOnly) {
                driveApi.accessToken = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        toastMessage = "2FA verification required — tap Connect & Sync to go online.",
                    )
                }
                return
            }
            pendingReconnect = ctx
            val meta = ctx.meta
            val remaining = (LocalVaultRepository.MAX_FAILED_TOTP_ATTEMPTS - (meta?.failedTotpAttempts ?: 0))
                .coerceAtLeast(1)
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    pendingTotpChallenge = PendingTotpChallenge(
                        isOffline = false,
                        forReconnect = true,
                        remainingAttempts = remaining,
                    ),
                )
            }
            return
        }

        pendingReconnect = null
        finishOnlineReconnectSync(ctx)
    }

    private suspend fun finishOnlineReconnectSync(ctx: PendingReconnectContext) {
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return
        val effectiveSettings = ctx.driveSettings ?: _uiState.value.settings

        try {
            val remoteEntries = driveApi.listChildrenForSync(folders.entries)
            val state = _uiState.value
            val syncResult = localVault.syncVaultFromDrive(
                filePassword = fp,
                configCipher = ctx.driveConfigCipher,
                settingsCipher = ctx.driveSettingsCipher,
                settingsJson = effectiveSettings,
                accountEmail = state.userEmail,
                username = state.username,
                fullName = state.fullName,
                entriesList = remoteEntries,
                downloadFn = { id, entry -> driveApi.downloadTextWithSizeHint(id, entry.size) },
                downloadWithRateLimitFn = { id, entry, onRateLimit ->
                    driveApi.downloadTextWithSizeHint(id, entry.size, onRateLimit)
                },
                onProgress = { progress -> _uiState.update { it.copy(syncProgress = progress) } },
                totpEnabled = effectiveSettings.totp?.enabled == true,
            )

            val syncedEntries = syncResult.manifest.entries
            applySettingsToSession(effectiveSettings)
            val now = System.currentTimeMillis()
            val prevOpen = _uiState.value.openNote

            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    syncProgress = null,
                    mode = VaultMode.ONLINE,
                    trustedDevice = true,
                    hasTrustedDeviceMeta = true,
                    trustedAccountEmail = state.userEmail,
                    settings = effectiveSettings,
                    lastSyncAt = now,
                    entries = syncedEntries,
                    toastMessage = "Synced with Google Drive",
                )
            }

            if (prevOpen != null) {
                val stillThere = syncedEntries.firstOrNull { it.id == prevOpen.id }
                    ?: syncedEntries.firstOrNull { it.name == prevOpen.name }
                if (stillThere != null) {
                    refreshOpenNoteAfterReconnect(stillThere, prevOpen)
                } else {
                    clearOpenNoteState()
                }
            }

            refreshHygieneStats()
        } catch (_: Exception) {
            driveApi.accessToken = null
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    syncProgress = null,
                    toastMessage = "Could not sync with Google Drive. Staying in offline mode.",
                )
            }
        }
    }

    private suspend fun refreshOpenNoteAfterReconnect(
        entry: DriveFileEntry,
        prevOpen: OpenNoteState,
    ) {
        val fp = filePasswordChars ?: return
        val notePwd = currentNotePasswordChars
        if (prevOpen.isSensitive && prevOpen.cached && notePwd != null) {
            val reloaded = runCatching {
                val cipher = driveApi.downloadText(entry.id)
                val cipherBytes = cipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val stored = withContext(Dispatchers.Default) { crypto.decryptData(cipher, fp) }
                if (!SensitiveNote.isSensitiveContent(stored)) return@runCatching false
                val payload = SensitiveNote.unwrapSensitive(stored)
                val plain = withContext(Dispatchers.Default) { crypto.decryptData(payload, notePwd) }
                applyLoadedNoteToState(
                    entry = entry,
                    decryptedContent = plain,
                    isSensitive = true,
                    notePassword = notePwd.copyOf(),
                    approxBytes = cipherBytes,
                    openInEditMode = false,
                )
                true
            }.getOrDefault(false)
            if (reloaded) return
        }

        if (!prevOpen.isSensitive) {
            loadNoteInternal(entry)
        }
    }

    private suspend fun syncOnlineVaultNow(silentOnly: Boolean) {
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return
        val state = _uiState.value

        _uiState.update {
            it.copy(
                isSyncing = true,
                busyMessage = if (!silentOnly) "Syncing offline vault..." else null,
            )
        }
        try {
            val existingMeta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            if (
                !silentOnly &&
                existingMeta != null &&
                existingMeta.accountEmail.isNotBlank() &&
                !sameEmail(existingMeta.accountEmail, state.userEmail)
            ) {
                pendingReplaceAccount = PendingReplaceAccountContext(
                    source = ReplaceAccountSource.SETTINGS_SYNC,
                    settings = state.settings,
                    totpEnabled = state.isTotpEnabled,
                )
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        pendingReplaceTrustedAccount = PendingReplaceTrustedAccount(
                            existingEmail = existingMeta.accountEmail,
                            newEmail = state.userEmail,
                            source = ReplaceAccountSource.SETTINGS_SYNC,
                        ),
                    )
                }
                return
            }

            val cf = driveApi.findChild(folders.config, CONFIG_FILE_NAME)
                ?: throw IllegalStateException("Missing config.json in Google Drive")
            val configCipher = driveApi.downloadText(cf.id)
            val sf = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
            val settingsCipher = sf?.let { driveApi.downloadText(it.id) }
            val remoteEntries = driveApi.listChildrenForSync(folders.entries)

            val syncResult = localVault.syncVaultFromDrive(
                filePassword = fp,
                configCipher = configCipher,
                settingsCipher = settingsCipher,
                settingsJson = state.settings,
                accountEmail = state.userEmail,
                username = state.username,
                fullName = state.fullName,
                entriesList = remoteEntries,
                downloadFn = { id, entry -> driveApi.downloadTextWithSizeHint(id, entry.size) },
                downloadWithRateLimitFn = { id, entry, onRateLimit ->
                    driveApi.downloadTextWithSizeHint(id, entry.size, onRateLimit)
                },
                onProgress = { progress -> _uiState.update { it.copy(syncProgress = progress) } },
                totpEnabled = state.isTotpEnabled,
            )

            val now = System.currentTimeMillis()
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    syncProgress = null,
                    trustedDevice = true,
                    hasTrustedDeviceMeta = true,
                    trustedAccountEmail = state.userEmail,
                    lastSyncAt = now,
                    entries = syncResult.manifest.entries,
                    toastMessage = if (!silentOnly) "Offline cache synced" else it.toastMessage,
                )
            }
            refreshHygieneStats()
        } catch (_: Exception) {
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    syncProgress = null,
                    alertDialog = if (!silentOnly) {
                        AlertDialogState(
                            title = "Offline sync failed",
                            message = "Could not sync offline cache right now. Please try again.",
                        )
                    } else {
                        it.alertDialog
                    },
                )
            }
        }
    }

    // ---- Note Selection, Read-Only / Edit Mode & CRUD -----------------------

    fun selectNote(entry: DriveFileEntry) {
        onUserActivity()
        if (hasUnsavedChanges()) {
            _uiState.update {
                it.copy(
                    unsavedChangesPrompt = UnsavedChangesPrompt(
                        message = "You have unsaved changes. Save before switching notes?",
                        pendingAction = PendingUnsavedAction.SelectNote(entry),
                    ),
                )
            }
            return
        }
        viewModelScope.launch {
            loadNoteInternal(entry)
        }
    }

    private suspend fun loadNoteInternal(entry: DriveFileEntry) {
        val fp = filePasswordChars ?: return
        val state = _uiState.value

        if (state.mode == VaultMode.OFFLINE && !entry.cached) {
            cancelSecretRevealTimers()
            setCurrentNotePassword(null)
            sessionSecurity.setSensitiveNoteOpen(false)
            clearEditorHistory()
            savedContentHtml = null
            savedContentHash = null

            val limitMb = LocalVaultRepository.resolveMaxOfflineFileMb(state.settings)
            val isSens = entry.appProperties["Sensitive"] == "yes"
            recordRecentNote(entry.id)
            _uiState.update {
                it.copy(
                    openNote = OpenNoteState(
                        id = entry.id,
                        name = entry.name,
                        meta = entry.appProperties,
                        isSensitive = isSens,
                        cached = false,
                        localKey = entry.localKey,
                        approxBytes = entry.size,
                        viewMode = NoteViewMode.OFFLINE_NOT_CACHED,
                        viewerNotice = "This file exceeds the $limitMb MB offline cache limit. Tap Connect & Sync Google to view or download it.",
                        editMode = false,
                    ),
                )
            }
            return
        }

        _uiState.update { it.copy(busyMessage = "Loading note...", inlineError = null) }
        try {
            val cipher: String
            val approxBytes: Long
            if (state.mode == VaultMode.OFFLINE) {
                val localKey = entry.localKey
                val cachedCipher = if (!localKey.isNullOrBlank()) {
                    localVault.readCachedEntryCipher(localKey)
                } else {
                    null
                }
                if (cachedCipher == null) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            alertDialog = AlertDialogState(
                                title = "Offline cache",
                                message = "Cached note not found. Tap Connect & Sync Google to refresh.",
                            ),
                        )
                    }
                    return
                }
                cipher = cachedCipher
                approxBytes = entry.size ?: cipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
            } else {
                cipher = driveApi.downloadText(entry.id)
                approxBytes = entry.size ?: cipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
            }

            val stored = withContext(Dispatchers.Default) {
                crypto.decryptData(cipher, fp)
            }

            if (SensitiveNote.isSensitiveContent(stored)) {
                val payload = SensitiveNote.unwrapSensitive(stored)
                pendingSensitiveOpen = PendingSensitiveOpenContext(
                    entry = entry,
                    wrappedPayload = payload,
                    approxBytes = approxBytes,
                )
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        pendingSensitiveUnlock = PendingSensitiveUnlock(entry = entry),
                    )
                }
                return
            }

            // Tamper guard: created sensitive (appProperty Sensitive="yes") but no longer wrapped!
            if (entry.appProperties["Sensitive"] == "yes") {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Sensitive note",
                            message = "\"${entry.name}\" was created as a sensitive note, but it is no longer locked " +
                                "with its note password - it may have been changed outside eNotesMgr. It was not opened.",
                        ),
                    )
                }
                return
            }

            applyLoadedNoteToState(
                entry = entry,
                decryptedContent = stored,
                isSensitive = false,
                notePassword = null,
                approxBytes = approxBytes,
                openInEditMode = false,
            )
            _uiState.update { it.copy(busyMessage = null) }
        } catch (_: Exception) {
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    alertDialog = AlertDialogState(
                        title = "Error",
                        message = "Could not open this note.",
                    ),
                )
            }
        }
    }

    fun submitSensitiveNotePassword(password: String) {
        val ctx = pendingSensitiveOpen ?: return
        if (password.isEmpty()) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Unlocking sensitive note...",
                    pendingSensitiveUnlock = it.pendingSensitiveUnlock?.copy(error = null),
                )
            }
            val pwdChars = password.toCharArray()
            val decrypted = withContext(Dispatchers.Default) {
                runCatching { crypto.decryptData(ctx.wrappedPayload, pwdChars) }.getOrNull()
            }

            if (decrypted == null) {
                Arrays.fill(pwdChars, '\u0000')
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        pendingSensitiveUnlock = PendingSensitiveUnlock(
                            entry = ctx.entry,
                            error = "Wrong password — the note was not opened.",
                        ),
                    )
                }
                return@launch
            }

            pendingSensitiveOpen = null
            val patchedEntry = if (
                ctx.entry.appProperties.containsKey("FileType") &&
                ctx.entry.appProperties["Sensitive"] != "yes"
            ) {
                ctx.entry.copy(appProperties = ctx.entry.appProperties + ("Sensitive" to "yes"))
            } else {
                ctx.entry
            }

            applyLoadedNoteToState(
                entry = patchedEntry,
                decryptedContent = decrypted,
                isSensitive = true,
                notePassword = pwdChars,
                approxBytes = ctx.approxBytes,
                openInEditMode = false,
            )
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    pendingSensitiveUnlock = null,
                )
            }
        }
    }

    fun cancelSensitiveNotePrompt() {
        pendingSensitiveOpen = null
        _uiState.update { it.copy(pendingSensitiveUnlock = null) }
    }

    private fun applyLoadedNoteToState(
        entry: DriveFileEntry,
        decryptedContent: String,
        isSensitive: Boolean,
        notePassword: CharArray?,
        approxBytes: Long?,
        openInEditMode: Boolean,
    ) {
        cancelSecretRevealTimers()
        clearEditorHistory()
        setCurrentNotePassword(notePassword)
        sessionSecurity.setSensitiveNoteOpen(isSensitive)

        val hasAppMeta = !entry.appProperties["FileType"].isNullOrBlank()
        val (meta, content) = if (hasAppMeta) {
            val baseMeta = if (isSensitive && entry.appProperties["Sensitive"] != "yes") {
                entry.appProperties + ("Sensitive" to "yes")
            } else {
                entry.appProperties
            }
            baseMeta to decryptedContent
        } else {
            val (legacyMeta, body) = HtmlCodec.parseLegacyNote(decryptedContent)
            val resolved = legacyMeta ?: HtmlCodec.inferLegacyMeta(decryptedContent)
            val finalMeta = if (isSensitive) resolved + ("Sensitive" to "yes") else resolved
            finalMeta to body
        }

        val fileType = meta["FileType"]?.lowercase().orEmpty()
        val isMedia = isMediaMeta(meta, content)

        if (isMedia) {
            savedContentHtml = null
            savedContentHash = null
            val viewMode = when {
                fileType == "image" || content.trimStart().startsWith("data:image/") -> NoteViewMode.IMAGE
                fileType == "audio" || content.trimStart().startsWith("data:audio/") -> NoteViewMode.AUDIO
                else -> NoteViewMode.UNDISPLAYABLE
            }
            val mime = NoteExport.dataUrlToBytes(content)?.first
                ?: if (fileType.contains("/")) fileType else null

            recordRecentNote(entry.id)
            _uiState.update {
                it.copy(
                    openNote = OpenNoteState(
                        id = entry.id,
                        name = entry.name,
                        meta = meta,
                        isSensitive = isSensitive,
                        cached = entry.cached,
                        localKey = entry.localKey,
                        approxBytes = approxBytes,
                        viewMode = viewMode,
                        blocks = emptyList(),
                        mediaDataUrl = content,
                        mediaMimeType = mime,
                        editMode = false,
                        isDirty = false,
                    ),
                )
            }
        } else {
            val parsedBlocks = HtmlCodec.parseHtmlToBlocks(content)
            val blocks = if (parsedBlocks.isEmpty() && openInEditMode) {
                listOf(NoteBlock.ParagraphBlock(id = newBlockId(), segments = emptyList()))
            } else {
                parsedBlocks
            }
            val canonicalHtml = HtmlCodec.serializeBlocksToHtml(parsedBlocks)
            savedContentHtml = canonicalHtml
            savedContentHash = crypto.sha256Hex(canonicalHtml)

            recordRecentNote(entry.id)
            _uiState.update {
                it.copy(
                    openNote = OpenNoteState(
                        id = entry.id,
                        name = entry.name,
                        meta = meta,
                        isSensitive = isSensitive,
                        cached = entry.cached,
                        localKey = entry.localKey,
                        approxBytes = approxBytes,
                        viewMode = NoteViewMode.RICH_TEXT,
                        blocks = blocks,
                        editMode = openInEditMode,
                        isDirty = false,
                        canUndo = false,
                        canRedo = false,
                        quickCopyMode = false,
                        quickCopyLines = emptyList(),
                        focusedBlockId = blocks.firstOrNull()?.id,
                    ),
                )
            }
        }
    }

    fun createNewNote(
        name: String,
        sensitive: Boolean = false,
        notePassword: String? = null,
    ) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        val cleanedName = stripExtension(name.trim())
        if (cleanedName.isEmpty()) {
            _uiState.update { it.copy(toastMessage = "Please enter a note name.") }
            return
        }
        if (_uiState.value.entries.any { it.name == cleanedName }) {
            _uiState.update {
                it.copy(alertDialog = AlertDialogState("Error", "Filename already exists"))
            }
            return
        }
        if (sensitive) {
            val pwd = notePassword.orEmpty()
            val err = SensitiveNote.validateNotePassword(pwd)
            if (err != null) {
                _uiState.update { it.copy(alertDialog = AlertDialogState("Invalid password", err)) }
                return
            }
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Creating note...") }
            val notePwdChars = if (sensitive) notePassword!!.toCharArray() else null
            try {
                val meta = NoteExport.newNoteMeta(sensitive = sensitive)
                val sealedPlain = if (sensitive && notePwdChars != null) {
                    withContext(Dispatchers.Default) {
                        SensitiveNote.wrapSensitive(crypto.encryptVerified("", notePwdChars))
                    }
                } else {
                    ""
                }
                val outerCipher = withContext(Dispatchers.Default) {
                    crypto.encryptData(sealedPlain, fp)
                }
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val created = driveApi.createTextFile(
                    name = cleanedName,
                    content = outerCipher,
                    parentId = folders.entries,
                    appProperties = meta,
                )
                val entry = created.copy(
                    name = cleanedName,
                    appProperties = meta,
                    size = cipherBytes,
                    cached = true,
                )
                writeThroughUpsert(entry, outerCipher)

                _uiState.update { state ->
                    state.copy(
                        busyMessage = null,
                        entries = state.entries + entry,
                    )
                }

                applyLoadedNoteToState(
                    entry = entry,
                    decryptedContent = "",
                    isSensitive = sensitive,
                    notePassword = notePwdChars?.copyOf(),
                    approxBytes = cipherBytes,
                    openInEditMode = true,
                )
            } catch (e: Exception) {
                val msg = if (e.message == "ENCRYPT_VERIFY_FAILED") {
                    "Could not encrypt the new sensitive note (encryption self-check failed)."
                } else {
                    "Could not create the note."
                }
                _uiState.update {
                    it.copy(busyMessage = null, alertDialog = AlertDialogState("Error", msg))
                }
            } finally {
                wipeCharArray(notePwdChars)
            }
        }
    }

    fun uploadFile(
        fileName: String,
        bytes: ByteArray,
        sensitive: Boolean = false,
        notePassword: String? = null,
    ) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        val trimmedName = fileName.trim()
        if (trimmedName.isEmpty()) return
        if (_uiState.value.entries.any { it.name == trimmedName }) {
            _uiState.update {
                it.copy(alertDialog = AlertDialogState("Error", "Filename already exists"))
            }
            return
        }
        if (sensitive) {
            val err = SensitiveNote.validateNotePassword(notePassword.orEmpty())
            if (err != null) {
                _uiState.update { it.copy(alertDialog = AlertDialogState("Invalid password", err)) }
                return
            }
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Uploading file...") }
            val notePwdChars = if (sensitive) notePassword!!.toCharArray() else null
            try {
                val (fileType, dataUrl, outerCipher) = withContext(Dispatchers.Default) {
                    val detectedType = NoteExport.detectFileType(bytes, trimmedName)
                    val detectedMime = NoteExport.detectMimeType(bytes, trimmedName)
                    val encodedDataUrl = NoteExport.bytesToDataUrl(bytes, detectedMime)
                    val sealed = if (sensitive && notePwdChars != null) {
                        SensitiveNote.wrapSensitive(crypto.encryptVerified(encodedDataUrl, notePwdChars))
                    } else {
                        encodedDataUrl
                    }
                    val cipher = crypto.encryptData(sealed, fp)
                    Triple(detectedType, encodedDataUrl, cipher)
                }

                val meta = NoteExport.uploadNoteMeta(fileType = fileType, sensitive = sensitive)
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val created = driveApi.createTextFile(
                    name = trimmedName,
                    content = outerCipher,
                    parentId = folders.entries,
                    appProperties = meta,
                )
                val entry = created.copy(
                    name = trimmedName,
                    appProperties = meta,
                    size = cipherBytes,
                    cached = true,
                )
                writeThroughUpsert(entry, outerCipher)

                _uiState.update { state ->
                    state.copy(
                        busyMessage = null,
                        entries = state.entries + entry,
                    )
                }

                applyLoadedNoteToState(
                    entry = entry,
                    decryptedContent = dataUrl,
                    isSensitive = sensitive,
                    notePassword = notePwdChars?.copyOf(),
                    approxBytes = cipherBytes,
                    openInEditMode = false,
                )
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not upload the file."),
                    )
                }
            } finally {
                wipeCharArray(notePwdChars)
            }
        }
    }

    // ---- Read-Only / Edit Mode, Undo/Redo, Save, Rename, Delete, Refresh ----

    fun hasUnsavedChanges(): Boolean {
        val open = _uiState.value.openNote ?: return false
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return false
        val expectedHash = savedContentHash ?: return open.isDirty
        val currentHash = crypto.sha256Hex(HtmlCodec.serializeBlocksToHtml(open.blocks))
        return currentHash != expectedHash
    }

    fun enterEditMode() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE || open.viewMode != NoteViewMode.RICH_TEXT || open.editMode) return

        val blocks = open.blocks.ifEmpty {
            listOf(NoteBlock.ParagraphBlock(id = newBlockId(), segments = emptyList()))
        }
        _uiState.update {
            it.copy(
                openNote = open.copy(
                    editMode = true,
                    quickCopyMode = false,
                    blocks = blocks,
                    focusedBlockId = open.focusedBlockId ?: blocks.firstOrNull()?.id,
                ),
            )
        }
    }

    fun toggleEditMode() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE || open.viewMode != NoteViewMode.RICH_TEXT) return

        if (!open.editMode) {
            enterEditMode()
            return
        }

        if (hasUnsavedChanges()) {
            _uiState.update {
                it.copy(
                    unsavedChangesPrompt = UnsavedChangesPrompt(
                        message = "You have unsaved changes. Save before exiting Edit mode?",
                        pendingAction = PendingUnsavedAction.ExitEditMode,
                    ),
                )
            }
        } else {
            exitEditModeClean()
        }
    }

    fun exitEditModeWithChoice(choice: UnsavedChoice) {
        onUserActivity()
        val prompt = _uiState.value.unsavedChangesPrompt
        val pendingAction = prompt?.pendingAction ?: PendingUnsavedAction.ExitEditMode
        _uiState.update { it.copy(unsavedChangesPrompt = null) }

        when (choice) {
            UnsavedChoice.CANCEL -> return
            UnsavedChoice.DISCARD -> {
                revertUnsavedChangesInMemory()
                executePendingAfterUnsavedResolved(pendingAction)
            }
            UnsavedChoice.SAVE -> {
                viewModelScope.launch {
                    val saved = saveCurrentNoteInternal()
                    if (saved) {
                        executePendingAfterUnsavedResolved(pendingAction)
                    }
                }
            }
        }
    }

    private fun executePendingAfterUnsavedResolved(action: PendingUnsavedAction) {
        when (action) {
            PendingUnsavedAction.ExitEditMode -> exitEditModeClean()
            is PendingUnsavedAction.SelectNote -> viewModelScope.launch { loadNoteInternal(action.entry) }
            PendingUnsavedAction.RefreshNote -> {
                val id = _uiState.value.openNote?.id ?: return
                val entry = _uiState.value.entries.firstOrNull { it.id == id } ?: return
                viewModelScope.launch { loadNoteInternal(entry) }
            }
            PendingUnsavedAction.OpenSettings -> openSettingsInternal()
            PendingUnsavedAction.LockOrLogout -> lockNow()
        }
    }

    private fun exitEditModeClean() {
        clearEditorHistory()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            state.copy(
                openNote = open.copy(
                    editMode = false,
                    isDirty = false,
                    canUndo = false,
                    canRedo = false,
                ),
            )
        }
    }

    private fun revertUnsavedChangesInMemory() {
        clearEditorHistory()
        val snapshotHtml = savedContentHtml ?: ""
        val revertedBlocks = HtmlCodec.parseHtmlToBlocks(snapshotHtml)
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            val updatedMatches = if (open.findOpen && open.findQuery.isNotEmpty()) {
                HtmlCodec.findMatches(revertedBlocks, open.findQuery)
            } else {
                emptyList()
            }
            state.copy(
                openNote = open.copy(
                    blocks = revertedBlocks,
                    isDirty = false,
                    canUndo = false,
                    canRedo = false,
                    findMatches = updatedMatches,
                    activeFindIndex = 0,
                ),
            )
        }
    }

    fun setFocusedBlockId(blockId: String?) {
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            state.copy(openNote = open.copy(focusedBlockId = blockId))
        }
    }

    fun updateBlocks(newBlocks: List<NoteBlock>) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return
        if (newBlocks == open.blocks) return

        pushUndoSnapshot(open.blocks)
        applyBlocksMutation(newBlocks)
    }

    fun undo() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || undoStack.isEmpty()) return
        val previous = undoStack.removeLast()
        redoStack.addLast(open.blocks)
        applyBlocksMutation(previous)
    }

    fun redo() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || redoStack.isEmpty()) return
        val next = redoStack.removeLast()
        undoStack.addLast(open.blocks)
        applyBlocksMutation(next)
    }

    private fun applyBlocksMutation(newBlocks: List<NoteBlock>) {
        val serialized = HtmlCodec.serializeBlocksToHtml(newBlocks)
        val newHash = crypto.sha256Hex(serialized)
        val dirty = savedContentHash == null || newHash != savedContentHash

        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            val findMatches = if (open.findOpen && open.findQuery.isNotEmpty()) {
                HtmlCodec.findMatches(newBlocks, open.findQuery)
            } else {
                emptyList()
            }
            val safeFindIdx = if (findMatches.isEmpty()) 0 else open.activeFindIndex.coerceIn(0, findMatches.lastIndex)
            state.copy(
                openNote = open.copy(
                    blocks = newBlocks,
                    isDirty = dirty,
                    canUndo = undoStack.isNotEmpty(),
                    canRedo = redoStack.isNotEmpty(),
                    findMatches = findMatches,
                    activeFindIndex = safeFindIdx,
                ),
            )
        }
    }

    fun saveCurrentNote() {
        onUserActivity()
        viewModelScope.launch {
            saveCurrentNoteInternal()
        }
    }

    private suspend fun saveCurrentNoteInternal(): Boolean {
        val state = _uiState.value
        val open = state.openNote ?: return false
        if (state.mode == VaultMode.OFFLINE || !open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) {
            return false
        }
        val fp = filePasswordChars ?: return false

        val serializedHtml = HtmlCodec.serializeBlocksToHtml(open.blocks)
        val currentHash = crypto.sha256Hex(serializedHtml)
        if (savedContentHash != null && currentHash == savedContentHash) {
            _uiState.update {
                it.copy(
                    openNote = open.copy(isDirty = false),
                    toastMessage = "Nothing to save..",
                )
            }
            return true
        }

        _uiState.update { it.copy(busyMessage = "Saving...") }
        return try {
            val sealed = if (open.isSensitive) {
                val notePwd = currentNotePasswordChars
                    ?: throw IllegalStateException("The sensitive note's password is not available")
                withContext(Dispatchers.Default) {
                    SensitiveNote.wrapSensitive(crypto.encryptVerified(serializedHtml, notePwd))
                }
            } else {
                serializedHtml
            }

            val outerCipher = withContext(Dispatchers.Default) {
                crypto.encryptData(sealed, fp)
            }
            val updatedMeta = NoteExport.updateNoteMeta(open.meta)
            val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
            driveApi.updateTextFile(
                fileId = open.id,
                content = outerCipher,
                appProperties = updatedMeta,
            )

            val existingEntry = state.entries.firstOrNull { it.id == open.id }
            val updatedEntry = (existingEntry ?: DriveFileEntry(id = open.id, name = open.name)).copy(
                appProperties = updatedMeta,
                size = cipherBytes,
                cached = true,
            )
            writeThroughUpsert(updatedEntry, outerCipher)

            savedContentHtml = serializedHtml
            savedContentHash = currentHash

            _uiState.update { cur ->
                val updatedEntries = cur.entries.map { if (it.id == open.id) updatedEntry else it }
                cur.copy(
                    busyMessage = null,
                    entries = updatedEntries,
                    openNote = cur.openNote?.copy(
                        meta = updatedMeta,
                        approxBytes = cipherBytes,
                        isDirty = false,
                        // Stays in Edit mode after Save (exact web parity).
                    ),
                    toastMessage = "Saved",
                )
            }
            true
        } catch (e: Exception) {
            val msg = if (e.message == "ENCRYPT_VERIFY_FAILED") {
                "Could not encrypt this sensitive note (self-check failed). Your note was NOT overwritten."
            } else {
                "Could not save this note. Please try again."
            }
            _uiState.update {
                it.copy(busyMessage = null, alertDialog = AlertDialogState("Save failed", msg))
            }
            false
        }
    }

    fun renameCurrentNote(newName: String) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE) return
        if (!open.isMediaNote && !open.editMode) return

        val trimmed = newName.trim()
        if (trimmed.isEmpty() || trimmed == open.name) return
        if (state.entries.any { it.name == trimmed }) {
            _uiState.update {
                it.copy(alertDialog = AlertDialogState("Error", "Filename already exists"))
            }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Renaming...") }
            try {
                driveApi.renameFile(open.id, trimmed)
                val fp = filePasswordChars
                if (_uiState.value.trustedDevice && fp != null) {
                    runCatching { localVault.cacheRenamedNote(fp, open.id, trimmed) }
                }
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        lastSyncAt = if (cur.trustedDevice) System.currentTimeMillis() else cur.lastSyncAt,
                        entries = cur.entries.map { if (it.id == open.id) it.copy(name = trimmed) else it },
                        openNote = cur.openNote?.copy(name = trimmed),
                        toastMessage = "Renamed to \"$trimmed\"",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not rename the note."),
                    )
                }
            }
        }
    }

    fun deleteCurrentNote() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE) return
        if (!open.isMediaNote && !open.editMode) return

        viewModelScope.launch {
            val deletedId = open.id
            _uiState.update { it.copy(busyMessage = "Deleting...") }
            try {
                driveApi.deleteFile(deletedId)
                val fp = filePasswordChars
                if (_uiState.value.trustedDevice && fp != null) {
                    runCatching { localVault.cacheDeletedNote(fp, deletedId) }
                }
                clearOpenNoteState()
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        lastSyncAt = if (cur.trustedDevice) System.currentTimeMillis() else cur.lastSyncAt,
                        entries = cur.entries.filterNot { it.id == deletedId },
                        recentNoteIds = cur.recentNoteIds.filterNot { it == deletedId },
                        toastMessage = "Note deleted",
                    )
                }

                // Clean up stale pin or tags referencing the deleted note ID.
                val curSettings = _uiState.value.settings
                val hadPin = curSettings.pinned_ids?.contains(deletedId) == true
                val hadTags = curSettings.note_tags?.containsKey(deletedId) == true
                if (hadPin || hadTags) {
                    runCatching {
                        persistMergedSettingsToDriveAndCache { remote ->
                            val nextPins = remote.pinned_ids?.filterNot { it == deletedId }
                                ?.takeIf { it.isNotEmpty() }
                            val nextTags = remote.note_tags?.filterKeys { it != deletedId }
                                ?.takeIf { it.isNotEmpty() }
                            remote.copy(pinned_ids = nextPins, note_tags = nextTags)
                        }
                    }
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not delete the note."),
                    )
                }
            }
        }
    }

    fun refreshCurrentNote() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (hasUnsavedChanges()) {
            _uiState.update {
                it.copy(
                    unsavedChangesPrompt = UnsavedChangesPrompt(
                        message = "You have unsaved changes. Save before refreshing this note?",
                        pendingAction = PendingUnsavedAction.RefreshNote,
                    ),
                )
            }
            return
        }
        val entry = _uiState.value.entries.firstOrNull { it.id == open.id } ?: return
        viewModelScope.launch {
            loadNoteInternal(entry)
        }
    }

    // ---- Editor Helpers (Embeds, Templates, Text Insert, Quick-Copy, Find, Secrets)

    fun insertImageEmbed(bytes: ByteArray, mime: String) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return

        val resolvedMime = mime.takeIf { it.startsWith("image/", ignoreCase = true) }
            ?: NoteExport.detectMimeType(bytes).takeIf { it.startsWith("image/", ignoreCase = true) }
            ?: "image/png"
        if (resolvedMime.startsWith("image/svg", ignoreCase = true)) {
            _uiState.update { it.copy(toastMessage = "SVG images are blocked for security.") }
            return
        }

        val dataUrl = NoteExport.bytesToDataUrl(bytes, resolvedMime)
        val embed = NoteBlock.ImageEmbedBlock(id = newBlockId(), dataUrl = dataUrl)
        insertBlocksAfterFocus(listOf(embed))
    }

    fun insertAudioEmbed(bytes: ByteArray, mime: String) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return

        val resolvedMime = mime.takeIf { it.startsWith("audio/", ignoreCase = true) }
            ?: NoteExport.detectMimeType(bytes).takeIf { it.startsWith("audio/", ignoreCase = true) }
            ?: "audio/mpeg"
        val dataUrl = NoteExport.bytesToDataUrl(bytes, resolvedMime)
        val embed = NoteBlock.AudioEmbedBlock(id = newBlockId(), dataUrl = dataUrl)
        insertBlocksAfterFocus(listOf(embed))
    }

    fun insertTemplate(templateHtml: String) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return
        val parsed = HtmlCodec.parseHtmlToBlocks(templateHtml)
        if (parsed.isEmpty()) return
        insertBlocksAfterFocus(parsed)
    }

    fun insertTextIntoCurrentBlock(text: String) {
        onUserActivity()
        if (text.isEmpty()) return
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return

        val blocks = open.blocks.toMutableList()
        if (blocks.isEmpty()) {
            blocks.add(
                NoteBlock.ParagraphBlock(
                    id = newBlockId(),
                    segments = listOf(StyledSegment(text = text)),
                ),
            )
            updateBlocks(blocks)
            return
        }

        val targetIdx = blocks.indexOfFirst { it.id == open.focusedBlockId }
            .takeIf { it >= 0 }
            ?: blocks.lastIndex

        when (val block = blocks[targetIdx]) {
            is NoteBlock.ParagraphBlock -> {
                blocks[targetIdx] = block.copy(segments = appendSegmentText(block.segments, text))
            }
            is NoteBlock.BulletBlock -> {
                blocks[targetIdx] = block.copy(segments = appendSegmentText(block.segments, text))
            }
            is NoteBlock.ChecklistBlock -> {
                blocks[targetIdx] = block.copy(segments = appendSegmentText(block.segments, text))
            }
            is NoteBlock.ImageEmbedBlock,
            is NoteBlock.AudioEmbedBlock,
            -> {
                blocks.add(
                    targetIdx + 1,
                    NoteBlock.ParagraphBlock(
                        id = newBlockId(),
                        segments = listOf(StyledSegment(text = text)),
                    ),
                )
            }
        }
        updateBlocks(blocks)
    }

    private fun insertBlocksAfterFocus(newItems: List<NoteBlock>) {
        val open = _uiState.value.openNote ?: return
        val current = open.blocks.toMutableList()
        val focusIdx = current.indexOfFirst { it.id == open.focusedBlockId }
        val insertAt = if (focusIdx >= 0) focusIdx + 1 else current.size
        current.addAll(insertAt, newItems)
        updateBlocks(current)
    }

    fun toggleQuickCopyMode() {
        onUserActivity()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            if (open.viewMode != NoteViewMode.RICH_TEXT || open.editMode) return@update state
            val nextEnabled = !open.quickCopyMode
            val lines = if (nextEnabled) HtmlCodec.extractQuickCopyLines(open.blocks) else emptyList()
            state.copy(
                openNote = open.copy(
                    quickCopyMode = nextEnabled,
                    quickCopyLines = lines,
                ),
            )
        }
    }

    fun openInNoteFind() {
        onUserActivity()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            if (open.viewMode != NoteViewMode.RICH_TEXT) return@update state
            state.copy(openNote = open.copy(findOpen = true))
        }
    }

    fun closeInNoteFind() {
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            state.copy(
                openNote = open.copy(
                    findOpen = false,
                    findQuery = "",
                    findMatches = emptyList(),
                    activeFindIndex = 0,
                ),
            )
        }
    }

    fun updateFindQuery(q: String) {
        onUserActivity()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            val matches = if (q.isNotEmpty()) HtmlCodec.findMatches(open.blocks, q) else emptyList()
            state.copy(
                openNote = open.copy(
                    findOpen = true,
                    findQuery = q,
                    findMatches = matches,
                    activeFindIndex = 0,
                ),
            )
        }
    }

    fun nextFindMatch() {
        onUserActivity()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            if (open.findMatches.isEmpty()) return@update state
            val next = (open.activeFindIndex + 1) % open.findMatches.size
            state.copy(openNote = open.copy(activeFindIndex = next))
        }
    }

    fun prevFindMatch() {
        onUserActivity()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            if (open.findMatches.isEmpty()) return@update state
            val prev = (open.activeFindIndex - 1 + open.findMatches.size) % open.findMatches.size
            state.copy(openNote = open.copy(activeFindIndex = prev))
        }
    }

    fun revealSecretTemporarily(key: String) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        val captureState = screenProtection.state.value
        if (captureState.isScreenCaptured) {
            cancelSecretRevealTimers()
            _uiState.update { state ->
                val cur = state.openNote
                state.copy(
                    openNote = cur?.copy(revealedSecretKeys = emptySet()),
                    toastMessage = "Secret reveal blocked: ${captureState.captureReason ?: "Screen capture active"}.",
                )
            }
            return
        }
        if (key in open.revealedSecretKeys) {
            secretRevealJobs.remove(key)?.cancel()
            _uiState.update { state ->
                val cur = state.openNote ?: return@update state
                state.copy(openNote = cur.copy(revealedSecretKeys = cur.revealedSecretKeys - key))
            }
            return
        }

        secretRevealJobs.remove(key)?.cancel()
        _uiState.update { state ->
            val cur = state.openNote ?: return@update state
            state.copy(openNote = cur.copy(revealedSecretKeys = cur.revealedSecretKeys + key))
        }
        secretRevealJobs[key] = viewModelScope.launch {
            delay(SECRET_REVEAL_TIMEOUT_MS)
            secretRevealJobs.remove(key)
            _uiState.update { state ->
                val cur = state.openNote ?: return@update state
                state.copy(openNote = cur.copy(revealedSecretKeys = cur.revealedSecretKeys - key))
            }
        }
    }

    // ---- Pins & Tags (stored encrypted in settings.json, omitted when empty) -

    fun togglePinCurrentNote() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE) return

        val noteId = open.id
        viewModelScope.launch {
            try {
                val merged = persistMergedSettingsToDriveAndCache { remote ->
                    val curPins = remote.pinned_ids.orEmpty()
                    val nextPins = if (noteId in curPins) {
                        curPins.filterNot { it == noteId }
                    } else {
                        curPins + noteId
                    }
                    remote.copy(pinned_ids = nextPins.takeIf { it.isNotEmpty() })
                }
                _uiState.update {
                    it.copy(
                        toastMessage = if (noteId in merged.pinned_ids.orEmpty()) "Pinned note" else "Unpinned note",
                    )
                }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not update pin.") }
            }
        }
    }

    fun addTagToCurrentNote(tag: String) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE) return

        val cleaned = tag.trim()
        if (cleaned.isEmpty()) return

        val noteId = open.id
        val localExisting = state.settings.note_tags.orEmpty()[noteId].orEmpty()
        if (localExisting.any { it.equals(cleaned, ignoreCase = true) }) return

        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    val curMap = remote.note_tags.orEmpty().toMutableMap()
                    val existing = curMap[noteId].orEmpty()
                    if (existing.none { it.equals(cleaned, ignoreCase = true) }) {
                        curMap[noteId] = existing + cleaned
                    }
                    remote.copy(note_tags = curMap.takeIf { it.isNotEmpty() })
                }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not add tag.") }
            }
        }
    }

    fun removeTagFromCurrentNote(tag: String) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE) return

        val noteId = open.id
        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    val curMap = remote.note_tags.orEmpty().toMutableMap()
                    val remaining = curMap[noteId].orEmpty().filterNot { it.equals(tag, ignoreCase = true) }
                    if (remaining.isEmpty()) {
                        curMap.remove(noteId)
                    } else {
                        curMap[noteId] = remaining
                    }
                    remote.copy(note_tags = curMap.takeIf { it.isNotEmpty() })
                }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not remove tag.") }
            }
        }
    }

    fun setSearchFilterQuery(query: String) {
        onUserActivity()
        _uiState.update { it.copy(searchFilterQuery = query) }
    }

    fun setActiveTagFilter(tag: String?) {
        onUserActivity()
        _uiState.update { it.copy(activeTagFilter = tag?.takeIf { t -> t.isNotBlank() }) }
    }

    // ---- Drive Version History / Revisions ----------------------------------

    fun loadRevisionsForCurrentNote() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Version history requires an online connection.") }
            return
        }

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    revisionsState = RevisionsDialogState(
                        noteId = open.id,
                        noteName = open.name,
                        isLoading = true,
                    ),
                )
            }
            try {
                val revisions = driveApi.listFileRevisions(open.id)
                _uiState.update { cur ->
                    cur.copy(
                        revisionsState = cur.revisionsState?.copy(
                            isLoading = false,
                            revisions = revisions,
                            error = null,
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        revisionsState = cur.revisionsState?.copy(
                            isLoading = false,
                            error = "Could not load version history.",
                        ),
                    )
                }
            }
        }
    }

    fun previewRevision(revId: String) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        val revState = _uiState.value.revisionsState ?: return
        val rev = revState.revisions.firstOrNull { it.id == revId } ?: return
        val fp = filePasswordChars ?: return

        viewModelScope.launch {
            _uiState.update {
                it.copy(revisionsState = it.revisionsState?.copy(isLoading = true, error = null))
            }
            try {
                val cipher = driveApi.downloadRevisionText(open.id, revId)
                val decrypted = withContext(Dispatchers.Default) {
                    val outer = crypto.decryptData(cipher, fp)
                    if (SensitiveNote.isSensitiveContent(outer)) {
                        val notePwd = currentNotePasswordChars
                            ?: throw IllegalStateException("Sensitive note password unavailable.")
                        crypto.decryptData(SensitiveNote.unwrapSensitive(outer), notePwd)
                    } else {
                        outer
                    }
                }
                val (_, body) = HtmlCodec.parseLegacyNote(decrypted)
                val isRichText = NoteExport.inferNoteType(body) == "richtext"
                val blocks = if (isRichText) HtmlCodec.parseHtmlToBlocks(body) else emptyList()

                _uiState.update { cur ->
                    cur.copy(
                        revisionsState = cur.revisionsState?.copy(
                            isLoading = false,
                            preview = RevisionPreviewState(
                                revision = rev,
                                html = body,
                                blocks = blocks,
                                isRichText = isRichText,
                            ),
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        revisionsState = cur.revisionsState?.copy(
                            isLoading = false,
                            error = "Could not decrypt this revision.",
                        ),
                    )
                }
            }
        }
    }

    fun restoreRevisionToEditor(html: String) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (_uiState.value.mode == VaultMode.OFFLINE || open.viewMode != NoteViewMode.RICH_TEXT) return

        val restoredBlocks = HtmlCodec.parseHtmlToBlocks(html)
        pushUndoSnapshot(open.blocks)
        val serialized = HtmlCodec.serializeBlocksToHtml(restoredBlocks)
        val newHash = crypto.sha256Hex(serialized)
        val isDirty = savedContentHash == null || newHash != savedContentHash

        _uiState.update { state ->
            val cur = state.openNote ?: return@update state
            state.copy(
                revisionsState = null,
                openNote = cur.copy(
                    editMode = true,
                    quickCopyMode = false,
                    blocks = restoredBlocks,
                    isDirty = isDirty,
                    canUndo = undoStack.isNotEmpty(),
                    canRedo = redoStack.isNotEmpty(),
                ),
                toastMessage = "Revision loaded into editor — tap Save to commit",
            )
        }
    }

    fun closeRevisionsDialog() {
        _uiState.update { it.copy(revisionsState = null) }
    }

    // ---- RAM-Only Full-Text Search ------------------------------------------

    fun openRamSearch() {
        onUserActivity()
        _uiState.update { it.copy(ramSearchState = RamSearchState(isOpen = true)) }
    }

    fun closeRamSearch() {
        ramSearchJob?.cancel()
        ramSearchJob = null
        // Discard all plaintext snippets from memory immediately.
        _uiState.update { it.copy(ramSearchState = RamSearchState(isOpen = false)) }
    }

    fun runRamFullTextSearch(query: String) {
        onUserActivity()
        ramSearchJob?.cancel()
        val trimmed = query.trim()
        if (trimmed.isEmpty()) {
            _uiState.update {
                it.copy(
                    ramSearchState = RamSearchState(
                        isOpen = true,
                        query = query,
                    ),
                )
            }
            return
        }

        val fp = filePasswordChars ?: return
        val entriesSnapshot = _uiState.value.entries
        val isOffline = _uiState.value.mode == VaultMode.OFFLINE
        val qLower = trimmed.lowercase()

        ramSearchJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    ramSearchState = RamSearchState(
                        isOpen = true,
                        query = query,
                        isSearching = true,
                        scannedCount = 0,
                        totalCount = entriesSnapshot.size,
                    ),
                )
            }

            val results = ArrayList<RamSearchResult>()
            var skippedSensitive = 0

            for ((index, entry) in entriesSnapshot.withIndex()) {
                val fileType = entry.appProperties["FileType"]?.lowercase().orEmpty()
                val isSensitiveMeta = entry.appProperties["Sensitive"] == "yes"
                if (isSensitiveMeta) {
                    skippedSensitive++
                    _uiState.update { state ->
                        state.copy(
                            ramSearchState = state.ramSearchState.copy(
                                scannedCount = index + 1,
                                skippedSensitiveCount = skippedSensitive,
                            ),
                        )
                    }
                    continue
                }
                if (fileType.isNotEmpty() && fileType != "richtext") {
                    _uiState.update { state ->
                        state.copy(ramSearchState = state.ramSearchState.copy(scannedCount = index + 1))
                    }
                    continue
                }

                val cipher: String? = if (isOffline) {
                    if (entry.cached && !entry.localKey.isNullOrBlank()) {
                        runCatching { localVault.readCachedEntryCipher(entry.localKey) }.getOrNull()
                    } else {
                        null
                    }
                } else {
                    val localKey = entry.localKey
                    val cached = if (_uiState.value.trustedDevice && entry.cached && !localKey.isNullOrBlank()) {
                        runCatching { localVault.readCachedEntryCipher(localKey) }.getOrNull()
                    } else {
                        null
                    }
                    cached ?: runCatching { driveApi.downloadText(entry.id) }.getOrNull()
                }

                if (cipher != null) {
                    val scanHit = withContext(Dispatchers.Default) {
                        val plainRaw = runCatching { crypto.decryptData(cipher, fp) }.getOrNull()
                            ?: return@withContext null
                        if (SensitiveNote.isSensitiveContent(plainRaw)) {
                            return@withContext Pair(-1, "")
                        }
                        val (_, body) = HtmlCodec.parseLegacyNote(plainRaw)
                        if (NoteExport.inferNoteType(body) != "richtext") {
                            return@withContext null
                        }
                        val plainText = HtmlCodec.extractPlainText(body)
                        val lower = plainText.lowercase()
                        var count = 0
                        var firstHit = -1
                        var pos = 0
                        while (pos <= lower.length - qLower.length) {
                            val idx = lower.indexOf(qLower, startIndex = pos)
                            if (idx < 0) break
                            if (firstHit < 0) firstHit = idx
                            count++
                            pos = idx + qLower.length
                        }
                        if (count > 0) {
                            val snippetStart = (firstHit - 40).coerceAtLeast(0)
                            val snippetEnd = (firstHit + qLower.length + 80).coerceAtMost(plainText.length)
                            val prefix = if (snippetStart > 0) "…" else ""
                            val suffix = if (snippetEnd < plainText.length) "…" else ""
                            val snippet = prefix + plainText.substring(snippetStart, snippetEnd)
                                .replace('\n', ' ')
                                .trim() + suffix
                            count to snippet
                        } else {
                            null
                        }
                    }

                    if (scanHit != null) {
                        if (scanHit.first == -1) {
                            skippedSensitive++
                        } else {
                            results.add(
                                RamSearchResult(
                                    entry = entry,
                                    snippet = scanHit.second,
                                    matchCount = scanHit.first,
                                ),
                            )
                        }
                    }
                }

                _uiState.update { state ->
                    state.copy(
                        ramSearchState = state.ramSearchState.copy(
                            scannedCount = index + 1,
                            skippedSensitiveCount = skippedSensitive,
                            results = results.toList(),
                        ),
                    )
                }
            }

            _uiState.update { state ->
                state.copy(
                    ramSearchState = state.ramSearchState.copy(
                        isSearching = false,
                        results = results.toList(),
                    ),
                )
            }
        }
    }

    // ---- Note Export & Local Sensitive File Decrypt -------------------------

    fun buildCurrentNoteExport(): ExportedNote? {
        onUserActivity()
        val open = _uiState.value.openNote ?: return null
        if (_uiState.value.mode == VaultMode.OFFLINE && !open.cached) return null

        val content = when (open.viewMode) {
            NoteViewMode.RICH_TEXT -> HtmlCodec.serializeBlocksToHtml(open.blocks)
            NoteViewMode.IMAGE,
            NoteViewMode.AUDIO,
            NoteViewMode.UNDISPLAYABLE,
            -> open.mediaDataUrl ?: return null
            NoteViewMode.EMPTY,
            NoteViewMode.OFFLINE_NOT_CACHED,
            -> return null
        }

        val exported = NoteExport.buildNoteExport(open.name, content)
        _uiState.update { it.copy(exportedNoteEvent = exported) }
        return exported
    }

    fun consumeExportedNote() {
        _uiState.update { it.copy(exportedNoteEvent = null) }
    }

    fun decryptLocalSensitiveFile(
        rawContent: String,
        password: String,
        fileName: String = "note.sensitive",
    ): ExportedNote {
        val payload = SensitiveNote.findSensitivePayload(rawContent)
            ?: throw IllegalArgumentException("This file is not a sensitive note exported by eNotesMgr.")
        val plain = crypto.decryptData(payload, password)
        return NoteExport.buildNoteExport(SensitiveNote.sensitiveBaseName(fileName), plain)
    }

    // ---- Settings, TOTP, Master Password, Revocation, Recovery, Danger Zone -

    fun navigateToSettings() {
        onUserActivity()
        if (hasUnsavedChanges()) {
            _uiState.update {
                it.copy(
                    unsavedChangesPrompt = UnsavedChangesPrompt(
                        message = "You have unsaved changes. Save before opening Settings?",
                        pendingAction = PendingUnsavedAction.OpenSettings,
                    ),
                )
            }
            return
        }
        openSettingsInternal()
    }

    private fun openSettingsInternal() {
        _uiState.update { it.copy(screen = VaultScreen.SETTINGS, inlineError = null) }
        refreshHygieneStats()
        if (_uiState.value.mode == VaultMode.ONLINE) {
            viewModelScope.launch {
                val folders = vaultFolders ?: return@launch
                val fp = filePasswordChars ?: return@launch
                runCatching {
                    val sf = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
                    if (sf != null) {
                        val cipher = driveApi.downloadText(sf.id)
                        val latest = withContext(Dispatchers.Default) {
                            VaultJson.decodeFromString(
                                SettingsJson.serializer(),
                                crypto.decryptData(cipher, fp),
                            )
                        }
                        applySettingsToSession(latest)
                        _uiState.update { it.copy(settings = latest) }
                    }
                }
            }
        }
    }

    fun navigateBackToMain() {
        onUserActivity()
        _uiState.update {
            it.copy(
                screen = VaultScreen.MAIN,
                inlineError = null,
                totpEnrollment = null,
            )
        }
    }

    fun saveSettings(
        timeoutSeconds: Int,
        theme: String,
        fontSize: String,
        offlineTtlDays: Int,
        offlineMaxFileMb: Int,
        sensitiveRelockSeconds: Int,
        backgroundLockSeconds: Int?,
        blurOnWindowBlur: Boolean,
        requireMasterWithBiometrics: Boolean,
        blockOnRootTamper: Boolean,
    ) {
        onUserActivity()
        if (
            timeoutSeconds < SessionSecurityController.MIN_SESSION_TIMEOUT_SECONDS ||
            timeoutSeconds > SessionSecurityController.MAX_SESSION_TIMEOUT_SECONDS
        ) {
            _uiState.update {
                it.copy(
                    inlineError = "Session timeout must be between ${SessionSecurityController.MIN_SESSION_TIMEOUT_SECONDS} and ${SessionSecurityController.MAX_SESSION_TIMEOUT_SECONDS} seconds.",
                )
            }
            return
        }

        viewModelScope.launch {
            val newLocalPrefs = LocalSecurityPrefs(
                requireMasterWithBiometrics = requireMasterWithBiometrics,
                blockOnRootTamper = blockOnRootTamper,
            )
            runCatching { localVault.saveLocalSecurityPrefs(newLocalPrefs) }
            val assessment = evaluateDeviceIntegrity(blockOnRootTamper)
            val report = assessment.toLegacyIntegrityReport()
            if (assessment.hardBlockFindings.isNotEmpty()) {
                _uiState.update {
                    it.copy(
                        localSecurityPrefs = newLocalPrefs,
                        threatAssessment = assessment,
                        integrityReport = report,
                        integrityBannerDismissed = false,
                    )
                }
                logout(forceLogin = true, overrideScreen = VaultScreen.ROOT_BLOCKED)
                return@launch
            }
            _uiState.update { cur ->
                cur.copy(
                    localSecurityPrefs = newLocalPrefs,
                    threatAssessment = assessment,
                    integrityReport = report,
                    hygiene = cur.hygiene.copy(
                        integrityReport = report,
                        threatAssessment = assessment,
                    ),
                    inlineError = null,
                )
            }

            if (_uiState.value.mode == VaultMode.OFFLINE) {
                _uiState.update {
                    it.copy(
                        toastMessage = "Device security preferences saved (connect online to change synced settings).",
                    )
                }
                return@launch
            }

            val normalizedTheme = if (theme.equals("Dark", ignoreCase = true)) "Dark" else "Light"
            val normalizedFont = when (fontSize.trim().lowercase()) {
                "compact" -> "Compact"
                "large" -> "Large"
                else -> "Normal"
            }

            _uiState.update { it.copy(busyMessage = "Saving settings...") }
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    // Omit default optional fields when previously unset (exact web settings.js parity).
                    val nextTtl = if (
                        offlineTtlDays == LocalVaultRepository.DEFAULT_OFFLINE_TTL_DAYS &&
                        remote.offline_cache_ttl_days == null
                    ) null else offlineTtlDays.coerceAtLeast(0)

                    val nextMaxMb = if (
                        offlineMaxFileMb == LocalVaultRepository.DEFAULT_OFFLINE_MAX_FILE_MB &&
                        remote.offline_max_file_mb == null
                    ) null else offlineMaxFileMb.coerceAtLeast(0)

                    val nextFont = if (normalizedFont == "Normal" && remote.note_font_size == null) {
                        null
                    } else {
                        normalizedFont
                    }

                    val nextRelock = if (
                        sensitiveRelockSeconds == SessionSecurityController.DEFAULT_SENSITIVE_RELOCK_SECONDS &&
                        remote.sensitive_relock_seconds == null
                    ) null else sensitiveRelockSeconds.coerceAtLeast(0)

                    val nextBgLock = backgroundLockSeconds?.coerceAtLeast(0)

                    val nextBlur = if (!blurOnWindowBlur && remote.blur_on_window_blur == null) {
                        null
                    } else {
                        blurOnWindowBlur
                    }

                    remote.copy(
                        session_timeout_seconds = timeoutSeconds,
                        app_theme = normalizedTheme,
                        offline_cache_ttl_days = nextTtl,
                        offline_max_file_mb = nextMaxMb,
                        note_font_size = nextFont,
                        sensitive_relock_seconds = nextRelock,
                        background_lock_seconds = nextBgLock,
                        blur_on_window_blur = nextBlur,
                    )
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.MAIN,
                        toastMessage = "Settings saved",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not save settings."),
                    )
                }
            }
        }
    }

    fun startTotpEnrollment() {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val secret = TotpEngine.generateTotpSecret()
        val uri = TotpEngine.buildOtpAuthUri(email = _uiState.value.userEmail, secret = secret)
        val qr = QrGenerator.encodeQrMatrix(uri)
        _uiState.update {
            it.copy(
                totpEnrollment = TotpEnrollmentState(
                    secret = secret,
                    formattedSecret = TotpEngine.formatSecretForDisplay(secret),
                    otpAuthUri = uri,
                    qrMatrix = qr,
                ),
            )
        }
    }

    fun cancelTotpEnrollment() {
        _uiState.update { it.copy(totpEnrollment = null) }
    }

    fun enableTotp(
        masterPassword: String,
        secret: String,
        code: String,
    ) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Enabling Two-Factor Auth...",
                    totpEnrollment = it.totpEnrollment?.copy(error = null),
                )
            }
            val verifiedMaster = verifyMasterPasswordAgainstDrive(masterPassword)
            if (!verifiedMaster) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        totpEnrollment = it.totpEnrollment?.copy(error = "Incorrect master password."),
                        inlineError = "Incorrect master password.",
                    )
                }
                return@launch
            }

            val normalized = code.replace(Regex("[\\s-]+"), "")
            val validCode = runCatching { TotpEngine.verifyTotp(secret, normalized) }.getOrDefault(false)
            if (!validCode) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        totpEnrollment = it.totpEnrollment?.copy(
                            error = "Invalid 6-digit code. Check your authenticator app and try again.",
                        ),
                        inlineError = "Invalid 6-digit code.",
                    )
                }
                return@launch
            }

            val newTotpConfig = TotpConfig(
                enabled = true,
                secret = secret,
                algorithm = "SHA1",
                digits = TotpEngine.DEFAULT_TOTP_DIGITS,
                period = TotpEngine.DEFAULT_TOTP_PERIOD,
            )
            try {
                persistMergedSettingsToDriveAndCache(totpEnabledOverride = true) { remote ->
                    remote.copy(totp = newTotpConfig)
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        totpVerified = true,
                        totpEnrollment = null,
                        toastMessage = "Two-Factor Auth enabled",
                    )
                }
                refreshHygieneStats()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not enable Two-Factor Auth. Please try again."),
                    )
                }
            }
        }
    }

    fun disableTotp(
        masterPassword: String,
        code: String,
    ) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val totpCfg = _uiState.value.settings.totp
        if (totpCfg == null || !totpCfg.enabled || totpCfg.secret.isBlank()) return

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Disabling Two-Factor Auth...", inlineError = null) }
            val verifiedMaster = verifyMasterPasswordAgainstDrive(masterPassword)
            if (!verifiedMaster) {
                _uiState.update { it.copy(busyMessage = null, inlineError = "Incorrect master password.") }
                return@launch
            }

            val normalized = code.replace(Regex("[\\s-]+"), "")
            val validCode = runCatching {
                TotpEngine.verifyTotp(
                    secret = totpCfg.secret,
                    code = normalized,
                    period = totpCfg.period.takeIf { it > 0 } ?: TotpEngine.DEFAULT_TOTP_PERIOD,
                    digits = totpCfg.digits.takeIf { it in 1..10 } ?: TotpEngine.DEFAULT_TOTP_DIGITS,
                )
            }.getOrDefault(false)

            if (!validCode) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Invalid 6-digit authenticator code.",
                    )
                }
                return@launch
            }

            try {
                persistMergedSettingsToDriveAndCache(totpEnabledOverride = false) { remote ->
                    remote.copy(totp = null)
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        totpVerified = false,
                        toastMessage = "Two-Factor Auth disabled",
                    )
                }
                refreshHygieneStats()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not disable Two-Factor Auth. Please try again."),
                    )
                }
            }
        }
    }

    fun changeMasterPassword(
        currentMaster: String,
        newMaster: String,
    ) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        val ruleError = PasswordRules.validateMasterPassword(newMaster)
        if (ruleError != null) {
            _uiState.update { it.copy(inlineError = ruleError) }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Updating master password...", inlineError = null) }
            val verified = verifyMasterPasswordAgainstDrive(currentMaster)
            if (!verified) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Incorrect current master password.",
                    )
                }
                return@launch
            }

            val newMasterChars = newMaster.toCharArray()
            try {
                val configJsonStr = VaultJson.encodeToString(
                    ConfigJson.serializer(),
                    ConfigJson(file_password = String(fp)),
                )
                val newCipher = withContext(Dispatchers.Default) {
                    crypto.encryptVerified(configJsonStr, newMasterChars)
                }
                val cfgMeta = NoteExport.appMetaProps("config")
                driveApi.upsertTextFile(
                    name = CONFIG_FILE_NAME,
                    content = newCipher,
                    parentId = folders.config,
                    appProperties = cfgMeta.create,
                    updateAppProperties = cfgMeta.update,
                )

                if (_uiState.value.trustedDevice) {
                    runCatching {
                        localVault.cacheUpdatedConfig(
                            filePassword = fp,
                            configCipher = newCipher,
                        )
                    }
                }

                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lastSyncAt = if (it.trustedDevice) System.currentTimeMillis() else it.lastSyncAt,
                        toastMessage = "Master password updated",
                    )
                }
                refreshHygieneStats()
            } catch (e: Exception) {
                val msg = if (e.message == "ENCRYPT_VERIFY_FAILED") {
                    "Could not securely update your master password (encryption self-check failed). Your old password was left untouched."
                } else {
                    "Could not update your master password. Please try again."
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Change Master Password", msg),
                    )
                }
            } finally {
                Arrays.fill(newMasterChars, '\u0000')
            }
        }
    }

    fun revokeAllTrustedDevices(
        masterPassword: String,
        keepCurrentDevice: Boolean,
    ) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Revoking trusted devices...", inlineError = null) }
            val verified = verifyMasterPasswordAgainstDrive(masterPassword)
            if (!verified) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Incorrect master password.",
                    )
                }
                return@launch
            }

            try {
                val (nextSettings, settingsCipher) = readMergeWriteSettingsOnDrive { remote ->
                    val nextEpoch = (remote.device_epoch ?: 0) + 1
                    remote.copy(device_epoch = nextEpoch)
                }
                applySettingsToSession(nextSettings)
                _uiState.update { it.copy(settings = nextSettings) }

                val fp = filePasswordChars
                if (keepCurrentDevice && _uiState.value.trustedDevice && fp != null) {
                    runCatching {
                        localVault.cacheUpdatedSettings(
                            filePassword = fp,
                            settingsCipher = settingsCipher,
                            settingsJson = nextSettings,
                        )
                    }
                    _uiState.update { it.copy(lastSyncAt = System.currentTimeMillis()) }
                } else if (!keepCurrentDevice) {
                    runCatching { localVault.forgetDevice() }
                    cachedBiometricIvB64 = null
                    _uiState.update {
                        it.copy(
                            trustedDevice = false,
                            hasTrustedDeviceMeta = false,
                            trustedAccountEmail = null,
                            biometricEnrolled = false,
                            lastSyncAt = null,
                        )
                    }
                }

                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Trusted devices revoked",
                            message = "All other trusted devices have been revoked. Any revoked phone or browser will wipe its local cache as soon as it reconnects to Google Drive. " +
                                "If your device was lost or stolen, also sign it out via Google Account Device Activity and change your Master Password.",
                        ),
                    )
                }
                refreshHygieneStats()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not revoke trusted devices right now. Please try again."),
                    )
                }
            }
        }
    }

    fun regenerateRecoveryCodes() {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Generating recovery codes...", inlineError = null) }
            sessionSecurity.suspendTimers()
            try {
                val configJsonStr = VaultJson.encodeToString(
                    ConfigJson.serializer(),
                    ConfigJson(file_password = String(fp)),
                )
                val (codes, oldFiles) = createRecoveryCodesOnDrive(folders.recovery, configJsonStr)
                val isMandatory = _uiState.value.mandatoryRecoveryReminder != null
                pendingRecoveryCommit = PendingRecoveryCommitContext(
                    oldFiles = oldFiles,
                    fromSetup = false,
                    fromReset = false,
                )
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        mandatoryRecoveryReminder = null,
                        screen = VaultScreen.RECOVERY_CODES,
                        recoveryCodesFlow = RecoveryCodesFlowState(
                            codes = codes,
                            oldFilesCount = oldFiles.size,
                            filename = PasswordRules.recoveryCodesFilename(it.username),
                            mandatory = isMandatory,
                            fromSetup = false,
                            fromReset = false,
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Error",
                            message = "Could not generate recovery codes. Please try again.",
                        ),
                    )
                }
            } finally {
                sessionSecurity.resumeTimers()
            }
        }
    }

    fun confirmRecoveryCodesSaved() {
        val commitCtx = pendingRecoveryCommit ?: run {
            _uiState.update {
                it.copy(
                    recoveryCodesFlow = null,
                    screen = VaultScreen.MAIN,
                )
            }
            return
        }
        pendingRecoveryCommit = null

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Finalizing recovery codes...") }
            var notDeleted = 0
            for (oldFile in commitCtx.oldFiles) {
                try {
                    driveApi.deleteFile(oldFile.id)
                } catch (e: Exception) {
                    if (e !is DriveApiException || e.statusCode != 404) {
                        notDeleted++
                    }
                }
            }
            if (commitCtx.usedRecoveryFileId != null) {
                runCatching { driveApi.deleteFile(commitCtx.usedRecoveryFileId) }
            }

            if (commitCtx.fromReset) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        recoveryCodesFlow = null,
                        alertDialog = AlertDialogState(
                            title = "Master password reset",
                            message = "Recovery code used successfully and 10 new recovery codes are active. " +
                                "You can now use your new master password to login.",
                        ),
                    )
                }
                logout(forceLogin = true)
                return@launch
            }

            val warning = if (notDeleted > 0) {
                AlertDialogState(
                    title = "Note",
                    message = "$notDeleted of your previous recovery codes could not be removed and still work. Generate new codes again to remove them.",
                )
            } else {
                null
            }

            _uiState.update {
                it.copy(
                    busyMessage = null,
                    recoveryCodesFlow = null,
                    screen = VaultScreen.MAIN,
                    alertDialog = warning,
                    toastMessage = if (warning == null) "Recovery codes saved" else it.toastMessage,
                )
            }
            refreshHygieneStats()
        }
    }

    fun wipeAllAppData(masterPassword: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) {
            _uiState.update {
                it.copy(
                    alertDialog = AlertDialogState(
                        title = "Wipe all App Data",
                        message = "Connect to Google first to wipe your Google Drive data.",
                    ),
                )
            }
            return
        }
        val folders = vaultFolders ?: return

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Verifying master password...", inlineError = null) }
            val ok = verifyMasterPasswordAgainstDrive(masterPassword)
            if (!ok) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Wipe all App Data",
                            message = "Incorrect master password. Your app data was NOT deleted.",
                        ),
                    )
                }
                return@launch
            }

            _uiState.update { it.copy(busyMessage = "Wiping all app data...") }
            try {
                driveApi.deleteFile(folders.manager)
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Error",
                            message = "Could not delete your app data. Please try again.",
                        ),
                    )
                }
                return@launch
            }

            runCatching { localVault.forgetDevice() }
            cachedBiometricIvB64 = null
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    alertDialog = AlertDialogState(
                        title = "App data wiped",
                        message = "You have to setup your eNotes Manager again.",
                    ),
                )
            }
            logout(forceLogin = true)
        }
    }

    fun forgetThisDevice() {
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Forgetting this device...") }
            try {
                localVault.forgetDevice()
                cachedBiometricIvB64 = null
                val wasOffline = _uiState.value.mode == VaultMode.OFFLINE
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        trustedDevice = false,
                        hasTrustedDeviceMeta = false,
                        trustedAccountEmail = null,
                        biometricEnrolled = false,
                        lastSyncAt = null,
                    )
                }
                if (wasOffline) {
                    logout(forceLogin = true, notice = "This device's offline vault has been cleared.")
                } else {
                    _uiState.update { it.copy(toastMessage = "Device forgotten") }
                    refreshHygieneStats()
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not clear local offline data. Please try again."),
                    )
                }
            }
        }
    }

    fun lockNow() {
        val state = _uiState.value
        val hasTrusted = state.trustedDevice || state.hasTrustedDeviceMeta
        logout(forceLogin = !hasTrusted, notice = null)
    }

    fun logout(
        forceLogin: Boolean = false,
        notice: String? = null,
        overrideScreen: VaultScreen? = null,
    ) {
        ramSearchJob?.cancel()
        ramSearchJob = null
        cancelSecretRevealTimers()
        clearEditorHistory()
        clearPendingUnlockContexts()

        // Zeroize all RAM-held secrets immediately.
        setFilePassword(null)
        setCurrentNotePassword(null)
        vaultFolders = null
        driveApi.accessToken = null
        driveApi.clearFileIdCache()
        pendingAuthForReconnect = false

        sessionSecurity.stopSession()
        screenProtection.revokeTemporaryScreenshots()
        clipboard.clearOnLock()

        savedContentHtml = null
        savedContentHash = null

        val currentScreenProtection = screenProtection.state.value
        val currentCurtainVisible = sessionSecurity.isPrivacyCurtainVisible.value

        viewModelScope.launch {
            val meta = if (!forceLogin && overrideScreen == null) {
                runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
                    ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
            } else {
                null
            }

            if (meta != null) {
                val bioEnrolled = hasValidBiometricEnrollment(meta)
                cachedBiometricIvB64 = if (bioEnrolled) meta.biometricIv else null
                _uiState.update { cur ->
                    VaultUiState(
                        screen = VaultScreen.UNLOCK,
                        mode = VaultMode.OFFLINE,
                        isOnline = cur.isOnline,
                        isInitializing = false,
                        loginNotice = notice,
                        alertDialog = cur.alertDialog,
                        userEmail = meta.accountEmail,
                        username = meta.username,
                        fullName = meta.fullName,
                        localSecurityPrefs = cur.localSecurityPrefs,
                        trustedDevice = true,
                        hasTrustedDeviceMeta = true,
                        trustedAccountEmail = meta.accountEmail,
                        defaultTrustDeviceChecked = true,
                        biometricAvailable = cur.biometricAvailable,
                        biometricEnrolled = bioEnrolled,
                        lastSyncAt = meta.lastSyncAt,
                        isPrivacyCurtainVisible = currentCurtainVisible,
                        screenProtection = currentScreenProtection,
                        integrityReport = cur.integrityReport,
                        threatAssessment = cur.threatAssessment,
                        integrityBannerDismissed = cur.integrityBannerDismissed,
                    )
                }
            } else {
                val stillTrusted = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
                    ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                val bioEnrolled = hasValidBiometricEnrollment(stillTrusted)
                cachedBiometricIvB64 = if (bioEnrolled) stillTrusted?.biometricIv else null
                _uiState.update { cur ->
                    VaultUiState(
                        screen = overrideScreen ?: VaultScreen.LOGIN,
                        mode = VaultMode.ONLINE,
                        isOnline = cur.isOnline,
                        isInitializing = false,
                        loginNotice = notice,
                        alertDialog = cur.alertDialog,
                        localSecurityPrefs = cur.localSecurityPrefs,
                        hasTrustedDeviceMeta = stillTrusted != null,
                        trustedAccountEmail = stillTrusted?.accountEmail,
                        biometricAvailable = cur.biometricAvailable,
                        biometricEnrolled = bioEnrolled,
                        isPrivacyCurtainVisible = currentCurtainVisible,
                        screenProtection = currentScreenProtection,
                        integrityReport = cur.integrityReport,
                        threatAssessment = cur.threatAssessment,
                        integrityBannerDismissed = if (overrideScreen == VaultScreen.ROOT_BLOCKED) false else cur.integrityBannerDismissed,
                    )
                }
            }
        }
    }

    private fun relockSensitiveNote() {
        val open = _uiState.value.openNote ?: return
        if (!open.isSensitive) return

        cancelSecretRevealTimers()
        clearEditorHistory()
        setCurrentNotePassword(null)
        sessionSecurity.setSensitiveNoteOpen(false)
        savedContentHtml = null
        savedContentHash = null

        _uiState.update {
            it.copy(
                openNote = null,
                revisionsState = null,
                toastMessage = "Sensitive note re-locked due to inactivity.",
            )
        }
    }

    // ---- Vault Hygiene Stats & Beyond-Bitwarden Security Controls -----------

    fun setTemporaryScreenshotsAllowed(enabled: Boolean): Boolean {
        onUserActivity()
        if (!enabled) {
            screenProtection.revokeTemporaryScreenshots()
            _uiState.update {
                it.copy(
                    screenProtection = screenProtection.state.value,
                    toastMessage = "Screenshot protection restored (FLAG_SECURE ON)",
                )
            }
            return true
        }

        val allowed = screenProtection.enableTemporaryScreenshots(
            durationSeconds = ScreenProtectionMonitor.DEFAULT_TEMP_SCREENSHOT_SECONDS,
            scope = viewModelScope,
        )
        val updated = screenProtection.state.value
        if (!allowed) {
            val reason = updated.captureReason ?: "screen recording or external display is active"
            _uiState.update {
                it.copy(
                    screenProtection = updated,
                    toastMessage = "Cannot allow screenshots: $reason.",
                )
            }
            return false
        }

        _uiState.update {
            it.copy(
                screenProtection = updated,
                toastMessage = "Screenshots temporarily allowed for 5 minutes (auto-reverts on lock or background).",
            )
        }
        return true
    }

    fun setHardBlockRootAndUsb(enabled: Boolean) {
        onUserActivity()
        viewModelScope.launch {
            val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val updatedPrefs = currentPrefs.copy(blockOnRootTamper = enabled)
            runCatching { localVault.saveLocalSecurityPrefs(updatedPrefs) }

            val assessment = evaluateDeviceIntegrity(enabled)
            val report = assessment.toLegacyIntegrityReport()

            if (assessment.hardBlockFindings.isNotEmpty()) {
                _uiState.update { cur ->
                    cur.copy(
                        localSecurityPrefs = updatedPrefs,
                        threatAssessment = assessment,
                        integrityReport = report,
                        integrityBannerDismissed = false,
                    )
                }
                logout(forceLogin = true, overrideScreen = VaultScreen.ROOT_BLOCKED)
                return@launch
            }

            val toast = when {
                enabled && assessment.isHardBlocked ->
                    "Hard-block enabled — future unlocks will be blocked while root, USB debugging, or suspicious overlays remain active."
                enabled ->
                    "Hard-block enabled for root, USB debugging, and suspicious overlays."
                else ->
                    "Hard-block disabled — root, USB debugging, and suspicious overlays will show a warning banner."
            }

            _uiState.update { cur ->
                cur.copy(
                    localSecurityPrefs = updatedPrefs,
                    threatAssessment = assessment,
                    integrityReport = report,
                    hygiene = cur.hygiene.copy(
                        integrityReport = report,
                        threatAssessment = assessment,
                    ),
                    toastMessage = toast,
                )
            }
        }
    }

    fun refreshHygieneStats() {
        viewModelScope.launch {
            val state = _uiState.value
            val cachedStats = runCatching { localVault.getCachedVaultStats() }.getOrNull()
            val keystoreDesc = withContext(Dispatchers.Default) {
                runCatching { keystore.hardwareBackingDescription() }.getOrDefault("Software Keystore")
            }
            val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(state.localSecurityPrefs)
            val assessment = evaluateDeviceIntegrity(localPrefs.blockOnRootTamper)
            val report = assessment.toLegacyIntegrityReport()
            val bioAvailable = BiometricAuthHelper.isStrongBiometricAvailable(appContext)
            val meta = runCatching { localVault.getTrustedDeviceMeta() }.getOrNull()
            val bioEnrolled = hasValidBiometricEnrollment(meta)
            cachedBiometricIvB64 = if (bioEnrolled) meta?.biometricIv else null

            val recoveryCount: Int?
            val recoveryStatus: String
            val folders = vaultFolders
            if (state.mode == VaultMode.ONLINE && folders != null) {
                val count = runCatching { countRecoveryCodes(folders.recovery) }.getOrNull()
                recoveryCount = count
                recoveryStatus = if (count != null) "$count remaining" else "Unavailable"
            } else {
                recoveryCount = null
                recoveryStatus = "Available online"
            }

            if (assessment.hardBlockFindings.isNotEmpty()) {
                _uiState.update { cur ->
                    cur.copy(
                        threatAssessment = assessment,
                        integrityReport = report,
                        integrityBannerDismissed = false,
                    )
                }
                logout(forceLogin = true, overrideScreen = VaultScreen.ROOT_BLOCKED)
                return@launch
            }

            _uiState.update { cur ->
                cur.copy(
                    localSecurityPrefs = localPrefs,
                    threatAssessment = assessment,
                    integrityReport = report,
                    biometricAvailable = bioAvailable,
                    biometricEnrolled = bioEnrolled,
                    hygiene = VaultHygieneState(
                        recoveryCodesCount = recoveryCount,
                        recoveryCodesStatus = recoveryStatus,
                        totpEnabled = cur.isTotpEnabled,
                        cachedStats = cachedStats,
                        keystoreBacking = keystoreDesc,
                        biometricAvailable = bioAvailable,
                        biometricEnrolled = bioEnrolled,
                        integrityReport = report,
                        threatAssessment = assessment,
                    ),
                )
            }
        }
    }

    // ---- Utility & UI Interaction Helpers -----------------------------------

    fun onUserActivity() {
        sessionSecurity.recordActivity()
    }

    fun copySecret(text: String, label: String = "Copied", seconds: Int = 30): Boolean {
        onUserActivity()
        return clipboard.copySecret(text = text, label = label, seconds = seconds)
    }

    fun clearClipboardNow() {
        clipboard.clearNow()
    }

    fun keepClipboard() {
        clipboard.keep()
    }

    fun dismissIntegrityBanner() {
        _uiState.update { it.copy(integrityBannerDismissed = true) }
    }

    fun dismissAlert() {
        _uiState.update { it.copy(alertDialog = null) }
    }

    fun consumeToast() {
        _uiState.update { it.copy(toastMessage = null) }
    }

    fun clearInlineError() {
        _uiState.update { it.copy(inlineError = null) }
    }

    // ---- Internal Helpers ---------------------------------------------------

    private suspend fun evaluateDeviceIntegrity(
        hardBlockRootAndUsb: Boolean,
    ): GraduatedThreatAssessment = withContext(Dispatchers.Default) {
        graduatedIntegrityEvaluator(hardBlockRootAndUsb)
    }

    private suspend fun enforceIntegrityBeforeUnlock(): Boolean {
        val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
            .getOrDefault(_uiState.value.localSecurityPrefs)
        val assessment = evaluateDeviceIntegrity(localPrefs.blockOnRootTamper)
        val report = assessment.toLegacyIntegrityReport()
        _uiState.update {
            it.copy(
                localSecurityPrefs = localPrefs,
                threatAssessment = assessment,
                integrityReport = report,
                integrityBannerDismissed = if (assessment.isHardBlocked) false else it.integrityBannerDismissed,
            )
        }
        if (assessment.isHardBlocked) {
            setFilePassword(null)
            setCurrentNotePassword(null)
            clearPendingUnlockContexts()
            screenProtection.revokeTemporaryScreenshots()
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    screen = VaultScreen.ROOT_BLOCKED,
                    inlineError = null,
                )
            }
            return false
        }
        return true
    }

    private data class LoadedConfigResult(
        val config: ConfigJson,
        val configCipher: String,
        val otherOpenedKeys: List<String>,
    )

    private suspend fun loadConfigJsonSafe(
        folders: VaultFolders,
        masterPassword: CharArray,
    ): LoadedConfigResult {
        val configFiles = driveApi.listChildren(folders.config)
            .filter { it.name == CONFIG_FILE_NAME }
        if (configFiles.isEmpty()) throw IllegalStateException("NO_CONFIG")

        if (configFiles.size == 1) {
            val cipher = driveApi.downloadText(configFiles[0].id)
            val parsed = withContext(Dispatchers.Default) {
                runCatching {
                    val plain = crypto.decryptData(cipher, masterPassword)
                    VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                        .takeIf { it.file_password.isNotBlank() }
                }.getOrNull()
            } ?: throw IllegalStateException("DECRYPT_FAILED")
            return LoadedConfigResult(parsed, cipher, emptyList())
        }

        // Multiple config.json copies: try each, pick the copy whose file_password opens existing notes.
        data class OpenedCopy(
            val file: DriveFileEntry,
            val config: ConfigJson,
            val cipher: String,
        )

        val opened = ArrayList<OpenedCopy>()
        for (f in configFiles) {
            val cipher = runCatching { driveApi.downloadText(f.id) }.getOrNull() ?: continue
            val parsed = withContext(Dispatchers.Default) {
                runCatching {
                    val plain = crypto.decryptData(cipher, masterPassword)
                    VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                        .takeIf { it.file_password.isNotBlank() }
                }.getOrNull()
            }
            if (parsed != null) {
                opened.add(OpenedCopy(f, parsed, cipher))
            }
        }
        if (opened.isEmpty()) throw IllegalStateException("DECRYPT_FAILED")

        val byAge = opened.sortedBy { it.file.appProperties["DateTimeCreated"] ?: "9999" }
        val distinctKeys = opened.map { it.config.file_password }.distinct()
        var keeper = byAge.first()

        if (distinctKeys.size > 1) {
            val sampledNotes = driveApi.listChildren(folders.entries).take(5)
            for (note in sampledNotes) {
                val noteCipher = runCatching { driveApi.downloadText(note.id) }.getOrNull() ?: continue
                val matchingKeys = withContext(Dispatchers.Default) {
                    distinctKeys.filter { key ->
                        val kChars = key.toCharArray()
                        try {
                            crypto.decryptData(noteCipher, kChars)
                            true
                        } catch (_: Exception) {
                            false
                        } finally {
                            Arrays.fill(kChars, '\u0000')
                        }
                    }
                }
                if (matchingKeys.size == 1) {
                    keeper = byAge.first { it.config.file_password == matchingKeys[0] }
                    break
                }
            }
        }

        // Delete ONLY exact duplicates sharing the exact same file_password.
        for (copy in opened) {
            if (copy !== keeper && copy.config.file_password == keeper.config.file_password) {
                runCatching { driveApi.deleteFile(copy.file.id) }
            }
        }

        val otherKeys = opened
            .filter { it.config.file_password != keeper.config.file_password }
            .map { it.config.file_password }
            .distinct()

        return LoadedConfigResult(
            config = keeper.config,
            configCipher = keeper.cipher,
            otherOpenedKeys = otherKeys,
        )
    }

    private suspend fun verifyMasterPasswordAgainstDrive(masterPassword: String): Boolean {
        val folders = vaultFolders ?: return false
        val expectedFp = filePasswordChars ?: return false
        if (masterPassword.isEmpty()) return false

        val mpChars = masterPassword.toCharArray()
        return try {
            val configFiles = driveApi.listChildren(folders.config)
                .filter { it.name == CONFIG_FILE_NAME }
            for (file in configFiles) {
                val cipher = runCatching { driveApi.downloadText(file.id) }.getOrNull() ?: continue
                val matched = withContext(Dispatchers.Default) {
                    runCatching {
                        val plain = crypto.decryptData(cipher, mpChars)
                        val cfg = VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                        val candidate = cfg.file_password.toCharArray()
                        try {
                            candidate.contentEquals(expectedFp)
                        } finally {
                            Arrays.fill(candidate, '\u0000')
                        }
                    }.getOrDefault(false)
                }
                if (matched) return true
            }
            false
        } catch (_: Exception) {
            false
        } finally {
            Arrays.fill(mpChars, '\u0000')
        }
    }

    private suspend fun createRecoveryCodesOnDrive(
        recoveryFolderId: String,
        configJsonStr: String,
    ): Pair<List<String>, List<DriveFileEntry>> {
        val existing = driveApi.listChildren(recoveryFolderId)
        val oldFiles = existing.filter { it.name != ONE_RECOVERY_LEFT_MARKER }
        val codes = PasswordRules.generateRecoveryCodes()

        val encryptedPayloads = withContext(Dispatchers.Default) {
            codes.map { code ->
                val cChars = code.toCharArray()
                try {
                    crypto.encryptVerified(configJsonStr, cChars)
                } finally {
                    Arrays.fill(cChars, '\u0000')
                }
            }
        }

        val createdIds = ArrayList<String>(codes.size)
        try {
            val meta = NoteExport.createAppMeta("recovery")
            for (cipher in encryptedPayloads) {
                val created = driveApi.createTextFile(
                    name = PasswordRules.randomRecoveryFileName(),
                    content = cipher,
                    parentId = recoveryFolderId,
                    appProperties = meta,
                )
                createdIds.add(created.id)
            }
        } catch (err: Exception) {
            for (id in createdIds) {
                runCatching { driveApi.deleteFile(id) }
            }
            throw err
        }

        // Remove any legacy don't-ask marker file (best effort).
        existing.firstOrNull { it.name == ONE_RECOVERY_LEFT_MARKER }?.let { marker ->
            runCatching { driveApi.deleteFile(marker.id) }
        }

        return codes to oldFiles
    }

    private suspend fun countRecoveryCodes(recoveryFolderId: String): Int {
        val files = driveApi.listChildren(recoveryFolderId)
        files.firstOrNull { it.name == ONE_RECOVERY_LEFT_MARKER }?.let { marker ->
            runCatching { driveApi.deleteFile(marker.id) }
        }
        return files.count { it.name != ONE_RECOVERY_LEFT_MARKER }
    }

    private suspend fun checkMandatoryRecoveryReminder(recoveryFolderId: String) {
        val count = runCatching { countRecoveryCodes(recoveryFolderId) }.getOrNull() ?: return
        if (count <= 1) {
            _uiState.update {
                it.copy(mandatoryRecoveryReminder = MandatoryRecoveryReminder(remainingCount = count))
            }
        }
    }

    private suspend fun readMergeWriteSettingsOnDrive(
        mergeFn: (SettingsJson) -> SettingsJson,
    ): Pair<SettingsJson, String> {
        val folders = vaultFolders ?: throw IllegalStateException("Vault folders not initialized.")
        val fp = filePasswordChars ?: throw IllegalStateException("Vault is locked.")
        val meta = NoteExport.appMetaProps("settings")
        return withContext(Dispatchers.Default) {
            driveApi.readMergeWriteSettings(
                configFolderId = folders.config,
                decryptFn = { cipher -> crypto.decryptData(cipher, fp) },
                encryptFn = { plain -> crypto.encryptVerified(plain, fp) },
                mergeFn = mergeFn,
                createProps = meta.create,
                updateProps = meta.update,
            )
        }
    }

    private suspend fun persistMergedSettingsToDriveAndCache(
        totpEnabledOverride: Boolean? = null,
        mergeFn: (SettingsJson) -> SettingsJson,
    ): SettingsJson {
        val (mergedSettings, cipher) = readMergeWriteSettingsOnDrive(mergeFn)
        applySettingsToSession(mergedSettings)
        val fp = filePasswordChars
        if (_uiState.value.trustedDevice && fp != null) {
            runCatching {
                localVault.cacheUpdatedSettings(
                    filePassword = fp,
                    settingsCipher = cipher,
                    settingsJson = mergedSettings,
                    totpEnabled = totpEnabledOverride,
                )
            }
        }
        _uiState.update {
            it.copy(
                settings = mergedSettings,
                lastSyncAt = if (it.trustedDevice) System.currentTimeMillis() else it.lastSyncAt,
            )
        }
        return mergedSettings
    }

    private suspend fun writeThroughUpsert(entry: DriveFileEntry, cipher: String) {
        val state = _uiState.value
        val fp = filePasswordChars ?: return
        if (state.mode == VaultMode.ONLINE && state.trustedDevice) {
            runCatching {
                localVault.cacheUpsertedNote(
                    filePassword = fp,
                    entry = entry,
                    cipher = cipher,
                    settingsJson = state.settings,
                )
                _uiState.update { it.copy(lastSyncAt = System.currentTimeMillis()) }
            }
        }
    }

    private fun installAccountVerifiedRefreshHandler() {
        driveApi.setAuthRefreshHandler {
            val freshToken = authManager.silentRefreshAccessToken(appContext) ?: return@setAuthRefreshHandler null
            val expectedEmail = _uiState.value.userEmail
            if (expectedEmail.isNotBlank()) {
                val info = runCatching { driveApi.getUserInfoWithToken(freshToken) }.getOrNull()
                    ?: return@setAuthRefreshHandler null
                if (!sameEmail(info.emailAddress, expectedEmail)) {
                    return@setAuthRefreshHandler null
                }
            }
            freshToken
        }
    }

    private fun applySettingsToSession(settings: SettingsJson) {
        sessionSecurity.sessionTimeoutSeconds = settings.session_timeout_seconds
        sessionSecurity.backgroundLockSeconds = settings.background_lock_seconds
        sessionSecurity.sensitiveRelockSeconds =
            settings.sensitive_relock_seconds ?: SessionSecurityController.DEFAULT_SENSITIVE_RELOCK_SECONDS
    }

    private fun recordRecentNote(noteId: String) {
        _uiState.update { state ->
            val updated = (listOf(noteId) + state.recentNoteIds.filterNot { it == noteId })
                .take(MAX_RECENT_NOTES)
            state.copy(recentNoteIds = updated)
        }
    }

    private fun clearOpenNoteState() {
        cancelSecretRevealTimers()
        clearEditorHistory()
        setCurrentNotePassword(null)
        sessionSecurity.setSensitiveNoteOpen(false)
        savedContentHtml = null
        savedContentHash = null
        _uiState.update { it.copy(openNote = null, revisionsState = null) }
    }

    private fun clearEditorHistory() {
        undoStack.clear()
        redoStack.clear()
    }

    private fun pushUndoSnapshot(blocks: List<NoteBlock>) {
        if (undoStack.size >= MAX_UNDO_HISTORY) {
            undoStack.removeFirst()
        }
        undoStack.addLast(blocks)
        redoStack.clear()
    }

    private fun cancelSecretRevealTimers() {
        secretRevealJobs.values.forEach { it.cancel() }
        secretRevealJobs.clear()
    }

    private fun clearPendingUnlockContexts() {
        pendingOnlineUnlock?.let { Arrays.fill(it.filePassword, '\u0000') }
        pendingOnlineUnlock = null
        pendingOfflineUnlock?.let { Arrays.fill(it.filePassword, '\u0000') }
        pendingOfflineUnlock = null
        pendingRecovery?.let { Arrays.fill(it.filePassword, '\u0000') }
        pendingRecovery = null
        pendingReconnect = null
        pendingRecoveryCommit = null
        pendingSensitiveOpen = null
        pendingReplaceAccount = null
        onlineTotpFailedAttempts = 0
    }

    private fun setFilePassword(chars: CharArray?) {
        filePasswordChars?.let { Arrays.fill(it, '\u0000') }
        filePasswordChars = chars
    }

    private fun setCurrentNotePassword(chars: CharArray?) {
        currentNotePasswordChars?.let { Arrays.fill(it, '\u0000') }
        currentNotePasswordChars = chars
    }

    private fun requireFilePassword(): CharArray =
        filePasswordChars ?: throw IllegalStateException("Vault is locked.")

    private fun hasValidBiometricEnrollment(meta: TrustedDeviceMeta?): Boolean =
        meta != null &&
            !meta.biometricWrappedFilePassword.isNullOrBlank() &&
            !meta.biometricIv.isNullOrBlank() &&
            runCatching { keystore.hasBiometricKey() }.getOrDefault(false)

    override fun onCleared() {
        super.onCleared()
        ramSearchJob?.cancel()
        cancelSecretRevealTimers()
        clearPendingUnlockContexts()
        setFilePassword(null)
        setCurrentNotePassword(null)
        screenProtection.revokeTemporaryScreenshots()
        clipboard.clearOnLock()
        container.setSessionCallbacks(null, null)
    }

    companion object {
        private const val MAX_RECENT_NOTES: Int = 5
        private const val MAX_UNDO_HISTORY: Int = 50
        private const val SECRET_REVEAL_TIMEOUT_MS: Long = 10_000L
        private val EXTENSION_RE = Regex("\\.[^.]+$")

        fun factory(container: AppContainer): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    require(modelClass.isAssignableFrom(VaultViewModel::class.java)) {
                        "Unknown ViewModel class: ${modelClass.name}"
                    }
                    return VaultViewModel(container) as T
                }
            }

        private fun stripExtension(name: String): String = EXTENSION_RE.replace(name, "")

        private fun sameEmail(a: String?, b: String?): Boolean {
            val normA = a?.trim()?.lowercase().orEmpty()
            val normB = b?.trim()?.lowercase().orEmpty()
            return normA.isNotEmpty() && normA == normB
        }

        private fun isMediaMeta(meta: Map<String, String>, content: String): Boolean {
            val ft = meta["FileType"]?.lowercase().orEmpty()
            if (ft.isNotEmpty() && ft != "richtext") return true
            return NoteExport.inferNoteType(content) == "file"
        }

        private fun appendSegmentText(
            segments: List<StyledSegment>,
            text: String,
        ): List<StyledSegment> {
            if (segments.isEmpty()) return listOf(StyledSegment(text = text))
            val last = segments.last()
            return if (!last.bold && !last.italic && !last.underline && !last.mono && !last.isMasked) {
                segments.dropLast(1) + last.copy(text = last.text + text)
            } else {
                segments + StyledSegment(text = text)
            }
        }

        private fun wipeCharArray(chars: CharArray?) {
            chars?.let { Arrays.fill(it, '\u0000') }
        }

        private fun charArrayToUtf8Bytes(chars: CharArray): ByteArray {
            val byteBuf = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars))
            val bytes = ByteArray(byteBuf.remaining())
            byteBuf.get(bytes)
            if (byteBuf.hasArray()) {
                Arrays.fill(byteBuf.array(), 0.toByte())
            }
            return bytes
        }

        private fun utf8BytesToCharArray(bytes: ByteArray): CharArray {
            val charBuf = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(bytes))
            val chars = CharArray(charBuf.remaining())
            charBuf.get(chars)
            if (charBuf.hasArray()) {
                Arrays.fill(charBuf.array(), '\u0000')
            }
            return chars
        }
    }
}
