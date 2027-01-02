package com.ddastoor.enotesmgr.viewmodel

import android.accounts.Account
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.AppContainer
import com.ddastoor.enotesmgr.autofill.AutofillCandidateMatcher
import com.ddastoor.enotesmgr.autofill.AutofillVaultEntry
import com.ddastoor.enotesmgr.core.audit.AuditNoteInput
import com.ddastoor.enotesmgr.core.audit.BreachAudit
import com.ddastoor.enotesmgr.core.audit.DuplicateAudit
import com.ddastoor.enotesmgr.core.audit.DuplicateCluster
import com.ddastoor.enotesmgr.core.audit.DuplicateNoteInput
import com.ddastoor.enotesmgr.core.audit.HibpRangeFetcher
import com.ddastoor.enotesmgr.core.audit.OkHttpHibpRangeFetcher
import com.ddastoor.enotesmgr.core.audit.SafeMergePreview
import com.ddastoor.enotesmgr.core.backup.BackupEntryRecord
import com.ddastoor.enotesmgr.core.backup.BackupRestoreMode
import com.ddastoor.enotesmgr.core.backup.CsvImporter
import com.ddastoor.enotesmgr.core.backup.VaultBackupCodec
import com.ddastoor.enotesmgr.core.backup.VaultBackupException
import com.ddastoor.enotesmgr.core.crypto.NoteSensitivityAction
import com.ddastoor.enotesmgr.core.crypto.NoteSensitivityPolicy
import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.ddastoor.enotesmgr.core.deaddrop.DeadDropBuilder
import com.ddastoor.enotesmgr.core.deaddrop.EmergencyBinderBuilder
import com.ddastoor.enotesmgr.core.device.AndroidDeviceDescriptor
import com.ddastoor.enotesmgr.core.device.DeviceConsolePolicy
import com.ddastoor.enotesmgr.core.device.EscapeHatchSession
import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.BuildConfig
import com.ddastoor.enotesmgr.core.expiry.ExpiryNotificationPolicy
import com.ddastoor.enotesmgr.core.expiry.ExpiryRadar
import com.ddastoor.enotesmgr.core.expiry.ExpiryStatus
import com.ddastoor.enotesmgr.core.expiry.VaultExpiryItem
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.core.lockout.LockoutRecord
import com.ddastoor.enotesmgr.core.login.InteractiveLoginMapper
import com.ddastoor.enotesmgr.core.login.LoginConfidence
import com.ddastoor.enotesmgr.core.login.LoginFieldSlot
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.login.VaultLoginScanInput
import com.ddastoor.enotesmgr.core.media.CapturedImageResult
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.media.MultiPagePdfScanner
import com.ddastoor.enotesmgr.core.media.ScannedPdfPage
import com.ddastoor.enotesmgr.core.media.VaultStorageAnalyzer
import com.ddastoor.enotesmgr.core.media.VoiceMemoResult
import com.ddastoor.enotesmgr.core.ocr.OcrEngine
import com.ddastoor.enotesmgr.core.ocr.OcrResult
import com.ddastoor.enotesmgr.core.ocr.formatAppendedOcrBlock
import com.ddastoor.enotesmgr.core.passkeys.PasskeyRepository
import com.ddastoor.enotesmgr.core.pdf.EmbeddedPdfItem
import com.ddastoor.enotesmgr.core.pdf.InRamPdfHelper
import com.ddastoor.enotesmgr.core.pdf.PairedIdImage
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaItem
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.newBlockId
import com.ddastoor.enotesmgr.core.share.IncomingSharePayload
import com.ddastoor.enotesmgr.core.share.LauncherShortcutAction
import com.ddastoor.enotesmgr.core.share.ShareParseResult
import com.ddastoor.enotesmgr.core.smart.ChecklistProgress
import com.ddastoor.enotesmgr.core.smart.InvalidLuhnCard
import com.ddastoor.enotesmgr.core.smart.LoginCombo
import com.ddastoor.enotesmgr.core.smart.LoginRelaySequence
import com.ddastoor.enotesmgr.core.smart.NoteBodyRef
import com.ddastoor.enotesmgr.core.smart.NoteFilterPolicy
import com.ddastoor.enotesmgr.core.smart.NoteHeading
import com.ddastoor.enotesmgr.core.smart.NoteSortMode
import com.ddastoor.enotesmgr.core.smart.NoteTitleRef
import com.ddastoor.enotesmgr.core.smart.PasswordCandidateInfo
import com.ddastoor.enotesmgr.core.smart.QuickCopyField
import com.ddastoor.enotesmgr.core.smart.RelayRole
import com.ddastoor.enotesmgr.core.smart.SmartFieldType
import com.ddastoor.enotesmgr.core.smart.SmartNoteFilter
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.WifiBlock
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import com.ddastoor.enotesmgr.core.templates.TemplateValidationResult
import com.ddastoor.enotesmgr.core.totp.ActiveUnlockedNoteSnapshot
import com.ddastoor.enotesmgr.core.totp.AuthenticatorHub
import com.ddastoor.enotesmgr.core.totp.QrGenerator
import com.ddastoor.enotesmgr.core.totp.QrTotpScanner
import com.ddastoor.enotesmgr.core.totp.TotpEngine
import com.ddastoor.enotesmgr.core.totp.TotpQrResult
import com.ddastoor.enotesmgr.core.update.ApkDownloadResult
import com.ddastoor.enotesmgr.core.update.AppUpdateChecker
import com.ddastoor.enotesmgr.core.update.UpdateCheckResult
import com.ddastoor.enotesmgr.data.auth.AuthResolutionResult
import com.ddastoor.enotesmgr.data.auth.AuthResult
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiException
import com.ddastoor.enotesmgr.data.local.ExpiryScheduleEntity
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.worker.DailyUpdateCheckWorker
import com.ddastoor.enotesmgr.worker.ExpiryReminderWorker
import java.io.File
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.NoteExpiryEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryMeta
import com.ddastoor.enotesmgr.data.model.ONE_RECOVERY_LEFT_MARKER
import com.ddastoor.enotesmgr.data.model.OVERRIDE_SCHEMA_V1
import com.ddastoor.enotesmgr.data.model.OfflineOutboxOp
import com.ddastoor.enotesmgr.data.model.OverrideFileJson
import com.ddastoor.enotesmgr.data.model.SETTINGS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TRASH_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.TotpConfig
import com.ddastoor.enotesmgr.data.model.TrashedNoteMeta
import com.ddastoor.enotesmgr.data.model.TrustedDeviceMeta
import com.ddastoor.enotesmgr.data.model.VaultFolders
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.model.VaultManifest
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.BiometricAuthHelper
import com.ddastoor.enotesmgr.security.BiometricKeyInvalidatedException
import com.ddastoor.enotesmgr.security.GraduatedThreatAssessment
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.google.android.gms.common.api.CommonStatusCodes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Arrays
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher

/**
 * Single authoritative state & business-logic ViewModel for eNotesMgr covering:
 * - Online & Offline trusted-device boot, Google Drive OAuth, new-user setup, and recovery-code reset
 * - Hardware StrongBox/TEE Class-3 Biometric enrollment and quick-unlock
 * - Automatic silent reconnect & incremental offline vault sync with remote revocation (`device_epoch`
 *   and per-device `trusted_devices.*.revokedAt`) and key-rotation / remote TOTP verification
 * - Read-Only / Edit mode rich-text workspace, SHA-256 dirty detection, Undo/Redo, Quick-Copy,
 *   2-Step Login Relay, `#123` Character Grid, live in-note 2FA, `[[Wiki Links]]` & Backlinks,
 *   In-Note Find, temporary secret reveals (10s auto-re-hide), templates + custom templates,
 *   media embeds, Camera Scanner / Voice Memo / Native PDF / ID Card Viewers, pins & tags,
 *   Sort & Bulk Actions, 30-day Encrypted Trash, Encrypted Draft Recovery, Quick Scratchpad,
 *   Shoulder-Surfing Mode, Expiry Radar + `.ics`, Security & Breach Audit + Duplicate Safe Merge,
 *   Dead Drop `.html`, Printable Emergency Recovery Sheet, Drive version history with colored diff,
 *   RAM-only full-text search, and local export / sensitive file decryption
 * - Graduated device integrity shields (unconditional tampering hard-block + configurable Root/USB/Overlay
 *   hard-block) and temporary 5-minute screenshot allowance with live countdown & capture override
 * - Native Android Autofill session bridging, incoming Share Target staging, and Launcher App Shortcuts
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
    private val autofillBridge = container.autofillSessionBridge
    private val passkeySessionBridge = container.passkeySessionBridge
    private val sessionSecurity = container.sessionSecurity

    internal var ocrEngine: OcrEngine = container.ocrEngine
    internal var passkeyRepository: PasskeyRepository = container.passkeyRepository

    internal var graduatedIntegrityEvaluator: (hardBlockRootAndUsb: Boolean) -> GraduatedThreatAssessment =
        { hardBlock -> integrityChecker.assessGraduated(appContext, hardBlock) }

    internal var biometricAvailabilityChecker: () -> Boolean = {
        runCatching { BiometricAuthHelper.isStrongBiometricAvailable(appContext) }.getOrDefault(false)
    }
    internal var biometricKeyExistsChecker: () -> Boolean = {
        runCatching { keystore.hasBiometricKey() }.getOrDefault(false)
    }
    internal var biometricKeyDeleter: () -> Unit = {
        runCatching { keystore.deleteBiometricKey() }
    }
    internal var biometricEncryptExecutor: (Cipher, ByteArray) -> Pair<ByteArray, ByteArray> = { cipher, plaintext ->
        keystore.encryptWithCipher(cipher, plaintext)
    }
    internal var biometricDecryptExecutor: (Cipher, ByteArray) -> ByteArray = { cipher, ciphertext ->
        keystore.decryptWithCipher(cipher, ciphertext)
    }
    internal var biometricDecryptCipherPreparer: (ByteArray) -> Cipher = { iv ->
        keystore.prepareBiometricDecryptCipher(iv)
    }
    internal var authManagerAuthorizeOverride: (suspend (Context, Account?) -> AuthResult)? = null
    internal var authManagerSilentRefreshOverride: (suspend (Context, Account?) -> String?)? = null

    internal var hibpFetcher: HibpRangeFetcher = OkHttpHibpRangeFetcher()
    internal var embeddedImageCompressor: (String) -> String? = VaultStorageAnalyzer::defaultAndroidImageCompressor
    internal var updateCheckBaseUrl: String = AppUpdateChecker.DEFAULT_API_BASE_URL
    internal var updateAllowLocalhostHttp: Boolean = false
    internal var updateExpectedCertSha256Override: String? = null
    internal var updateApkCertExtractorOverride: ((File) -> String?)? = null
    internal var expiryScheduleWorkerSyncer: (Boolean) -> Unit = { enabled ->
        ExpiryReminderWorker.syncSchedule(appContext, enabled)
    }
    internal var updateCheckWorkerSyncer: (Boolean) -> Unit = { enabled ->
        DailyUpdateCheckWorker.syncSchedule(appContext, enabled)
    }
    internal var characterGridTimeoutSeconds: Int = DEFAULT_CHAR_GRID_TIMEOUT_SECONDS
    internal var draftDebounceMs: Long = DEFAULT_DRAFT_DEBOUNCE_MS
    internal var clock: () -> Long = System::currentTimeMillis
    internal var cooldownTickMs: Long = 250L
    internal var silentReconnectBackoffMs: List<Long> = listOf(1_500L, 4_000L, 10_000L)
    internal var connectedPillAutoHideMs: Long = 3_500L
    internal var foregroundStaleSyncMs: Long = 5L * 60_000L
    internal var periodicSyncIntervalMs: Long = 5L * 60_000L

    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    // ---- Volatile RAM-only secrets (NEVER exposed in VaultUiState) -----------

    private var filePasswordChars: CharArray? = null
    private var currentNotePasswordChars: CharArray? = null
    private var pendingBackupFilePassword: CharArray? = null

    private var activeAccountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY
    private var activeLockoutScopeOverride: String? = null
    private val escapeHatchSession: EscapeHatchSession = EscapeHatchSession(clock = { clock() })
    private var activeLoginMapper: InteractiveLoginMapper? = null
    private var cachedOverrideVerifier: String? = null
    private var cachedLockoutRecord: LockoutRecord = LockoutManager.createEmptyLockoutRecord()
    private var lockoutFileExistedOnDrive: Boolean = false

    // Wave 4 & Wave C volatile RAM-only queues (NEVER persisted to disk or Bundle)
    private var queuedShortcutAction: LauncherShortcutAction? = null
    private var queuedShortcutNoteId: String? = null
    private var queuedIncomingShare: IncomingSharePayload? = null
    private var autofillHydrateJob: Job? = null
    private var autofillSaveMatchJob: Job? = null

    private var vaultFolders: VaultFolders? = null
    private var cachedBiometricIvB64: String? = null
    private var pendingAuthForReconnect: Boolean = false
    private var initialized: Boolean = false

    // Editor cursor hint for cursor-accurate inline image / audio insertions (volatile RAM only)
    private var editorCursorBlockIndex: Int = -1
    private var editorCursorCharOffset: Int = 0

    internal fun effectiveLockoutScope(): String = activeLockoutScopeOverride ?: activeAccountKey

    internal fun updateEditorCursorPosition(blockIndex: Int, charOffsetInBlock: Int) {
        editorCursorBlockIndex = blockIndex
        editorCursorCharOffset = charOffsetInBlock.coerceAtLeast(0)
    }

    // ---- Editor snapshot, Undo/Redo stacks & background jobs -----------------

    private var savedContentHtml: String? = null
    private var savedContentHash: String? = null
    private val undoStack = ArrayDeque<List<NoteBlock>>()
    private val redoStack = ArrayDeque<List<NoteBlock>>()
    private val secretRevealJobs = HashMap<String, Job>()
    private var ramSearchJob: Job? = null
    private var characterGridJob: Job? = null
    private var draftSaveJob: Job? = null
    private var auditScanJob: Job? = null
    private var expiryScanJob: Job? = null
    private var backlinksJob: Job? = null
    private var lockoutCooldownJob: Job? = null
    private var batchLoginJob: Job? = null
    private var waveATelemetryJob: Job? = null
    private var authenticatorHubJob: Job? = null
    private var storageAnalyzerJob: Job? = null
    private var emergencyBinderJob: Job? = null
    private var ocrJob: Job? = null
    private var passkeysJob: Job? = null
    private var emergencyBinderHtmlCache: Map<String, String> = emptyMap()
    private var storageAnalyzerHtmlCache: Map<String, String> = emptyMap()
    private var silentReconnectRetryJob: Job? = null
    private var connectedPillHideJob: Job? = null
    private var periodicSyncJob: Job? = null
    private var isAppInForeground: Boolean = true
    private var activeRemoteConflictEntry: DriveFileEntry? = null
    private var openNoteLoadedModifiedTime: String? = null

    private sealed interface SyncAttemptOutcome {
        data class Succeeded(val message: String) : SyncAttemptOutcome
        data class NeedsInteractiveAction(
            val message: String,
            val actionLabel: String = "Reconnect",
        ) : SyncAttemptOutcome
        data object RetryableFailure : SyncAttemptOutcome
        data object Skipped : SyncAttemptOutcome
    }

    private data class RichTextSmartSnapshot(
        val quickCopyLines: List<QuickCopyLine>,
        val quickCopyFields: List<QuickCopyField>,
        val loginCombo: LoginCombo?,
        val loginRelay: LoginRelaySequence,
        val inlineTags: List<String>,
        val wikiLinks: List<String>,
        val headings: List<NoteHeading>,
        val wifiBlock: WifiBlock?,
        val invalidLuhnCards: List<InvalidLuhnCard>,
        val embeddedPdfs: List<EmbeddedPdfItem>,
        val pairedIdImages: List<PairedIdImage>,
        val rotatablePasswords: List<PasswordCandidateInfo>,
        val checklistProgress: ChecklistProgress,
    )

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
    private val settingsWriteMutex = Mutex()
    private val settingsMutationVersion = AtomicLong(0L)
    @Volatile
    private var lastPersistedSettings: Pair<SettingsJson, String>? = null

    init {
        container.setSessionCallbacks(
            onLockVault = { lockNow() },
            onRelockSensitiveNote = { relockSensitiveNote() },
        )

        viewModelScope.launch {
            sessionSecurity.isPrivacyCurtainVisible.collect { visible ->
                if (visible) {
                    closeCharacterGrid()
                    cancelSecretRevealTimers()
                    invalidateEscapeHatchSession()
                }
                _uiState.update { cur ->
                    cur.copy(
                        isPrivacyCurtainVisible = visible,
                        characterGrid = if (visible) null else cur.characterGrid,
                        openNote = if (visible) {
                            cur.openNote?.copy(revealedSecretKeys = emptySet())
                        } else {
                            cur.openNote
                        },
                    )
                }
            }
        }

        viewModelScope.launch {
            screenProtection.state.collect { protectionState ->
                if (protectionState.isScreenCaptured) {
                    closeCharacterGrid()
                    cancelSecretRevealTimers()
                }
                _uiState.update { cur ->
                    cur.copy(
                        screenProtection = protectionState,
                        characterGrid = if (protectionState.isScreenCaptured) null else cur.characterGrid,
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
                val isUnlockedWorkspace = filePasswordChars != null &&
                    (state.screen == VaultScreen.MAIN || state.screen == VaultScreen.SETTINGS)
                if (isUnlockedWorkspace) {
                    if (!online) {
                        showOfflinePill(state.pendingOutboxCount, state.lastSyncAt)
                    } else {
                        startSilentAutoSyncWithBackoff()
                    }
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
            withContext(Dispatchers.IO) { sweepEphemeralFiles() }

            var localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(LocalSecurityPrefs())
            autofillBridge.setCachedSavePromptEnabled(localPrefs.autofillSavePromptEnabled)
            screenProtection.setBlockScreenshots(localPrefs.blockScreenshots)
            val assessment = evaluateDeviceIntegrity(localPrefs.blockOnRootTamper)
            val report = assessment.toLegacyIntegrityReport()
            val bioAvailable = biometricAvailabilityChecker()
            activeAccountKey = runCatching { localVault.getActiveAccountKey() }
                .getOrDefault(LocalVaultRepository.PRIMARY_ACCOUNT_KEY)
            val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())

            _uiState.update {
                it.copy(
                    activeAccountKey = activeAccountKey,
                    trustedAccounts = trustedAccounts,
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

            val localLockout = loadLocalLockoutRecord(activeAccountKey)
            cachedLockoutRecord = localLockout
            val hasDuress = !runCatching { localVault.getDuressCipher(activeAccountKey) }.getOrNull().isNullOrBlank()
            val pendingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)

            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            if (meta != null && meta.configCipher.isNotBlank()) {
                if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                    val ttlDays = meta.ttlDays
                    runCatching { localVault.forgetDevice(accountKey = activeAccountKey) }
                    cachedBiometricIvB64 = null
                    val remainingAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                    if (remainingAccounts.isEmpty() && localPrefs.unlockMode != VaultUnlockMode.MASTER_PASSWORD_ONLY) {
                        localPrefs = localPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
                        runCatching { localVault.saveLocalSecurityPrefs(localPrefs) }
                    }
                    _uiState.update {
                        it.copy(
                            isInitializing = false,
                            screen = VaultScreen.LOGIN,
                            mode = VaultMode.ONLINE,
                            localSecurityPrefs = localPrefs,
                            trustedAccounts = remainingAccounts,
                            hasTrustedDeviceMeta = remainingAccounts.isNotEmpty(),
                            trustedDevice = false,
                            trustedAccountEmail = remainingAccounts.firstOrNull()?.accountEmail,
                            biometricEnrolled = false,
                            pendingOutboxCount = 0,
                            lockout = buildLockoutUiState(localLockout, isOnline = false, hasDuress = hasDuress),
                            loginNotice = "Offline access on this device expired after $ttlDays days without Google sign-in. Please sign in with Google.",
                        )
                    }
                    return@launch
                }

                var keyInvalidatedNotice: String? = null
                val hadWrappedBlob = !meta.biometricWrappedFilePassword.isNullOrBlank() || !meta.biometricIv.isNullOrBlank()
                val hasBio = hasValidBiometricEnrollment(meta)
                if (hadWrappedBlob && !hasBio) {
                    biometricKeyDeleter()
                    runCatching { localVault.clearBiometricWrappedFilePassword(activeAccountKey) }
                    localPrefs = localPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
                    runCatching { localVault.saveLocalSecurityPrefs(localPrefs) }
                    keyInvalidatedNotice =
                        "Biometric unlock was reset because device fingerprints or lock screen changed. " +
                            "Unlock method reverted to Master Password Only — unlock with your Master Password to re-enroll."
                }
                cachedBiometricIvB64 = if (hasBio) meta.biometricIv else null
                val lockoutUi = buildLockoutUiState(localLockout, isOnline = false, hasDuress = hasDuress)
                startLockoutCooldownTicker(localLockout, isOnline = false)
                _uiState.update {
                    it.copy(
                        isInitializing = false,
                        screen = VaultScreen.UNLOCK,
                        mode = VaultMode.OFFLINE,
                        localSecurityPrefs = localPrefs,
                        activeAccountKey = activeAccountKey,
                        trustedAccounts = trustedAccounts,
                        hasTrustedDeviceMeta = true,
                        trustedDevice = true,
                        trustedAccountEmail = meta.accountEmail,
                        userEmail = meta.accountEmail,
                        username = meta.username,
                        fullName = meta.fullName,
                        lastSyncAt = meta.lastSyncAt,
                        biometricEnrolled = hasBio,
                        defaultTrustDeviceChecked = true,
                        pendingOutboxCount = pendingOutbox,
                        lockout = lockoutUi,
                        loginNotice = keyInvalidatedNotice ?: it.loginNotice,
                    )
                }
                return@launch
            }

            cachedBiometricIvB64 = null
            val lockoutUi = buildLockoutUiState(localLockout, isOnline = true, hasDuress = hasDuress)
            startLockoutCooldownTicker(localLockout, isOnline = true)
            _uiState.update {
                it.copy(
                    isInitializing = false,
                    screen = VaultScreen.LOGIN,
                    mode = VaultMode.ONLINE,
                    activeAccountKey = activeAccountKey,
                    trustedAccounts = trustedAccounts,
                    hasTrustedDeviceMeta = trustedAccounts.isNotEmpty(),
                    trustedDevice = false,
                    trustedAccountEmail = trustedAccounts.firstOrNull()?.accountEmail,
                    biometricEnrolled = false,
                    pendingOutboxCount = pendingOutbox,
                    lockout = lockoutUi,
                )
            }
        }
    }

    // ---- Google Drive Auth --------------------------------------------------

    fun startGoogleSignIn(context: Context, account: Account? = null) {
        viewModelScope.launch {
            if (!authOpMutex.tryLock()) return@launch
            try {
                pendingAuthForReconnect = false
                driveApi.accessToken = null
                driveApi.clearFileIdCache()
                vaultFolders = null
                activeLockoutScopeOverride = null
                clearPendingUnlockContexts()
                _uiState.update {
                    it.copy(
                        busyMessage = "Signing in with Google...",
                        inlineError = null,
                        loginNotice = null,
                        pendingAccountPicker = false,
                    )
                }
                sessionSecurity.suspendTimers()
                val result = try {
                    authManagerAuthorizeOverride?.invoke(context, account)
                        ?: authManager.authorize(context, account)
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
                        val errorText = if (result.statusCode == CommonStatusCodes.CANCELED) {
                            "Google sign-in was cancelled. Please try again."
                        } else {
                            formatGoogleAuthFailureMessage(
                                context = context,
                                statusCode = result.statusCode,
                                rawMessage = result.message,
                            )
                        }
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                inlineError = errorText,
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

    fun consumePendingAccountPicker() {
        _uiState.update { it.copy(pendingAccountPicker = false) }
    }

    fun onGoogleResolutionResult(context: Context, data: Intent?) {
        onGoogleResolutionResult(
            context = context,
            resultCode = if (data != null) Activity.RESULT_OK else Activity.RESULT_CANCELED,
            data = data,
            launchError = null,
        )
    }

    fun onGoogleResolutionResult(
        context: Context,
        resultCode: Int,
        data: Intent?,
        launchError: String? = null,
    ) {
        viewModelScope.launch {
            val wasReconnect = pendingAuthForReconnect
            pendingAuthForReconnect = false

            if (!launchError.isNullOrBlank()) {
                val diagnostic = formatGoogleAuthFailureMessage(
                    context = context,
                    statusCode = null,
                    rawMessage = launchError,
                )
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        inlineError = if (!wasReconnect) diagnostic else null,
                        toastMessage = if (wasReconnect) diagnostic else null,
                    )
                }
                if (wasReconnect && filePasswordChars != null) {
                    showNeedsActionPill("Could not sign in · Tap to retry")
                }
                return@launch
            }

            when (val parsed = authManager.parseResolutionResult(context, resultCode, data)) {
                is AuthResolutionResult.Authorized -> {
                    if (wasReconnect) {
                        completeOnlineReconnectWithToken(parsed.accessToken, silentOnly = false)
                    } else {
                        onGoogleTokenAcquiredInternal(parsed.accessToken)
                    }
                }

                AuthResolutionResult.Cancelled -> {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            isSyncing = false,
                            inlineError = if (!wasReconnect) {
                                "Google sign-in was cancelled. Please try again."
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
                    if (wasReconnect && filePasswordChars != null) {
                        showNeedsActionPill("Sign-in cancelled · Tap to reconnect")
                    }
                }

                is AuthResolutionResult.Failed -> {
                    val diagnostic = formatGoogleAuthFailureMessage(
                        context = context,
                        statusCode = parsed.statusCode,
                        rawMessage = parsed.message,
                    )
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            isSyncing = false,
                            inlineError = if (!wasReconnect) diagnostic else null,
                            toastMessage = if (wasReconnect) diagnostic else null,
                        )
                    }
                    if (wasReconnect && filePasswordChars != null) {
                        showNeedsActionPill("Could not sign in · Tap to retry")
                    }
                }
            }
        }
    }

    private fun formatGoogleAuthFailureMessage(
        context: Context,
        statusCode: Int?,
        rawMessage: String,
    ): String {
        val cleanBase = rawMessage.trim().ifEmpty { "Google Drive authorization failed." }
        val sha1 = runCatching { authManager.getSigningCertSha1(context) }.getOrNull()
        val isOAuthConfigError = statusCode == CommonStatusCodes.DEVELOPER_ERROR ||
            statusCode == GoogleDriveAuthManager.STATUS_DEVELOPER_CONSOLE_MISCONFIGURED
        return buildString {
            append("Google sign-in failed")
            if (statusCode != null && !cleanBase.contains(statusCode.toString())) {
                append(" (status ")
                append(statusCode)
                append(")")
            }
            append(": ")
            append(cleanBase)
            if (!sha1.isNullOrBlank()) {
                append("\nAPK SHA-1: ")
                append(sha1)
                if (isOAuthConfigError) {
                    append(" — register this SHA-1 for com.ddastoor.enotesmgr in Google Cloud Console OAuth.")
                }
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

            val resolvedExistingKey = runCatching {
                localVault.resolveAccountKeyByEmail(userInfo.emailAddress)
            }.getOrNull()
            if (resolvedExistingKey != null) {
                activeAccountKey = localVault.setActiveAccountKey(resolvedExistingKey)
                activeLockoutScopeOverride = null
            } else {
                val cleanEmail = userInfo.emailAddress.trim().lowercase()
                activeLockoutScopeOverride = if (cleanEmail.isNotEmpty()) {
                    "online:$cleanEmail"
                } else {
                    null
                }
            }

            _uiState.update {
                it.copy(
                    activeAccountKey = activeAccountKey,
                    userEmail = userInfo.emailAddress,
                    username = userInfo.username,
                    fullName = userInfo.displayName,
                )
            }

            val isNew = driveApi.isNewUser(folders.config)
            if (!isNew) {
                val trustedForAccount = runCatching {
                    localVault.isDeviceTrustedFor(userInfo.emailAddress, resolvedExistingKey)
                }.getOrDefault(false)
                val meta = if (resolvedExistingKey != null) {
                    runCatching { localVault.getTrustedDeviceMeta(resolvedExistingKey) }.getOrNull()
                } else {
                    null
                }
                var localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                    .getOrDefault(_uiState.value.localSecurityPrefs)
                val bioAvailable = biometricAvailabilityChecker()
                val hadWrappedBlob = trustedForAccount && meta != null &&
                    (!meta.biometricWrappedFilePassword.isNullOrBlank() || !meta.biometricIv.isNullOrBlank())
                val bioEnrolled = trustedForAccount && hasValidBiometricEnrollment(meta)
                var keyInvalidatedNotice: String? = null
                if (hadWrappedBlob && !bioEnrolled) {
                    biometricKeyDeleter()
                    runCatching { localVault.clearBiometricWrappedFilePassword(activeAccountKey) }
                    localPrefs = localPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
                    runCatching { localVault.saveLocalSecurityPrefs(localPrefs) }
                    keyInvalidatedNotice = BIOMETRIC_KEY_INVALIDATED_WARNING
                }
                cachedBiometricIvB64 = if (bioEnrolled) meta?.biometricIv else null

                // Wave 3 Lockout + Override Key discovery (monotonic merge of local + Drive Config/lockout.json)
                // Untrusted accounts use an isolated "online:<email>" lockout scope so Account #2
                // never reads, writes, or wipes Account #1's local lockout/duress/trusted vault!
                val lockoutScope = effectiveLockoutScope()
                val localLockout = loadLocalLockoutRecord(lockoutScope)
                val driveLockoutFile = runCatching { driveApi.readLockoutFile(folders.config) }.getOrNull()
                lockoutFileExistedOnDrive = driveLockoutFile != null
                val mergedLockout = LockoutManager.mergeLockoutRecords(
                    localLockout,
                    driveLockoutFile?.let { LockoutManager.fromDriveLockoutFile(it) },
                )
                cachedLockoutRecord = mergedLockout
                persistLocalLockoutRecord(mergedLockout, lockoutScope)

                val driveOverride = runCatching { driveApi.readOverrideFile(folders.config) }.getOrNull()
                cachedOverrideVerifier = driveOverride?.verifier?.trim()?.takeIf { it.isNotEmpty() }
                val hasDuress = !runCatching { localVault.getDuressCipher(lockoutScope) }.getOrNull().isNullOrBlank()
                val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                val lockoutUi = buildLockoutUiState(
                    record = mergedLockout,
                    isOnline = true,
                    hasOverride = cachedOverrideVerifier != null,
                    hasDuress = hasDuress,
                )
                startLockoutCooldownTicker(mergedLockout, isOnline = true)

                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        mode = VaultMode.ONLINE,
                        screen = VaultScreen.UNLOCK,
                        activeAccountKey = activeAccountKey,
                        trustedAccounts = trustedAccounts,
                        localSecurityPrefs = localPrefs,
                        defaultTrustDeviceChecked = trustedForAccount,
                        biometricAvailable = bioAvailable,
                        biometricEnrolled = bioEnrolled,
                        lockout = lockoutUi,
                        loginNotice = if (!mergedLockout.locked && keyInvalidatedNotice != null) {
                            keyInvalidatedNotice
                        } else {
                            it.loginNotice
                        },
                        inlineError = if (mergedLockout.locked) lockoutUi.displayCopy?.body else null,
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

    fun switchToOfflineUnlock(accountKey: String? = null) {
        viewModelScope.launch {
            val targetKey = if (!accountKey.isNullOrBlank()) {
                localVault.setActiveAccountKey(accountKey)
            } else {
                activeAccountKey
            }
            activeAccountKey = targetKey
            val meta = runCatching { localVault.getTrustedDeviceMeta(targetKey) }.getOrNull()
            if (meta == null || meta.configCipher.isBlank()) {
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
                    )
                }
                return@launch
            }
            if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                val ttl = meta.ttlDays
                runCatching { localVault.forgetDevice(accountKey = targetKey) }
                cachedBiometricIvB64 = null
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
                        trustedDevice = false,
                        biometricEnrolled = false,
                        screen = VaultScreen.LOGIN,
                        loginNotice = "Offline access on this device expired after $ttl days without Google sign-in. Please sign in with Google.",
                    )
                }
                return@launch
            }
            var localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val bioAvailable = biometricAvailabilityChecker()
            val hadWrappedBlob = !meta.biometricWrappedFilePassword.isNullOrBlank() || !meta.biometricIv.isNullOrBlank()
            val bioEnrolled = hasValidBiometricEnrollment(meta)
            var keyInvalidatedNotice: String? = null
            if (hadWrappedBlob && !bioEnrolled) {
                biometricKeyDeleter()
                runCatching { localVault.clearBiometricWrappedFilePassword(targetKey) }
                localPrefs = localPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
                runCatching { localVault.saveLocalSecurityPrefs(localPrefs) }
                keyInvalidatedNotice = BIOMETRIC_KEY_INVALIDATED_WARNING
            }
            cachedBiometricIvB64 = if (bioEnrolled) meta.biometricIv else null
            val localLockout = loadLocalLockoutRecord(targetKey)
            cachedLockoutRecord = localLockout
            val hasDuress = !runCatching { localVault.getDuressCipher(targetKey) }.getOrNull().isNullOrBlank()
            val pendingOutbox = runCatching { localVault.countOfflineOutboxOps(targetKey) }.getOrDefault(0)
            val lockoutUi = buildLockoutUiState(localLockout, isOnline = false, hasDuress = hasDuress)
            startLockoutCooldownTicker(localLockout, isOnline = false)
            val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
            driveApi.accessToken = null
            _uiState.update {
                it.copy(
                    mode = VaultMode.OFFLINE,
                    screen = VaultScreen.UNLOCK,
                    activeAccountKey = targetKey,
                    trustedAccounts = accounts,
                    localSecurityPrefs = localPrefs,
                    userEmail = meta.accountEmail,
                    username = meta.username,
                    fullName = meta.fullName,
                    lastSyncAt = meta.lastSyncAt,
                    defaultTrustDeviceChecked = true,
                    biometricAvailable = bioAvailable,
                    biometricEnrolled = bioEnrolled,
                    pendingOutboxCount = pendingOutbox,
                    lockout = lockoutUi,
                    loginNotice = if (!localLockout.locked && keyInvalidatedNotice != null) {
                        keyInvalidatedNotice
                    } else {
                        it.loginNotice
                    },
                    inlineError = if (localLockout.locked) lockoutUi.displayCopy?.body else null,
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
                val currentStateBeforeTrust = _uiState.value
                var initialSettings = SettingsJson()
                var newDeviceId: String? = null
                var newDeviceLabel: String? = null
                if (trustDevice) {
                    val browserId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
                    val deviceId = DeviceConsolePolicy.generateTrustedDeviceId()
                    val deviceInfo = currentAndroidDeviceDescriptor()
                    newDeviceId = deviceId
                    newDeviceLabel = deviceInfo.label
                    initialSettings = DeviceConsolePolicy.registerCurrentAndroidDevice(
                        settings = initialSettings,
                        deviceId = deviceId,
                        browserDeviceId = browserId,
                        model = androidDeviceModel(),
                        manufacturer = androidDeviceManufacturer(),
                        apiLevel = androidDeviceApiLevel(),
                        epoch = 0,
                        nowMs = clock(),
                        freshReTrust = true,
                    )
                }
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

                // Initialize offline vault in an isolated multi-vault slot if requested.
                var trustedNow = false
                var syncedAtNow: Long? = null
                if (trustDevice) {
                    runCatching {
                        val targetKey = localVault.createAccountKey(currentStateBeforeTrust.userEmail)
                        activeAccountKey = localVault.setActiveAccountKey(targetKey)
                        val now = clock()
                        localVault.saveTrustedConfigAndSettings(
                            accountEmail = currentStateBeforeTrust.userEmail,
                            username = currentStateBeforeTrust.username,
                            fullName = currentStateBeforeTrust.fullName,
                            configCipher = configCipher,
                            settingsCipher = settingsCipher,
                            ttlDays = LocalVaultRepository.resolveTtlDays(initialSettings),
                            maxFileMb = LocalVaultRepository.resolveMaxOfflineFileMb(initialSettings),
                            deviceEpoch = initialSettings.device_epoch ?: 0,
                            totpEnabled = false,
                            lastSyncAt = now,
                            accountKey = activeAccountKey,
                            deviceId = newDeviceId,
                            deviceLabel = newDeviceLabel,
                            settingsJson = initialSettings,
                        )
                        localVault.writeEncryptedManifest(
                            manifest = VaultManifest(
                                schemaVersion = 1,
                                syncedAt = now,
                                totpEnabled = false,
                                entries = emptyList(),
                            ),
                            filePassword = requireFilePassword(),
                            accountKey = activeAccountKey,
                        )
                        trustedNow = true
                        syncedAtNow = now
                    }
                }

                val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                val usernameNow = _uiState.value.username
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        mode = VaultMode.ONLINE,
                        activeAccountKey = activeAccountKey,
                        trustedAccounts = trustedAccounts,
                        settings = initialSettings,
                        trustedDevice = trustedNow,
                        hasTrustedDeviceMeta = trustedAccounts.isNotEmpty(),
                        trustedAccountEmail = if (trustedNow) it.userEmail else trustedAccounts.firstOrNull()?.accountEmail,
                        lastSyncAt = syncedAtNow,
                        entries = emptyList(),
                        openNote = null,
                        totpVerified = false,
                    )
                }
                refreshDeviceConsoleState()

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
                    hydrateAutofillBridgeFromLocalCache()
                    flushPendingPostUnlockActions()
                    startPeriodicBackgroundSync()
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

        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch

            // 1. Check Panic / Duress Master Password FIRST (before lockout/cooldown/failure counts).
            if (checkAndExecuteDuressIfMatched(input)) {
                return@launch
            }

            // 2. Enforce progressive cooldown without incrementing attempts while active.
            val nowMs = clock()
            val remainingCooldownMs = LockoutManager.getRemainingCooldownMs(cachedLockoutRecord, nowMs)
            if (remainingCooldownMs > 0L) {
                val copy = LockoutManager.buildPrivacySafeMessage(cachedLockoutRecord, isOnline = true, nowMs = nowMs)
                startLockoutCooldownTicker(cachedLockoutRecord, isOnline = true)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(
                            cooldownRemainingMs = remainingCooldownMs,
                            displayCopy = copy,
                        ),
                        inlineError = copy.cooldownBanner ?: copy.body,
                    )
                }
                return@launch
            }

            // 3. Recovery codes are allowed even when locked (to clear lockout & reset Master Password).
            if (PasswordRules.isRecoveryCodeFormat(input)) {
                startRecoveryCodeUnlock(input, folders)
                return@launch
            }

            // 4. If locked out, refuse Master Password unlock with privacy-safe copy.
            if (cachedLockoutRecord.locked) {
                val copy = LockoutManager.buildPrivacySafeMessage(cachedLockoutRecord, isOnline = true, nowMs = nowMs)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(locked = true, displayCopy = copy),
                        inlineError = copy.body,
                    )
                }
                return@launch
            }

            // 5. Strict 2-factor local unlock enforcement: refuse single-factor Master Password bypass!
            if (isMasterAndBiometricRequiredNow()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = TWO_FACTOR_UNLOCK_REQUIRED_ERROR,
                    )
                }
                return@launch
            }

            // 6. Strict Biometrics Only enforcement: refuse Master Password bypass!
            if (isBiometricsOnlyRequiredNow()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = BIOMETRICS_ONLY_REQUIRED_ERROR,
                    )
                }
                return@launch
            }

            _uiState.update { it.copy(busyMessage = "Unlocking...", inlineError = null) }
            val masterChars = input.toCharArray()
            try {
                val loaded = loadConfigJsonSafe(folders, masterChars)
                val fpChars = loaded.config.file_password.toCharArray()
                continueOnlineUnlockWithFilePassword(
                    folders = folders,
                    fpChars = fpChars,
                    configCipher = loaded.configCipher,
                    otherOpenedKeys = loaded.otherOpenedKeys,
                    trustDevice = trustDevice,
                )
            } catch (e: Exception) {
                if (e.message == "DECRYPT_FAILED") {
                    val existingMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                    val threshold = LockoutManager.resolveMaxFailedAttempts(existingMeta?.maxFailedAttempts)
                    handleMasterPasswordFailure(
                        isOffline = false,
                        threshold = threshold,
                        folders = folders,
                        source = "online",
                    )
                } else {
                    val msg = when (e.message) {
                        "NO_CONFIG" -> "Your config file is missing. Enter one of your recovery codes to restore access to your notes."
                        "SETTINGS_LOAD_FAILED" -> "Could not load your encrypted settings from Google Drive. Please try again."
                        else -> "Something went wrong. Please try again."
                    }
                    _uiState.update { it.copy(busyMessage = null, inlineError = msg) }
                }
            } finally {
                Arrays.fill(masterChars, '\u0000')
            }
        }
    }

    private suspend fun continueOnlineUnlockWithFilePassword(
        folders: VaultFolders,
        fpChars: CharArray,
        configCipher: String,
        otherOpenedKeys: List<String>,
        trustDevice: Boolean,
    ) {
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
                    otherOpenedKeys.any { otherKey ->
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
                return
            }
            clearPendingUnlockContexts()
            onlineTotpFailedAttempts = 0
            pendingOnlineUnlock = PendingOnlineUnlockContext(
                filePassword = fpChars,
                configCipher = configCipher,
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
            return
        }

        finalizeOnlineUnlock(
            filePassword = fpChars,
            configCipher = configCipher,
            settingsCipher = settingsCipher,
            settings = settings,
            trustDevice = trustDevice,
            totpVerified = false,
        )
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
        var effectiveSettings = settings
        var effectiveSettingsCipher = settingsCipher
        applySettingsToSession(effectiveSettings)
        sessionSecurity.startSession()

        val currentState = _uiState.value
        val resolvedAccountKey = runCatching {
            localVault.resolveAccountKeyByEmail(currentState.userEmail)
        }.getOrNull()
        val targetAccountKey = when {
            resolvedAccountKey != null -> resolvedAccountKey
            trustDevice -> runCatching { localVault.createAccountKey(currentState.userEmail) }
                .getOrDefault(LocalVaultRepository.PRIMARY_ACCOUNT_KEY)
            else -> activeAccountKey
        }
        activeAccountKey = runCatching { localVault.setActiveAccountKey(targetAccountKey) }
            .getOrDefault(targetAccountKey)

        // Clear active lockout counters while preserving failedEvents for Intrusion Alert Banner!
        val clearedLockout = clearActiveLockoutPreservingEvents(isOnline = true, folders = folders)
        if (resolvedAccountKey != null || trustDevice) {
            activeLockoutScopeOverride = null
        }

        val existingMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
        val browserDeviceId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
        val trustedForThis = existingMeta != null &&
            existingMeta.configCipher.isNotBlank() &&
            sameEmail(existingMeta.accountEmail, currentState.userEmail)
        val revocationEval = if (trustedForThis) {
            DeviceConsolePolicy.evaluateLocalDeviceRevocation(
                settings = effectiveSettings,
                localDeviceId = existingMeta?.deviceId,
                localBrowserDeviceId = browserDeviceId,
                localDeviceEpoch = existingMeta?.deviceEpoch ?: 0,
            )
        } else {
            null
        }
        val revokedRemotely = trustedForThis && (
            revocationEval?.revoked == true ||
                LocalVaultRepository.isDeviceEpochRevoked(existingMeta, effectiveSettings) ||
                runCatching { localVault.isDeviceRevoked(effectiveSettings, activeAccountKey).revoked }.getOrDefault(false)
            )

        var trustedNow = false
        var lastSyncNow: Long? = null
        var syncNotice: String? = null
        var syncedEntries: List<DriveFileEntry>? = null

        if (trustDevice) {
            try {
                if (revokedRemotely) {
                    localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false)
                    cachedBiometricIvB64 = null
                }
                val isFreshReTrust = revokedRemotely || !trustedForThis
                val assignedDeviceId = if (isFreshReTrust) {
                    DeviceConsolePolicy.generateTrustedDeviceId()
                } else {
                    existingMeta?.deviceId?.takeIf { it.isNotBlank() }
                        ?: DeviceConsolePolicy.generateTrustedDeviceId()
                }
                val deviceInfo = currentAndroidDeviceDescriptor()

                // Register/touch this Android device in encrypted Drive settings.json (`isMobile = true`).
                runCatching {
                    val (registeredSettings, registeredCipher) = readMergeWriteSettingsOnDrive { remote ->
                        DeviceConsolePolicy.registerCurrentAndroidDevice(
                            settings = remote,
                            deviceId = assignedDeviceId,
                            browserDeviceId = browserDeviceId,
                            model = androidDeviceModel(),
                            manufacturer = androidDeviceManufacturer(),
                            apiLevel = androidDeviceApiLevel(),
                            epoch = remote.device_epoch,
                            nowMs = clock(),
                            freshReTrust = isFreshReTrust,
                        )
                    }
                    effectiveSettings = registeredSettings
                    effectiveSettingsCipher = registeredCipher
                    applySettingsToSession(effectiveSettings)
                }

                // Replay any pending offline outbox ops before pulling fresh Drive state.
                if (trustedForThis && !revokedRemotely) {
                    runCatching { flushOfflineOutboxBeforeSync(folders, requireFilePassword()) }
                }

                _uiState.update { it.copy(busyMessage = "Syncing offline vault...") }
                val remoteEntries = driveApi.listChildrenForSync(folders.entries)
                val syncResult = localVault.syncVaultFromDrive(
                    filePassword = requireFilePassword(),
                    configCipher = configCipher,
                    settingsCipher = effectiveSettingsCipher,
                    settingsJson = effectiveSettings,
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
                    totpEnabled = effectiveSettings.totp?.enabled == true,
                    accountKey = activeAccountKey,
                    deviceId = assignedDeviceId,
                    deviceLabel = deviceInfo.label,
                )
                syncedEntries = syncResult.manifest.entries
                trustedNow = true
                lastSyncNow = clock()
                if (revokedRemotely) {
                    syncNotice = "This device was revoked remotely — refreshed offline cache."
                }
            } catch (_: Exception) {
                trustedNow = !revokedRemotely && trustedForThis
                lastSyncNow = if (trustedNow) existingMeta?.lastSyncAt else null
                syncNotice = "Could not finish syncing offline vault right now. Retry from Settings."
            }
        } else if (revokedRemotely || trustedForThis) {
            runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
            cachedBiometricIvB64 = null
            trustedNow = false
            lastSyncNow = null
        }

        val entries = syncedEntries
            ?: runCatching { driveApi.listChildrenForSync(folders.entries) }.getOrDefault(emptyList())
        val updatedMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
        val bioEnrolled = trustedNow && hasValidBiometricEnrollment(updatedMeta)
        cachedBiometricIvB64 = if (bioEnrolled) updatedMeta?.biometricIv else null
        val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
        val pendingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
        val hasDuress = !runCatching { localVault.getDuressCipher(effectiveLockoutScope()) }.getOrNull().isNullOrBlank()
        val lockoutUi = buildLockoutUiState(
            record = clearedLockout,
            isOnline = true,
            hasOverride = cachedOverrideVerifier != null,
            hasDuress = hasDuress,
            requireOverrideOnNewDevice = effectiveSettings.requireOverrideOnNewDevice,
        )

        activeRemoteConflictEntry = null
        openNoteLoadedModifiedTime = null
        _uiState.update {
            it.copy(
                busyMessage = null,
                syncProgress = null,
                connectionPill = ConnectionPillState(),
                remoteEditConflictNotice = null,
                screen = VaultScreen.MAIN,
                mode = VaultMode.ONLINE,
                activeAccountKey = activeAccountKey,
                trustedAccounts = trustedAccounts,
                settings = effectiveSettings,
                sortMode = sortOrderToMode(effectiveSettings.noteSortOrder),
                shoulderSurfingMode = effectiveSettings.shoulderSurfingDefault,
                totpVerified = totpVerified,
                trustedDevice = trustedNow,
                hasTrustedDeviceMeta = trustedAccounts.isNotEmpty(),
                trustedAccountEmail = updatedMeta?.accountEmail ?: trustedAccounts.firstOrNull()?.accountEmail,
                biometricEnrolled = bioEnrolled,
                lastSyncAt = lastSyncNow,
                entries = entries,
                pendingOutboxCount = pendingOutbox,
                openNote = null,
                inlineError = null,
                lockout = lockoutUi,
                toastMessage = syncNotice ?: it.toastMessage,
                pendingReplaceTrustedAccount = null,
            )
        }
        refreshDeviceConsoleState()
        hydrateAutofillBridgeFromLocalCache()
        flushPendingPostUnlockActions()

        checkMandatoryRecoveryReminder(folders.recovery)
        viewModelScope.launch { autoPurgeExpiredTrash() }
        startPeriodicBackgroundSync()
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
                val state = _uiState.value
                val targetKey = localVault.createAccountKey(state.userEmail)
                activeAccountKey = localVault.setActiveAccountKey(targetKey)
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
                val deviceId = DeviceConsolePolicy.generateTrustedDeviceId()
                val deviceInfo = currentAndroidDeviceDescriptor()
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
                    accountKey = activeAccountKey,
                    deviceId = deviceId,
                    deviceLabel = deviceInfo.label,
                )
                val now = clock()
                val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        syncProgress = null,
                        activeAccountKey = activeAccountKey,
                        trustedAccounts = trustedAccounts,
                        trustedDevice = true,
                        hasTrustedDeviceMeta = true,
                        trustedAccountEmail = state.userEmail,
                        biometricEnrolled = false,
                        lastSyncAt = now,
                        entries = syncResult.manifest.entries,
                        toastMessage = "Offline cache synced",
                    )
                }
                refreshDeviceConsoleState()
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
        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch

            // 1. Check Panic / Duress Master Password FIRST (before lockout/cooldown/recovery check).
            if (checkAndExecuteDuressIfMatched(password)) {
                return@launch
            }

            if (PasswordRules.isRecoveryCodeFormat(password)) {
                _uiState.update {
                    it.copy(
                        inlineError = "Recovery codes require an internet connection. Tap Sign in with Google first.",
                    )
                }
                return@launch
            }

            // 2. Enforce lockout screen & progressive cooldown.
            val nowMs = clock()
            val currentLockout = loadLocalLockoutRecord(activeAccountKey)
            cachedLockoutRecord = currentLockout
            if (currentLockout.locked) {
                val copy = LockoutManager.buildPrivacySafeMessage(currentLockout, isOnline = false, nowMs = nowMs)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(locked = true, displayCopy = copy),
                        inlineError = copy.body,
                    )
                }
                return@launch
            }
            val remainingCooldownMs = LockoutManager.getRemainingCooldownMs(currentLockout, nowMs)
            if (remainingCooldownMs > 0L) {
                val copy = LockoutManager.buildPrivacySafeMessage(currentLockout, isOnline = false, nowMs = nowMs)
                startLockoutCooldownTicker(currentLockout, isOnline = false)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(
                            cooldownRemainingMs = remainingCooldownMs,
                            displayCopy = copy,
                        ),
                        inlineError = copy.cooldownBanner ?: copy.body,
                    )
                }
                return@launch
            }

            // 3. Strict 2-factor local unlock enforcement: refuse single-factor Master Password bypass!
            if (isMasterAndBiometricRequiredNow()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = TWO_FACTOR_UNLOCK_REQUIRED_ERROR,
                    )
                }
                return@launch
            }

            // 4. Strict Biometrics Only enforcement: refuse Master Password bypass!
            if (isBiometricsOnlyRequiredNow()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = BIOMETRICS_ONLY_REQUIRED_ERROR,
                    )
                }
                return@launch
            }

            _uiState.update { it.copy(busyMessage = "Unlocking...", inlineError = null) }
            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            if (meta == null || meta.configCipher.isBlank()) {
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
                    )
                }
                return@launch
            }
            if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                val ttlDays = meta.ttlDays
                runCatching { localVault.forgetDevice(accountKey = activeAccountKey) }
                cachedBiometricIvB64 = null
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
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
                val threshold = LockoutManager.resolveMaxFailedAttempts(meta.maxFailedAttempts)
                handleMasterPasswordFailure(
                    isOffline = true,
                    threshold = threshold,
                    folders = null,
                    source = "offline",
                )
                return@launch
            }

            runCatching { localVault.resetFailedMasterAttempts(activeAccountKey) }
            clearActiveLockoutPreservingEvents(isOnline = false, folders = null)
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
            runCatching { localVault.readDecryptedManifest(filePassword, activeAccountKey) }.getOrNull()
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

        val clearedLockout = LockoutManager.clearLockoutPreservingEvents(cachedLockoutRecord, nowMs = clock())
        cachedLockoutRecord = clearedLockout
        val hasDuress = !meta.duressCipher.isNullOrBlank()
        val lockoutUi = buildLockoutUiState(
            record = clearedLockout,
            isOnline = false,
            hasOverride = cachedOverrideVerifier != null,
            hasDuress = hasDuress,
            requireOverrideOnNewDevice = settings.requireOverrideOnNewDevice,
        )

        activeRemoteConflictEntry = null
        openNoteLoadedModifiedTime = null
        _uiState.update {
            it.copy(
                busyMessage = null,
                connectionPill = ConnectionPillState(),
                remoteEditConflictNotice = null,
                screen = VaultScreen.MAIN,
                mode = VaultMode.OFFLINE,
                activeAccountKey = activeAccountKey,
                trustedDevice = true,
                hasTrustedDeviceMeta = true,
                trustedAccountEmail = meta.accountEmail,
                userEmail = meta.accountEmail,
                username = meta.username,
                fullName = meta.fullName,
                lastSyncAt = meta.lastSyncAt,
                settings = settings,
                sortMode = sortOrderToMode(settings.noteSortOrder),
                shoulderSurfingMode = settings.shoulderSurfingDefault,
                totpVerified = totpVerified,
                biometricEnrolled = bioEnrolled,
                entries = manifest.entries,
                openNote = null,
                inlineError = null,
                lockout = lockoutUi,
            )
        }

        viewModelScope.launch {
            val pendingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
            val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
            _uiState.update {
                it.copy(
                    pendingOutboxCount = pendingOutbox,
                    trustedAccounts = accounts,
                )
            }
            if (
                filePasswordChars != null &&
                !networkMonitor.isOnline.value &&
                _uiState.value.connectionPill.kind == ConnectionPillKind.OFFLINE
            ) {
                showOfflinePill(pendingOutbox, meta.lastSyncAt)
            }
            refreshDeviceConsoleState()
        }
        hydrateAutofillBridgeFromLocalCache()
        flushPendingPostUnlockActions()

        if (networkMonitor.isOnline.value) {
            startSilentAutoSyncWithBackoff()
        } else {
            showOfflinePill(
                pendingOutbox = _uiState.value.pendingOutboxCount,
                lastSyncAt = meta.lastSyncAt,
            )
        }
        startPeriodicBackgroundSync()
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
                    runCatching { localVault.resetFailedTotpAttempts(activeAccountKey) }
                }
                _uiState.update { it.copy(pendingTotpChallenge = null) }

                when {
                    challenge.forReconnect -> {
                        val ctx = pendingReconnect ?: return@launch
                        pendingReconnect = null
                        _uiState.update { it.copy(totpVerified = true) }
                        val outcome = reconnectMutex.withLock {
                            finishOnlineReconnectSync(ctx)
                        }
                        applyStandaloneSyncOutcome(outcome)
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
                val (a, l) = localVault.recordFailedTotpAttempt(activeAccountKey)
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
            if (filePasswordChars != null && _uiState.value.mode == VaultMode.OFFLINE) {
                if (networkMonitor.isOnline.value) {
                    showNeedsActionPill("2FA verification cancelled · Tap to reconnect")
                } else {
                    showOfflinePill(_uiState.value.pendingOutboxCount, _uiState.value.lastSyncAt)
                }
            }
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

                // Clear active brute-force lockout (preserving intrusion events for Intrusion Alert).
                runCatching { clearActiveLockoutPreservingEvents(isOnline = true, folders = folders) }

                // Update local trusted cache if this device is trusted for this account.
                val email = _uiState.value.userEmail
                if (email.isNotBlank() && runCatching { localVault.isDeviceTrustedFor(email, activeAccountKey) }.getOrDefault(false)) {
                    runCatching {
                        localVault.cacheUpdatedConfig(
                            filePassword = ctx.filePassword,
                            configCipher = newConfigCipher,
                            settingsCipher = if (disableTotp) updatedSettingsCipher else null,
                            settingsJson = if (disableTotp) updatedSettings else null,
                            totpEnabled = if (disableTotp) false else null,
                            accountKey = activeAccountKey,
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

    // ---- Hardware Biometric Quick-Unlock, 3-Option Unlock Mode & Enrollment --

    private suspend fun isMasterAndBiometricRequiredNow(): Boolean {
        val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
            .getOrDefault(_uiState.value.localSecurityPrefs)
        if (localPrefs.unlockMode != VaultUnlockMode.MASTER_AND_BIOMETRICS) {
            return false
        }
        val bioAvailable = biometricAvailabilityChecker()
        if (!bioAvailable) {
            return false
        }
        val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
        if (meta == null || LocalVaultRepository.isTrustedVaultExpired(meta)) {
            return false
        }
        if (_uiState.value.mode == VaultMode.ONLINE && !sameEmail(meta.accountEmail, _uiState.value.userEmail)) {
            return false
        }
        val hasBio = hasValidBiometricEnrollment(meta)
        if (!hasBio) {
            if (!meta.biometricWrappedFilePassword.isNullOrBlank() || !meta.biometricIv.isNullOrBlank()) {
                handleBiometricKeyInvalidated()
            }
            return false
        }
        cachedBiometricIvB64 = meta.biometricIv
        return true
    }

    private suspend fun isBiometricsOnlyRequiredNow(): Boolean {
        val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
            .getOrDefault(_uiState.value.localSecurityPrefs)
        if (localPrefs.unlockMode != VaultUnlockMode.BIOMETRICS) {
            return false
        }
        val bioAvailable = biometricAvailabilityChecker()
        if (!bioAvailable) {
            return false
        }
        val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
        if (meta == null || LocalVaultRepository.isTrustedVaultExpired(meta)) {
            return false
        }
        if (_uiState.value.mode == VaultMode.ONLINE && !sameEmail(meta.accountEmail, _uiState.value.userEmail)) {
            return false
        }
        val hasBio = hasValidBiometricEnrollment(meta)
        if (!hasBio) {
            if (!meta.biometricWrappedFilePassword.isNullOrBlank() || !meta.biometricIv.isNullOrBlank()) {
                handleBiometricKeyInvalidated()
            }
            return false
        }
        cachedBiometricIvB64 = meta.biometricIv
        return true
    }

    /**
     * Step 1 of the hardened 2-Factor (`MASTER_AND_BIOMETRICS`) unlock flow for BOTH online and
     * offline vaults.
     *
     * Verifies device integrity, Panic/Duress silent wipe, 16-digit Recovery Code escape hatch
     * (online), progressive lockout/cooldown, and Master Password decryption against `configCipher`
     * (incrementing lockout on wrong password). Returns `true` ONLY when Master Password verified
     * and the caller should immediately launch Class-3 `BiometricPrompt` -> [completeBiometricUnlock].
     */
    suspend fun prepareMasterAndBiometricUnlock(
        masterPassword: CharArray,
        trustDevice: Boolean = _uiState.value.defaultTrustDeviceChecked,
    ): Boolean {
        if (masterPassword.isEmpty()) return false
        val candidateChars = masterPassword.copyOf()
        try {
            if (!enforceIntegrityBeforeUnlock()) return false

            // 1. Panic / Duress Master Password ALWAYS executes silent local wipe immediately.
            if (checkAndExecuteDuressIfMatched(candidateChars)) {
                return false
            }

            val isOffline = _uiState.value.mode == VaultMode.OFFLINE
            val candidateStr = String(candidateChars)

            if (!isOffline) {
                val folders = vaultFolders
                if (folders == null) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            inlineError = "Google Drive session is not ready. Please sign in again.",
                        )
                    }
                    return false
                }

                val nowMs = clock()
                val remainingCooldownMs = LockoutManager.getRemainingCooldownMs(cachedLockoutRecord, nowMs)
                if (remainingCooldownMs > 0L) {
                    val copy = LockoutManager.buildPrivacySafeMessage(cachedLockoutRecord, isOnline = true, nowMs = nowMs)
                    startLockoutCooldownTicker(cachedLockoutRecord, isOnline = true)
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            lockout = it.lockout.copy(
                                cooldownRemainingMs = remainingCooldownMs,
                                displayCopy = copy,
                            ),
                            inlineError = copy.cooldownBanner ?: copy.body,
                        )
                    }
                    return false
                }

                // 16-digit Recovery Codes ALWAYS work online even when 2-factor local unlock is enabled.
                if (PasswordRules.isRecoveryCodeFormat(candidateStr)) {
                    startRecoveryCodeUnlock(candidateStr, folders)
                    return false
                }

                if (cachedLockoutRecord.locked) {
                    val copy = LockoutManager.buildPrivacySafeMessage(cachedLockoutRecord, isOnline = true, nowMs = nowMs)
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            lockout = it.lockout.copy(locked = true, displayCopy = copy),
                            inlineError = copy.body,
                        )
                    }
                    return false
                }

                _uiState.update { it.copy(busyMessage = "Verifying Master Password...", inlineError = null) }
                try {
                    loadConfigJsonSafe(folders, candidateChars)
                } catch (e: Exception) {
                    if (e.message == "DECRYPT_FAILED") {
                        val existingMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                        val threshold = LockoutManager.resolveMaxFailedAttempts(existingMeta?.maxFailedAttempts)
                        handleMasterPasswordFailure(
                            isOffline = false,
                            threshold = threshold,
                            folders = folders,
                            source = "online",
                        )
                    } else {
                        val msg = when (e.message) {
                            "NO_CONFIG" -> "Your config file is missing. Enter one of your recovery codes to restore access to your notes."
                            else -> "Something went wrong. Please try again."
                        }
                        _uiState.update { it.copy(busyMessage = null, inlineError = msg) }
                    }
                    return false
                }

                val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                if (!hasValidBiometricEnrollment(meta)) {
                    handleBiometricKeyInvalidated()
                    return false
                }
                cachedBiometricIvB64 = meta?.biometricIv
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = null,
                        defaultTrustDeviceChecked = trustDevice,
                    )
                }
                return true
            }

            // OFFLINE 2-factor Step 1
            if (PasswordRules.isRecoveryCodeFormat(candidateStr)) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Recovery codes require an internet connection. Tap Sign in with Google first.",
                    )
                }
                return false
            }

            val nowMs = clock()
            val currentLockout = loadLocalLockoutRecord(activeAccountKey)
            cachedLockoutRecord = currentLockout
            if (currentLockout.locked) {
                val copy = LockoutManager.buildPrivacySafeMessage(currentLockout, isOnline = false, nowMs = nowMs)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(locked = true, displayCopy = copy),
                        inlineError = copy.body,
                    )
                }
                return false
            }
            val remainingCooldownMs = LockoutManager.getRemainingCooldownMs(currentLockout, nowMs)
            if (remainingCooldownMs > 0L) {
                val copy = LockoutManager.buildPrivacySafeMessage(currentLockout, isOnline = false, nowMs = nowMs)
                startLockoutCooldownTicker(currentLockout, isOnline = false)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(
                            cooldownRemainingMs = remainingCooldownMs,
                            displayCopy = copy,
                        ),
                        inlineError = copy.cooldownBanner ?: copy.body,
                    )
                }
                return false
            }

            _uiState.update { it.copy(busyMessage = "Verifying Master Password...", inlineError = null) }
            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            if (meta == null || meta.configCipher.isBlank()) {
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
                    )
                }
                return false
            }
            if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                val ttlDays = meta.ttlDays
                runCatching { localVault.forgetDevice(accountKey = activeAccountKey) }
                cachedBiometricIvB64 = null
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
                        trustedDevice = false,
                        biometricEnrolled = false,
                        loginNotice = "Offline access on this device expired after $ttlDays days without Google sign-in. Please sign in with Google.",
                    )
                }
                return false
            }

            val masterValid = withContext(Dispatchers.Default) {
                runCatching {
                    val plain = crypto.decryptData(meta.configCipher, candidateChars)
                    val cfg = VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                    cfg.file_password.isNotBlank()
                }.getOrDefault(false)
            }
            if (!masterValid) {
                val threshold = LockoutManager.resolveMaxFailedAttempts(meta.maxFailedAttempts)
                handleMasterPasswordFailure(
                    isOffline = true,
                    threshold = threshold,
                    folders = null,
                    source = "offline",
                )
                return false
            }

            if (!hasValidBiometricEnrollment(meta)) {
                handleBiometricKeyInvalidated()
                return false
            }
            cachedBiometricIvB64 = meta.biometricIv
            _uiState.update { it.copy(busyMessage = null, inlineError = null) }
            return true
        } finally {
            Arrays.fill(candidateChars, '\u0000')
        }
    }

    /**
     * Prepares a Class-3 biometric decryption [Cipher] for `BiometricPrompt.CryptoObject`.
     * If Android permanently invalidated the Keystore key (e.g., new fingerprint enrolled),
     * wipes the stale key & wrapped blob, resets unlock mode to [VaultUnlockMode.MASTER_PASSWORD_ONLY],
     * and prompts the user to unlock with their Master Password.
     */
    fun prepareBiometricUnlockCipher(): Cipher? {
        val ivB64 = cachedBiometricIvB64
        if (ivB64.isNullOrBlank()) {
            handleBiometricKeyInvalidated()
            return null
        }

        return try {
            val iv = Base64.getDecoder().decode(ivB64)
            biometricDecryptCipherPreparer(iv)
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

    fun handleBiometricKeyInvalidated(
        customWarning: String = BIOMETRIC_KEY_INVALIDATED_WARNING,
    ) {
        biometricKeyDeleter()
        cachedBiometricIvB64 = null
        val optimisticPrefs = _uiState.value.localSecurityPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
        _uiState.update { cur ->
            cur.copy(
                busyMessage = null,
                biometricEnrolled = false,
                localSecurityPrefs = optimisticPrefs,
                hygiene = cur.hygiene.copy(biometricEnrolled = false),
                inlineError = customWarning,
            )
        }
        viewModelScope.launch {
            runCatching { localVault.clearBiometricWrappedFilePassword(activeAccountKey) }
            val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(optimisticPrefs)
            val resetPrefs = currentPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
            runCatching { localVault.saveLocalSecurityPrefs(resetPrefs) }
            _uiState.update { cur ->
                cur.copy(
                    biometricEnrolled = false,
                    localSecurityPrefs = resetPrefs,
                    hygiene = cur.hygiene.copy(biometricEnrolled = false),
                )
            }
        }
    }

    fun completeBiometricUnlock(
        authenticatedCipher: Cipher,
        masterPasswordInput: String? = null,
        trustDevice: Boolean = _uiState.value.defaultTrustDeviceChecked,
    ) {
        viewModelScope.launch {
            if (!enforceIntegrityBeforeUnlock()) return@launch
            if (!masterPasswordInput.isNullOrEmpty() && checkAndExecuteDuressIfMatched(masterPasswordInput)) {
                return@launch
            }
            val isOnlineMode = _uiState.value.mode == VaultMode.ONLINE && vaultFolders != null
            val nowMs = clock()
            val currentLockout = if (isOnlineMode) cachedLockoutRecord else loadLocalLockoutRecord(activeAccountKey)
            cachedLockoutRecord = currentLockout
            if (currentLockout.locked) {
                val copy = LockoutManager.buildPrivacySafeMessage(currentLockout, isOnline = isOnlineMode, nowMs = nowMs)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(locked = true, displayCopy = copy),
                        inlineError = copy.body,
                    )
                }
                return@launch
            }
            val remainingCooldownMs = LockoutManager.getRemainingCooldownMs(currentLockout, nowMs)
            if (remainingCooldownMs > 0L) {
                val copy = LockoutManager.buildPrivacySafeMessage(currentLockout, isOnline = isOnlineMode, nowMs = nowMs)
                startLockoutCooldownTicker(currentLockout, isOnline = isOnlineMode)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lockout = it.lockout.copy(
                            cooldownRemainingMs = remainingCooldownMs,
                            displayCopy = copy,
                        ),
                        inlineError = copy.cooldownBanner ?: copy.body,
                    )
                }
                return@launch
            }

            val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            if (localPrefs.unlockMode == VaultUnlockMode.MASTER_PASSWORD_ONLY) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Biometric unlock is disabled. Please unlock with your Master Password.",
                    )
                }
                return@launch
            }

            _uiState.update { it.copy(busyMessage = "Unlocking with biometrics...", inlineError = null) }
            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            if (meta == null || meta.configCipher.isBlank()) {
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
                        biometricEnrolled = false,
                    )
                }
                return@launch
            }
            if (LocalVaultRepository.isTrustedVaultExpired(meta)) {
                val ttl = meta.ttlDays
                runCatching { localVault.forgetDevice(accountKey = activeAccountKey) }
                cachedBiometricIvB64 = null
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.LOGIN,
                        trustedAccounts = accounts,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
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
                return@launch
            }

            val decryptedBytes: ByteArray = try {
                val wrappedBytes = Base64.getDecoder().decode(wrappedB64)
                biometricDecryptExecutor(authenticatedCipher, wrappedBytes)
            } catch (_: Exception) {
                handleBiometricKeyInvalidated()
                return@launch
            }

            val fpChars: CharArray = try {
                utf8BytesToCharArray(decryptedBytes)
            } finally {
                Arrays.fill(decryptedBytes, 0.toByte())
            }

            val folders = vaultFolders
            if (isOnlineMode && folders != null) {
                if (localPrefs.unlockMode == VaultUnlockMode.MASTER_AND_BIOMETRICS) {
                    if (masterPasswordInput.isNullOrEmpty()) {
                        Arrays.fill(fpChars, '\u0000')
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                inlineError = TWO_FACTOR_UNLOCK_REQUIRED_ERROR,
                            )
                        }
                        return@launch
                    }
                    val mpChars = masterPasswordInput.toCharArray()
                    try {
                        val loaded = loadConfigJsonSafe(folders, mpChars)
                        val cfgChars = loaded.config.file_password.toCharArray()
                        val matches = try {
                            constantTimeEquals(cfgChars, fpChars)
                        } finally {
                            Arrays.fill(cfgChars, '\u0000')
                        }
                        if (!matches) {
                            Arrays.fill(fpChars, '\u0000')
                            val threshold = LockoutManager.resolveMaxFailedAttempts(meta.maxFailedAttempts)
                            handleMasterPasswordFailure(
                                isOffline = false,
                                threshold = threshold,
                                folders = folders,
                                source = "biometric",
                            )
                            return@launch
                        }
                        continueOnlineUnlockWithFilePassword(
                            folders = folders,
                            fpChars = fpChars,
                            configCipher = loaded.configCipher,
                            otherOpenedKeys = loaded.otherOpenedKeys,
                            trustDevice = trustDevice,
                        )
                    } catch (e: Exception) {
                        Arrays.fill(fpChars, '\u0000')
                        if (e.message == "DECRYPT_FAILED") {
                            val threshold = LockoutManager.resolveMaxFailedAttempts(meta.maxFailedAttempts)
                            handleMasterPasswordFailure(
                                isOffline = false,
                                threshold = threshold,
                                folders = folders,
                                source = "biometric",
                            )
                        } else {
                            val msg = when (e.message) {
                                "NO_CONFIG" -> "Your config file is missing. Enter one of your recovery codes to restore access to your notes."
                                "SETTINGS_LOAD_FAILED" -> "Could not load your encrypted settings from Google Drive. Please try again."
                                else -> "Something went wrong. Please try again."
                            }
                            _uiState.update { it.copy(busyMessage = null, inlineError = msg) }
                        }
                    } finally {
                        Arrays.fill(mpChars, '\u0000')
                    }
                    return@launch
                }

                // Online BIOMETRICS-only quick unlock
                try {
                    val remoteConfigFile = driveApi.findChild(folders.config, CONFIG_FILE_NAME)
                    val remoteConfigCipher = remoteConfigFile?.let {
                        runCatching { driveApi.downloadText(it.id) }.getOrNull()
                    } ?: meta.configCipher
                    continueOnlineUnlockWithFilePassword(
                        folders = folders,
                        fpChars = fpChars,
                        configCipher = remoteConfigCipher,
                        otherOpenedKeys = emptyList(),
                        trustDevice = trustDevice,
                    )
                } catch (e: Exception) {
                    Arrays.fill(fpChars, '\u0000')
                    if (e.message == "SETTINGS_LOAD_FAILED") {
                        handleBiometricKeyInvalidated(
                            "Your cloud vault key changed on another device. Unlock method reverted to Master Password Only — unlock with your Master Password to re-sync and re-enroll biometrics.",
                        )
                    } else {
                        _uiState.update {
                            it.copy(
                                busyMessage = null,
                                inlineError = "Could not reach Google Drive to verify your vault. Check your connection and tap Unlock with Biometrics to retry.",
                            )
                        }
                    }
                }
                return@launch
            }

            // OFFLINE mode
            if (localPrefs.unlockMode == VaultUnlockMode.MASTER_AND_BIOMETRICS) {
                if (masterPasswordInput.isNullOrEmpty()) {
                    Arrays.fill(fpChars, '\u0000')
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            inlineError = TWO_FACTOR_UNLOCK_REQUIRED_ERROR,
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
                                constantTimeEquals(cfgChars, fpChars)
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
                    val threshold = LockoutManager.resolveMaxFailedAttempts(meta.maxFailedAttempts)
                    handleMasterPasswordFailure(
                        isOffline = true,
                        threshold = threshold,
                        folders = null,
                        source = "biometric",
                    )
                    return@launch
                }
                runCatching { localVault.resetFailedMasterAttempts(activeAccountKey) }
                clearActiveLockoutPreservingEvents(isOnline = false, folders = null)
            }

            continueOfflineUnlockWithFilePassword(meta = meta, filePassword = fpChars)
        }
    }

    fun setUnlockMode(mode: VaultUnlockMode) {
        onUserActivity()
        when (mode) {
            VaultUnlockMode.MASTER_PASSWORD_ONLY -> {
                disableBiometricUnlock()
            }
            VaultUnlockMode.BIOMETRICS,
            VaultUnlockMode.MASTER_AND_BIOMETRICS,
            -> {
                viewModelScope.launch {
                    val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                    if (!hasValidBiometricEnrollment(meta)) {
                        _uiState.update {
                            it.copy(
                                biometricEnrolled = false,
                                toastMessage = "Enroll biometrics to switch unlock method.",
                            )
                        }
                        return@launch
                    }
                    val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                        .getOrDefault(_uiState.value.localSecurityPrefs)
                    val updatedPrefs = currentPrefs.withUnlockMode(mode)
                    runCatching { localVault.saveLocalSecurityPrefs(updatedPrefs) }
                    val bioAvailable = biometricAvailabilityChecker()
                    _uiState.update { cur ->
                        cur.copy(
                            localSecurityPrefs = updatedPrefs,
                            biometricAvailable = bioAvailable,
                            biometricEnrolled = true,
                            hygiene = cur.hygiene.copy(
                                biometricAvailable = bioAvailable,
                                biometricEnrolled = true,
                            ),
                            toastMessage = "Unlock method set to ${mode.displayLabel}",
                        )
                    }
                }
            }
        }
    }

    fun prepareBiometricEnrollCipher(): Cipher {
        return keystore.prepareBiometricEncryptCipher()
    }

    fun completeBiometricEnroll(
        authenticatedCipher: Cipher,
        targetMode: VaultUnlockMode = VaultUnlockMode.BIOMETRICS,
    ) {
        val resolvedTarget = if (targetMode == VaultUnlockMode.MASTER_PASSWORD_ONLY) {
            VaultUnlockMode.BIOMETRICS
        } else {
            targetMode
        }
        viewModelScope.launch {
            val fp = filePasswordChars
            if (fp == null) {
                _uiState.update { it.copy(inlineError = "Unlock your vault first to enable biometrics.") }
                return@launch
            }
            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            if (meta == null || !sameEmail(meta.accountEmail, _uiState.value.userEmail)) {
                _uiState.update {
                    it.copy(
                        alertDialog = AlertDialogState(
                            title = "Trusted device required",
                            message = "Enable \"Trust this device & Sync\" first before activating Biometric unlock.",
                        ),
                    )
                }
                return@launch
            }

            val fpBytes = charArrayToUtf8Bytes(fp)
            try {
                val (iv, ciphertext) = biometricEncryptExecutor(authenticatedCipher, fpBytes)
                val encoder = Base64.getEncoder()
                val ivB64 = encoder.encodeToString(iv)
                val wrappedB64 = encoder.encodeToString(ciphertext)
                val saved = localVault.saveBiometricWrappedFilePassword(wrappedB64, ivB64, activeAccountKey)
                if (saved) {
                    cachedBiometricIvB64 = ivB64
                    val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                        .getOrDefault(_uiState.value.localSecurityPrefs)
                    val updatedPrefs = currentPrefs.withUnlockMode(resolvedTarget)
                    runCatching { localVault.saveLocalSecurityPrefs(updatedPrefs) }
                    val bioAvailable = biometricAvailabilityChecker()
                    _uiState.update { cur ->
                        cur.copy(
                            biometricAvailable = bioAvailable,
                            biometricEnrolled = true,
                            localSecurityPrefs = updatedPrefs,
                            hygiene = cur.hygiene.copy(
                                biometricAvailable = bioAvailable,
                                biometricEnrolled = true,
                            ),
                            toastMessage = "Unlock method set to ${resolvedTarget.displayLabel}",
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
            biometricKeyDeleter()
            runCatching { localVault.clearBiometricWrappedFilePassword(activeAccountKey) }
            cachedBiometricIvB64 = null
            val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val resetPrefs = currentPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
            runCatching { localVault.saveLocalSecurityPrefs(resetPrefs) }
            val bioAvailable = biometricAvailabilityChecker()
            _uiState.update { cur ->
                cur.copy(
                    biometricAvailable = bioAvailable,
                    biometricEnrolled = false,
                    localSecurityPrefs = resetPrefs,
                    hygiene = cur.hygiene.copy(
                        biometricAvailable = bioAvailable,
                        biometricEnrolled = false,
                    ),
                    toastMessage = "Unlock method set to Master Password Only",
                )
            }
            refreshHygieneStats()
        }
    }

    private fun constantTimeEquals(a: CharArray, b: CharArray): Boolean {
        var diff = a.size xor b.size
        val maxLen = maxOf(a.size, b.size)
        for (i in 0 until maxLen) {
            val ca = if (i < a.size) a[i].code else 0
            val cb = if (i < b.size) b[i].code else 0
            diff = diff or (ca xor cb)
        }
        return diff == 0 && a.isNotEmpty()
    }

    // ---- Automatic Silent Reconnect, Status Pill & Online Sync --------------

    private fun showConnectedSyncedPill(
        message: String,
        cancelRetryJob: Boolean = true,
    ) {
        if (cancelRetryJob) {
            silentReconnectRetryJob?.cancel()
            silentReconnectRetryJob = null
        }
        connectedPillHideJob?.cancel()
        _uiState.update {
            it.copy(
                connectionPill = ConnectionPillState(
                    kind = ConnectionPillKind.CONNECTED_SYNCED,
                    message = message,
                    actionLabel = null,
                    pendingOutboxCount = it.pendingOutboxCount,
                ),
            )
        }
        connectedPillHideJob = viewModelScope.launch {
            delay(connectedPillAutoHideMs)
            _uiState.update { cur ->
                if (cur.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED) {
                    cur.copy(connectionPill = ConnectionPillState())
                } else {
                    cur
                }
            }
        }
    }

    private fun showOfflinePill(pendingOutbox: Int, lastSyncAt: Long?) {
        silentReconnectRetryJob?.cancel()
        silentReconnectRetryJob = null
        connectedPillHideJob?.cancel()
        connectedPillHideJob = null
        val msg = buildString {
            append("Offline (no internet)")
            if (pendingOutbox > 0) {
                append(" · ")
                append(pendingOutbox)
                append(" pending")
            } else if (lastSyncAt != null && lastSyncAt > 0L) {
                append(" · Synced ")
                append(formatShortRelativeSync(lastSyncAt))
            }
        }
        _uiState.update {
            it.copy(
                connectionPill = ConnectionPillState(
                    kind = ConnectionPillKind.OFFLINE,
                    message = msg,
                    actionLabel = null,
                    pendingOutboxCount = pendingOutbox,
                ),
            )
        }
    }

    private fun showNeedsActionPill(
        message: String,
        actionLabel: String = "Reconnect",
        cancelRetryJob: Boolean = true,
    ) {
        if (cancelRetryJob) {
            silentReconnectRetryJob?.cancel()
            silentReconnectRetryJob = null
        }
        connectedPillHideJob?.cancel()
        connectedPillHideJob = null
        _uiState.update {
            it.copy(
                connectionPill = ConnectionPillState(
                    kind = ConnectionPillKind.NEEDS_ACTION,
                    message = message,
                    actionLabel = actionLabel,
                    pendingOutboxCount = it.pendingOutboxCount,
                ),
            )
        }
    }

    private fun formatShortRelativeSync(lastSyncAt: Long): String {
        val elapsedMs = (clock() - lastSyncAt).coerceAtLeast(0L)
        val mins = elapsedMs / 60_000L
        return when {
            mins < 1L -> "just now"
            mins < 60L -> "${mins}m ago"
            mins < 24L * 60L -> "${mins / 60L}h ago"
            else -> "${mins / (24L * 60L)}d ago"
        }
    }

    private fun clearSilentRetryJobIfSelf(job: Job?) {
        if (job != null && silentReconnectRetryJob === job) {
            silentReconnectRetryJob = null
        }
    }

    private fun applyStandaloneSyncOutcome(outcome: SyncAttemptOutcome) {
        when (outcome) {
            is SyncAttemptOutcome.Succeeded -> showConnectedSyncedPill(outcome.message)
            is SyncAttemptOutcome.NeedsInteractiveAction -> {
                if (filePasswordChars != null) {
                    showNeedsActionPill(outcome.message, outcome.actionLabel)
                }
            }
            SyncAttemptOutcome.RetryableFailure -> {
                if (filePasswordChars != null) {
                    val state = _uiState.value
                    if (!networkMonitor.isOnline.value) {
                        showOfflinePill(state.pendingOutboxCount, state.lastSyncAt)
                    } else if (state.mode == VaultMode.OFFLINE) {
                        showNeedsActionPill("Could not connect · Tap to retry")
                    } else if (state.connectionPill.kind == ConnectionPillKind.CONNECTING) {
                        showNeedsActionPill("Could not sync · Tap to retry", actionLabel = "Retry")
                    }
                }
            }
            SyncAttemptOutcome.Skipped -> Unit
        }
    }

    internal fun startSilentAutoSyncWithBackoff() {
        if (filePasswordChars == null) return
        if (!networkMonitor.isOnline.value) {
            val state = _uiState.value
            showOfflinePill(state.pendingOutboxCount, state.lastSyncAt)
            return
        }
        val previousJob = silentReconnectRetryJob
        previousJob?.cancel()
        connectedPillHideJob?.cancel()
        connectedPillHideJob = null

        silentReconnectRetryJob = viewModelScope.launch {
            val myJob = coroutineContext[Job]
            previousJob?.join()
            val backoffs = silentReconnectBackoffMs
            var attempt = 0
            try {
                while (true) {
                    if (filePasswordChars == null) return@launch
                    if (!networkMonitor.isOnline.value) {
                        val cur = _uiState.value
                        showOfflinePill(cur.pendingOutboxCount, cur.lastSyncAt)
                        return@launch
                    }

                    _uiState.update {
                        it.copy(
                            connectionPill = ConnectionPillState(
                                kind = ConnectionPillKind.CONNECTING,
                                message = "Connecting to Google Drive…",
                                actionLabel = null,
                                pendingOutboxCount = it.pendingOutboxCount,
                            ),
                        )
                    }

                    val outcome = reconnectMutex.withLock {
                        attemptConnectAndSyncInternal(appContext, silentOnly = true)
                    }

                    when (outcome) {
                        is SyncAttemptOutcome.Succeeded -> {
                            clearSilentRetryJobIfSelf(myJob)
                            showConnectedSyncedPill(outcome.message, cancelRetryJob = false)
                            return@launch
                        }
                        is SyncAttemptOutcome.NeedsInteractiveAction -> {
                            clearSilentRetryJobIfSelf(myJob)
                            if (filePasswordChars != null) {
                                showNeedsActionPill(
                                    message = outcome.message,
                                    actionLabel = outcome.actionLabel,
                                    cancelRetryJob = false,
                                )
                            }
                            return@launch
                        }
                        SyncAttemptOutcome.Skipped -> {
                            clearSilentRetryJobIfSelf(myJob)
                            return@launch
                        }
                        SyncAttemptOutcome.RetryableFailure -> {
                            if (filePasswordChars == null) {
                                clearSilentRetryJobIfSelf(myJob)
                                return@launch
                            }
                            if (!networkMonitor.isOnline.value) {
                                clearSilentRetryJobIfSelf(myJob)
                                val cur = _uiState.value
                                showOfflinePill(cur.pendingOutboxCount, cur.lastSyncAt)
                                return@launch
                            }
                            if (attempt < backoffs.size) {
                                val delayMs = backoffs[attempt].coerceAtLeast(0L)
                                attempt++
                                delay(delayMs)
                            } else {
                                clearSilentRetryJobIfSelf(myJob)
                                val cur = _uiState.value
                                if (cur.mode == VaultMode.OFFLINE) {
                                    showNeedsActionPill(
                                        message = "Could not connect · Tap to retry",
                                        actionLabel = "Reconnect",
                                        cancelRetryJob = false,
                                    )
                                } else {
                                    showNeedsActionPill(
                                        message = "Could not sync · Tap to retry",
                                        actionLabel = "Retry",
                                        cancelRetryJob = false,
                                    )
                                }
                                return@launch
                            }
                        }
                    }
                }
            } finally {
                clearSilentRetryJobIfSelf(myJob)
            }
        }
    }

    private fun stopPeriodicBackgroundSync() {
        periodicSyncJob?.cancel()
        periodicSyncJob = null
    }

    private fun startPeriodicBackgroundSync() {
        stopPeriodicBackgroundSync()
        if (filePasswordChars == null || !isAppInForeground || periodicSyncIntervalMs <= 0L) return

        periodicSyncJob = viewModelScope.launch {
            while (isActive && filePasswordChars != null && isAppInForeground) {
                val intervalMs = periodicSyncIntervalMs
                if (intervalMs <= 0L) break
                delay(intervalMs)
                if (filePasswordChars == null || !isAppInForeground) break
                val preState = _uiState.value
                if (preState.screen != VaultScreen.MAIN && preState.screen != VaultScreen.SETTINGS) {
                    continue
                }
                if (
                    !networkMonitor.isOnline.value ||
                    preState.isSyncing ||
                    silentReconnectRetryJob?.isActive == true
                ) {
                    continue
                }

                var wasOffline = false
                var prevPendingOutbox = 0
                var prevEntrySignature: List<Pair<String, String?>> = emptyList()
                var prevPill = ConnectionPillState()
                var showedConnectingPill = false

                val outcome = reconnectMutex.withLock {
                    if (filePasswordChars == null || !isAppInForeground) {
                        return@withLock SyncAttemptOutcome.Skipped
                    }
                    val lockedState = _uiState.value
                    if (
                        !networkMonitor.isOnline.value ||
                        lockedState.isSyncing ||
                        silentReconnectRetryJob?.isActive == true
                    ) {
                        return@withLock SyncAttemptOutcome.Skipped
                    }

                    wasOffline = lockedState.mode == VaultMode.OFFLINE
                    prevPendingOutbox = lockedState.pendingOutboxCount
                    prevEntrySignature = lockedState.entries.map { it.id to it.modifiedTime }
                    prevPill = lockedState.connectionPill

                    if (wasOffline || prevPendingOutbox > 0) {
                        showedConnectingPill = true
                        _uiState.update {
                            it.copy(
                                connectionPill = ConnectionPillState(
                                    kind = ConnectionPillKind.CONNECTING,
                                    message = "Connecting to Google Drive…",
                                    actionLabel = null,
                                    pendingOutboxCount = it.pendingOutboxCount,
                                ),
                            )
                        }
                    }

                    attemptConnectAndSyncInternal(appContext, silentOnly = true)
                }

                if (filePasswordChars == null || !isAppInForeground) break

                when (outcome) {
                    is SyncAttemptOutcome.Succeeded -> {
                        val afterState = _uiState.value
                        val newEntrySignature = afterState.entries.map { it.id to it.modifiedTime }
                        val somethingChanged = wasOffline ||
                            prevPendingOutbox > 0 ||
                            newEntrySignature != prevEntrySignature ||
                            afterState.remoteEditConflictNotice != null
                        if (somethingChanged) {
                            showConnectedSyncedPill(outcome.message, cancelRetryJob = false)
                        } else if (showedConnectingPill) {
                            _uiState.update { cur ->
                                if (cur.connectionPill.kind == ConnectionPillKind.CONNECTING) {
                                    cur.copy(connectionPill = ConnectionPillState())
                                } else {
                                    cur
                                }
                            }
                        }
                    }
                    is SyncAttemptOutcome.NeedsInteractiveAction -> {
                        if (filePasswordChars != null) {
                            showNeedsActionPill(
                                message = outcome.message,
                                actionLabel = outcome.actionLabel,
                                cancelRetryJob = false,
                            )
                        }
                    }
                    SyncAttemptOutcome.RetryableFailure,
                    SyncAttemptOutcome.Skipped,
                    -> {
                        if (showedConnectingPill) {
                            _uiState.update { cur ->
                                if (cur.connectionPill.kind == ConnectionPillKind.CONNECTING) {
                                    val restored = if (prevPill.kind == ConnectionPillKind.CONNECTING) {
                                        ConnectionPillState()
                                    } else {
                                        prevPill
                                    }
                                    cur.copy(connectionPill = restored)
                                } else {
                                    cur
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fun onAppEnteredBackground() {
        isAppInForeground = false
        stopPeriodicBackgroundSync()
    }

    fun onAppReturnedToForeground() {
        isAppInForeground = true
        if (filePasswordChars == null) return
        val state = _uiState.value
        if (state.screen != VaultScreen.MAIN && state.screen != VaultScreen.SETTINGS) return
        startPeriodicBackgroundSync()
        if (!networkMonitor.isOnline.value) return
        if (state.isSyncing) return
        if (silentReconnectRetryJob?.isActive == true) return
        val lastSync = state.lastSyncAt
        val shouldSync = state.mode == VaultMode.OFFLINE ||
            state.pendingOutboxCount > 0 ||
            lastSync == null ||
            (clock() - lastSync) >= foregroundStaleSyncMs
        if (shouldSync) {
            startSilentAutoSyncWithBackoff()
        }
    }

    fun dismissRemoteEditConflictNotice() {
        onUserActivity()
        activeRemoteConflictEntry = null
        _uiState.update { it.copy(remoteEditConflictNotice = null) }
    }

    fun reloadRemoteNoteDiscardingDraft() {
        onUserActivity()
        val targetEntry = activeRemoteConflictEntry
            ?: _uiState.value.openNote?.let { open ->
                _uiState.value.entries.firstOrNull { it.id == open.id }
            }
        activeRemoteConflictEntry = null
        draftSaveJob?.cancel()
        draftSaveJob = null
        _uiState.update { it.copy(remoteEditConflictNotice = null) }
        val currentOpen = _uiState.value.openNote
        if (targetEntry == null) return
        viewModelScope.launch {
            if (currentOpen != null) {
                runCatching { localVault.deleteEditDraft(currentOpen.id, activeAccountKey) }
                if (currentOpen.isSensitive && currentNotePasswordChars != null) {
                    refreshOpenNoteAfterReconnect(targetEntry, currentOpen)
                    if (_uiState.value.openNote?.isDirty == true) {
                        loadNoteInternal(targetEntry)
                    }
                } else {
                    loadNoteInternal(targetEntry)
                }
            } else {
                loadNoteInternal(targetEntry)
            }
        }
    }

    fun connectAndSyncOnline(context: Context, silentOnly: Boolean = false) {
        if (!silentOnly) {
            silentReconnectRetryJob?.cancel()
            silentReconnectRetryJob = null
        }
        viewModelScope.launch {
            if (filePasswordChars == null) return@launch
            if (!silentOnly) {
                val outcome = reconnectMutex.withLock {
                    _uiState.update {
                        it.copy(
                            connectionPill = ConnectionPillState(
                                kind = ConnectionPillKind.CONNECTING,
                                message = "Connecting to Google Drive…",
                                actionLabel = null,
                                pendingOutboxCount = it.pendingOutboxCount,
                            ),
                        )
                    }
                    attemptConnectAndSyncInternal(context, silentOnly = false)
                }
                applyStandaloneSyncOutcome(outcome)
            } else {
                if (!reconnectMutex.tryLock()) return@launch
                val outcome = try {
                    _uiState.update {
                        it.copy(
                            connectionPill = ConnectionPillState(
                                kind = ConnectionPillKind.CONNECTING,
                                message = "Connecting to Google Drive…",
                                actionLabel = null,
                                pendingOutboxCount = it.pendingOutboxCount,
                            ),
                        )
                    }
                    attemptConnectAndSyncInternal(context, silentOnly = true)
                } finally {
                    reconnectMutex.unlock()
                }
                applyStandaloneSyncOutcome(outcome)
            }
        }
    }

    private suspend fun attemptConnectAndSyncInternal(
        context: Context,
        silentOnly: Boolean,
    ): SyncAttemptOutcome {
        if (filePasswordChars == null) return SyncAttemptOutcome.Skipped
        val currentMode = _uiState.value.mode
        if (currentMode == VaultMode.ONLINE) {
            return syncOnlineVaultNow(silentOnly = silentOnly)
        }

        _uiState.update {
            it.copy(
                isSyncing = true,
                busyMessage = if (!silentOnly) "Connecting to Google Drive..." else null,
            )
        }
        if (!silentOnly) {
            sessionSecurity.suspendTimers()
        }
        val expectedAccount = _uiState.value.userEmail.trim().takeIf { it.isNotEmpty() }?.let {
            runCatching { Account(it, GoogleDriveAuthManager.GOOGLE_ACCOUNT_TYPE) }.getOrNull()
        }
        val authResult = try {
            authManagerAuthorizeOverride?.invoke(context, expectedAccount)
                ?: authManager.authorize(context, expectedAccount)
        } catch (e: CancellationException) {
            _uiState.update { it.copy(busyMessage = null, isSyncing = false, syncProgress = null) }
            throw e
        } finally {
            if (!silentOnly) {
                sessionSecurity.resumeTimers()
            }
        }

        return when (authResult) {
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
                SyncAttemptOutcome.NeedsInteractiveAction("Sign in to sync with Google Drive")
            }
            is AuthResult.Failed -> {
                val toastText = if (!silentOnly) {
                    if (authResult.statusCode == CommonStatusCodes.CANCELED) {
                        "Google sign-in was cancelled. Staying in offline mode."
                    } else {
                        formatGoogleAuthFailureMessage(
                            context = context,
                            statusCode = authResult.statusCode,
                            rawMessage = authResult.message,
                        )
                    }
                } else {
                    null
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        toastMessage = toastText ?: it.toastMessage,
                    )
                }
                when (authResult.statusCode) {
                    CommonStatusCodes.CANCELED ->
                        SyncAttemptOutcome.NeedsInteractiveAction("Sign-in cancelled · Tap to reconnect")
                    CommonStatusCodes.SIGN_IN_REQUIRED,
                    CommonStatusCodes.INVALID_ACCOUNT,
                    CommonStatusCodes.RESOLUTION_REQUIRED,
                    -> SyncAttemptOutcome.NeedsInteractiveAction("Sign in to sync with Google Drive")
                    else -> SyncAttemptOutcome.RetryableFailure
                }
            }
        }
    }

    private suspend fun completeOnlineReconnectWithToken(token: String, silentOnly: Boolean) {
        silentReconnectRetryJob?.cancel()
        silentReconnectRetryJob = null
        val outcome = reconnectMutex.withLock {
            completeOnlineReconnectWithTokenLocked(token, silentOnly)
        }
        applyStandaloneSyncOutcome(outcome)
    }

    private suspend fun completeOnlineReconnectWithTokenLocked(
        token: String,
        silentOnly: Boolean,
    ): SyncAttemptOutcome {
        val fp = filePasswordChars ?: return SyncAttemptOutcome.Skipped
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
                return SyncAttemptOutcome.NeedsInteractiveAction("Wrong Google account · Tap to reconnect")
            }

            if (userInfo.displayName.isNotBlank()) {
                _uiState.update { it.copy(fullName = userInfo.displayName) }
            }

            val folders = driveApi.ensureFolders()
            vaultFolders = folders

            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            val browserDeviceId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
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
                runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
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
                return SyncAttemptOutcome.NeedsInteractiveAction("Vault not found")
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
                    runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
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
                    return SyncAttemptOutcome.NeedsInteractiveAction("Encryption key changed")
                }
            }

            // Remote revocation kill switch (device_epoch + per-device revokedAt + v18 re-trust tombstone safety)
            val policyRevocation = DeviceConsolePolicy.evaluateLocalDeviceRevocation(
                settings = driveSettings,
                localDeviceId = meta?.deviceId,
                localBrowserDeviceId = browserDeviceId,
                localDeviceEpoch = meta?.deviceEpoch ?: 0,
            )
            val revokedRemotely = policyRevocation.revoked ||
                LocalVaultRepository.isDeviceEpochRevoked(meta, driveSettings) ||
                runCatching { localVault.isDeviceRevoked(driveSettings, activeAccountKey).revoked }.getOrDefault(false)
            if (revokedRemotely) {
                autofillBridge.clearAll()
                passkeySessionBridge.clearSession()
                runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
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
                return SyncAttemptOutcome.NeedsInteractiveAction("Device revoked")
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
                    return SyncAttemptOutcome.NeedsInteractiveAction(
                        message = "Master password changed · Tap to verify",
                        actionLabel = "Verify",
                    )
                }
                pendingReconnect = reconnectCtx
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        pendingReconnectMasterVerify = PendingReconnectMasterVerify(),
                    )
                }
                return SyncAttemptOutcome.NeedsInteractiveAction(
                    message = "Master password verification required",
                    actionLabel = "Verify",
                )
            }

            return continueReconnectAfterConfigCheck(reconnectCtx, silentOnly)
        } catch (e: CancellationException) {
            _uiState.update { it.copy(busyMessage = null, isSyncing = false, syncProgress = null) }
            throw e
        } catch (e: Exception) {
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
            return if (e is DriveApiException && (e.statusCode == 401 || e.statusCode == 403)) {
                SyncAttemptOutcome.NeedsInteractiveAction("Sign in to sync with Google Drive")
            } else {
                SyncAttemptOutcome.RetryableFailure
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
                runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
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
            val outcome = reconnectMutex.withLock {
                continueReconnectAfterConfigCheck(ctx, silentOnly = false)
            }
            applyStandaloneSyncOutcome(outcome)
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
        if (filePasswordChars != null && _uiState.value.mode == VaultMode.OFFLINE) {
            if (networkMonitor.isOnline.value) {
                showNeedsActionPill("Master password verification cancelled · Tap to reconnect")
            } else {
                showOfflinePill(_uiState.value.pendingOutboxCount, _uiState.value.lastSyncAt)
            }
        }
    }

    private suspend fun continueReconnectAfterConfigCheck(
        ctx: PendingReconnectContext,
        silentOnly: Boolean,
    ): SyncAttemptOutcome {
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
                return SyncAttemptOutcome.NeedsInteractiveAction("2FA config invalid")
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
                return SyncAttemptOutcome.NeedsInteractiveAction(
                    message = "2FA required · Tap to verify",
                    actionLabel = "Verify",
                )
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
            return SyncAttemptOutcome.NeedsInteractiveAction(
                message = "2FA verification required",
                actionLabel = "Verify",
            )
        }

        pendingReconnect = null
        return finishOnlineReconnectSync(ctx)
    }

    private suspend fun finishOnlineReconnectSync(ctx: PendingReconnectContext): SyncAttemptOutcome {
        val folders = vaultFolders ?: return SyncAttemptOutcome.Skipped
        val fp = filePasswordChars ?: return SyncAttemptOutcome.Skipped
        var effectiveSettings = ctx.driveSettings ?: _uiState.value.settings
        var effectiveSettingsCipher = ctx.driveSettingsCipher

        try {
            // 1. Replay queued offline edits/creates/deletes in FIFO order BEFORE pulling fresh Drive state!
            val flushSummary = flushOfflineOutboxBeforeSync(folders, fp)

            // 2. Refresh Drive override.json discovery & touch this Android device's lastSyncAt.
            val driveOverride = runCatching { driveApi.readOverrideFile(folders.config) }.getOrNull()
            cachedOverrideVerifier = driveOverride?.verifier?.trim()?.takeIf { it.isNotEmpty() }

            val browserDeviceId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
            val localDeviceId = ctx.meta?.deviceId?.takeIf { it.isNotBlank() }
                ?: DeviceConsolePolicy.generateTrustedDeviceId()
            val deviceInfo = currentAndroidDeviceDescriptor()
            var capturedSettingsVersion = settingsMutationVersion.get()
            runCatching {
                settingsWriteMutex.withLock {
                    val (registeredSettings, registeredCipher) = readMergeWriteSettingsOnDriveLocked { remote ->
                        DeviceConsolePolicy.registerCurrentAndroidDevice(
                            settings = remote,
                            deviceId = localDeviceId,
                            browserDeviceId = browserDeviceId,
                            model = androidDeviceModel(),
                            manufacturer = androidDeviceManufacturer(),
                            apiLevel = androidDeviceApiLevel(),
                            epoch = remote.device_epoch,
                            nowMs = clock(),
                            freshReTrust = false,
                        )
                    }
                    effectiveSettings = registeredSettings
                    effectiveSettingsCipher = registeredCipher
                    capturedSettingsVersion = settingsMutationVersion.get()
                }
            }

            val remoteEntries = driveApi.listChildrenForSync(folders.entries)
            val state = _uiState.value
            val prevEntries = state.entries
            val syncResult = localVault.syncVaultFromDrive(
                filePassword = fp,
                configCipher = ctx.driveConfigCipher,
                settingsCipher = effectiveSettingsCipher,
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
                accountKey = activeAccountKey,
                deviceId = localDeviceId,
                deviceLabel = deviceInfo.label,
            )

            val syncedEntries = syncResult.manifest.entries
            val settingsToCommit = settingsWriteMutex.withLock {
                if (settingsMutationVersion.get() != capturedSettingsVersion) {
                    val latest = lastPersistedSettings
                    val curFp = filePasswordChars
                    if (latest != null && curFp != null) {
                        runCatching {
                            localVault.cacheUpdatedSettings(
                                filePassword = curFp,
                                settingsCipher = latest.second,
                                settingsJson = latest.first,
                                accountKey = activeAccountKey,
                            )
                        }
                        latest.first
                    } else {
                        _uiState.value.settings
                    }
                } else {
                    effectiveSettings
                }
            }
            applySettingsToSession(settingsToCommit)
            val now = clock()
            val prevOpen = _uiState.value.openNote
            val prevOpenEntry = prevOpen?.let { open -> prevEntries.firstOrNull { it.id == open.id } }
            val remainingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
            val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())

            val syncToast = when {
                flushSummary.conflictCount > 0 ->
                    "Synced with ${flushSummary.conflictCount} offline conflict(s) to resolve"
                flushSummary.flushedCount > 0 ->
                    "Synced ${flushSummary.flushedCount} offline change(s) with Google Drive"
                else -> "Synced with Google Drive"
            }

            val pillMessage = when {
                flushSummary.conflictCount > 0 ->
                    "Connected · ${flushSummary.conflictCount} conflict(s)"
                flushSummary.flushedCount > 0 ->
                    "Connected · Synced ${flushSummary.flushedCount} change(s)"
                else -> "Connected · Synced"
            }

            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    syncProgress = null,
                    mode = VaultMode.ONLINE,
                    activeAccountKey = activeAccountKey,
                    trustedAccounts = trustedAccounts,
                    trustedDevice = true,
                    hasTrustedDeviceMeta = true,
                    trustedAccountEmail = state.userEmail,
                    settings = settingsToCommit,
                    lastSyncAt = now,
                    entries = syncedEntries,
                    pendingOutboxCount = remainingOutbox,
                    lockout = it.lockout.copy(
                        hasOverrideKeyConfigured = cachedOverrideVerifier != null,
                        requireOverrideOnNewDevice = settingsToCommit.requireOverrideOnNewDevice,
                    ),
                    toastMessage = syncToast,
                )
            }

            if (prevOpen != null) {
                val mappedId = flushSummary.tempIdToDriveId[prevOpen.id] ?: prevOpen.id
                val stillThere = syncedEntries.firstOrNull { it.id == mappedId }
                    ?: syncedEntries.firstOrNull { it.name == prevOpen.name }
                val isEditingDirty = prevOpen.editMode && prevOpen.isDirty
                if (isEditingDirty) {
                    val baselineModified = openNoteLoadedModifiedTime ?: prevOpenEntry?.modifiedTime
                    if (
                        stillThere != null &&
                        stillThere.modifiedTime != null &&
                        baselineModified != null &&
                        stillThere.modifiedTime != baselineModified
                    ) {
                        activeRemoteConflictEntry = stillThere
                        _uiState.update {
                            it.copy(remoteEditConflictNotice = REMOTE_EDIT_CONFLICT_NOTICE)
                        }
                    }
                } else if (stillThere != null) {
                    refreshOpenNoteAfterReconnect(stillThere, prevOpen)
                } else {
                    clearOpenNoteState()
                }
            }

            refreshDeviceConsoleState()
            refreshHygieneStats()
            return SyncAttemptOutcome.Succeeded(pillMessage)
        } catch (e: CancellationException) {
            _uiState.update { it.copy(busyMessage = null, isSyncing = false, syncProgress = null) }
            throw e
        } catch (e: Exception) {
            driveApi.accessToken = null
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    syncProgress = null,
                    toastMessage = "Could not sync with Google Drive. Staying in offline mode.",
                )
            }
            return if (e is DriveApiException && (e.statusCode == 401 || e.statusCode == 403)) {
                SyncAttemptOutcome.NeedsInteractiveAction("Sign in to sync with Google Drive")
            } else {
                SyncAttemptOutcome.RetryableFailure
            }
        }
    }

    private suspend fun refreshOpenNoteAfterReconnect(
        entry: DriveFileEntry,
        prevOpen: OpenNoteState,
    ) {
        val fp = filePasswordChars ?: return
        if (_uiState.value.busyMessage != null || _uiState.value.openNote?.id != prevOpen.id) return
        val notePwd = currentNotePasswordChars
        if (prevOpen.isSensitive && prevOpen.cached && notePwd != null) {
            val reloaded = runCatching {
                val cipher = driveApi.downloadText(entry.id)
                val cipherBytes = cipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val stored = withContext(Dispatchers.Default) { crypto.decryptData(cipher, fp) }
                if (!SensitiveNote.isSensitiveContent(stored)) return@runCatching false
                val payload = SensitiveNote.unwrapSensitive(stored)
                val plain = withContext(Dispatchers.Default) { crypto.decryptData(payload, notePwd) }
                if (_uiState.value.openNote?.id != prevOpen.id) return@runCatching true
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

        if (!prevOpen.isSensitive && _uiState.value.busyMessage == null && _uiState.value.openNote?.id == prevOpen.id) {
            runCatching {
                val cipher = driveApi.downloadText(entry.id)
                val cipherBytes = cipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val stored = withContext(Dispatchers.Default) { crypto.decryptData(cipher, fp) }
                if (SensitiveNote.isSensitiveContent(stored)) return@runCatching
                if (_uiState.value.openNote?.id != prevOpen.id || _uiState.value.openNote?.editMode == true) {
                    return@runCatching
                }
                applyLoadedNoteToState(
                    entry = entry,
                    decryptedContent = stored,
                    isSensitive = false,
                    notePassword = null,
                    approxBytes = cipherBytes,
                    openInEditMode = false,
                )
            }
        }
    }

    private suspend fun syncOnlineVaultNow(silentOnly: Boolean): SyncAttemptOutcome {
        val folders = vaultFolders ?: return SyncAttemptOutcome.Skipped
        val fp = filePasswordChars ?: return SyncAttemptOutcome.Skipped
        val state = _uiState.value
        val prevEntries = state.entries

        _uiState.update {
            it.copy(
                isSyncing = true,
                busyMessage = if (!silentOnly) "Syncing offline vault..." else null,
            )
        }
        try {
            // Do not silently enroll an untrusted online-only device into local offline caching.
            if (silentOnly && !state.trustedDevice) {
                val remoteEntries = driveApi.listChildrenForSync(folders.entries)
                val now = clock()
                val prevOpen = _uiState.value.openNote
                val prevOpenEntry = prevOpen?.let { open -> prevEntries.firstOrNull { it.id == open.id } }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        isSyncing = false,
                        syncProgress = null,
                        lastSyncAt = now,
                        entries = remoteEntries,
                    )
                }
                if (prevOpen != null) {
                    val stillThere = remoteEntries.firstOrNull { it.id == prevOpen.id }
                        ?: remoteEntries.firstOrNull { it.name == prevOpen.name }
                    val isEditingDirty = prevOpen.editMode && prevOpen.isDirty
                    val baselineModified = openNoteLoadedModifiedTime ?: prevOpenEntry?.modifiedTime
                    if (isEditingDirty) {
                        if (
                            stillThere != null &&
                            stillThere.modifiedTime != null &&
                            baselineModified != null &&
                            stillThere.modifiedTime != baselineModified
                        ) {
                            activeRemoteConflictEntry = stillThere
                            _uiState.update {
                                it.copy(remoteEditConflictNotice = REMOTE_EDIT_CONFLICT_NOTICE)
                            }
                        }
                    } else if (
                        !prevOpen.editMode &&
                        stillThere != null &&
                        stillThere.modifiedTime != null &&
                        baselineModified != null &&
                        stillThere.modifiedTime != baselineModified
                    ) {
                        refreshOpenNoteAfterReconnect(stillThere, prevOpen)
                    }
                }
                return SyncAttemptOutcome.Succeeded("Connected · Synced")
            }

            val resolvedKey = runCatching { localVault.resolveAccountKeyByEmail(state.userEmail) }.getOrNull()
                ?: localVault.createAccountKey(state.userEmail)
            activeAccountKey = localVault.setActiveAccountKey(resolvedKey)
            activeLockoutScopeOverride = null
            val existingMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()

            // Flush any pending outbox ops for this account first.
            val flushSummary = runCatching { flushOfflineOutboxBeforeSync(folders, fp) }.getOrNull()

            val browserDeviceId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
            val assignedDeviceId = existingMeta?.deviceId?.takeIf { it.isNotBlank() }
                ?: DeviceConsolePolicy.generateTrustedDeviceId()
            val deviceInfo = currentAndroidDeviceDescriptor()

            var effectiveSettings = state.settings
            var effectiveSettingsCipher: String? = null
            var capturedSettingsVersion = settingsMutationVersion.get()
            runCatching {
                settingsWriteMutex.withLock {
                    val (registered, regCipher) = readMergeWriteSettingsOnDriveLocked { remote ->
                        DeviceConsolePolicy.registerCurrentAndroidDevice(
                            settings = remote,
                            deviceId = assignedDeviceId,
                            browserDeviceId = browserDeviceId,
                            model = androidDeviceModel(),
                            manufacturer = androidDeviceManufacturer(),
                            apiLevel = androidDeviceApiLevel(),
                            epoch = remote.device_epoch,
                            nowMs = clock(),
                            freshReTrust = existingMeta == null,
                        )
                    }
                    effectiveSettings = registered
                    effectiveSettingsCipher = regCipher
                    capturedSettingsVersion = settingsMutationVersion.get()
                }
            }

            val cf = driveApi.findChild(folders.config, CONFIG_FILE_NAME)
                ?: throw IllegalStateException("Missing config.json in Google Drive")
            val configCipher = driveApi.downloadText(cf.id)
            if (effectiveSettingsCipher == null) {
                val sf = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
                effectiveSettingsCipher = sf?.let { driveApi.downloadText(it.id) }
            }
            val remoteEntries = driveApi.listChildrenForSync(folders.entries)

            val syncResult = localVault.syncVaultFromDrive(
                filePassword = fp,
                configCipher = configCipher,
                settingsCipher = effectiveSettingsCipher,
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
                accountKey = activeAccountKey,
                deviceId = assignedDeviceId,
                deviceLabel = deviceInfo.label,
            )

            val syncedEntries = syncResult.manifest.entries
            val settingsToCommit = settingsWriteMutex.withLock {
                if (settingsMutationVersion.get() != capturedSettingsVersion) {
                    val latest = lastPersistedSettings
                    val curFp = filePasswordChars
                    if (latest != null && curFp != null) {
                        runCatching {
                            localVault.cacheUpdatedSettings(
                                filePassword = curFp,
                                settingsCipher = latest.second,
                                settingsJson = latest.first,
                                accountKey = activeAccountKey,
                            )
                        }
                        latest.first
                    } else {
                        _uiState.value.settings
                    }
                } else {
                    effectiveSettings
                }
            }
            val now = clock()
            val prevOpen = _uiState.value.openNote
            val prevOpenEntry = prevOpen?.let { open -> prevEntries.firstOrNull { it.id == open.id } }
            val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
            val remainingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
            val conflictCount = flushSummary?.conflictCount ?: 0
            val flushedCount = flushSummary?.flushedCount ?: 0
            val pillMessage = when {
                conflictCount > 0 ->
                    "Connected · $conflictCount conflict(s)"
                flushedCount > 0 ->
                    "Connected · Synced $flushedCount change(s)"
                else -> "Connected · Synced"
            }
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    isSyncing = false,
                    syncProgress = null,
                    activeAccountKey = activeAccountKey,
                    trustedAccounts = trustedAccounts,
                    settings = settingsToCommit,
                    trustedDevice = true,
                    hasTrustedDeviceMeta = true,
                    trustedAccountEmail = state.userEmail,
                    lastSyncAt = now,
                    entries = syncedEntries,
                    pendingOutboxCount = remainingOutbox,
                    toastMessage = if (!silentOnly) "Offline cache synced" else it.toastMessage,
                )
            }

            if (prevOpen != null) {
                val mappedId = flushSummary?.tempIdToDriveId?.get(prevOpen.id) ?: prevOpen.id
                val stillThere = syncedEntries.firstOrNull { it.id == mappedId }
                    ?: syncedEntries.firstOrNull { it.name == prevOpen.name }
                val isEditingDirty = prevOpen.editMode && prevOpen.isDirty
                val baselineModified = openNoteLoadedModifiedTime ?: prevOpenEntry?.modifiedTime
                if (isEditingDirty) {
                    if (
                        stillThere != null &&
                        stillThere.modifiedTime != null &&
                        baselineModified != null &&
                        stillThere.modifiedTime != baselineModified
                    ) {
                        activeRemoteConflictEntry = stillThere
                        _uiState.update {
                            it.copy(remoteEditConflictNotice = REMOTE_EDIT_CONFLICT_NOTICE)
                        }
                    }
                } else if (
                    !prevOpen.editMode &&
                    stillThere != null &&
                    stillThere.modifiedTime != null &&
                    baselineModified != null &&
                    stillThere.modifiedTime != baselineModified
                ) {
                    refreshOpenNoteAfterReconnect(stillThere, prevOpen)
                }
            }

            refreshDeviceConsoleState()
            refreshHygieneStats()
            return SyncAttemptOutcome.Succeeded(pillMessage)
        } catch (e: CancellationException) {
            _uiState.update { it.copy(busyMessage = null, isSyncing = false, syncProgress = null) }
            throw e
        } catch (e: Exception) {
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
            return if (e is DriveApiException && (e.statusCode == 401 || e.statusCode == 403)) {
                SyncAttemptOutcome.NeedsInteractiveAction("Sign in to sync with Google Drive")
            } else {
                SyncAttemptOutcome.RetryableFailure
            }
        }
    }

    // ---- Note Selection, Read-Only / Edit Mode & CRUD -----------------------

    fun selectNote(entry: DriveFileEntry) {
        onUserActivity()
        if (_uiState.value.guestLockNoteId != null) return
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
                    localVault.readCachedEntryCipher(localKey, activeAccountKey)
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
        closeCharacterGrid()
        draftSaveJob?.cancel()
        draftSaveJob = null
        backlinksJob?.cancel()
        backlinksJob = null
        activeRemoteConflictEntry = null
        openNoteLoadedModifiedTime = entry.modifiedTime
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
        upsertNoteInAutofillBridge(
            entry = entry,
            decryptedHtml = if (isMedia) null else content,
            isSensitive = isSensitive || meta["Sensitive"] == "yes",
        )

        if (isMedia) {
            savedContentHtml = null
            savedContentHash = null
            val viewMode = when {
                fileType == "image" || content.trimStart().startsWith("data:image/", ignoreCase = true) -> NoteViewMode.IMAGE
                fileType == "audio" || content.trimStart().startsWith("data:audio/", ignoreCase = true) -> NoteViewMode.AUDIO
                fileType == "pdf" || fileType == "application/pdf" || InRamPdfHelper.isPdfDataUri(content) -> NoteViewMode.PDF
                else -> NoteViewMode.UNDISPLAYABLE
            }
            val mime = NoteExport.dataUrlToBytes(content)?.first
                ?: if (fileType.contains("/")) fileType else if (viewMode == NoteViewMode.PDF) "application/pdf" else null

            recordRecentNote(entry.id)
            _uiState.update {
                it.copy(
                    remoteEditConflictNotice = null,
                    backlinksState = BacklinksState(noteId = entry.id),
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
            val baseHash = crypto.sha256Hex(canonicalHtml)
            savedContentHash = baseHash
            val smart = buildRichTextSmartSnapshot(blocks, canonicalHtml)

            recordRecentNote(entry.id)
            _uiState.update {
                it.copy(
                    remoteEditConflictNotice = null,
                    backlinksState = BacklinksState(noteId = entry.id),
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
                        quickCopyLines = smart.quickCopyLines,
                        quickCopyFields = smart.quickCopyFields,
                        loginCombo = smart.loginCombo,
                        loginRelay = smart.loginRelay,
                        activeRelayStepIndex = 0,
                        inlineTags = smart.inlineTags,
                        wikiLinks = smart.wikiLinks,
                        headings = smart.headings,
                        wifiBlock = smart.wifiBlock,
                        invalidLuhnCards = smart.invalidLuhnCards,
                        embeddedPdfs = smart.embeddedPdfs,
                        pairedIdImages = smart.pairedIdImages,
                        rotatablePasswords = smart.rotatablePasswords,
                        checklistProgress = smart.checklistProgress,
                        recoverableDraft = null,
                        focusedBlockId = blocks.firstOrNull()?.id,
                    ),
                )
            }
            updateSmartFilterCategoryForNote(entry = entry, decryptedHtml = canonicalHtml, isSensitive = isSensitive)

            // Crash-recovery draft check — strictly ONLY for non-sensitive notes!
            if (!isSensitive && !openInEditMode) {
                val fpSnapshot = filePasswordChars?.copyOf()
                if (fpSnapshot != null) {
                    val noteId = entry.id
                    val acctKeySnapshot = activeAccountKey
                    viewModelScope.launch {
                        try {
                            val draft = withContext(Dispatchers.IO) {
                                runCatching { localVault.loadEditDraft(noteId, fpSnapshot, acctKeySnapshot) }.getOrNull()
                            }
                            if (draft != null && draft.contentHtml.isNotBlank()) {
                                val draftCanon = HtmlCodec.serializeBlocksToHtml(HtmlCodec.parseHtmlToBlocks(draft.contentHtml))
                                val draftHash = crypto.sha256Hex(draftCanon)
                                if (draftHash != baseHash) {
                                    _uiState.update { cur ->
                                        val curOpen = cur.openNote
                                        if (curOpen != null && curOpen.id == noteId && !curOpen.isSensitive && !curOpen.isDirty) {
                                            cur.copy(
                                                openNote = curOpen.copy(
                                                    recoverableDraft = RecoverableDraftState(
                                                        noteId = noteId,
                                                        savedAtMs = draft.savedAt,
                                                        contentHtml = draft.contentHtml,
                                                    ),
                                                ),
                                            )
                                        } else {
                                            cur
                                        }
                                    }
                                } else {
                                    runCatching { localVault.deleteEditDraft(noteId, acctKeySnapshot) }
                                }
                            }
                        } finally {
                            Arrays.fill(fpSnapshot, '\u0000')
                        }
                    }
                }
            }
        }
    }

    fun createNewNote(
        name: String,
        sensitive: Boolean = false,
        notePassword: String? = null,
    ) {
        onUserActivity()
        val stateBefore = _uiState.value
        val isOfflineCreate = stateBefore.mode == VaultMode.OFFLINE
        if (isOfflineCreate && !stateBefore.canEditOffline) return
        val folders = vaultFolders
        if (!isOfflineCreate && folders == null) return
        val fp = filePasswordChars ?: return

        val cleanedName = stripExtension(name.trim())
        if (cleanedName.isEmpty()) {
            _uiState.update { it.copy(toastMessage = "Please enter a note name.") }
            return
        }
        if (stateBefore.entries.any { it.name == cleanedName }) {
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

                val entry: DriveFileEntry
                var pendingOutboxCountNow = _uiState.value.pendingOutboxCount
                if (isOfflineCreate) {
                    val tempId = "offline-${UUID.randomUUID()}"
                    val now = clock()
                    val baseEntry = DriveFileEntry(
                        id = tempId,
                        name = cleanedName,
                        appProperties = meta,
                        modifiedTime = Instant.ofEpochMilli(now).toString(),
                        size = cipherBytes,
                        cached = true,
                        pendingOfflineSync = true,
                    )
                    entry = localVault.cacheUpsertedNote(
                        filePassword = fp,
                        entry = baseEntry,
                        cipher = outerCipher,
                        settingsJson = _uiState.value.settings,
                        accountKey = activeAccountKey,
                    ) ?: baseEntry
                    localVault.enqueueOfflineOutboxOp(
                        op = OfflineOutboxOp(
                            opId = UUID.randomUUID().toString(),
                            accountKey = activeAccountKey,
                            opType = OfflineOutboxOp.OP_CREATE,
                            noteId = tempId,
                            noteName = cleanedName,
                            cipher = outerCipher,
                            createdAt = now,
                            updatedAt = now,
                        ),
                        filePassword = fp,
                        accountKey = activeAccountKey,
                    )
                    pendingOutboxCountNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                        .getOrDefault(pendingOutboxCountNow + 1)
                } else {
                    val created = driveApi.createTextFile(
                        name = cleanedName,
                        content = outerCipher,
                        parentId = folders!!.entries,
                        appProperties = meta,
                    )
                    val baseEntry = created.copy(
                        name = cleanedName,
                        appProperties = meta,
                        size = cipherBytes,
                        cached = true,
                    )
                    entry = writeThroughUpsert(baseEntry, outerCipher)
                }

                _uiState.update { state ->
                    state.copy(
                        busyMessage = null,
                        entries = state.entries + entry,
                        pendingOutboxCount = pendingOutboxCountNow,
                        toastMessage = if (isOfflineCreate) "Created offline — will sync when online" else state.toastMessage,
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
                val baseEntry = created.copy(
                    name = trimmedName,
                    appProperties = meta,
                    size = cipherBytes,
                    cached = true,
                )
                val entry = writeThroughUpsert(baseEntry, outerCipher)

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
        if (!state.canEditInCurrentMode || open.viewMode != NoteViewMode.RICH_TEXT || open.editMode) return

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
        if (!state.canEditInCurrentMode || open.viewMode != NoteViewMode.RICH_TEXT) return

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
            PendingUnsavedAction.ReturnToHomeDashboard -> clearOpenNoteState()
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
        draftSaveJob?.cancel()
        draftSaveJob = null
        activeRemoteConflictEntry = null
        clearEditorHistory()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            state.copy(
                remoteEditConflictNotice = null,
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
        draftSaveJob?.cancel()
        draftSaveJob = null
        clearEditorHistory()
        val snapshotHtml = savedContentHtml ?: ""
        val revertedBlocks = HtmlCodec.parseHtmlToBlocks(snapshotHtml)
        val smart = buildRichTextSmartSnapshot(revertedBlocks, snapshotHtml)
        val openId = _uiState.value.openNote?.id
        if (!openId.isNullOrBlank()) {
            val acctKeySnapshot = activeAccountKey
            viewModelScope.launch { runCatching { localVault.deleteEditDraft(openId, acctKeySnapshot) } }
        }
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
                    quickCopyLines = smart.quickCopyLines,
                    quickCopyFields = smart.quickCopyFields,
                    loginCombo = smart.loginCombo,
                    loginRelay = smart.loginRelay,
                    activeRelayStepIndex = 0,
                    inlineTags = smart.inlineTags,
                    wikiLinks = smart.wikiLinks,
                    headings = smart.headings,
                    wifiBlock = smart.wifiBlock,
                    invalidLuhnCards = smart.invalidLuhnCards,
                    embeddedPdfs = smart.embeddedPdfs,
                    pairedIdImages = smart.pairedIdImages,
                    rotatablePasswords = smart.rotatablePasswords,
                    checklistProgress = smart.checklistProgress,
                    recoverableDraft = null,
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
        val smart = buildRichTextSmartSnapshot(newBlocks, serialized)

        var draftTargetId: String? = null
        var draftTargetName = ""
        var draftTargetSensitive = true

        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            draftTargetId = open.id
            draftTargetName = open.name
            draftTargetSensitive = open.isSensitive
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
                    quickCopyLines = smart.quickCopyLines,
                    quickCopyFields = smart.quickCopyFields,
                    loginCombo = smart.loginCombo,
                    loginRelay = smart.loginRelay,
                    inlineTags = smart.inlineTags,
                    wikiLinks = smart.wikiLinks,
                    headings = smart.headings,
                    wifiBlock = smart.wifiBlock,
                    invalidLuhnCards = smart.invalidLuhnCards,
                    embeddedPdfs = smart.embeddedPdfs,
                    pairedIdImages = smart.pairedIdImages,
                    rotatablePasswords = smart.rotatablePasswords,
                    checklistProgress = smart.checklistProgress,
                    recoverableDraft = null,
                    findMatches = findMatches,
                    activeFindIndex = safeFindIdx,
                ),
            )
        }

        val targetId = draftTargetId
        if (!targetId.isNullOrBlank()) {
            if (!draftTargetSensitive && dirty) {
                scheduleEditDraftSave(
                    noteId = targetId,
                    noteName = draftTargetName,
                    contentHtml = serialized,
                    baseHash = savedContentHash,
                )
            } else {
                draftSaveJob?.cancel()
                draftSaveJob = null
                if (!dirty) {
                    val acctKeySnapshot = activeAccountKey
                    viewModelScope.launch { runCatching { localVault.deleteEditDraft(targetId, acctKeySnapshot) } }
                }
            }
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
        val isOfflineSave = state.mode == VaultMode.OFFLINE
        if ((isOfflineSave && !state.canEditOffline) || !open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) {
            return false
        }
        val fp = filePasswordChars ?: return false

        val serializedHtml = HtmlCodec.serializeBlocksToHtml(open.blocks)
        val currentHash = crypto.sha256Hex(serializedHtml)
        if (savedContentHash != null && currentHash == savedContentHash) {
            draftSaveJob?.cancel()
            draftSaveJob = null
            runCatching { localVault.deleteEditDraft(open.id, activeAccountKey) }
            _uiState.update {
                it.copy(
                    openNote = open.copy(isDirty = false, recoverableDraft = null),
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
            val existingEntry = state.entries.firstOrNull { it.id == open.id }

            val updatedEntry: DriveFileEntry
            var pendingOutboxCountNow = state.pendingOutboxCount
            if (isOfflineSave) {
                val now = clock()
                val baseUpdatedEntry = (existingEntry ?: DriveFileEntry(id = open.id, name = open.name)).copy(
                    appProperties = updatedMeta,
                    size = cipherBytes,
                    cached = true,
                    pendingOfflineSync = true,
                )
                updatedEntry = localVault.cacheUpsertedNote(
                    filePassword = fp,
                    entry = baseUpdatedEntry,
                    cipher = outerCipher,
                    settingsJson = state.settings,
                    accountKey = activeAccountKey,
                ) ?: baseUpdatedEntry
                val existingOps = runCatching { localVault.listOfflineOutboxOps(fp, activeAccountKey) }
                    .getOrDefault(emptyList())
                val priorOp = existingOps.lastOrNull { it.noteId == open.id }
                val coalescedOp = if (priorOp != null && priorOp.opType == OfflineOutboxOp.OP_CREATE) {
                    priorOp.copy(
                        noteName = open.name,
                        cipher = outerCipher,
                        updatedAt = now,
                    )
                } else {
                    OfflineOutboxOp(
                        opId = priorOp?.opId ?: UUID.randomUUID().toString(),
                        accountKey = activeAccountKey,
                        opType = OfflineOutboxOp.OP_UPDATE,
                        noteId = open.id,
                        noteName = open.name,
                        cipher = outerCipher,
                        baseModifiedTime = priorOp?.baseModifiedTime ?: existingEntry?.modifiedTime,
                        baseMd5 = priorOp?.baseMd5 ?: existingEntry?.md5Checksum,
                        createdAt = priorOp?.createdAt ?: now,
                        updatedAt = now,
                    )
                }
                localVault.enqueueOfflineOutboxOp(
                    op = coalescedOp,
                    filePassword = fp,
                    accountKey = activeAccountKey,
                )
                pendingOutboxCountNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                    .getOrDefault(pendingOutboxCountNow)
            } else {
                driveApi.updateTextFile(
                    fileId = open.id,
                    content = outerCipher,
                    appProperties = updatedMeta,
                )
                val baseUpdatedEntry = (existingEntry ?: DriveFileEntry(id = open.id, name = open.name)).copy(
                    appProperties = updatedMeta,
                    size = cipherBytes,
                    cached = true,
                    pendingOfflineSync = false,
                )
                updatedEntry = writeThroughUpsert(baseUpdatedEntry, outerCipher)
            }

            draftSaveJob?.cancel()
            draftSaveJob = null
            runCatching { localVault.deleteEditDraft(open.id, activeAccountKey) }

            savedContentHtml = serializedHtml
            savedContentHash = currentHash
            upsertNoteInAutofillBridge(
                entry = updatedEntry,
                decryptedHtml = serializedHtml,
                isSensitive = open.isSensitive,
            )
            updateSmartFilterCategoryForNote(
                entry = updatedEntry,
                decryptedHtml = serializedHtml,
                isSensitive = open.isSensitive,
            )
            val smart = buildRichTextSmartSnapshot(open.blocks, serializedHtml)

            activeRemoteConflictEntry = null
            if (updatedEntry.modifiedTime != null) {
                openNoteLoadedModifiedTime = updatedEntry.modifiedTime
            }
            _uiState.update { cur ->
                val updatedEntries = cur.entries.map { if (it.id == open.id) updatedEntry else it }
                val updatedPill = when {
                    isOfflineSave && cur.connectionPill.kind == ConnectionPillKind.OFFLINE ->
                        cur.connectionPill.copy(
                            message = "Offline (no internet) · $pendingOutboxCountNow pending",
                            pendingOutboxCount = pendingOutboxCountNow,
                        )
                    isOfflineSave && cur.connectionPill.kind == ConnectionPillKind.NEEDS_ACTION ->
                        cur.connectionPill.copy(pendingOutboxCount = pendingOutboxCountNow)
                    else -> cur.connectionPill
                }
                cur.copy(
                    busyMessage = null,
                    entries = updatedEntries,
                    pendingOutboxCount = pendingOutboxCountNow,
                    connectionPill = updatedPill,
                    remoteEditConflictNotice = null,
                    openNote = cur.openNote?.copy(
                        meta = updatedMeta,
                        cached = updatedEntry.cached,
                        localKey = updatedEntry.localKey,
                        approxBytes = cipherBytes,
                        isDirty = false,
                        recoverableDraft = null,
                        quickCopyLines = smart.quickCopyLines,
                        quickCopyFields = smart.quickCopyFields,
                        loginCombo = smart.loginCombo,
                        loginRelay = smart.loginRelay,
                        inlineTags = smart.inlineTags,
                        wikiLinks = smart.wikiLinks,
                        headings = smart.headings,
                        wifiBlock = smart.wifiBlock,
                        invalidLuhnCards = smart.invalidLuhnCards,
                        embeddedPdfs = smart.embeddedPdfs,
                        pairedIdImages = smart.pairedIdImages,
                        rotatablePasswords = smart.rotatablePasswords,
                        checklistProgress = smart.checklistProgress,
                        // Stays in Edit mode after Save (exact web parity).
                    ),
                    toastMessage = if (isOfflineSave) "Saved offline — will sync when online" else "Saved",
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
        val isOfflineRename = state.mode == VaultMode.OFFLINE
        if (isOfflineRename && !state.canEditOffline) return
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
                val fp = filePasswordChars
                var pendingOutboxNow = state.pendingOutboxCount
                if (isOfflineRename) {
                    if (fp == null) throw IllegalStateException("Vault is locked.")
                    val existingEntry = state.entries.firstOrNull { it.id == open.id }
                    val now = clock()
                    localVault.cacheRenamedNote(fp, open.id, trimmed, activeAccountKey)
                    val existingOps = runCatching { localVault.listOfflineOutboxOps(fp, activeAccountKey) }
                        .getOrDefault(emptyList())
                    val priorOp = existingOps.lastOrNull { it.noteId == open.id }
                    val nextOp = if (priorOp != null && (priorOp.opType == OfflineOutboxOp.OP_CREATE || priorOp.opType == OfflineOutboxOp.OP_UPDATE)) {
                        priorOp.copy(noteName = trimmed, updatedAt = now)
                    } else {
                        OfflineOutboxOp(
                            opId = priorOp?.opId ?: UUID.randomUUID().toString(),
                            accountKey = activeAccountKey,
                            opType = OfflineOutboxOp.OP_RENAME,
                            noteId = open.id,
                            noteName = trimmed,
                            baseModifiedTime = priorOp?.baseModifiedTime ?: existingEntry?.modifiedTime,
                            baseMd5 = priorOp?.baseMd5 ?: existingEntry?.md5Checksum,
                            createdAt = priorOp?.createdAt ?: now,
                            updatedAt = now,
                        )
                    }
                    localVault.enqueueOfflineOutboxOp(nextOp, fp, activeAccountKey)
                    pendingOutboxNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                        .getOrDefault(pendingOutboxNow)
                } else {
                    driveApi.renameFile(open.id, trimmed)
                    if (_uiState.value.trustedDevice && fp != null) {
                        runCatching { localVault.cacheRenamedNote(fp, open.id, trimmed, activeAccountKey) }
                    }
                }
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        lastSyncAt = if (!isOfflineRename && cur.trustedDevice) clock() else cur.lastSyncAt,
                        pendingOutboxCount = pendingOutboxNow,
                        entries = cur.entries.map {
                            if (it.id == open.id) it.copy(name = trimmed, pendingOfflineSync = isOfflineRename || it.pendingOfflineSync) else it
                        },
                        openNote = cur.openNote?.copy(name = trimmed),
                        toastMessage = if (isOfflineRename) "Renamed offline — will sync when online" else "Renamed to \"$trimmed\"",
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

    fun deleteCurrentNote(permanent: Boolean = false) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        val isOfflineDelete = state.mode == VaultMode.OFFLINE
        if (isOfflineDelete && !state.canEditOffline) return
        if (!open.isMediaNote && !open.editMode) return
        val folders = vaultFolders
        if (!isOfflineDelete && folders == null) return

        viewModelScope.launch {
            val deletedId = open.id
            val deletedName = open.name
            val wasSensitive = open.isSensitive
            val useTrash = !permanent && state.settings.trashDays > 0
            _uiState.update {
                it.copy(busyMessage = if (useTrash) "Moving to Trash..." else "Deleting...")
            }
            try {
                val fp = filePasswordChars
                if (isOfflineDelete) {
                    if (fp == null) throw IllegalStateException("Vault is locked.")
                    val existingEntry = state.entries.firstOrNull { it.id == deletedId }
                    val now = clock()
                    val existingOps = runCatching { localVault.listOfflineOutboxOps(fp, activeAccountKey) }
                        .getOrDefault(emptyList())
                    val opsForNote = existingOps.filter { it.noteId == deletedId }
                    val hadPendingCreate = opsForNote.any { it.opType == OfflineOutboxOp.OP_CREATE }
                    val origBaseModified = opsForNote.firstNotNullOfOrNull { it.baseModifiedTime } ?: existingEntry?.modifiedTime
                    val origBaseMd5 = opsForNote.firstNotNullOfOrNull { it.baseMd5 } ?: existingEntry?.md5Checksum
                    for (op in opsForNote) {
                        localVault.deleteOfflineOutboxOp(op.opId)
                    }
                    if (!hadPendingCreate && !deletedId.startsWith("offline-")) {
                        localVault.enqueueOfflineOutboxOp(
                            op = OfflineOutboxOp(
                                opId = UUID.randomUUID().toString(),
                                accountKey = activeAccountKey,
                                opType = OfflineOutboxOp.OP_DELETE,
                                noteId = deletedId,
                                noteName = deletedName,
                                baseModifiedTime = origBaseModified,
                                baseMd5 = origBaseMd5,
                                createdAt = now,
                                updatedAt = now,
                            ),
                            filePassword = fp,
                            accountKey = activeAccountKey,
                        )
                    }
                    runCatching { localVault.cacheDeletedNote(fp, deletedId, activeAccountKey) }
                    runCatching { localVault.deleteEditDraft(deletedId, activeAccountKey) }
                    autofillBridge.removeEntry(deletedId)
                    val pendingNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
                    clearOpenNoteState()
                    _uiState.update { cur ->
                        cur.copy(
                            busyMessage = null,
                            pendingOutboxCount = pendingNow,
                            entries = cur.entries.filterNot { it.id == deletedId },
                            recentNoteIds = cur.recentNoteIds.filterNot { it == deletedId },
                            toastMessage = if (hadPendingCreate) {
                                "Offline note removed"
                            } else {
                                "Deleted offline — will sync when online"
                            },
                        )
                    }
                    return@launch
                }

                if (useTrash) {
                    val trashFolderId = driveApi.ensureTrashFolder(folders!!.manager)
                    driveApi.moveFile(
                        fileId = deletedId,
                        addParentId = trashFolderId,
                        removeParentId = folders.entries,
                    )
                } else {
                    driveApi.deleteFile(deletedId)
                }
                if (_uiState.value.trustedDevice && fp != null) {
                    runCatching { localVault.cacheDeletedNote(fp, deletedId, activeAccountKey) }
                }
                runCatching { localVault.deleteEditDraft(deletedId, activeAccountKey) }
                autofillBridge.removeEntry(deletedId)
                clearOpenNoteState()
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        lastSyncAt = if (cur.trustedDevice) clock() else cur.lastSyncAt,
                        entries = cur.entries.filterNot { it.id == deletedId },
                        recentNoteIds = cur.recentNoteIds.filterNot { it == deletedId },
                        toastMessage = if (useTrash) {
                            "Moved to Trash (${cur.settings.trashDays} days)"
                        } else {
                            "Note deleted"
                        },
                    )
                }

                val curSettings = _uiState.value.settings
                val needsSettingsUpdate = useTrash ||
                    curSettings.pinned_ids?.contains(deletedId) == true ||
                    curSettings.note_tags?.containsKey(deletedId) == true ||
                    deletedId in curSettings.offlineSelectedIds ||
                    curSettings.scratchpadNoteId == deletedId ||
                    (!useTrash && curSettings.noteExpiries.containsKey(deletedId))
                if (needsSettingsUpdate) {
                    runCatching {
                        persistMergedSettingsToDriveAndCache { remote ->
                            val nextPins = remote.pinned_ids?.filterNot { it == deletedId }
                                ?.takeIf { it.isNotEmpty() }
                            val nextTags = remote.note_tags?.filterKeys { it != deletedId }
                                ?.takeIf { it.isNotEmpty() }
                            val nextSelected = remote.offlineSelectedIds.filterNot { it == deletedId }
                            val nextScratchpad = remote.scratchpadNoteId?.takeUnless { it == deletedId }
                            val nextTrashed = if (useTrash) {
                                remote.trashedNotes + (
                                    deletedId to TrashedNoteMeta(
                                        name = deletedName,
                                        deletedAt = Instant.now().toString(),
                                        sensitive = wasSensitive,
                                    )
                                    )
                            } else {
                                remote.trashedNotes - deletedId
                            }
                            val nextExpiries = if (useTrash) {
                                remote.noteExpiries
                            } else {
                                remote.noteExpiries - deletedId
                            }
                            remote.copy(
                                pinned_ids = nextPins,
                                note_tags = nextTags,
                                offlineSelectedIds = nextSelected,
                                scratchpadNoteId = nextScratchpad,
                                trashedNotes = nextTrashed,
                                noteExpiries = nextExpiries,
                            )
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
        val cursorIdx = editorCursorBlockIndex
        if (cursorIdx in current.indices) {
            val target = current[cursorIdx]
            val targetSegments: List<StyledSegment>? = when (target) {
                is NoteBlock.ParagraphBlock -> if (target.isDivider) null else target.segments
                is NoteBlock.BulletBlock -> target.segments
                is NoteBlock.ChecklistBlock -> target.segments
                is NoteBlock.ImageEmbedBlock,
                is NoteBlock.AudioEmbedBlock,
                -> null
            }
            if (targetSegments != null) {
                val totalLen = targetSegments.sumOf { it.text.length }
                val offset = editorCursorCharOffset.coerceIn(0, totalLen)
                when {
                    offset == 0 -> {
                        current.addAll(cursorIdx, newItems)
                        editorCursorBlockIndex = cursorIdx + newItems.size
                        editorCursorCharOffset = 0
                    }
                    offset >= totalLen -> {
                        current.addAll(cursorIdx + 1, newItems)
                        editorCursorBlockIndex = cursorIdx + 1 + newItems.size
                        editorCursorCharOffset = 0
                    }
                    else -> {
                        val (beforeSegs, afterSegs) = splitStyledSegmentsAtOffset(targetSegments, offset)
                        val beforeBlock = rebuildTextBlock(target, beforeSegs, keepId = true)
                        val afterBlock = rebuildTextBlock(target, afterSegs, keepId = false)
                        current[cursorIdx] = beforeBlock
                        val inserted = buildList {
                            addAll(newItems)
                            add(afterBlock)
                        }
                        current.addAll(cursorIdx + 1, inserted)
                        editorCursorBlockIndex = cursorIdx + 1 + newItems.size
                        editorCursorCharOffset = 0
                    }
                }
                updateBlocks(current)
                return
            }
            current.addAll(cursorIdx + 1, newItems)
            editorCursorBlockIndex = cursorIdx + newItems.size
            editorCursorCharOffset = 0
            updateBlocks(current)
            return
        }
        val focusIdx = current.indexOfFirst { it.id == open.focusedBlockId }
        val insertAt = if (focusIdx >= 0) focusIdx + 1 else current.size
        current.addAll(insertAt, newItems)
        updateBlocks(current)
    }

    private fun splitStyledSegmentsAtOffset(
        segments: List<StyledSegment>,
        offset: Int,
    ): Pair<List<StyledSegment>, List<StyledSegment>> {
        val before = ArrayList<StyledSegment>()
        val after = ArrayList<StyledSegment>()
        var remaining = offset.coerceAtLeast(0)
        for (seg in segments) {
            if (seg.text.isEmpty()) continue
            when {
                remaining <= 0 -> after.add(seg)
                remaining >= seg.text.length -> {
                    before.add(seg)
                    remaining -= seg.text.length
                }
                else -> {
                    val left = seg.text.substring(0, remaining)
                    val right = seg.text.substring(remaining)
                    if (left.isNotEmpty()) before.add(seg.copy(text = left))
                    if (right.isNotEmpty()) after.add(seg.copy(text = right))
                    remaining = 0
                }
            }
        }
        return before to after
    }

    private fun rebuildTextBlock(
        template: NoteBlock,
        segments: List<StyledSegment>,
        keepId: Boolean,
    ): NoteBlock {
        val id = if (keepId) template.id else newBlockId()
        return when (template) {
            is NoteBlock.ParagraphBlock -> template.copy(id = id, segments = segments)
            is NoteBlock.BulletBlock -> template.copy(id = id, segments = segments)
            is NoteBlock.ChecklistBlock -> template.copy(id = id, segments = segments)
            is NoteBlock.ImageEmbedBlock,
            is NoteBlock.AudioEmbedBlock,
            -> NoteBlock.ParagraphBlock(id = id, segments = segments)
        }
    }

    fun toggleQuickCopyMode() {
        onUserActivity()
        _uiState.update { state ->
            val open = state.openNote ?: return@update state
            if (open.viewMode != NoteViewMode.RICH_TEXT || open.editMode) return@update state
            val nextEnabled = !open.quickCopyMode
            val smart = if (nextEnabled) {
                buildRichTextSmartSnapshot(open.blocks, HtmlCodec.serializeBlocksToHtml(open.blocks))
            } else {
                null
            }
            state.copy(
                openNote = open.copy(
                    quickCopyMode = nextEnabled,
                    quickCopyLines = smart?.quickCopyLines ?: open.quickCopyLines,
                    quickCopyFields = smart?.quickCopyFields ?: open.quickCopyFields,
                    loginCombo = smart?.loginCombo ?: open.loginCombo,
                    loginRelay = smart?.loginRelay ?: open.loginRelay,
                    activeRelayStepIndex = 0,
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
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.shoulderSurfingMode) {
            cancelSecretRevealTimers()
            _uiState.update { cur ->
                cur.copy(
                    openNote = cur.openNote?.copy(revealedSecretKeys = emptySet()),
                    toastMessage = "Turn off Shoulder-Surfing Mode to reveal secrets (use Copy instead).",
                )
            }
            return
        }
        val captureState = screenProtection.state.value
        if (captureState.isScreenCaptured) {
            cancelSecretRevealTimers()
            _uiState.update { cur ->
                val openCur = cur.openNote
                cur.copy(
                    openNote = openCur?.copy(revealedSecretKeys = emptySet()),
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
                val diffResult = if (isRichText && open.viewMode == NoteViewMode.RICH_TEXT) {
                    val currentHtml = HtmlCodec.serializeBlocksToHtml(open.blocks)
                    withContext(Dispatchers.Default) {
                        LineDiff.computeHtmlDiff(oldHtml = body, newHtml = currentHtml)
                    }
                } else {
                    null
                }

                _uiState.update { cur ->
                    cur.copy(
                        revisionsState = cur.revisionsState?.copy(
                            isLoading = false,
                            preview = RevisionPreviewState(
                                revision = rev,
                                html = body,
                                blocks = blocks,
                                isRichText = isRichText,
                                diffAgainstCurrent = diffResult,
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
        val smart = buildRichTextSmartSnapshot(restoredBlocks, serialized)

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
                    quickCopyLines = smart.quickCopyLines,
                    quickCopyFields = smart.quickCopyFields,
                    loginCombo = smart.loginCombo,
                    loginRelay = smart.loginRelay,
                    inlineTags = smart.inlineTags,
                    wikiLinks = smart.wikiLinks,
                    headings = smart.headings,
                    wifiBlock = smart.wifiBlock,
                    invalidLuhnCards = smart.invalidLuhnCards,
                    embeddedPdfs = smart.embeddedPdfs,
                    pairedIdImages = smart.pairedIdImages,
                    rotatablePasswords = smart.rotatablePasswords,
                    checklistProgress = smart.checklistProgress,
                    recoverableDraft = null,
                ),
                toastMessage = "Revision loaded into editor — tap Save to commit",
            )
        }
        if (!open.isSensitive && isDirty) {
            scheduleEditDraftSave(open.id, open.name, serialized, savedContentHash)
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
                        runCatching { localVault.readCachedEntryCipher(entry.localKey, activeAccountKey) }.getOrNull()
                    } else {
                        null
                    }
                } else {
                    val localKey = entry.localKey
                    val cached = if (_uiState.value.trustedDevice && entry.cached && !localKey.isNullOrBlank()) {
                        runCatching { localVault.readCachedEntryCipher(localKey, activeAccountKey) }.getOrNull()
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
            NoteViewMode.PDF,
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

    fun exportImageDataUrl(dataUrl: String, baseName: String = "image"): ExportedNote? {
        onUserActivity()
        val exported = MediaCaptureHelper.buildImageExport(dataUri = dataUrl, baseName = baseName)
        if (exported == null) {
            _uiState.update {
                it.copy(toastMessage = "Could not export image (unsupported or invalid image data).")
            }
            return null
        }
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
        if (_uiState.value.guestLockNoteId != null) return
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
                val preVersion = settingsMutationVersion.get()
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
                        settingsWriteMutex.withLock {
                            if (settingsMutationVersion.get() == preVersion && filePasswordChars != null) {
                                applySettingsToSession(latest)
                                _uiState.update { it.copy(settings = latest) }
                            }
                        }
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
        requireMasterWithBiometrics: Boolean = _uiState.value.localSecurityPrefs.requireMasterWithBiometrics,
        blockOnRootTamper: Boolean,
        offlineCacheScope: String? = null,
        offlineSelectedIds: List<String>? = null,
        stripGalleryExif: Boolean? = null,
        trashDays: Int? = null,
        shoulderSurfingDefault: Boolean? = null,
        maxFailedAttempts: Int? = null,
        requireOverrideOnNewDevice: Boolean? = null,
        offlineEditOutbox: Boolean? = null,
        autofillSavePromptEnabled: Boolean? = null,
        unlockMode: VaultUnlockMode? = null,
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
            val currentLocalPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val resolvedUnlockMode = when {
                unlockMode != null -> unlockMode
                requireMasterWithBiometrics == currentLocalPrefs.requireMasterWithBiometrics -> currentLocalPrefs.unlockMode
                requireMasterWithBiometrics -> VaultUnlockMode.MASTER_AND_BIOMETRICS
                else -> if (_uiState.value.biometricEnrolled) {
                    VaultUnlockMode.BIOMETRICS
                } else {
                    VaultUnlockMode.MASTER_PASSWORD_ONLY
                }
            }
            val newLocalPrefs = LocalSecurityPrefs(
                requireMasterWithBiometrics = resolvedUnlockMode == VaultUnlockMode.MASTER_AND_BIOMETRICS,
                blockOnRootTamper = blockOnRootTamper,
                autofillSavePromptEnabled = autofillSavePromptEnabled
                    ?: currentLocalPrefs.autofillSavePromptEnabled,
                blockScreenshots = currentLocalPrefs.blockScreenshots,
                unlockMode = resolvedUnlockMode,
            )
            runCatching { localVault.saveLocalSecurityPrefs(newLocalPrefs) }
            autofillBridge.setCachedSavePromptEnabled(newLocalPrefs.autofillSavePromptEnabled)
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
                val merged = persistMergedSettingsToDriveAndCache { remote ->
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

                    val nextMaxFailed = maxFailedAttempts?.let { LockoutManager.resolveMaxFailedAttempts(it) }
                        ?: remote.maxFailedAttempts

                    remote.copy(
                        session_timeout_seconds = timeoutSeconds,
                        app_theme = normalizedTheme,
                        offline_cache_ttl_days = nextTtl,
                        offline_max_file_mb = nextMaxMb,
                        note_font_size = nextFont,
                        sensitive_relock_seconds = nextRelock,
                        background_lock_seconds = nextBgLock,
                        blur_on_window_blur = nextBlur,
                        offlineCacheScope = offlineCacheScope?.let { SettingsJson.normalizeOfflineCacheScope(it) }
                            ?: remote.offlineCacheScope,
                        offlineSelectedIds = offlineSelectedIds ?: remote.offlineSelectedIds,
                        stripGalleryExif = stripGalleryExif ?: remote.stripGalleryExif,
                        trashDays = trashDays?.coerceIn(0, 365) ?: remote.trashDays,
                        shoulderSurfingDefault = shoulderSurfingDefault ?: remote.shoulderSurfingDefault,
                        maxFailedAttempts = nextMaxFailed,
                        requireOverrideOnNewDevice = requireOverrideOnNewDevice ?: remote.requireOverrideOnNewDevice,
                        offlineEditOutbox = offlineEditOutbox ?: remote.offlineEditOutbox,
                    )
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        screen = VaultScreen.MAIN,
                        shoulderSurfingMode = shoulderSurfingDefault ?: it.shoulderSurfingMode,
                        lockout = it.lockout.copy(
                            requireOverrideOnNewDevice = merged.requireOverrideOnNewDevice,
                        ),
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
                            accountKey = activeAccountKey,
                        )
                    }
                }

                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        lastSyncAt = if (it.trustedDevice) clock() else it.lastSyncAt,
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
                val localMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                val localBrowserId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
                val (nextSettings, settingsCipher) = readMergeWriteSettingsOnDrive { remote ->
                    DeviceConsolePolicy.revokeAllOtherDevices(
                        settings = remote,
                        keepDeviceId = localMeta?.deviceId,
                        actorBrowserDeviceId = localBrowserId,
                        keepCurrentTrusted = keepCurrentDevice,
                        nowMs = clock(),
                    ).settings ?: remote.copy(device_epoch = (remote.device_epoch ?: 0) + 1)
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
                            accountKey = activeAccountKey,
                        )
                    }
                    _uiState.update { it.copy(lastSyncAt = clock()) }
                } else if (!keepCurrentDevice) {
                    runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
                    cachedBiometricIvB64 = null
                    val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                    _uiState.update {
                        it.copy(
                            trustedAccounts = accounts,
                            trustedDevice = false,
                            hasTrustedDeviceMeta = accounts.isNotEmpty(),
                            trustedAccountEmail = accounts.firstOrNull()?.accountEmail,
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
                refreshDeviceConsoleState()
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
            startPeriodicBackgroundSync()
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

            runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
            cachedBiometricIvB64 = null
            val wipedPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
                .withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
            runCatching { localVault.saveLocalSecurityPrefs(wipedPrefs) }
            _uiState.update {
                it.copy(
                    busyMessage = null,
                    localSecurityPrefs = wipedPrefs,
                    biometricEnrolled = false,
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
                val localMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                val wasOffline = _uiState.value.mode == VaultMode.OFFLINE
                val wasOnUnlockScreen = _uiState.value.screen == VaultScreen.UNLOCK
                if (!wasOffline && localMeta?.deviceId != null && vaultFolders != null && filePasswordChars != null) {
                    runCatching {
                        val (nextSettings, _) = readMergeWriteSettingsOnDrive { remote ->
                            DeviceConsolePolicy.removeOwnDeviceRecord(remote, localMeta.deviceId)
                        }
                        _uiState.update { it.copy(settings = nextSettings) }
                    }
                }
                localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false)
                cachedBiometricIvB64 = null
                val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                val updatedPrefs = if (accounts.isEmpty()) {
                    biometricKeyDeleter()
                    val reset = runCatching { localVault.getLocalSecurityPrefs() }
                        .getOrDefault(_uiState.value.localSecurityPrefs)
                        .withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
                    runCatching { localVault.saveLocalSecurityPrefs(reset) }
                    reset
                } else {
                    _uiState.value.localSecurityPrefs
                }
                val isOnlineUnlock = !wasOffline && wasOnUnlockScreen
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        localSecurityPrefs = updatedPrefs,
                        trustedAccounts = accounts,
                        trustedDevice = false,
                        hasTrustedDeviceMeta = accounts.isNotEmpty(),
                        trustedAccountEmail = accounts.firstOrNull()?.accountEmail,
                        defaultTrustDeviceChecked = if (isOnlineUnlock) false else cur.defaultTrustDeviceChecked,
                        biometricEnrolled = false,
                        hygiene = cur.hygiene.copy(biometricEnrolled = false),
                        lastSyncAt = null,
                        pendingOutboxCount = 0,
                        outboxConflicts = emptyList(),
                        inlineError = if (isOnlineUnlock) null else cur.inlineError,
                        loginNotice = if (isOnlineUnlock) {
                            "This device's offline vault and biometric unlock were cleared. Unlock with your Master Password."
                        } else {
                            cur.loginNotice
                        },
                    )
                }
                if (wasOffline) {
                    logout(forceLogin = true, notice = "This device's offline vault has been cleared.")
                } else if (!wasOnUnlockScreen) {
                    _uiState.update { it.copy(toastMessage = "Device forgotten") }
                    refreshDeviceConsoleState()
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
        stopPeriodicBackgroundSync()
        val state = _uiState.value
        val hasTrusted = state.trustedDevice || state.hasTrustedDeviceMeta
        logout(forceLogin = !hasTrusted, notice = null)
    }

    fun logout(
        forceLogin: Boolean = false,
        notice: String? = null,
        overrideScreen: VaultScreen? = null,
        openAccountPicker: Boolean = false,
    ) {
        stopPeriodicBackgroundSync()
        ramSearchJob?.cancel()
        ramSearchJob = null
        characterGridJob?.cancel()
        characterGridJob = null
        draftSaveJob?.cancel()
        draftSaveJob = null
        auditScanJob?.cancel()
        auditScanJob = null
        expiryScanJob?.cancel()
        expiryScanJob = null
        backlinksJob?.cancel()
        backlinksJob = null
        lockoutCooldownJob?.cancel()
        lockoutCooldownJob = null
        batchLoginJob?.cancel()
        batchLoginJob = null
        waveATelemetryJob?.cancel()
        waveATelemetryJob = null
        authenticatorHubJob?.cancel()
        authenticatorHubJob = null
        storageAnalyzerJob?.cancel()
        storageAnalyzerJob = null
        emergencyBinderJob?.cancel()
        emergencyBinderJob = null
        ocrJob?.cancel()
        ocrJob = null
        passkeysJob?.cancel()
        passkeysJob = null
        emergencyBinderHtmlCache = emptyMap()
        storageAnalyzerHtmlCache = emptyMap()
        silentReconnectRetryJob?.cancel()
        silentReconnectRetryJob = null
        connectedPillHideJob?.cancel()
        connectedPillHideJob = null
        activeRemoteConflictEntry = null
        openNoteLoadedModifiedTime = null
        lastPersistedSettings = null
        settingsMutationVersion.incrementAndGet()
        autofillHydrateJob?.cancel()
        autofillHydrateJob = null
        autofillSaveMatchJob?.cancel()
        autofillSaveMatchJob = null
        _uiState.update {
            it.copy(
                connectionPill = ConnectionPillState(),
                remoteEditConflictNotice = null,
            )
        }
        cancelSecretRevealTimers()
        clearEditorHistory()
        clearPendingUnlockContexts()
        activeLoginMapper = null
        activeLockoutScopeOverride = null
        editorCursorBlockIndex = -1
        editorCursorCharOffset = 0
        wipeCharArray(pendingBackupFilePassword)
        pendingBackupFilePassword = null

        // Immediately invalidate volatile Emergency Escape Hatch, Autofill & Passkey RAM sessions on lock/logout.
        escapeHatchSession.invalidate()
        autofillBridge.clearSession(clearPendingSave = forceLogin)
        passkeySessionBridge.clearSession()
        if (forceLogin) {
            queuedIncomingShare?.wipeSensitiveBytes()
            queuedIncomingShare = null
            queuedShortcutAction = null
            queuedShortcutNoteId = null
        }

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
            withContext(Dispatchers.IO) { sweepEphemeralFiles() }
            runCatching { localVault.clearEditDrafts(activeAccountKey) }
            val trustedAccounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
            val meta = if (!forceLogin && overrideScreen == null) {
                runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                    ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                    ?: trustedAccounts.firstOrNull()?.let { acct ->
                        activeAccountKey = localVault.setActiveAccountKey(acct.accountKey)
                        runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                            ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                    }
            } else {
                null
            }

            val persistedLocalPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val bioAvailable = biometricAvailabilityChecker()
            if (meta != null) {
                val bioEnrolled = hasValidBiometricEnrollment(meta)
                cachedBiometricIvB64 = if (bioEnrolled) meta.biometricIv else null
                val localLockout = loadLocalLockoutRecord(activeAccountKey)
                cachedLockoutRecord = localLockout
                val lockoutUi = buildLockoutUiState(
                    record = localLockout,
                    isOnline = false,
                    hasOverride = cachedOverrideVerifier != null,
                    hasDuress = !meta.duressCipher.isNullOrBlank(),
                    requireOverrideOnNewDevice = false,
                )
                if (LockoutManager.getRemainingCooldownMs(localLockout, clock()) > 0L) {
                    startLockoutCooldownTicker(localLockout, isOnline = false)
                }
                _uiState.update { cur ->
                    VaultUiState(
                        screen = VaultScreen.UNLOCK,
                        mode = VaultMode.OFFLINE,
                        isOnline = cur.isOnline,
                        isInitializing = false,
                        loginNotice = notice,
                        alertDialog = cur.alertDialog,
                        activeAccountKey = activeAccountKey,
                        trustedAccounts = trustedAccounts,
                        userEmail = meta.accountEmail,
                        username = meta.username,
                        fullName = meta.fullName,
                        localSecurityPrefs = persistedLocalPrefs,
                        trustedDevice = true,
                        hasTrustedDeviceMeta = true,
                        trustedAccountEmail = meta.accountEmail,
                        defaultTrustDeviceChecked = true,
                        biometricAvailable = bioAvailable,
                        biometricEnrolled = bioEnrolled,
                        lastSyncAt = meta.lastSyncAt,
                        isPrivacyCurtainVisible = currentCurtainVisible,
                        screenProtection = currentScreenProtection,
                        integrityReport = cur.integrityReport,
                        threatAssessment = cur.threatAssessment,
                        integrityBannerDismissed = cur.integrityBannerDismissed,
                        lockout = lockoutUi,
                    )
                }
            } else {
                val stillTrusted = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                    ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                    ?: trustedAccounts.firstOrNull()?.let { acct ->
                        runCatching { localVault.getTrustedDeviceMeta(acct.accountKey) }.getOrNull()
                            ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                    }
                val bioEnrolled = hasValidBiometricEnrollment(stillTrusted)
                cachedBiometricIvB64 = if (bioEnrolled) stillTrusted?.biometricIv else null
                val localLockout = loadLocalLockoutRecord(activeAccountKey)
                cachedLockoutRecord = localLockout
                val lockoutUi = buildLockoutUiState(
                    record = localLockout,
                    isOnline = true,
                    hasOverride = cachedOverrideVerifier != null,
                    hasDuress = !stillTrusted?.duressCipher.isNullOrBlank(),
                    requireOverrideOnNewDevice = false,
                )
                _uiState.update { cur ->
                    VaultUiState(
                        screen = overrideScreen ?: VaultScreen.LOGIN,
                        mode = VaultMode.ONLINE,
                        isOnline = cur.isOnline,
                        isInitializing = false,
                        loginNotice = notice,
                        alertDialog = cur.alertDialog,
                        activeAccountKey = activeAccountKey,
                        trustedAccounts = trustedAccounts,
                        localSecurityPrefs = persistedLocalPrefs,
                        hasTrustedDeviceMeta = stillTrusted != null,
                        trustedAccountEmail = stillTrusted?.accountEmail,
                        biometricAvailable = bioAvailable,
                        biometricEnrolled = bioEnrolled,
                        isPrivacyCurtainVisible = currentCurtainVisible,
                        screenProtection = currentScreenProtection,
                        integrityReport = cur.integrityReport,
                        threatAssessment = cur.threatAssessment,
                        integrityBannerDismissed = if (overrideScreen == VaultScreen.ROOT_BLOCKED) false else cur.integrityBannerDismissed,
                        lockout = lockoutUi,
                        pendingAccountPicker = openAccountPicker,
                    )
                }
            }
        }
    }

    private fun relockSensitiveNote() {
        val open = _uiState.value.openNote ?: return
        if (!open.isSensitive) return

        closeCharacterGrid()
        cancelSecretRevealTimers()
        clearEditorHistory()
        activeRemoteConflictEntry = null
        openNoteLoadedModifiedTime = null
        setCurrentNotePassword(null)
        sessionSecurity.setSensitiveNoteOpen(false)
        savedContentHtml = null
        savedContentHash = null

        _uiState.update {
            it.copy(
                openNote = null,
                revisionsState = null,
                characterGrid = null,
                ocrDialogState = OcrDialogState(),
                remoteEditConflictNotice = null,
                smartFilterCategoriesByNoteId = it.smartFilterCategoriesByNoteId - open.id,
                authenticatorHubState = it.authenticatorHubState.copy(
                    entries = it.authenticatorHubState.entries.filterNot { e -> e.isFromSensitive },
                ),
                toastMessage = "Sensitive note re-locked due to inactivity.",
            )
        }
    }

    // ---- Vault Hygiene Stats & Beyond-Bitwarden Security Controls -----------

    fun setBlockScreenshots(enabled: Boolean) {
        onUserActivity()
        screenProtection.setBlockScreenshots(enabled)
        val updatedProtection = screenProtection.state.value
        val optimisticPrefs = _uiState.value.localSecurityPrefs.copy(blockScreenshots = enabled)
        val toast = when {
            updatedProtection.isScreenCaptured ->
                "Screen capture active — FLAG_SECURE and Privacy Curtain stay enforced."
            enabled ->
                "Screenshot blocking enabled (FLAG_SECURE ON)."
            else ->
                "Screenshots temporarily allowed for feedback (recording & cast shields remain active)."
        }
        _uiState.update { cur ->
            cur.copy(
                localSecurityPrefs = optimisticPrefs,
                screenProtection = updatedProtection,
                toastMessage = toast,
            )
        }
        viewModelScope.launch {
            val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(optimisticPrefs)
            val persisted = currentPrefs.copy(blockScreenshots = enabled)
            runCatching { localVault.saveLocalSecurityPrefs(persisted) }
            _uiState.update { cur ->
                cur.copy(
                    localSecurityPrefs = persisted,
                    screenProtection = screenProtection.state.value,
                )
            }
        }
    }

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
            val cachedStats = runCatching { localVault.getCachedVaultStats(activeAccountKey) }.getOrNull()
            val keystoreDesc = withContext(Dispatchers.Default) {
                runCatching { keystore.hardwareBackingDescription() }.getOrDefault("Software Keystore")
            }

            // Perform potentially slow Drive network call BEFORE reading local security prefs so
            // concurrent toggles (e.g. setHardBlockRootAndUsb / setUnlockMode) are never overwritten
            // by a stale pre-network snapshot!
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

            val localPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            autofillBridge.setCachedSavePromptEnabled(localPrefs.autofillSavePromptEnabled)
            val assessment = evaluateDeviceIntegrity(localPrefs.blockOnRootTamper)
            val report = assessment.toLegacyIntegrityReport()
            val bioAvailable = biometricAvailabilityChecker()
            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            val bioEnrolled = hasValidBiometricEnrollment(meta)
            cachedBiometricIvB64 = if (bioEnrolled) meta?.biometricIv else null

            if (assessment.hardBlockFindings.isNotEmpty()) {
                _uiState.update { cur ->
                    cur.copy(
                        localSecurityPrefs = localPrefs,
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
        val shoulder = _uiState.value.shoulderSurfingMode
        val effectiveLabel = if (shoulder) "Copied" else label
        val copied = clipboard.copySecret(text = text, label = effectiveLabel, seconds = seconds)
        if (copied && shoulder) {
            _uiState.update { it.copy(toastMessage = "Copied") }
        }
        return copied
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

    fun showToast(message: String) {
        if (message.isNotBlank()) {
            _uiState.update { it.copy(toastMessage = message) }
        }
    }

    fun clearInlineError() {
        _uiState.update { it.copy(inlineError = null) }
    }

    // ---- Wave 2: Smart UX, Relay, Character Grid, Shoulder-Surfing ----------

    fun copyLoginRelayStep(stepIndex: Int): Boolean {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return false
        val steps = open.loginRelay.steps
        if (stepIndex !in steps.indices) return false
        val step = steps[stepIndex]
        val secretText = when (step.role) {
            RelayRole.TOTP -> step.totpSpec?.let { runCatching { SmartNoteParser.computeTotpCode(it) }.getOrNull() }
                ?: step.value
            else -> step.value
        }
        if (secretText.isBlank()) return false

        val label = when (step.role) {
            RelayRole.USERNAME -> "Username"
            RelayRole.PASSWORD -> "Password"
            RelayRole.TOTP -> "2FA code"
        }
        val shoulder = state.shoulderSurfingMode
        val copied = clipboard.copySecret(
            text = secretText,
            label = if (shoulder) "Copied" else label,
            seconds = 30,
        )
        if (copied) {
            val nextIdx = (stepIndex + 1).coerceAtMost(steps.size)
            val nextStep = steps.getOrNull(nextIdx)
            val nextPrompt = if (shoulder) {
                "Copied"
            } else if (nextStep != null) {
                val nextRoleName = when (nextStep.role) {
                    RelayRole.USERNAME -> "Username"
                    RelayRole.PASSWORD -> "Password"
                    RelayRole.TOTP -> "2FA code"
                }
                "$label copied — next: Copy $nextRoleName"
            } else {
                "$label copied (login relay complete)"
            }
            _uiState.update { cur ->
                cur.copy(
                    openNote = cur.openNote?.copy(activeRelayStepIndex = nextIdx),
                    toastMessage = nextPrompt,
                )
            }
        }
        return copied
    }

    fun copyQuickCopySlot(slot1Based: Int): Boolean {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return false
        val idx = slot1Based - 1
        val field = open.quickCopyFields.getOrNull(idx) ?: return false
        val valueToCopy = if (field.totpSpec != null) {
            runCatching { SmartNoteParser.computeTotpCode(field.totpSpec) }.getOrDefault(field.value)
        } else {
            field.value
        }
        if (valueToCopy.isBlank()) return false
        val shoulder = state.shoulderSurfingMode
        val label = field.label.ifBlank { "Slot $slot1Based" }
        val copied = clipboard.copySecret(
            text = valueToCopy,
            label = if (shoulder) "Copied" else label,
            seconds = 30,
        )
        if (copied) {
            _uiState.update { it.copy(toastMessage = if (shoulder) "Copied" else "$label copied") }
        }
        return copied
    }

    fun copyPrimarySecret(): Boolean {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return false
        val preferred = open.quickCopyFields.firstOrNull {
            !it.isPreviousPassword && it.fieldType == SmartFieldType.PASSWORD
        } ?: open.quickCopyFields.firstOrNull {
            it.fieldType in setOf(
                SmartFieldType.MASKED_SECRET,
                SmartFieldType.API_KEY,
                SmartFieldType.TOTP,
                SmartFieldType.CARD_NUMBER,
            )
        } ?: open.quickCopyFields.firstOrNull()
            ?: return false

        val valueToCopy = if (preferred.totpSpec != null) {
            runCatching { SmartNoteParser.computeTotpCode(preferred.totpSpec) }.getOrDefault(preferred.value)
        } else {
            preferred.value
        }
        if (valueToCopy.isBlank()) return false
        val shoulder = state.shoulderSurfingMode
        val label = preferred.label.ifBlank { "Secret" }
        val copied = clipboard.copySecret(
            text = valueToCopy,
            label = if (shoulder) "Copied" else label,
            seconds = 30,
        )
        if (copied) {
            _uiState.update { it.copy(toastMessage = if (shoulder) "Copied" else "$label copied") }
        }
        return copied
    }

    fun openCharacterGrid(label: String, secret: String) {
        onUserActivity()
        val captureState = screenProtection.state.value
        if (sessionSecurity.isPrivacyCurtainVisible.value || captureState.isScreenCaptured) {
            closeCharacterGrid()
            _uiState.update {
                it.copy(
                    toastMessage = "Character grid blocked: ${captureState.captureReason ?: "Privacy protection active"}.",
                )
            }
            return
        }
        val cells = SmartNoteParser.buildCharacterGrid(secret)
        if (cells.isEmpty()) return

        characterGridJob?.cancel()
        characterGridJob = null
        val totalSeconds = characterGridTimeoutSeconds.coerceIn(1, 60)
        val gatedByShoulderSurfing = _uiState.value.shoulderSurfingMode
        _uiState.update {
            it.copy(
                characterGrid = CharacterGridState(
                    label = label.ifBlank { "Secret" },
                    cells = cells,
                    remainingSeconds = totalSeconds,
                    countdownStarted = !gatedByShoulderSurfing,
                ),
            )
        }
        if (!gatedByShoulderSurfing) {
            startCharacterGridCountdown(totalSeconds)
        }
    }

    fun confirmCharacterGridPeek() {
        onUserActivity()
        val captureState = screenProtection.state.value
        if (sessionSecurity.isPrivacyCurtainVisible.value || captureState.isScreenCaptured) {
            closeCharacterGrid()
            return
        }
        val existing = _uiState.value.characterGrid ?: return
        if (existing.countdownStarted && characterGridJob?.isActive == true) return
        val totalSeconds = characterGridTimeoutSeconds.coerceIn(1, 60)
        _uiState.update { cur ->
            val grid = cur.characterGrid ?: return@update cur
            cur.copy(
                characterGrid = grid.copy(
                    remainingSeconds = totalSeconds,
                    countdownStarted = true,
                ),
            )
        }
        startCharacterGridCountdown(totalSeconds)
    }

    private fun startCharacterGridCountdown(totalSeconds: Int) {
        characterGridJob?.cancel()
        characterGridJob = viewModelScope.launch {
            var remaining = totalSeconds
            while (remaining > 0) {
                delay(1_000L)
                remaining--
                if (remaining <= 0) {
                    _uiState.update { it.copy(characterGrid = null) }
                    characterGridJob = null
                    return@launch
                }
                _uiState.update { cur ->
                    val grid = cur.characterGrid ?: return@update cur
                    cur.copy(characterGrid = grid.copy(remainingSeconds = remaining))
                }
            }
        }
    }

    fun closeCharacterGrid() {
        characterGridJob?.cancel()
        characterGridJob = null
        _uiState.update { if (it.characterGrid != null) it.copy(characterGrid = null) else it }
    }

    fun toggleShoulderSurfingMode() {
        setShoulderSurfingMode(!_uiState.value.shoulderSurfingMode)
    }

    fun setShoulderSurfingMode(enabled: Boolean) {
        onUserActivity()
        if (enabled) {
            cancelSecretRevealTimers()
        }
        _uiState.update { cur ->
            cur.copy(
                shoulderSurfingMode = enabled,
                openNote = if (enabled) cur.openNote?.copy(revealedSecretKeys = emptySet()) else cur.openNote,
                toastMessage = if (enabled) {
                    "Shoulder-Surfing Mode ON — values redacted until tapped"
                } else {
                    "Shoulder-Surfing Mode OFF"
                },
            )
        }
    }

    // ---- Wave 2: Crash-Recovery Encrypted Edit Drafts (#23) -----------------

    fun recoverPendingDraft() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        val draft = open.recoverableDraft ?: return
        if (open.isSensitive) {
            discardPendingDraft()
            return
        }
        if (!state.canEditInCurrentMode) {
            _uiState.update { it.copy(toastMessage = "Connect online to edit and save recovered drafts.") }
            return
        }
        val restoredBlocks = HtmlCodec.parseHtmlToBlocks(draft.contentHtml)
        pushUndoSnapshot(open.blocks)
        val serialized = HtmlCodec.serializeBlocksToHtml(restoredBlocks)
        val newHash = crypto.sha256Hex(serialized)
        val dirty = savedContentHash == null || newHash != savedContentHash
        val smart = buildRichTextSmartSnapshot(restoredBlocks, serialized)

        _uiState.update { cur ->
            val curOpen = cur.openNote ?: return@update cur
            cur.copy(
                openNote = curOpen.copy(
                    editMode = true,
                    quickCopyMode = false,
                    blocks = restoredBlocks,
                    isDirty = dirty,
                    canUndo = undoStack.isNotEmpty(),
                    canRedo = redoStack.isNotEmpty(),
                    quickCopyLines = smart.quickCopyLines,
                    quickCopyFields = smart.quickCopyFields,
                    loginCombo = smart.loginCombo,
                    loginRelay = smart.loginRelay,
                    inlineTags = smart.inlineTags,
                    wikiLinks = smart.wikiLinks,
                    headings = smart.headings,
                    wifiBlock = smart.wifiBlock,
                    invalidLuhnCards = smart.invalidLuhnCards,
                    embeddedPdfs = smart.embeddedPdfs,
                    pairedIdImages = smart.pairedIdImages,
                    rotatablePasswords = smart.rotatablePasswords,
                    checklistProgress = smart.checklistProgress,
                    recoverableDraft = null,
                ),
                toastMessage = "Recovered unsaved draft — tap Save to commit",
            )
        }
    }

    fun discardPendingDraft() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        draftSaveJob?.cancel()
        draftSaveJob = null
        val noteId = open.id
        val acctKeySnapshot = activeAccountKey
        _uiState.update { cur ->
            cur.copy(openNote = cur.openNote?.copy(recoverableDraft = null))
        }
        viewModelScope.launch {
            runCatching { localVault.deleteEditDraft(noteId, acctKeySnapshot) }
        }
    }

    // ---- Wave 2: Wiki-Links & Backlinks (#18) -------------------------------

    fun jumpToWikiLink(targetName: String) {
        onUserActivity()
        val state = _uiState.value
        val refs = state.entries.map { NoteTitleRef(id = it.id, name = it.name) }
        val resolved = SmartNoteParser.resolveWikiTarget(targetName, refs)
        if (resolved == null) {
            _uiState.update { it.copy(toastMessage = "Note \"$targetName\" not found") }
            return
        }
        val entry = state.entries.firstOrNull { it.id == resolved.id } ?: return
        selectNote(entry)
    }

    fun loadBacklinksForCurrentNote() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        val targetId = open.id
        val targetName = open.name
        backlinksJob?.cancel()
        _uiState.update {
            it.copy(backlinksState = BacklinksState(noteId = targetId, isLoading = true))
        }
        backlinksJob = viewModelScope.launch {
            val scanned = decryptAllNormalNotesForScan(skipNoteId = targetId)
            val bodyRefs = scanned.notes.map { n ->
                NoteBodyRef(id = n.entry.id, name = n.entry.name, text = n.plainText)
            }
            val found = withContext(Dispatchers.Default) {
                SmartNoteParser.findBacklinks(targetName, bodyRefs)
            }
            _uiState.update { cur ->
                if (cur.openNote?.id == targetId) {
                    cur.copy(
                        backlinksState = BacklinksState(
                            noteId = targetId,
                            isLoading = false,
                            items = found,
                        ),
                    )
                } else {
                    cur
                }
            }
        }
    }

    // ---- Wave 2: Duplicate Note, Split Selection & Split Section (#26) ------

    fun duplicateCurrentNote() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Duplicating a note requires an online connection.") }
            return
        }
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        val copyName = SmartNoteParser.buildDuplicateNoteName(
            baseName = open.name,
            existingNames = state.entries.map { it.name },
        )
        val rawBody = when (open.viewMode) {
            NoteViewMode.RICH_TEXT -> HtmlCodec.serializeBlocksToHtml(open.blocks)
            NoteViewMode.IMAGE,
            NoteViewMode.AUDIO,
            NoteViewMode.PDF,
            NoteViewMode.UNDISPLAYABLE,
            -> open.mediaDataUrl ?: return
            else -> return
        }
        val notePwdSnapshot = if (open.isSensitive) currentNotePasswordChars?.copyOf() else null
        if (open.isSensitive && notePwdSnapshot == null) {
            _uiState.update { it.copy(toastMessage = "Unlock this sensitive note first to duplicate it.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Duplicating note...") }
            try {
                val sealed = if (open.isSensitive && notePwdSnapshot != null) {
                    withContext(Dispatchers.Default) {
                        SensitiveNote.wrapSensitive(crypto.encryptVerified(rawBody, notePwdSnapshot))
                    }
                } else {
                    rawBody
                }
                val outerCipher = withContext(Dispatchers.Default) {
                    crypto.encryptData(sealed, fp)
                }
                val meta = if (open.viewMode == NoteViewMode.RICH_TEXT) {
                    NoteExport.newNoteMeta(sensitive = open.isSensitive)
                } else {
                    NoteExport.uploadNoteMeta(
                        fileType = open.meta["FileType"] ?: open.mediaMimeType ?: "file",
                        sensitive = open.isSensitive,
                    )
                }
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val created = driveApi.createTextFile(
                    name = copyName,
                    content = outerCipher,
                    parentId = folders.entries,
                    appProperties = meta,
                )
                val baseEntry = created.copy(
                    name = copyName,
                    appProperties = meta,
                    size = cipherBytes,
                    cached = true,
                )
                val entry = writeThroughUpsert(baseEntry, outerCipher)

                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries + entry,
                        toastMessage = "Duplicated as \"$copyName\"",
                    )
                }
                applyLoadedNoteToState(
                    entry = entry,
                    decryptedContent = rawBody,
                    isSensitive = open.isSensitive,
                    notePassword = notePwdSnapshot?.copyOf(),
                    approxBytes = cipherBytes,
                    openInEditMode = open.viewMode == NoteViewMode.RICH_TEXT,
                )
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not duplicate this note."),
                    )
                }
            } finally {
                wipeCharArray(notePwdSnapshot)
            }
        }
    }

    fun splitSelectionIntoNewNote(
        sourceText: String,
        selectionStart: Int,
        selectionEnd: Int,
        embeds: List<EmbeddedMediaItem> = emptyList(),
        customTitle: String? = null,
    ) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE || open.viewMode != NoteViewMode.RICH_TEXT) return
        val splitResult = SmartNoteParser.splitNoteSelection(
            sourceText = sourceText,
            selectionStart = selectionStart,
            selectionEnd = selectionEnd,
            sourceTitle = open.name,
            existingNames = state.entries.map { it.name },
            embeds = embeds,
        )
        if (splitResult == null) {
            _uiState.update { it.copy(toastMessage = "Select text first to split into a new note.") }
            return
        }
        val finalTitle = customTitle?.trim()?.takeIf { it.isNotEmpty() } ?: splitResult.suggestedTitle
        commitSplitNoteResult(
            splitTitle = finalTitle,
            extractedHtml = splitResult.extractedHtml,
            remainingSourceHtml = splitResult.sourceHtml,
        )
    }

    fun splitSelectionHtmlIntoNewNote(
        extractedHtml: String,
        remainingSourceHtml: String,
        newTitle: String,
    ) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE || open.viewMode != NoteViewMode.RICH_TEXT) return
        val sanitizedExtracted = HtmlCodec.sanitizeHtml(extractedHtml)
        if (HtmlCodec.extractPlainText(sanitizedExtracted).isBlank()) {
            _uiState.update { it.copy(toastMessage = "Select text first to split into a new note.") }
            return
        }
        val sanitizedRemaining = HtmlCodec.sanitizeHtml(remainingSourceHtml)
        commitSplitNoteResult(
            splitTitle = newTitle,
            extractedHtml = sanitizedExtracted,
            remainingSourceHtml = sanitizedRemaining,
        )
    }

    fun splitSectionIntoNewNote(headingIndex: Int, customTitle: String? = null) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE || open.viewMode != NoteViewMode.RICH_TEXT) return
        val currentHtml = HtmlCodec.serializeBlocksToHtml(open.blocks)
        val splitResult = SmartNoteParser.splitNoteBySection(
            sourceHtml = currentHtml,
            headingIndex = headingIndex,
            sourceTitle = open.name,
            existingNames = state.entries.map { it.name },
        )
        if (splitResult == null) {
            _uiState.update { it.copy(toastMessage = "Could not split that section.") }
            return
        }
        val finalTitle = customTitle?.trim()?.takeIf { it.isNotEmpty() } ?: splitResult.suggestedTitle
        commitSplitNoteResult(
            splitTitle = finalTitle,
            extractedHtml = splitResult.extractedHtml,
            remainingSourceHtml = splitResult.sourceHtml,
        )
    }

    private fun commitSplitNoteResult(
        splitTitle: String,
        extractedHtml: String,
        remainingSourceHtml: String,
    ) {
        val state = _uiState.value
        val open = state.openNote ?: return
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        val cleanedTitle = stripExtension(splitTitle.trim())
        if (cleanedTitle.isEmpty()) {
            _uiState.update { it.copy(toastMessage = "Please enter a valid title for the split note.") }
            return
        }
        if (state.entries.any { it.name.equals(cleanedTitle, ignoreCase = true) }) {
            _uiState.update {
                it.copy(alertDialog = AlertDialogState("Error", "A note named \"$cleanedTitle\" already exists."))
            }
            return
        }
        val notePwdSnapshot = if (open.isSensitive) currentNotePasswordChars?.copyOf() else null
        if (open.isSensitive && notePwdSnapshot == null) {
            _uiState.update { it.copy(toastMessage = "Sensitive note password unavailable.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Creating split note...") }
            try {
                val sealed = if (open.isSensitive && notePwdSnapshot != null) {
                    withContext(Dispatchers.Default) {
                        SensitiveNote.wrapSensitive(crypto.encryptVerified(extractedHtml, notePwdSnapshot))
                    }
                } else {
                    extractedHtml
                }
                val outerCipher = withContext(Dispatchers.Default) {
                    crypto.encryptData(sealed, fp)
                }
                val meta = NoteExport.newNoteMeta(sensitive = open.isSensitive)
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val created = driveApi.createTextFile(
                    name = cleanedTitle,
                    content = outerCipher,
                    parentId = folders.entries,
                    appProperties = meta,
                )
                val baseNewEntry = created.copy(
                    name = cleanedTitle,
                    appProperties = meta,
                    size = cipherBytes,
                    cached = true,
                )
                val newEntry = writeThroughUpsert(baseNewEntry, outerCipher)

                val remainingBlocks = HtmlCodec.parseHtmlToBlocks(remainingSourceHtml)
                if (!open.editMode) {
                    _uiState.update { cur ->
                        cur.copy(openNote = cur.openNote?.copy(editMode = true, quickCopyMode = false))
                    }
                }
                pushUndoSnapshot(open.blocks)
                applyBlocksMutation(remainingBlocks)

                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries + newEntry,
                        toastMessage = "Split into \"$cleanedTitle\" — save current note to finalize trim",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not split note."),
                    )
                }
            } finally {
                wipeCharArray(notePwdSnapshot)
            }
        }
    }

    // ---- Wave 2: Rotate Password (#30 + v17 multi-login target) -------------

    fun rotatePasswordInCurrentNote(
        newPassword: String,
        targetOccurrence: Int? = null,
        autoSave: Boolean = true,
    ) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (open.viewMode != NoteViewMode.RICH_TEXT) return
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Rotating passwords requires an online connection.") }
            return
        }
        val currentHtml = HtmlCodec.serializeBlocksToHtml(open.blocks)
        val rotation = SmartNoteParser.rotatePasswordInHtml(
            html = currentHtml,
            newPassword = newPassword,
            targetOccurrence = targetOccurrence,
        )
        if (!rotation.updated) {
            val msg = when (rotation.reason) {
                "empty_new_password" -> "New password cannot be empty."
                "no_password_line" -> "No password field was detected in this note."
                else -> "Could not rotate password in this note."
            }
            _uiState.update { it.copy(toastMessage = msg) }
            return
        }

        val updatedBlocks = HtmlCodec.parseHtmlToBlocks(rotation.html)
        val wasInEditMode = open.editMode
        if (!wasInEditMode) {
            _uiState.update { cur ->
                cur.copy(openNote = cur.openNote?.copy(editMode = true, quickCopyMode = false))
            }
        }
        pushUndoSnapshot(open.blocks)
        applyBlocksMutation(updatedBlocks)
        clipboard.copySecret(text = newPassword, label = "New password", seconds = 30)

        if (autoSave) {
            viewModelScope.launch {
                val saved = saveCurrentNoteInternal()
                if (saved && !wasInEditMode) {
                    exitEditModeClean()
                }
                if (saved) {
                    val archiveHint = if (rotation.archivedOld) " (previous archived)" else ""
                    _uiState.update {
                        it.copy(toastMessage = "Password rotated & copied$archiveHint")
                    }
                }
            }
        } else {
            _uiState.update { it.copy(toastMessage = "Password updated & copied — tap Save to commit") }
        }
    }

    // ---- Wave 2: Sort & Bulk Actions (#27) ----------------------------------

    fun setSortMode(mode: NoteSortMode, persistOnline: Boolean = true) {
        onUserActivity()
        _uiState.update { it.copy(sortMode = mode) }
        val webOrder = modeToWebSortOrder(mode)
        if (persistOnline && webOrder != null && _uiState.value.mode == VaultMode.ONLINE &&
            _uiState.value.settings.noteSortOrder != webOrder
        ) {
            viewModelScope.launch {
                runCatching {
                    persistMergedSettingsToDriveAndCache { remote ->
                        remote.copy(noteSortOrder = webOrder)
                    }
                }
            }
        }
    }

    fun toggleBulkMode() {
        onUserActivity()
        _uiState.update { cur ->
            val nextEnabled = !cur.bulkMode.enabled
            cur.copy(
                bulkMode = BulkModeState(
                    enabled = nextEnabled,
                    selectedIds = emptySet(),
                ),
            )
        }
    }

    fun exitBulkMode() {
        _uiState.update { it.copy(bulkMode = BulkModeState()) }
    }

    fun toggleBulkSelection(noteId: String) {
        onUserActivity()
        _uiState.update { cur ->
            val selected = cur.bulkMode.selectedIds
            val next = if (noteId in selected) selected - noteId else selected + noteId
            cur.copy(bulkMode = cur.bulkMode.copy(enabled = true, selectedIds = next))
        }
    }

    fun selectAllBulk() {
        onUserActivity()
        _uiState.update { cur ->
            val ids = cur.filteredEntries.map { it.id }.toSet()
            cur.copy(bulkMode = cur.bulkMode.copy(enabled = true, selectedIds = ids))
        }
    }

    fun clearBulkSelection() {
        _uiState.update { cur -> cur.copy(bulkMode = cur.bulkMode.copy(selectedIds = emptySet())) }
    }

    fun bulkPinSelected(pin: Boolean) {
        onUserActivity()
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) return
        val selected = state.bulkMode.selectedIds
        if (selected.isEmpty()) return

        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    val current = remote.pinned_ids.orEmpty()
                    val updated = if (pin) {
                        (current + selected).distinct()
                    } else {
                        current.filterNot { it in selected }
                    }
                    remote.copy(pinned_ids = updated.takeIf { it.isNotEmpty() })
                }
                _uiState.update {
                    it.copy(
                        bulkMode = BulkModeState(),
                        toastMessage = if (pin) "Pinned ${selected.size} notes" else "Unpinned ${selected.size} notes",
                    )
                }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not update pins.") }
            }
        }
    }

    fun bulkAddTagToSelected(tag: String) {
        onUserActivity()
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) return
        val selected = state.bulkMode.selectedIds
        val cleaned = tag.trim()
        if (selected.isEmpty() || cleaned.isEmpty()) return

        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    val nextMap = remote.note_tags.orEmpty().toMutableMap()
                    for (id in selected) {
                        val existing = nextMap[id].orEmpty()
                        if (existing.none { it.equals(cleaned, ignoreCase = true) }) {
                            nextMap[id] = existing + cleaned
                        }
                    }
                    remote.copy(note_tags = nextMap.takeIf { it.isNotEmpty() })
                }
                _uiState.update {
                    it.copy(
                        bulkMode = BulkModeState(),
                        toastMessage = "Tagged ${selected.size} notes with #$cleaned",
                    )
                }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not apply tag.") }
            }
        }
    }

    fun bulkMoveSelectedToTrash() {
        onUserActivity()
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) return
        val selected = state.bulkMode.selectedIds
        val folders = vaultFolders ?: return
        if (selected.isEmpty()) return

        viewModelScope.launch {
            val useTrash = state.settings.trashDays > 0
            _uiState.update {
                it.copy(busyMessage = if (useTrash) "Moving ${selected.size} notes to Trash..." else "Deleting ${selected.size} notes...")
            }
            try {
                val trashFolderId = if (useTrash) driveApi.ensureTrashFolder(folders.manager) else null
                val movedIds = HashSet<String>()
                val movedMeta = LinkedHashMap<String, TrashedNoteMeta>()
                val fp = filePasswordChars
                val entriesById = state.entries.associateBy { it.id }

                for (id in selected) {
                    val entry = entriesById[id] ?: continue
                    val ok = runCatching {
                        if (useTrash && trashFolderId != null) {
                            driveApi.moveFile(
                                fileId = id,
                                addParentId = trashFolderId,
                                removeParentId = folders.entries,
                            )
                        } else {
                            driveApi.deleteFile(id)
                        }
                    }.isSuccess
                    if (ok) {
                        movedIds.add(id)
                        if (useTrash) {
                            movedMeta[id] = TrashedNoteMeta(
                                name = entry.name,
                                deletedAt = Instant.now().toString(),
                                sensitive = entry.appProperties["Sensitive"] == "yes",
                            )
                        }
                        if (_uiState.value.trustedDevice && fp != null) {
                            runCatching { localVault.cacheDeletedNote(fp, id, activeAccountKey) }
                        }
                        runCatching { localVault.deleteEditDraft(id, activeAccountKey) }
                    }
                }

                if (_uiState.value.openNote?.id in movedIds) {
                    clearOpenNoteState()
                }
                if (movedIds.isNotEmpty()) {
                    runCatching {
                        persistMergedSettingsToDriveAndCache { remote ->
                            remote.copy(
                                pinned_ids = remote.pinned_ids?.filterNot { it in movedIds }?.takeIf { it.isNotEmpty() },
                                note_tags = remote.note_tags?.filterKeys { it !in movedIds }?.takeIf { it.isNotEmpty() },
                                offlineSelectedIds = remote.offlineSelectedIds.filterNot { it in movedIds },
                                scratchpadNoteId = remote.scratchpadNoteId?.takeUnless { it in movedIds },
                                trashedNotes = if (useTrash) {
                                    remote.trashedNotes + movedMeta
                                } else {
                                    remote.trashedNotes - movedIds
                                },
                                noteExpiries = if (useTrash) remote.noteExpiries else remote.noteExpiries - movedIds,
                            )
                        }
                    }
                }

                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        bulkMode = BulkModeState(),
                        entries = cur.entries.filterNot { it.id in movedIds },
                        recentNoteIds = cur.recentNoteIds.filterNot { it in movedIds },
                        toastMessage = if (useTrash) {
                            "Moved ${movedIds.size} notes to Trash"
                        } else {
                            "Deleted ${movedIds.size} notes"
                        },
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not finish bulk delete."),
                    )
                }
            }
        }
    }

    // ---- Wave 2: 30-Day Encrypted Trash (#17) -------------------------------

    fun openTrashDialog() {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Trash management requires an online connection.") }
            return
        }
        _uiState.update {
            it.copy(trashState = TrashDialogState(isOpen = true, isLoading = true))
        }
        refreshTrashList()
    }

    fun closeTrashDialog() {
        _uiState.update { it.copy(trashState = TrashDialogState(isOpen = false)) }
    }

    fun refreshTrashList() {
        val folders = vaultFolders ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(trashState = it.trashState.copy(isLoading = true, error = null)) }
            try {
                val trashFolderId = driveApi.findTrashFolder(folders.manager)
                val driveTrashFiles = if (trashFolderId != null) {
                    driveApi.listTrash(trashFolderId)
                } else {
                    emptyList()
                }
                val settings = _uiState.value.settings
                val retentionDays = settings.trashDays.coerceAtLeast(1)
                val now = Instant.now()
                val items = driveTrashFiles.map { file ->
                    val meta = settings.trashedNotes[file.id]
                    val deletedAtStr = meta?.deletedAt?.takeIf { it.isNotBlank() }
                        ?: file.modifiedTime
                        ?: now.toString()
                    val ageDays = runCatching {
                        ChronoUnit.DAYS.between(Instant.parse(deletedAtStr), now).toInt().coerceAtLeast(0)
                    }.getOrDefault(0)
                    TrashedVaultItem(
                        id = file.id,
                        name = meta?.name?.takeIf { it.isNotBlank() } ?: file.name,
                        deletedAt = deletedAtStr,
                        sensitive = meta?.sensitive ?: (file.appProperties["Sensitive"] == "yes"),
                        daysRemaining = (retentionDays - ageDays).coerceAtLeast(0),
                    )
                }.sortedByDescending { it.deletedAt }

                _uiState.update {
                    it.copy(
                        trashState = it.trashState.copy(
                            isLoading = false,
                            items = items,
                            error = null,
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        trashState = it.trashState.copy(
                            isLoading = false,
                            error = "Could not load Trash folder.",
                        ),
                    )
                }
            }
        }
    }

    fun restoreTrashedNote(noteId: String) {
        onUserActivity()
        val folders = vaultFolders ?: return
        if (_uiState.value.mode == VaultMode.OFFLINE) return

        viewModelScope.launch {
            _uiState.update { it.copy(trashState = it.trashState.copy(isLoading = true, error = null)) }
            try {
                val trashFolderId = driveApi.findTrashFolder(folders.manager)
                    ?: throw IllegalStateException("Trash folder not found.")
                val trashItem = _uiState.value.trashState.items.firstOrNull { it.id == noteId }
                val existingNames = _uiState.value.entries.map { it.name }
                val targetName = trashItem?.name ?: "Restored Note"
                val collision = existingNames.any { it.equals(targetName, ignoreCase = true) }

                driveApi.moveFile(
                    fileId = noteId,
                    addParentId = folders.entries,
                    removeParentId = trashFolderId,
                )
                if (collision) {
                    val safeName = SmartNoteParser.buildDuplicateNoteName(targetName, existingNames)
                    runCatching { driveApi.renameFile(noteId, safeName) }
                }
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(trashedNotes = remote.trashedNotes - noteId)
                }
                val refreshedEntries = driveApi.listChildrenForSync(folders.entries)
                _uiState.update { cur ->
                    cur.copy(
                        entries = refreshedEntries,
                        trashState = cur.trashState.copy(
                            isLoading = false,
                            items = cur.trashState.items.filterNot { it.id == noteId },
                        ),
                        toastMessage = "Restored \"${trashItem?.name ?: "note"}\"",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        trashState = it.trashState.copy(
                            isLoading = false,
                            error = "Could not restore note from Trash.",
                        ),
                    )
                }
            }
        }
    }

    fun permanentlyDeleteTrashedNote(noteId: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return

        viewModelScope.launch {
            _uiState.update { it.copy(trashState = it.trashState.copy(isLoading = true, error = null)) }
            try {
                try {
                    driveApi.deleteFile(noteId)
                } catch (e: Exception) {
                    if (e !is DriveApiException || e.statusCode != 404) throw e
                }
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(
                        trashedNotes = remote.trashedNotes - noteId,
                        noteExpiries = remote.noteExpiries - noteId,
                    )
                }
                _uiState.update { cur ->
                    cur.copy(
                        trashState = cur.trashState.copy(
                            isLoading = false,
                            items = cur.trashState.items.filterNot { it.id == noteId },
                        ),
                        toastMessage = "Permanently deleted",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        trashState = it.trashState.copy(
                            isLoading = false,
                            error = "Could not permanently delete note.",
                        ),
                    )
                }
            }
        }
    }

    fun emptyTrash() {
        onUserActivity()
        val folders = vaultFolders ?: return
        if (_uiState.value.mode == VaultMode.OFFLINE) return

        viewModelScope.launch {
            _uiState.update { it.copy(trashState = it.trashState.copy(isLoading = true, error = null)) }
            try {
                val trashFolderId = driveApi.findTrashFolder(folders.manager)
                val files = if (trashFolderId != null) driveApi.listTrash(trashFolderId) else emptyList()
                val purgedIds = HashSet<String>()
                for (f in files) {
                    runCatching { driveApi.deleteFile(f.id) }
                    purgedIds.add(f.id)
                }
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(
                        trashedNotes = emptyMap(),
                        noteExpiries = remote.noteExpiries - purgedIds,
                    )
                }
                _uiState.update { cur ->
                    cur.copy(
                        trashState = cur.trashState.copy(
                            isLoading = false,
                            items = emptyList(),
                        ),
                        toastMessage = "Trash emptied",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        trashState = it.trashState.copy(
                            isLoading = false,
                            error = "Could not empty Trash.",
                        ),
                    )
                }
            }
        }
    }

    suspend fun autoPurgeExpiredTrash(now: Instant = Instant.now()): Int {
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) return 0
        val trashed = state.settings.trashedNotes
        val retentionDays = state.settings.trashDays
        if (trashed.isEmpty() || retentionDays <= 0) return 0

        val expiredIds = trashed.entries.mapNotNull { (noteId, meta) ->
            val deletedAt = runCatching { Instant.parse(meta.deletedAt) }.getOrNull() ?: return@mapNotNull null
            val ageDays = ChronoUnit.DAYS.between(deletedAt, now)
            if (ageDays >= retentionDays.toLong()) noteId else null
        }
        if (expiredIds.isEmpty()) return 0

        val purged = HashSet<String>()
        for (id in expiredIds) {
            val ok = try {
                driveApi.deleteFile(id)
                true
            } catch (e: Exception) {
                e is DriveApiException && e.statusCode == 404
            }
            if (ok) purged.add(id)
        }
        if (purged.isNotEmpty()) {
            runCatching {
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(
                        trashedNotes = remote.trashedNotes - purged,
                        noteExpiries = remote.noteExpiries - purged,
                    )
                }
            }
        }
        return purged.size
    }

    // ---- Wave 2: Expiry Radar & Zero-Secret .ics (#4) -----------------------

    fun openExpiryRadar() {
        onUserActivity()
        expiryScanJob?.cancel()
        expiryScanJob = viewModelScope.launch {
            _uiState.update {
                it.copy(expiryRadarState = ExpiryRadarDialogState(isOpen = true, isLoading = true))
            }
            try {
                val scanned = decryptAllNormalNotesForScan()
                val textMap = scanned.notes.associate { it.entry.id to it.plainText }
                val report = withContext(Dispatchers.Default) {
                    ExpiryRadar.collectVaultExpiries(
                        entries = _uiState.value.entries,
                        settings = _uiState.value.settings,
                        decryptedTexts = textMap,
                    )
                }
                _uiState.update { cur ->
                    cur.copy(
                        expiryRadarState = cur.expiryRadarState.copy(
                            isLoading = false,
                            report = report,
                            error = null,
                        ),
                    )
                }
                syncZeroSecretExpiryScheduleIfEnabled(report.items)
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        expiryRadarState = cur.expiryRadarState.copy(
                            isLoading = false,
                            error = "Could not scan notes for expiries.",
                        ),
                    )
                }
            }
        }
    }

    fun closeExpiryRadar() {
        expiryScanJob?.cancel()
        expiryScanJob = null
        _uiState.update { it.copy(expiryRadarState = ExpiryRadarDialogState(isOpen = false)) }
    }

    fun setNoteExpiry(noteId: String, dateInput: String, label: String = "Expiry") {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val iso = ExpiryRadar.normalizeDateToken(dateInput)
        if (iso == null) {
            _uiState.update { it.copy(toastMessage = "Enter a valid expiry date (YYYY-MM-DD).") }
            return
        }
        val cleanLabel = label.trim().ifEmpty { "Expiry" }
        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    val existing = remote.noteExpiries[noteId]?.allEntries().orEmpty()
                    val filtered = existing.filterNot {
                        it.date == iso && it.label.equals(cleanLabel, ignoreCase = true)
                    }
                    val updatedList = filtered + NoteExpiryEntry(date = iso, label = cleanLabel)
                    val first = updatedList.first()
                    val updatedMeta = NoteExpiryMeta(
                        date = first.date,
                        label = first.label,
                        entries = updatedList,
                    )
                    remote.copy(noteExpiries = remote.noteExpiries + (noteId to updatedMeta))
                }
                _uiState.update { it.copy(toastMessage = "Saved expiry $iso") }
                syncZeroSecretExpiryScheduleIfEnabled()
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not save expiry date.") }
            }
        }
    }

    fun removeNoteExpiry(noteId: String, isoDate: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    val remaining = remote.noteExpiries[noteId]?.allEntries().orEmpty()
                        .filterNot { it.date == isoDate }
                    val nextMap = if (remaining.isEmpty()) {
                        remote.noteExpiries - noteId
                    } else {
                        val first = remaining.first()
                        remote.noteExpiries + (
                            noteId to NoteExpiryMeta(
                                date = first.date,
                                label = first.label,
                                entries = remaining,
                            )
                            )
                    }
                    remote.copy(noteExpiries = nextMap)
                }
                _uiState.update { it.copy(toastMessage = "Removed expiry $isoDate") }
                syncZeroSecretExpiryScheduleIfEnabled()
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not remove expiry date.") }
            }
        }
    }

    fun exportExpiryIcs(title: String, isoDate: String, alarmDaysBefore: Int = 7): String? {
        onUserActivity()
        return try {
            val ics = ExpiryRadar.buildSafeCalendarIcs(
                title = title,
                isoDate = isoDate,
                alarmDaysBefore = alarmDaysBefore,
            )
            _uiState.update {
                it.copy(
                    pendingShareFileEvent = PendingShareFileEvent(
                        fileName = "enotesmgr-expiry-$isoDate.ics",
                        mimeType = "text/calendar",
                        content = ics,
                        subject = title,
                    ),
                )
            }
            ics
        } catch (_: Exception) {
            _uiState.update { it.copy(toastMessage = "Invalid expiry date for calendar export.") }
            null
        }
    }

    // ---- Wave 2: Security Audit, HIBP Breach Check & Duplicate Merge (#13/#33)

    fun openSecurityAudit() {
        onUserActivity()
        auditScanJob?.cancel()
        auditScanJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    securityAuditState = SecurityAuditDialogState(
                        isOpen = true,
                        isScanningLocal = true,
                    ),
                )
            }
            try {
                val scanned = decryptAllNormalNotesForScan()
                val auditInputs = scanned.notes.map { n ->
                    AuditNoteInput(id = n.entry.id, name = n.entry.name, text = n.plainText)
                }
                val dupInputs = scanned.notes.map { n ->
                    DuplicateNoteInput(
                        id = n.entry.id,
                        name = n.entry.name,
                        html = n.bodyHtml,
                        isSensitive = false,
                        isUnlocked = true,
                        isBinary = false,
                    )
                } + _uiState.value.entries
                    .filter { it.appProperties["Sensitive"] == "yes" }
                    .map { e ->
                        DuplicateNoteInput(
                            id = e.id,
                            name = e.name,
                            html = "",
                            isSensitive = true,
                            isUnlocked = false,
                            isBinary = false,
                        )
                    }

                val (localReport, dupReport) = withContext(Dispatchers.Default) {
                    BreachAudit.runLocalPasswordAudit(auditInputs) to
                        DuplicateAudit.findDuplicateLoginClusters(dupInputs)
                }

                _uiState.update { cur ->
                    cur.copy(
                        securityAuditState = cur.securityAuditState.copy(
                            isScanningLocal = false,
                            localReport = localReport,
                            duplicateReport = dupReport,
                            skippedSensitiveCount = scanned.skippedSensitive,
                            error = null,
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        securityAuditState = cur.securityAuditState.copy(
                            isScanningLocal = false,
                            error = "Could not complete security scan.",
                        ),
                    )
                }
            }
        }
    }

    fun closeSecurityAudit() {
        auditScanJob?.cancel()
        auditScanJob = null
        _uiState.update { it.copy(securityAuditState = SecurityAuditDialogState(isOpen = false)) }
    }

    fun runHibpBreachCheck() {
        onUserActivity()
        val localReport = _uiState.value.securityAuditState.localReport ?: return
        if (localReport.candidates.isEmpty()) {
            _uiState.update { it.copy(toastMessage = "No passwords detected to check.") }
            return
        }
        auditScanJob?.cancel()
        auditScanJob = viewModelScope.launch {
            _uiState.update { cur ->
                cur.copy(
                    securityAuditState = cur.securityAuditState.copy(
                        isCheckingHibp = true,
                        hibpProgress = null,
                        error = null,
                    ),
                )
            }
            try {
                val report = withContext(Dispatchers.IO) {
                    BreachAudit.runHibpBreachCheck(
                        candidates = localReport.candidates,
                        fetcher = hibpFetcher,
                        onProgress = { progress ->
                            _uiState.update { cur ->
                                cur.copy(
                                    securityAuditState = cur.securityAuditState.copy(
                                        hibpProgress = progress,
                                    ),
                                )
                            }
                        },
                    )
                }
                _uiState.update { cur ->
                    cur.copy(
                        securityAuditState = cur.securityAuditState.copy(
                            isCheckingHibp = false,
                            hibpReport = report,
                            hibpProgress = null,
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        securityAuditState = cur.securityAuditState.copy(
                            isCheckingHibp = false,
                            hibpProgress = null,
                            error = "Could not reach Have I Been Pwned API. Check your internet connection.",
                        ),
                    )
                }
            }
        }
    }

    fun previewDuplicateMerge(cluster: DuplicateCluster, primaryId: String? = null) {
        onUserActivity()
        val preview = DuplicateAudit.buildSafeMergePreview(cluster.items, primaryId)
        _uiState.update { cur ->
            cur.copy(securityAuditState = cur.securityAuditState.copy(mergePreview = preview))
        }
    }

    fun clearDuplicateMergePreview() {
        _uiState.update { cur ->
            cur.copy(securityAuditState = cur.securityAuditState.copy(mergePreview = null))
        }
    }

    fun applyDuplicateSafeMerge(
        preview: SafeMergePreview,
        moveSecondariesToTrash: Boolean = true,
    ) {
        onUserActivity()
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Applying a merge requires an online connection.") }
            return
        }
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return
        val primaryId = preview.sourceIds.firstOrNull() ?: return
        val secondaryIds = preview.sourceIds.drop(1)

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Applying safe merge...") }
            try {
                val primaryEntry = state.entries.firstOrNull { it.id == primaryId }
                    ?: throw IllegalStateException("Primary note not found")
                val outerCipher = withContext(Dispatchers.Default) {
                    crypto.encryptData(preview.mergedHtml, fp)
                }
                val updatedMeta = NoteExport.updateNoteMeta(primaryEntry.appProperties)
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                driveApi.updateTextFile(
                    fileId = primaryId,
                    content = outerCipher,
                    appProperties = updatedMeta,
                )
                val baseUpdatedPrimary = primaryEntry.copy(
                    appProperties = updatedMeta,
                    size = cipherBytes,
                    cached = true,
                )
                val updatedPrimary = writeThroughUpsert(baseUpdatedPrimary, outerCipher)

                val trashedMeta = LinkedHashMap<String, TrashedNoteMeta>()
                val removedSecondaries = HashSet<String>()
                if (moveSecondariesToTrash && secondaryIds.isNotEmpty()) {
                    val useTrash = state.settings.trashDays > 0
                    val trashFolderId = if (useTrash) driveApi.ensureTrashFolder(folders.manager) else null
                    val entriesById = state.entries.associateBy { it.id }
                    for (secId in secondaryIds) {
                        val secEntry = entriesById[secId] ?: continue
                        runCatching {
                            if (useTrash && trashFolderId != null) {
                                driveApi.moveFile(secId, trashFolderId, folders.entries)
                                trashedMeta[secId] = TrashedNoteMeta(
                                    name = secEntry.name,
                                    deletedAt = Instant.now().toString(),
                                    sensitive = secEntry.appProperties["Sensitive"] == "yes",
                                )
                            } else {
                                driveApi.deleteFile(secId)
                            }
                            removedSecondaries.add(secId)
                            if (_uiState.value.trustedDevice) {
                                runCatching { localVault.cacheDeletedNote(fp, secId, activeAccountKey) }
                            }
                            runCatching { localVault.deleteEditDraft(secId, activeAccountKey) }
                        }
                    }
                    if (removedSecondaries.isNotEmpty()) {
                        runCatching {
                            persistMergedSettingsToDriveAndCache { remote ->
                                remote.copy(
                                    pinned_ids = remote.pinned_ids?.filterNot { it in removedSecondaries }?.takeIf { it.isNotEmpty() },
                                    note_tags = remote.note_tags?.filterKeys { it !in removedSecondaries }?.takeIf { it.isNotEmpty() },
                                    offlineSelectedIds = remote.offlineSelectedIds.filterNot { it in removedSecondaries },
                                    trashedNotes = remote.trashedNotes + trashedMeta,
                                )
                            }
                        }
                    }
                }

                if (_uiState.value.openNote?.id in removedSecondaries) {
                    clearOpenNoteState()
                }

                _uiState.update { cur ->
                    val nextEntries = cur.entries
                        .filterNot { it.id in removedSecondaries }
                        .map { if (it.id == primaryId) updatedPrimary else it }
                    cur.copy(
                        busyMessage = null,
                        entries = nextEntries,
                        securityAuditState = cur.securityAuditState.copy(mergePreview = null),
                        toastMessage = "Merged into \"${preview.mergedTitle}\"",
                    )
                }

                if (_uiState.value.openNote?.id == primaryId) {
                    loadNoteInternal(updatedPrimary)
                }
                openSecurityAudit()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Merge failed", "Could not apply safe merge."),
                    )
                }
            }
        }
    }

    // ---- Wave 2: Dead Drop (.html) & Emergency Recovery Sheet Print (#9/#16)

    fun createAndShareDeadDrop(
        title: String,
        content: String,
        passphrase: String,
        expiresInHours: Int? = null,
    ) {
        onUserActivity()
        val check = DeadDropBuilder.validatePassphrase(passphrase)
        if (!check.ok) {
            _uiState.update { it.copy(toastMessage = check.reason) }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Encrypting Dead Drop...") }
            try {
                val expiresAtIso = expiresInHours?.takeIf { it > 0 }?.let { hrs ->
                    Instant.now().plus(hrs.toLong(), ChronoUnit.HOURS).toString()
                }
                val deadDrop = withContext(Dispatchers.Default) {
                    DeadDropBuilder.createWebCryptoDeadDrop(
                        title = title,
                        noteHtmlOrText = content,
                        passphrase = passphrase,
                        expiresAtIso = expiresAtIso,
                    )
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        pendingShareFileEvent = PendingShareFileEvent(
                            fileName = deadDrop.filename,
                            mimeType = "text/html",
                            content = deadDrop.html,
                            subject = "Encrypted Dead Drop: ${title.ifBlank { "Note" }}",
                        ),
                        toastMessage = "Dead Drop encrypted — ready to share",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Dead Drop failed", e.message ?: "Could not encrypt Dead Drop."),
                    )
                }
            }
        }
    }

    fun consumePendingShareFileEvent() {
        _uiState.update { it.copy(pendingShareFileEvent = null) }
    }

    fun requestPrintEmergencyRecoverySheet(
        masterHint: String = "",
        recoveryCodes: List<String> = emptyList(),
    ) {
        onUserActivity()
        val state = _uiState.value
        _uiState.update {
            it.copy(
                pendingPrintEvent = EmergencyRecoveryPrintEvent(
                    accountEmail = state.userEmail,
                    displayName = state.fullName.ifBlank { state.username },
                    masterHint = masterHint.trim(),
                    recoveryCodes = recoveryCodes,
                    generatedDateIso = LocalDate.now().toString(),
                ),
            )
        }
    }

    fun consumePendingPrintEvent() {
        _uiState.update { it.copy(pendingPrintEvent = null) }
    }

    // ---- Wave 2: Custom Templates (#34) -------------------------------------

    fun saveCurrentNoteAsCustomTemplate(
        name: String,
        stripSecrets: Boolean = true,
    ) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (state.mode == VaultMode.OFFLINE || open.viewMode != NoteViewMode.RICH_TEXT) return

        val html = HtmlCodec.serializeBlocksToHtml(open.blocks)
        val result = NoteTemplates.createCustomTemplateFromNote(
            name = name,
            noteHtml = html,
            existingTemplates = state.settings.customTemplates,
            stripDetectedSecrets = stripSecrets,
        )
        when (val validation = result.validation) {
            is TemplateValidationResult.Invalid -> {
                _uiState.update { it.copy(toastMessage = validation.error) }
            }
            is TemplateValidationResult.Valid -> {
                viewModelScope.launch {
                    try {
                        persistMergedSettingsToDriveAndCache { remote ->
                            val merged = NoteTemplates.normalizeCustomTemplates(
                                remote.customTemplates + validation.template,
                            )
                            remote.copy(customTemplates = merged)
                        }
                        val strippedNote = if (result.strippedSecrets) " (detected secrets stripped)" else ""
                        _uiState.update {
                            it.copy(toastMessage = "Saved template \"${validation.template.name}\"$strippedNote")
                        }
                    } catch (_: Exception) {
                        _uiState.update { it.copy(toastMessage = "Could not save custom template.") }
                    }
                }
            }
        }
    }

    fun deleteCustomTemplate(templateId: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(customTemplates = remote.customTemplates.filterNot { it.id == templateId })
                }
                _uiState.update { it.copy(toastMessage = "Custom template deleted") }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not delete custom template.") }
            }
        }
    }

    // ---- Wave 2: Quick Scratchpad (#32) -------------------------------------

    fun setScratchpadNote(noteId: String?) {
        onUserActivity()
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) return
        val cleanId = noteId?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanId != null) {
            val matchingEntry = state.entries.firstOrNull { it.id == cleanId }
            val isSensitiveTarget = matchingEntry?.appProperties?.get("Sensitive") == "yes" ||
                (state.openNote?.id == cleanId && state.openNote.isSensitive)
            if (isSensitiveTarget) {
                _uiState.update { it.copy(toastMessage = "Sensitive notes cannot be set as Quick Scratchpad.") }
                return
            }
        }
        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(scratchpadNoteId = cleanId)
                }
                _uiState.update {
                    it.copy(
                        toastMessage = if (cleanId != null) {
                            "Set as Quick Scratchpad"
                        } else {
                            "Cleared Quick Scratchpad designation"
                        },
                    )
                }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not update Scratchpad setting.") }
            }
        }
    }

    fun isCurrentNoteActiveScratchpad(): Boolean {
        val state = _uiState.value
        val open = state.openNote ?: return false
        val entry = state.entries.firstOrNull { it.id == open.id }
            ?: DriveFileEntry(id = open.id, name = open.name, appProperties = open.meta)
        return NoteSensitivityPolicy.isDesignatedOrActiveScratchpad(
            entry = entry,
            settings = state.settings,
            allEntries = state.entries,
        )
    }

    // ---- Sensitive Note Lifecycle: Convert to/from Sensitive & Change Password ----

    fun convertCurrentNoteToSensitive(
        newPassword: String,
        confirmPassword: String,
        onResult: (String?) -> Unit = {},
    ) {
        executeNoteSensitivityTransition(
            action = NoteSensitivityAction.CONVERT_TO_SENSITIVE,
            currentPassword = "",
            newPassword = newPassword,
            confirmPassword = confirmPassword,
            onResult = onResult,
        )
    }

    fun changeCurrentNotePassword(
        currentPassword: String,
        newPassword: String,
        confirmPassword: String,
        onResult: (String?) -> Unit = {},
    ) {
        executeNoteSensitivityTransition(
            action = NoteSensitivityAction.CHANGE_PASSWORD,
            currentPassword = currentPassword,
            newPassword = newPassword,
            confirmPassword = confirmPassword,
            onResult = onResult,
        )
    }

    fun convertCurrentNoteToNormal(
        currentPassword: String,
        onResult: (String?) -> Unit = {},
    ) {
        executeNoteSensitivityTransition(
            action = NoteSensitivityAction.CONVERT_TO_NORMAL,
            currentPassword = currentPassword,
            newPassword = "",
            confirmPassword = "",
            onResult = onResult,
        )
    }

    private fun executeNoteSensitivityTransition(
        action: NoteSensitivityAction,
        currentPassword: String,
        newPassword: String,
        confirmPassword: String,
        onResult: (String?) -> Unit,
    ) {
        onUserActivity()
        val state = _uiState.value
        val folders = vaultFolders
        if (state.mode != VaultMode.ONLINE || folders == null) {
            onResult("Connect & Sync Google to change sensitive protection.")
            return
        }
        val fpSnapshot = filePasswordChars?.copyOf()
        if (fpSnapshot == null) {
            onResult("Vault is locked.")
            return
        }
        val open = state.openNote
        if (open == null ||
            open.viewMode == NoteViewMode.OFFLINE_NOT_CACHED ||
            open.viewMode == NoteViewMode.EMPTY
        ) {
            wipeCharArray(fpSnapshot)
            onResult("Open a note first to change sensitive protection.")
            return
        }
        if (action == NoteSensitivityAction.CONVERT_TO_SENSITIVE && open.isSensitive) {
            wipeCharArray(fpSnapshot)
            onResult("This note is already a Sensitive Note.")
            return
        }
        if (action != NoteSensitivityAction.CONVERT_TO_SENSITIVE && !open.isSensitive) {
            wipeCharArray(fpSnapshot)
            onResult("This note is not a Sensitive Note.")
            return
        }
        val inputError = NoteSensitivityPolicy.validateTransitionInputs(
            action = action,
            currentPassword = currentPassword,
            newPassword = newPassword,
            confirmPassword = confirmPassword,
        )
        if (inputError != null) {
            wipeCharArray(fpSnapshot)
            onResult(inputError)
            return
        }

        val currentPwdChars = if (action != NoteSensitivityAction.CONVERT_TO_SENSITIVE) {
            currentPassword.toCharArray()
        } else {
            null
        }
        val newPwdChars = if (action != NoteSensitivityAction.CONVERT_TO_NORMAL) {
            newPassword.toCharArray()
        } else {
            null
        }

        viewModelScope.launch {
            val targetSensitive = action != NoteSensitivityAction.CONVERT_TO_NORMAL
            val oldId = open.id
            val existingEntry = _uiState.value.entries.firstOrNull { it.id == oldId }
            val existingMeta = buildMap {
                existingEntry?.appProperties?.let { putAll(it) }
                putAll(open.meta)
            }
            val hasExplicitFileType = !existingMeta["FileType"].isNullOrBlank()
            val busyLabel = when (action) {
                NoteSensitivityAction.CONVERT_TO_SENSITIVE -> "Converting to Sensitive Note..."
                NoteSensitivityAction.CHANGE_PASSWORD -> "Updating note password..."
                NoteSensitivityAction.CONVERT_TO_NORMAL -> "Converting to Normal Note..."
            }
            _uiState.update { it.copy(busyMessage = busyLabel) }

            try {
                // Cryptographically verify current note password against Google Drive ciphertext
                val verifiedDriveInnerPlain: String? = if (action != NoteSensitivityAction.CONVERT_TO_SENSITIVE) {
                    val driveCipher = driveApi.downloadText(oldId)
                    val verified = withContext(Dispatchers.Default) {
                        val storedOuter = crypto.decryptData(driveCipher, fpSnapshot)
                        val innerCipher = SensitiveNote.unwrapSensitiveOrNull(storedOuter)
                            ?: return@withContext null to false
                        val decryptedInner = runCatching {
                            crypto.decryptData(innerCipher, currentPwdChars!!)
                        }.getOrNull()
                        decryptedInner to true
                    }
                    if (!verified.second) {
                        _uiState.update { it.copy(busyMessage = null) }
                        onResult("Could not verify sensitive note format on Google Drive.")
                        return@launch
                    }
                    if (verified.first == null) {
                        _uiState.update { it.copy(busyMessage = null) }
                        onResult("Current note password is incorrect.")
                        return@launch
                    }
                    verified.first
                } else {
                    null
                }

                // Resolve authoritative plaintext body (including unsaved rich-text edits)
                val rawBody: String = when (open.viewMode) {
                    NoteViewMode.RICH_TEXT -> HtmlCodec.serializeBlocksToHtml(open.blocks)
                    else -> {
                        val rawMedia = if (action != NoteSensitivityAction.CONVERT_TO_SENSITIVE) {
                            verifiedDriveInnerPlain.orEmpty()
                        } else {
                            open.mediaDataUrl ?: run {
                                val driveCipher = driveApi.downloadText(oldId)
                                withContext(Dispatchers.Default) {
                                    crypto.decryptData(driveCipher, fpSnapshot)
                                }
                            }
                        }
                        if (hasExplicitFileType) rawMedia else HtmlCodec.parseLegacyNote(rawMedia).second
                    }
                }

                val isMedia = open.isMediaNote || isMediaMeta(existingMeta, rawBody)
                val fallbackFileType = when {
                    !existingMeta["FileType"].isNullOrBlank() -> existingMeta["FileType"]!!
                    open.viewMode == NoteViewMode.IMAGE -> "image"
                    open.viewMode == NoteViewMode.AUDIO -> "audio"
                    open.viewMode == NoteViewMode.PDF -> "application/pdf"
                    !open.mediaMimeType.isNullOrBlank() -> open.mediaMimeType
                    isMedia -> "UNKNOWN"
                    else -> "richtext"
                }
                val targetMeta = NoteSensitivityPolicy.buildConvertedNoteMeta(
                    existingMeta = existingMeta,
                    targetSensitive = targetSensitive,
                    isMedia = isMedia,
                    fallbackFileType = fallbackFileType,
                )

                // Encrypt & self-verify full round-trip in RAM before mutating Google Drive
                val outerCipher = withContext(Dispatchers.Default) {
                    val sealed = if (targetSensitive) {
                        SensitiveNote.wrapSensitive(crypto.encryptVerified(rawBody, newPwdChars!!))
                    } else {
                        rawBody
                    }
                    val encryptedOuter = crypto.encryptData(sealed, fpSnapshot)
                    val checkOuter = crypto.decryptData(encryptedOuter, fpSnapshot)
                    if (SensitiveNote.isSensitiveContent(checkOuter) != targetSensitive) {
                        throw IllegalStateException("ENCRYPT_VERIFY_FAILED")
                    }
                    val checkPlain = if (targetSensitive) {
                        val inner = SensitiveNote.unwrapSensitive(checkOuter)
                        crypto.decryptData(inner, newPwdChars!!)
                    } else {
                        checkOuter
                    }
                    if (checkPlain != rawBody) {
                        throw IllegalStateException("ENCRYPT_VERIFY_FAILED")
                    }
                    encryptedOuter
                }
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()

                // Step 1: Create fresh replacement Drive file (zero prior revision history)
                val created = driveApi.createTextFile(
                    name = open.name,
                    content = outerCipher,
                    parentId = folders.entries,
                    appProperties = targetMeta,
                )
                val newId = created.id

                // Step 2: Atomically remap settings.json ID references (rollback newId on failure)
                try {
                    settingsWriteMutex.withLock {
                        val existingSettingsFile = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
                        val remoteSettings = if (existingSettingsFile != null && existingSettingsFile.id.isNotBlank()) {
                            val remoteCipher = driveApi.downloadText(existingSettingsFile.id)
                            withContext(Dispatchers.Default) {
                                SettingsJson.fromJson(crypto.decryptData(remoteCipher, fpSnapshot))
                            }
                        } else {
                            _uiState.value.settings
                        }
                        val checkRemap = NoteSensitivityPolicy.remapSettingsForNoteReplacement(
                            settings = remoteSettings,
                            oldId = oldId,
                            newId = newId,
                            detachScratchpad = targetSensitive,
                        )
                        if (checkRemap.changed) {
                            val (mergedSettings, settingsCipher) = readMergeWriteSettingsOnDriveLocked { remote ->
                                NoteSensitivityPolicy.remapSettingsForNoteReplacement(
                                    settings = remote,
                                    oldId = oldId,
                                    newId = newId,
                                    detachScratchpad = targetSensitive,
                                ).settings
                            }
                            applySettingsToSession(mergedSettings)
                            if (_uiState.value.trustedDevice) {
                                runCatching {
                                    localVault.cacheUpdatedSettings(
                                        filePassword = fpSnapshot,
                                        settingsCipher = settingsCipher,
                                        settingsJson = mergedSettings,
                                        accountKey = activeAccountKey,
                                    )
                                }
                            }
                            _uiState.update {
                                it.copy(
                                    settings = mergedSettings,
                                    lastSyncAt = if (it.trustedDevice) clock() else it.lastSyncAt,
                                )
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    runCatching { driveApi.deleteFile(newId) }
                    _uiState.update { it.copy(busyMessage = null) }
                    onResult("Could not update vault settings. Your original note was not changed.")
                    return@launch
                }

                // Step 3: Permanently delete old Drive file (bypass Trash; treat 404 as already deleted)
                var oldDeleteWarning: String? = null
                try {
                    driveApi.deleteFile(oldId)
                } catch (e: DriveApiException) {
                    if (e.statusCode != 404) {
                        oldDeleteWarning =
                            "The converted note was saved, but the old Google Drive file could not be deleted automatically. " +
                                "Please remove any duplicate copy of \"${open.name}\" from your vault."
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    oldDeleteWarning =
                        "The converted note was saved, but the old Google Drive file could not be deleted automatically. " +
                            "Please remove any duplicate copy of \"${open.name}\" from your vault."
                }

                // Step 4: Purge local draft & old cached note, write-through cache new entry
                draftSaveJob?.cancel()
                draftSaveJob = null
                runCatching { localVault.deleteEditDraft(oldId, activeAccountKey) }
                if (_uiState.value.trustedDevice) {
                    runCatching { localVault.cacheDeletedNote(fpSnapshot, oldId, activeAccountKey) }
                }
                val baseNewEntry = created.copy(
                    name = open.name,
                    appProperties = targetMeta,
                    modifiedTime = created.modifiedTime ?: Instant.ofEpochMilli(clock()).toString(),
                    size = cipherBytes,
                    cached = true,
                    pendingOfflineSync = false,
                )
                val newEntry = writeThroughUpsert(baseNewEntry, outerCipher)

                // Step 5: Scrub old Autofill entry, replace oldId in entries & recentNoteIds
                autofillBridge.removeEntry(oldId)
                _uiState.update { cur ->
                    val updatedEntries = if (cur.entries.any { it.id == oldId }) {
                        cur.entries.map { if (it.id == oldId) newEntry else it }
                    } else {
                        cur.entries + newEntry
                    }
                    val updatedRecent = cur.recentNoteIds
                        .map { if (it == oldId) newId else it }
                        .distinct()
                    cur.copy(
                        busyMessage = null,
                        entries = updatedEntries,
                        recentNoteIds = updatedRecent,
                        revisionsState = null,
                        lastSyncAt = if (cur.trustedDevice) clock() else cur.lastSyncAt,
                    )
                }

                // Step 6: Keep note open in its new state (updates password, auto-relock & Autofill)
                applyLoadedNoteToState(
                    entry = newEntry,
                    decryptedContent = rawBody,
                    isSensitive = targetSensitive,
                    notePassword = newPwdChars?.copyOf(),
                    approxBytes = cipherBytes,
                    openInEditMode = open.viewMode == NoteViewMode.RICH_TEXT && open.editMode,
                )

                // Step 7: Surface success toast (or non-404 old-delete warning) & close dialog
                val successMessage = when (action) {
                    NoteSensitivityAction.CONVERT_TO_SENSITIVE -> "Converted to Sensitive Note"
                    NoteSensitivityAction.CHANGE_PASSWORD -> "Note password updated"
                    NoteSensitivityAction.CONVERT_TO_NORMAL -> "Converted to Normal Note"
                }
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        toastMessage = if (oldDeleteWarning == null) successMessage else cur.toastMessage,
                        alertDialog = if (oldDeleteWarning != null) {
                            AlertDialogState(title = successMessage, message = oldDeleteWarning)
                        } else {
                            cur.alertDialog
                        },
                    )
                }
                onResult(null)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                val errorMessage = if (e.message == "ENCRYPT_VERIFY_FAILED") {
                    "Encryption self-check failed. Your original note was not changed."
                } else {
                    when (action) {
                        NoteSensitivityAction.CONVERT_TO_SENSITIVE ->
                            "Could not convert this note to a Sensitive Note."
                        NoteSensitivityAction.CHANGE_PASSWORD ->
                            "Could not update the note password."
                        NoteSensitivityAction.CONVERT_TO_NORMAL ->
                            "Could not convert this note to a Normal Note."
                    }
                }
                _uiState.update { it.copy(busyMessage = null) }
                onResult(errorMessage)
            } finally {
                wipeCharArray(fpSnapshot)
                wipeCharArray(currentPwdChars)
                wipeCharArray(newPwdChars)
            }
        }
    }

    internal fun resolveScratchpadEntry(
        entries: List<DriveFileEntry>,
        designatedId: String?,
    ): DriveFileEntry? {
        if (!designatedId.isNullOrBlank()) {
            entries.firstOrNull { it.id == designatedId }?.let { return it }
        }
        entries.firstOrNull {
            it.appProperties["Sensitive"] != "yes" &&
                it.name.equals("Scratchpad", ignoreCase = true)
        }?.let { return it }
        // Legacy fallback for vaults that created "Quick Scratchpad" on older Android builds
        return entries.firstOrNull {
            it.appProperties["Sensitive"] != "yes" &&
                it.name.equals("Quick Scratchpad", ignoreCase = true)
        }
    }

    fun openScratchpad() {
        onUserActivity()
        val state = _uiState.value
        val entry = resolveScratchpadEntry(state.entries, state.settings.scratchpadNoteId)
        if (entry == null) {
            _uiState.update {
                it.copy(
                    scratchpadState = ScratchpadSheetState(
                        isOpen = true,
                        noteId = null,
                        noteName = "Scratchpad",
                        previewText = "",
                        isLoading = false,
                    ),
                )
            }
            return
        }
        if (entry.appProperties["Sensitive"] == "yes") {
            _uiState.update {
                it.copy(
                    scratchpadState = ScratchpadSheetState(
                        isOpen = true,
                        noteId = entry.id,
                        noteName = entry.name,
                        previewText = "Sensitive note — open directly to unlock and view.",
                        isLoading = false,
                    ),
                )
            }
            return
        }

        _uiState.update {
            it.copy(
                scratchpadState = ScratchpadSheetState(
                    isOpen = true,
                    noteId = entry.id,
                    noteName = entry.name,
                    isLoading = true,
                ),
            )
        }
        viewModelScope.launch {
            val preview = decryptNormalNoteBody(entry)?.second?.let { HtmlCodec.extractPlainText(it) }.orEmpty()
            _uiState.update { cur ->
                if (cur.scratchpadState.isOpen) {
                    cur.copy(
                        scratchpadState = cur.scratchpadState.copy(
                            previewText = preview,
                            isLoading = false,
                        ),
                    )
                } else {
                    cur
                }
            }
        }
    }

    fun closeScratchpad() {
        _uiState.update { it.copy(scratchpadState = ScratchpadSheetState(isOpen = false)) }
    }

    fun appendToScratchpad(line: String) {
        onUserActivity()
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Appending to Scratchpad requires an online connection.") }
            return
        }
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        viewModelScope.launch {
            _uiState.update { it.copy(scratchpadState = it.scratchpadState.copy(isLoading = true)) }
            try {
                val stamp = LocalDateTime.now().format(SCRATCHPAD_TIME_FMT)
                val entryLine = "[$stamp] $trimmed"
                val curState = _uiState.value
                val existingEntry = resolveScratchpadEntry(
                    entries = curState.entries,
                    designatedId = curState.settings.scratchpadNoteId,
                )

                if (existingEntry != null && existingEntry.appProperties["Sensitive"] == "yes") {
                    _uiState.update {
                        it.copy(
                            scratchpadState = it.scratchpadState.copy(isLoading = false),
                            toastMessage = "Designated Scratchpad is a sensitive note — open it directly to edit.",
                        )
                    }
                    return@launch
                }

                val targetEntry: DriveFileEntry
                val newHtml: String
                if (existingEntry == null) {
                    val baseName = if (curState.entries.any { it.name.equals("Scratchpad", ignoreCase = true) }) {
                        SmartNoteParser.buildDuplicateNoteName("Scratchpad", curState.entries.map { it.name })
                    } else {
                        "Scratchpad"
                    }
                    val blocks = listOf(
                        NoteBlock.ParagraphBlock(
                            id = newBlockId(),
                            segments = listOf(StyledSegment(text = entryLine)),
                        ),
                    )
                    newHtml = HtmlCodec.serializeBlocksToHtml(blocks)
                    val outerCipher = withContext(Dispatchers.Default) { crypto.encryptData(newHtml, fp) }
                    val meta = NoteExport.newNoteMeta(sensitive = false)
                    val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                    val created = driveApi.createTextFile(
                        name = baseName,
                        content = outerCipher,
                        parentId = folders.entries,
                        appProperties = meta,
                    )
                    val baseTarget = created.copy(
                        name = baseName,
                        appProperties = meta,
                        size = cipherBytes,
                        cached = true,
                    )
                    targetEntry = writeThroughUpsert(baseTarget, outerCipher)
                    persistMergedSettingsToDriveAndCache { remote ->
                        remote.copy(scratchpadNoteId = targetEntry.id)
                    }
                    _uiState.update { cur -> cur.copy(entries = cur.entries + targetEntry) }
                } else {
                    val currentCipher = driveApi.downloadText(existingEntry.id)
                    val decrypted = withContext(Dispatchers.Default) { crypto.decryptData(currentCipher, fp) }
                    if (SensitiveNote.isSensitiveContent(decrypted)) {
                        _uiState.update {
                            it.copy(
                                scratchpadState = it.scratchpadState.copy(isLoading = false),
                                toastMessage = "Designated Scratchpad is a sensitive note.",
                            )
                        }
                        return@launch
                    }
                    val (_, bodyHtml) = HtmlCodec.parseLegacyNote(decrypted)
                    val updatedBlocks = HtmlCodec.parseHtmlToBlocks(bodyHtml) + NoteBlock.ParagraphBlock(
                        id = newBlockId(),
                        segments = listOf(StyledSegment(text = entryLine)),
                    )
                    newHtml = HtmlCodec.serializeBlocksToHtml(updatedBlocks)
                    val outerCipher = withContext(Dispatchers.Default) { crypto.encryptData(newHtml, fp) }
                    val updatedMeta = NoteExport.updateNoteMeta(existingEntry.appProperties)
                    val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                    driveApi.updateTextFile(
                        fileId = existingEntry.id,
                        content = outerCipher,
                        appProperties = updatedMeta,
                    )
                    val baseTarget = existingEntry.copy(
                        appProperties = updatedMeta,
                        size = cipherBytes,
                        cached = true,
                    )
                    targetEntry = writeThroughUpsert(baseTarget, outerCipher)
                    if (curState.settings.scratchpadNoteId != targetEntry.id) {
                        runCatching {
                            persistMergedSettingsToDriveAndCache { remote ->
                                remote.copy(scratchpadNoteId = targetEntry.id)
                            }
                        }
                    }
                    _uiState.update { cur ->
                        cur.copy(entries = cur.entries.map { if (it.id == targetEntry.id) targetEntry else it })
                    }
                }

                val updatedPreview = HtmlCodec.extractPlainText(newHtml)
                _uiState.update { cur ->
                    cur.copy(
                        scratchpadState = cur.scratchpadState.copy(
                            noteId = targetEntry.id,
                            noteName = targetEntry.name,
                            previewText = updatedPreview,
                            isLoading = false,
                        ),
                        toastMessage = "Added to ${targetEntry.name}",
                    )
                }

                if (_uiState.value.openNote?.id == targetEntry.id && !_uiState.value.openNote!!.isDirty) {
                    applyLoadedNoteToState(
                        entry = targetEntry,
                        decryptedContent = newHtml,
                        isSensitive = false,
                        notePassword = null,
                        approxBytes = targetEntry.size,
                        openInEditMode = _uiState.value.openNote?.editMode == true,
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        scratchpadState = it.scratchpadState.copy(isLoading = false),
                        toastMessage = "Could not append to Scratchpad.",
                    )
                }
            }
        }
    }

    // ---- Wave 2: Selective Offline Caching (#22) ----------------------------

    fun updateOfflineCacheScope(scope: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val normalized = SettingsJson.normalizeOfflineCacheScope(scope)
        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(offlineCacheScope = normalized)
                }
                _uiState.update { it.copy(toastMessage = "Offline cache scope: $normalized") }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not update offline scope.") }
            }
        }
    }

    fun toggleNoteOfflineSelected(noteId: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        viewModelScope.launch {
            try {
                val merged = persistMergedSettingsToDriveAndCache { remote ->
                    val cur = remote.offlineSelectedIds
                    val next = if (noteId in cur) cur.filterNot { it == noteId } else cur + noteId
                    remote.copy(offlineSelectedIds = next)
                }
                val included = noteId in merged.offlineSelectedIds
                _uiState.update {
                    it.copy(
                        toastMessage = if (included) "Marked for offline access" else "Removed from offline selection",
                    )
                }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not update offline selection.") }
            }
        }
    }

    fun setOfflineSelectedIds(ids: List<String>) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val cleaned = ids.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        viewModelScope.launch {
            try {
                persistMergedSettingsToDriveAndCache { remote ->
                    remote.copy(offlineSelectedIds = cleaned)
                }
                _uiState.update { it.copy(toastMessage = "Updated offline notes (${cleaned.size} selected)") }
            } catch (_: Exception) {
                _uiState.update { it.copy(toastMessage = "Could not save offline note selection.") }
            }
        }
    }

    // ---- Wave 2: Camera Scanner (#8), Voice Memo (#10), PDF Attach (#31) ----

    fun insertScannedImage(result: CapturedImageResult, alt: String = "Scanned document") {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return
        val embed = NoteBlock.ImageEmbedBlock(
            id = newBlockId(),
            dataUrl = result.dataUrl,
            alt = alt,
        )
        insertBlocksAfterFocus(listOf(embed))
        _uiState.update { it.copy(toastMessage = "Scanned image embedded (EXIF stripped)") }
    }

    fun insertVoiceMemo(result: VoiceMemoResult) {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (!open.editMode || open.viewMode != NoteViewMode.RICH_TEXT) return
        val embed = NoteBlock.AudioEmbedBlock(
            id = newBlockId(),
            dataUrl = result.dataUrl,
        )
        insertBlocksAfterFocus(listOf(embed))
        _uiState.update {
            it.copy(toastMessage = "Voice memo attached (${MediaCaptureHelper.formatDuration(result.durationMs)})")
        }
    }

    fun attachPdfAndLink(fileName: String, pdfBytes: ByteArray) {
        onUserActivity()
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Attaching PDFs requires an online connection.") }
            return
        }
        val folders = vaultFolders ?: return
        val fp = filePasswordChars ?: return

        try {
            InRamPdfHelper.validatePdfBytes(pdfBytes)
        } catch (e: Exception) {
            _uiState.update {
                it.copy(alertDialog = AlertDialogState("Invalid PDF", e.message ?: "Selected file is not a valid PDF."))
            }
            return
        }

        val rawName = fileName.trim().ifEmpty { "Document.pdf" }
        val uniqueName = if (state.entries.any { it.name.equals(rawName, ignoreCase = true) }) {
            SmartNoteParser.buildDuplicateNoteName(rawName, state.entries.map { it.name })
        } else {
            rawName
        }
        val wasEditingRichText = state.openNote?.let { it.editMode && it.viewMode == NoteViewMode.RICH_TEXT } == true

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Encrypting & attaching PDF...") }
            try {
                val (dataUrl, outerCipher) = withContext(Dispatchers.Default) {
                    val encoded = NoteExport.bytesToDataUrl(pdfBytes, "application/pdf")
                    encoded to crypto.encryptData(encoded, fp)
                }
                val meta = NoteExport.uploadNoteMeta(fileType = "application/pdf", sensitive = false)
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val created = driveApi.createTextFile(
                    name = uniqueName,
                    content = outerCipher,
                    parentId = folders.entries,
                    appProperties = meta,
                )
                val baseEntry = created.copy(
                    name = uniqueName,
                    appProperties = meta,
                    size = cipherBytes,
                    cached = true,
                )
                val entry = writeThroughUpsert(baseEntry, outerCipher)

                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries + entry,
                    )
                }

                if (wasEditingRichText) {
                    insertTextIntoCurrentBlock("\n[[$uniqueName]]")
                    _uiState.update { it.copy(toastMessage = "PDF encrypted & linked as [[$uniqueName]]") }
                } else {
                    applyLoadedNoteToState(
                        entry = entry,
                        decryptedContent = dataUrl,
                        isSensitive = false,
                        notePassword = null,
                        approxBytes = cipherBytes,
                        openInEditMode = false,
                    )
                    _uiState.update { it.copy(toastMessage = "PDF uploaded & encrypted") }
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("PDF upload failed", "Could not attach PDF file."),
                    )
                }
            }
        }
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
        autofillBridge.setCachedSavePromptEnabled(localPrefs.autofillSavePromptEnabled)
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

    private suspend fun readMergeWriteSettingsOnDriveLocked(
        mergeFn: (SettingsJson) -> SettingsJson,
    ): Pair<SettingsJson, String> {
        val folders = vaultFolders ?: throw IllegalStateException("Vault folders not initialized.")
        val fp = filePasswordChars ?: throw IllegalStateException("Vault is locked.")
        val meta = NoteExport.appMetaProps("settings")
        val result = withContext(Dispatchers.Default) {
            driveApi.readMergeWriteSettings(
                configFolderId = folders.config,
                decryptFn = { cipher -> crypto.decryptData(cipher, fp) },
                encryptFn = { plain -> crypto.encryptVerified(plain, fp) },
                mergeFn = mergeFn,
                createProps = meta.create,
                updateProps = meta.update,
            )
        }
        settingsMutationVersion.incrementAndGet()
        lastPersistedSettings = result
        return result
    }

    private suspend fun readMergeWriteSettingsOnDrive(
        mergeFn: (SettingsJson) -> SettingsJson,
    ): Pair<SettingsJson, String> = settingsWriteMutex.withLock {
        readMergeWriteSettingsOnDriveLocked(mergeFn)
    }

    // =========================================================================
    // Wave 3: Multi-Account Switcher (#20)
    // =========================================================================

    fun refreshTrustedAccounts() {
        viewModelScope.launch {
            val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
            _uiState.update {
                it.copy(
                    trustedAccounts = accounts,
                    hasTrustedDeviceMeta = accounts.isNotEmpty(),
                    trustedAccountEmail = accounts.firstOrNull { a -> a.accountKey == activeAccountKey }?.accountEmail
                        ?: accounts.firstOrNull()?.accountEmail,
                )
            }
        }
    }

    fun switchTrustedAccount(accountKey: String) {
        val targetKey = accountKey.trim()
        if (targetKey.isEmpty()) return
        onUserActivity()
        viewModelScope.launch {
            val targetMeta = runCatching { localVault.getTrustedDeviceMeta(targetKey) }.getOrNull()
            if (targetMeta == null || targetMeta.configCipher.isBlank()) {
                _uiState.update { it.copy(toastMessage = "Selected offline account is not available.") }
                refreshTrustedAccounts()
                return@launch
            }
            activeAccountKey = localVault.setActiveAccountKey(targetKey)
            activeLockoutScopeOverride = null
            // Scrub ALL in-RAM keys, plaintext, autofill bridge, and Escape Hatch session before switching vaults.
            autofillBridge.clearAll()
            passkeySessionBridge.clearSession()
            logout(forceLogin = false, notice = "Switched to ${targetMeta.accountEmail}. Unlock to open vault.")
        }
    }

    fun addAnotherAccount() {
        onUserActivity()
        // Scrub ALL in-RAM keys, plaintext, autofill bridge, and Escape Hatch session and open Google Account Picker.
        autofillBridge.clearAll()
        passkeySessionBridge.clearSession()
        logout(
            forceLogin = true,
            notice = "Choose or add a Google account to open or trust another vault.",
            openAccountPicker = true,
        )
    }

    fun removeTrustedAccount(accountKey: String) {
        val targetKey = accountKey.trim()
        if (targetKey.isEmpty()) return
        onUserActivity()
        viewModelScope.launch {
            val isCurrent = targetKey == activeAccountKey
            runCatching { localVault.forgetDevice(accountKey = targetKey, preserveOverrideAuth = false) }
            if (isCurrent) {
                cachedBiometricIvB64 = null
            }
            val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
            if (isCurrent && _uiState.value.mode == VaultMode.OFFLINE) {
                val fallbackKey = accounts.firstOrNull()?.accountKey ?: LocalVaultRepository.PRIMARY_ACCOUNT_KEY
                activeAccountKey = localVault.setActiveAccountKey(fallbackKey)
                logout(forceLogin = accounts.isEmpty(), notice = "Removed offline vault from this device.")
                return@launch
            }
            _uiState.update { cur ->
                cur.copy(
                    trustedAccounts = accounts,
                    trustedDevice = if (isCurrent) false else cur.trustedDevice,
                    hasTrustedDeviceMeta = accounts.isNotEmpty(),
                    trustedAccountEmail = accounts.firstOrNull { it.accountKey == activeAccountKey }?.accountEmail
                        ?: accounts.firstOrNull()?.accountEmail,
                    biometricEnrolled = if (isCurrent) false else cur.biometricEnrolled,
                    lastSyncAt = if (isCurrent) null else cur.lastSyncAt,
                    toastMessage = "Removed offline account from this device",
                )
            }
            refreshHygieneStats()
        }
    }

    // =========================================================================
    // Wave 3: Offline Outbox Replay & Conflict Diff Resolver (Bonus B)
    // =========================================================================

    private data class OutboxFlushSummary(
        val flushedCount: Int = 0,
        val conflictCount: Int = 0,
        val tempIdToDriveId: Map<String, String> = emptyMap(),
    )

    private suspend fun flushOfflineOutboxBeforeSync(
        folders: VaultFolders,
        fp: CharArray,
    ): OutboxFlushSummary {
        val ops = runCatching { localVault.listOfflineOutboxOps(fp, activeAccountKey) }
            .getOrDefault(emptyList())
            .sortedBy { it.createdAt }
        if (ops.isEmpty()) return OutboxFlushSummary()

        val remoteList = runCatching { driveApi.listChildrenForSync(folders.entries) }
            .getOrDefault(emptyList())
        val remoteById = remoteList.associateBy { it.id }.toMutableMap()
        val existingManifest = runCatching { localVault.readDecryptedManifest(fp, activeAccountKey) }.getOrNull()
        val localEntriesById = existingManifest?.entries?.associateBy { it.id }.orEmpty()

        var flushed = 0
        val conflicts = mutableListOf<OfflineConflictItem>()
        val idRemap = mutableMapOf<String, String>()

        for (op in ops) {
            val effectiveNoteId = idRemap[op.noteId] ?: op.noteId
            when (op.opType) {
                OfflineOutboxOp.OP_CREATE -> {
                    val cipher = op.cipher
                    if (cipher.isNullOrBlank()) {
                        localVault.deleteOfflineOutboxOp(op.opId)
                        continue
                    }
                    val localEntry = localEntriesById[op.noteId]
                    val targetName = resolveUniqueNameForFlush(
                        desired = op.noteName.ifBlank { localEntry?.name ?: "Offline Note" },
                        existingNames = remoteById.values.map { it.name }.toSet(),
                    )
                    val isSens = localEntry?.appProperties?.get("Sensitive") == "yes" ||
                        runCatching { SensitiveNote.isSensitiveContent(crypto.decryptData(cipher, fp)) }.getOrDefault(false)
                    val props = localEntry?.appProperties?.takeIf { it.isNotEmpty() }
                        ?: NoteExport.newNoteMeta(sensitive = isSens)
                    val created = driveApi.createTextFile(
                        name = targetName,
                        content = cipher,
                        parentId = folders.entries,
                        appProperties = props,
                    )
                    idRemap[op.noteId] = created.id
                    remoteById[created.id] = created.copy(name = targetName, appProperties = props)
                    runCatching { localVault.cacheDeletedNote(fp, op.noteId, activeAccountKey) }
                    localVault.deleteOfflineOutboxOp(op.opId)
                    flushed++
                }

                OfflineOutboxOp.OP_UPDATE -> {
                    val cipher = op.cipher
                    if (cipher.isNullOrBlank()) {
                        localVault.deleteOfflineOutboxOp(op.opId)
                        continue
                    }
                    val remoteEntry = remoteById[effectiveNoteId]
                    val localEntry = localEntriesById[op.noteId]
                    val diverged = remoteEntry != null && hasRemoteDiverged(op, remoteEntry)
                    if (remoteEntry == null) {
                        // Remote deleted while edited offline -> surface conflict so user never loses work!
                        conflicts.add(
                            buildConflictItem(
                                op = op,
                                remoteEntry = null,
                                remoteCipher = null,
                                localAppProperties = localEntry?.appProperties.orEmpty(),
                                fp = fp,
                            ),
                        )
                    } else if (diverged) {
                        val remoteCipher = runCatching { driveApi.downloadText(remoteEntry.id) }.getOrNull()
                        conflicts.add(
                            buildConflictItem(
                                op = op,
                                remoteEntry = remoteEntry,
                                remoteCipher = remoteCipher,
                                localAppProperties = localEntry?.appProperties?.ifEmpty { remoteEntry.appProperties }
                                    ?: remoteEntry.appProperties,
                                fp = fp,
                            ),
                        )
                    } else {
                        val updatedProps = NoteExport.updateNoteMeta(
                            localEntry?.appProperties?.ifEmpty { remoteEntry.appProperties }
                                ?: remoteEntry.appProperties,
                        )
                        driveApi.updateTextFile(
                            fileId = effectiveNoteId,
                            content = cipher,
                            appProperties = updatedProps,
                        )
                        if (op.noteName.isNotBlank() && op.noteName != remoteEntry.name) {
                            runCatching { driveApi.renameFile(effectiveNoteId, op.noteName) }
                        }
                        localVault.deleteOfflineOutboxOp(op.opId)
                        flushed++
                    }
                }

                OfflineOutboxOp.OP_RENAME -> {
                    val remoteEntry = remoteById[effectiveNoteId]
                    if (remoteEntry == null) {
                        localVault.deleteOfflineOutboxOp(op.opId)
                    } else if (hasRemoteDiverged(op, remoteEntry)) {
                        val remoteCipher = runCatching { driveApi.downloadText(remoteEntry.id) }.getOrNull()
                        conflicts.add(
                            buildConflictItem(
                                op = op,
                                remoteEntry = remoteEntry,
                                remoteCipher = remoteCipher,
                                localAppProperties = remoteEntry.appProperties,
                                fp = fp,
                            ),
                        )
                    } else {
                        if (op.noteName.isNotBlank() && op.noteName != remoteEntry.name) {
                            driveApi.renameFile(effectiveNoteId, op.noteName)
                        }
                        localVault.deleteOfflineOutboxOp(op.opId)
                        flushed++
                    }
                }

                OfflineOutboxOp.OP_DELETE -> {
                    val remoteEntry = remoteById[effectiveNoteId]
                    if (remoteEntry == null) {
                        localVault.deleteOfflineOutboxOp(op.opId)
                        flushed++
                    } else if (hasRemoteDiverged(op, remoteEntry)) {
                        val remoteCipher = runCatching { driveApi.downloadText(remoteEntry.id) }.getOrNull()
                        conflicts.add(
                            buildConflictItem(
                                op = op,
                                remoteEntry = remoteEntry,
                                remoteCipher = remoteCipher,
                                localAppProperties = remoteEntry.appProperties,
                                fp = fp,
                            ),
                        )
                    } else {
                        val useTrash = _uiState.value.settings.trashDays > 0
                        if (useTrash) {
                            val trashFolderId = driveApi.ensureTrashFolder(folders.manager)
                            driveApi.moveFile(
                                fileId = effectiveNoteId,
                                addParentId = trashFolderId,
                                removeParentId = folders.entries,
                            )
                            runCatching {
                                readMergeWriteSettingsOnDrive { remote ->
                                    remote.copy(
                                        trashedNotes = remote.trashedNotes + (
                                            effectiveNoteId to TrashedNoteMeta(
                                                name = remoteEntry.name,
                                                deletedAt = Instant.ofEpochMilli(clock()).toString(),
                                                sensitive = remoteEntry.appProperties["Sensitive"] == "yes",
                                            )
                                            ),
                                    )
                                }
                            }
                        } else {
                            driveApi.deleteFile(effectiveNoteId)
                        }
                        remoteById.remove(effectiveNoteId)
                        localVault.deleteOfflineOutboxOp(op.opId)
                        flushed++
                    }
                }
            }
        }

        if (conflicts.isNotEmpty()) {
            _uiState.update { cur ->
                val existingByOpId = cur.outboxConflicts.associateBy { it.opId }.toMutableMap()
                conflicts.forEach { existingByOpId[it.opId] = it }
                cur.copy(outboxConflicts = existingByOpId.values.toList())
            }
        }

        return OutboxFlushSummary(
            flushedCount = flushed,
            conflictCount = conflicts.size,
            tempIdToDriveId = idRemap,
        )
    }

    private fun hasRemoteDiverged(op: OfflineOutboxOp, remote: DriveFileEntry): Boolean {
        val baseMod = op.baseModifiedTime?.trim().orEmpty()
        val remoteMod = remote.modifiedTime?.trim().orEmpty()
        if (baseMod.isNotEmpty() && remoteMod.isNotEmpty() && baseMod != remoteMod) {
            return true
        }
        val baseMd5 = op.baseMd5?.trim().orEmpty()
        val remoteMd5 = remote.md5Checksum?.trim().orEmpty()
        if (baseMd5.isNotEmpty() && remoteMd5.isNotEmpty() && !baseMd5.equals(remoteMd5, ignoreCase = true)) {
            return true
        }
        return false
    }

    private suspend fun buildConflictItem(
        op: OfflineOutboxOp,
        remoteEntry: DriveFileEntry?,
        remoteCipher: String?,
        localAppProperties: Map<String, String>,
        fp: CharArray,
    ): OfflineConflictItem {
        val (localSens, localHtml) = withContext(Dispatchers.Default) {
            val cipher = op.cipher
            if (cipher.isNullOrBlank()) {
                false to null
            } else {
                val plain = runCatching { crypto.decryptData(cipher, fp) }.getOrNull()
                if (plain == null) {
                    false to null
                } else if (SensitiveNote.isSensitiveContent(plain)) {
                    true to null
                } else {
                    false to HtmlCodec.parseLegacyNote(plain).second
                }
            }
        }
        val (remoteSens, remoteHtml) = withContext(Dispatchers.Default) {
            if (remoteCipher.isNullOrBlank()) {
                false to null
            } else {
                val plain = runCatching { crypto.decryptData(remoteCipher, fp) }.getOrNull()
                if (plain == null) {
                    false to null
                } else if (SensitiveNote.isSensitiveContent(plain)) {
                    true to null
                } else {
                    false to HtmlCodec.parseLegacyNote(plain).second
                }
            }
        }
        val isSensitive = localSens || remoteSens ||
            localAppProperties["Sensitive"] == "yes" ||
            remoteEntry?.appProperties?.get("Sensitive") == "yes"
        val diff = if (!isSensitive && (localHtml != null || remoteHtml != null)) {
            LineDiff.computeHtmlDiff(
                oldHtml = remoteHtml.orEmpty(),
                newHtml = localHtml.orEmpty(),
            )
        } else {
            null
        }
        return OfflineConflictItem(
            opId = op.opId,
            noteId = op.noteId,
            noteName = op.noteName.ifBlank { remoteEntry?.name ?: "Untitled Note" },
            opType = op.opType,
            isSensitive = isSensitive,
            localCipher = op.cipher,
            localHtml = localHtml,
            remoteHtml = remoteHtml,
            remoteModifiedTime = remoteEntry?.modifiedTime,
            localUpdatedAt = op.updatedAt,
            diffResult = diff,
            appProperties = localAppProperties,
        )
    }

    fun resolveOfflineConflict(
        opId: String,
        choice: ConflictResolutionChoice,
    ) {
        onUserActivity()
        val conflict = _uiState.value.outboxConflicts.firstOrNull { it.opId == opId } ?: return
        val folders = vaultFolders
        val fp = filePasswordChars
        if (folders == null || fp == null || _uiState.value.mode == VaultMode.OFFLINE) {
            _uiState.update { it.copy(toastMessage = "Connect online to resolve sync conflicts.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Resolving conflict...") }
            try {
                when (choice) {
                    ConflictResolutionChoice.KEEP_LOCAL -> {
                        when (conflict.opType) {
                            OfflineOutboxOp.OP_DELETE -> {
                                val useTrash = _uiState.value.settings.trashDays > 0
                                if (useTrash) {
                                    val trashFolderId = driveApi.ensureTrashFolder(folders.manager)
                                    runCatching {
                                        driveApi.moveFile(conflict.noteId, trashFolderId, folders.entries)
                                    }
                                } else {
                                    runCatching { driveApi.deleteFile(conflict.noteId) }
                                }
                                runCatching { localVault.cacheDeletedNote(fp, conflict.noteId, activeAccountKey) }
                            }
                            OfflineOutboxOp.OP_RENAME -> {
                                driveApi.renameFile(conflict.noteId, conflict.noteName)
                                runCatching { localVault.cacheRenamedNote(fp, conflict.noteId, conflict.noteName, activeAccountKey) }
                            }
                            else -> {
                                val localCipher = conflict.localCipher
                                    ?: throw IllegalStateException("Local encrypted payload missing.")
                                val updatedProps = NoteExport.updateNoteMeta(conflict.appProperties)
                                val remoteExists = runCatching {
                                    driveApi.listChildrenForSync(folders.entries).any { it.id == conflict.noteId }
                                }.getOrDefault(false)
                                val savedEntry = if (remoteExists) {
                                    driveApi.updateTextFile(conflict.noteId, localCipher, updatedProps)
                                    val base = (_uiState.value.entries.firstOrNull { it.id == conflict.noteId }
                                        ?: DriveFileEntry(id = conflict.noteId, name = conflict.noteName)).copy(
                                        name = conflict.noteName,
                                        appProperties = updatedProps,
                                        size = localCipher.toByteArray(StandardCharsets.UTF_8).size.toLong(),
                                        cached = true,
                                        pendingOfflineSync = false,
                                    )
                                    writeThroughUpsert(base, localCipher)
                                } else {
                                    val created = driveApi.createTextFile(
                                        name = conflict.noteName,
                                        content = localCipher,
                                        parentId = folders.entries,
                                        appProperties = updatedProps,
                                    )
                                    val base = created.copy(
                                        name = conflict.noteName,
                                        appProperties = updatedProps,
                                        size = localCipher.toByteArray(StandardCharsets.UTF_8).size.toLong(),
                                        cached = true,
                                        pendingOfflineSync = false,
                                    )
                                    writeThroughUpsert(base, localCipher)
                                }
                                if (_uiState.value.openNote?.id == savedEntry.id) {
                                    loadNoteInternal(savedEntry)
                                }
                            }
                        }
                    }

                    ConflictResolutionChoice.KEEP_CLOUD -> {
                        val remoteList = driveApi.listChildrenForSync(folders.entries)
                        val remoteEntry = remoteList.firstOrNull { it.id == conflict.noteId }
                        if (remoteEntry != null) {
                            val remoteCipher = driveApi.downloadText(remoteEntry.id)
                            val cached = writeThroughUpsert(
                                remoteEntry.copy(cached = true, pendingOfflineSync = false),
                                remoteCipher,
                            )
                            if (_uiState.value.openNote?.id == cached.id) {
                                loadNoteInternal(cached)
                            }
                        } else {
                            runCatching { localVault.cacheDeletedNote(fp, conflict.noteId, activeAccountKey) }
                            if (_uiState.value.openNote?.id == conflict.noteId) {
                                clearOpenNoteState()
                            }
                        }
                    }

                    ConflictResolutionChoice.SAVE_BOTH -> {
                        val localCipher = conflict.localCipher
                        val remoteList = driveApi.listChildrenForSync(folders.entries)
                        val remoteEntry = remoteList.firstOrNull { it.id == conflict.noteId }
                        if (remoteEntry != null) {
                            val remoteCipher = driveApi.downloadText(remoteEntry.id)
                            writeThroughUpsert(remoteEntry.copy(cached = true, pendingOfflineSync = false), remoteCipher)
                        }
                        if (!localCipher.isNullOrBlank()) {
                            val copyName = resolveUniqueNameForFlush(
                                desired = "${conflict.noteName} (Offline Copy)",
                                existingNames = remoteList.map { it.name }.toSet(),
                            )
                            val copyProps = NoteExport.newNoteMeta(sensitive = conflict.isSensitive)
                            val created = driveApi.createTextFile(
                                name = copyName,
                                content = localCipher,
                                parentId = folders.entries,
                                appProperties = copyProps,
                            )
                            writeThroughUpsert(
                                created.copy(
                                    name = copyName,
                                    appProperties = copyProps,
                                    size = localCipher.toByteArray(StandardCharsets.UTF_8).size.toLong(),
                                    cached = true,
                                    pendingOfflineSync = false,
                                ),
                                localCipher,
                            )
                        }
                    }
                }

                localVault.deleteOfflineOutboxOp(conflict.opId)
                val freshEntries = runCatching { driveApi.listChildrenForSync(folders.entries) }
                    .getOrDefault(_uiState.value.entries)
                val remainingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
                val label = when (choice) {
                    ConflictResolutionChoice.KEEP_LOCAL -> "Kept local version"
                    ConflictResolutionChoice.KEEP_CLOUD -> "Kept cloud version"
                    ConflictResolutionChoice.SAVE_BOTH -> "Saved both versions"
                }
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = freshEntries,
                        pendingOutboxCount = remainingOutbox,
                        outboxConflicts = cur.outboxConflicts.filterNot { it.opId == opId },
                        toastMessage = label,
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Conflict resolution failed",
                            message = "Could not apply conflict resolution right now. Please try again.",
                        ),
                    )
                }
            }
        }
    }

    fun dismissOutboxConflicts() {
        _uiState.update { it.copy(outboxConflicts = emptyList()) }
    }

    private fun resolveUniqueNameForFlush(desired: String, existingNames: Set<String>): String {
        val lowerExisting = existingNames.map { it.lowercase() }.toSet()
        if (desired.lowercase() !in lowerExisting) return desired
        var n = 2
        while ("$desired ($n)".lowercase() in lowerExisting) {
            n++
        }
        return "$desired ($n)"
    }

    // =========================================================================
    // Wave 3: Encrypted Vault Backup (.enotesmgr-backup.json) & CSV Importer (#6)
    // =========================================================================

    suspend fun buildEncryptedBackupExport(): Pair<String, String> {
        val state = _uiState.value
        val folders = vaultFolders
        val configCipher: String
        val settingsCipher: String?
        val backupEntries: List<BackupEntryRecord>
        val backupTrash: List<BackupEntryRecord>

        if (state.mode == VaultMode.ONLINE && folders != null) {
            val cf = driveApi.findChild(folders.config, CONFIG_FILE_NAME)
                ?: throw VaultBackupException("Encrypted config.json is missing on Google Drive.")
            configCipher = driveApi.downloadText(cf.id)
            settingsCipher = driveApi.findChild(folders.config, SETTINGS_FILE_NAME)
                ?.let { driveApi.downloadText(it.id) }
            val driveEntries = driveApi.listChildrenForSync(folders.entries)
            backupEntries = driveEntries.map { entry ->
                val cipher = driveApi.downloadTextWithSizeHint(entry.id, entry.size)
                BackupEntryRecord(
                    name = entry.name,
                    cipher = cipher,
                    appProperties = entry.appProperties.takeIf { it.isNotEmpty() },
                    modifiedTime = entry.modifiedTime,
                )
            }
            val trashFolder = driveApi.findChild(folders.manager, TRASH_FOLDER_NAME)
            val trashEntries = if (trashFolder != null) {
                runCatching { driveApi.listTrash(trashFolder.id) }.getOrDefault(emptyList())
            } else {
                emptyList()
            }
            backupTrash = trashEntries.map { entry ->
                val cipher = driveApi.downloadTextWithSizeHint(entry.id, entry.size)
                BackupEntryRecord(
                    name = entry.name,
                    cipher = cipher,
                    appProperties = entry.appProperties.takeIf { it.isNotEmpty() },
                    modifiedTime = entry.modifiedTime,
                )
            }
        } else {
            val meta = localVault.getTrustedDeviceMeta(activeAccountKey)
                ?: throw VaultBackupException("Offline vault is not synced on this device.")
            configCipher = meta.configCipher
            settingsCipher = meta.settingsCipher
            backupEntries = state.entries.mapNotNull { entry ->
                val localKey = entry.localKey ?: return@mapNotNull null
                val cipher = localVault.readCachedEntryCipher(localKey, activeAccountKey) ?: return@mapNotNull null
                BackupEntryRecord(
                    name = entry.name,
                    cipher = cipher,
                    appProperties = entry.appProperties.takeIf { it.isNotEmpty() },
                    modifiedTime = entry.modifiedTime,
                )
            }
            backupTrash = emptyList()
        }

        val nowInstant = Instant.ofEpochMilli(clock())
        val filename = VaultBackupCodec.buildBackupFilename(nowInstant)
        val json = withContext(Dispatchers.Default) {
            VaultBackupCodec.exportBackupJson(
                configCipher = configCipher,
                entries = backupEntries,
                trash = backupTrash,
                settingsCipher = settingsCipher,
                accountEmailHint = state.userEmail,
                exportedAt = nowInstant,
            )
        }
        return filename to json
    }

    fun exportEncryptedVaultBackup(useShareSheet: Boolean = false) {
        onUserActivity()
        if (filePasswordChars == null) return
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Building encrypted backup...") }
            try {
                val (filename, json) = buildEncryptedBackupExport()
                if (useShareSheet) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            pendingShareFileEvent = PendingShareFileEvent(
                                fileName = filename,
                                mimeType = "application/json",
                                content = json,
                                subject = "eNotesMgr Encrypted Backup ($filename)",
                            ),
                            toastMessage = "Encrypted backup ready to share",
                        )
                    }
                } else {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            exportedNoteEvent = ExportedNote(
                                fileName = filename,
                                mimeType = "application/json",
                                bytes = json.toByteArray(StandardCharsets.UTF_8),
                            ),
                            toastMessage = "Encrypted backup ready to save",
                        )
                    }
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Encrypted Backup Failed",
                            message = e.message ?: "Could not build encrypted backup.",
                        ),
                    )
                }
            }
        }
    }

    fun openBackupRestoreDialog() {
        onUserActivity()
        wipeCharArray(pendingBackupFilePassword)
        pendingBackupFilePassword = null
        _uiState.update {
            it.copy(backupRestoreState = BackupRestoreDialogState(isOpen = true))
        }
    }

    fun closeBackupRestoreDialog() {
        wipeCharArray(pendingBackupFilePassword)
        pendingBackupFilePassword = null
        _uiState.update { it.copy(backupRestoreState = BackupRestoreDialogState()) }
    }

    fun loadBackupJsonForRestore(fileName: String, rawJson: String) {
        onUserActivity()
        wipeCharArray(pendingBackupFilePassword)
        pendingBackupFilePassword = null
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    backupRestoreState = BackupRestoreDialogState(
                        isOpen = true,
                        fileName = fileName,
                        isWorking = true,
                    ),
                )
            }
            try {
                val parsed = withContext(Dispatchers.Default) {
                    VaultBackupCodec.parseAndValidateBackupJson(rawJson)
                }
                _uiState.update {
                    it.copy(
                        backupRestoreState = BackupRestoreDialogState(
                            isOpen = true,
                            fileName = fileName,
                            parsedBackup = parsed,
                            verified = false,
                            mode = BackupRestoreMode.MERGE,
                            plan = null,
                            isWorking = false,
                            error = null,
                        ),
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        backupRestoreState = BackupRestoreDialogState(
                            isOpen = true,
                            fileName = fileName,
                            isWorking = false,
                            error = e.message ?: "Invalid backup file.",
                        ),
                    )
                }
            }
        }
    }

    fun verifyBackupPasswordAndPlan(
        backupMasterPassword: String,
        mode: BackupRestoreMode = _uiState.value.backupRestoreState.mode,
    ) {
        onUserActivity()
        val parsed = _uiState.value.backupRestoreState.parsedBackup ?: return
        viewModelScope.launch {
            _uiState.update {
                it.copy(backupRestoreState = it.backupRestoreState.copy(isWorking = true, error = null))
            }
            try {
                val verified = withContext(Dispatchers.Default) {
                    VaultBackupCodec.verifyBackupMasterPassword(parsed, backupMasterPassword, crypto)
                }
                wipeCharArray(pendingBackupFilePassword)
                pendingBackupFilePassword = verified.filePassword.toCharArray()
                val plan = VaultBackupCodec.planRestore(
                    parsedBackup = parsed,
                    existingEntryNames = _uiState.value.entries.map { it.name },
                    mode = mode,
                )
                _uiState.update {
                    it.copy(
                        backupRestoreState = it.backupRestoreState.copy(
                            verified = true,
                            mode = mode,
                            plan = plan,
                            isWorking = false,
                            error = null,
                        ),
                    )
                }
            } catch (e: Exception) {
                wipeCharArray(pendingBackupFilePassword)
                pendingBackupFilePassword = null
                _uiState.update {
                    it.copy(
                        backupRestoreState = it.backupRestoreState.copy(
                            verified = false,
                            plan = null,
                            isWorking = false,
                            error = e.message ?: "Incorrect master password for this backup file",
                        ),
                    )
                }
            }
        }
    }

    fun setBackupRestoreMode(mode: BackupRestoreMode) {
        val state = _uiState.value.backupRestoreState
        val parsed = state.parsedBackup ?: return
        val plan = if (state.verified) {
            VaultBackupCodec.planRestore(
                parsedBackup = parsed,
                existingEntryNames = _uiState.value.entries.map { it.name },
                mode = mode,
            )
        } else {
            null
        }
        _uiState.update {
            it.copy(backupRestoreState = state.copy(mode = mode, plan = plan))
        }
    }

    fun executeBackupRestore() {
        onUserActivity()
        val state = _uiState.value
        val dialog = state.backupRestoreState
        val plan = dialog.plan ?: return
        val backupFp = pendingBackupFilePassword ?: return
        val currentFp = filePasswordChars ?: return
        val folders = vaultFolders
        if (state.mode == VaultMode.OFFLINE || folders == null) {
            _uiState.update {
                it.copy(
                    backupRestoreState = dialog.copy(
                        error = "Connect online to Google Drive before restoring a backup.",
                    ),
                )
            }
            return
        }

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Restoring encrypted backup...",
                    backupRestoreState = dialog.copy(isWorking = true, error = null),
                )
            }
            try {
                val sameVaultKey = backupFp.contentEquals(currentFp)
                val existingByName = state.entries.associateBy { it.name }.toMutableMap()
                val updatedEntries = state.entries.toMutableList()
                var restoredCount = 0

                suspend fun prepareCipherForTargetVault(record: BackupEntryRecord): String {
                    if (sameVaultKey) return record.cipher
                    // Cross-vault restore: decrypt outer layer with backup file_password and re-encrypt
                    // with current vault's file_password (preserving inner Sensitive Note envelopes intact!).
                    return withContext(Dispatchers.Default) {
                        val innerPayload = crypto.decryptData(record.cipher, backupFp)
                        crypto.encryptData(innerPayload, currentFp)
                    }
                }

                for (rec in plan.toCreate) {
                    val targetCipher = prepareCipherForTargetVault(rec)
                    val props = rec.appProperties?.takeIf { it.isNotEmpty() }
                        ?: NoteExport.newNoteMeta(sensitive = false)
                    val created = driveApi.createTextFile(
                        name = rec.name,
                        content = targetCipher,
                        parentId = folders.entries,
                        appProperties = props,
                    )
                    val entry = writeThroughUpsert(
                        created.copy(
                            name = rec.name,
                            appProperties = props,
                            size = targetCipher.toByteArray(StandardCharsets.UTF_8).size.toLong(),
                            cached = true,
                        ),
                        targetCipher,
                    )
                    existingByName[entry.name] = entry
                    updatedEntries.add(entry)
                    restoredCount++
                }

                for (rec in plan.toOverwrite) {
                    val existing = existingByName[rec.name] ?: continue
                    val targetCipher = prepareCipherForTargetVault(rec)
                    val props = rec.appProperties?.takeIf { it.isNotEmpty() } ?: existing.appProperties
                    driveApi.updateTextFile(
                        fileId = existing.id,
                        content = targetCipher,
                        appProperties = props,
                    )
                    val entry = writeThroughUpsert(
                        existing.copy(
                            appProperties = props,
                            size = targetCipher.toByteArray(StandardCharsets.UTF_8).size.toLong(),
                            cached = true,
                        ),
                        targetCipher,
                    )
                    val idx = updatedEntries.indexOfFirst { it.id == existing.id }
                    if (idx >= 0) updatedEntries[idx] = entry
                    restoredCount++
                }

                wipeCharArray(pendingBackupFilePassword)
                pendingBackupFilePassword = null
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        entries = updatedEntries,
                        backupRestoreState = BackupRestoreDialogState(),
                        toastMessage = "Restored $restoredCount note(s) (${plan.skipped.size} skipped)",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        backupRestoreState = it.backupRestoreState.copy(
                            isWorking = false,
                            error = e.message ?: "Could not restore backup.",
                        ),
                    )
                }
            }
        }
    }

    fun openCsvImportDialog() {
        onUserActivity()
        _uiState.update { it.copy(csvImportState = CsvImportDialogState(isOpen = true)) }
    }

    fun closeCsvImportDialog() {
        _uiState.update { it.copy(csvImportState = CsvImportDialogState()) }
    }

    fun loadCsvForImport(fileName: String, csvText: String) {
        onUserActivity()
        viewModelScope.launch {
            try {
                val preview = withContext(Dispatchers.Default) {
                    CsvImporter.parsePasswordManagerCsv(csvText)
                }
                _uiState.update {
                    it.copy(
                        csvImportState = CsvImportDialogState(
                            isOpen = true,
                            fileName = fileName,
                            preview = preview,
                            selectedRecordIds = preview.records.map { r -> r.id }.toSet(),
                            isImporting = false,
                            error = null,
                        ),
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        csvImportState = CsvImportDialogState(
                            isOpen = true,
                            fileName = fileName,
                            preview = null,
                            selectedRecordIds = emptySet(),
                            isImporting = false,
                            error = e.message ?: "Could not parse CSV file.",
                        ),
                    )
                }
            }
        }
    }

    fun toggleCsvRecordSelection(recordId: String) {
        _uiState.update { cur ->
            val selected = cur.csvImportState.selectedRecordIds
            val next = if (recordId in selected) selected - recordId else selected + recordId
            cur.copy(csvImportState = cur.csvImportState.copy(selectedRecordIds = next))
        }
    }

    fun selectAllCsvRecords(selectAll: Boolean) {
        _uiState.update { cur ->
            val allIds = if (selectAll) {
                cur.csvImportState.preview?.records?.map { it.id }?.toSet().orEmpty()
            } else {
                emptySet()
            }
            cur.copy(csvImportState = cur.csvImportState.copy(selectedRecordIds = allIds))
        }
    }

    fun executeCsvImport() {
        onUserActivity()
        val state = _uiState.value
        val dialog = state.csvImportState
        val preview = dialog.preview ?: return
        val selectedRecords = preview.records.filter { it.id in dialog.selectedRecordIds }
        if (selectedRecords.isEmpty()) return
        val fp = filePasswordChars ?: return
        val isOfflineImport = state.mode == VaultMode.OFFLINE
        val folders = vaultFolders
        if (isOfflineImport && !state.canEditOffline) return
        if (!isOfflineImport && folders == null) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Importing ${selectedRecords.size} login(s)...",
                    csvImportState = dialog.copy(isImporting = true, error = null),
                )
            }
            try {
                val existingNames = state.entries.map { it.name }.toMutableSet()
                val createdEntries = mutableListOf<DriveFileEntry>()
                for (rec in selectedRecords) {
                    val safeName = resolveUniqueNameForFlush(
                        desired = stripExtension(rec.title).ifBlank { "Imported Login" },
                        existingNames = existingNames,
                    )
                    existingNames.add(safeName)
                    val html = CsvImporter.formatRecordAsHtml(rec)
                    val cipher = withContext(Dispatchers.Default) {
                        crypto.encryptData(html, fp)
                    }
                    val cipherBytes = cipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                    val props = NoteExport.newNoteMeta(sensitive = false)
                    val entry = if (isOfflineImport) {
                        val tempId = "offline-${UUID.randomUUID()}"
                        val now = clock()
                        val baseCsvEntry = DriveFileEntry(
                            id = tempId,
                            name = safeName,
                            appProperties = props,
                            modifiedTime = Instant.ofEpochMilli(now).toString(),
                            size = cipherBytes,
                            cached = true,
                            pendingOfflineSync = true,
                        )
                        val cached = localVault.cacheUpsertedNote(
                            filePassword = fp,
                            entry = baseCsvEntry,
                            cipher = cipher,
                            settingsJson = state.settings,
                            accountKey = activeAccountKey,
                        )
                        localVault.enqueueOfflineOutboxOp(
                            op = OfflineOutboxOp(
                                opId = UUID.randomUUID().toString(),
                                accountKey = activeAccountKey,
                                opType = OfflineOutboxOp.OP_CREATE,
                                noteId = tempId,
                                noteName = safeName,
                                cipher = cipher,
                                createdAt = now,
                                updatedAt = now,
                            ),
                            filePassword = fp,
                            accountKey = activeAccountKey,
                        )
                        cached ?: baseCsvEntry
                    } else {
                        val created = driveApi.createTextFile(
                            name = safeName,
                            content = cipher,
                            parentId = folders!!.entries,
                            appProperties = props,
                        )
                        writeThroughUpsert(
                            created.copy(
                                name = safeName,
                                appProperties = props,
                                size = cipherBytes,
                                cached = true,
                            ),
                            cipher,
                        )
                    }
                    createdEntries.add(entry)
                }

                val pendingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries + createdEntries,
                        pendingOutboxCount = pendingOutbox,
                        csvImportState = CsvImportDialogState(),
                        toastMessage = "Imported ${createdEntries.size} login note(s) from ${preview.dialect.displayName}",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        csvImportState = it.csvImportState.copy(
                            isImporting = false,
                            error = e.message ?: "Could not import CSV entries.",
                        ),
                    )
                }
            }
        }
    }

    // =========================================================================
    // Wave 3: Brute-Force Lockout, Override .key, Intrusion Alert & Panic Duress
    // =========================================================================

    private suspend fun loadLocalLockoutRecord(accountKey: String): LockoutRecord {
        val rawJson = runCatching { localVault.getLockoutRecordJson(accountKey) }.getOrNull()
        val parsed = LockoutManager.parseDriveLockout(rawJson)
        if (parsed != null) return parsed
        val localState = runCatching { localVault.getLockoutState(accountKey) }.getOrNull()
        return if (localState != null) {
            LockoutManager.fromLocalStateRecord(
                local = localState,
                defaultSource = "android",
                deviceHint = currentAndroidDeviceDescriptor().label,
            )
        } else {
            LockoutManager.createEmptyLockoutRecord()
        }
    }

    private suspend fun persistLocalLockoutRecord(record: LockoutRecord, accountKey: String) {
        val norm = LockoutManager.normalizeLockoutRecord(record)
        val localState = LockoutManager.toLocalStateRecord(norm, accountKey)
        val json = LockoutManager.serializeDriveLockout(norm)
        runCatching { localVault.saveLockoutState(localState) }
        runCatching { localVault.saveLockoutRecordJson(json, accountKey) }
    }

    private fun buildLockoutUiState(
        record: LockoutRecord,
        isOnline: Boolean,
        hasOverride: Boolean = cachedOverrideVerifier != null,
        hasDuress: Boolean = false,
        requireOverrideOnNewDevice: Boolean = _uiState.value.settings.requireOverrideOnNewDevice,
        generatedOverrideKey: String? = null,
    ): LockoutUiState {
        val nowMs = clock()
        val remainingMs = LockoutManager.getRemainingCooldownMs(record, nowMs)
        val copy = LockoutManager.buildPrivacySafeMessage(record, isOnline = isOnline, nowMs = nowMs)
        return LockoutUiState(
            failedAttempts = record.failedAttempts,
            locked = record.locked,
            lockedAt = record.lockedAt,
            cooldownUntilMs = record.cooldownUntil,
            cooldownRemainingMs = remainingMs,
            displayCopy = copy,
            hasOverrideKeyConfigured = hasOverride,
            requireOverrideOnNewDevice = requireOverrideOnNewDevice,
            hasDuressPasswordConfigured = hasDuress,
            intrusionEvents = record.failedEvents,
            generatedOverrideKey = generatedOverrideKey,
        )
    }

    private fun startLockoutCooldownTicker(record: LockoutRecord, isOnline: Boolean) {
        lockoutCooldownJob?.cancel()
        val remaining = LockoutManager.getRemainingCooldownMs(record, clock())
        if (remaining <= 0L) return
        lockoutCooldownJob = viewModelScope.launch {
            while (true) {
                val left = LockoutManager.getRemainingCooldownMs(cachedLockoutRecord, clock())
                val copy = LockoutManager.buildPrivacySafeMessage(cachedLockoutRecord, isOnline = isOnline, nowMs = clock())
                _uiState.update { cur ->
                    cur.copy(
                        lockout = cur.lockout.copy(
                            cooldownRemainingMs = left,
                            displayCopy = copy,
                        ),
                    )
                }
                if (left <= 0L) break
                delay(cooldownTickMs.coerceAtLeast(10L))
            }
        }
    }

    private suspend fun checkAndExecuteDuressIfMatched(candidate: String): Boolean {
        if (candidate.isEmpty()) return false
        val chars = candidate.toCharArray()
        return try {
            checkAndExecuteDuressIfMatched(chars)
        } finally {
            Arrays.fill(chars, '\u0000')
        }
    }

    private suspend fun checkAndExecuteDuressIfMatched(candidate: CharArray): Boolean {
        if (candidate.isEmpty()) return false
        val lockoutScope = effectiveLockoutScope()
        val duressCipher = runCatching { localVault.getDuressCipher(lockoutScope) }.getOrNull()
        if (duressCipher.isNullOrBlank()) return false
        val matched = withContext(Dispatchers.Default) {
            LockoutManager.verifyDuressPassword(duressCipher, candidate, crypto)
        }
        if (!matched) return false

        // Panic / Duress matched: silently shred ALL local device state while leaving Google Drive untouched!
        autofillBridge.clearAll()
        passkeySessionBridge.clearSession()
        val result = LockoutManager.executeDuressSilentWipe(
            wipeLocalVault = {
                localVault.forgetAllDevices(clearLockout = true)
                biometricKeyDeleter()
                val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                    .getOrDefault(_uiState.value.localSecurityPrefs)
                val resetPrefs = currentPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
                runCatching { localVault.saveLocalSecurityPrefs(resetPrefs) }
                _uiState.update { it.copy(localSecurityPrefs = resetPrefs, biometricEnrolled = false) }
            },
            clearLockoutStates = {
                cachedLockoutRecord = LockoutManager.createEmptyLockoutRecord()
                cachedOverrideVerifier = null
            },
            clearOverrideAuth = {
                cachedBiometricIvB64 = null
                escapeHatchSession.invalidate()
            },
            clearClipboard = { clipboard.clearOnLock() },
            wipeEphemeralFiles = { withContext(Dispatchers.IO) { sweepEphemeralFiles() } },
        )
        logout(forceLogin = true, notice = result.neutralMessage)
        return true
    }

    private suspend fun handleMasterPasswordFailure(
        isOffline: Boolean,
        threshold: Int,
        folders: VaultFolders?,
        source: String,
    ) {
        val nowMs = clock()
        val lockoutScope = effectiveLockoutScope()
        val localBefore = loadLocalLockoutRecord(lockoutScope)
        var base = LockoutManager.mergeLockoutRecords(cachedLockoutRecord, localBefore)
        if (!isOffline && folders != null) {
            val remoteFile = runCatching { driveApi.readLockoutFile(folders.config) }.getOrNull()
            if (remoteFile != null) {
                lockoutFileExistedOnDrive = true
                base = LockoutManager.mergeLockoutRecords(base, LockoutManager.fromDriveLockoutFile(remoteFile))
            }
        }

        val outcome = LockoutManager.applyFailedAttempt(
            record = base,
            source = source,
            threshold = threshold,
            nowMs = nowMs,
            deviceHint = currentAndroidDeviceDescriptor().label,
        )
        cachedLockoutRecord = outcome.record
        persistLocalLockoutRecord(outcome.record, lockoutScope)

        if (!isOffline && folders != null) {
            runCatching {
                driveApi.upsertLockoutFile(
                    configFolderId = folders.config,
                    json = LockoutManager.toDriveLockoutFile(
                        record = outcome.record,
                        maxAttempts = threshold,
                        deviceLabel = currentAndroidDeviceDescriptor().label,
                    ),
                )
                lockoutFileExistedOnDrive = true
            }
        }

        var localVaultWiped = false
        if (outcome.shouldWipeLocalVault && activeLockoutScopeOverride == null) {
            runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
            cachedBiometricIvB64 = null
            localVaultWiped = true
        }

        val copy = LockoutManager.buildPrivacySafeMessage(
            record = outcome.record,
            isOnline = !isOffline,
            nowMs = nowMs,
        )
        if (outcome.cooldownMs > 0L && !outcome.record.locked) {
            startLockoutCooldownTicker(outcome.record, isOnline = !isOffline)
        }
        val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
        val hasDuress = !runCatching { localVault.getDuressCipher(lockoutScope) }.getOrNull().isNullOrBlank()
        val lockoutUi = buildLockoutUiState(
            record = outcome.record,
            isOnline = !isOffline,
            hasOverride = cachedOverrideVerifier != null,
            hasDuress = hasDuress,
            requireOverrideOnNewDevice = _uiState.value.settings.requireOverrideOnNewDevice,
        )

        val displayErr = when {
            outcome.record.locked -> copy.body
            copy.cooldownBanner != null -> "${copy.body} ${copy.cooldownBanner}"
            else -> copy.body
        }

        _uiState.update { cur ->
            cur.copy(
                busyMessage = null,
                trustedAccounts = accounts,
                trustedDevice = if (localVaultWiped) false else cur.trustedDevice,
                hasTrustedDeviceMeta = accounts.isNotEmpty(),
                biometricEnrolled = if (localVaultWiped) false else cur.biometricEnrolled,
                lockout = lockoutUi,
                inlineError = displayErr,
            )
        }
    }

    private suspend fun clearActiveLockoutPreservingEvents(
        isOnline: Boolean,
        folders: VaultFolders?,
    ): LockoutRecord {
        lockoutCooldownJob?.cancel()
        lockoutCooldownJob = null
        val lockoutScope = effectiveLockoutScope()
        val cleared = LockoutManager.clearLockoutPreservingEvents(cachedLockoutRecord, nowMs = clock())
        cachedLockoutRecord = cleared
        persistLocalLockoutRecord(cleared, lockoutScope)
        if (isOnline && folders != null) {
            if (cleared.failedEvents.isNotEmpty()) {
                runCatching {
                    driveApi.upsertLockoutFile(
                        configFolderId = folders.config,
                        json = LockoutManager.toDriveLockoutFile(
                            record = cleared,
                            maxAttempts = LockoutManager.resolveMaxFailedAttempts(_uiState.value.settings),
                            deviceLabel = currentAndroidDeviceDescriptor().label,
                        ),
                    )
                    lockoutFileExistedOnDrive = true
                }
            } else if (lockoutFileExistedOnDrive) {
                runCatching { driveApi.deleteLockoutFile(folders.config) }
                lockoutFileExistedOnDrive = false
            }
        }
        return cleared
    }

    fun dismissIntrusionAlert() {
        onUserActivity()
        viewModelScope.launch {
            val dismissed = LockoutManager.dismissIntrusionEvents(cachedLockoutRecord, nowMs = clock())
            cachedLockoutRecord = dismissed
            persistLocalLockoutRecord(dismissed, effectiveLockoutScope())
            val folders = vaultFolders
            if (_uiState.value.mode == VaultMode.ONLINE && folders != null && !dismissed.locked) {
                runCatching { driveApi.deleteLockoutFile(folders.config) }
                lockoutFileExistedOnDrive = false
            }
            _uiState.update { cur ->
                cur.copy(
                    lockout = cur.lockout.copy(intrusionEvents = emptyList()),
                    toastMessage = "Intrusion alert dismissed",
                )
            }
        }
    }

    fun generateAndSaveOverrideKey() {
        onUserActivity()
        val folders = vaultFolders
        if (_uiState.value.mode == VaultMode.OFFLINE || folders == null) {
            _uiState.update { it.copy(toastMessage = "Connect online to generate a Local Override .key.") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Generating 160-bit Override Key...") }
            try {
                val nowMs = clock()
                val (overrideKey, verifier) = withContext(Dispatchers.Default) {
                    val key = LockoutManager.generateOverrideKey()
                    val v = LockoutManager.createOverrideVerifier(key, crypto, nowMs = nowMs)
                    key to v
                }
                val fileObj = OverrideFileJson(
                    schema = OVERRIDE_SCHEMA_V1,
                    salt = "",
                    verifier = verifier,
                    createdAt = nowMs,
                    updatedAt = nowMs,
                )
                driveApi.upsertOverrideFile(folders.config, fileObj)
                cachedOverrideVerifier = verifier
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        lockout = cur.lockout.copy(
                            hasOverrideKeyConfigured = true,
                            generatedOverrideKey = overrideKey,
                        ),
                        toastMessage = "160-bit Local Override Key generated — save your .key file offline",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState(
                            title = "Override Key Error",
                            message = "Could not generate and save Local Override Key right now.",
                        ),
                    )
                }
            }
        }
    }

    fun clearGeneratedOverrideKeyDisplay() {
        _uiState.update { cur ->
            cur.copy(lockout = cur.lockout.copy(generatedOverrideKey = null))
        }
    }

    fun exportOverrideKeyFile(overrideKey: String) {
        onUserActivity()
        val content = runCatching { LockoutManager.buildOverrideKeyFileContent(overrideKey) }.getOrNull() ?: return
        _uiState.update {
            it.copy(
                pendingShareFileEvent = PendingShareFileEvent(
                    fileName = "enotesmgr-override.key",
                    mimeType = "text/plain",
                    content = content,
                    subject = "eNotesMgr Lockout Override Key",
                ),
            )
        }
    }

    fun revokeOverrideKey() {
        onUserActivity()
        val folders = vaultFolders
        if (_uiState.value.mode == VaultMode.OFFLINE || folders == null) {
            _uiState.update { it.copy(toastMessage = "Connect online to revoke your Override Key.") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Revoking Override Key...") }
            try {
                driveApi.deleteOverrideFile(folders.config)
                cachedOverrideVerifier = null
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        lockout = cur.lockout.copy(
                            hasOverrideKeyConfigured = false,
                            generatedOverrideKey = null,
                        ),
                        toastMessage = "Local Override Key revoked",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Override Key Error", "Could not revoke Override Key."),
                    )
                }
            }
        }
    }

    fun unlockLockoutWithOverrideKey(candidateRaw: String) {
        if (candidateRaw.isBlank()) return
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Verifying Override Key...", inlineError = null) }
            val folders = vaultFolders
            val verifier = if (folders != null) {
                runCatching { driveApi.readOverrideFile(folders.config)?.verifier }.getOrNull()
                    ?.takeIf { it.isNotBlank() }
                    ?: cachedOverrideVerifier
            } else {
                cachedOverrideVerifier
            }
            if (verifier.isNullOrBlank()) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "No Local Override Key is configured for this vault. Sign in with Google and use a Recovery Code.",
                    )
                }
                return@launch
            }
            val valid = withContext(Dispatchers.Default) {
                LockoutManager.verifyOverrideKey(verifier, candidateRaw, crypto)
            }
            if (!valid) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = "Invalid Local Override Key.",
                    )
                }
                return@launch
            }

            cachedOverrideVerifier = verifier
            val cleared = clearActiveLockoutPreservingEvents(isOnline = folders != null, folders = folders)
            val acctEmail = _uiState.value.userEmail.ifBlank { _uiState.value.trustedAccountEmail.orEmpty() }
            val lockoutScope = effectiveLockoutScope()
            if (acctEmail.isNotBlank()) {
                runCatching {
                    localVault.setOverrideAuthorized(
                        authorized = true,
                        accountKey = lockoutScope,
                        email = acctEmail,
                    )
                }
            }
            val hasDuress = !runCatching { localVault.getDuressCipher(lockoutScope) }.getOrNull().isNullOrBlank()
            val lockoutUi = buildLockoutUiState(
                record = cleared,
                isOnline = _uiState.value.mode == VaultMode.ONLINE,
                hasOverride = true,
                hasDuress = hasDuress,
                requireOverrideOnNewDevice = _uiState.value.settings.requireOverrideOnNewDevice,
            )
            _uiState.update { cur ->
                cur.copy(
                    busyMessage = null,
                    inlineError = null,
                    lockout = lockoutUi,
                    toastMessage = "Lockout cleared with Local Override Key — enter your Master Password",
                )
            }
        }
    }

    fun setDuressPassword(
        duressPassword: String,
        currentMasterPassword: String,
    ) {
        onUserActivity()
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Verifying Master Password...", inlineError = null) }
            val masterOk = if (_uiState.value.mode == VaultMode.ONLINE && vaultFolders != null) {
                verifyMasterPasswordAgainstDrive(currentMasterPassword)
            } else {
                val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                val chars = currentMasterPassword.toCharArray()
                try {
                    meta != null && withContext(Dispatchers.Default) {
                        runCatching { crypto.decryptData(meta.configCipher, chars).isNotBlank() }.getOrDefault(false)
                    }
                } finally {
                    Arrays.fill(chars, '\u0000')
                }
            }
            if (!masterOk) {
                _uiState.update {
                    it.copy(busyMessage = null, inlineError = "Incorrect current Master Password.")
                }
                return@launch
            }

            val validationError = LockoutManager.validateDuressPassword(duressPassword, currentMasterPassword)
            if (validationError != null) {
                _uiState.update { it.copy(busyMessage = null, inlineError = validationError) }
                return@launch
            }

            try {
                val verifier = withContext(Dispatchers.Default) {
                    LockoutManager.createDuressVerifier(
                        duressPassword = duressPassword,
                        crypto = crypto,
                        masterPassword = currentMasterPassword,
                        nowMs = clock(),
                    )
                }
                // Stored STRICTLY locally — NEVER synced to Google Drive!
                localVault.saveDuressCipher(verifier, activeAccountKey)
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        inlineError = null,
                        lockout = cur.lockout.copy(hasDuressPasswordConfigured = true),
                        toastMessage = "Local Panic / Duress password saved on this device",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        inlineError = e.message ?: "Could not configure Panic / Duress password.",
                    )
                }
            }
        }
    }

    fun clearDuressPassword() {
        onUserActivity()
        viewModelScope.launch {
            runCatching { localVault.saveDuressCipher(null, activeAccountKey) }
            _uiState.update { cur ->
                cur.copy(
                    lockout = cur.lockout.copy(hasDuressPasswordConfigured = false),
                    toastMessage = "Local Panic / Duress password removed",
                )
            }
        }
    }

    // =========================================================================
    // Wave 3: Interactive Login Mapper & Batch Login Converter (#35 / v17)
    // =========================================================================

    fun openInteractiveLoginConverterForCurrentNote() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (open.viewMode != NoteViewMode.RICH_TEXT) {
            _uiState.update { it.copy(toastMessage = "Only rich-text notes can be converted to Login Template.") }
            return
        }
        val currentHtml = HtmlCodec.serializeBlocksToHtml(open.blocks)
        openInteractiveLoginConverterForEntry(
            entryId = open.id,
            entryName = open.name,
            sourceHtml = currentHtml,
        )
    }

    fun openInteractiveLoginConverterForEntry(
        entryId: String,
        entryName: String,
        sourceHtml: String,
    ) {
        onUserActivity()
        val mapper = InteractiveLoginMapper(sourceHtml = sourceHtml, noteTitle = entryName)
        activeLoginMapper = mapper
        val snap = mapper.getState()
        val preview = mapper.buildConvertedHtml(preserveVerbatimBlock = true)
        _uiState.update { cur ->
            cur.copy(
                loginConverterState = InteractiveLoginConverterState(
                    isOpen = true,
                    noteId = entryId,
                    noteName = entryName,
                    mapperState = snap,
                    previewHtml = preview,
                    preserveVerbatimOriginal = true,
                    error = null,
                ),
            )
        }
    }

    fun closeInteractiveLoginConverter() {
        activeLoginMapper = null
        _uiState.update { it.copy(loginConverterState = InteractiveLoginConverterState()) }
    }

    private fun emitLoginMapperSnapshot(error: String? = null) {
        val mapper = activeLoginMapper ?: return
        val preserve = _uiState.value.loginConverterState.preserveVerbatimOriginal
        val snap = mapper.getState()
        val preview = mapper.buildConvertedHtml(preserveVerbatimBlock = preserve)
        _uiState.update { cur ->
            cur.copy(
                loginConverterState = cur.loginConverterState.copy(
                    mapperState = snap,
                    previewHtml = preview,
                    error = error,
                ),
            )
        }
    }

    fun setLoginMapperActiveEntry(index: Int) {
        val mapper = activeLoginMapper ?: return
        mapper.setActiveEntry(index)
        emitLoginMapperSnapshot()
    }

    fun addLoginMapperEntry() {
        val mapper = activeLoginMapper ?: return
        mapper.addEntry()
        emitLoginMapperSnapshot()
    }

    fun removeLoginMapperEntry(index: Int) {
        val mapper = activeLoginMapper ?: return
        mapper.removeEntry(index)
        emitLoginMapperSnapshot()
    }

    fun updateLoginMapperField(entryIndex: Int, field: LoginFieldSlot, value: String) {
        val mapper = activeLoginMapper ?: return
        mapper.updateFieldManually(entryIndex, field, value)
        emitLoginMapperSnapshot()
    }

    fun assignLoginMapperBlock(blockIndex: Int, field: LoginFieldSlot, entryIndex: Int? = null) {
        val mapper = activeLoginMapper ?: return
        val targetEntry = entryIndex ?: mapper.activeEntryIndex
        val result = mapper.assignWholeBlock(blockIndex = blockIndex, entryIndex = targetEntry, field = field)
        emitLoginMapperSnapshot(error = if (result.ok) null else "Could not assign selected line.")
    }

    fun assignLoginMapperSelection(
        selectedText: String,
        field: LoginFieldSlot,
        sourceLineIndex: Int? = null,
        entryIndex: Int? = null,
    ) {
        val mapper = activeLoginMapper ?: return
        val targetEntry = entryIndex ?: mapper.activeEntryIndex
        val result = mapper.assignSelectionToField(
            loginIndex = targetEntry,
            field = field,
            selectedText = selectedText,
            sourceLineIndex = sourceLineIndex,
        )
        emitLoginMapperSnapshot(error = if (result.ok) null else "Select non-empty text to assign.")
    }

    fun returnLoginMapperBlockToNotes(blockIndex: Int) {
        val mapper = activeLoginMapper ?: return
        mapper.returnBlockToNotes(blockIndex)
        emitLoginMapperSnapshot()
    }

    fun undoLoginMapper() {
        val mapper = activeLoginMapper ?: return
        if (mapper.undo()) {
            emitLoginMapperSnapshot()
        }
    }

    fun resetLoginMapperToAutoDetected() {
        val mapper = activeLoginMapper ?: return
        mapper.resetToAutoDetected()
        emitLoginMapperSnapshot()
    }

    fun setLoginMapperPreserveOriginal(preserve: Boolean) {
        val mapper = activeLoginMapper ?: return
        val preview = mapper.buildConvertedHtml(preserveVerbatimBlock = preserve)
        _uiState.update { cur ->
            cur.copy(
                loginConverterState = cur.loginConverterState.copy(
                    preserveVerbatimOriginal = preserve,
                    previewHtml = preview,
                ),
            )
        }
    }

    fun applyInteractiveLoginConversion() {
        onUserActivity()
        val mapper = activeLoginMapper ?: return
        val convState = _uiState.value.loginConverterState
        val state = _uiState.value
        val fp = filePasswordChars ?: return
        if (!state.canEditInCurrentMode) {
            _uiState.update {
                it.copy(loginConverterState = convState.copy(error = "Connect online or trust this device to save."))
            }
            return
        }

        val convertedHtml = mapper.buildConvertedHtml(preserveVerbatimBlock = convState.preserveVerbatimOriginal)
        if (convertedHtml.isBlank()) {
            _uiState.update {
                it.copy(loginConverterState = convState.copy(error = "Nothing to convert — assign at least one field."))
            }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Converting note to Login Template...") }
            try {
                val targetId = convState.noteId
                val targetEntry = state.entries.firstOrNull { it.id == targetId }
                val isCurrentlyOpen = state.openNote?.id == targetId
                val isSensitiveTarget = if (isCurrentlyOpen) {
                    state.openNote?.isSensitive == true
                } else {
                    targetEntry?.appProperties?.get("Sensitive") == "yes"
                }

                val savedEntry = persistConvertedNoteHtml(
                    noteId = targetId,
                    noteName = convState.noteName,
                    convertedHtml = convertedHtml,
                    existingEntry = targetEntry,
                    existingMeta = if (isCurrentlyOpen) state.openNote?.meta.orEmpty() else targetEntry?.appProperties.orEmpty(),
                    isSensitive = isSensitiveTarget,
                    fp = fp,
                )

                activeLoginMapper = null
                val convertedBlocks = HtmlCodec.parseHtmlToBlocks(convertedHtml)
                val canonicalHtml = HtmlCodec.serializeBlocksToHtml(convertedBlocks)
                val canonicalHash = crypto.sha256Hex(canonicalHtml)
                val smart = buildRichTextSmartSnapshot(convertedBlocks, canonicalHtml)
                val pendingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)

                if (isCurrentlyOpen) {
                    savedContentHtml = canonicalHtml
                    savedContentHash = canonicalHash
                    clearEditorHistory()
                    runCatching { localVault.deleteEditDraft(targetId, activeAccountKey) }
                }

                _uiState.update { cur ->
                    val nextEntries = cur.entries.map { if (it.id == targetId) savedEntry else it }
                    val nextBatchReport = cur.batchLoginState.report?.let { rep ->
                        rep.copy(candidates = rep.candidates.filterNot { c -> c.entryId == targetId })
                    }
                    cur.copy(
                        busyMessage = null,
                        entries = nextEntries,
                        pendingOutboxCount = pendingOutbox,
                        loginConverterState = InteractiveLoginConverterState(),
                        batchLoginState = cur.batchLoginState.copy(
                            report = nextBatchReport,
                            selectedEntryIds = cur.batchLoginState.selectedEntryIds - targetId,
                        ),
                        openNote = if (cur.openNote?.id == targetId) {
                            cur.openNote.copy(
                                meta = savedEntry.appProperties,
                                cached = savedEntry.cached,
                                localKey = savedEntry.localKey,
                                approxBytes = savedEntry.size,
                                blocks = convertedBlocks,
                                isDirty = false,
                                canUndo = false,
                                canRedo = false,
                                quickCopyLines = smart.quickCopyLines,
                                quickCopyFields = smart.quickCopyFields,
                                loginCombo = smart.loginCombo,
                                loginRelay = smart.loginRelay,
                                activeRelayStepIndex = 0,
                                inlineTags = smart.inlineTags,
                                wikiLinks = smart.wikiLinks,
                                headings = smart.headings,
                                wifiBlock = smart.wifiBlock,
                                invalidLuhnCards = smart.invalidLuhnCards,
                                embeddedPdfs = smart.embeddedPdfs,
                                pairedIdImages = smart.pairedIdImages,
                                rotatablePasswords = smart.rotatablePasswords,
                                checklistProgress = smart.checklistProgress,
                                recoverableDraft = null,
                            )
                        } else {
                            cur.openNote
                        },
                        toastMessage = "Converted \"${convState.noteName}\" to Login Template",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        loginConverterState = it.loginConverterState.copy(
                            error = e.message ?: "Could not save converted note.",
                        ),
                    )
                }
            }
        }
    }

    fun openBatchLoginConverter() {
        onUserActivity()
        if (filePasswordChars == null) return
        batchLoginJob?.cancel()
        batchLoginJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    batchLoginState = BatchLoginConverterState(
                        isOpen = true,
                        isScanning = true,
                    ),
                )
            }
            try {
                val entriesSnapshot = _uiState.value.entries
                val trashedIds = _uiState.value.settings.trashedNotes.keys
                val scanInputs = mutableListOf<VaultLoginScanInput>()

                for (entry in entriesSnapshot) {
                    val isSensMeta = entry.appProperties["Sensitive"] == "yes"
                    val fileType = entry.appProperties["FileType"]?.lowercase().orEmpty()
                    val isBinaryMeta = fileType.isNotEmpty() && fileType != "richtext"
                    if (isSensMeta) {
                        // Locked Sensitive Notes are strictly NEVER scanned or decrypted during batch scan!
                        scanInputs.add(
                            VaultLoginScanInput(
                                id = entry.id,
                                name = entry.name,
                                content = "",
                                isSensitive = true,
                                isSensitiveUnlocked = false,
                                isBinary = isBinaryMeta,
                                fileType = fileType.ifEmpty { "richtext" },
                                isTrashed = entry.id in trashedIds,
                            ),
                        )
                        continue
                    }
                    if (isBinaryMeta) {
                        scanInputs.add(
                            VaultLoginScanInput(
                                id = entry.id,
                                name = entry.name,
                                content = "",
                                isSensitive = false,
                                isBinary = true,
                                fileType = fileType,
                                isTrashed = entry.id in trashedIds,
                            ),
                        )
                        continue
                    }
                    val decrypted = decryptNormalNoteBody(entry)
                    if (decrypted == null) continue
                    val (isSensEnvelope, bodyHtml) = decrypted
                    if (isSensEnvelope) {
                        scanInputs.add(
                            VaultLoginScanInput(
                                id = entry.id,
                                name = entry.name,
                                content = "",
                                isSensitive = true,
                                isSensitiveUnlocked = false,
                                isTrashed = entry.id in trashedIds,
                            ),
                        )
                        continue
                    }
                    val inferredBinary = NoteExport.inferNoteType(bodyHtml) != "richtext"
                    scanInputs.add(
                        VaultLoginScanInput(
                            id = entry.id,
                            name = entry.name,
                            content = bodyHtml,
                            isSensitive = false,
                            isBinary = inferredBinary,
                            fileType = if (inferredBinary) "file" else "richtext",
                            isTrashed = entry.id in trashedIds,
                        ),
                    )
                }

                val report = withContext(Dispatchers.Default) {
                    LoginParser.scanEntriesForLoginConversion(scanInputs)
                }
                val defaultSelected = report.candidates
                    .filter { it.confidence == LoginConfidence.HIGH || it.confidence == LoginConfidence.MEDIUM }
                    .map { it.entryId }
                    .toSet()

                _uiState.update {
                    it.copy(
                        batchLoginState = BatchLoginConverterState(
                            isOpen = true,
                            isScanning = false,
                            report = report,
                            selectedEntryIds = defaultSelected,
                        ),
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        batchLoginState = BatchLoginConverterState(
                            isOpen = true,
                            isScanning = false,
                            error = e.message ?: "Could not scan vault notes.",
                        ),
                    )
                }
            }
        }
    }

    fun closeBatchLoginConverter() {
        batchLoginJob?.cancel()
        batchLoginJob = null
        _uiState.update { it.copy(batchLoginState = BatchLoginConverterState()) }
    }

    fun toggleBatchLoginCandidate(entryId: String) {
        _uiState.update { cur ->
            val selected = cur.batchLoginState.selectedEntryIds
            val next = if (entryId in selected) selected - entryId else selected + entryId
            cur.copy(batchLoginState = cur.batchLoginState.copy(selectedEntryIds = next))
        }
    }

    fun selectAllBatchLoginCandidates(selectAll: Boolean) {
        _uiState.update { cur ->
            val ids = if (selectAll) {
                cur.batchLoginState.report?.candidates?.map { it.entryId }?.toSet().orEmpty()
            } else {
                emptySet()
            }
            cur.copy(batchLoginState = cur.batchLoginState.copy(selectedEntryIds = ids))
        }
    }

    fun openBatchCandidateInInteractiveMapper(entryId: String) {
        val candidate = _uiState.value.batchLoginState.report?.candidates
            ?.firstOrNull { it.entryId == entryId }
            ?: return
        openInteractiveLoginConverterForEntry(
            entryId = candidate.entryId,
            entryName = candidate.entryName,
            sourceHtml = candidate.sourceHtml,
        )
    }

    fun executeBatchLoginConversion() {
        onUserActivity()
        val state = _uiState.value
        val batch = state.batchLoginState
        val report = batch.report ?: return
        val targets = report.candidates.filter { it.entryId in batch.selectedEntryIds }
        if (targets.isEmpty()) return
        val fp = filePasswordChars ?: return
        if (!state.canEditInCurrentMode) {
            _uiState.update {
                it.copy(batchLoginState = batch.copy(error = "Connect online or trust this device to convert notes."))
            }
            return
        }

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Converting ${targets.size} note(s)...",
                    batchLoginState = batch.copy(isConverting = true, error = null),
                )
            }
            try {
                val updatedMap = mutableMapOf<String, DriveFileEntry>()
                for (cand in targets) {
                    val existing = _uiState.value.entries.firstOrNull { it.id == cand.entryId } ?: continue
                    val convertedHtml = cand.plan.html
                    val savedEntry = persistConvertedNoteHtml(
                        noteId = cand.entryId,
                        noteName = cand.entryName,
                        convertedHtml = convertedHtml,
                        existingEntry = existing,
                        existingMeta = existing.appProperties,
                        isSensitive = false,
                        fp = fp,
                    )
                    updatedMap[savedEntry.id] = savedEntry
                    if (_uiState.value.openNote?.id == savedEntry.id) {
                        val blocks = HtmlCodec.parseHtmlToBlocks(convertedHtml)
                        val canon = HtmlCodec.serializeBlocksToHtml(blocks)
                        savedContentHtml = canon
                        savedContentHash = crypto.sha256Hex(canon)
                        val smart = buildRichTextSmartSnapshot(blocks, canon)
                        _uiState.update { cur ->
                            cur.copy(
                                openNote = cur.openNote?.copy(
                                    blocks = blocks,
                                    isDirty = false,
                                    quickCopyLines = smart.quickCopyLines,
                                    quickCopyFields = smart.quickCopyFields,
                                    loginCombo = smart.loginCombo,
                                    loginRelay = smart.loginRelay,
                                    rotatablePasswords = smart.rotatablePasswords,
                                    checklistProgress = smart.checklistProgress,
                                ),
                            )
                        }
                    }
                }
                val pendingOutbox = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }.getOrDefault(0)
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries.map { updatedMap[it.id] ?: it },
                        pendingOutboxCount = pendingOutbox,
                        batchLoginState = BatchLoginConverterState(),
                        toastMessage = "Converted ${updatedMap.size} note(s) to Login Template",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        batchLoginState = it.batchLoginState.copy(
                            isConverting = false,
                            error = e.message ?: "Batch conversion failed.",
                        ),
                    )
                }
            }
        }
    }

    private suspend fun persistConvertedNoteHtml(
        noteId: String,
        noteName: String,
        convertedHtml: String,
        existingEntry: DriveFileEntry?,
        existingMeta: Map<String, String>,
        isSensitive: Boolean,
        fp: CharArray,
    ): DriveFileEntry {
        val sealed = if (isSensitive) {
            val notePwd = currentNotePasswordChars
                ?: throw IllegalStateException("Unlock this sensitive note before converting it.")
            withContext(Dispatchers.Default) {
                SensitiveNote.wrapSensitive(crypto.encryptVerified(convertedHtml, notePwd))
            }
        } else {
            convertedHtml
        }
        val outerCipher = withContext(Dispatchers.Default) {
            crypto.encryptData(sealed, fp)
        }
        val updatedProps = NoteExport.updateNoteMeta(existingMeta)
        val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
        val isOfflineSave = _uiState.value.mode == VaultMode.OFFLINE
        val baseEntry = (existingEntry ?: DriveFileEntry(id = noteId, name = noteName)).copy(
            appProperties = updatedProps,
            size = cipherBytes,
            cached = true,
            pendingOfflineSync = isOfflineSave,
        )

        return if (isOfflineSave) {
            val now = clock()
            val cached = localVault.cacheUpsertedNote(
                filePassword = fp,
                entry = baseEntry,
                cipher = outerCipher,
                settingsJson = _uiState.value.settings,
                accountKey = activeAccountKey,
            )
            val existingOps = runCatching { localVault.listOfflineOutboxOps(fp, activeAccountKey) }
                .getOrDefault(emptyList())
            val priorOp = existingOps.lastOrNull { it.noteId == noteId }
            val op = if (priorOp != null && priorOp.opType == OfflineOutboxOp.OP_CREATE) {
                priorOp.copy(noteName = noteName, cipher = outerCipher, updatedAt = now)
            } else {
                OfflineOutboxOp(
                    opId = priorOp?.opId ?: UUID.randomUUID().toString(),
                    accountKey = activeAccountKey,
                    opType = OfflineOutboxOp.OP_UPDATE,
                    noteId = noteId,
                    noteName = noteName,
                    cipher = outerCipher,
                    baseModifiedTime = priorOp?.baseModifiedTime ?: existingEntry?.modifiedTime,
                    baseMd5 = priorOp?.baseMd5 ?: existingEntry?.md5Checksum,
                    createdAt = priorOp?.createdAt ?: now,
                    updatedAt = now,
                )
            }
            localVault.enqueueOfflineOutboxOp(op, fp, activeAccountKey)
            cached ?: baseEntry
        } else {
            driveApi.updateTextFile(
                fileId = noteId,
                content = outerCipher,
                appProperties = updatedProps,
            )
            writeThroughUpsert(baseEntry, outerCipher)
        }
    }

    // =========================================================================
    // Wave 3: Strict PC-Only Trusted Devices Admin Console & Escape Hatch (v18)
    // =========================================================================

    fun invalidateEscapeHatchSession() {
        escapeHatchSession.invalidate()
        refreshDeviceConsoleState()
    }

    fun refreshDeviceConsoleState() {
        viewModelScope.launch {
            val meta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            val browserId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
            val settings = _uiState.value.settings
            // STRICT PC-ONLY INVARIANT: on native Android, ALWAYS pass isAndroidPlatform = true.
            val access = DeviceConsolePolicy.evaluateAdminAccess(
                settings = settings,
                escapeHatchSession = escapeHatchSession,
                browserDeviceId = browserId,
                trustedDeviceId = meta?.deviceId,
                isAndroidPlatform = true,
                isMobileClient = true,
            )
            val devices = DeviceConsolePolicy.listConsoleDevices(
                settings = settings,
                localTrustedDeviceId = meta?.deviceId,
                localBrowserDeviceId = browserId,
            )
            _uiState.update { cur ->
                cur.copy(
                    deviceConsole = cur.deviceConsole.copy(
                        access = access,
                        devices = devices,
                        currentDeviceId = meta?.deviceId,
                        currentBrowserDeviceId = browserId,
                        escapeHatchMethod = escapeHatchSession.activeMethod(),
                    ),
                )
            }
        }
    }

    fun openEscapeHatchDialog() {
        onUserActivity()
        _uiState.update { cur ->
            cur.copy(
                deviceConsole = cur.deviceConsole.copy(
                    showEscapeHatchDialog = true,
                    escapeHatchError = null,
                ),
            )
        }
    }

    fun closeEscapeHatchDialog() {
        _uiState.update { cur ->
            cur.copy(
                deviceConsole = cur.deviceConsole.copy(
                    showEscapeHatchDialog = false,
                    escapeHatchError = null,
                ),
            )
        }
    }

    fun unlockAdminEscapeHatchWithRecoveryCode(recoveryCode: String) {
        onUserActivity()
        val folders = vaultFolders
        val fp = filePasswordChars
        if (_uiState.value.mode == VaultMode.OFFLINE || folders == null || fp == null) {
            _uiState.update { cur ->
                cur.copy(
                    deviceConsole = cur.deviceConsole.copy(
                        escapeHatchError = "Connect online to Google Drive to use Emergency Escape Hatch.",
                    ),
                )
            }
            return
        }

        viewModelScope.launch {
            _uiState.update { cur ->
                cur.copy(
                    busyMessage = "Verifying Recovery Code...",
                    deviceConsole = cur.deviceConsole.copy(escapeHatchError = null),
                )
            }
            try {
                val recoveryFiles = driveApi.listChildren(folders.recovery)
                    .filter { it.name != ONE_RECOVERY_LEFT_MARKER }
                val ciphers = recoveryFiles.map { driveApi.downloadText(it.id) }

                val unlocked = withContext(Dispatchers.Default) {
                    escapeHatchSession.unlockWithRecoveryCode(
                        recoveryCodeRaw = recoveryCode,
                        expectedFilePassword = fp,
                    ) { cleanedCode ->
                        val codeChars = cleanedCode.toCharArray()
                        try {
                            for (cipher in ciphers) {
                                val parsed = runCatching {
                                    val plain = crypto.decryptData(cipher, codeChars)
                                    VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                                        .file_password
                                        .takeIf { it.isNotBlank() }
                                }.getOrNull()
                                if (parsed != null) return@unlockWithRecoveryCode parsed
                            }
                            null
                        } finally {
                            Arrays.fill(codeChars, '\u0000')
                        }
                    }
                }

                if (!unlocked) {
                    _uiState.update { cur ->
                        cur.copy(
                            busyMessage = null,
                            deviceConsole = cur.deviceConsole.copy(
                                escapeHatchError = "Invalid 16-digit Recovery Code.",
                            ),
                        )
                    }
                    return@launch
                }

                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        deviceConsole = cur.deviceConsole.copy(
                            showEscapeHatchDialog = false,
                            escapeHatchError = null,
                        ),
                        toastMessage = "Emergency Escape Hatch unlocked for this session only",
                    )
                }
                refreshDeviceConsoleState()
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        deviceConsole = cur.deviceConsole.copy(
                            escapeHatchError = "Could not verify Recovery Code right now.",
                        ),
                    )
                }
            }
        }
    }

    fun unlockAdminEscapeHatchWithOverrideKey(candidateRaw: String) {
        onUserActivity()
        val folders = vaultFolders
        if (_uiState.value.mode == VaultMode.OFFLINE || folders == null) {
            _uiState.update { cur ->
                cur.copy(
                    deviceConsole = cur.deviceConsole.copy(
                        escapeHatchError = "Connect online to Google Drive to use Emergency Escape Hatch.",
                    ),
                )
            }
            return
        }

        viewModelScope.launch {
            _uiState.update { cur ->
                cur.copy(
                    busyMessage = "Verifying Local Override Key...",
                    deviceConsole = cur.deviceConsole.copy(escapeHatchError = null),
                )
            }
            val verifier = runCatching { driveApi.readOverrideFile(folders.config)?.verifier }.getOrNull()
                ?.takeIf { it.isNotBlank() }
                ?: cachedOverrideVerifier
            if (verifier.isNullOrBlank()) {
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        deviceConsole = cur.deviceConsole.copy(
                            escapeHatchError = "No Local Override Key is configured for this vault. Use a Recovery Code instead.",
                        ),
                    )
                }
                return@launch
            }
            val unlocked = withContext(Dispatchers.Default) {
                escapeHatchSession.unlockWithOverrideKey(verifier, candidateRaw, crypto)
            }
            if (!unlocked) {
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        deviceConsole = cur.deviceConsole.copy(
                            escapeHatchError = "Invalid Local Override Key.",
                        ),
                    )
                }
                return@launch
            }
            cachedOverrideVerifier = verifier
            _uiState.update { cur ->
                cur.copy(
                    busyMessage = null,
                    deviceConsole = cur.deviceConsole.copy(
                        showEscapeHatchDialog = false,
                        escapeHatchError = null,
                    ),
                    toastMessage = "Emergency Escape Hatch unlocked for this session only",
                )
            }
            refreshDeviceConsoleState()
        }
    }

    fun revokeSingleTrustedDevice(targetDeviceId: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val access = DeviceConsolePolicy.evaluateAdminAccess(
            settings = _uiState.value.settings,
            escapeHatchSession = escapeHatchSession,
            isAndroidPlatform = true,
            isMobileClient = true,
        )
        if (!access.allowed) {
            _uiState.update {
                it.copy(
                    alertDialog = AlertDialogState(
                        title = "PC Admin Console Required",
                        message = access.message,
                    ),
                )
            }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Revoking device...") }
            try {
                val localMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                val localBrowserId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
                var mutationError: String? = null
                persistMergedSettingsToDriveAndCache { remote ->
                    val res = DeviceConsolePolicy.revokeSingleDevice(
                        settings = remote,
                        targetDeviceId = targetDeviceId,
                        actorDeviceId = localMeta?.deviceId,
                        actorBrowserDeviceId = localBrowserId,
                        allowSelfRevocation = false,
                        nowMs = clock(),
                    )
                    if (!res.ok || res.settings == null) {
                        mutationError = res.reason
                        remote
                    } else {
                        res.settings
                    }
                }
                if (mutationError != null) {
                    val msg = if (mutationError == "cannot_revoke_self") {
                        "Use \"Forget this device\" to remove the current device."
                    } else {
                        "Could not revoke the selected device."
                    }
                    _uiState.update {
                        it.copy(busyMessage = null, alertDialog = AlertDialogState("Trusted Devices", msg))
                    }
                } else {
                    _uiState.update {
                        it.copy(busyMessage = null, toastMessage = "Device revoked")
                    }
                }
                refreshDeviceConsoleState()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not revoke device right now."),
                    )
                }
            }
        }
    }

    fun renameTrustedDeviceInConsole(targetDeviceId: String, newLabel: String) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val access = DeviceConsolePolicy.evaluateAdminAccess(
            settings = _uiState.value.settings,
            escapeHatchSession = escapeHatchSession,
            isAndroidPlatform = true,
            isMobileClient = true,
        )
        if (!access.allowed) {
            _uiState.update {
                it.copy(
                    alertDialog = AlertDialogState(
                        title = "PC Admin Console Required",
                        message = access.message,
                    ),
                )
            }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Renaming device...") }
            try {
                var renameError: String? = null
                persistMergedSettingsToDriveAndCache { remote ->
                    val res = DeviceConsolePolicy.renameTrustedDevice(remote, targetDeviceId, newLabel)
                    if (!res.ok || res.settings == null) {
                        renameError = res.reason
                        remote
                    } else {
                        res.settings
                    }
                }
                if (renameError != null) {
                    _uiState.update {
                        it.copy(busyMessage = null, toastMessage = "Enter a valid device name.")
                    }
                } else {
                    _uiState.update {
                        it.copy(busyMessage = null, toastMessage = "Device renamed")
                    }
                }
                refreshDeviceConsoleState()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not rename device right now."),
                    )
                }
            }
        }
    }

    fun revokeAllOtherDevicesFromConsole(keepCurrentTrusted: Boolean = true) {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) return
        val access = DeviceConsolePolicy.evaluateAdminAccess(
            settings = _uiState.value.settings,
            escapeHatchSession = escapeHatchSession,
            isAndroidPlatform = true,
            isMobileClient = true,
        )
        if (!access.allowed) {
            _uiState.update {
                it.copy(
                    alertDialog = AlertDialogState(
                        title = "PC Admin Console Required",
                        message = access.message,
                    ),
                )
            }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Revoking all other devices...") }
            try {
                val localMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
                val localBrowserId = runCatching { localVault.getOrCreateBrowserDeviceId() }.getOrNull()
                val (nextSettings, settingsCipher) = readMergeWriteSettingsOnDrive { remote ->
                    DeviceConsolePolicy.revokeAllOtherDevices(
                        settings = remote,
                        keepDeviceId = localMeta?.deviceId,
                        actorBrowserDeviceId = localBrowserId,
                        keepCurrentTrusted = keepCurrentTrusted,
                        nowMs = clock(),
                    ).settings ?: remote.copy(device_epoch = (remote.device_epoch ?: 0) + 1)
                }
                applySettingsToSession(nextSettings)
                _uiState.update { it.copy(settings = nextSettings) }

                val fp = filePasswordChars
                if (keepCurrentTrusted && _uiState.value.trustedDevice && fp != null) {
                    runCatching {
                        localVault.cacheUpdatedSettings(
                            filePassword = fp,
                            settingsCipher = settingsCipher,
                            settingsJson = nextSettings,
                            accountKey = activeAccountKey,
                        )
                    }
                    _uiState.update { it.copy(lastSyncAt = clock()) }
                } else if (!keepCurrentTrusted) {
                    runCatching { localVault.forgetDevice(accountKey = activeAccountKey, preserveOverrideAuth = false) }
                    cachedBiometricIvB64 = null
                    val accounts = runCatching { localVault.listTrustedAccounts() }.getOrDefault(emptyList())
                    _uiState.update {
                        it.copy(
                            trustedAccounts = accounts,
                            trustedDevice = false,
                            hasTrustedDeviceMeta = accounts.isNotEmpty(),
                            trustedAccountEmail = accounts.firstOrNull()?.accountEmail,
                            biometricEnrolled = false,
                            lastSyncAt = null,
                        )
                    }
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        toastMessage = "All other trusted devices revoked",
                    )
                }
                refreshDeviceConsoleState()
                refreshHygieneStats()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not revoke trusted devices right now."),
                    )
                }
            }
        }
    }

    private fun currentAndroidDeviceDescriptor(): AndroidDeviceDescriptor =
        DeviceConsolePolicy.defaultAndroidDeviceInfo(
            model = androidDeviceModel(),
            manufacturer = androidDeviceManufacturer(),
            apiLevel = androidDeviceApiLevel(),
        )

    private fun androidDeviceModel(): String? = runCatching { Build.MODEL?.takeIf { it.isNotBlank() } }.getOrNull()

    private fun androidDeviceManufacturer(): String? =
        runCatching { Build.MANUFACTURER?.takeIf { it.isNotBlank() } }.getOrNull()

    private fun androidDeviceApiLevel(): Int? =
        runCatching { Build.VERSION.SDK_INT.takeIf { it > 0 } }.getOrNull()

    // ---- Internal Helpers ---------------------------------------------------

    private suspend fun persistMergedSettingsToDriveAndCache(
        totpEnabledOverride: Boolean? = null,
        mergeFn: (SettingsJson) -> SettingsJson,
    ): SettingsJson = settingsWriteMutex.withLock {
        val (mergedSettings, cipher) = readMergeWriteSettingsOnDriveLocked(mergeFn)
        applySettingsToSession(mergedSettings)
        val fp = filePasswordChars
        if (_uiState.value.trustedDevice && fp != null) {
            runCatching {
                localVault.cacheUpdatedSettings(
                    filePassword = fp,
                    settingsCipher = cipher,
                    settingsJson = mergedSettings,
                    totpEnabled = totpEnabledOverride,
                    accountKey = activeAccountKey,
                )
            }
        }
        _uiState.update {
            it.copy(
                settings = mergedSettings,
                lastSyncAt = if (it.trustedDevice) clock() else it.lastSyncAt,
            )
        }
        mergedSettings
    }

    private suspend fun writeThroughUpsert(entry: DriveFileEntry, cipher: String): DriveFileEntry {
        val state = _uiState.value
        val fp = filePasswordChars ?: return entry
        if (state.mode == VaultMode.ONLINE && state.trustedDevice) {
            val cachedEntry = runCatching {
                localVault.cacheUpsertedNote(
                    filePassword = fp,
                    entry = entry,
                    cipher = cipher,
                    settingsJson = state.settings,
                    accountKey = activeAccountKey,
                )
            }.getOrNull()
            if (cachedEntry != null) {
                _uiState.update { it.copy(lastSyncAt = clock()) }
                return cachedEntry
            }
        }
        return entry
    }

    private fun installAccountVerifiedRefreshHandler() {
        driveApi.setAuthRefreshHandler {
            val expectedEmail = _uiState.value.userEmail.trim()
            val expectedAccount = expectedEmail.takeIf { it.isNotEmpty() }?.let {
                runCatching { Account(it, GoogleDriveAuthManager.GOOGLE_ACCOUNT_TYPE) }.getOrNull()
            }
            val freshToken = (
                authManagerSilentRefreshOverride?.invoke(appContext, expectedAccount)
                    ?: authManager.silentRefreshAccessToken(appContext, expectedAccount)
                ) ?: return@setAuthRefreshHandler null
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
        autofillBridge.updateSessionTimeoutSeconds(settings.session_timeout_seconds)
    }

    private fun recordRecentNote(noteId: String) {
        _uiState.update { state ->
            val updated = (listOf(noteId) + state.recentNoteIds.filterNot { it == noteId })
                .take(MAX_RECENT_NOTES)
            state.copy(recentNoteIds = updated)
        }
    }

    private fun clearOpenNoteState() {
        val closingOpen = _uiState.value.openNote
        closeCharacterGrid()
        draftSaveJob?.cancel()
        draftSaveJob = null
        backlinksJob?.cancel()
        backlinksJob = null
        cancelSecretRevealTimers()
        clearEditorHistory()
        activeRemoteConflictEntry = null
        openNoteLoadedModifiedTime = null
        setCurrentNotePassword(null)
        sessionSecurity.setSensitiveNoteOpen(false)
        savedContentHtml = null
        savedContentHash = null
        _uiState.update {
            val nextFilterCats = if (closingOpen?.isSensitive == true) {
                it.smartFilterCategoriesByNoteId - closingOpen.id
            } else {
                it.smartFilterCategoriesByNoteId
            }
            val nextAuthState = if (closingOpen?.isSensitive == true) {
                it.authenticatorHubState.copy(
                    entries = it.authenticatorHubState.entries.filterNot { e -> e.isFromSensitive },
                )
            } else {
                it.authenticatorHubState
            }
            it.copy(
                openNote = null,
                revisionsState = null,
                backlinksState = BacklinksState(),
                remoteEditConflictNotice = null,
                smartFilterCategoriesByNoteId = nextFilterCats,
                authenticatorHubState = nextAuthState,
            )
        }
    }

    private fun buildRichTextSmartSnapshot(
        blocks: List<NoteBlock>,
        canonicalHtml: String,
    ): RichTextSmartSnapshot {
        val quickCopyLines = HtmlCodec.extractQuickCopyLines(blocks)
        val plainText = HtmlCodec.extractPlainText(canonicalHtml)
        val quickCopyFields = runCatching { SmartNoteParser.extractQuickCopyFields(canonicalHtml) }
            .getOrDefault(emptyList())
        val loginCombo = runCatching { SmartNoteParser.detectLoginComboFromHtml(canonicalHtml) }
            .getOrNull()
        val loginRelay = runCatching { SmartNoteParser.buildLoginRelaySequenceFromFields(quickCopyFields) }
            .getOrDefault(LoginRelaySequence(emptyList()))
        val inlineTags = runCatching { SmartNoteParser.extractInlineTags(canonicalHtml) }
            .getOrDefault(emptyList())
        val wikiLinks = runCatching { SmartNoteParser.extractWikiLinks(plainText) }
            .getOrDefault(emptyList())
        val headings = runCatching { SmartNoteParser.extractNoteHeadings(canonicalHtml) }
            .getOrDefault(emptyList())
        val wifiBlock = runCatching { SmartNoteParser.detectWifiBlock(plainText) }
            .getOrNull()
        val invalidLuhnCards = runCatching { SmartNoteParser.findInvalidLuhnCards(plainText) }
            .getOrDefault(emptyList())
        val embeddedPdfs = runCatching { InRamPdfHelper.extractEmbeddedPdfs(canonicalHtml) }
            .getOrDefault(emptyList())
        val pairedIdImages = runCatching { InRamPdfHelper.extractPairedIdImages(blocks) }
            .getOrDefault(emptyList())
        val rotatablePasswords = runCatching { SmartNoteParser.findRotatablePasswords(canonicalHtml) }
            .getOrDefault(emptyList())
        val checklistProgress = SmartNoteParser.countChecklistProgress(blocks)

        return RichTextSmartSnapshot(
            quickCopyLines = quickCopyLines,
            quickCopyFields = quickCopyFields,
            loginCombo = loginCombo,
            loginRelay = loginRelay,
            inlineTags = inlineTags,
            wikiLinks = wikiLinks,
            headings = headings,
            wifiBlock = wifiBlock,
            invalidLuhnCards = invalidLuhnCards,
            embeddedPdfs = embeddedPdfs,
            pairedIdImages = pairedIdImages,
            rotatablePasswords = rotatablePasswords,
            checklistProgress = checklistProgress,
        )
    }

    private fun scheduleEditDraftSave(
        noteId: String,
        noteName: String,
        contentHtml: String,
        baseHash: String?,
    ) {
        val open = _uiState.value.openNote ?: return
        // Security invariant: Sensitive notes NEVER save drafts to disk!
        if (open.isSensitive || open.id != noteId) return
        val fpSnapshot = filePasswordChars?.copyOf() ?: return
        val acctKeySnapshot = activeAccountKey

        draftSaveJob?.cancel()
        draftSaveJob = viewModelScope.launch {
            try {
                if (draftDebounceMs > 0L) {
                    delay(draftDebounceMs)
                }
                val latestOpen = _uiState.value.openNote
                if (latestOpen == null || latestOpen.id != noteId || latestOpen.isSensitive || !latestOpen.isDirty) {
                    return@launch
                }
                withContext(Dispatchers.IO) {
                    runCatching {
                        localVault.saveEditDraft(
                            noteId = noteId,
                            noteName = noteName,
                            contentHtml = contentHtml,
                            baseHash = baseHash,
                            isSensitive = false,
                            filePassword = fpSnapshot,
                            accountKey = acctKeySnapshot,
                        )
                    }
                }
            } finally {
                Arrays.fill(fpSnapshot, '\u0000')
            }
        }
    }

    private fun sweepEphemeralFiles() {
        runCatching { InRamPdfHelper.sweepStaleEphemeralFiles(appContext) }
        runCatching { MediaCaptureHelper.sweepStaleEphemeralFiles(appContext) }
    }

    private data class DecryptedNormalNote(
        val entry: DriveFileEntry,
        val bodyHtml: String,
        val plainText: String,
    )

    private data class NormalNotesScanResult(
        val notes: List<DecryptedNormalNote>,
        val skippedSensitive: Int,
    )

    /**
     * RAM-only decryption of non-sensitive rich-text notes shared by Expiry Radar, Backlinks,
     * and Security / Duplicate Audits. Strictly skips locked Sensitive Notes and binary uploads.
     */
    private suspend fun decryptAllNormalNotesForScan(
        skipNoteId: String? = null,
    ): NormalNotesScanResult {
        val entriesSnapshot = _uiState.value.entries
        val results = ArrayList<DecryptedNormalNote>()
        var skippedSensitive = 0

        for (entry in entriesSnapshot) {
            if (skipNoteId != null && entry.id == skipNoteId) continue
            if (entry.appProperties["Sensitive"] == "yes") {
                skippedSensitive++
                continue
            }
            val fileType = entry.appProperties["FileType"]?.lowercase().orEmpty()
            if (fileType.isNotEmpty() && fileType != "richtext") continue

            val decryptedPair = decryptNormalNoteBody(entry)
            if (decryptedPair == null) {
                continue
            }
            val (isSensEnvelope, bodyHtml) = decryptedPair
            if (isSensEnvelope) {
                skippedSensitive++
                continue
            }
            if (NoteExport.inferNoteType(bodyHtml) != "richtext") continue
            val plainText = withContext(Dispatchers.Default) { HtmlCodec.extractPlainText(bodyHtml) }
            results.add(DecryptedNormalNote(entry = entry, bodyHtml = bodyHtml, plainText = plainText))
        }
        return NormalNotesScanResult(notes = results, skippedSensitive = skippedSensitive)
    }

    private suspend fun decryptNormalNoteBody(entry: DriveFileEntry): Pair<Boolean, String>? {
        val fp = filePasswordChars ?: return null
        val state = _uiState.value
        val cipher: String? = if (state.mode == VaultMode.OFFLINE) {
            if (entry.cached && !entry.localKey.isNullOrBlank()) {
                runCatching { localVault.readCachedEntryCipher(entry.localKey, activeAccountKey) }.getOrNull()
            } else {
                null
            }
        } else {
            val localKey = entry.localKey
            val cached = if (state.trustedDevice && entry.cached && !localKey.isNullOrBlank()) {
                runCatching { localVault.readCachedEntryCipher(localKey, activeAccountKey) }.getOrNull()
            } else {
                null
            }
            cached ?: runCatching { driveApi.downloadText(entry.id) }.getOrNull()
        }
        if (cipher.isNullOrBlank()) return null

        return withContext(Dispatchers.Default) {
            val plainRaw = runCatching { crypto.decryptData(cipher, fp) }.getOrNull()
                ?: return@withContext null
            if (SensitiveNote.isSensitiveContent(plainRaw)) {
                return@withContext true to ""
            }
            val (_, body) = HtmlCodec.parseLegacyNote(plainRaw)
            false to body
        }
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
            biometricKeyExistsChecker()

    // ---- Wave 4: Native Autofill Bridge, Share Target (#1) & App Shortcuts (#11) ----

    fun setAutofillSavePromptEnabled(enabled: Boolean) {
        onUserActivity()
        autofillBridge.setCachedSavePromptEnabled(enabled)
        viewModelScope.launch {
            val currentPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val updated = currentPrefs.copy(autofillSavePromptEnabled = enabled)
            runCatching { localVault.saveLocalSecurityPrefs(updated) }
            _uiState.update {
                it.copy(
                    localSecurityPrefs = updated,
                    toastMessage = if (enabled) {
                        "Autofill Save / Update Login prompt enabled."
                    } else {
                        "Autofill Save / Update Login prompt disabled."
                    },
                )
            }
        }
    }

    /**
     * Handle a static launcher App Shortcut (`QUICK_SEARCH`, `QUICK_SCRATCHPAD`, `NEW_NOTE`,
     * or `LOCK_VAULT`).
     * - `LOCK_VAULT` locks & wipes RAM secrets immediately regardless of screen state.
     * - Unlock-gated shortcuts run immediately when unlocked, or queue strictly in volatile RAM
     *   until the user finishes unlocking!
     */
    fun handleLauncherShortcut(action: LauncherShortcutAction) {
        if (action == LauncherShortcutAction.LOCK_VAULT) {
            queuedShortcutAction = null
            queuedShortcutNoteId = null
            queuedIncomingShare?.wipeSensitiveBytes()
            queuedIncomingShare = null
            autofillSaveMatchJob?.cancel()
            autofillSaveMatchJob = null
            autofillBridge.clearSession(clearPendingSave = false)
            _uiState.update {
                it.copy(
                    pendingSharePrompt = null,
                    pendingAutofillSavePrompt = null,
                    pendingMainActionEvent = null,
                )
            }
            if (isVaultUnlocked()) {
                lockNow()
            } else {
                clipboard.clearOnLock()
                screenProtection.revokeTemporaryScreenshots()
            }
            return
        }

        if (isVaultUnlocked()) {
            executeUnlockedShortcut(action)
        } else {
            queuedShortcutAction = action
        }
    }

    fun consumeMainActionEvent() {
        _uiState.update { it.copy(pendingMainActionEvent = null) }
    }

    /**
     * Stage a validated incoming Android Share Target payload (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`)
     * strictly in volatile RAM. Surfaces immediately if unlocked, or waits cleanly until unlock!
     */
    fun handleIncomingShareResult(result: ShareParseResult) {
        when (result) {
            ShareParseResult.Ignored -> Unit
            is ShareParseResult.Error -> {
                _uiState.update { it.copy(toastMessage = result.message) }
            }
            is ShareParseResult.Success -> {
                queuedIncomingShare?.wipeSensitiveBytes()
                queuedIncomingShare = result.payload
                if (isVaultUnlocked()) {
                    presentQueuedSharePrompt()
                } else {
                    _uiState.update { it.copy(toastMessage = "Unlock eNotesMgr to save shared content.") }
                }
            }
        }
    }

    fun dismissIncomingShare() {
        queuedIncomingShare?.wipeSensitiveBytes()
        queuedIncomingShare = null
        _uiState.update { it.copy(pendingSharePrompt = null) }
    }

    fun saveIncomingShareAsNewNote(
        rawTitle: String,
        sensitive: Boolean = false,
        notePassword: String? = null,
    ) {
        onUserActivity()
        val payload = queuedIncomingShare ?: return
        val state = _uiState.value
        val isOffline = state.mode == VaultMode.OFFLINE
        if (isOffline && !state.canEditOffline) {
            _uiState.update { it.copy(toastMessage = "Saving shared content offline requires a trusted device.") }
            return
        }
        val fp = filePasswordChars ?: return
        val folders = vaultFolders
        if (!isOffline && folders == null) return

        val cleanedTitle = stripExtension(rawTitle.trim())
        if (cleanedTitle.isEmpty()) {
            _uiState.update { it.copy(toastMessage = "Please enter a title for the new note.") }
            return
        }
        if (sensitive) {
            val pwdErr = SensitiveNote.validateNotePassword(notePassword.orEmpty())
            if (pwdErr != null) {
                _uiState.update { it.copy(alertDialog = AlertDialogState("Invalid password", pwdErr)) }
                return
            }
        }
        if (payload is IncomingSharePayload.PdfDocument && isOffline) {
            payload.wipe()
            queuedIncomingShare = null
            _uiState.update {
                it.copy(
                    pendingSharePrompt = null,
                    toastMessage = "Uploading PDF notes requires an online connection.",
                )
            }
            return
        }

        val uniqueTitle = deduplicateNoteTitle(cleanedTitle, state.entries.map { it.name })

        queuedIncomingShare = null
        _uiState.update { it.copy(pendingSharePrompt = null) }

        if (payload is IncomingSharePayload.PdfDocument) {
            val finalFileName = if (uniqueTitle.endsWith(".pdf", ignoreCase = true)) uniqueTitle else "$uniqueTitle.pdf"
            val pdfBytesCopy = payload.bytes.copyOf()
            payload.wipe()
            uploadFile(
                fileName = finalFileName,
                bytes = pdfBytesCopy,
                sensitive = sensitive,
                notePassword = if (sensitive) notePassword else null,
            )
            return
        }

        val htmlBody = buildHtmlFromSharePayload(payload)
        val notePwdChars = if (sensitive) notePassword!!.toCharArray() else null
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Saving shared note...") }
            try {
                val createdEntry = createRichTextNoteInternal(
                    title = uniqueTitle,
                    htmlBody = htmlBody,
                    filePassword = fp,
                    isOffline = isOffline,
                    folders = folders,
                    sensitive = sensitive,
                    notePasswordChars = notePwdChars,
                )
                applyLoadedNoteToState(
                    entry = createdEntry,
                    decryptedContent = htmlBody,
                    isSensitive = sensitive,
                    notePassword = notePwdChars?.copyOf(),
                    approxBytes = createdEntry.size,
                    openInEditMode = false,
                )
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        toastMessage = if (sensitive) {
                            "Saved shared content to Sensitive Note \"${createdEntry.name}\""
                        } else {
                            "Saved shared content to \"${createdEntry.name}\""
                        },
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not save shared content."),
                    )
                }
            } finally {
                wipeCharArray(notePwdChars)
            }
        }
    }

    fun appendIncomingShareToNote(noteId: String) {
        onUserActivity()
        val payload = queuedIncomingShare ?: return
        val state = _uiState.value
        val target = state.entries.firstOrNull { it.id == noteId } ?: return
        if (target.appProperties["Sensitive"] == "yes") {
            _uiState.update {
                it.copy(toastMessage = "Cannot append shared content to a locked Sensitive Note.")
            }
            return
        }
        val isOffline = state.mode == VaultMode.OFFLINE
        if (isOffline && !state.canEditOffline) {
            _uiState.update { it.copy(toastMessage = "Editing notes offline requires a trusted device.") }
            return
        }
        val fp = filePasswordChars ?: return

        queuedIncomingShare = null
        _uiState.update { it.copy(pendingSharePrompt = null) }

        if (payload is IncomingSharePayload.PdfDocument) {
            if (isOffline) {
                payload.wipe()
                _uiState.update { it.copy(toastMessage = "Attaching PDFs requires an online connection.") }
                return
            }
            val bytesCopy = payload.bytes.copyOf()
            val fileName = payload.fileName
            payload.wipe()
            uploadFile(fileName = fileName, bytes = bytesCopy, sensitive = false)
            return
        }

        val snippetHtml = buildHtmlFromSharePayload(payload)
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Appending to ${target.name}...") }
            try {
                val updatedHtml = appendHtmlToExistingNoteInternal(
                    target = target,
                    appendHtml = snippetHtml,
                    filePassword = fp,
                    isOffline = isOffline,
                )
                if (updatedHtml == null) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            toastMessage = "Cannot append to a Sensitive or uncached note.",
                        )
                    }
                    return@launch
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        toastMessage = "Appended shared content to \"${target.name}\"",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not append to \"${target.name}\"."),
                    )
                }
            }
        }
    }

    fun appendIncomingShareToScratchpad() {
        val payload = queuedIncomingShare as? IncomingSharePayload.PlainText ?: return
        queuedIncomingShare = null
        _uiState.update { it.copy(pendingSharePrompt = null) }
        val text = if (!payload.subject.isNullOrBlank()) {
            "${payload.subject}: ${payload.text}"
        } else {
            payload.text
        }
        appendToScratchpad(text)
    }

    /**
     * Inspect `AutofillSessionBridge` for a staged `onSaveRequest` login capture and surface the
     * user confirmation dialog (strictly zero plaintext password in `VaultUiState`!).
     */
    fun checkPendingAutofillSavePrompt() {
        if (!isVaultUnlocked()) return
        val candidate = autofillBridge.peekPendingSave() ?: return
        _uiState.update { cur ->
            val existing = cur.pendingAutofillSavePrompt?.takeIf {
                it.websiteDisplay == candidate.websiteDisplay &&
                    it.username == candidate.username
            }
            cur.copy(
                pendingAutofillSavePrompt = AutofillSavePromptState(
                    websiteDisplay = candidate.websiteDisplay,
                    username = candidate.username,
                    suggestedTitle = candidate.suggestedTitle,
                    passwordLength = candidate.password.length,
                    matchingNoteId = existing?.matchingNoteId,
                    matchingNoteName = existing?.matchingNoteName,
                ),
            )
        }
        autofillSaveMatchJob?.cancel()
        autofillSaveMatchJob = viewModelScope.launch {
            val matching = withContext(Dispatchers.Default) {
                autofillBridge.findExistingNoteForSave(candidate)
            }
            if (!isVaultUnlocked() || autofillBridge.peekPendingSave() != candidate) return@launch
            _uiState.update { cur ->
                val prompt = cur.pendingAutofillSavePrompt ?: return@update cur
                if (
                    prompt.websiteDisplay != candidate.websiteDisplay ||
                    prompt.username != candidate.username
                ) {
                    return@update cur
                }
                cur.copy(
                    pendingAutofillSavePrompt = prompt.copy(
                        matchingNoteId = matching?.entryId,
                        matchingNoteName = matching?.entryName,
                    ),
                )
            }
        }
    }

    fun dismissAutofillSavePrompt() {
        autofillSaveMatchJob?.cancel()
        autofillSaveMatchJob = null
        autofillBridge.consumePendingSave()
        _uiState.update { it.copy(pendingAutofillSavePrompt = null) }
    }

    fun confirmAutofillSaveAsNewNote(rawTitle: String) {
        onUserActivity()
        autofillSaveMatchJob?.cancel()
        autofillSaveMatchJob = null
        val candidate = autofillBridge.consumePendingSave() ?: run {
            _uiState.update { it.copy(pendingAutofillSavePrompt = null) }
            return
        }
        val state = _uiState.value
        val isOffline = state.mode == VaultMode.OFFLINE
        if (isOffline && !state.canEditOffline) {
            _uiState.update {
                it.copy(
                    pendingAutofillSavePrompt = null,
                    toastMessage = "Saving logins offline requires a trusted device.",
                )
            }
            return
        }
        val fp = filePasswordChars ?: return
        val folders = vaultFolders
        if (!isOffline && folders == null) return

        val baseTitle = stripExtension(rawTitle.trim()).ifEmpty { candidate.suggestedTitle }
        val uniqueTitle = deduplicateNoteTitle(baseTitle, state.entries.map { it.name })
        val loginHtml = AutofillCandidateMatcher.formatLoginNoteHtml(candidate, uniqueTitle)

        _uiState.update { it.copy(pendingAutofillSavePrompt = null, busyMessage = "Saving login...") }
        viewModelScope.launch {
            try {
                val created = createRichTextNoteInternal(
                    title = uniqueTitle,
                    htmlBody = loginHtml,
                    filePassword = fp,
                    isOffline = isOffline,
                    folders = folders,
                )
                applyLoadedNoteToState(
                    entry = created,
                    decryptedContent = loginHtml,
                    isSensitive = false,
                    notePassword = null,
                    approxBytes = created.size,
                    openInEditMode = false,
                )
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        toastMessage = "Saved login to \"${created.name}\"",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not save login note."),
                    )
                }
            }
        }
    }

    fun confirmAutofillUpdateExistingNote(noteId: String) {
        onUserActivity()
        autofillSaveMatchJob?.cancel()
        autofillSaveMatchJob = null
        val candidate = autofillBridge.consumePendingSave() ?: run {
            _uiState.update { it.copy(pendingAutofillSavePrompt = null) }
            return
        }
        val state = _uiState.value
        val target = state.entries.firstOrNull { it.id == noteId } ?: run {
            _uiState.update { it.copy(pendingAutofillSavePrompt = null) }
            return
        }
        if (target.appProperties["Sensitive"] == "yes") {
            _uiState.update {
                it.copy(
                    pendingAutofillSavePrompt = null,
                    toastMessage = "Cannot update a locked Sensitive Note via Autofill.",
                )
            }
            return
        }
        val isOffline = state.mode == VaultMode.OFFLINE
        if (isOffline && !state.canEditOffline) {
            _uiState.update {
                it.copy(
                    pendingAutofillSavePrompt = null,
                    toastMessage = "Updating logins offline requires a trusted device.",
                )
            }
            return
        }
        val fp = filePasswordChars ?: return

        _uiState.update { it.copy(pendingAutofillSavePrompt = null, busyMessage = "Updating ${target.name}...") }
        viewModelScope.launch {
            try {
                val currentCipher = readEntryCipherForMutation(target, isOffline)
                if (currentCipher == null) {
                    _uiState.update {
                        it.copy(busyMessage = null, toastMessage = "Could not load \"${target.name}\" to update.")
                    }
                    return@launch
                }
                val decrypted = withContext(Dispatchers.Default) { crypto.decryptData(currentCipher, fp) }
                if (SensitiveNote.isSensitiveContent(decrypted)) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            toastMessage = "Cannot update a Sensitive Note via Autofill.",
                        )
                    }
                    return@launch
                }
                val (_, existingHtml) = HtmlCodec.parseLegacyNote(decrypted)
                val rotation = SmartNoteParser.rotatePasswordInHtml(
                    html = existingHtml,
                    newPassword = candidate.password,
                    dateStr = LocalDate.now().toString(),
                )
                val nextHtml = if (rotation.updated) {
                    rotation.html
                } else {
                    val blockHtml = AutofillCandidateMatcher.formatLoginNoteHtml(candidate, target.name)
                    if (existingHtml.isBlank()) blockHtml else "$existingHtml<hr>$blockHtml"
                }

                val updatedEntry = persistUpdatedRichTextNoteInternal(
                    target = target,
                    nextHtml = nextHtml,
                    filePassword = fp,
                    isOffline = isOffline,
                )
                if (_uiState.value.openNote?.id == updatedEntry.id && !_uiState.value.openNote!!.isDirty) {
                    applyLoadedNoteToState(
                        entry = updatedEntry,
                        decryptedContent = nextHtml,
                        isSensitive = false,
                        notePassword = null,
                        approxBytes = updatedEntry.size,
                        openInEditMode = false,
                    )
                }
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        toastMessage = "Updated login in \"${updatedEntry.name}\"",
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not update \"${target.name}\"."),
                    )
                }
            }
        }
    }

    private fun isVaultUnlocked(): Boolean {
        val screen = _uiState.value.screen
        return filePasswordChars != null && (
            screen == VaultScreen.MAIN ||
                screen == VaultScreen.SETTINGS ||
                screen == VaultScreen.RECOVERY_CODES
            )
    }

    private fun flushPendingPostUnlockActions() {
        val shortcutNoteId = queuedShortcutNoteId
        queuedShortcutNoteId = null
        val shortcut = queuedShortcutAction
        queuedShortcutAction = null
        if (shortcutNoteId != null) {
            openPinnedShortcutTarget(shortcutNoteId)
        } else if (shortcut != null) {
            executeUnlockedShortcut(shortcut)
        }
        if (queuedIncomingShare != null) {
            presentQueuedSharePrompt()
        }
        if (autofillBridge.peekPendingSave() != null) {
            checkPendingAutofillSavePrompt()
        }
    }

    private fun executeUnlockedShortcut(action: LauncherShortcutAction) {
        when (action) {
            LauncherShortcutAction.LOCK_VAULT -> lockNow()
            LauncherShortcutAction.QUICK_SEARCH -> {
                _uiState.update {
                    it.copy(
                        screen = VaultScreen.MAIN,
                        pendingMainActionEvent = MainUiActionEvent.OPEN_QUICK_SEARCH,
                    )
                }
            }
            LauncherShortcutAction.QUICK_SCRATCHPAD -> {
                _uiState.update { it.copy(screen = VaultScreen.MAIN) }
                openScratchpad()
            }
            LauncherShortcutAction.NEW_NOTE -> {
                _uiState.update {
                    it.copy(
                        screen = VaultScreen.MAIN,
                        pendingMainActionEvent = MainUiActionEvent.OPEN_NEW_NOTE,
                    )
                }
            }
        }
    }

    private fun presentQueuedSharePrompt() {
        val payload = queuedIncomingShare ?: return
        _uiState.update {
            it.copy(
                screen = VaultScreen.MAIN,
                pendingSharePrompt = buildSharePromptState(payload),
            )
        }
    }

    private fun buildSharePromptState(payload: IncomingSharePayload): IncomingSharePromptState =
        when (payload) {
            is IncomingSharePayload.PlainText -> {
                val firstLine = payload.text.lineSequence().firstOrNull { it.isNotBlank() }.orEmpty().trim()
                val title = payload.subject?.takeIf { it.isNotBlank() }
                    ?: firstLine.take(40).ifBlank { "Shared Note" }
                val preview = payload.text.replace('\n', ' ').trim().take(180)
                IncomingSharePromptState(
                    kindLabel = "Plain Text",
                    suggestedTitle = title,
                    previewText = preview,
                    itemCount = 1,
                    isPlainText = true,
                    isPdf = false,
                )
            }
            is IncomingSharePayload.Images -> {
                val count = payload.items.size
                val title = payload.subject?.takeIf { it.isNotBlank() }
                    ?: payload.items.firstOrNull()?.fileName?.substringBeforeLast('.')?.takeIf { it.isNotBlank() }
                    ?: "Shared Photos"
                val strippedNote = if (payload.items.any { it.exifStripped }) " · EXIF stripped" else ""
                IncomingSharePromptState(
                    kindLabel = if (count == 1) "1 Image$strippedNote" else "$count Images$strippedNote",
                    suggestedTitle = title,
                    previewText = payload.items.joinToString(", ") { it.fileName }.take(160),
                    itemCount = count,
                    isPlainText = false,
                    isPdf = false,
                )
            }
            is IncomingSharePayload.PdfDocument -> {
                val kb = (payload.bytes.size / 1024).coerceAtLeast(1)
                IncomingSharePromptState(
                    kindLabel = "PDF Document ($kb KB)",
                    suggestedTitle = payload.subject?.takeIf { it.isNotBlank() }
                        ?: payload.fileName.removeSuffix(".pdf").ifBlank { "Shared PDF" },
                    previewText = payload.fileName,
                    itemCount = 1,
                    isPlainText = false,
                    isPdf = true,
                )
            }
        }

    private fun buildHtmlFromSharePayload(payload: IncomingSharePayload): String = when (payload) {
        is IncomingSharePayload.PlainText -> {
            val lines = buildList {
                if (!payload.subject.isNullOrBlank()) {
                    add(payload.subject)
                }
                addAll(payload.text.split('\n'))
            }
            val blocks = lines.map { line ->
                NoteBlock.ParagraphBlock(
                    id = newBlockId(),
                    segments = listOf(StyledSegment(text = line)),
                )
            }
            HtmlCodec.serializeBlocksToHtml(blocks)
        }
        is IncomingSharePayload.Images -> {
            val parts = ArrayList<String>()
            if (!payload.subject.isNullOrBlank()) {
                val headerBlock = listOf(
                    NoteBlock.ParagraphBlock(
                        id = newBlockId(),
                        segments = listOf(StyledSegment(text = payload.subject, bold = true)),
                    ),
                )
                parts.add(HtmlCodec.serializeBlocksToHtml(headerBlock))
            }
            for (img in payload.items) {
                val snippet = MediaCaptureHelper.buildImageEmbedHtml(img.dataUrl, alt = img.fileName)
                if (snippet.isNotEmpty()) {
                    parts.add("<div>$snippet</div>")
                }
            }
            parts.joinToString("")
        }
        is IncomingSharePayload.PdfDocument -> ""
    }

    private fun deduplicateNoteTitle(baseTitle: String, existingNames: List<String>): String {
        val clean = baseTitle.trim().ifEmpty { "Note" }
        if (existingNames.none { it.equals(clean, ignoreCase = true) }) return clean
        return SmartNoteParser.buildDuplicateNoteName(clean, existingNames)
    }

    private suspend fun createRichTextNoteInternal(
        title: String,
        htmlBody: String,
        filePassword: CharArray,
        isOffline: Boolean,
        folders: VaultFolders?,
        sensitive: Boolean = false,
        notePasswordChars: CharArray? = null,
    ): DriveFileEntry {
        val meta = NoteExport.newNoteMeta(sensitive = sensitive)
        val outerCipher = withContext(Dispatchers.Default) {
            val innerPayload = if (sensitive && notePasswordChars != null) {
                SensitiveNote.wrapSensitive(crypto.encryptVerified(htmlBody, notePasswordChars))
            } else {
                htmlBody
            }
            crypto.encryptData(innerPayload, filePassword)
        }
        val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
        val entry: DriveFileEntry
        var pendingOutboxCountNow = _uiState.value.pendingOutboxCount

        if (isOffline) {
            val tempId = "offline-${UUID.randomUUID()}"
            val now = clock()
            val baseEntry = DriveFileEntry(
                id = tempId,
                name = title,
                appProperties = meta,
                modifiedTime = Instant.ofEpochMilli(now).toString(),
                size = cipherBytes,
                cached = true,
                pendingOfflineSync = true,
            )
            entry = localVault.cacheUpsertedNote(
                filePassword = filePassword,
                entry = baseEntry,
                cipher = outerCipher,
                settingsJson = _uiState.value.settings,
                accountKey = activeAccountKey,
            ) ?: baseEntry
            localVault.enqueueOfflineOutboxOp(
                op = OfflineOutboxOp(
                    opId = UUID.randomUUID().toString(),
                    accountKey = activeAccountKey,
                    opType = OfflineOutboxOp.OP_CREATE,
                    noteId = tempId,
                    noteName = title,
                    cipher = outerCipher,
                    createdAt = now,
                    updatedAt = now,
                ),
                filePassword = filePassword,
                accountKey = activeAccountKey,
            )
            pendingOutboxCountNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                .getOrDefault(pendingOutboxCountNow + 1)
        } else {
            val created = driveApi.createTextFile(
                name = title,
                content = outerCipher,
                parentId = folders!!.entries,
                appProperties = meta,
            )
            val baseEntry = created.copy(
                name = title,
                appProperties = meta,
                size = cipherBytes,
                cached = true,
            )
            entry = writeThroughUpsert(baseEntry, outerCipher)
        }

        _uiState.update { cur ->
            cur.copy(
                entries = cur.entries + entry,
                pendingOutboxCount = pendingOutboxCountNow,
            )
        }
        upsertNoteInAutofillBridge(entry = entry, decryptedHtml = htmlBody, isSensitive = sensitive)
        return entry
    }

    private suspend fun readEntryCipherForMutation(
        target: DriveFileEntry,
        isOffline: Boolean,
    ): String? {
        if (isOffline) {
            val localKey = target.localKey?.takeIf { it.isNotBlank() } ?: return null
            return runCatching { localVault.readCachedEntryCipher(localKey, activeAccountKey) }.getOrNull()
        }
        return runCatching { driveApi.downloadText(target.id) }.getOrNull()
    }

    private suspend fun appendHtmlToExistingNoteInternal(
        target: DriveFileEntry,
        appendHtml: String,
        filePassword: CharArray,
        isOffline: Boolean,
    ): String? {
        val currentCipher = readEntryCipherForMutation(target, isOffline) ?: return null
        val decrypted = withContext(Dispatchers.Default) { crypto.decryptData(currentCipher, filePassword) }
        if (SensitiveNote.isSensitiveContent(decrypted)) return null
        val (_, existingBody) = HtmlCodec.parseLegacyNote(decrypted)
        if (NoteExport.inferNoteType(existingBody) != "richtext") return null
        val combinedHtml = if (existingBody.isBlank()) appendHtml else "$existingBody$appendHtml"
        val updatedEntry = persistUpdatedRichTextNoteInternal(
            target = target,
            nextHtml = combinedHtml,
            filePassword = filePassword,
            isOffline = isOffline,
        )
        if (_uiState.value.openNote?.id == updatedEntry.id && !_uiState.value.openNote!!.isDirty) {
            applyLoadedNoteToState(
                entry = updatedEntry,
                decryptedContent = combinedHtml,
                isSensitive = false,
                notePassword = null,
                approxBytes = updatedEntry.size,
                openInEditMode = _uiState.value.openNote?.editMode == true,
            )
        }
        return combinedHtml
    }

    private suspend fun persistUpdatedRichTextNoteInternal(
        target: DriveFileEntry,
        nextHtml: String,
        filePassword: CharArray,
        isOffline: Boolean,
    ): DriveFileEntry {
        val outerCipher = withContext(Dispatchers.Default) { crypto.encryptData(nextHtml, filePassword) }
        val updatedMeta = NoteExport.updateNoteMeta(target.appProperties)
        val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
        var pendingOutboxCountNow = _uiState.value.pendingOutboxCount

        val updatedEntry: DriveFileEntry = if (isOffline) {
            val now = clock()
            val baseEntry = target.copy(
                appProperties = updatedMeta,
                modifiedTime = Instant.ofEpochMilli(now).toString(),
                size = cipherBytes,
                cached = true,
                pendingOfflineSync = true,
            )
            val cached = localVault.cacheUpsertedNote(
                filePassword = filePassword,
                entry = baseEntry,
                cipher = outerCipher,
                settingsJson = _uiState.value.settings,
                accountKey = activeAccountKey,
            ) ?: baseEntry
            localVault.enqueueOfflineOutboxOp(
                op = OfflineOutboxOp(
                    opId = UUID.randomUUID().toString(),
                    accountKey = activeAccountKey,
                    opType = OfflineOutboxOp.OP_UPDATE,
                    noteId = target.id,
                    noteName = target.name,
                    cipher = outerCipher,
                    baseModifiedTime = target.modifiedTime,
                    baseMd5 = target.md5Checksum,
                    createdAt = now,
                    updatedAt = now,
                ),
                filePassword = filePassword,
                accountKey = activeAccountKey,
            )
            pendingOutboxCountNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                .getOrDefault(pendingOutboxCountNow + 1)
            cached
        } else {
            driveApi.updateTextFile(
                fileId = target.id,
                content = outerCipher,
                appProperties = updatedMeta,
            )
            val baseEntry = target.copy(
                appProperties = updatedMeta,
                size = cipherBytes,
                cached = true,
            )
            writeThroughUpsert(baseEntry, outerCipher)
        }

        _uiState.update { cur ->
            cur.copy(
                entries = cur.entries.map { if (it.id == updatedEntry.id) updatedEntry else it },
                pendingOutboxCount = pendingOutboxCountNow,
            )
        }
        upsertNoteInAutofillBridge(entry = updatedEntry, decryptedHtml = nextHtml, isSensitive = false)
        return updatedEntry
    }

    /**
     * Hydrate volatile `AutofillSessionBridge` strictly from local encrypted cache blobs (ZERO extra
     * Drive network requests!), strictly excluding Sensitive Notes, trashed notes, and media/PDFs.
     */
    private fun hydrateAutofillBridgeFromLocalCache() {
        val fpCopy = filePasswordChars?.copyOf() ?: return
        val accountNow = activeAccountKey
        val entriesSnapshot = _uiState.value.entries
        val trashedIds = _uiState.value.settings.trashedNotes.keys
        val timeoutSeconds = _uiState.value.settings.session_timeout_seconds

        autofillHydrateJob?.cancel()
        autofillHydrateJob = null

        val handle = try {
            autofillBridge.markSessionUnlocked(accountNow, timeoutSeconds)
            autofillBridge.startOrJoinHydration(
                scope = viewModelScope,
                accountKey = accountNow,
                entries = entriesSnapshot,
                trashedIds = trashedIds,
                targetRequest = null,
                sessionTimeoutSeconds = timeoutSeconds,
                filePassword = fpCopy,
                readCipher = { localKey, acct -> localVault.readCachedEntryCipher(localKey, acct) },
                decryptCipher = { cipher, pw -> crypto.decryptData(cipher, pw) },
                maxParallelism = 2,
                onAllComplete = {
                    if (
                        filePasswordChars != null &&
                        activeAccountKey == accountNow &&
                        autofillBridge.peekPendingSave() != null
                    ) {
                        checkPendingAutofillSavePrompt()
                    }
                },
            )
        } finally {
            Arrays.fill(fpCopy, '\u0000')
        }
        autofillHydrateJob = viewModelScope.launch {
            handle.allCompleted.await()
            refreshWaveATelemetry(allowDriveFetch = false)
        }

        // Hydrate strictly non-secret passkey summaries from local Room cache (zero Drive network requests,
        // zero privateKeyPkcs8 ever stored in bridge).
        val passkeyFpCopy = filePasswordChars?.copyOf()
        val configIdNow = vaultFolders?.config
        passkeySessionBridge.updateConfigFolderId(configIdNow)
        if (passkeyFpCopy != null) {
            viewModelScope.launch {
                try {
                    val store = runCatching {
                        passkeyRepository.loadPasskeys(
                            accountKey = accountNow,
                            filePassword = passkeyFpCopy,
                            driveToken = null,
                            configFolderId = null,
                        )
                    }.getOrNull()
                    if (store != null && filePasswordChars != null && activeAccountKey == accountNow) {
                        passkeySessionBridge.updateSummaries(
                            accountKey = accountNow,
                            summaries = store.passkeys.map { it.toSafeSummary() },
                            configFolderId = vaultFolders?.config ?: configIdNow,
                        )
                    }
                } finally {
                    Arrays.fill(passkeyFpCopy, '\u0000')
                }
            }
        }
    }

    private fun upsertNoteInAutofillBridge(
        entry: DriveFileEntry,
        decryptedHtml: String?,
        isSensitive: Boolean,
    ) {
        if (filePasswordChars == null) return
        if (isSensitive || entry.appProperties["Sensitive"] == "yes" || decryptedHtml.isNullOrBlank()) {
            autofillBridge.removeEntry(entry.id)
            return
        }
        if (SensitiveNote.isSensitiveContent(decryptedHtml)) {
            autofillBridge.removeEntry(entry.id)
            return
        }
        val ft = entry.appProperties["FileType"]?.lowercase().orEmpty()
        if ((ft.isNotEmpty() && ft != "richtext") || NoteExport.inferNoteType(decryptedHtml) != "richtext") {
            autofillBridge.removeEntry(entry.id)
            return
        }
        if (!autofillBridge.isUnlocked) {
            autofillBridge.updateUnlockedSession(
                accountKey = activeAccountKey,
                entries = listOf(
                    AutofillVaultEntry(
                        entryId = entry.id,
                        entryName = entry.name,
                        plaintextContent = decryptedHtml,
                        isSensitive = false,
                        isTrashed = false,
                        isBinary = false,
                        fileType = "richtext",
                    ),
                ),
            )
        } else {
            autofillBridge.upsertEntry(
                AutofillVaultEntry(
                    entryId = entry.id,
                    entryName = entry.name,
                    plaintextContent = decryptedHtml,
                    isSensitive = false,
                    isTrashed = false,
                    isBinary = false,
                    fileType = "richtext",
                ),
            )
        }
    }

    // ---- Phase 6 Wave A: Home Dashboard (#21), Smart Filters (#11), 2FA Hub (#10),
    // ---- Reusable Checklists (#24), Storage Analyzer (#23), Emergency Binder (#22)

    fun returnToHomeDashboard() {
        onUserActivity()
        if (_uiState.value.guestLockNoteId != null) return
        if (_uiState.value.openNote == null) return
        if (hasUnsavedChanges()) {
            _uiState.update {
                it.copy(
                    unsavedChangesPrompt = UnsavedChangesPrompt(
                        message = "You have unsaved changes. Save before returning to Home?",
                        pendingAction = PendingUnsavedAction.ReturnToHomeDashboard,
                    ),
                )
            }
            return
        }
        clearOpenNoteState()
    }

    fun setSmartFilter(filter: SmartNoteFilter) {
        onUserActivity()
        _uiState.update { it.copy(activeSmartFilter = filter) }
        if (filter == SmartNoteFilter.LOGINS || filter == SmartNoteFilter.TOTP) {
            refreshWaveATelemetry(allowDriveFetch = true)
        }
    }

    fun refreshWaveATelemetry(allowDriveFetch: Boolean = true) {
        if (filePasswordChars == null) return
        waveATelemetryJob?.cancel()
        waveATelemetryJob = viewModelScope.launch {
            try {
                val state = _uiState.value
                val normalHtmlMap = if (allowDriveFetch) {
                    decryptAllNormalNotesForScan().notes.associate { it.entry.id to it.bodyHtml }
                } else {
                    decryptCachedNormalNotesOnly()
                }
                val activeSnap = buildActiveUnlockedNoteSnapshot()
                val entries = _uiState.value.entries
                val settings = _uiState.value.settings
                val pins = _uiState.value.pinnedIds

                val (categoriesMap, expiringSoon, totpCount) = withContext(Dispatchers.Default) {
                    val cats = HashMap<String, Set<SmartNoteFilter>>(entries.size)
                    for (entry in entries) {
                        cats[entry.id] = NoteFilterPolicy.classifyEntry(
                            entry = entry,
                            pinnedIds = pins,
                            decryptedNormalNotes = normalHtmlMap,
                            activeUnlockedNote = activeSnap,
                        )
                    }
                    val expiryTextMap = normalHtmlMap.mapValues { (_, html) -> HtmlCodec.extractPlainText(html) }
                    val expiring = ExpiryRadar.collectVaultExpiries(
                        entries = entries,
                        settings = settings,
                        decryptedTexts = expiryTextMap,
                    ).items.filter { item ->
                        item.status == ExpiryStatus.EXPIRED || item.status == ExpiryStatus.URGENT_30_DAYS
                    }
                    val authCount = AuthenticatorHub.collectAuthenticatorEntries(
                        entries = entries,
                        decryptedNormalNotes = normalHtmlMap,
                        activeUnlockedNote = activeSnap,
                    ).size
                    Triple(cats, expiring, authCount)
                }

                if (filePasswordChars == null) return@launch
                _uiState.update { cur ->
                    cur.copy(
                        smartFilterCategoriesByNoteId = categoriesMap,
                        dashboardExpiringSoon = expiringSoon,
                        dashboardTotpCount = totpCount,
                    )
                }
                if (_uiState.value.localSecurityPrefs.expiryNotificationsEnabled) {
                    syncZeroSecretExpiryScheduleIfEnabled(expiringSoon)
                }
            } catch (_: CancellationException) {
                throw CancellationException()
            } catch (_: Exception) {
                // Non-fatal background telemetry refresh
            }
        }
    }

    private suspend fun decryptCachedNormalNotesOnly(): Map<String, String> {
        val fp = filePasswordChars ?: return emptyMap()
        val entries = _uiState.value.entries
        val out = LinkedHashMap<String, String>()
        for (entry in entries) {
            if (entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true) continue
            val ft = entry.appProperties["FileType"]?.lowercase().orEmpty()
            if (ft.isNotEmpty() && ft != "richtext") continue
            val localKey = entry.localKey?.takeIf { it.isNotBlank() && entry.cached } ?: continue
            val cipher = runCatching { localVault.readCachedEntryCipher(localKey, activeAccountKey) }.getOrNull()
                ?: continue
            val body = withContext(Dispatchers.Default) {
                val plainRaw = runCatching { crypto.decryptData(cipher, fp) }.getOrNull() ?: return@withContext null
                if (SensitiveNote.isSensitiveContent(plainRaw)) return@withContext null
                val (_, parsedBody) = HtmlCodec.parseLegacyNote(plainRaw)
                parsedBody.takeIf { NoteExport.inferNoteType(it) == "richtext" }
            } ?: continue
            out[entry.id] = body
        }
        return out
    }

    private fun buildActiveUnlockedNoteSnapshot(): ActiveUnlockedNoteSnapshot? {
        val open = _uiState.value.openNote ?: return null
        if (open.viewMode != NoteViewMode.RICH_TEXT) return null
        val html = HtmlCodec.serializeBlocksToHtml(open.blocks)
        if (SensitiveNote.isSensitiveContent(html)) return null
        return ActiveUnlockedNoteSnapshot(
            noteId = open.id,
            noteName = open.name,
            html = html,
            isSensitive = open.isSensitive,
            isUnlocked = true,
        )
    }

    private fun updateSmartFilterCategoryForNote(
        entry: DriveFileEntry,
        decryptedHtml: String,
        isSensitive: Boolean,
    ) {
        if (SensitiveNote.isSensitiveContent(decryptedHtml)) return
        val activeSnap = ActiveUnlockedNoteSnapshot(
            noteId = entry.id,
            noteName = entry.name,
            html = decryptedHtml,
            isSensitive = isSensitive,
            isUnlocked = true,
        )
        val categories = NoteFilterPolicy.classifyEntry(
            entry = entry,
            pinnedIds = _uiState.value.pinnedIds,
            decryptedNormalNotes = if (isSensitive) emptyMap() else mapOf(entry.id to decryptedHtml),
            activeUnlockedNote = activeSnap,
        )
        _uiState.update { cur ->
            cur.copy(
                smartFilterCategoriesByNoteId = cur.smartFilterCategoriesByNoteId + (entry.id to categories),
            )
        }
    }

    fun openAuthenticatorHub() {
        onUserActivity()
        if (filePasswordChars == null) return
        authenticatorHubJob?.cancel()
        authenticatorHubJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    authenticatorHubState = AuthenticatorHubDialogState(
                        isOpen = true,
                        isLoading = true,
                    ),
                )
            }
            try {
                val scanned = decryptAllNormalNotesForScan()
                val normalHtmlMap = scanned.notes.associate { it.entry.id to it.bodyHtml }
                val activeSnap = buildActiveUnlockedNoteSnapshot()
                val entriesSnapshot = _uiState.value.entries
                val hubEntries = withContext(Dispatchers.Default) {
                    AuthenticatorHub.collectAuthenticatorEntries(
                        entries = entriesSnapshot,
                        decryptedNormalNotes = normalHtmlMap,
                        activeUnlockedNote = activeSnap,
                    )
                }
                val activeSensitiveIncluded = activeSnap != null && activeSnap.isSensitive
                val skippedSens = (scanned.skippedSensitive - if (activeSensitiveIncluded) 1 else 0)
                    .coerceAtLeast(0)
                if (filePasswordChars == null) return@launch
                _uiState.update { cur ->
                    cur.copy(
                        dashboardTotpCount = hubEntries.size,
                        authenticatorHubState = AuthenticatorHubDialogState(
                            isOpen = true,
                            isLoading = false,
                            entries = hubEntries,
                            skippedSensitiveCount = skippedSens,
                            error = null,
                        ),
                    )
                }
            } catch (_: CancellationException) {
                throw CancellationException()
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        authenticatorHubState = cur.authenticatorHubState.copy(
                            isLoading = false,
                            error = "Could not load 2FA codes.",
                        ),
                    )
                }
            }
        }
    }

    fun closeAuthenticatorHub() {
        authenticatorHubJob?.cancel()
        authenticatorHubJob = null
        _uiState.update { it.copy(authenticatorHubState = AuthenticatorHubDialogState()) }
    }

    fun resetCurrentNoteChecklists() {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote ?: return
        if (open.viewMode != NoteViewMode.RICH_TEXT) return
        val progress = SmartNoteParser.countChecklistProgress(open.blocks)
        if (!progress.hasItems) return
        if (progress.done == 0) {
            _uiState.update { it.copy(toastMessage = "All checklist items are already unchecked.") }
            return
        }

        val resetBlocks = SmartNoteParser.uncheckAllChecklists(open.blocks)
        if (open.editMode) {
            updateBlocks(resetBlocks)
            _uiState.update {
                it.copy(toastMessage = "Unchecked ${progress.done} item(s) — tap Save to commit")
            }
            return
        }

        if (!state.canEditInCurrentMode) {
            _uiState.update {
                it.copy(toastMessage = "Connect online or trust this device to reset checklists.")
            }
            return
        }

        val fp = filePasswordChars ?: return
        val isOfflineSave = state.mode == VaultMode.OFFLINE
        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Resetting checklist...") }
            try {
                val serializedHtml = HtmlCodec.serializeBlocksToHtml(resetBlocks)
                val newHash = crypto.sha256Hex(serializedHtml)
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
                val existingEntry = _uiState.value.entries.firstOrNull { it.id == open.id }

                val updatedEntry: DriveFileEntry
                var pendingOutboxCountNow = _uiState.value.pendingOutboxCount
                if (isOfflineSave) {
                    val now = clock()
                    val baseUpdatedEntry = (existingEntry ?: DriveFileEntry(id = open.id, name = open.name)).copy(
                        appProperties = updatedMeta,
                        size = cipherBytes,
                        cached = true,
                        pendingOfflineSync = true,
                    )
                    updatedEntry = localVault.cacheUpsertedNote(
                        filePassword = fp,
                        entry = baseUpdatedEntry,
                        cipher = outerCipher,
                        settingsJson = _uiState.value.settings,
                        accountKey = activeAccountKey,
                    ) ?: baseUpdatedEntry
                    val existingOps = runCatching { localVault.listOfflineOutboxOps(fp, activeAccountKey) }
                        .getOrDefault(emptyList())
                    val priorOp = existingOps.lastOrNull { it.noteId == open.id }
                    val coalescedOp = if (priorOp != null && priorOp.opType == OfflineOutboxOp.OP_CREATE) {
                        priorOp.copy(noteName = open.name, cipher = outerCipher, updatedAt = now)
                    } else {
                        OfflineOutboxOp(
                            opId = priorOp?.opId ?: UUID.randomUUID().toString(),
                            accountKey = activeAccountKey,
                            opType = OfflineOutboxOp.OP_UPDATE,
                            noteId = open.id,
                            noteName = open.name,
                            cipher = outerCipher,
                            baseModifiedTime = priorOp?.baseModifiedTime ?: existingEntry?.modifiedTime,
                            baseMd5 = priorOp?.baseMd5 ?: existingEntry?.md5Checksum,
                            createdAt = priorOp?.createdAt ?: now,
                            updatedAt = now,
                        )
                    }
                    localVault.enqueueOfflineOutboxOp(coalescedOp, fp, activeAccountKey)
                    pendingOutboxCountNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                        .getOrDefault(pendingOutboxCountNow)
                } else {
                    driveApi.updateTextFile(
                        fileId = open.id,
                        content = outerCipher,
                        appProperties = updatedMeta,
                    )
                    val baseUpdatedEntry = (existingEntry ?: DriveFileEntry(id = open.id, name = open.name)).copy(
                        appProperties = updatedMeta,
                        size = cipherBytes,
                        cached = true,
                        pendingOfflineSync = false,
                    )
                    updatedEntry = writeThroughUpsert(baseUpdatedEntry, outerCipher)
                }

                savedContentHtml = serializedHtml
                savedContentHash = newHash
                val smart = buildRichTextSmartSnapshot(resetBlocks, serializedHtml)
                if (updatedEntry.modifiedTime != null) {
                    openNoteLoadedModifiedTime = updatedEntry.modifiedTime
                }
                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries.map { if (it.id == open.id) updatedEntry else it },
                        pendingOutboxCount = pendingOutboxCountNow,
                        openNote = cur.openNote?.takeIf { it.id == open.id }?.copy(
                            blocks = resetBlocks,
                            meta = updatedMeta,
                            cached = updatedEntry.cached,
                            localKey = updatedEntry.localKey,
                            approxBytes = cipherBytes,
                            isDirty = false,
                            quickCopyLines = smart.quickCopyLines,
                            quickCopyFields = smart.quickCopyFields,
                            loginCombo = smart.loginCombo,
                            loginRelay = smart.loginRelay,
                            inlineTags = smart.inlineTags,
                            wikiLinks = smart.wikiLinks,
                            headings = smart.headings,
                            wifiBlock = smart.wifiBlock,
                            invalidLuhnCards = smart.invalidLuhnCards,
                            embeddedPdfs = smart.embeddedPdfs,
                            pairedIdImages = smart.pairedIdImages,
                            rotatablePasswords = smart.rotatablePasswords,
                            checklistProgress = smart.checklistProgress,
                        ) ?: cur.openNote,
                        toastMessage = if (isOfflineSave) {
                            "Reset ${progress.done} checklist item(s) offline — will sync when online"
                        } else {
                            "Reset ${progress.done} checklist item(s)"
                        },
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Reset failed", "Could not reset checklist items."),
                    )
                }
            }
        }
    }

    fun openStorageAnalyzer() {
        onUserActivity()
        if (filePasswordChars == null) return
        storageAnalyzerJob?.cancel()
        storageAnalyzerJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    storageAnalyzerState = StorageAnalyzerDialogState(
                        isOpen = true,
                        isLoading = true,
                    ),
                )
            }
            try {
                val scanned = decryptAllNormalNotesForScan()
                val htmlMap = scanned.notes.associate { it.entry.id to it.bodyHtml }
                storageAnalyzerHtmlCache = htmlMap
                val entriesSnapshot = _uiState.value.entries
                val report = withContext(Dispatchers.Default) {
                    VaultStorageAnalyzer.analyzeVaultStorage(
                        entries = entriesSnapshot,
                        decryptedNormalNotes = htmlMap,
                    )
                }
                if (filePasswordChars == null) return@launch
                _uiState.update { cur ->
                    cur.copy(
                        storageAnalyzerState = cur.storageAnalyzerState.copy(
                            isLoading = false,
                            report = report,
                            error = null,
                        ),
                    )
                }
            } catch (_: CancellationException) {
                throw CancellationException()
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        storageAnalyzerState = cur.storageAnalyzerState.copy(
                            isLoading = false,
                            error = "Could not analyze vault storage.",
                        ),
                    )
                }
            }
        }
    }

    fun closeStorageAnalyzer() {
        storageAnalyzerJob?.cancel()
        storageAnalyzerJob = null
        storageAnalyzerHtmlCache = emptyMap()
        _uiState.update { it.copy(storageAnalyzerState = StorageAnalyzerDialogState()) }
    }

    fun compressEmbeddedImagesInNote(noteId: String) {
        onUserActivity()
        val state = _uiState.value
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update {
                it.copy(
                    storageAnalyzerState = it.storageAnalyzerState.copy(
                        error = "Connect online to compress embedded images.",
                    ),
                    toastMessage = "Connect online to compress embedded images.",
                )
            }
            return
        }
        val fp = filePasswordChars ?: return
        val entry = state.entries.firstOrNull { it.id == noteId } ?: return
        if (entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true) {
            _uiState.update {
                it.copy(
                    storageAnalyzerState = it.storageAnalyzerState.copy(
                        error = "Sensitive notes are skipped by automatic image compression.",
                    ),
                )
            }
            return
        }

        storageAnalyzerJob?.cancel()
        storageAnalyzerJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    storageAnalyzerState = it.storageAnalyzerState.copy(
                        compressingNoteId = noteId,
                        error = null,
                    ),
                )
            }
            try {
                val rawBody = storageAnalyzerHtmlCache[noteId]
                    ?: decryptNormalNoteBody(entry)?.let { (isSens, body) -> if (isSens) null else body }
                if (rawBody.isNullOrBlank() || SensitiveNote.isSensitiveContent(rawBody)) {
                    _uiState.update { cur ->
                        cur.copy(
                            storageAnalyzerState = cur.storageAnalyzerState.copy(
                                compressingNoteId = null,
                                error = "Could not read note content for compression.",
                            ),
                        )
                    }
                    return@launch
                }

                val compression = withContext(Dispatchers.Default) {
                    VaultStorageAnalyzer.compressOversizedImagesInHtml(
                        html = rawBody,
                        compressDataUrl = embeddedImageCompressor,
                    )
                }

                if (compression.imagesCompressed == 0 || compression.savedBytes <= 0L) {
                    _uiState.update { cur ->
                        cur.copy(
                            storageAnalyzerState = cur.storageAnalyzerState.copy(
                                compressingNoteId = null,
                                lastCompressionSummary = "No oversized images could be reduced further in \"${entry.name}\".",
                            ),
                        )
                    }
                    return@launch
                }

                val outerCipher = withContext(Dispatchers.Default) {
                    crypto.encryptData(compression.html, fp)
                }
                val updatedMeta = NoteExport.updateNoteMeta(entry.appProperties)
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                driveApi.updateTextFile(
                    fileId = noteId,
                    content = outerCipher,
                    appProperties = updatedMeta,
                )
                val baseUpdatedEntry = entry.copy(
                    appProperties = updatedMeta,
                    size = cipherBytes,
                    cached = true,
                    pendingOfflineSync = false,
                )
                val updatedEntry = writeThroughUpsert(baseUpdatedEntry, outerCipher)
                storageAnalyzerHtmlCache = storageAnalyzerHtmlCache + (noteId to compression.html)

                val nextEntries = _uiState.value.entries.map { if (it.id == noteId) updatedEntry else it }
                val updatedReport = withContext(Dispatchers.Default) {
                    VaultStorageAnalyzer.analyzeVaultStorage(
                        entries = nextEntries,
                        decryptedNormalNotes = storageAnalyzerHtmlCache,
                    )
                }

                val summary = "Compressed ${compression.imagesCompressed} image(s) in \"${entry.name}\": " +
                    "${VaultStorageAnalyzer.formatBytes(compression.beforeBytes)} \u2192 " +
                    "${VaultStorageAnalyzer.formatBytes(compression.afterBytes)} " +
                    "(saved ${VaultStorageAnalyzer.formatBytes(compression.savedBytes)})"

                val openNow = _uiState.value.openNote
                val updatedOpen = if (openNow != null && openNow.id == noteId && openNow.viewMode == NoteViewMode.RICH_TEXT) {
                    val blocks = HtmlCodec.parseHtmlToBlocks(compression.html)
                    val canon = HtmlCodec.serializeBlocksToHtml(blocks)
                    savedContentHtml = canon
                    savedContentHash = crypto.sha256Hex(canon)
                    val smart = buildRichTextSmartSnapshot(blocks, canon)
                    openNow.copy(
                        blocks = blocks,
                        meta = updatedMeta,
                        cached = updatedEntry.cached,
                        localKey = updatedEntry.localKey,
                        approxBytes = cipherBytes,
                        isDirty = false,
                        quickCopyLines = smart.quickCopyLines,
                        quickCopyFields = smart.quickCopyFields,
                        loginCombo = smart.loginCombo,
                        loginRelay = smart.loginRelay,
                        inlineTags = smart.inlineTags,
                        wikiLinks = smart.wikiLinks,
                        headings = smart.headings,
                        wifiBlock = smart.wifiBlock,
                        invalidLuhnCards = smart.invalidLuhnCards,
                        embeddedPdfs = smart.embeddedPdfs,
                        pairedIdImages = smart.pairedIdImages,
                        rotatablePasswords = smart.rotatablePasswords,
                        checklistProgress = smart.checklistProgress,
                    )
                } else {
                    openNow
                }

                _uiState.update { cur ->
                    cur.copy(
                        entries = nextEntries,
                        openNote = updatedOpen,
                        storageAnalyzerState = cur.storageAnalyzerState.copy(
                            compressingNoteId = null,
                            report = updatedReport,
                            lastCompressionSummary = summary,
                            error = null,
                        ),
                        toastMessage = summary,
                    )
                }
            } catch (_: CancellationException) {
                throw CancellationException()
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        storageAnalyzerState = cur.storageAnalyzerState.copy(
                            compressingNoteId = null,
                            error = "Could not compress images for \"${entry.name}\".",
                        ),
                    )
                }
            }
        }
    }

    fun openEmergencyBinder() {
        onUserActivity()
        if (filePasswordChars == null) return
        emergencyBinderJob?.cancel()
        emergencyBinderJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    emergencyBinderState = EmergencyBinderDialogState(
                        isOpen = true,
                        isLoading = true,
                    ),
                )
            }
            try {
                val entriesSnapshot = _uiState.value.entries
                val settingsSnapshot = _uiState.value.settings
                val scanned = decryptAllNormalNotesForScan()
                val htmlMap = scanned.notes.associate { it.entry.id to it.bodyHtml }
                emergencyBinderHtmlCache = htmlMap

                val eligible = withContext(Dispatchers.Default) {
                    EmergencyBinderBuilder.collectEligibleBinderNotes(
                        entries = entriesSnapshot,
                        settings = settingsSnapshot,
                        decryptedNormalNotes = htmlMap,
                    )
                }
                val candidates = eligible.map { n ->
                    EmergencyBinderCandidate(
                        noteId = n.id,
                        noteName = n.name,
                        tags = n.tags,
                        approxBytes = n.approxBytes,
                    )
                }
                val availableTags = candidates
                    .flatMap { it.tags }
                    .distinct()
                    .sortedBy { it.lowercase() }
                val binaryCount = entriesSnapshot.count { entry ->
                    val isSens = entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true
                    val ft = entry.appProperties["FileType"]?.lowercase().orEmpty()
                    !isSens && ft.isNotEmpty() && ft != "richtext"
                }

                if (filePasswordChars == null) return@launch
                _uiState.update { cur ->
                    cur.copy(
                        emergencyBinderState = EmergencyBinderDialogState(
                            isOpen = true,
                            isLoading = false,
                            candidates = candidates,
                            availableTags = availableTags,
                            skippedSensitiveCount = scanned.skippedSensitive,
                            skippedBinaryCount = binaryCount,
                            error = null,
                        ),
                    )
                }
            } catch (_: CancellationException) {
                throw CancellationException()
            } catch (_: Exception) {
                _uiState.update { cur ->
                    cur.copy(
                        emergencyBinderState = cur.emergencyBinderState.copy(
                            isLoading = false,
                            error = "Could not load notes for Emergency Family Binder.",
                        ),
                    )
                }
            }
        }
    }

    fun closeEmergencyBinder() {
        emergencyBinderJob?.cancel()
        emergencyBinderJob = null
        emergencyBinderHtmlCache = emptyMap()
        _uiState.update { it.copy(emergencyBinderState = EmergencyBinderDialogState()) }
    }

    fun createAndShareEmergencyBinder(
        title: String,
        selectedIds: Set<String>,
        passphrase: String,
    ) {
        onUserActivity()
        val check = DeadDropBuilder.validatePassphrase(passphrase)
        if (!check.ok) {
            _uiState.update {
                it.copy(
                    emergencyBinderState = it.emergencyBinderState.copy(error = check.reason),
                    toastMessage = check.reason,
                )
            }
            return
        }
        if (selectedIds.isEmpty()) {
            val msg = "Select at least one note to include in the Emergency Family Binder."
            _uiState.update {
                it.copy(
                    emergencyBinderState = it.emergencyBinderState.copy(error = msg),
                    toastMessage = msg,
                )
            }
            return
        }
        if (filePasswordChars == null) return

        emergencyBinderJob?.cancel()
        emergencyBinderJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = "Encrypting Emergency Family Binder...",
                    emergencyBinderState = it.emergencyBinderState.copy(isBuilding = true, error = null),
                )
            }
            try {
                val htmlMap = emergencyBinderHtmlCache.ifEmpty {
                    decryptAllNormalNotesForScan().notes.associate { it.entry.id to it.bodyHtml }
                }
                val eligible = withContext(Dispatchers.Default) {
                    EmergencyBinderBuilder.collectEligibleBinderNotes(
                        entries = _uiState.value.entries,
                        settings = _uiState.value.settings,
                        decryptedNormalNotes = htmlMap,
                        selectedTag = null,
                        selectedIds = selectedIds,
                    )
                }
                if (eligible.isEmpty()) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            emergencyBinderState = it.emergencyBinderState.copy(
                                isBuilding = false,
                                error = "No eligible non-sensitive notes matched your selection.",
                            ),
                        )
                    }
                    return@launch
                }

                val binderFile = withContext(Dispatchers.Default) {
                    EmergencyBinderBuilder.buildEmergencyBinderHtml(
                        title = title,
                        notes = eligible,
                        passphrase = passphrase,
                        crypto = crypto,
                    )
                }
                emergencyBinderHtmlCache = emptyMap()
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        emergencyBinderState = EmergencyBinderDialogState(),
                        pendingShareFileEvent = PendingShareFileEvent(
                            fileName = binderFile.filename,
                            mimeType = "text/html",
                            content = binderFile.html,
                            subject = "Encrypted Emergency Family Binder: ${binderFile.title}",
                        ),
                        toastMessage = "Emergency Family Binder encrypted (${binderFile.noteCount} notes) — ready to share",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        emergencyBinderState = it.emergencyBinderState.copy(
                            isBuilding = false,
                            error = e.message ?: "Could not encrypt Emergency Family Binder.",
                        ),
                    )
                }
            }
        }
    }

    // =========================================================================
    // Phase 6 Wave C — Native Android Power Tools (#1, #2, #3, #4, #13, #14, #16)
    // =========================================================================

    // ---- #1 In-App Signed APK Updater ---------------------------------------

    fun checkForAppUpdate() {
        onUserActivity()
        if (_uiState.value.updateCheckInProgress || _uiState.value.isDownloadingUpdate) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    updateCheckInProgress = true,
                    updateStatusMessage = "Checking GitHub Releases for updates...",
                )
            }
            val result = withContext(Dispatchers.IO) {
                AppUpdateChecker.checkForUpdate(
                    apiBaseUrl = updateCheckBaseUrl,
                    currentVersion = BuildConfig.VERSION_NAME,
                    allowLocalhostHttp = updateAllowLocalhostHttp,
                )
            }
            val now = clock()
            val curPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            when (result) {
                is UpdateCheckResult.UpdateAvailable -> {
                    val updatedPrefs = curPrefs.copy(
                        lastUpdateCheckAtMs = now,
                        latestKnownReleaseTag = result.release.tagName,
                        latestKnownReleaseVersion = result.release.versionName,
                    )
                    runCatching { localVault.saveLocalSecurityPrefs(updatedPrefs) }
                    _uiState.update {
                        it.copy(
                            updateCheckInProgress = false,
                            availableUpdate = result.release,
                            localSecurityPrefs = updatedPrefs,
                            updateStatusMessage = "Update available: v${result.release.versionName} (current v${result.currentVersion})",
                            toastMessage = "eNotesMgr v${result.release.versionName} is available.",
                        )
                    }
                }
                is UpdateCheckResult.UpToDate -> {
                    val updatedPrefs = curPrefs.copy(
                        lastUpdateCheckAtMs = now,
                        latestKnownReleaseTag = null,
                        latestKnownReleaseVersion = result.latestVersion,
                    )
                    runCatching { localVault.saveLocalSecurityPrefs(updatedPrefs) }
                    _uiState.update {
                        it.copy(
                            updateCheckInProgress = false,
                            availableUpdate = null,
                            localSecurityPrefs = updatedPrefs,
                            updateStatusMessage = "You are up to date (v${result.currentVersion}).",
                            toastMessage = "eNotesMgr is up to date (v${result.currentVersion}).",
                        )
                    }
                }
                is UpdateCheckResult.Error -> {
                    _uiState.update {
                        it.copy(
                            updateCheckInProgress = false,
                            updateStatusMessage = result.message,
                            toastMessage = result.message,
                        )
                    }
                }
            }
        }
    }

    fun setDailyUpdateCheckEnabled(enabled: Boolean) {
        onUserActivity()
        viewModelScope.launch {
            val curPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val updated = curPrefs.copy(dailyUpdateCheckEnabled = enabled)
            runCatching { localVault.saveLocalSecurityPrefs(updated) }
            runCatching { updateCheckWorkerSyncer(enabled) }
            _uiState.update {
                it.copy(
                    localSecurityPrefs = updated,
                    toastMessage = if (enabled) {
                        "Quiet daily update check enabled."
                    } else {
                        "Daily update check disabled."
                    },
                )
            }
        }
    }

    fun downloadAndInstallUpdate() {
        onUserActivity()
        if (_uiState.value.isDownloadingUpdate) return
        viewModelScope.launch {
            var release = _uiState.value.availableUpdate
            if (release == null) {
                _uiState.update {
                    it.copy(
                        isDownloadingUpdate = true,
                        updateStatusMessage = "Fetching latest release details...",
                    )
                }
                val check = withContext(Dispatchers.IO) {
                    AppUpdateChecker.checkForUpdate(
                        apiBaseUrl = updateCheckBaseUrl,
                        currentVersion = BuildConfig.VERSION_NAME,
                        allowLocalhostHttp = updateAllowLocalhostHttp,
                    )
                }
                release = (check as? UpdateCheckResult.UpdateAvailable)?.release
                if (release == null) {
                    val msg = (check as? UpdateCheckResult.Error)?.message
                        ?: "No newer update is currently available."
                    _uiState.update {
                        it.copy(
                            isDownloadingUpdate = false,
                            updateStatusMessage = msg,
                            toastMessage = msg,
                        )
                    }
                    return@launch
                }
                _uiState.update { it.copy(availableUpdate = release) }
            }

            _uiState.update {
                it.copy(
                    isDownloadingUpdate = true,
                    updateStatusMessage = "Downloading & verifying signed APK (SHA-256 + signing cert)...",
                )
            }
            val expectedCert = updateExpectedCertSha256Override
                ?: AppUpdateChecker.resolveExpectedSigningCertSha256(appContext)
            val certExtractor: (File) -> String? = updateApkCertExtractorOverride
                ?: { apkFile -> AppUpdateChecker.extractApkArchiveSigningCertSha256(appContext, apkFile) }
            val targetDir = MediaCaptureHelper.getEphemeralApkDir(appContext)

            val downloadResult = withContext(Dispatchers.IO) {
                AppUpdateChecker.downloadAndVerifySignedApk(
                    apkUrl = release.apkDownloadUrl,
                    sha256Url = release.sha256AssetUrl,
                    targetDir = targetDir,
                    expectedCertSha256 = expectedCert,
                    apkCertExtractor = certExtractor,
                    allowLocalhostHttp = updateAllowLocalhostHttp,
                )
            }

            when (downloadResult) {
                is ApkDownloadResult.Verified -> {
                    _uiState.update {
                        it.copy(
                            isDownloadingUpdate = false,
                            updateStatusMessage = "Verified SHA-256 & signing key. Launching Android installer...",
                            pendingInstallApkEvent = downloadResult.apkFile,
                        )
                    }
                }
                is ApkDownloadResult.Rejected -> {
                    _uiState.update {
                        it.copy(
                            isDownloadingUpdate = false,
                            updateStatusMessage = downloadResult.reason,
                            alertDialog = AlertDialogState("Update Verification Failed", downloadResult.reason),
                        )
                    }
                }
            }
        }
    }

    fun consumePendingInstallApkEvent() {
        _uiState.update { it.copy(pendingInstallApkEvent = null) }
    }

    // ---- #2 Multi-Page Camera Scan -> Single Encrypted PDF ------------------

    fun openMultiPageScanDialog() {
        onUserActivity()
        if (_uiState.value.mode == VaultMode.OFFLINE) {
            _uiState.update {
                it.copy(toastMessage = "Uploading scanned PDFs requires an online connection.")
            }
            return
        }
        _uiState.update {
            it.copy(
                multiPageScanState = MultiPageScanDialogState(
                    isOpen = true,
                    pages = emptyList(),
                    isBuilding = false,
                    error = null,
                ),
            )
        }
    }

    fun closeMultiPageScanDialog() {
        _uiState.update { it.copy(multiPageScanState = MultiPageScanDialogState()) }
    }

    fun addMultiPageScanPage(page: ScannedPdfPage) {
        onUserActivity()
        _uiState.update { cur ->
            val current = cur.multiPageScanState
            val res = MultiPagePdfScanner.addPage(current.pages, page)
            if (res.isSuccess) {
                cur.copy(
                    multiPageScanState = current.copy(
                        pages = res.getOrThrow(),
                        error = null,
                    ),
                )
            } else {
                cur.copy(
                    multiPageScanState = current.copy(
                        error = res.exceptionOrNull()?.message ?: "Maximum ${MultiPagePdfScanner.MAX_PAGES} pages reached.",
                    ),
                )
            }
        }
    }

    fun removeMultiPageScanPage(pageId: String) {
        onUserActivity()
        _uiState.update { cur ->
            val current = cur.multiPageScanState
            cur.copy(
                multiPageScanState = current.copy(
                    pages = MultiPagePdfScanner.removePage(current.pages, pageId),
                    error = null,
                ),
            )
        }
    }

    fun moveMultiPageScanPageUp(index: Int) {
        onUserActivity()
        _uiState.update { cur ->
            val current = cur.multiPageScanState
            cur.copy(
                multiPageScanState = current.copy(
                    pages = MultiPagePdfScanner.movePageUp(current.pages, index),
                ),
            )
        }
    }

    fun moveMultiPageScanPageDown(index: Int) {
        onUserActivity()
        _uiState.update { cur ->
            val current = cur.multiPageScanState
            cur.copy(
                multiPageScanState = current.copy(
                    pages = MultiPagePdfScanner.movePageDown(current.pages, index),
                ),
            )
        }
    }

    fun assembleAndUploadScannedPdf(
        fileName: String,
        sensitive: Boolean = false,
        notePassword: String? = null,
    ) {
        onUserActivity()
        val state = _uiState.value
        val pages = state.multiPageScanState.pages
        if (pages.isEmpty()) {
            _uiState.update {
                it.copy(
                    multiPageScanState = it.multiPageScanState.copy(
                        error = "Capture or pick at least 1 page first.",
                    ),
                )
            }
            return
        }
        if (state.mode == VaultMode.OFFLINE) {
            _uiState.update {
                it.copy(
                    multiPageScanState = it.multiPageScanState.copy(
                        error = "Uploading PDF notes requires an online connection.",
                    ),
                )
            }
            return
        }
        if (sensitive) {
            val pwdErr = SensitiveNote.validateNotePassword(notePassword.orEmpty())
            if (pwdErr != null) {
                _uiState.update {
                    it.copy(multiPageScanState = it.multiPageScanState.copy(error = pwdErr))
                }
                return
            }
        }
        val normalized = MultiPagePdfScanner.normalizePdfFileName(fileName)
        val baseWithoutPdf = normalized.removeSuffix(".pdf")
        val uniqueBase = deduplicateNoteTitle(baseWithoutPdf, state.entries.map { stripExtension(it.name) })
        val finalName = "$uniqueBase.pdf"

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    multiPageScanState = it.multiPageScanState.copy(
                        isBuilding = true,
                        error = null,
                    ),
                )
            }
            val built = withContext(Dispatchers.Default) {
                MultiPagePdfScanner.buildPdfFromPages(pages)
            }
            if (built.isFailure) {
                _uiState.update {
                    it.copy(
                        multiPageScanState = it.multiPageScanState.copy(
                            isBuilding = false,
                            error = built.exceptionOrNull()?.message ?: "Could not assemble PDF document.",
                        ),
                    )
                }
                return@launch
            }
            val pdfBytes = built.getOrThrow()
            _uiState.update { it.copy(multiPageScanState = MultiPageScanDialogState()) }
            uploadFile(
                fileName = finalName,
                bytes = pdfBytes,
                sensitive = sensitive,
                notePassword = notePassword,
            )
        }
    }

    // ---- #3 Zero-Secret Expiry Radar Notifications --------------------------

    fun setExpiryNotificationsEnabled(enabled: Boolean) {
        onUserActivity()
        viewModelScope.launch {
            val curPrefs = runCatching { localVault.getLocalSecurityPrefs() }
                .getOrDefault(_uiState.value.localSecurityPrefs)
            val updated = curPrefs.copy(expiryNotificationsEnabled = enabled)
            runCatching { localVault.saveLocalSecurityPrefs(updated) }
            _uiState.update { it.copy(localSecurityPrefs = updated) }
            if (enabled) {
                syncZeroSecretExpiryScheduleInternal(precomputedItems = null)
                runCatching { expiryScheduleWorkerSyncer(true) }
                _uiState.update {
                    it.copy(toastMessage = "Zero-secret expiry reminder notifications enabled.")
                }
            } else {
                runCatching { expiryScheduleWorkerSyncer(false) }
                runCatching { localVault.clearExpiryNotificationSchedule() }
                _uiState.update {
                    it.copy(toastMessage = "Expiry reminder notifications disabled and schedule cleared.")
                }
            }
        }
    }

    private fun syncZeroSecretExpiryScheduleIfEnabled(precomputedItems: List<VaultExpiryItem>? = null) {
        if (!_uiState.value.localSecurityPrefs.expiryNotificationsEnabled) return
        viewModelScope.launch {
            syncZeroSecretExpiryScheduleInternal(precomputedItems)
        }
    }

    private suspend fun syncZeroSecretExpiryScheduleInternal(precomputedItems: List<VaultExpiryItem>?) {
        if (filePasswordChars == null) return
        val items = precomputedItems ?: run {
            val normalHtmlMap = decryptCachedNormalNotesOnly()
            val textMap = normalHtmlMap.mapValues { (_, html) -> HtmlCodec.extractPlainText(html) }
            ExpiryRadar.collectVaultExpiries(
                entries = _uiState.value.entries,
                settings = _uiState.value.settings,
                decryptedTexts = textMap,
            ).items
        }
        val schedule = ExpiryNotificationPolicy.buildZeroSecretSchedule(items)
        val entities = schedule.map { entry ->
            ExpiryScheduleEntity(
                dueDateEpochDay = entry.dueDateEpochDay,
                itemCount = entry.itemCount,
            )
        }
        runCatching { localVault.replaceExpiryNotificationSchedule(entities) }
    }

    // ---- #13 Single-Note Hand-Over / Guest Lock Mode ------------------------

    fun enterGuestLockMode() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        if (open.viewMode == NoteViewMode.OFFLINE_NOT_CACHED) {
            _uiState.update {
                it.copy(toastMessage = "Connect online to load this note before enabling Hand-Over Lock.")
            }
            return
        }
        if (open.editMode && hasUnsavedChanges()) {
            _uiState.update {
                it.copy(toastMessage = "Save or discard edits before entering Hand-Over Guest Lock.")
            }
            return
        }
        cancelSecretRevealTimers()
        closeCharacterGrid()
        _uiState.update { cur ->
            cur.copy(
                guestLockNoteId = open.id,
                showGuestLockExitPrompt = false,
                guestLockExitError = null,
                openNote = open.copy(
                    editMode = false,
                    quickCopyMode = false,
                    findOpen = false,
                    revealedSecretKeys = emptySet(),
                ),
            )
        }
    }

    fun requestExitGuestLock() {
        if (_uiState.value.guestLockNoteId == null) return
        _uiState.update {
            it.copy(
                showGuestLockExitPrompt = true,
                guestLockExitError = null,
            )
        }
    }

    fun dismissGuestLockExitPrompt() {
        _uiState.update {
            it.copy(
                showGuestLockExitPrompt = false,
                guestLockExitError = null,
            )
        }
    }

    fun completeGuestLockBiometricExit() {
        if (_uiState.value.guestLockNoteId == null) return
        onUserActivity()
        _uiState.update {
            it.copy(
                guestLockNoteId = null,
                showGuestLockExitPrompt = false,
                guestLockExitError = null,
                toastMessage = "Exited Hand-Over Guest Lock.",
            )
        }
    }

    fun verifyMasterPasswordForGuestExit(masterPassword: String) {
        if (_uiState.value.guestLockNoteId == null) return
        if (masterPassword.isEmpty()) {
            _uiState.update { it.copy(guestLockExitError = "Enter your Master Password.") }
            return
        }
        viewModelScope.launch {
            val verified = verifyMasterPasswordLocallyOrDrive(masterPassword)
            if (verified) {
                onUserActivity()
                _uiState.update {
                    it.copy(
                        guestLockNoteId = null,
                        showGuestLockExitPrompt = false,
                        guestLockExitError = null,
                        toastMessage = "Exited Hand-Over Guest Lock.",
                    )
                }
            } else {
                _uiState.update {
                    it.copy(guestLockExitError = "Incorrect Master Password. Guest Lock remains active.")
                }
            }
        }
    }

    private suspend fun verifyMasterPasswordLocallyOrDrive(masterPassword: String): Boolean {
        val expectedFp = filePasswordChars ?: return false
        val mpChars = masterPassword.toCharArray()
        return try {
            val localMeta = runCatching { localVault.getTrustedDeviceMeta(activeAccountKey) }.getOrNull()
            if (localMeta != null && localMeta.configCipher.isNotBlank()) {
                val localMatch = withContext(Dispatchers.Default) {
                    runCatching {
                        val plain = crypto.decryptData(localMeta.configCipher, mpChars)
                        val cfg = VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                        val candidate = cfg.file_password.toCharArray()
                        try {
                            candidate.contentEquals(expectedFp)
                        } finally {
                            Arrays.fill(candidate, '\u0000')
                        }
                    }.getOrDefault(false)
                }
                if (localMatch) return true
            }
            if (_uiState.value.mode == VaultMode.ONLINE && vaultFolders != null) {
                verifyMasterPasswordAgainstDrive(masterPassword)
            } else {
                false
            }
        } finally {
            Arrays.fill(mpChars, '\u0000')
        }
    }

    // ---- #14 Camera 2FA QR Code Scanner (ZXing) -----------------------------

    fun openQrScanDialog() {
        onUserActivity()
        _uiState.update {
            it.copy(
                qrScanState = QrScanDialogState(
                    isOpen = true,
                    isScanning = false,
                    result = null,
                ),
            )
        }
    }

    fun closeQrScanDialog() {
        _uiState.update { it.copy(qrScanState = QrScanDialogState()) }
    }

    fun setQrScanInProgress(scanning: Boolean) {
        _uiState.update { cur ->
            cur.copy(qrScanState = cur.qrScanState.copy(isScanning = scanning))
        }
    }

    fun onQrScanResult(result: TotpQrResult) {
        onUserActivity()
        _uiState.update { cur ->
            cur.copy(
                qrScanState = cur.qrScanState.copy(
                    isOpen = true,
                    isScanning = false,
                    result = result,
                ),
            )
        }
    }

    fun insertScannedTotpIntoCurrentNote(valid: TotpQrResult.Valid) {
        onUserActivity()
        val state = _uiState.value
        val open = state.openNote
        if (open == null || open.viewMode != NoteViewMode.RICH_TEXT || !state.canEditInCurrentMode) {
            _uiState.update {
                it.copy(toastMessage = "Open an editable rich-text note or create a new Login note.")
            }
            return
        }
        val totpLine = QrTotpScanner.formatTotpLineForNote(valid.uri)
        val newBlock = NoteBlock.ParagraphBlock(
            id = newBlockId(),
            segments = listOf(StyledSegment(text = totpLine)),
        )
        val updatedBlocks = open.blocks + newBlock
        val wasEditing = open.editMode
        _uiState.update { it.copy(qrScanState = QrScanDialogState()) }

        if (wasEditing) {
            updateBlocks(updatedBlocks)
            _uiState.update { it.copy(toastMessage = "Inserted 2FA code into \"${open.name}\".") }
        } else {
            viewModelScope.launch {
                _uiState.update { cur ->
                    val currentOpen = cur.openNote ?: return@update cur
                    cur.copy(
                        openNote = currentOpen.copy(
                            editMode = true,
                            blocks = updatedBlocks,
                            isDirty = true,
                        ),
                    )
                }
                val saved = saveCurrentNoteInternal()
                if (saved) {
                    _uiState.update { cur ->
                        cur.copy(
                            openNote = cur.openNote?.copy(editMode = false),
                            toastMessage = "Added 2FA code to \"${open.name}\".",
                        )
                    }
                    refreshWaveATelemetry(allowDriveFetch = false)
                }
            }
        }
    }

    fun createLoginNoteFromScannedTotp(valid: TotpQrResult.Valid) {
        onUserActivity()
        val state = _uiState.value
        val isOfflineCreate = state.mode == VaultMode.OFFLINE
        if (isOfflineCreate && !state.canEditOffline) {
            _uiState.update { it.copy(toastMessage = "Creating notes offline requires a trusted device.") }
            return
        }
        val fp = filePasswordChars ?: return
        val folders = vaultFolders
        if (!isOfflineCreate && folders == null) return

        val suggested = QrTotpScanner.buildSuggestedLoginNoteTitle(valid)
        val uniqueTitle = deduplicateNoteTitle(suggested, state.entries.map { it.name })
        val htmlBody = QrTotpScanner.buildNewLoginNoteHtmlWithTotp(valid)

        _uiState.update { it.copy(qrScanState = QrScanDialogState()) }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Creating 2FA login note...") }
            try {
                val meta = NoteExport.newNoteMeta(sensitive = false)
                val outerCipher = withContext(Dispatchers.Default) {
                    crypto.encryptData(htmlBody, fp)
                }
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val entry: DriveFileEntry
                var pendingOutboxCountNow = _uiState.value.pendingOutboxCount
                if (isOfflineCreate) {
                    val tempId = "offline-${UUID.randomUUID()}"
                    val now = clock()
                    val baseEntry = DriveFileEntry(
                        id = tempId,
                        name = uniqueTitle,
                        appProperties = meta,
                        modifiedTime = Instant.ofEpochMilli(now).toString(),
                        size = cipherBytes,
                        cached = true,
                        pendingOfflineSync = true,
                    )
                    entry = localVault.cacheUpsertedNote(
                        filePassword = fp,
                        entry = baseEntry,
                        cipher = outerCipher,
                        settingsJson = _uiState.value.settings,
                        accountKey = activeAccountKey,
                    ) ?: baseEntry
                    localVault.enqueueOfflineOutboxOp(
                        op = OfflineOutboxOp(
                            opId = UUID.randomUUID().toString(),
                            accountKey = activeAccountKey,
                            opType = OfflineOutboxOp.OP_CREATE,
                            noteId = tempId,
                            noteName = uniqueTitle,
                            cipher = outerCipher,
                            createdAt = now,
                            updatedAt = now,
                        ),
                        filePassword = fp,
                        accountKey = activeAccountKey,
                    )
                    pendingOutboxCountNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                        .getOrDefault(pendingOutboxCountNow + 1)
                } else {
                    val created = driveApi.createTextFile(
                        name = uniqueTitle,
                        content = outerCipher,
                        parentId = folders!!.entries,
                        appProperties = meta,
                    )
                    val baseEntry = created.copy(
                        name = uniqueTitle,
                        appProperties = meta,
                        size = cipherBytes,
                        cached = true,
                    )
                    entry = writeThroughUpsert(baseEntry, outerCipher)
                }

                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries + entry,
                        pendingOutboxCount = pendingOutboxCountNow,
                        toastMessage = "Created \"$uniqueTitle\" with 2FA code.",
                    )
                }
                applyLoadedNoteToState(
                    entry = entry,
                    decryptedContent = htmlBody,
                    isSensitive = false,
                    notePassword = null,
                    approxBytes = cipherBytes,
                    openInEditMode = false,
                )
                refreshWaveATelemetry(allowDriveFetch = false)
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not create login note from QR code."),
                    )
                }
            }
        }
    }

    // ---- #16 Pinned Note Home-Screen Shortcuts ------------------------------

    /**
     * Handle a pinned Home-Screen shortcut (`ACTION_OPEN_PINNED_NOTE` + `EXTRA_NOTE_ID`).
     * Security invariant: NEVER bypasses vault unlock! If locked, queues [noteId] strictly in RAM
     * and opens the note only after the user unlocks via their configured Unlock Method.
     */
    fun handlePinnedNoteShortcut(noteId: String) {
        val cleanId = noteId.trim()
        if (cleanId.isEmpty()) return
        if (isVaultUnlocked()) {
            if (_uiState.value.guestLockNoteId == null) {
                openPinnedShortcutTarget(cleanId)
            }
        } else {
            queuedShortcutNoteId = cleanId
        }
    }

    private fun openPinnedShortcutTarget(noteId: String) {
        val target = _uiState.value.entries.firstOrNull { it.id == noteId }
        if (target != null) {
            _uiState.update { it.copy(screen = VaultScreen.MAIN) }
            selectNote(target)
        } else {
            _uiState.update {
                it.copy(toastMessage = "Pinned note was not found in the active vault.")
            }
        }
    }

    // =========================================================================
    // Phase 6 Wave D — On-Device Offline OCR (#5) & Android 14+ Passkeys (#15)
    // =========================================================================

    fun runOcrOnOpenUploadedImage() {
        onUserActivity()
        val open = _uiState.value.openNote ?: return
        val dataUrl = open.mediaDataUrl?.takeIf { it.isNotBlank() } ?: return
        val isImage = open.viewMode == NoteViewMode.IMAGE ||
            open.mediaMimeType?.startsWith("image/", ignoreCase = true) == true ||
            isImageFileName(open.name)
        if (!isImage) return
        runOcrOnImageDataUrl(
            dataUrl = dataUrl,
            sourceTitle = open.name,
            appendDirectlyToCurrentNote = false,
        )
    }

    fun runOcrOnImageDataUrl(
        dataUrl: String,
        sourceTitle: String = _uiState.value.openNote?.name.orEmpty(),
        appendDirectlyToCurrentNote: Boolean = false,
    ) {
        onUserActivity()
        if (_uiState.value.guestLockNoteId != null) return
        val state = _uiState.value
        val open = state.openNote
        val canAppend = open != null &&
            open.viewMode == NoteViewMode.RICH_TEXT &&
            state.canEditInCurrentMode

        ocrJob?.cancel()
        if (!appendDirectlyToCurrentNote) {
            _uiState.update {
                it.copy(
                    ocrDialogState = OcrDialogState(
                        isOpen = true,
                        isRunning = true,
                        sourceTitle = sourceTitle,
                        sourceImageDataUrl = dataUrl,
                        canAppendToCurrentNote = canAppend,
                    ),
                )
            }
        } else {
            _uiState.update { it.copy(busyMessage = "Extracting text on-device...") }
        }

        ocrJob = viewModelScope.launch {
            val parsedMedia = withContext(Dispatchers.Default) {
                MediaCaptureHelper.parseAndValidateImageDataUri(dataUrl)
                    ?: NoteExport.dataUrlToBytes(dataUrl)?.let { (mime, bytes) ->
                        com.ddastoor.enotesmgr.core.media.ParsedMediaDataUri(mime, bytes)
                    }
            }
            if (parsedMedia == null) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        ocrDialogState = OcrDialogState(
                            isOpen = true,
                            isRunning = false,
                            sourceTitle = sourceTitle,
                            sourceImageDataUrl = dataUrl,
                            canAppendToCurrentNote = canAppend,
                            statusMessage = "Could not decode image bytes for OCR.",
                            isError = true,
                        ),
                    )
                }
                return@launch
            }

            val result = try {
                ocrEngine.recognizeText(parsedMedia.bytes)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                OcrResult.Failure(t.message?.takeIf { it.isNotBlank() } ?: "Text extraction failed.")
            } finally {
                parsedMedia.wipe()
            }

            if (appendDirectlyToCurrentNote) {
                _uiState.update { it.copy(busyMessage = null) }
            }

            when (result) {
                is OcrResult.Success -> {
                    if (appendDirectlyToCurrentNote && canAppend) {
                        appendOcrTextToCurrentNote(
                            extractedText = result.text,
                            targetImageDataUrl = dataUrl,
                        )
                    } else {
                        _uiState.update {
                            it.copy(
                                ocrDialogState = OcrDialogState(
                                    isOpen = true,
                                    isRunning = false,
                                    sourceTitle = sourceTitle,
                                    sourceImageDataUrl = dataUrl,
                                    canAppendToCurrentNote = canAppend,
                                    extractedText = result.text,
                                    blockCount = result.blockCount,
                                    statusMessage = null,
                                    isError = false,
                                ),
                            )
                        }
                    }
                }

                OcrResult.Empty -> {
                    _uiState.update {
                        it.copy(
                            ocrDialogState = OcrDialogState(
                                isOpen = true,
                                isRunning = false,
                                sourceTitle = sourceTitle,
                                sourceImageDataUrl = dataUrl,
                                canAppendToCurrentNote = canAppend,
                                statusMessage = "No readable text was detected in this image.",
                                isError = false,
                            ),
                        )
                    }
                }

                is OcrResult.Unavailable -> {
                    _uiState.update {
                        it.copy(
                            ocrDialogState = OcrDialogState(
                                isOpen = true,
                                isRunning = false,
                                sourceTitle = sourceTitle,
                                sourceImageDataUrl = dataUrl,
                                canAppendToCurrentNote = canAppend,
                                statusMessage = result.reason,
                                isError = true,
                            ),
                        )
                    }
                }

                is OcrResult.Failure -> {
                    _uiState.update {
                        it.copy(
                            ocrDialogState = OcrDialogState(
                                isOpen = true,
                                isRunning = false,
                                sourceTitle = sourceTitle,
                                sourceImageDataUrl = dataUrl,
                                canAppendToCurrentNote = canAppend,
                                statusMessage = result.reason,
                                isError = true,
                            ),
                        )
                    }
                }
            }
        }
    }

    fun closeOcrDialog() {
        ocrJob?.cancel()
        ocrJob = null
        _uiState.update { it.copy(ocrDialogState = OcrDialogState()) }
    }

    fun copyOcrTextToClipboard(text: String) {
        onUserActivity()
        if (text.isBlank()) return
        copySecret(text = text, label = "Extracted OCR text", seconds = 30)
    }

    fun createNoteFromOcrText(
        extractedText: String,
        sourceTitle: String = _uiState.value.ocrDialogState.sourceTitle,
    ) {
        onUserActivity()
        val cleaned = extractedText.trim()
        if (cleaned.isEmpty()) return
        val state = _uiState.value
        val isOfflineCreate = state.mode == VaultMode.OFFLINE
        if (isOfflineCreate && !state.canEditOffline) {
            _uiState.update { it.copy(toastMessage = "Creating notes offline requires a trusted device.") }
            return
        }
        val fp = filePasswordChars ?: return
        val folders = vaultFolders
        if (!isOfflineCreate && folders == null) return

        val baseName = stripExtension(sourceTitle.trim()).ifEmpty { "Extracted Text" }
        val suggested = "$baseName (OCR)"
        val uniqueTitle = deduplicateNoteTitle(suggested, state.entries.map { it.name })
        val blocks = cleaned.split('\n').map { line ->
            NoteBlock.ParagraphBlock(
                id = newBlockId(),
                segments = if (line.isEmpty()) emptyList() else listOf(StyledSegment(text = line)),
            )
        }
        val htmlBody = HtmlCodec.serializeBlocksToHtml(blocks)

        _uiState.update { it.copy(ocrDialogState = OcrDialogState()) }

        viewModelScope.launch {
            _uiState.update { it.copy(busyMessage = "Creating note from OCR text...") }
            try {
                val meta = NoteExport.newNoteMeta(sensitive = false)
                val outerCipher = withContext(Dispatchers.Default) {
                    crypto.encryptData(htmlBody, fp)
                }
                val cipherBytes = outerCipher.toByteArray(StandardCharsets.UTF_8).size.toLong()
                val entry: DriveFileEntry
                var pendingOutboxCountNow = _uiState.value.pendingOutboxCount
                if (isOfflineCreate) {
                    val tempId = "offline-${UUID.randomUUID()}"
                    val now = clock()
                    val baseEntry = DriveFileEntry(
                        id = tempId,
                        name = uniqueTitle,
                        appProperties = meta,
                        modifiedTime = Instant.ofEpochMilli(now).toString(),
                        size = cipherBytes,
                        cached = true,
                        pendingOfflineSync = true,
                    )
                    entry = localVault.cacheUpsertedNote(
                        filePassword = fp,
                        entry = baseEntry,
                        cipher = outerCipher,
                        settingsJson = _uiState.value.settings,
                        accountKey = activeAccountKey,
                    ) ?: baseEntry
                    localVault.enqueueOfflineOutboxOp(
                        op = OfflineOutboxOp(
                            opId = UUID.randomUUID().toString(),
                            accountKey = activeAccountKey,
                            opType = OfflineOutboxOp.OP_CREATE,
                            noteId = tempId,
                            noteName = uniqueTitle,
                            cipher = outerCipher,
                            createdAt = now,
                            updatedAt = now,
                        ),
                        filePassword = fp,
                        accountKey = activeAccountKey,
                    )
                    pendingOutboxCountNow = runCatching { localVault.countOfflineOutboxOps(activeAccountKey) }
                        .getOrDefault(pendingOutboxCountNow + 1)
                } else {
                    val created = driveApi.createTextFile(
                        name = uniqueTitle,
                        content = outerCipher,
                        parentId = folders!!.entries,
                        appProperties = meta,
                    )
                    val baseEntry = created.copy(
                        name = uniqueTitle,
                        appProperties = meta,
                        size = cipherBytes,
                        cached = true,
                    )
                    entry = writeThroughUpsert(baseEntry, outerCipher)
                }

                _uiState.update { cur ->
                    cur.copy(
                        busyMessage = null,
                        entries = cur.entries + entry,
                        pendingOutboxCount = pendingOutboxCountNow,
                        toastMessage = "Created \"$uniqueTitle\" from extracted text.",
                    )
                }
                applyLoadedNoteToState(
                    entry = entry,
                    decryptedContent = htmlBody,
                    isSensitive = false,
                    notePassword = null,
                    approxBytes = cipherBytes,
                    openInEditMode = false,
                )
                refreshWaveATelemetry(allowDriveFetch = false)
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        alertDialog = AlertDialogState("Error", "Could not create note from OCR text."),
                    )
                }
            }
        }
    }

    fun appendOcrTextToCurrentNote(
        extractedText: String,
        targetImageDataUrl: String? = _uiState.value.ocrDialogState.sourceImageDataUrl,
    ) {
        onUserActivity()
        val formatted = formatAppendedOcrBlock(extractedText)
        if (formatted.isEmpty()) return
        val state = _uiState.value
        val open = state.openNote
        if (open == null || open.viewMode != NoteViewMode.RICH_TEXT || !state.canEditInCurrentMode) {
            _uiState.update {
                it.copy(toastMessage = "Open an editable rich-text note to append extracted text.")
            }
            return
        }

        val ocrBlocks = formatted.split('\n').map { line ->
            NoteBlock.ParagraphBlock(
                id = newBlockId(),
                segments = if (line.isEmpty()) emptyList() else listOf(StyledSegment(text = line)),
            )
        }
        val normalizedTarget = targetImageDataUrl?.trim().orEmpty()
        val imageIndex = if (normalizedTarget.isNotEmpty()) {
            open.blocks.indexOfFirst { block ->
                block is NoteBlock.ImageEmbedBlock && block.dataUrl.trim() == normalizedTarget
            }
        } else {
            -1
        }
        val updatedBlocks = if (imageIndex >= 0) {
            buildList(open.blocks.size + ocrBlocks.size) {
                addAll(open.blocks.subList(0, imageIndex + 1))
                addAll(ocrBlocks)
                if (imageIndex + 1 < open.blocks.size) {
                    addAll(open.blocks.subList(imageIndex + 1, open.blocks.size))
                }
            }
        } else {
            open.blocks + ocrBlocks
        }

        val wasEditing = open.editMode
        _uiState.update { it.copy(ocrDialogState = OcrDialogState()) }

        if (wasEditing) {
            updateBlocks(updatedBlocks)
            _uiState.update { it.copy(toastMessage = "Appended extracted text into \"${open.name}\".") }
        } else {
            viewModelScope.launch {
                _uiState.update { cur ->
                    val currentOpen = cur.openNote ?: return@update cur
                    cur.copy(
                        openNote = currentOpen.copy(
                            editMode = true,
                            blocks = updatedBlocks,
                            isDirty = true,
                        ),
                    )
                }
                val saved = saveCurrentNoteInternal()
                if (saved) {
                    _uiState.update { cur ->
                        cur.copy(
                            openNote = cur.openNote?.copy(editMode = false),
                            toastMessage = "Extracted & appended OCR text to \"${open.name}\".",
                        )
                    }
                    refreshWaveATelemetry(allowDriveFetch = false)
                }
            }
        }
    }

    // ---- #15 Passkeys Manager UI Actions (ZERO private keys in UI state) ----

    fun openPasskeysManager() {
        onUserActivity()
        loadPasskeysIntoManager(openDialog = true)
    }

    fun refreshPasskeysManager() {
        onUserActivity()
        loadPasskeysIntoManager(openDialog = true)
    }

    fun closePasskeysManager() {
        passkeysJob?.cancel()
        passkeysJob = null
        _uiState.update { it.copy(passkeysState = PasskeysDialogState()) }
    }

    fun deletePasskeyFromManager(credentialId: String) {
        onUserActivity()
        val cleanId = credentialId.trim()
        if (cleanId.isEmpty()) return
        val fpCopy = filePasswordChars?.copyOf() ?: return
        val acct = activeAccountKey
        val online = _uiState.value.mode == VaultMode.ONLINE
        val token = if (online) driveApi.accessToken else null
        val configId = if (online) vaultFolders?.config else null

        passkeysJob?.cancel()
        _uiState.update {
            it.copy(
                passkeysState = it.passkeysState.copy(isLoading = true, error = null),
            )
        }
        passkeysJob = viewModelScope.launch {
            try {
                val updated = passkeyRepository.deletePasskey(
                    accountKey = acct,
                    filePassword = fpCopy,
                    credentialId = cleanId,
                    driveToken = token,
                    configFolderId = configId,
                )
                val safeList = updated.passkeys.map { it.toSafeSummary() }
                passkeySessionBridge.updateSummaries(acct, safeList, vaultFolders?.config)
                _uiState.update {
                    it.copy(
                        passkeysState = PasskeysDialogState(
                            isOpen = true,
                            isLoading = false,
                            items = safeList,
                            error = null,
                        ),
                        toastMessage = "Passkey deleted.",
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        passkeysState = it.passkeysState.copy(
                            isLoading = false,
                            error = t.message?.takeIf { m -> m.isNotBlank() } ?: "Could not delete passkey.",
                        ),
                    )
                }
            } finally {
                Arrays.fill(fpCopy, '\u0000')
            }
        }
    }

    private fun loadPasskeysIntoManager(openDialog: Boolean) {
        val fpCopy = filePasswordChars?.copyOf() ?: run {
            if (openDialog) {
                _uiState.update {
                    it.copy(
                        passkeysState = PasskeysDialogState(
                            isOpen = true,
                            isLoading = false,
                            error = "Unlock your vault first to view passkeys.",
                        ),
                    )
                }
            }
            return
        }
        val acct = activeAccountKey
        val online = _uiState.value.mode == VaultMode.ONLINE
        val token = if (online) driveApi.accessToken else null
        val configId = if (online) vaultFolders?.config else null

        passkeysJob?.cancel()
        if (openDialog) {
            _uiState.update {
                it.copy(
                    passkeysState = it.passkeysState.copy(
                        isOpen = true,
                        isLoading = true,
                        error = null,
                    ),
                )
            }
        }

        passkeysJob = viewModelScope.launch {
            try {
                val store = passkeyRepository.loadPasskeys(
                    accountKey = acct,
                    filePassword = fpCopy,
                    driveToken = token,
                    configFolderId = configId,
                )
                val safeList = store.passkeys.map { it.toSafeSummary() }
                passkeySessionBridge.updateSummaries(acct, safeList, vaultFolders?.config)
                if (openDialog) {
                    _uiState.update {
                        it.copy(
                            passkeysState = PasskeysDialogState(
                                isOpen = true,
                                isLoading = false,
                                items = safeList,
                                error = null,
                            ),
                        )
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                if (openDialog) {
                    _uiState.update {
                        it.copy(
                            passkeysState = it.passkeysState.copy(
                                isOpen = true,
                                isLoading = false,
                                error = t.message?.takeIf { m -> m.isNotBlank() } ?: "Could not load passkeys.",
                            ),
                        )
                    }
                }
            } finally {
                Arrays.fill(fpCopy, '\u0000')
            }
        }
    }

    override fun onCleared() {
        super.onCleared()
        stopPeriodicBackgroundSync()
        ramSearchJob?.cancel()
        characterGridJob?.cancel()
        draftSaveJob?.cancel()
        auditScanJob?.cancel()
        expiryScanJob?.cancel()
        backlinksJob?.cancel()
        lockoutCooldownJob?.cancel()
        batchLoginJob?.cancel()
        waveATelemetryJob?.cancel()
        authenticatorHubJob?.cancel()
        storageAnalyzerJob?.cancel()
        emergencyBinderJob?.cancel()
        ocrJob?.cancel()
        passkeysJob?.cancel()
        emergencyBinderHtmlCache = emptyMap()
        storageAnalyzerHtmlCache = emptyMap()
        silentReconnectRetryJob?.cancel()
        silentReconnectRetryJob = null
        connectedPillHideJob?.cancel()
        connectedPillHideJob = null
        activeRemoteConflictEntry = null
        openNoteLoadedModifiedTime = null
        lastPersistedSettings = null
        autofillHydrateJob?.cancel()
        autofillSaveMatchJob?.cancel()
        cancelSecretRevealTimers()
        clearPendingUnlockContexts()
        activeLoginMapper = null
        queuedShortcutAction = null
        queuedShortcutNoteId = null
        queuedIncomingShare?.wipeSensitiveBytes()
        queuedIncomingShare = null
        autofillBridge.clearSession(clearPendingSave = false)
        passkeySessionBridge.clearSession()
        wipeCharArray(pendingBackupFilePassword)
        pendingBackupFilePassword = null
        escapeHatchSession.invalidate()
        setFilePassword(null)
        setCurrentNotePassword(null)
        screenProtection.revokeTemporaryScreenshots()
        clipboard.clearOnLock()
        sweepEphemeralFiles()
        container.setSessionCallbacks(null, null)
    }

    companion object {
        private const val MAX_RECENT_NOTES: Int = 5
        private const val MAX_UNDO_HISTORY: Int = 50
        private const val SECRET_REVEAL_TIMEOUT_MS: Long = 10_000L
        internal const val DEFAULT_CHAR_GRID_TIMEOUT_SECONDS: Int = 10
        internal const val DEFAULT_DRAFT_DEBOUNCE_MS: Long = 600L
        internal const val TWO_FACTOR_UNLOCK_REQUIRED_ERROR: String =
            "Both Master Password and Biometrics are required to unlock."
        internal const val BIOMETRICS_ONLY_REQUIRED_ERROR: String =
            "Biometrics Only unlock is active on this device. Unlock with Biometrics."
        internal const val BIOMETRIC_KEY_INVALIDATED_WARNING: String =
            "Biometric unlock was reset because device fingerprints or lock screen changed. " +
                "Unlock method reverted to Master Password Only — please unlock with your Master Password."
        internal const val REMOTE_EDIT_CONFLICT_NOTICE: String =
            "This note was updated on Google Drive while you were editing. " +
                "Save to overwrite or reload the remote version."
        private val SCRATCHPAD_TIME_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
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

        private fun sortOrderToMode(order: String?): NoteSortMode = when (order?.trim()?.lowercase()) {
            "modified" -> NoteSortMode.MODIFIED_NEWEST
            "recent" -> NoteSortMode.RECENT
            else -> NoteSortMode.ALPHA_ASC
        }

        private fun modeToWebSortOrder(mode: NoteSortMode): String? = when (mode) {
            NoteSortMode.ALPHA_ASC -> "alpha"
            NoteSortMode.MODIFIED_NEWEST -> "modified"
            NoteSortMode.RECENT -> "recent"
            else -> null
        }

        private fun stripExtension(name: String): String = EXTENSION_RE.replace(name, "")

        private fun isImageFileName(name: String): Boolean {
            val lower = name.trim().lowercase()
            return lower.endsWith(".png") ||
                lower.endsWith(".jpg") ||
                lower.endsWith(".jpeg") ||
                lower.endsWith(".webp") ||
                lower.endsWith(".gif") ||
                lower.endsWith(".bmp")
        }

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
