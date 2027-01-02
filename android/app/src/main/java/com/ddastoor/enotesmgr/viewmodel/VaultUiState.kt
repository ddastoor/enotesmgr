package com.ddastoor.enotesmgr.viewmodel

import android.app.PendingIntent
import com.ddastoor.enotesmgr.core.audit.DuplicateAuditReport
import com.ddastoor.enotesmgr.core.audit.HibpBreachReport
import com.ddastoor.enotesmgr.core.audit.HibpProgress
import com.ddastoor.enotesmgr.core.audit.LocalPasswordAuditReport
import com.ddastoor.enotesmgr.core.audit.SafeMergePreview
import com.ddastoor.enotesmgr.core.backup.BackupRestoreMode
import com.ddastoor.enotesmgr.core.backup.BackupRestorePlan
import com.ddastoor.enotesmgr.core.backup.CsvImportPreview
import com.ddastoor.enotesmgr.core.backup.ParsedVaultBackup
import com.ddastoor.enotesmgr.core.device.AdminAccessResult
import com.ddastoor.enotesmgr.core.device.ConsoleDeviceItem
import com.ddastoor.enotesmgr.core.device.DeviceConsolePolicy
import com.ddastoor.enotesmgr.core.device.EscapeHatchMethod
import com.ddastoor.enotesmgr.core.diff.LineDiffResult
import com.ddastoor.enotesmgr.core.expiry.ExpiryRadar
import com.ddastoor.enotesmgr.core.expiry.VaultExpiryItem
import com.ddastoor.enotesmgr.core.expiry.VaultExpiryReport
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.lockout.LockoutDisplayCopy
import com.ddastoor.enotesmgr.core.login.BatchLoginScanReport
import com.ddastoor.enotesmgr.core.login.InteractiveMapperState
import com.ddastoor.enotesmgr.core.media.ScannedPdfPage
import com.ddastoor.enotesmgr.core.media.VaultStorageReport
import com.ddastoor.enotesmgr.core.passkeys.SafePasskeySummary
import com.ddastoor.enotesmgr.core.pdf.EmbeddedPdfItem
import com.ddastoor.enotesmgr.core.pdf.PairedIdImage
import com.ddastoor.enotesmgr.core.richtext.FindMatch
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.smart.CharGridCell
import com.ddastoor.enotesmgr.core.smart.ChecklistProgress
import com.ddastoor.enotesmgr.core.smart.HomeDashboardModel
import com.ddastoor.enotesmgr.core.smart.HomeDashboardPolicy
import com.ddastoor.enotesmgr.core.smart.InvalidLuhnCard
import com.ddastoor.enotesmgr.core.smart.LoginCombo
import com.ddastoor.enotesmgr.core.smart.LoginRelaySequence
import com.ddastoor.enotesmgr.core.smart.NoteFilterPolicy
import com.ddastoor.enotesmgr.core.smart.NoteHeading
import com.ddastoor.enotesmgr.core.smart.NoteSortMode
import com.ddastoor.enotesmgr.core.smart.NoteTitleRef
import com.ddastoor.enotesmgr.core.smart.PasswordCandidateInfo
import com.ddastoor.enotesmgr.core.smart.QuickCopyField
import com.ddastoor.enotesmgr.core.smart.SmartNoteFilter
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.WifiBlock
import com.ddastoor.enotesmgr.core.totp.AuthenticatorEntry
import com.ddastoor.enotesmgr.core.totp.QrMatrix
import com.ddastoor.enotesmgr.core.totp.TotpQrResult
import com.ddastoor.enotesmgr.core.update.GitHubReleaseInfo
import java.io.File
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.local.VaultSyncProgress
import com.ddastoor.enotesmgr.data.model.CachedVaultStats
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.DriveRevision
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.LockoutIntrusionEvent
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TrustedAccountSummary
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.GraduatedThreatAssessment
import com.ddastoor.enotesmgr.security.IntegrityReport
import com.ddastoor.enotesmgr.security.ScreenProtectionState
import com.ddastoor.enotesmgr.ui.theme.NoteFontScale

/** Top-level navigation destinations for the single-activity Compose app. */
enum class VaultScreen {
    LOGIN,
    SETUP,
    UNLOCK,
    MAIN,
    SETTINGS,
    RECOVERY_CODES,
    ROOT_BLOCKED,
}

enum class VaultMode {
    ONLINE,
    OFFLINE,
}

enum class ConnectionPillKind {
    HIDDEN,
    OFFLINE,
    CONNECTING,
    CONNECTED_SYNCED,
    NEEDS_ACTION,
}

data class ConnectionPillState(
    val kind: ConnectionPillKind = ConnectionPillKind.HIDDEN,
    val message: String = "",
    val actionLabel: String? = null,
    val pendingOutboxCount: Int = 0,
)

enum class UnsavedChoice {
    SAVE,
    DISCARD,
    CANCEL,
}

enum class NoteViewMode {
    EMPTY,
    RICH_TEXT,
    IMAGE,
    AUDIO,
    PDF,
    UNDISPLAYABLE,
    OFFLINE_NOT_CACHED,
}

enum class ReplaceAccountSource {
    UNLOCK,
    SETTINGS_SYNC,
}

sealed interface PendingUnsavedAction {
    data object ExitEditMode : PendingUnsavedAction
    data class SelectNote(val entry: DriveFileEntry) : PendingUnsavedAction
    data object ReturnToHomeDashboard : PendingUnsavedAction
    data object RefreshNote : PendingUnsavedAction
    data object OpenSettings : PendingUnsavedAction
    data object LockOrLogout : PendingUnsavedAction
}

data class UnsavedChangesPrompt(
    val message: String,
    val pendingAction: PendingUnsavedAction,
)

data class AlertDialogState(
    val title: String,
    val message: String,
)

data class PendingSensitiveUnlock(
    val entry: DriveFileEntry,
    val error: String? = null,
)

data class PendingTotpChallenge(
    val isOffline: Boolean,
    val forReconnect: Boolean = false,
    val remainingAttempts: Int = 5,
    val error: String? = null,
)

data class PendingRecoveryReset(
    val remainingCodesAfterUse: Int,
    val totpCurrentlyEnabled: Boolean,
    val error: String? = null,
)

data class PendingReconnectMasterVerify(
    val error: String? = null,
)

data class PendingMissingConfigDecision(
    val noteCount: Int,
)

data class PendingReplaceTrustedAccount(
    val existingEmail: String,
    val newEmail: String,
    val source: ReplaceAccountSource,
)

data class MandatoryRecoveryReminder(
    val remainingCount: Int,
    val fromReset: Boolean = false,
)

data class RecoveryCodesFlowState(
    val codes: List<String>,
    val oldFilesCount: Int,
    val filename: String,
    val mandatory: Boolean = false,
    val fromReset: Boolean = false,
    val fromSetup: Boolean = false,
    val error: String? = null,
)

data class TotpEnrollmentState(
    val secret: String,
    val formattedSecret: String,
    val otpAuthUri: String,
    val qrMatrix: QrMatrix,
    val error: String? = null,
)

/**
 * RAM-only banner state for crash-recovery encrypted edit drafts (#23).
 * Strictly NEVER created for Sensitive Notes.
 */
data class RecoverableDraftState(
    val noteId: String,
    val savedAtMs: Long,
    val contentHtml: String,
)

/**
 * Volatile RAM-only 10-second Character-Position Grid (#29).
 * Immediately dismissed on timeout, Privacy Curtain, screen capture, or vault lock.
 */
data class CharacterGridState(
    val label: String,
    val cells: List<CharGridCell>,
    val remainingSeconds: Int = 10,
    val countdownStarted: Boolean = true,
)

/**
 * Encrypted 30-day Trash item (#17).
 */
data class TrashedVaultItem(
    val id: String,
    val name: String,
    val deletedAt: String,
    val sensitive: Boolean,
    val daysRemaining: Int,
)

data class TrashDialogState(
    val isOpen: Boolean = false,
    val isLoading: Boolean = false,
    val items: List<TrashedVaultItem> = emptyList(),
    val error: String? = null,
)

data class ExpiryRadarDialogState(
    val isOpen: Boolean = false,
    val isLoading: Boolean = false,
    val report: VaultExpiryReport? = null,
    val error: String? = null,
)

data class SecurityAuditDialogState(
    val isOpen: Boolean = false,
    val isScanningLocal: Boolean = false,
    val isCheckingHibp: Boolean = false,
    val hibpProgress: HibpProgress? = null,
    val localReport: LocalPasswordAuditReport? = null,
    val hibpReport: HibpBreachReport? = null,
    val duplicateReport: DuplicateAuditReport? = null,
    val mergePreview: SafeMergePreview? = null,
    val skippedSensitiveCount: Int = 0,
    val error: String? = null,
)

data class BacklinksState(
    val noteId: String = "",
    val isLoading: Boolean = false,
    val items: List<NoteTitleRef> = emptyList(),
)

data class ScratchpadSheetState(
    val isOpen: Boolean = false,
    val noteId: String? = null,
    val noteName: String = "",
    val previewText: String = "",
    val isLoading: Boolean = false,
)

data class BulkModeState(
    val enabled: Boolean = false,
    val selectedIds: Set<String> = emptySet(),
)

/**
 * One-shot event instructing MainActivity to share an ephemeral file (e.g. `.ics` reminder or
 * offline encrypted Dead Drop `.html`) via Android Share Sheet using `FileProvider`.
 */
data class PendingShareFileEvent(
    val fileName: String,
    val mimeType: String,
    val content: String,
    val subject: String = fileName,
)

/**
 * One-shot event instructing MainActivity to print an Emergency Recovery Sheet natively via
 * Android `PrintManager` + `PrintedPdfDocument` (zero WebView, zero network).
 */
data class EmergencyRecoveryPrintEvent(
    val accountEmail: String,
    val displayName: String,
    val masterHint: String,
    val recoveryCodes: List<String>,
    val generatedDateIso: String,
)

data class OpenNoteState(
    val id: String,
    val name: String,
    val meta: Map<String, String> = emptyMap(),
    val isSensitive: Boolean = false,
    val cached: Boolean = true,
    val localKey: String? = null,
    val approxBytes: Long? = null,
    val viewMode: NoteViewMode = NoteViewMode.RICH_TEXT,
    val blocks: List<NoteBlock> = emptyList(),
    val mediaDataUrl: String? = null,
    val mediaMimeType: String? = null,
    val viewerNotice: String? = null,
    val editMode: Boolean = false,
    val isDirty: Boolean = false,
    val canUndo: Boolean = false,
    val canRedo: Boolean = false,
    val quickCopyMode: Boolean = false,
    val quickCopyLines: List<QuickCopyLine> = emptyList(),
    val quickCopyFields: List<QuickCopyField> = emptyList(),
    val loginCombo: LoginCombo? = null,
    val loginRelay: LoginRelaySequence = LoginRelaySequence(emptyList()),
    val activeRelayStepIndex: Int = 0,
    val inlineTags: List<String> = emptyList(),
    val wikiLinks: List<String> = emptyList(),
    val headings: List<NoteHeading> = emptyList(),
    val wifiBlock: WifiBlock? = null,
    val invalidLuhnCards: List<InvalidLuhnCard> = emptyList(),
    val embeddedPdfs: List<EmbeddedPdfItem> = emptyList(),
    val pairedIdImages: List<PairedIdImage> = emptyList(),
    val rotatablePasswords: List<PasswordCandidateInfo> = emptyList(),
    val checklistProgress: ChecklistProgress = ChecklistProgress(),
    val recoverableDraft: RecoverableDraftState? = null,
    val findOpen: Boolean = false,
    val findQuery: String = "",
    val findMatches: List<FindMatch> = emptyList(),
    val activeFindIndex: Int = 0,
    val revealedSecretKeys: Set<String> = emptySet(),
    val focusedBlockId: String? = null,
) {
    val isMediaNote: Boolean
        get() = viewMode == NoteViewMode.IMAGE ||
            viewMode == NoteViewMode.AUDIO ||
            viewMode == NoteViewMode.PDF ||
            viewMode == NoteViewMode.UNDISPLAYABLE
}

data class RevisionPreviewState(
    val revision: DriveRevision,
    val html: String,
    val blocks: List<NoteBlock>,
    val isRichText: Boolean,
    val diffAgainstCurrent: LineDiffResult? = null,
)

data class RevisionsDialogState(
    val noteId: String,
    val noteName: String,
    val isLoading: Boolean = false,
    val revisions: List<DriveRevision> = emptyList(),
    val preview: RevisionPreviewState? = null,
    val error: String? = null,
)

data class RamSearchResult(
    val entry: DriveFileEntry,
    val snippet: String,
    val matchCount: Int,
)

data class RamSearchState(
    val isOpen: Boolean = false,
    val query: String = "",
    val isSearching: Boolean = false,
    val scannedCount: Int = 0,
    val totalCount: Int = 0,
    val skippedSensitiveCount: Int = 0,
    val results: List<RamSearchResult> = emptyList(),
)

data class VaultHygieneState(
    val recoveryCodesCount: Int? = null,
    val recoveryCodesStatus: String = "Available online",
    val totpEnabled: Boolean = false,
    val cachedStats: CachedVaultStats? = null,
    val keystoreBacking: String = "",
    val biometricAvailable: Boolean = false,
    val biometricEnrolled: Boolean = false,
    val integrityReport: IntegrityReport? = null,
    val threatAssessment: GraduatedThreatAssessment? = null,
)

// ---- Wave 3 UI State Models (Strictly zero secrets / zero file_password) ----

enum class ConflictResolutionChoice {
    KEEP_LOCAL,
    KEEP_CLOUD,
    SAVE_BOTH,
}

data class OfflineConflictItem(
    val opId: String,
    val noteId: String,
    val noteName: String,
    val opType: String,
    val isSensitive: Boolean,
    val localCipher: String?,
    val localHtml: String?,
    val remoteHtml: String?,
    val remoteModifiedTime: String?,
    val localUpdatedAt: Long,
    val diffResult: LineDiffResult?,
    val appProperties: Map<String, String> = emptyMap(),
)

data class BackupRestoreDialogState(
    val isOpen: Boolean = false,
    val fileName: String = "",
    val parsedBackup: ParsedVaultBackup? = null,
    val verified: Boolean = false,
    val mode: BackupRestoreMode = BackupRestoreMode.MERGE,
    val plan: BackupRestorePlan? = null,
    val isWorking: Boolean = false,
    val error: String? = null,
)

data class CsvImportDialogState(
    val isOpen: Boolean = false,
    val fileName: String = "",
    val preview: CsvImportPreview? = null,
    val selectedRecordIds: Set<String> = emptySet(),
    val isImporting: Boolean = false,
    val error: String? = null,
)

data class LockoutUiState(
    val failedAttempts: Int = 0,
    val locked: Boolean = false,
    val lockedAt: String? = null,
    val cooldownUntilMs: Long = 0L,
    val cooldownRemainingMs: Long = 0L,
    val displayCopy: LockoutDisplayCopy? = null,
    val hasOverrideKeyConfigured: Boolean = false,
    val requireOverrideOnNewDevice: Boolean = false,
    val hasDuressPasswordConfigured: Boolean = false,
    val intrusionEvents: List<LockoutIntrusionEvent> = emptyList(),
    val generatedOverrideKey: String? = null,
)

data class InteractiveLoginConverterState(
    val isOpen: Boolean = false,
    val noteId: String = "",
    val noteName: String = "",
    val mapperState: InteractiveMapperState? = null,
    val previewHtml: String = "",
    val preserveVerbatimOriginal: Boolean = true,
    val error: String? = null,
)

data class BatchLoginConverterState(
    val isOpen: Boolean = false,
    val isScanning: Boolean = false,
    val isConverting: Boolean = false,
    val report: BatchLoginScanReport? = null,
    val selectedEntryIds: Set<String> = emptySet(),
    val error: String? = null,
)

data class TrustedDevicesConsoleState(
    val access: AdminAccessResult = DeviceConsolePolicy.evaluateAdminAccess(
        settings = null,
        escapeHatchSession = null,
        isAndroidPlatform = true,
    ),
    val devices: List<ConsoleDeviceItem> = emptyList(),
    val currentDeviceId: String? = null,
    val currentBrowserDeviceId: String? = null,
    val escapeHatchMethod: EscapeHatchMethod? = null,
    val showEscapeHatchDialog: Boolean = false,
    val escapeHatchError: String? = null,
)

// ---- Wave 4 UI State Models (Strictly zero secrets / zero passwords) --------

enum class MainUiActionEvent {
    OPEN_QUICK_SEARCH,
    OPEN_NEW_NOTE,
}

/**
 * Volatile display summary for an incoming Android Share Target payload (#1).
 * Raw binary bytes stay strictly inside `VaultViewModel` volatile RAM and are zeroed on close/lock.
 */
data class IncomingSharePromptState(
    val kindLabel: String,
    val suggestedTitle: String,
    val previewText: String,
    val itemCount: Int = 1,
    val isPlainText: Boolean = false,
    val isPdf: Boolean = false,
)

/**
 * Volatile display summary for a pending `AutofillService.onSaveRequest` login capture (`F1`).
 * Security invariant: NEVER holds the plaintext password — the password remains strictly inside
 * `AutofillSessionBridge` volatile RAM until confirmed or discarded.
 */
data class AutofillSavePromptState(
    val websiteDisplay: String,
    val username: String,
    val suggestedTitle: String,
    val passwordLength: Int,
    val matchingNoteId: String? = null,
    val matchingNoteName: String? = null,
)

// ---- Phase 6 Wave A Productivity UI State Models ----------------------------

/**
 * Volatile RAM-only dialog state for the live 2FA Authenticator Hub (#10).
 * Immediately cleared when the dialog closes, a sensitive note re-locks, or the vault locks.
 */
data class AuthenticatorHubDialogState(
    val isOpen: Boolean = false,
    val isLoading: Boolean = false,
    val entries: List<AuthenticatorEntry> = emptyList(),
    val skippedSensitiveCount: Int = 0,
    val error: String? = null,
)

/**
 * Dialog state for Vault Storage Analyzer & One-Tap Media Compressor (#23).
 */
data class StorageAnalyzerDialogState(
    val isOpen: Boolean = false,
    val isLoading: Boolean = false,
    val compressingNoteId: String? = null,
    val report: VaultStorageReport? = null,
    val lastCompressionSummary: String? = null,
    val error: String? = null,
)

/**
 * Non-secret metadata descriptor for a normal note selectable in the Emergency Family Binder (#22).
 * Security invariant: NEVER stores plaintext note HTML in UI state.
 */
data class EmergencyBinderCandidate(
    val noteId: String,
    val noteName: String,
    val tags: List<String> = emptyList(),
    val approxBytes: Long = 0L,
)

/**
 * Dialog state for Multi-Note Encrypted Emergency Family Binder builder (#22).
 */
data class EmergencyBinderDialogState(
    val isOpen: Boolean = false,
    val isLoading: Boolean = false,
    val isBuilding: Boolean = false,
    val candidates: List<EmergencyBinderCandidate> = emptyList(),
    val availableTags: List<String> = emptyList(),
    val skippedSensitiveCount: Int = 0,
    val skippedBinaryCount: Int = 0,
    val error: String? = null,
)

// ---- Phase 6 Wave C Native Android Power Tools UI State Models --------------

/**
 * Volatile RAM-only staging state for Multi-Page Camera Scan -> Single Encrypted PDF (#2).
 */
data class MultiPageScanDialogState(
    val isOpen: Boolean = false,
    val pages: List<ScannedPdfPage> = emptyList(),
    val isBuilding: Boolean = false,
    val error: String? = null,
)

/**
 * Volatile RAM-only state for offline ZXing 2FA QR Code Scanner (#14).
 */
data class QrScanDialogState(
    val isOpen: Boolean = false,
    val isScanning: Boolean = false,
    val result: TotpQrResult? = null,
)

// ---- Phase 6 Wave D Native OCR & Android 14+ Passkeys UI State Models -------

/**
 * Volatile RAM-only dialog state for On-Device Offline OCR (#5).
 */
data class OcrDialogState(
    val isOpen: Boolean = false,
    val isRunning: Boolean = false,
    val sourceTitle: String = "",
    val sourceImageDataUrl: String? = null,
    val canAppendToCurrentNote: Boolean = false,
    val extractedText: String = "",
    val blockCount: Int = 0,
    val statusMessage: String? = null,
    val isError: Boolean = false,
)

/**
 * Zero-secret Passkeys Manager dialog state (#15).
 * Security invariant: holds strictly [SafePasskeySummary] items — NEVER `privateKeyPkcs8`.
 */
data class PasskeysDialogState(
    val isOpen: Boolean = false,
    val isLoading: Boolean = false,
    val items: List<SafePasskeySummary> = emptyList(),
    val error: String? = null,
)

/**
 * Immutable UI state for the entire eNotesMgr application.
 * Security invariant: NEVER holds `file_password`, Master Passwords, note passwords,
 * TOTP verification secrets (except transient enrollment QR setup), or Google OAuth tokens.
 */
data class VaultUiState(
    val screen: VaultScreen = VaultScreen.LOGIN,
    val mode: VaultMode = VaultMode.ONLINE,
    val isOnline: Boolean = true,
    val isInitializing: Boolean = true,
    val busyMessage: String? = null,
    val inlineError: String? = null,
    val loginNotice: String? = null,
    val toastMessage: String? = null,
    val alertDialog: AlertDialogState? = null,

    // Account identity, multi-vault & settings
    val activeAccountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
    val trustedAccounts: List<TrustedAccountSummary> = emptyList(),
    val userEmail: String = "",
    val username: String = "",
    val fullName: String = "",
    val settings: SettingsJson = SettingsJson(),
    val localSecurityPrefs: LocalSecurityPrefs = LocalSecurityPrefs(),
    val trustedDevice: Boolean = false,
    val hasTrustedDeviceMeta: Boolean = false,
    val trustedAccountEmail: String? = null,
    val defaultTrustDeviceChecked: Boolean = false,
    val biometricAvailable: Boolean = false,
    val biometricEnrolled: Boolean = false,
    val lastSyncAt: Long? = null,
    val totpVerified: Boolean = false,

    // Entries, offline outbox & note workspace
    val entries: List<DriveFileEntry> = emptyList(),
    val pendingOutboxCount: Int = 0,
    val outboxConflicts: List<OfflineConflictItem> = emptyList(),
    val recentNoteIds: List<String> = emptyList(),
    val activeTagFilter: String? = null,
    val activeSmartFilter: SmartNoteFilter = SmartNoteFilter.ALL,
    val smartFilterCategoriesByNoteId: Map<String, Set<SmartNoteFilter>> = emptyMap(),
    val dashboardExpiringSoon: List<VaultExpiryItem>? = null,
    val dashboardTotpCount: Int = 0,
    val searchFilterQuery: String = "",
    val sortMode: NoteSortMode = NoteSortMode.ALPHA_ASC,
    val bulkMode: BulkModeState = BulkModeState(),
    val shoulderSurfingMode: Boolean = false,
    val openNote: OpenNoteState? = null,
    val backlinksState: BacklinksState = BacklinksState(),

    // Security overlays, banners, lockout & PC-only device console
    val isPrivacyCurtainVisible: Boolean = false,
    val screenProtection: ScreenProtectionState = ScreenProtectionState(),
    val clipboardCountdown: ClipboardCountdown? = null,
    val integrityReport: IntegrityReport? = null,
    val threatAssessment: GraduatedThreatAssessment? = null,
    val integrityBannerDismissed: Boolean = false,
    val lockout: LockoutUiState = LockoutUiState(),
    val deviceConsole: TrustedDevicesConsoleState = TrustedDevicesConsoleState(),

    // One-shot / interactive modal states
    val pendingAuthIntent: PendingIntent? = null,
    val pendingAccountPicker: Boolean = false,
    val pendingSensitiveUnlock: PendingSensitiveUnlock? = null,
    val pendingTotpChallenge: PendingTotpChallenge? = null,
    val pendingRecoveryReset: PendingRecoveryReset? = null,
    val pendingReconnectMasterVerify: PendingReconnectMasterVerify? = null,
    val pendingMissingConfigDecision: PendingMissingConfigDecision? = null,
    val pendingReplaceTrustedAccount: PendingReplaceTrustedAccount? = null,
    val mandatoryRecoveryReminder: MandatoryRecoveryReminder? = null,
    val recoveryCodesFlow: RecoveryCodesFlowState? = null,
    val totpEnrollment: TotpEnrollmentState? = null,
    val revisionsState: RevisionsDialogState? = null,
    val ramSearchState: RamSearchState = RamSearchState(),
    val unsavedChangesPrompt: UnsavedChangesPrompt? = null,
    val characterGrid: CharacterGridState? = null,
    val trashState: TrashDialogState = TrashDialogState(),
    val expiryRadarState: ExpiryRadarDialogState = ExpiryRadarDialogState(),
    val securityAuditState: SecurityAuditDialogState = SecurityAuditDialogState(),
    val scratchpadState: ScratchpadSheetState = ScratchpadSheetState(),
    val backupRestoreState: BackupRestoreDialogState = BackupRestoreDialogState(),
    val csvImportState: CsvImportDialogState = CsvImportDialogState(),
    val loginConverterState: InteractiveLoginConverterState = InteractiveLoginConverterState(),
    val batchLoginState: BatchLoginConverterState = BatchLoginConverterState(),
    val pendingSharePrompt: IncomingSharePromptState? = null,
    val pendingAutofillSavePrompt: AutofillSavePromptState? = null,
    val pendingMainActionEvent: MainUiActionEvent? = null,
    val authenticatorHubState: AuthenticatorHubDialogState = AuthenticatorHubDialogState(),
    val storageAnalyzerState: StorageAnalyzerDialogState = StorageAnalyzerDialogState(),
    val emergencyBinderState: EmergencyBinderDialogState = EmergencyBinderDialogState(),

    // Phase 6 Wave C — Native Android Power Tools (strictly volatile RAM-only)
    val updateCheckInProgress: Boolean = false,
    val availableUpdate: GitHubReleaseInfo? = null,
    val updateStatusMessage: String? = null,
    val isDownloadingUpdate: Boolean = false,
    val pendingInstallApkEvent: File? = null,
    val multiPageScanState: MultiPageScanDialogState = MultiPageScanDialogState(),
    val qrScanState: QrScanDialogState = QrScanDialogState(),
    val guestLockNoteId: String? = null,
    val showGuestLockExitPrompt: Boolean = false,
    val guestLockExitError: String? = null,

    // Phase 6 Wave D — On-Device Offline OCR (#5) & Android 14+ Passkeys (#15) (strictly RAM-only)
    val ocrDialogState: OcrDialogState = OcrDialogState(),
    val passkeysState: PasskeysDialogState = PasskeysDialogState(),

    // Sync & hygiene telemetry
    val isSyncing: Boolean = false,
    val syncProgress: VaultSyncProgress? = null,
    val connectionPill: ConnectionPillState = ConnectionPillState(),
    val remoteEditConflictNotice: String? = null,
    val hygiene: VaultHygieneState = VaultHygieneState(),
    val exportedNoteEvent: ExportedNote? = null,
    val pendingShareFileEvent: PendingShareFileEvent? = null,
    val pendingPrintEvent: EmergencyRecoveryPrintEvent? = null,
) {
    val isDarkTheme: Boolean
        get() = settings.app_theme.equals("Dark", ignoreCase = true)

    val fontScale: NoteFontScale
        get() = NoteFontScale.fromSetting(settings.note_font_size)

    val isOffline: Boolean
        get() = mode == VaultMode.OFFLINE

    val canEditOffline: Boolean
        get() = isOffline && trustedDevice

    val canEditInCurrentMode: Boolean
        get() = !isOffline || trustedDevice

    val isTotpEnabled: Boolean
        get() = settings.totp?.enabled == true

    /**
     * Effective unlock mode on this device: falls back to [VaultUnlockMode.MASTER_PASSWORD_ONLY]
     * whenever Class-3 biometric hardware or enrollment is unavailable.
     */
    val effectiveUnlockMode: VaultUnlockMode
        get() = if (biometricEnrolled && biometricAvailable) {
            localSecurityPrefs.unlockMode
        } else {
            VaultUnlockMode.MASTER_PASSWORD_ONLY
        }

    val hasIntegrityWarnings: Boolean
        get() = threatAssessment?.hasWarnings == true || integrityReport?.isCompromised == true

    val isTempScreenshotsActive: Boolean
        get() = screenProtection.isTempScreenshotsActive

    val remainingTempScreenshotSeconds: Int
        get() = screenProtection.remainingTempScreenshotSeconds

    val isScreenCaptured: Boolean
        get() = screenProtection.isScreenCaptured

    val isGuestLockActive: Boolean
        get() = guestLockNoteId != null && openNote?.id == guestLockNoteId

    val pinnedIds: Set<String>
        get() = settings.pinned_ids.orEmpty().toSet()

    val noteTagsMap: Map<String, List<String>>
        get() = settings.note_tags.orEmpty()

    val trashedCount: Int
        get() = settings.trashedNotes.size

    val explicitExpiryDaysByNoteId: Map<String, Int>
        get() {
            if (settings.noteExpiries.isEmpty()) return emptyMap()
            val today = ExpiryRadar.todayIsoLocal()
            return buildMap {
                settings.noteExpiries.forEach { (noteId, meta) ->
                    val minDays = meta.allEntries()
                        .mapNotNull { entry ->
                            ExpiryRadar.normalizeDateToken(entry.date)?.let { iso ->
                                ExpiryRadar.classifyExpiry(iso, today)?.daysRemaining
                            }
                        }
                        .minOrNull()
                    if (minDays != null) {
                        put(noteId, minDays)
                    }
                }
            }
        }

    val allTags: List<String>
        get() = noteTagsMap.values
            .flatten()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sortedBy { it.lowercase() }

    val homeDashboard: HomeDashboardModel
        get() = HomeDashboardPolicy.buildDashboardModel(
            entries = entries,
            settings = settings,
            recentNoteIds = recentNoteIds,
            shoulderSurfing = shoulderSurfingMode,
            precomputedExpiringSoon = dashboardExpiringSoon,
            precomputedTotpCount = dashboardTotpCount,
        )

    val smartFilterCounts: Map<SmartNoteFilter, Int>
        get() {
            val counts = java.util.EnumMap<SmartNoteFilter, Int>(SmartNoteFilter::class.java)
            for (f in SmartNoteFilter.entries) counts[f] = 0
            val pins = pinnedIds
            for (entry in entries) {
                counts[SmartNoteFilter.ALL] = (counts[SmartNoteFilter.ALL] ?: 0) + 1
                if (entry.id in pins) {
                    counts[SmartNoteFilter.PINNED] = (counts[SmartNoteFilter.PINNED] ?: 0) + 1
                }
                if (NoteFilterPolicy.matchesMetadataOnly(entry, SmartNoteFilter.SENSITIVE, pins)) {
                    counts[SmartNoteFilter.SENSITIVE] = (counts[SmartNoteFilter.SENSITIVE] ?: 0) + 1
                }
                val ramCats = smartFilterCategoriesByNoteId[entry.id].orEmpty()
                if (
                    NoteFilterPolicy.matchesMetadataOnly(entry, SmartNoteFilter.FILES, pins) ||
                    SmartNoteFilter.FILES in ramCats
                ) {
                    counts[SmartNoteFilter.FILES] = (counts[SmartNoteFilter.FILES] ?: 0) + 1
                }
                if (SmartNoteFilter.LOGINS in ramCats) {
                    counts[SmartNoteFilter.LOGINS] = (counts[SmartNoteFilter.LOGINS] ?: 0) + 1
                }
                if (SmartNoteFilter.TOTP in ramCats) {
                    counts[SmartNoteFilter.TOTP] = (counts[SmartNoteFilter.TOTP] ?: 0) + 1
                }
            }
            return counts
        }

    fun matchesSmartFilter(entry: DriveFileEntry, filter: SmartNoteFilter = activeSmartFilter): Boolean {
        val pins = pinnedIds
        return when (filter) {
            SmartNoteFilter.ALL -> true
            SmartNoteFilter.PINNED -> entry.id in pins
            SmartNoteFilter.SENSITIVE -> NoteFilterPolicy.matchesMetadataOnly(entry, SmartNoteFilter.SENSITIVE, pins)
            SmartNoteFilter.FILES -> NoteFilterPolicy.matchesMetadataOnly(entry, SmartNoteFilter.FILES, pins) ||
                (smartFilterCategoriesByNoteId[entry.id]?.contains(SmartNoteFilter.FILES) == true)
            SmartNoteFilter.LOGINS -> smartFilterCategoriesByNoteId[entry.id]?.contains(SmartNoteFilter.LOGINS) == true
            SmartNoteFilter.TOTP -> smartFilterCategoriesByNoteId[entry.id]?.contains(SmartNoteFilter.TOTP) == true
        }
    }

    val sortedEntries: List<DriveFileEntry>
        get() = SmartNoteParser.sortVaultEntries(
            entries = entries,
            mode = sortMode,
            pinnedIds = pinnedIds,
            recentIds = recentNoteIds,
            expiryDaysByNoteId = explicitExpiryDaysByNoteId,
        )

    val filteredEntries: List<DriveFileEntry>
        get() {
            val smartFiltered = if (activeSmartFilter == SmartNoteFilter.ALL) {
                entries
            } else {
                entries.filter { matchesSmartFilter(it, activeSmartFilter) }
            }
            val filtered = SmartNoteParser.filterVaultEntries(
                entries = smartFiltered,
                noteTags = noteTagsMap,
                requiredTag = activeTagFilter,
                query = searchFilterQuery,
            )
            return SmartNoteParser.sortVaultEntries(
                entries = filtered,
                mode = sortMode,
                pinnedIds = pinnedIds,
                recentIds = recentNoteIds,
                expiryDaysByNoteId = explicitExpiryDaysByNoteId,
            )
        }
}
