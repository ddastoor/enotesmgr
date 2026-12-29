package com.ddastoor.enotesmgr.viewmodel

import android.app.PendingIntent
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.richtext.FindMatch
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.totp.QrMatrix
import com.ddastoor.enotesmgr.data.local.VaultSyncProgress
import com.ddastoor.enotesmgr.data.model.CachedVaultStats
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.DriveRevision
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.SettingsJson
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
            viewMode == NoteViewMode.UNDISPLAYABLE
}

data class RevisionPreviewState(
    val revision: DriveRevision,
    val html: String,
    val blocks: List<NoteBlock>,
    val isRichText: Boolean,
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

    // Account identity & settings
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

    // Entries & note workspace
    val entries: List<DriveFileEntry> = emptyList(),
    val recentNoteIds: List<String> = emptyList(),
    val activeTagFilter: String? = null,
    val searchFilterQuery: String = "",
    val openNote: OpenNoteState? = null,

    // Security overlays & banners
    val isPrivacyCurtainVisible: Boolean = false,
    val screenProtection: ScreenProtectionState = ScreenProtectionState(),
    val clipboardCountdown: ClipboardCountdown? = null,
    val integrityReport: IntegrityReport? = null,
    val threatAssessment: GraduatedThreatAssessment? = null,
    val integrityBannerDismissed: Boolean = false,

    // One-shot / interactive modal states
    val pendingAuthIntent: PendingIntent? = null,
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

    // Sync & hygiene telemetry
    val isSyncing: Boolean = false,
    val syncProgress: VaultSyncProgress? = null,
    val hygiene: VaultHygieneState = VaultHygieneState(),
    val exportedNoteEvent: ExportedNote? = null,
) {
    val isDarkTheme: Boolean
        get() = settings.app_theme.equals("Dark", ignoreCase = true)

    val fontScale: NoteFontScale
        get() = NoteFontScale.fromSetting(settings.note_font_size)

    val isOffline: Boolean
        get() = mode == VaultMode.OFFLINE

    val isTotpEnabled: Boolean
        get() = settings.totp?.enabled == true

    val hasIntegrityWarnings: Boolean
        get() = threatAssessment?.hasWarnings == true || integrityReport?.isCompromised == true

    val isTempScreenshotsActive: Boolean
        get() = screenProtection.isTempScreenshotsActive

    val remainingTempScreenshotSeconds: Int
        get() = screenProtection.remainingTempScreenshotSeconds

    val isScreenCaptured: Boolean
        get() = screenProtection.isScreenCaptured

    val pinnedIds: Set<String>
        get() = settings.pinned_ids.orEmpty().toSet()

    val noteTagsMap: Map<String, List<String>>
        get() = settings.note_tags.orEmpty()

    val allTags: List<String>
        get() = noteTagsMap.values
            .flatten()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sortedBy { it.lowercase() }

    val filteredEntries: List<DriveFileEntry>
        get() {
            val pins = pinnedIds
            val tagsMap = noteTagsMap
            val q = searchFilterQuery.trim().lowercase()
            val tagFilter = activeTagFilter?.trim()?.takeIf { it.isNotEmpty() }
            return entries
                .asSequence()
                .filter { entry ->
                    if (tagFilter != null) {
                        val entryTags = tagsMap[entry.id].orEmpty()
                        if (entryTags.none { it.equals(tagFilter, ignoreCase = true) }) {
                            return@filter false
                        }
                    }
                    if (q.isNotEmpty()) {
                        val nameMatch = entry.name.lowercase().contains(q)
                        val tagMatch = tagsMap[entry.id].orEmpty().any { it.lowercase().contains(q) }
                        nameMatch || tagMatch
                    } else {
                        true
                    }
                }
                .sortedWith(
                    compareByDescending<DriveFileEntry> { it.id in pins }
                        .thenBy { it.name.lowercase() },
                )
                .toList()
        }
}
