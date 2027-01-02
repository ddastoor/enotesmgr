package com.ddastoor.enotesmgr.ui

import android.app.Application
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import com.ddastoor.enotesmgr.autofill.AutofillAuthHolder
import com.ddastoor.enotesmgr.autofill.AutofillAuthOverlay
import com.ddastoor.enotesmgr.autofill.AutofillAuthStage
import com.ddastoor.enotesmgr.autofill.AutofillUnlockPolicy
import com.ddastoor.enotesmgr.core.backup.BackupCipherSection
import com.ddastoor.enotesmgr.core.backup.BackupCounts
import com.ddastoor.enotesmgr.core.backup.BackupEntryRecord
import com.ddastoor.enotesmgr.core.backup.BackupRestoreMode
import com.ddastoor.enotesmgr.core.backup.BackupRestorePlan
import com.ddastoor.enotesmgr.core.backup.ParsedVaultBackup
import com.ddastoor.enotesmgr.core.backup.VaultBackupCodec
import com.ddastoor.enotesmgr.core.crypto.NoteSensitivityAction
import com.ddastoor.enotesmgr.core.expiry.ExpirySource
import com.ddastoor.enotesmgr.core.expiry.ExpiryStatus
import com.ddastoor.enotesmgr.core.expiry.VaultExpiryItem
import com.ddastoor.enotesmgr.core.login.BatchLoginCandidate
import com.ddastoor.enotesmgr.core.login.BatchLoginScanReport
import com.ddastoor.enotesmgr.core.login.InteractiveLoginMapper
import com.ddastoor.enotesmgr.core.login.LoginConfidence
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.media.MultiPagePdfScanner
import com.ddastoor.enotesmgr.core.media.ScannedPdfPage
import com.ddastoor.enotesmgr.core.media.StorageCategory
import com.ddastoor.enotesmgr.core.media.StorageNoteBreakdown
import com.ddastoor.enotesmgr.core.media.VaultStorageReport
import com.ddastoor.enotesmgr.core.passkeys.WebAuthnCryptoEngine
import com.ddastoor.enotesmgr.core.pdf.PairedIdImage
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.shortcuts.PinnedNoteShortcutManager
import com.ddastoor.enotesmgr.core.shortcuts.PinnedShortcutIconStyle
import com.ddastoor.enotesmgr.core.smart.ChecklistProgress
import com.ddastoor.enotesmgr.core.smart.DashboardNoteCard
import com.ddastoor.enotesmgr.core.smart.HomeDashboardModel
import com.ddastoor.enotesmgr.core.smart.PasswordCandidateInfo
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import com.ddastoor.enotesmgr.core.totp.AuthenticatorEntry
import com.ddastoor.enotesmgr.core.totp.QrTotpScanner
import com.ddastoor.enotesmgr.core.totp.TotpQrResult
import com.ddastoor.enotesmgr.core.update.GitHubReleaseInfo
import com.ddastoor.enotesmgr.data.local.LocalVaultDatabase
import com.ddastoor.enotesmgr.data.local.VaultSyncProgress
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TrustedAccountSummary
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.ScreenProtectionState
import com.ddastoor.enotesmgr.ui.auth.GeneratedRecoveryCodesDialog
import com.ddastoor.enotesmgr.ui.auth.LoginScreen
import com.ddastoor.enotesmgr.ui.auth.UnlockScreen
import com.ddastoor.enotesmgr.ui.components.ClipboardCountdownBanner
import com.ddastoor.enotesmgr.ui.main.ChecklistProgressBar
import com.ddastoor.enotesmgr.ui.main.ClipboardPayload
import com.ddastoor.enotesmgr.ui.main.ConnectionStatusPill
import com.ddastoor.enotesmgr.ui.main.FullscreenImageZoomDialog
import com.ddastoor.enotesmgr.ui.main.GuestLockOverlay
import com.ddastoor.enotesmgr.ui.main.HomeDashboardView
import com.ddastoor.enotesmgr.ui.main.NoteInfoActionsModal
import com.ddastoor.enotesmgr.ui.main.NoteSensitivityDialog
import com.ddastoor.enotesmgr.ui.main.NoteToolbarSection
import com.ddastoor.enotesmgr.ui.main.PendingEditorInsertion
import com.ddastoor.enotesmgr.ui.main.RichTextEditorPane
import com.ddastoor.enotesmgr.ui.main.RotatePasswordDialog
import com.ddastoor.enotesmgr.ui.main.SaveCustomTemplateDialog
import com.ddastoor.enotesmgr.ui.main.ShoulderSurfingModeBanner
import com.ddastoor.enotesmgr.ui.main.SplitNoteConfirmDialog
import com.ddastoor.enotesmgr.ui.main.resolveEffectiveConnectionPill
import com.ddastoor.enotesmgr.ui.search.SearchDialog
import com.ddastoor.enotesmgr.ui.settings.HygieneRow
import com.ddastoor.enotesmgr.ui.settings.ScreenshotProtectionSettingsSection
import com.ddastoor.enotesmgr.ui.settings.StatusBadge
import com.ddastoor.enotesmgr.ui.settings.StatusHeaderRow
import com.ddastoor.enotesmgr.ui.settings.UnlockMethodSettingsSection
import com.ddastoor.enotesmgr.ui.settings.WaveCPowerSettingsSection
import com.ddastoor.enotesmgr.ui.theme.ENotesMgrTheme
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.ui.theme.NoteFontScale
import com.ddastoor.enotesmgr.ui.tools.AuthenticatorHubDialog
import com.ddastoor.enotesmgr.ui.tools.AutofillSaveConfirmationDialog
import com.ddastoor.enotesmgr.ui.tools.BatchLoginConverterDialog
import com.ddastoor.enotesmgr.ui.tools.DeadDropDialog
import com.ddastoor.enotesmgr.ui.tools.DuressPasswordDialog
import com.ddastoor.enotesmgr.ui.tools.EmergencyBinderDialog
import com.ddastoor.enotesmgr.ui.tools.EncryptedBackupRestoreDialog
import com.ddastoor.enotesmgr.ui.tools.EscapeHatchDialog
import com.ddastoor.enotesmgr.ui.tools.IncomingShareTargetDialog
import com.ddastoor.enotesmgr.ui.tools.InteractiveLoginConverterDialog
import com.ddastoor.enotesmgr.ui.tools.MultiPageScanDialog
import com.ddastoor.enotesmgr.ui.tools.OcrResultDialog
import com.ddastoor.enotesmgr.ui.tools.OfflineConflictResolverDialog
import com.ddastoor.enotesmgr.ui.tools.OverrideKeyManagementDialog
import com.ddastoor.enotesmgr.ui.tools.PasskeysManagerDialog
import com.ddastoor.enotesmgr.ui.tools.PasswordGeneratorDialog
import com.ddastoor.enotesmgr.ui.tools.PinHomeShortcutDialog
import com.ddastoor.enotesmgr.ui.tools.QrScanDialog
import com.ddastoor.enotesmgr.ui.tools.StorageAnalyzerDialog
import com.ddastoor.enotesmgr.ui.viewer.IdCardViewerDialog
import com.ddastoor.enotesmgr.viewmodel.AuthenticatorHubDialogState
import com.ddastoor.enotesmgr.viewmodel.AutofillSavePromptState
import com.ddastoor.enotesmgr.viewmodel.BackupRestoreDialogState
import com.ddastoor.enotesmgr.viewmodel.BatchLoginConverterState
import com.ddastoor.enotesmgr.viewmodel.ConnectionPillKind
import com.ddastoor.enotesmgr.viewmodel.ConnectionPillState
import com.ddastoor.enotesmgr.viewmodel.EmergencyBinderCandidate
import com.ddastoor.enotesmgr.viewmodel.EmergencyBinderDialogState
import com.ddastoor.enotesmgr.viewmodel.IncomingSharePromptState
import com.ddastoor.enotesmgr.viewmodel.InteractiveLoginConverterState
import com.ddastoor.enotesmgr.viewmodel.LockoutUiState
import com.ddastoor.enotesmgr.viewmodel.MultiPageScanDialogState
import com.ddastoor.enotesmgr.viewmodel.NoteViewMode
import com.ddastoor.enotesmgr.viewmodel.OcrDialogState
import com.ddastoor.enotesmgr.viewmodel.OfflineConflictItem
import com.ddastoor.enotesmgr.viewmodel.OpenNoteState
import com.ddastoor.enotesmgr.viewmodel.PasskeysDialogState
import com.ddastoor.enotesmgr.viewmodel.QrScanDialogState
import com.ddastoor.enotesmgr.viewmodel.RamSearchResult
import com.ddastoor.enotesmgr.viewmodel.RamSearchState
import com.ddastoor.enotesmgr.viewmodel.RecoveryCodesFlowState
import com.ddastoor.enotesmgr.viewmodel.StorageAnalyzerDialogState
import com.ddastoor.enotesmgr.viewmodel.VaultMode
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Real-Skia Robolectric UI layout regression suite targeting narrow phones
 * (`360dp x 640dp`, xxhdpi) at **1.3x system font scale**.
 *
 * Every test asserts real rendered Compose `boundsInRoot` stay inside container & viewport
 * bounds AND `SemanticsActions.GetTextLayoutResult` reports zero visual/width/height overflow
 * (and `lineCount == 1` on every pill/status badge so 1-char vertical wrapping can never recur).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], application = Application::class, qualifiers = "w360dp-h640dp-xxhdpi")
class NarrowPhoneUiLayoutTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val viewportWidthPx: Float
        get() = ApplicationProvider.getApplicationContext<Application>()
            .resources.displayMetrics.widthPixels.toFloat()

    private fun setNarrowPhoneContent(
        fontScale: Float = 1.3f,
        content: @Composable () -> Unit,
    ) {
        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(density = baseDensity.density, fontScale = fontScale),
            ) {
                ENotesMgrTheme(darkTheme = false) {
                    Surface(modifier = Modifier.fillMaxSize()) {
                        content()
                    }
                }
            }
        }
        composeRule.waitForIdle()
    }

    private fun assertTextNodeUnclipped(
        text: String,
        substring: Boolean = false,
        requireSingleLine: Boolean = false,
        scrollIntoView: Boolean = true,
    ) {
        val nodes = composeRule.onAllNodesWithText(text, substring = substring, useUnmergedTree = true)
        val count = nodes.fetchSemanticsNodes().size
        assertTrue("Expected at least one text node matching \"$text\" but found 0", count > 0)
        assertInteractionUnclipped(
            interaction = nodes[0],
            label = text,
            requireSingleLine = requireSingleLine,
            scrollIntoView = scrollIntoView,
        )
    }

    private fun assertInteractionUnclipped(
        interaction: SemanticsNodeInteraction,
        label: String,
        requireSingleLine: Boolean = false,
        scrollIntoView: Boolean = true,
    ) {
        if (scrollIntoView) {
            runCatching { interaction.performScrollTo() }
            composeRule.waitForIdle()
        }
        interaction.assertIsDisplayed()
        val node = interaction.fetchSemanticsNode()
        val bounds = node.boundsInRoot
        var topNode = node
        while (topNode.parent != null) {
            topNode = topNode.parent!!
        }
        val rootBounds = topNode.boundsInRoot
        val maxViewportX = viewportWidthPx

        assertTrue(
            "\"$label\" rendered with non-positive dimensions: $bounds",
            bounds.width > 0f && bounds.height > 0f,
        )
        assertTrue(
            "\"$label\" clipped off left edge: left=${bounds.left}",
            bounds.left >= -1f,
        )
        assertTrue(
            "\"$label\" overflowed viewport right edge: right=${bounds.right}, viewport=$maxViewportX",
            bounds.right <= maxViewportX + 1f,
        )
        if (rootBounds.width > 0f) {
            assertTrue(
                "\"$label\" overflowed container right edge: right=${bounds.right}, rootRight=${rootBounds.right}",
                bounds.right <= rootBounds.right + 1f,
            )
        }

        val getLayoutAction = node.config[SemanticsActions.GetTextLayoutResult].action
        val layouts = mutableListOf<TextLayoutResult>()
        val invoked = getLayoutAction?.invoke(layouts) == true
        assertTrue("Expected GetTextLayoutResult action on \"$label\"", invoked && layouts.isNotEmpty())

        val layout = layouts.first()
        val fullText = layout.layoutInput.text.text
        val lastLine = (layout.lineCount - 1).coerceAtLeast(0)
        val visibleEnd = if (layout.lineCount > 0) layout.getLineEnd(lastLine, visibleEnd = true) else 0
        val maxDrawnLineWidth = (0 until layout.lineCount).maxOfOrNull { line ->
            layout.getLineRight(line) - layout.getLineLeft(line)
        } ?: 0f
        val anyEllipsized = (0 until layout.lineCount).any { line -> layout.isLineEllipsized(line) }
        val detail = "text=\"$fullText\", size=${layout.size}, maxLineW=$maxDrawnLineWidth, " +
            "mpH=${layout.multiParagraph.height}, visibleEnd=$visibleEnd/${fullText.length}, " +
            "ellipsized=$anyEllipsized, didOverflowH=${layout.didOverflowHeight}, " +
            "lines=${layout.lineCount}, bounds=$bounds"

        assertTrue(
            "\"$label\" rendered 0 lines ($detail)",
            layout.lineCount > 0,
        )
        assertFalse(
            "\"$label\" was ellipsized ($detail)",
            anyEllipsized,
        )
        assertTrue(
            "\"$label\" drawn glyphs exceeded text box width ($detail)",
            maxDrawnLineWidth <= layout.size.width + 1.5f,
        )
        assertTrue(
            "\"$label\" had characters clipped/truncated off visible lines ($detail)",
            visibleEnd >= fullText.trimEnd().length,
        )
        assertFalse(
            "\"$label\" overflowed height ($detail)",
            layout.didOverflowHeight,
        )
        if (requireSingleLine) {
            assertEquals(
                "Badge/pill \"$label\" must stay on a single line (no 1-char vertical crush!) ($detail)",
                1,
                layout.lineCount,
            )
        }
    }

    // -------------------------------------------------------------------------
    // 1. Login Converter Dialogs
    // -------------------------------------------------------------------------

    @Test
    fun interactiveLoginConverterDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val sourceHtml = listOf(
            "<div>https://bank.example.com</div>",
            "<div>User: alice@example.com</div>",
            "<div>Pass: SuperBank#99</div>",
            "<div>PIN: 4829</div>",
        ).joinToString("")
        val mapper = InteractiveLoginMapper(sourceHtml = sourceHtml, noteTitle = "Bank Login")
        mapper.addEntry() // Ensures "Remove" tab action is rendered as well!
        val state = InteractiveLoginConverterState(
            isOpen = true,
            noteId = "note-bank-1",
            noteName = "Bank Login",
            mapperState = mapper.getState(),
            previewHtml = "<h3>Bank Login</h3>",
            preserveVerbatimOriginal = true,
        )

        setNarrowPhoneContent {
            InteractiveLoginConverterDialog(
                state = state,
                onSelectEntry = {},
                onAddEntry = {},
                onRemoveEntry = {},
                onUpdateField = { _, _, _ -> },
                onAssignBlock = { _, _ -> },
                onAssignSelection = { _, _ -> },
                onReturnBlockToNotes = {},
                onUndo = {},
                onReset = {},
                onTogglePreserveOriginal = {},
                onApply = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Convert & Preserve Original")
        assertTextNodeUnclipped("Remove")
        composeRule.onNode(hasScrollToIndexAction(), useUnmergedTree = true).performScrollToIndex(2)
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Highlight Text")
    }

    @Test
    fun batchLoginConverterDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val htmlA = "<div>https://github.com</div><div>alice@corp.io</div><div>GhPass!88</div>"
        val planA = LoginParser.buildLoginConversionPlan(htmlA, "GitHub Account")
        val candidateA = BatchLoginCandidate(
            entryId = "entry-1",
            entryName = "GitHub Account With Very Long Note Name",
            confidence = LoginConfidence.HIGH,
            loginCount = 1,
            detectedDomains = listOf("github.com"),
            previewSummary = "github.com • alice@corp.io",
            plan = planA,
            sourceHtml = htmlA,
        )
        val report = BatchLoginScanReport(
            candidates = listOf(candidateA),
            totalScanned = 12,
            skippedSensitiveCount = 2,
            skippedBinaryCount = 1,
            skippedAlreadyStructuredCount = 4,
            skippedTrashedCount = 1,
            skippedNoCredentialsCount = 3,
        )
        val state = BatchLoginConverterState(
            isOpen = true,
            report = report,
            selectedEntryIds = setOf("entry-1"),
        )

        setNarrowPhoneContent {
            BatchLoginConverterDialog(
                state = state,
                onToggleSelect = {},
                onSelectAll = {},
                onCustomizeCandidate = {},
                onConvertSelected = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Convert Selected (1)")
        assertTextNodeUnclipped("Map")
    }

    // -------------------------------------------------------------------------
    // 2. Backup, Conflict, Dead Drop, Password Generator, Recovery Codes
    // -------------------------------------------------------------------------

    @Test
    fun encryptedBackupRestoreDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val entry = BackupEntryRecord(name = "Bank Notes", cipher = "cipher_blob")
        val parsed = ParsedVaultBackup(
            schema = VaultBackupCodec.BACKUP_SCHEMA_VERSION,
            exportedAt = "2026-12-29T10:00:00Z",
            accountEmailHint = "alice@example.com",
            counts = BackupCounts(entries = 12, trash = 2),
            config = BackupCipherSection(cipher = "cfg"),
            settings = BackupCipherSection(cipher = "set"),
            entries = listOf(entry),
            trash = emptyList(),
        )
        val state = BackupRestoreDialogState(
            isOpen = true,
            fileName = "vault-backup.enotesmgr-backup.json",
            parsedBackup = parsed,
            verified = true,
            mode = BackupRestoreMode.MERGE,
            plan = BackupRestorePlan(
                toCreate = listOf(entry),
                toOverwrite = emptyList(),
                identical = emptyList(),
                skipped = emptyList(),
            ),
        )

        setNarrowPhoneContent {
            EncryptedBackupRestoreDialog(
                state = state,
                isOnline = true,
                onExportSaveFile = {},
                onExportShareSheet = {},
                onPickBackupFile = {},
                onVerifyPassword = { _, _ -> },
                onSelectMode = {},
                onExecuteRestore = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Save File")
        assertTextNodeUnclipped("Share")
        assertTextNodeUnclipped("Merge (Keep Existing)")
        assertTextNodeUnclipped("Overwrite Matching")
    }

    @Test
    fun offlineConflictResolverDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val conflict = OfflineConflictItem(
            opId = "op-1",
            noteId = "note-1",
            noteName = "Server Production Credentials",
            opType = "update",
            isSensitive = false,
            localCipher = "local-cipher",
            localHtml = "<div>Local updated line</div>",
            remoteHtml = "<div>Remote cloud updated line</div>",
            remoteModifiedTime = "2026-12-29T09:45:00Z",
            localUpdatedAt = 1767000000000L,
            diffResult = null,
        )

        setNarrowPhoneContent {
            OfflineConflictResolverDialog(
                conflicts = listOf(conflict),
                onResolve = { _, _ -> },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Keep Local")
        assertTextNodeUnclipped("Keep Cloud")
        assertTextNodeUnclipped("Save Both")
    }

    @Test
    fun deadDropDialog_fitsNarrowPhoneAt130PercentFontScale() {
        setNarrowPhoneContent {
            DeadDropDialog(
                initialTitle = "Emergency Credentials",
                initialContent = "Temporary handoff message",
                onCopyPassphrase = {},
                onCreateAndShare = { _, _, _, _ -> },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Generate")
        assertTextNodeUnclipped("Copy Pass")
        assertTextNodeUnclipped("Cancel")
    }

    @Test
    fun passwordGeneratorDialog_fitsNarrowPhoneAt130PercentFontScale() {
        setNarrowPhoneContent {
            PasswordGeneratorDialog(
                canInsert = true,
                onCopy = {},
                onInsert = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Close")
        assertTextNodeUnclipped("Copy (30s)")
        assertTextNodeUnclipped("Insert")
    }

    @Test
    fun generatedRecoveryCodesDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val flow = RecoveryCodesFlowState(
            codes = List(10) { idx -> "1234-5678-9012-${1000 + idx}" },
            oldFilesCount = 0,
            filename = "enotesmgr-recovery-codes.txt",
            mandatory = true,
            fromSetup = true,
        )

        setNarrowPhoneContent {
            GeneratedRecoveryCodesDialog(
                flow = flow,
                isBusy = false,
                onSaveToFile = {},
                onCopyAll = {},
                onConfirmSaved = {},
            )
        }

        assertTextNodeUnclipped("Save to File")
        assertTextNodeUnclipped("Copy All (30s)")
    }

    // -------------------------------------------------------------------------
    // 3. Wave 3 & Wave 4 Security / Share / Autofill Dialogs
    // -------------------------------------------------------------------------

    @Test
    fun overrideKeyManagementDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val lockout = LockoutUiState(
            hasOverrideKeyConfigured = true,
            generatedOverrideKey = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
        )

        setNarrowPhoneContent {
            OverrideKeyManagementDialog(
                lockout = lockout,
                isOnline = true,
                onGenerateOrRotate = {},
                onCopyKey = {},
                onShareKeyFile = {},
                onRevoke = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Done")
        assertTextNodeUnclipped("Copy", substring = true)
        assertTextNodeUnclipped("Save .key", substring = true)
        assertTextNodeUnclipped("Revoke")
    }

    @Test
    fun duressPasswordDialog_fitsNarrowPhoneAt130PercentFontScale() {
        setNarrowPhoneContent {
            DuressPasswordDialog(
                hasDuressConfigured = true,
                inlineError = null,
                onSaveDuress = { _, _ -> },
                onClearDuress = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Update Panic Password")
        assertTextNodeUnclipped("Remove")
    }

    @Test
    fun escapeHatchDialog_fitsNarrowPhoneAt130PercentFontScale() {
        setNarrowPhoneContent {
            EscapeHatchDialog(
                error = null,
                onUnlockWithRecoveryCode = {},
                onUnlockWithOverrideKey = {},
                onPickOverrideKeyFile = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Recovery Code", requireSingleLine = true)
        assertTextNodeUnclipped("Override .key", requireSingleLine = true)
        composeRule.onAllNodesWithText("Override .key", useUnmergedTree = true)[0].performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Load Override .key File")
    }

    @Test
    fun incomingShareTargetDialog_emptyTitleSensitiveToggleAndLayoutAt130PercentFontScale() {
        val prompt = IncomingSharePromptState(
            kindLabel = "Shared Text",
            suggestedTitle = "Shared Banking Reference",
            previewText = "Account Reference 4920-1129",
            itemCount = 1,
            isPlainText = true,
        )
        val entries = listOf(DriveFileEntry(id = "n1", name = "Personal Notes"))
        var savedResult: Triple<String, Boolean, String?>? = null

        setNarrowPhoneContent {
            IncomingShareTargetDialog(
                state = prompt,
                entries = entries,
                isOnline = true,
                canEditInCurrentMode = true,
                onSaveAsNewNote = { title, sensitive, pwd ->
                    savedResult = Triple(title, sensitive, pwd)
                },
                onAppendToNote = {},
                onAppendToScratchpad = {},
                onDismiss = {},
            )
        }

        // Title input starts EMPTY (never pre-filled with suggestedTitle!)
        val titleField = composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true)[0]
        assertEquals("", titleField.fetchSemanticsNode().config[SemanticsProperties.EditableText].text)

        assertTextNodeUnclipped("Discard")
        assertTextNodeUnclipped("Save as New Note")
        assertTextNodeUnclipped("Use shared title", requireSingleLine = true)
        assertTextNodeUnclipped("Regular Note")
        assertTextNodeUnclipped("Sensitive Note")
        assertTextNodeUnclipped("Append to Scratchpad")

        // Saving with blank title MUST be rejected with validation error
        composeRule.onNodeWithText("Save as New Note", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(null, savedResult)
        assertTextNodeUnclipped("Please enter a title for the new note.")

        // Optional "Use shared title" chip fills the suggested title cleanly
        composeRule.onNodeWithText("Use shared title", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(
            "Shared Banking Reference",
            composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true)[0]
                .fetchSemanticsNode().config[SemanticsProperties.EditableText].text,
        )

        // Toggle Sensitive Note -> shows warning + password fields and dynamically labels CTA "Save Sensitive Note"
        composeRule.onNodeWithText("Sensitive Note", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Double-encrypted", substring = true)
        assertTextNodeUnclipped("Save Sensitive Note")

        composeRule.onNodeWithText("Save Sensitive Note", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(null, savedResult)

        val editableFields = composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true)
        editableFields[1].performScrollTo()
        editableFields[1].performTextInput("UltraSecret#2026")
        editableFields[2].performScrollTo()
        editableFields[2].performTextInput("UltraSecret#2026")
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Save Sensitive Note", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(Triple("Shared Banking Reference", true, "UltraSecret#2026"), savedResult)
    }

    @Test
    fun autofillSaveConfirmationDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val prompt = AutofillSavePromptState(
            websiteDisplay = "accounts.google.com",
            username = "alice.long.username@example.com",
            suggestedTitle = "Google Account",
            passwordLength = 14,
            matchingNoteId = "n1",
            matchingNoteName = "Google Account",
        )
        val entries = listOf(DriveFileEntry(id = "n1", name = "Google Account"))

        setNarrowPhoneContent {
            AutofillSaveConfirmationDialog(
                state = prompt,
                entries = entries,
                canEditInCurrentMode = true,
                onSaveAsNewNote = {},
                onUpdateExistingNote = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Dismiss")
        assertTextNodeUnclipped("Save as New")
        assertTextNodeUnclipped("Update \"Google Account\"")
        assertTextNodeUnclipped("Update Another Existing Note...")
    }

    // -------------------------------------------------------------------------
    // 4. Smart Note Sheets & Clipboard Countdown Banner
    // -------------------------------------------------------------------------

    @Test
    fun rotatePasswordDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val candidates = listOf(
            PasswordCandidateInfo(0, 1, 1, "Primary Login Password", false, true),
            PasswordCandidateInfo(1, 5, 5, "Backup Portal Password", false, true),
        )

        setNarrowPhoneContent {
            RotatePasswordDialog(
                candidates = candidates,
                onConfirmRotate = { _, _ -> },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Rotate", substring = true)
    }

    @Test
    fun saveCustomTemplateDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val liveHtml = "<h3>Login</h3><div><strong>Password:</strong> <span class=\"secret-mask\">LivePass!99</span></div>"

        setNarrowPhoneContent {
            SaveCustomTemplateDialog(
                defaultName = "Bank Login Template",
                noteHtml = liveHtml,
                onConfirm = { _, _ -> },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Save Template", substring = true)
    }

    @Test
    fun splitNoteConfirmDialog_fitsNarrowPhoneAt130PercentFontScale() {
        setNarrowPhoneContent {
            SplitNoteConfirmDialog(
                suggestedTitle = "Split Credentials Section",
                onConfirm = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Split Note")
    }

    @Test
    fun clipboardCountdownBanner_fitsNarrowPhoneWithoutTruncation() {
        val countdown = ClipboardCountdown(
            label = "Password",
            secondsRemaining = 28,
            expiresAtElapsedMs = 60_000L,
        )

        setNarrowPhoneContent {
            ClipboardCountdownBanner(
                countdown = countdown,
                onClearNow = {},
                onKeep = {},
                modifier = Modifier.padding(12.dp),
            )
        }

        assertTextNodeUnclipped("Clearing in 28s", substring = true)
        assertTextNodeUnclipped("Clear now")
        assertTextNodeUnclipped("Keep")
    }

    // -------------------------------------------------------------------------
    // 5. Pure-Compose WYSIWYG RichTextEditorPane (Zero Raw Markdown!)
    // -------------------------------------------------------------------------

    @Test
    fun richTextEditorPane_loginTemplateRendersTrueWysiwygWithZeroRawMarkdown() {
        val loginTemplateHtml = NoteTemplates.byId("login")!!.html
        var emittedBlocks: List<NoteBlock> = emptyList()

        setNarrowPhoneContent {
            var pending by remember {
                mutableStateOf<PendingEditorInsertion?>(
                    PendingEditorInsertion.RichHtml(
                        nonce = 1,
                        html = loginTemplateHtml,
                        focusFirstPlaceholder = true,
                    ),
                )
            }
            val openNote = remember {
                OpenNoteState(
                    id = "note-wysiwyg-1",
                    name = "New Login Note",
                    editMode = true,
                    blocks = listOf(NoteBlock.ParagraphBlock(id = "b0")),
                )
            }
            RichTextEditorPane(
                openNote = openNote,
                fontScale = NoteFontScale.NORMAL,
                isPrivacyCurtainActive = false,
                pendingInsertion = pending,
                onConsumePendingInsertion = { pending = null },
                onUpdateBlocks = { emittedBlocks = it },
            )
        }

        val editorNode = composeRule.onNode(hasSetTextAction(), useUnmergedTree = true).fetchSemanticsNode()
        val renderedText = editorNode.config[SemanticsProperties.EditableText].text

        assertTrue("Expected Website: in rendered WYSIWYG editor, got:\n$renderedText", renderedText.contains("Website:"))
        assertTrue("Expected Username: in rendered WYSIWYG editor, got:\n$renderedText", renderedText.contains("Username:"))
        assertTrue("Expected Password: in rendered WYSIWYG editor, got:\n$renderedText", renderedText.contains("Password:"))
        assertFalse("WYSIWYG editor must NEVER show raw ** markdown:\n$renderedText", renderedText.contains("**"))
        assertFalse("WYSIWYG editor must NEVER show raw ### markdown:\n$renderedText", renderedText.contains("###"))
        assertFalse("WYSIWYG editor must NEVER show raw || markdown:\n$renderedText", renderedText.contains("||"))
        assertTrue("Expected RichTextEditorPane to emit structured blocks", emittedBlocks.isNotEmpty())
    }

    // -------------------------------------------------------------------------
    // 6. Settings Screenshot Protection & StatusBadge Anti-Crush Regression
    // -------------------------------------------------------------------------

    @Test
    fun settingsScreenshotProtectionAndBadges_neverWrapVerticallyAt130PercentFontScale() {
        setNarrowPhoneContent {
            val extended = LocalENotesExtendedColors.current
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                // Default state: screenshots temporarily allowed
                ScreenshotProtectionSettingsSection(
                    screenProtection = ScreenProtectionState(
                        isScreenCaptured = false,
                        blockScreenshots = false,
                    ),
                    isBusy = false,
                    onSetBlockScreenshots = {},
                    onSetTemporaryScreenshotsAllowed = {},
                )

                // Exact regression case from user screenshot: "Allowed · 4:56" must NEVER wrap into 1-char column!
                ScreenshotProtectionSettingsSection(
                    screenProtection = ScreenProtectionState(
                        isScreenCaptured = false,
                        blockScreenshots = true,
                        remainingTempScreenshotSeconds = 296,
                        tempScreenshotsAllowedUntilMs = 999_999L,
                    ),
                    isBusy = false,
                    onSetBlockScreenshots = {},
                    onSetTemporaryScreenshotsAllowed = {},
                )

                // Strict blocking state: "FLAG_SECURE ON"
                ScreenshotProtectionSettingsSection(
                    screenProtection = ScreenProtectionState(
                        isScreenCaptured = false,
                        blockScreenshots = true,
                        remainingTempScreenshotSeconds = 0,
                    ),
                    isBusy = false,
                    onSetBlockScreenshots = {},
                    onSetTemporaryScreenshotsAllowed = {},
                )

                // Active screen capture state: "Capture Blocked"
                ScreenshotProtectionSettingsSection(
                    screenProtection = ScreenProtectionState(
                        isScreenCaptured = true,
                        captureReason = "Screen recording active",
                        blockScreenshots = false,
                    ),
                    isBusy = false,
                    onSetBlockScreenshots = {},
                    onSetTemporaryScreenshotsAllowed = {},
                )

                // All other Settings status headers
                StatusHeaderRow(
                    title = "Biometric Unlock",
                    badge = {
                        StatusBadge(
                            text = "Enabled",
                            containerColor = extended.success.copy(alpha = 0.16f),
                            contentColor = extended.success,
                        )
                    },
                )
                StatusHeaderRow(
                    title = "Offline & Trusted Device",
                    badge = {
                        StatusBadge(
                            text = "Trusted",
                            containerColor = extended.success.copy(alpha = 0.16f),
                            contentColor = extended.success,
                        )
                    },
                )
                StatusHeaderRow(
                    title = "Autofill Service: Not Enabled",
                    badge = {
                        StatusBadge(
                            text = "Not Enabled",
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    },
                )
                StatusHeaderRow(
                    title = "TOTP 2FA",
                    badge = {
                        StatusBadge(
                            text = "Active",
                            containerColor = extended.success.copy(alpha = 0.16f),
                            contentColor = extended.success,
                        )
                    },
                )
                HygieneRow(
                    label = "Screen Protection",
                    value = "Allowed (Temp)",
                    valueColor = extended.onSensitiveContainer,
                )
                HygieneRow(
                    label = "Biometric Hardware",
                    value = "StrongBox / TEE",
                    valueColor = extended.success,
                )
            }
        }

        // Primary toggle title visible & unclipped
        assertTextNodeUnclipped("Block Screenshots (FLAG_SECURE)")

        // EVERY single StatusBadge pill MUST stay strictly 1 line (lineCount == 1) with ZERO overflow!
        assertTextNodeUnclipped("Allowed · 4:56", requireSingleLine = true)
        assertTextNodeUnclipped("FLAG_SECURE ON", requireSingleLine = true)
        assertTextNodeUnclipped("Allowed (Temp)", requireSingleLine = true)
        assertTextNodeUnclipped("Capture Blocked", requireSingleLine = true)
        assertTextNodeUnclipped("Enabled", requireSingleLine = true)
        assertTextNodeUnclipped("Trusted", requireSingleLine = true)
        assertTextNodeUnclipped("Not Enabled", requireSingleLine = true)
        assertTextNodeUnclipped("Active", requireSingleLine = true)
        assertTextNodeUnclipped("StrongBox / TEE")
    }

    // -------------------------------------------------------------------------
    // 7. UnlockScreen & LoginScreen Account Switcher Narrow-Phone Regression
    // -------------------------------------------------------------------------

    @Test
    fun unlockScreen_switchVaultAccountButtonFitsNarrowPhoneAt130PercentFontScale() {
        val singleTrustedAccount = TrustedAccountSummary(
            accountKey = "primary",
            deviceId = "dev-1",
            deviceLabel = "Pixel 9",
            accountEmail = "alice.long.account@example.com",
            username = "alice",
            fullName = "Alice Example",
            lastSyncAt = 1767000000000L,
            ttlDays = 14,
            maxFileMb = 10,
            deviceEpoch = 1,
            totpEnabledHint = true,
            offlineCacheScope = "all",
            offlineEditOutbox = true,
            maxFailedAttempts = 5,
        )
        val uiState = VaultUiState(
            screen = VaultScreen.UNLOCK,
            mode = VaultMode.OFFLINE,
            isOnline = false,
            isInitializing = false,
            userEmail = singleTrustedAccount.accountEmail,
            fullName = singleTrustedAccount.fullName,
            hasTrustedDeviceMeta = true,
            trustedAccountEmail = singleTrustedAccount.accountEmail,
            trustedAccounts = listOf(singleTrustedAccount),
            activeAccountKey = singleTrustedAccount.accountKey,
        )

        setNarrowPhoneContent {
            UnlockScreen(
                uiState = uiState,
                biometricAvailable = true,
                onUnlockPassword = { _, _ -> },
                onBiometricClick = {},
                onSignInWithGoogle = {},
                onForgetDevice = {},
                onCancelOnline = {},
                onOpenAccountSwitcher = {},
            )
        }

        assertTextNodeUnclipped("Offline Trusted Vault", requireSingleLine = true)
        assertTextNodeUnclipped("Unlock")
        assertTextNodeUnclipped("Switch Vault Account / Add Google Account")
    }

    @Test
    fun loginScreen_switchVaultAccountButtonFitsNarrowPhoneAt130PercentFontScale() {
        val uiState = VaultUiState(
            screen = VaultScreen.LOGIN,
            mode = VaultMode.ONLINE,
            isOnline = true,
            isInitializing = false,
            hasTrustedDeviceMeta = true,
            trustedAccountEmail = "alice.long.account@example.com",
        )

        setNarrowPhoneContent {
            LoginScreen(
                uiState = uiState,
                onSignInWithGoogle = {},
                onUnlockOffline = {},
                onDismissNotice = {},
                onOpenAccountSwitcher = {},
            )
        }

        assertTextNodeUnclipped("Login with Google")
        assertTextNodeUnclipped("Unlock offline on this device")
        assertTextNodeUnclipped("Switch Vault Account / Add Google Account")
    }

    // -------------------------------------------------------------------------
    // 8. 3-Option Unlock Method (Settings + UnlockScreen in all 3 modes)
    // -------------------------------------------------------------------------

    @Test
    fun settingsUnlockMethodCard_allThreeOptionsFitNarrowPhoneAt130PercentFontScale() {
        setNarrowPhoneContent {
            val extended = LocalENotesExtendedColors.current
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                UnlockMethodSettingsSection(
                    activeMode = VaultUnlockMode.MASTER_AND_BIOMETRICS,
                    keystoreBacking = "StrongBox Hardware",
                    biometricAvailable = true,
                    biometricEnrolled = true,
                    trustedDevice = true,
                    isBusy = false,
                    onSelectMode = {},
                )
                HygieneRow(
                    label = "Unlock Method",
                    value = VaultUnlockMode.MASTER_AND_BIOMETRICS.displayLabel,
                    valueColor = extended.success,
                )
            }
        }

        assertTextNodeUnclipped("Unlock Method")
        assertTextNodeUnclipped("Active: Master Password + Biometrics")
        assertTextNodeUnclipped("StrongBox Hardware", requireSingleLine = true)
        assertTextNodeUnclipped("Master Password Only")
        assertTextNodeUnclipped("Always unlock with your Master Password. Disables biometric unlock on this device.")
        assertTextNodeUnclipped("Biometrics Only")
        assertTextNodeUnclipped(
            "Unlock exclusively with Class-3 fingerprint/face online and offline. " +
                "Automatically falls back to Master Password Only if Android invalidates your biometric key or the cloud key rotates.",
        )
        assertTextNodeUnclipped("Master Password + Biometrics")
        assertTextNodeUnclipped("Requires your Master Password AND Class-3 biometrics on every unlock and Autofill.")
    }

    @Test
    fun unlockScreen_allThreeUnlockModesFitNarrowPhoneAt130PercentFontScale() {
        val baseState = VaultUiState(
            screen = VaultScreen.UNLOCK,
            mode = VaultMode.OFFLINE,
            isOnline = false,
            isInitializing = false,
            userEmail = "alice.long.account@example.com",
            fullName = "Alice Example",
            hasTrustedDeviceMeta = true,
            trustedAccountEmail = "alice.long.account@example.com",
            biometricAvailable = true,
            biometricEnrolled = true,
        )

        var activeMode by mutableStateOf(VaultUnlockMode.MASTER_PASSWORD_ONLY)
        var vaultMode by mutableStateOf(VaultMode.OFFLINE)
        var forgetConfirmedCount = 0

        setNarrowPhoneContent {
            val stateForMode = baseState.copy(
                mode = vaultMode,
                isOnline = vaultMode == VaultMode.ONLINE,
                localSecurityPrefs = LocalSecurityPrefs().withUnlockMode(activeMode),
            )
            UnlockScreen(
                uiState = stateForMode,
                biometricAvailable = true,
                onUnlockPassword = { _, _ -> },
                onBiometricClick = {},
                onSignInWithGoogle = {},
                onForgetDevice = { forgetConfirmedCount++ },
                onCancelOnline = {},
                onOpenAccountSwitcher = {},
                onUnlockMasterAndBiometric = { _, _ -> },
            )
        }

        // Mode 1: MASTER_PASSWORD_ONLY -> Unlock button only, Biometrics completely hidden
        assertTextNodeUnclipped("Unlock")
        assertTextNodeUnclipped("Switch Vault Account / Add Google Account")
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Unlock with Biometrics", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Verify & Continue to Biometrics", useUnmergedTree = true).fetchSemanticsNodes().size,
        )

        // Mode 2A: BIOMETRICS (Offline) -> Strict Biometrics Only! ZERO Master Password field, divider, or Unlock button!
        composeRule.runOnIdle {
            vaultMode = VaultMode.OFFLINE
            activeMode = VaultUnlockMode.BIOMETRICS
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Unlock with Biometrics")
        assertTextNodeUnclipped("Biometrics Only unlock is active on this device.")
        assertTextNodeUnclipped("Switch Vault Account / Add Google Account")
        assertTextNodeUnclipped("Forget this device")
        assertEquals(
            0,
            composeRule.onAllNodesWithText("or Master Password", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Master Password", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Unlock", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true).fetchSemanticsNodes().size,
        )

        // Mode 2B: BIOMETRICS (Online) -> Strict Biometrics Only + "Forget this device" above "Cancel"!
        composeRule.runOnIdle { vaultMode = VaultMode.ONLINE }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Unlock with Biometrics")
        assertTextNodeUnclipped("Biometrics Only unlock is active on this device.")
        assertTextNodeUnclipped("Forget this device")
        assertTextNodeUnclipped("Cancel")
        assertEquals(
            0,
            composeRule.onAllNodesWithText("or Master Password", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Master Password", substring = true, useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Unlock", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true).fetchSemanticsNodes().size,
        )

        // Confirm "Forget this device" dialog works identically on Online UnlockScreen
        composeRule.onNodeWithText("Forget this device", useUnmergedTree = true).performScrollTo()
        composeRule.onNodeWithText("Forget this device", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Forget this device?")
        composeRule.onNodeWithText("Forget device", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(1, forgetConfirmedCount)

        // Mode 3: MASTER_AND_BIOMETRICS -> 2-factor badge + "Verify & Continue to Biometrics", NO bypass "Unlock" button!
        composeRule.runOnIdle {
            vaultMode = VaultMode.OFFLINE
            activeMode = VaultUnlockMode.MASTER_AND_BIOMETRICS
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("2-Factor Unlock: Master Password + Biometrics required")
        assertTextNodeUnclipped("Verify & Continue to Biometrics")
        assertTextNodeUnclipped("Switch Vault Account / Add Google Account")
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Unlock", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Unlock with Biometrics", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
    }

    @Test
    fun autofillAuthOverlay_biometricsOnlyHidesMasterPasswordInputAt130PercentFontScale() {
        val holder = AutofillAuthHolder().apply {
            stage = AutofillAuthStage.UNLOCK
            targetLabel = "github.com"
            accountEmail = "alice@example.com"
            unlockPlan = AutofillUnlockPolicy.resolve(
                configuredMode = VaultUnlockMode.BIOMETRICS,
                hasHardwareBiometrics = true,
                hasWrappedBiometricBlob = true,
                hasKeystoreBiometricKey = true,
                isLockedOut = false,
                cooldownRemainingMs = 0L,
            )
        }
        var biometricClicks = 0

        setNarrowPhoneContent {
            AutofillAuthOverlay(
                holder = holder,
                onDismiss = {},
                onOpenMainApp = {},
                onBiometricUnlock = { biometricClicks++ },
                onMasterUnlock = {},
                onVerifyTotp = {},
                onSelectCandidate = {},
            )
        }

        // Strict BIOMETRICS mode: ZERO Master Password input or Unlock button!
        assertTextNodeUnclipped("Unlock with Biometrics")
        assertTextNodeUnclipped("Biometrics Only unlock is active on this device.")
        assertTextNodeUnclipped("Cancel")
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Master Password", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Unlock", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true).fetchSemanticsNodes().size,
        )

        composeRule.onNodeWithText("Unlock with Biometrics", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(1, biometricClicks)

        // Switching plan to MASTER_PASSWORD_ONLY restores Master Password input and hides Biometrics button
        composeRule.runOnIdle {
            holder.unlockPlan = AutofillUnlockPolicy.defaultPlan()
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Master Password")
        assertTextNodeUnclipped("Unlock")
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Unlock with Biometrics", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
    }

    // -------------------------------------------------------------------------
    // 9. MainScreen Toolbar: 1-Tap Sync Offline + Fixed Single-Lock Sensitive Chips
    // -------------------------------------------------------------------------

    @Test
    fun noteToolbarSection_syncOfflineAndSingleLockSensitiveChipsFitNarrowPhoneAt130PercentFontScale() {
        val entries = listOf(
            DriveFileEntry(id = "n1", name = "Active Vault Note"),
            DriveFileEntry(id = "n2", name = "Work Credentials"),
        )
        val openNote = OpenNoteState(
            id = "n1",
            name = "Active Vault Note",
            editMode = true,
            isDirty = true,
        )
        var syncClicks = 0
        var uiState by mutableStateOf(
            VaultUiState(
                screen = VaultScreen.MAIN,
                mode = VaultMode.ONLINE,
                isOnline = true,
                trustedDevice = true,
                entries = entries,
                openNote = openNote,
            ),
        )

        setNarrowPhoneContent {
            NoteToolbarSection(
                uiState = uiState,
                sortedEntries = entries,
                openNote = openNote,
                isOnlineMode = true,
                isRichText = true,
                isEditing = true,
                isMedia = false,
                onSelectEntry = {},
                onOpenSearch = {},
                onRefresh = {},
                onNewNote = {},
                onUploadFile = {},
                onSyncOffline = { syncClicks++ },
                onExport = {},
                onSave = {},
                onRename = {},
                onDelete = {},
            )
        }

        // Fixed single-lock Sensitive chips (NO duplicate 🔒 emoji alongside Lock icon!)
        assertEquals(
            0,
            composeRule.onAllNodesWithText("🔒 New", useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("🔒 Upload", useUnmergedTree = true).fetchSemanticsNodes().size,
        )

        // All horizontally scrollable quick-action chips render cleanly with zero clipping/overflow
        assertTextNodeUnclipped("New", requireSingleLine = true)
        assertTextNodeUnclipped("Upload", requireSingleLine = true)
        assertTextNodeUnclipped("Sensitive", requireSingleLine = true)
        assertTextNodeUnclipped("Sensitive Upload", requireSingleLine = true)
        assertTextNodeUnclipped("Sync Offline", requireSingleLine = true)
        assertTextNodeUnclipped("Export", requireSingleLine = true)
        assertTextNodeUnclipped("Save •", requireSingleLine = true)
        assertTextNodeUnclipped("Rename", requireSingleLine = true)
        assertTextNodeUnclipped("Delete", requireSingleLine = true)

        // Tapping 1-tap Sync Offline fires callback
        val syncNode = composeRule.onNodeWithText("Sync Offline", useUnmergedTree = true)
        syncNode.performScrollTo()
        syncNode.performClick()
        composeRule.waitForIdle()
        assertEquals(1, syncClicks)

        // Live sync progress state renders cleanly unclipped
        composeRule.runOnIdle {
            uiState = uiState.copy(
                isSyncing = true,
                syncProgress = VaultSyncProgress(done = 3, total = 10, entry = entries[0]),
            )
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Syncing 3/10", requireSingleLine = true)
    }

    // -------------------------------------------------------------------------
    // 10. Full Web-Parity Shoulder-Surfing Mode (Banner + Dropdown + SearchDialog)
    // -------------------------------------------------------------------------

    @Test
    fun shoulderSurfingMode_bannerAndToolbarDropdownMaskInactiveTitles() {
        val activeEntry = DriveFileEntry(id = "n1", name = "Active Open Note")
        val hiddenEntry = DriveFileEntry(id = "n2", name = "Secret Bank Credentials")
        val entries = listOf(activeEntry, hiddenEntry)
        val openNote = OpenNoteState(id = "n1", name = "Active Open Note")
        val uiState = VaultUiState(
            screen = VaultScreen.MAIN,
            mode = VaultMode.ONLINE,
            isOnline = true,
            shoulderSurfingMode = true,
            entries = entries,
            openNote = openNote,
        )
        var turnedOff = false

        setNarrowPhoneContent {
            Column(modifier = Modifier.fillMaxSize()) {
                ShoulderSurfingModeBanner(onTurnOff = { turnedOff = true })
                NoteToolbarSection(
                    uiState = uiState,
                    sortedEntries = entries,
                    openNote = openNote,
                    isOnlineMode = true,
                    isRichText = true,
                    isEditing = false,
                    isMedia = false,
                    onSelectEntry = {},
                    onOpenSearch = {},
                    onRefresh = {},
                    onNewNote = {},
                    onUploadFile = {},
                    onSyncOffline = {},
                    onExport = {},
                    onSave = {},
                    onRename = {},
                    onDelete = {},
                )
            }
        }

        // Banner is visible, unclipped, and clickable to turn off
        assertTextNodeUnclipped("Shoulder-Surfing Mode ON · Tap to turn off")
        composeRule.onNodeWithText("Shoulder-Surfing Mode ON · Tap to turn off", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTrue("Expected tapping Shoulder-Surfing banner to turn off mode", turnedOff)

        // Open Note Dropdown Selector: active note visible, inactive note title NEVER rendered in plaintext!
        composeRule.onNodeWithText("Active Open Note", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()

        assertEquals(
            "Inactive note title MUST NOT be rendered in plaintext when Shoulder-Surfing Mode is ON",
            0,
            composeRule.onAllNodesWithText("Secret Bank Credentials", substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        assertTrue(
            "Expected masked •••••• placeholder in dropdown for inactive note",
            composeRule.onAllNodesWithText("••••••", useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty(),
        )
    }

    @Test
    fun searchDialog_shoulderSurfingModeMasksInactiveTitlesHidesTagsAndRamSnippets() {
        val activeEntry = DriveFileEntry(id = "n1", name = "Active Workspace Note")
        val secretEntry = DriveFileEntry(
            id = "n2",
            name = "Secret Bank Credentials",
            appProperties = mapOf("Sensitive" to "yes"),
        )
        val taxEntry = DriveFileEntry(id = "n3", name = "Private Tax Return")
        val uiState = VaultUiState(
            screen = VaultScreen.MAIN,
            mode = VaultMode.ONLINE,
            isOnline = true,
            shoulderSurfingMode = true,
            entries = listOf(activeEntry, secretEntry, taxEntry),
            openNote = OpenNoteState(id = "n1", name = "Active Workspace Note"),
            recentNoteIds = listOf("n2", "n3"),
            settings = SettingsJson(
                pinned_ids = listOf("n2"),
                note_tags = mapOf("n2" to listOf("finance"), "n3" to listOf("taxes")),
            ),
            ramSearchState = RamSearchState(
                isOpen = true,
                query = "routing",
                isSearching = false,
                scannedCount = 2,
                totalCount = 2,
                results = listOf(
                    RamSearchResult(
                        entry = taxEntry,
                        snippet = "Routing 99887766 Checking",
                        matchCount = 1,
                    ),
                ),
            ),
        )

        setNarrowPhoneContent {
            SearchDialog(
                uiState = uiState,
                onSelectEntry = {},
                onRunRamFullTextSearch = {},
                onClearRamSearch = {},
                onDismiss = {},
            )
        }

        // Inactive note titles MUST NOT appear anywhere in plaintext
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Secret Bank Credentials", substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Private Tax Return", substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        // Tags and RAM plaintext snippets MUST NOT appear
        assertEquals(
            0,
            composeRule.onAllNodesWithText("#finance", substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Routing 99887766", substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        // Masked bullets MUST appear in Recent / Pinned / All lists
        assertTrue(
            composeRule.onAllNodesWithText("••••••", useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty(),
        )

        // Toggle "Search inside notes (RAM)" and type query -> RAM result MUST mask title and hide plaintext snippet!
        composeRule.onNodeWithText("Search inside notes (RAM)", useUnmergedTree = true).performClick()
        composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true)[0].performTextInput("routing")
        composeRule.waitForIdle()
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Private Tax Return", substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Routing 99887766", substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        assertTextNodeUnclipped("Snippet hidden (Shoulder-Surfing Mode ON)", scrollIntoView = false)
    }

    // -------------------------------------------------------------------------
    // 11. Inline Full-Width Images in RichTextEditorPane + Clipboard Image Paste
    // -------------------------------------------------------------------------

    @Test
    fun richTextEditorPane_inlineImageRendersFullWidthInEditorAndClipboardPasteWorksInSensitiveNote() {
        var emittedBlocks: List<NoteBlock> = emptyList()
        val initialBlocks = listOf(
            NoteBlock.ParagraphBlock(
                id = "p-before",
                segments = listOf(StyledSegment(text = "Above photo")),
            ),
            NoteBlock.ImageEmbedBlock(
                id = "img-inline-1",
                dataUrl = TEST_TINY_PNG_DATA_URL,
                alt = "Receipt photo",
            ),
            NoteBlock.ParagraphBlock(
                id = "p-after",
                segments = listOf(StyledSegment(text = "Below photo")),
            ),
        )

        setNarrowPhoneContent {
            val openNote = remember {
                OpenNoteState(
                    id = "note-sensitive-img",
                    name = "Sensitive Receipt",
                    isSensitive = true,
                    editMode = true,
                    blocks = initialBlocks,
                )
            }
            RichTextEditorPane(
                openNote = openNote,
                fontScale = NoteFontScale.NORMAL,
                isPrivacyCurtainActive = false,
                pendingInsertion = null,
                onConsumePendingInsertion = {},
                onUpdateBlocks = { emittedBlocks = it },
                onReadClipboard = {
                    ClipboardPayload.ImageDataUrl(
                        dataUrl = TEST_TINY_PNG_DATA_URL,
                        alt = "Clipboard screenshot",
                    )
                },
            )
        }

        // Image renders INLINE inside the editor paper (zero bottom image attachment chips!)
        composeRule.onNodeWithTag("wysiwyg_editor_paper", useUnmergedTree = true).assertIsDisplayed()
        composeRule.onNodeWithTag("inline_editor_image_img-inline-1", useUnmergedTree = true).assertIsDisplayed()
        assertTrue(
            "Expected inline remove button on inline image card",
            composeRule.onAllNodesWithContentDescription("Remove embedded image", useUnmergedTree = true)
                .fetchSemanticsNodes().isNotEmpty(),
        )
        assertEquals(
            "Bottom attachment chip strip must NOT render for images",
            0,
            composeRule.onAllNodesWithContentDescription("Remove attachment", useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )

        // Both text segments before & after the inline image are editable inside the unified paper
        val textFields = composeRule.onAllNodes(hasSetTextAction(), useUnmergedTree = true).fetchSemanticsNodes()
        assertEquals(2, textFields.size)
        assertEquals("Above photo", textFields[0].config[SemanticsProperties.EditableText].text)
        assertEquals("Below photo", textFields[1].config[SemanticsProperties.EditableText].text)

        // Tapping Paste pastes clipboard image inline even in an unlocked Sensitive Note!
        val pasteNode = composeRule.onNodeWithText("Paste", useUnmergedTree = true)
        pasteNode.performScrollTo()
        pasteNode.performClick()
        composeRule.waitForIdle()

        val imageBlocksAfterPaste = emittedBlocks.filterIsInstance<NoteBlock.ImageEmbedBlock>()
        assertEquals(
            "Expected clipboard image paste to splice a second inline image into the Sensitive Note",
            2,
            imageBlocksAfterPaste.size,
        )
        assertEquals("Clipboard screenshot", imageBlocksAfterPaste[1].alt)
    }

    // -------------------------------------------------------------------------
    // 12. Full-Screen Image Save & Long-Press + Sensitive Export Confirmation
    // -------------------------------------------------------------------------

    @Test
    fun fullscreenImageZoomDialog_saveButtonLongPressAndSensitiveConfirmationFitNarrowPhone() {
        var regularSaves = 0
        var sensitiveSaves = 0
        var isSensitive by mutableStateOf(false)

        setNarrowPhoneContent {
            FullscreenImageZoomDialog(
                dataUrl = TEST_TINY_PNG_DATA_URL,
                isSensitiveNote = isSensitive,
                isPrivacyCurtainActive = false,
                onSaveImage = {
                    if (isSensitive) sensitiveSaves++ else regularSaves++
                },
                onDismiss = {},
            )
        }

        // 1-tap Save button renders unclipped and triggers Save immediately for regular notes
        assertTextNodeUnclipped("Save", requireSingleLine = true)
        composeRule.onNodeWithText("Save", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(1, regularSaves)

        // Long-press on zoom canvas also triggers Save
        composeRule.onNodeWithTag("fullscreen_zoom_canvas", useUnmergedTree = true)
            .performTouchInput { longClick() }
        composeRule.waitForIdle()
        assertEquals(2, regularSaves)

        // Sensitive Note requires explicit unencrypted export confirmation first
        composeRule.runOnIdle { isSensitive = true }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Save", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(0, sensitiveSaves)
        assertTextNodeUnclipped("Export unencrypted image to device?")
        assertTextNodeUnclipped("Save Unencrypted")

        composeRule.onNodeWithText("Save Unencrypted", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(1, sensitiveSaves)
    }

    // -------------------------------------------------------------------------
    // 13. ID Card Viewer Save Button + Sensitive Confirmation at 360dp / 1.3x
    // -------------------------------------------------------------------------

    @Test
    fun idCardViewerDialog_saveButtonAndSensitiveConfirmationFitNarrowPhoneAt130PercentFontScale() {
        val pairedImages = listOf(
            PairedIdImage(src = TEST_TINY_PNG_DATA_URL, alt = "Front", label = "Front"),
            PairedIdImage(src = TEST_TINY_PNG_DATA_URL, alt = "Back", label = "Back"),
        )
        var savedCalls = 0
        var lastSavedName = ""
        var isSensitive by mutableStateOf(false)

        setNarrowPhoneContent {
            IdCardViewerDialog(
                images = pairedImages,
                noteName = "Driver License",
                isPrivacyCurtainActive = false,
                isSensitiveNote = isSensitive,
                onSaveImage = { _, baseName ->
                    savedCalls++
                    lastSavedName = baseName
                },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Save", requireSingleLine = true)
        assertTextNodeUnclipped("All Sides", requireSingleLine = true)

        composeRule.onNodeWithText("All Sides", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Flip View", requireSingleLine = true)
        composeRule.onNodeWithText("Flip View", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Save", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(1, savedCalls)
        assertEquals("Driver License_Front", lastSavedName)

        // Sensitive Note prompts before unencrypted export
        composeRule.runOnIdle { isSensitive = true }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Save", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(1, savedCalls)
        assertTextNodeUnclipped("Export unencrypted image to device?")
        assertTextNodeUnclipped("Save Image")

        composeRule.onNodeWithText("Save Image", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(2, savedCalls)
    }

    // -------------------------------------------------------------------------
    // 14. Compact Connection Status Pill (All 4 Visible States + Click + HIDDEN)
    // -------------------------------------------------------------------------

    @Test
    fun connectionStatusPill_allFourVisibleStatesClickAndHiddenFitNarrowPhoneAt130PercentFontScale() {
        var currentPill by mutableStateOf(
            ConnectionPillState(
                kind = ConnectionPillKind.OFFLINE,
                message = "Offline (no internet) · 2 pending",
                pendingOutboxCount = 2,
            ),
        )
        var actionClicks = 0

        setNarrowPhoneContent {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp)
                    .testTag("connection_pill_host"),
                contentAlignment = Alignment.Center,
            ) {
                ConnectionStatusPill(
                    pill = currentPill,
                    onActionClick = { actionClicks++ },
                )
            }
        }

        // 1. OFFLINE pill renders unclipped within 360dp viewport at 1.3x font scale
        assertTextNodeUnclipped("Offline (no internet) · 2 pending", scrollIntoView = false)

        // 2. CONNECTED_SYNCED pill renders single-line and unclipped
        composeRule.runOnIdle {
            currentPill = ConnectionPillState(
                kind = ConnectionPillKind.CONNECTED_SYNCED,
                message = "Connected · Synced",
            )
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Connected · Synced", requireSingleLine = true, scrollIntoView = false)

        // 3. NEEDS_ACTION pill renders message + single-line "Reconnect" button and fires onActionClick
        composeRule.runOnIdle {
            currentPill = ConnectionPillState(
                kind = ConnectionPillKind.NEEDS_ACTION,
                message = "Sign in to sync with Google Drive",
                actionLabel = "Reconnect",
            )
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Sign in to sync with Google Drive", scrollIntoView = false)
        assertTextNodeUnclipped("Reconnect", requireSingleLine = true, scrollIntoView = false)
        composeRule.onNodeWithText("Reconnect", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(1, actionClicks)

        // 4. CONNECTING pill (indeterminate CircularProgressIndicator): pause clock auto-advance so
        // Compose idling does not spin indefinitely, advance frames, and verify unclipped bounds!
        try {
            composeRule.mainClock.autoAdvance = false
            composeRule.runOnUiThread {
                currentPill = ConnectionPillState(
                    kind = ConnectionPillKind.CONNECTING,
                    message = "Connecting to Google Drive…",
                )
                androidx.compose.runtime.snapshots.Snapshot.sendApplyNotifications()
            }
            composeRule.mainClock.advanceTimeByFrame()
            composeRule.mainClock.advanceTimeBy(100L)
            composeRule.mainClock.advanceTimeByFrame()
            assertTextNodeUnclipped("Connecting to Google Drive…", scrollIntoView = false)

            // 5. HIDDEN renders cleanly with strictly zero child nodes
            composeRule.runOnUiThread {
                currentPill = ConnectionPillState(kind = ConnectionPillKind.HIDDEN)
                androidx.compose.runtime.snapshots.Snapshot.sendApplyNotifications()
            }
            composeRule.mainClock.advanceTimeByFrame()
            composeRule.mainClock.advanceTimeBy(100L)
            composeRule.mainClock.advanceTimeByFrame()
        } finally {
            composeRule.mainClock.autoAdvance = true
        }
        composeRule.waitForIdle()

        val hostChildren = composeRule.onNodeWithTag("connection_pill_host", useUnmergedTree = true)
            .fetchSemanticsNode().children
        assertTrue("Expected HIDDEN pill to emit zero nodes, found ${hostChildren.size}", hostChildren.isEmpty())
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Connecting to Google Drive…", useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithText("Reconnect", useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
    }

    @Test
    fun resolveEffectiveConnectionPill_mapsExplicitOfflineAndOnlineStatesCleanly() {
        val explicit = ConnectionPillState(
            kind = ConnectionPillKind.CONNECTED_SYNCED,
            message = "Connected · Synced",
        )
        assertEquals(
            explicit,
            resolveEffectiveConnectionPill(
                VaultUiState(
                    mode = VaultMode.OFFLINE,
                    isOnline = false,
                    connectionPill = explicit,
                ),
            ),
        )

        val onlineHidden = resolveEffectiveConnectionPill(
            VaultUiState(mode = VaultMode.ONLINE, isOnline = true),
        )
        assertEquals(ConnectionPillKind.HIDDEN, onlineHidden.kind)

        val offlineNoNet = resolveEffectiveConnectionPill(
            VaultUiState(mode = VaultMode.OFFLINE, isOnline = false, pendingOutboxCount = 3),
        )
        assertEquals(ConnectionPillKind.OFFLINE, offlineNoNet.kind)
        assertEquals("Offline (no internet) · 3 pending", offlineNoNet.message)
        assertEquals(null, offlineNoNet.actionLabel)

        val offlineWithNet = resolveEffectiveConnectionPill(
            VaultUiState(mode = VaultMode.OFFLINE, isOnline = true, pendingOutboxCount = 1),
        )
        assertEquals(ConnectionPillKind.NEEDS_ACTION, offlineWithNet.kind)
        assertEquals("Offline mode · 1 pending", offlineWithNet.message)
        assertEquals("Reconnect", offlineWithNet.actionLabel)
    }

    // -------------------------------------------------------------------------
    // Sensitive Note Conversion UI (NoteInfoActionsModal + NoteSensitivityDialog)
    // -------------------------------------------------------------------------

    @Test
    fun noteInfoActionsModal_normalWrittenAndMediaNotesShowConvertToSensitiveUnclipped() {
        var currentOpenNote by mutableStateOf(
            OpenNoteState(
                id = "note-normal-1",
                name = "Monthly Budget",
                meta = mapOf(
                    "DateTimeCreated" to "2026-10-01T09:00",
                    "DateTimeModified" to "2027-01-02T08:00",
                    "FileType" to "richtext",
                ),
                isSensitive = false,
                viewMode = NoteViewMode.RICH_TEXT,
            ),
        )
        val requestedActions = mutableListOf<NoteSensitivityAction>()

        setNarrowPhoneContent {
            NoteInfoActionsModal(
                openNote = currentOpenNote,
                uiState = VaultUiState(
                    screen = VaultScreen.MAIN,
                    mode = VaultMode.ONLINE,
                    openNote = currentOpenNote,
                ),
                onTogglePin = {},
                onAddTag = {},
                onRemoveTag = {},
                onExport = {},
                onOpenRevisions = {},
                onDuplicateNote = {},
                onRotatePassword = {},
                onOpenExpiryEditor = {},
                onSaveAsTemplate = {},
                onCreateDeadDrop = {},
                onSetAsScratchpad = {},
                onToggleOfflineSelected = {},
                onLoadBacklinks = {},
                onOpenBacklink = {},
                onRequestSensitivityAction = { requestedActions.add(it) },
                onDismiss = {},
            )
        }

        // 1) Normal written note shows Convert to Sensitive Note & Set as Scratchpad
        assertTextNodeUnclipped("Sensitive Protection 🔒")
        assertTextNodeUnclipped("Convert to Sensitive Note")
        assertTextNodeUnclipped("Set as Scratchpad")
        composeRule.onNodeWithTag("btn_convert_to_sensitive", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(listOf(NoteSensitivityAction.CONVERT_TO_SENSITIVE), requestedActions)

        // 2) Normal uploaded media note ALSO shows Convert to Sensitive Note cleanly
        composeRule.runOnIdle {
            currentOpenNote = OpenNoteState(
                id = "note-media-1",
                name = "Passport Scan.png",
                meta = mapOf(
                    "DateTimeCreated" to "2026-10-01T09:00",
                    "DateTimeModified" to "2027-01-02T08:00",
                    "CreationMethod" to "upload",
                    "FileType" to "image",
                ),
                isSensitive = false,
                viewMode = NoteViewMode.IMAGE,
                mediaDataUrl = TEST_TINY_PNG_DATA_URL,
                mediaMimeType = "image/png",
            )
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Convert to Sensitive Note")
        assertEquals(
            0,
            composeRule.onAllNodesWithTag("btn_change_note_password", useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
    }

    @Test
    fun noteInfoActionsModal_sensitiveNoteShowsChangePasswordAndConvertToNormalAndHidesScratchpad() {
        val sensitiveOpenNote = OpenNoteState(
            id = "note-sens-1",
            name = "Crypto Seed Phrase",
            meta = mapOf(
                "DateTimeCreated" to "2026-10-01T09:00",
                "DateTimeModified" to "2027-01-02T08:00",
                "FileType" to "richtext",
                "Sensitive" to "yes",
            ),
            isSensitive = true,
            viewMode = NoteViewMode.RICH_TEXT,
        )
        val requestedActions = mutableListOf<NoteSensitivityAction>()

        setNarrowPhoneContent {
            NoteInfoActionsModal(
                openNote = sensitiveOpenNote,
                uiState = VaultUiState(
                    screen = VaultScreen.MAIN,
                    mode = VaultMode.ONLINE,
                    openNote = sensitiveOpenNote,
                ),
                onTogglePin = {},
                onAddTag = {},
                onRemoveTag = {},
                onExport = {},
                onOpenRevisions = {},
                onDuplicateNote = {},
                onRotatePassword = {},
                onOpenExpiryEditor = {},
                onSaveAsTemplate = {},
                onCreateDeadDrop = {},
                onSetAsScratchpad = {},
                onToggleOfflineSelected = {},
                onLoadBacklinks = {},
                onOpenBacklink = {},
                onRequestSensitivityAction = { requestedActions.add(it) },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Sensitive Protection 🔒")
        assertTextNodeUnclipped("Change Note Password")
        assertTextNodeUnclipped("Convert to Normal Note")
        assertEquals(
            "Set as Scratchpad MUST be hidden on Sensitive Notes",
            0,
            composeRule.onAllNodesWithText("Set as Scratchpad", useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )
        assertEquals(
            0,
            composeRule.onAllNodesWithTag("btn_convert_to_sensitive", useUnmergedTree = true)
                .fetchSemanticsNodes().size,
        )

        composeRule.onNodeWithTag("btn_change_note_password", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("btn_convert_to_normal", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(
            listOf(NoteSensitivityAction.CHANGE_PASSWORD, NoteSensitivityAction.CONVERT_TO_NORMAL),
            requestedActions,
        )
    }

    @Test
    fun noteSensitivityDialog_rendersAllThreeModesWithScratchpadNoticeAndErrorsAt130PercentFontScale() {
        var activeAction by mutableStateOf(NoteSensitivityAction.CONVERT_TO_SENSITIVE)
        var scratchpad by mutableStateOf(true)
        var media by mutableStateOf(false)

        setNarrowPhoneContent {
            NoteSensitivityDialog(
                action = activeAction,
                noteName = "Scratchpad",
                isMediaNote = media,
                isScratchpadNote = scratchpad,
                onSubmit = { _, _, _, onResult -> onResult("Current note password is incorrect.") },
                onDismiss = {},
            )
        }

        // 1) CONVERT_TO_SENSITIVE with Scratchpad detachment warning + inline validation error
        assertTextNodeUnclipped("Convert to Sensitive Note")
        assertTextNodeUnclipped("Quick Scratchpad will be detached", substring = true)
        assertTextNodeUnclipped("Convert to Sensitive")
        assertTextNodeUnclipped("Cancel")

        // Trigger validation error by submitting empty password
        composeRule.onNodeWithTag("btn_sens_confirm", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("The password must be at least 8 characters long.")

        // 2) CHANGE_PASSWORD mode
        composeRule.runOnIdle {
            activeAction = NoteSensitivityAction.CHANGE_PASSWORD
            scratchpad = false
            media = true
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Change Note Password")
        assertTextNodeUnclipped("Update Password")
        assertTextNodeUnclipped("Cancel")
        composeRule.onNodeWithTag("btn_sens_confirm", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Please enter the current note password.")

        // 3) CONVERT_TO_NORMAL mode + server-side wrong-password inline error
        composeRule.runOnIdle {
            activeAction = NoteSensitivityAction.CONVERT_TO_NORMAL
            media = false
        }
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Convert to Normal Note")
        assertTextNodeUnclipped("Convert to Normal")
        composeRule.onNodeWithTag("input_sens_current_pwd", useUnmergedTree = true)
            .performTextInput("WrongPass123")
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("btn_sens_confirm", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Current note password is incorrect.")
    }

    // -------------------------------------------------------------------------
    // Phase 6 Wave A Narrow Phone (360dp @ 1.3x Font Scale) Layout Verification
    // -------------------------------------------------------------------------

    @Test
    fun homeDashboardView_fitsNarrowPhoneAt130PercentFontScale() {
        val model = HomeDashboardModel(
            totalNotes = 14,
            pinnedNotes = listOf(
                DashboardNoteCard(
                    noteId = "n-1",
                    displayTitle = "Primary Bank Login",
                    isPinned = true,
                    tags = listOf("Finance"),
                ),
            ),
            recentNotes = listOf(
                DashboardNoteCard(
                    noteId = "n-2",
                    displayTitle = "Travel Packing Checklist",
                    isPinned = false,
                ),
            ),
            expiringSoon = listOf(
                VaultExpiryItem(
                    noteId = "n-1",
                    noteName = "Passport Renewal",
                    date = "2027-01-20",
                    label = "Passport",
                    source = ExpirySource.EXPLICIT,
                    status = ExpiryStatus.URGENT_30_DAYS,
                    daysRemaining = 18,
                ),
            ),
            totpCount = 4,
            scratchpadEntry = DriveFileEntry(id = "n-pad", name = "Scratchpad"),
            shoulderSurfing = false,
        )

        setNarrowPhoneContent {
            HomeDashboardView(
                model = model,
                isOffline = false,
                canEdit = true,
                onOpenNote = {},
                onOpenAuthenticatorHub = {},
                onOpenExpiryRadar = {},
                onOpenScratchpad = {},
                onOpenSearch = {},
                onCreateNote = {},
            )
        }

        assertTextNodeUnclipped("Home Dashboard")
        assertTextNodeUnclipped("New Note")
        assertTextNodeUnclipped("2FA Hub (4)")
        assertTextNodeUnclipped("Scratchpad")
        assertTextNodeUnclipped("Expiring Soon (1)")
        assertTextNodeUnclipped("In 18d", requireSingleLine = true)
        assertTextNodeUnclipped("Pinned Notes")
        assertTextNodeUnclipped("Primary Bank Login")
        assertTextNodeUnclipped("Recent Notes")
        assertTextNodeUnclipped("Travel Packing Checklist")
    }

    @Test
    fun authenticatorHubDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val entry = AuthenticatorEntry(
            id = "n-gh::GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ::github::alice",
            noteId = "n-gh",
            noteName = "GitHub Account",
            issuer = "GitHub",
            account = "alice@example.com",
            label = "GitHub (alice@example.com)",
            uri = "otpauth://totp/GitHub:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
            secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            algorithm = "SHA1",
            digits = 6,
            period = 30,
            isFromSensitive = false,
        )
        val state = AuthenticatorHubDialogState(
            isOpen = true,
            isLoading = false,
            entries = listOf(entry),
            skippedSensitiveCount = 1,
        )

        setNarrowPhoneContent {
            AuthenticatorHubDialog(
                state = state,
                initialNowMs = 59_000L,
                onCopyCode = { _, _ -> },
                onOpenNote = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("2FA Authenticator Hub")
        assertTextNodeUnclipped("287 082", requireSingleLine = true)
        assertTextNodeUnclipped("1s", requireSingleLine = true)
        assertTextNodeUnclipped("Skipped 1 locked Sensitive Note(s)", substring = true)
    }

    @Test
    fun checklistProgressBar_fitsNarrowPhoneAt130PercentFontScale() {
        var resetClicked = false

        setNarrowPhoneContent {
            Column(modifier = Modifier.fillMaxWidth().padding(8.dp)) {
                ChecklistProgressBar(
                    progress = ChecklistProgress(done = 7, total = 12),
                    canReset = true,
                    onResetAll = { resetClicked = true },
                )
            }
        }

        assertTextNodeUnclipped("7/12 done (58%)")
        assertTextNodeUnclipped("Reset All")
        composeRule.onNodeWithTag("checklist_reset_all_btn", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTrue(resetClicked)
    }

    @Test
    fun storageAnalyzerDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val bigNote = StorageNoteBreakdown(
            noteId = "n-big",
            noteName = "Receipts & Scans",
            sizeBytes = 1_450_000L,
            category = StorageCategory.RICH_TEXT,
            isSensitive = false,
            fileType = "richtext",
            oversizedImageCount = 2,
            embeddedImageBytes = 1_200_000L,
        )
        val report = VaultStorageReport(
            totalBytes = 2_100_000L,
            richTextBytes = 1_450_000L,
            mediaBytes = 450_000L,
            sensitiveBytes = 200_000L,
            totalNoteCount = 3,
            largestNotes = listOf(bigNote),
            compressibleEntries = listOf(bigNote),
        )
        val state = StorageAnalyzerDialogState(
            isOpen = true,
            isLoading = false,
            report = report,
        )

        setNarrowPhoneContent {
            StorageAnalyzerDialog(
                state = state,
                isOffline = false,
                onCompressNote = {},
                onOpenNote = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Vault Storage & Compressor")
        assertTextNodeUnclipped("Total Vault Size:", substring = true)
        assertTextNodeUnclipped("Compress Images")
        assertTextNodeUnclipped("Receipts & Scans")
    }

    @Test
    fun emergencyBinderDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val state = EmergencyBinderDialogState(
            isOpen = true,
            isLoading = false,
            candidates = listOf(
                EmergencyBinderCandidate(
                    noteId = "n-1",
                    noteName = "Insurance Policies",
                    tags = listOf("Family"),
                    approxBytes = 4_200L,
                ),
                EmergencyBinderCandidate(
                    noteId = "n-2",
                    noteName = "Emergency Contacts",
                    tags = listOf("Family", "Health"),
                    approxBytes = 2_100L,
                ),
            ),
            availableTags = listOf("Family", "Health"),
            skippedSensitiveCount = 2,
            skippedBinaryCount = 1,
        )

        setNarrowPhoneContent {
            EmergencyBinderDialog(
                state = state,
                onCopyPassphrase = {},
                onCreateAndShare = { _, _, _ -> },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Emergency Family Binder")
        assertTextNodeUnclipped("Select All")
        assertTextNodeUnclipped("Clear")
        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Encrypt & Share")
    }

    // -------------------------------------------------------------------------
    // Phase 6 Wave C Narrow Phone (360dp @ 1.3x Font Scale) Layout & Runtime Verification
    // -------------------------------------------------------------------------

    @Test
    fun guestLockOverlay_andExitDialog_fitNarrowPhoneAt130PercentFontScale() {
        val note = OpenNoteState(
            id = "n-guest",
            name = "Boarding Pass & Hotel Details",
            viewMode = NoteViewMode.RICH_TEXT,
            blocks = listOf(
                NoteBlock.ParagraphBlock(
                    id = "g1",
                    segments = listOf(StyledSegment("Flight: AI 101 • Seat 14A")),
                ),
            ),
        )
        var exitRequested = false

        setNarrowPhoneContent {
            var showPrompt by remember { mutableStateOf(false) }
            GuestLockOverlay(
                openNote = note,
                showExitPrompt = showPrompt,
                exitError = "Incorrect Master Password.",
                biometricAvailableAndEnrolled = true,
                onRequestExit = {
                    exitRequested = true
                    showPrompt = true
                },
                onDismissExitPrompt = { showPrompt = false },
                onVerifyMasterPassword = {},
                onUseBiometrics = {},
            ) {
                Box(modifier = Modifier.fillMaxSize().padding(16.dp)) {
                    androidx.compose.material3.Text("Flight: AI 101 • Seat 14A")
                }
            }
        }

        assertTextNodeUnclipped("Hand-Over Guest Lock")
        assertTextNodeUnclipped("Exit Lock", requireSingleLine = true)
        assertTextNodeUnclipped("Flight: AI 101 • Seat 14A")

        composeRule.onNodeWithTag("btn_exit_guest_lock", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTrue(exitRequested)
        assertTextNodeUnclipped("Exit Hand-Over Guest Lock")
        assertTextNodeUnclipped("Verify with Biometrics")
        assertTextNodeUnclipped("Stay Locked")
        assertTextNodeUnclipped("Unlock Vault")
    }

    @Test
    fun multiPageScanDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val state = MultiPageScanDialogState(
            isOpen = true,
            pages = listOf(
                ScannedPdfPage(
                    id = "pg-1",
                    jpegDataUrl = TEST_TINY_PNG_DATA_URL,
                    width = 1200,
                    height = 1600,
                    sizeBytes = 84_000,
                ),
                ScannedPdfPage(
                    id = "pg-2",
                    jpegDataUrl = TEST_TINY_PNG_DATA_URL,
                    width = 1200,
                    height = 1600,
                    sizeBytes = 91_000,
                ),
            ),
        )

        setNarrowPhoneContent {
            MultiPageScanDialog(
                state = state,
                defaultFileName = "Scan-2027-01-02.pdf",
                onAddFromCamera = {},
                onAddFromGallery = {},
                onMovePageUp = {},
                onMovePageDown = {},
                onRemovePage = {},
                onUploadPdf = { _, _, _ -> },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Multi-Page PDF Scan")
        assertTextNodeUnclipped("Add Camera Page")
        assertTextNodeUnclipped("Add from Gallery")
        assertTextNodeUnclipped("Page 1")
        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Upload PDF")
    }

    @Test
    fun qrScanDialog_fitsNarrowPhoneAt130PercentFontScale() {
        val valid = QrTotpScanner.extractValidatedTotpUri(
            "otpauth://totp/GitHub:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&digits=6&period=30",
        ) as TotpQrResult.Valid
        val state = QrScanDialogState(
            isOpen = true,
            isScanning = false,
            result = valid,
        )

        setNarrowPhoneContent {
            QrScanDialog(
                state = state,
                canInsertIntoCurrentNote = true,
                currentNoteName = "GitHub Login",
                canCreateNewNote = true,
                initialNowMs = 59_000L,
                onCaptureWithCamera = {},
                onPickFromGallery = {},
                onInsertIntoCurrentNote = {},
                onCreateNewLoginNote = {},
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Scan 2FA QR Code")
        assertTextNodeUnclipped("Camera Photo")
        assertTextNodeUnclipped("Gallery Screenshot")
        assertTextNodeUnclipped("287 082", requireSingleLine = true)
        assertTextNodeUnclipped("1s", requireSingleLine = true)
        assertTextNodeUnclipped("Create New Login Note")
        assertTextNodeUnclipped("Close")
    }

    @Test
    fun pinHomeShortcutDialog_fitsNarrowPhoneAt130PercentFontScale() {
        var pinned: Pair<String, PinnedShortcutIconStyle>? = null

        setNarrowPhoneContent {
            PinHomeShortcutDialog(
                noteName = "Emergency Travel Info",
                onConfirmPin = { lbl, style -> pinned = lbl to style },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Pin to Home Screen")
        assertTextNodeUnclipped("Quick Note", requireSingleLine = true)
        assertTextNodeUnclipped("Document", requireSingleLine = true)
        assertTextNodeUnclipped("Shield", requireSingleLine = true)
        assertTextNodeUnclipped("Cancel")
        assertTextNodeUnclipped("Pin Shortcut")

        composeRule.onNodeWithTag("btn_confirm_pin_shortcut", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals("Emergency Travel Info" to PinnedShortcutIconStyle.DOCUMENT, pinned)
    }

    @Test
    fun waveCPowerSettingsSection_fitsNarrowPhoneAt130PercentFontScale() {
        val prefs = LocalSecurityPrefs(
            expiryNotificationsEnabled = true,
            dailyUpdateCheckEnabled = true,
            lastUpdateCheckAtMs = 1_760_000_000_000L,
            latestKnownReleaseVersion = "1.0.16",
        )
        val release = GitHubReleaseInfo(
            tagName = "android-latest",
            releaseName = "eNotesMgr Android v1.0.16",
            versionName = "1.0.16",
            apkDownloadUrl = "https://github.com/ddastoor/enotesmgr/releases/download/android-latest/eNotesMgr-release.apk",
            sha256AssetUrl = "https://github.com/ddastoor/enotesmgr/releases/download/android-latest/eNotesMgr-release.apk.sha256",
        )

        setNarrowPhoneContent {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
            ) {
                WaveCPowerSettingsSection(
                    currentVersion = "1.0.15",
                    localPrefs = prefs,
                    availableUpdate = release,
                    updateCheckInProgress = false,
                    isDownloadingUpdate = false,
                    updateStatusMessage = "Update available: v1.0.16",
                    isBusy = false,
                    onToggleExpiryNotifications = {},
                    onCheckForUpdates = {},
                    onDownloadAndInstall = {},
                    onToggleDailyUpdateCheck = {},
                )
            }
        }

        assertTextNodeUnclipped("Expiry Reminder Notifications")
        assertTextNodeUnclipped("Zero-Secret Expiry Notifications")
        assertTextNodeUnclipped("App Updates")
        assertTextNodeUnclipped("v1.0.16 Available", requireSingleLine = true)
        assertTextNodeUnclipped("Check for Updates")
        assertTextNodeUnclipped("Download & Install")
        assertTextNodeUnclipped("Quiet Daily Update Check")
    }

    @Test
    fun waveCAndroidRuntime_pdfAssemblyShortcutIntentAndRoomMigration2To3() {
        val app = ApplicationProvider.getApplicationContext<Application>()

        // 1. MultiPagePdfScanner assembles a real Android PdfDocument with %PDF- magic header
        val pdfResult = MultiPagePdfScanner.buildPdfFromPages(
            listOf(
                ScannedPdfPage(
                    id = "p1",
                    jpegDataUrl = TEST_TINY_PNG_DATA_URL,
                    width = 100,
                    height = 100,
                    sizeBytes = 68,
                ),
            ),
        )
        assertTrue("Expected PdfDocument build success: ${pdfResult.exceptionOrNull()}", pdfResult.isSuccess)
        val pdfBytes = pdfResult.getOrThrow()
        assertTrue(pdfBytes.size > 20)
        assertEquals("%PDF-", String(pdfBytes, 0, 5, Charsets.US_ASCII))

        // 2. Pinned Note Shortcut intent carries ONLY ACTION_OPEN_PINNED_NOTE + EXTRA_NOTE_ID
        val intent = PinnedNoteShortcutManager.buildPinnedNoteIntent(app, "drive-note-77")
        assertEquals(PinnedNoteShortcutManager.ACTION_OPEN_PINNED_NOTE, intent.action)
        assertEquals("drive-note-77", PinnedNoteShortcutManager.parsePinnedNoteIdFromIntent(intent))
        assertEquals(setOf(PinnedNoteShortcutManager.EXTRA_NOTE_ID), intent.extras?.keySet())

        // 3. Room MIGRATION_2_3 creates zero-secret expiry_notification_schedule table cleanly
        val sqliteDb = android.database.sqlite.SQLiteDatabase.create(null)
        try {
            val wrapper = object : androidx.sqlite.db.SupportSQLiteDatabase by androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory()
                .create(
                    androidx.sqlite.db.SupportSQLiteOpenHelper.Configuration.builder(app)
                        .name(null)
                        .callback(
                            object : androidx.sqlite.db.SupportSQLiteOpenHelper.Callback(2) {
                                override fun onCreate(db: androidx.sqlite.db.SupportSQLiteDatabase) {
                                    db.execSQL("CREATE TABLE `local_prefs` (`id` TEXT NOT NULL, `requireMasterWithBiometrics` INTEGER NOT NULL, `blockOnRootTamper` INTEGER NOT NULL, `prefValue` TEXT, PRIMARY KEY(`id`))")
                                }
                                override fun onUpgrade(db: androidx.sqlite.db.SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {}
                            },
                        )
                        .build(),
                )
                .writableDatabase {}
            LocalVaultDatabase.MIGRATION_2_3.migrate(wrapper)
            wrapper.execSQL("INSERT INTO `expiry_notification_schedule` (`dueDateEpochDay`, `itemCount`) VALUES (20800, 3)")
            val cols = mutableListOf<String>()
            wrapper.query("PRAGMA table_info(`expiry_notification_schedule`)").use { cursor ->
                val nameIdx = cursor.getColumnIndex("name")
                while (cursor.moveToNext()) {
                    cols.add(cursor.getString(nameIdx))
                }
            }
            assertEquals(listOf("dueDateEpochDay", "itemCount"), cols)
            wrapper.query("SELECT `dueDateEpochDay`, `itemCount` FROM `expiry_notification_schedule`").use { cursor ->
                assertTrue(cursor.moveToFirst())
                assertEquals(20_800L, cursor.getLong(0))
                assertEquals(3, cursor.getInt(1))
            }
            wrapper.close()
        } finally {
            sqliteDb.close()
        }
    }

    // -------------------------------------------------------------------------
    // Wave D — On-Device Offline OCR (#5) & Android 14+ Passkeys Manager (#15)
    // -------------------------------------------------------------------------

    @Test
    fun ocrResultDialog_fitsNarrowPhoneAt130PercentFontScaleAndActionsClickable() {
        var copiedText: String? = null
        var createdText: String? = null
        var appendedText: String? = null
        var dismissed = false

        val state = OcrDialogState(
            isOpen = true,
            isRunning = false,
            sourceTitle = "Scanned Receipt 2027-01-02.jpg",
            sourceImageDataUrl = TEST_TINY_PNG_DATA_URL,
            canAppendToCurrentNote = true,
            extractedText = "ACME Pharmacy\nRx #884920\nTotal Paid: \$24.50",
            blockCount = 3,
        )

        setNarrowPhoneContent {
            OcrResultDialog(
                state = state,
                onCopyText = { copiedText = it },
                onCreateNoteFromText = { createdText = it },
                onAppendToCurrentNote = { appendedText = it },
                onDismiss = { dismissed = true },
            )
        }

        assertTextNodeUnclipped("Extract Text (OCR)")
        assertTextNodeUnclipped("3 block(s)", substring = true)
        assertTextNodeUnclipped("Copy to Secure Clipboard (30s)")
        assertTextNodeUnclipped("Create Note from Text")
        assertTextNodeUnclipped("Append to Note")
        assertTextNodeUnclipped("Close")

        composeRule.onNodeWithTag("btn_ocr_copy", useUnmergedTree = true).performScrollTo().performClick()
        composeRule.onNodeWithTag("btn_ocr_create_note", useUnmergedTree = true).performScrollTo().performClick()
        composeRule.onNodeWithTag("btn_ocr_append_note", useUnmergedTree = true).performScrollTo().performClick()
        composeRule.onNodeWithTag("btn_ocr_close", useUnmergedTree = true).performScrollTo().performClick()
        composeRule.waitForIdle()

        assertEquals(state.extractedText, copiedText)
        assertEquals(state.extractedText, createdText)
        assertEquals(state.extractedText, appendedText)
        assertTrue(dismissed)
    }

    @Test
    fun passkeysManagerDialog_fitsNarrowPhoneAt130PercentFontScaleAndZeroSecretSemantics() {
        val created = WebAuthnCryptoEngine.createPasskey(
            rpId = "example.com",
            rpName = "Example Portal",
            userIdBase64Url = WebAuthnCryptoEngine.base64UrlEncode("alice-uid".toByteArray()),
            userName = "alice@example.com",
            userDisplayName = "Alice Example",
            challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("chal-ui".toByteArray()),
            origin = "https://example.com",
            nowIso = "2027-01-02T12:00:00Z",
        )
        val summary = created.record.toSafeSummary()
        var deletedCredentialId: String? = null
        var refreshed = false

        setNarrowPhoneContent {
            PasskeysManagerDialog(
                state = PasskeysDialogState(
                    isOpen = true,
                    isLoading = false,
                    items = listOf(summary),
                ),
                onRefresh = { refreshed = true },
                onDeletePasskey = { deletedCredentialId = it },
                onDismiss = {},
            )
        }

        assertTextNodeUnclipped("Passkeys")
        assertTextNodeUnclipped("Example Portal")
        assertTextNodeUnclipped("alice@example.com")
        assertTextNodeUnclipped("Delete")
        assertTextNodeUnclipped("Close")

        // ZERO-SECRET SEMANTICS ASSERTION: privateKeyPkcs8 must NEVER appear anywhere in Compose tree!
        val fullPrivateKey = created.record.privateKeyPkcs8
        val privateKeySlice = fullPrivateKey.substring(12, 28)
        val rootNode = composeRule.onNodeWithTag("passkeys_manager_dialog", useUnmergedTree = true).fetchSemanticsNode()
        val collectedSemanticsText = buildString {
            fun walk(node: androidx.compose.ui.semantics.SemanticsNode) {
                node.config.getOrNull(SemanticsProperties.Text)?.forEach { append(it.text).append('\n') }
                node.config.getOrNull(SemanticsProperties.EditableText)?.let { append(it.text).append('\n') }
                node.config.getOrNull(SemanticsProperties.ContentDescription)?.forEach { append(it).append('\n') }
                node.config.getOrNull(SemanticsProperties.StateDescription)?.let { append(it).append('\n') }
                node.children.forEach { walk(it) }
            }
            walk(rootNode)
        }
        assertFalse("privateKeyPkcs8 MUST NEVER appear in Compose semantics!", collectedSemanticsText.contains(fullPrivateKey))
        assertFalse("privateKeyPkcs8 slice MUST NEVER appear in Compose semantics!", collectedSemanticsText.contains(privateKeySlice))

        // Refresh button clickable
        composeRule.onNodeWithTag("btn_passkeys_refresh", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertTrue(refreshed)

        // Search filters out non-matching queries & clearing restores the passkey
        val searchField = composeRule.onNodeWithTag("input_passkeys_search", useUnmergedTree = true)
        searchField.performTextInput("nomatch-xyz")
        composeRule.waitForIdle()
        assertTextNodeUnclipped("No passkeys match", substring = true)

        searchField.performTextClearance()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Example Portal")

        // Delete flow works cleanly with confirmation dialog
        composeRule.onNodeWithTag("btn_delete_passkey_${summary.credentialId}", useUnmergedTree = true)
            .performScrollTo()
            .performClick()
        composeRule.waitForIdle()
        assertTextNodeUnclipped("Delete passkey?")
        composeRule.onNodeWithTag("btn_confirm_delete_passkey", useUnmergedTree = true).performClick()
        composeRule.waitForIdle()
        assertEquals(summary.credentialId, deletedCredentialId)
    }

    private companion object {
        const val TEST_TINY_PNG_DATA_URL: String =
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    }
}
