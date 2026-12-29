package com.ddastoor.enotesmgr.ui.main

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.FormatListBulleted
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.automirrored.rounded.ListAlt
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.automirrored.rounded.Redo
import androidx.compose.material.icons.automirrored.rounded.Sort
import androidx.compose.material.icons.automirrored.rounded.StickyNote2
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AddPhotoAlternate
import androidx.compose.material.icons.rounded.AudioFile
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.BookmarkAdd
import androidx.compose.material.icons.rounded.CalendarMonth
import androidx.compose.material.icons.rounded.CalendarToday
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CheckBox
import androidx.compose.material.icons.rounded.Checklist
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDone
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentCut
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.DocumentScanner
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.DriveFileRenameOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.FileCopy
import androidx.compose.material.icons.rounded.FormatBold
import androidx.compose.material.icons.rounded.FormatItalic
import androidx.compose.material.icons.rounded.FormatUnderlined
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.GridOn
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Menu
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PhonelinkErase
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material.icons.rounded.Place
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.PostAdd
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarBorder
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.ZoomIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Badge
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.rememberDrawerState
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PlatformImeOptions
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.diff.DiffLineType
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.media.VoiceMemoPlayer
import com.ddastoor.enotesmgr.core.pdf.EmbeddedPdfItem
import com.ddastoor.enotesmgr.core.pdf.PairedIdImage
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaItem
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaKind
import com.ddastoor.enotesmgr.core.richtext.FindMatch
import com.ddastoor.enotesmgr.core.richtext.FreeFlowingTextCodec
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.TextEditResult
import com.ddastoor.enotesmgr.core.smart.LineActionType
import com.ddastoor.enotesmgr.core.smart.NoteHeading
import com.ddastoor.enotesmgr.core.smart.NoteSortMode
import com.ddastoor.enotesmgr.core.smart.QuickCopyField
import com.ddastoor.enotesmgr.core.smart.ReadOnlyTokenType
import com.ddastoor.enotesmgr.core.smart.RelayRole
import com.ddastoor.enotesmgr.core.smart.SmartFieldType
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.TotpSpec
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.ui.components.IncognitoKeyboardHost
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.search.SearchDialog
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.ui.theme.NoteFontScale
import com.ddastoor.enotesmgr.ui.tools.AccountSwitcherDialog
import com.ddastoor.enotesmgr.ui.tools.AutofillSaveConfirmationDialog
import com.ddastoor.enotesmgr.ui.tools.BatchLoginConverterDialog
import com.ddastoor.enotesmgr.ui.tools.CsvImportDialog
import com.ddastoor.enotesmgr.ui.tools.DeadDropDialog
import com.ddastoor.enotesmgr.ui.tools.EncryptedBackupRestoreDialog
import com.ddastoor.enotesmgr.ui.tools.ExpiryRadarDialog
import com.ddastoor.enotesmgr.ui.tools.IncomingShareTargetDialog
import com.ddastoor.enotesmgr.ui.tools.InteractiveLoginConverterDialog
import com.ddastoor.enotesmgr.ui.tools.OfflineConflictResolverDialog
import com.ddastoor.enotesmgr.ui.tools.PasswordGeneratorDialog
import com.ddastoor.enotesmgr.ui.tools.PrintEmergencySheetDialog
import com.ddastoor.enotesmgr.ui.tools.SecurityAuditDialog
import com.ddastoor.enotesmgr.ui.tools.TemplatePickerDialog
import com.ddastoor.enotesmgr.ui.tools.TrashDialog
import com.ddastoor.enotesmgr.ui.viewer.IdCardViewerDialog
import com.ddastoor.enotesmgr.ui.viewer.PdfViewerContent
import com.ddastoor.enotesmgr.ui.viewer.PdfViewerSheet
import com.ddastoor.enotesmgr.viewmodel.BacklinksState
import com.ddastoor.enotesmgr.viewmodel.MainUiActionEvent
import com.ddastoor.enotesmgr.viewmodel.NoteViewMode
import com.ddastoor.enotesmgr.viewmodel.OpenNoteState
import com.ddastoor.enotesmgr.viewmodel.RevisionsDialogState
import com.ddastoor.enotesmgr.viewmodel.UnsavedChoice
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import java.text.DateFormat
import java.time.LocalDate
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class LocalGuardedPrompt(
    val message: String,
    val action: () -> Unit,
)

private data class PendingSplitSelection(
    val sourceText: String,
    val selectionStart: Int,
    val selectionEnd: Int,
    val embeds: List<EmbeddedMediaItem>,
    val suggestedTitle: String,
)

private class MainScreenModalState {
    var showSearchDialog by mutableStateOf(false)
    var showNewNoteDialog by mutableStateOf(false)
    var newNoteSensitive by mutableStateOf(false)
    var showRenameDialog by mutableStateOf(false)
    var showDeleteDialog by mutableStateOf(false)
    var showInfoSheet by mutableStateOf(false)
    var showPasswordGenerator by mutableStateOf(false)
    var showTemplatePicker by mutableStateOf(false)
    var showWipeDataDialog by mutableStateOf(false)
    var showForgetDeviceDialog by mutableStateOf(false)
    var showRecoveryConfirmDialog by mutableStateOf(false)
    var fullscreenZoomDataUrl by mutableStateOf<String?>(null)

    // Wave 2 modals & sheets (strictly volatile RAM-only — ZERO rememberSaveable)
    var showTocSheet by mutableStateOf(false)
    var tocJumpEvent by mutableStateOf<Pair<Int, NoteHeading>?>(null)
    var tocJumpNonce by mutableIntStateOf(0)
    var showRotatePasswordDialog by mutableStateOf(false)
    var pendingSplitSelection by mutableStateOf<PendingSplitSelection?>(null)
    var showSaveTemplateDialog by mutableStateOf(false)
    var showVoiceRecorderDialog by mutableStateOf(false)
    var showWifiQrDialog by mutableStateOf(false)
    var showExpiryEditorDialog by mutableStateOf(false)
    var showDeadDropDialog by mutableStateOf(false)
    var showPrintEmergencyDialog by mutableStateOf(false)
    var showBulkTagDialog by mutableStateOf(false)
    var showScanChooserDialog by mutableStateOf(false)
    var activePdfSheet by mutableStateOf<Pair<String, String>?>(null)
    var showIdCardViewer by mutableStateOf(false)

    // Wave 3 modals (strictly volatile RAM-only)
    var showAccountSwitcherDialog by mutableStateOf(false)
    var showConflictResolverDialog by mutableStateOf(false)

    // Local unsaved-changes guard & pending editor insertion
    var localGuardedPrompt by mutableStateOf<LocalGuardedPrompt?>(null)
    var pendingPostSaveAction by mutableStateOf<(() -> Unit)?>(null)
    var pendingEditorInsertion by mutableStateOf<Pair<Int, String>?>(null)
    var editorInsertionNonce by mutableIntStateOf(0)

    fun hasAnyLocalModalOpen(): Boolean =
        showSearchDialog || showNewNoteDialog || showRenameDialog || showDeleteDialog ||
            showInfoSheet || showPasswordGenerator || showTemplatePicker || showWipeDataDialog ||
            showForgetDeviceDialog || showRecoveryConfirmDialog || showTocSheet ||
            showRotatePasswordDialog || pendingSplitSelection != null || showSaveTemplateDialog ||
            showVoiceRecorderDialog || showWifiQrDialog || showExpiryEditorDialog ||
            showDeadDropDialog || showPrintEmergencyDialog || showBulkTagDialog ||
            showScanChooserDialog || activePdfSheet != null || showIdCardViewer ||
            showAccountSwitcherDialog || showConflictResolverDialog
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    isPrivacyCurtainActive: Boolean = false,
    onPickUploadFile: (sensitive: Boolean) -> Unit,
    onPickInlineImage: () -> Unit,
    onScanDocumentCamera: () -> Unit = {},
    onScanDocumentGallery: () -> Unit = {},
    onPickInlineAudio: () -> Unit,
    onRequestAudioPermission: (onGranted: () -> Unit) -> Unit = { it() },
    onPickAttachPdf: () -> Unit = {},
    onSaveExportedNote: (ExportedNote) -> Unit,
    onOpenDecryptSensitive: () -> Unit,
    onConnectSync: () -> Unit,
    onPickBackupFile: () -> Unit = {},
    onPickCsvFile: () -> Unit = {},
) {
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val extended = LocalENotesExtendedColors.current

    // Volatile RAM-only modal & dialog state holder (ZERO rememberSaveable for vault UI states)
    val modals = remember { MainScreenModalState() }

    val openNote = uiState.openNote
    val isOnlineMode = !uiState.isOffline
    val isRichText = openNote?.viewMode == NoteViewMode.RICH_TEXT
    val isEditing = openNote?.editMode == true
    val isMedia = openNote?.isMediaNote == true

    LaunchedEffect(openNote?.id, isEditing) {
        if (!isEditing) {
            modals.pendingEditorInsertion = null
        }
    }

    // Complete deferred local action once a requested Save finishes cleanly
    LaunchedEffect(uiState.busyMessage, openNote?.isDirty, modals.pendingPostSaveAction) {
        val pending = modals.pendingPostSaveAction ?: return@LaunchedEffect
        if (uiState.busyMessage == null && (openNote == null || !openNote.isDirty)) {
            modals.pendingPostSaveAction = null
            pending()
        }
    }

    // Consume post-unlock launcher App Shortcut UI events (Quick Search / New Note)
    LaunchedEffect(uiState.pendingMainActionEvent) {
        when (uiState.pendingMainActionEvent) {
            MainUiActionEvent.OPEN_QUICK_SEARCH -> {
                viewModel.consumeMainActionEvent()
                modals.showSearchDialog = true
            }
            MainUiActionEvent.OPEN_NEW_NOTE -> {
                viewModel.consumeMainActionEvent()
                if (uiState.canEditInCurrentMode) {
                    modals.newNoteSensitive = false
                    modals.showNewNoteDialog = true
                }
            }
            null -> Unit
        }
    }

    val guardUnsaved: (String, () -> Unit) -> Unit = { message, action ->
        if (viewModel.hasUnsavedChanges()) {
            modals.localGuardedPrompt = LocalGuardedPrompt(message = message, action = action)
        } else {
            action()
        }
    }

    val exportCurrentNote: () -> Unit = {
        val exported = viewModel.buildCurrentNoteExport()
        if (exported != null) {
            onSaveExportedNote(exported)
            viewModel.consumeExportedNote()
        }
    }

    val openSafeExternalUri: (String) -> Unit = { rawUri ->
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(rawUri)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        }
    }

    // Intercept system Back gesture while editing with unsaved changes
    BackHandler(enabled = isEditing && viewModel.hasUnsavedChanges()) {
        viewModel.toggleEditMode()
    }

    val sortedEntries = uiState.sortedEntries
    val anyModalOpen = modals.hasAnyLocalModalOpen() ||
        uiState.characterGrid != null || uiState.trashState.isOpen ||
        uiState.expiryRadarState.isOpen || uiState.securityAuditState.isOpen ||
        uiState.scratchpadState.isOpen || uiState.revisionsState != null

    ModalNavigationDrawer(
        drawerState = drawerState,
        drawerContent = {
            MainScreenDrawerContent(
                uiState = uiState,
                viewModel = viewModel,
                modals = modals,
                onCloseDrawer = { scope.launch { drawerState.close() } },
                onGuardUnsaved = guardUnsaved,
                onOpenDecryptSensitive = onOpenDecryptSensitive,
            )
        },
    ) {
        Scaffold(
            modifier = Modifier.onPreviewKeyEvent { event ->
                if (event.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                if (event.isCtrlPressed) {
                    when (event.key) {
                        Key.K -> {
                            modals.showSearchDialog = true
                            true
                        }
                        Key.N -> {
                            if (isOnlineMode && !anyModalOpen) {
                                guardUnsaved("You have unsaved changes. Save before creating a new note?") {
                                    modals.newNoteSensitive = false
                                    modals.showNewNoteDialog = true
                                }
                                true
                            } else false
                        }
                        Key.S -> {
                            if (isEditing && isOnlineMode) {
                                viewModel.saveCurrentNote()
                                true
                            } else false
                        }
                        Key.L -> {
                            guardUnsaved("You have unsaved changes. Save before locking?") {
                                viewModel.lockNow()
                            }
                            true
                        }
                        else -> false
                    }
                } else if (!isEditing && !anyModalOpen && openNote != null && isRichText) {
                    // Single-key Read-Only / Quick-Copy shortcuts (#28)
                    when (event.key) {
                        Key.C -> viewModel.copyPrimarySecret()
                        Key.One -> viewModel.copyQuickCopySlot(1)
                        Key.Two -> viewModel.copyQuickCopySlot(2)
                        Key.Three -> viewModel.copyQuickCopySlot(3)
                        Key.Four -> viewModel.copyQuickCopySlot(4)
                        Key.Five -> viewModel.copyQuickCopySlot(5)
                        Key.Six -> viewModel.copyQuickCopySlot(6)
                        Key.Seven -> viewModel.copyQuickCopySlot(7)
                        Key.Eight -> viewModel.copyQuickCopySlot(8)
                        Key.Nine -> viewModel.copyQuickCopySlot(9)
                        else -> false
                    }
                } else {
                    false
                }
            },
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                    ),
                    navigationIcon = {
                        IconButton(onClick = { scope.launch { drawerState.open() } }) {
                            Icon(Icons.Rounded.Menu, contentDescription = "Open menu")
                        }
                    },
                    title = {
                        Column {
                            Text(
                                text = "eNotesMgr",
                                style = MaterialTheme.typography.titleLarge,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val subtitle = uiState.fullName.ifBlank { uiState.username }
                                .ifBlank { uiState.userEmail }
                            if (subtitle.isNotBlank()) {
                                Text(
                                    text = subtitle,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = extended.nameAccent,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    },
                    actions = {
                        IconButton(onClick = { viewModel.toggleShoulderSurfingMode() }) {
                            Icon(
                                imageVector = if (uiState.shoulderSurfingMode) {
                                    Icons.Rounded.VisibilityOff
                                } else {
                                    Icons.Rounded.Visibility
                                },
                                contentDescription = if (uiState.shoulderSurfingMode) {
                                    "Shoulder-Surfing Mode ON"
                                } else {
                                    "Enable Shoulder-Surfing Mode"
                                },
                                tint = if (uiState.shoulderSurfingMode) {
                                    extended.sensitive
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                            )
                        }
                        IconButton(onClick = { viewModel.openScratchpad() }) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.StickyNote2,
                                contentDescription = "Quick Scratchpad",
                            )
                        }
                        IconButton(onClick = { viewModel.navigateToSettings() }) {
                            Icon(Icons.Rounded.Settings, contentDescription = "Settings")
                        }
                        IconButton(
                            onClick = {
                                guardUnsaved("You have unsaved changes. Save before locking?") {
                                    viewModel.lockNow()
                                }
                            },
                        ) {
                            Icon(Icons.Rounded.Lock, contentDescription = "Lock Now")
                        }
                    },
                )
            },
        ) { innerPadding ->
            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                val isTabletSplit = maxWidth >= 840.dp

                Row(modifier = Modifier.fillMaxSize()) {
                    // Tablet / Foldable / Chromebook Split-View Sidebar (>= 840dp)
                    if (isTabletSplit) {
                        TabletNotesSidebar(
                            uiState = uiState,
                            onSelectEntry = { entry -> viewModel.selectNote(entry) },
                            onQueryChange = { q -> viewModel.setSearchFilterQuery(q) },
                            onSelectTag = { tag -> viewModel.setActiveTagFilter(tag) },
                            onChangeSortMode = { mode -> viewModel.setSortMode(mode) },
                            onToggleBulkMode = { viewModel.toggleBulkMode() },
                            onToggleBulkSelection = { id -> viewModel.toggleBulkSelection(id) },
                            onBulkPin = { pin -> viewModel.bulkPinSelected(pin) },
                            onBulkRequestTag = { modals.showBulkTagDialog = true },
                            onBulkTrash = { viewModel.bulkMoveSelectedToTrash() },
                            onNewNote = {
                                guardUnsaved("You have unsaved changes. Save before creating a new note?") {
                                    modals.newNoteSensitive = false
                                    modals.showNewNoteDialog = true
                                }
                            },
                            onOpenRamSearch = { modals.showSearchDialog = true },
                            modifier = Modifier
                                .width(320.dp)
                                .fillMaxHeight(),
                        )
                        VerticalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }

                    // Primary Note Workspace Column
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight(),
                    ) {
                        // Offline / Sync Banner
                        if (uiState.isOffline) {
                            OfflineSyncBanner(
                                isOnline = uiState.isOnline,
                                isSyncing = uiState.isSyncing,
                                lastSyncAt = uiState.lastSyncAt,
                                onConnectSync = onConnectSync,
                            )
                        } else if (uiState.isSyncing && uiState.syncProgress != null) {
                            val prog = uiState.syncProgress
                            val fraction = if (prog.total > 0) prog.done.toFloat() / prog.total.toFloat() else 0f
                            LinearProgressIndicator(
                                progress = { fraction.coerceIn(0f, 1f) },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }

                        // Intrusion Alert Banner (Wave 3 Brute-Force Lockout telemetry)
                        if (uiState.lockout.intrusionEvents.isNotEmpty()) {
                            val events = uiState.lockout.intrusionEvents
                            val latestAt = events.lastOrNull()?.at.orEmpty()
                            Surface(
                                color = MaterialTheme.colorScheme.errorContainer,
                                contentColor = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "Security Alert: ${events.size} failed unlock attempt(s) recorded",
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.Bold,
                                        )
                                        if (latestAt.isNotBlank()) {
                                            Text(
                                                text = "Latest attempt: $latestAt",
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                    }
                                    TextButton(onClick = { viewModel.dismissIntrusionAlert() }) {
                                        Text("Dismiss")
                                    }
                                }
                            }
                        }

                        // Offline Outbox Pending / Sync Conflicts Banner (Bonus B)
                        if (uiState.outboxConflicts.isNotEmpty()) {
                            Surface(
                                color = extended.sensitiveContainer,
                                contentColor = extended.onSensitiveContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = "${uiState.outboxConflicts.size} offline sync conflict(s) need review",
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(onClick = { modals.showConflictResolverDialog = true }) {
                                        Text("Resolve")
                                    }
                                }
                            }
                        } else if (uiState.pendingOutboxCount > 0) {
                            Surface(
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = "${uiState.pendingOutboxCount} offline change(s) queued to sync",
                                        style = MaterialTheme.typography.labelMedium,
                                    )
                                    TextButton(onClick = onConnectSync) {
                                        Text("Sync Now")
                                    }
                                }
                            }
                        }

                        // Note Selector + Search + Refresh + Note Action Toolbar
                        NoteToolbarSection(
                            uiState = uiState,
                            sortedEntries = sortedEntries,
                            openNote = openNote,
                            isOnlineMode = isOnlineMode,
                            isRichText = isRichText,
                            isEditing = isEditing,
                            isMedia = isMedia,
                            onSelectEntry = { viewModel.selectNote(it) },
                            onOpenSearch = { modals.showSearchDialog = true },
                            onRefresh = { viewModel.refreshCurrentNote() },
                            onNewNote = { sensitive ->
                                guardUnsaved("You have unsaved changes. Save before creating a new note?") {
                                    modals.newNoteSensitive = sensitive
                                    modals.showNewNoteDialog = true
                                }
                            },
                            onUploadFile = { sensitive ->
                                guardUnsaved("You have unsaved changes. Save before uploading a file?") {
                                    onPickUploadFile(sensitive)
                                }
                            },
                            onExport = { exportCurrentNote() },
                            onSave = { viewModel.saveCurrentNote() },
                            onRename = { modals.showRenameDialog = true },
                            onDelete = { modals.showDeleteDialog = true },
                        )

                        // Encrypted Draft Recovery Banner (#23 — normal notes ONLY)
                        val recoverableDraft = openNote?.recoverableDraft
                        if (openNote != null && recoverableDraft != null && !openNote.isSensitive) {
                            Surface(
                                color = MaterialTheme.colorScheme.tertiaryContainer,
                                contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        text = "Unsaved encrypted draft found from ${formatTimestamp(recoverableDraft.savedAtMs)}",
                                        style = MaterialTheme.typography.bodySmall,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(onClick = { viewModel.discardPendingDraft() }) {
                                        Text("Discard")
                                    }
                                    FilledTonalButton(
                                        onClick = { viewModel.recoverPendingDraft() },
                                        enabled = isOnlineMode,
                                    ) {
                                        Text("Recover")
                                    }
                                }
                            }
                        }

                        // Invalid Luhn Card Warning Banner
                        if (openNote != null && isRichText && openNote.invalidLuhnCards.isNotEmpty()) {
                            Surface(
                                color = extended.sensitiveContainer,
                                contentColor = extended.onSensitiveContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.WarningAmber,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Text(
                                        text = "Possible typo in ${openNote.invalidLuhnCards.size} card number(s) (Luhn checksum failed).",
                                        style = MaterialTheme.typography.labelSmall,
                                    )
                                }
                            }
                        }

                        // Clean Read-Only / Smart Action Bar (rich-text note open)
                        if (openNote != null && isRichText) {
                            ReadOnlyActionBar(
                                openNote = openNote,
                                isOffline = uiState.isOffline,
                                canEdit = uiState.canEditInCurrentMode,
                                onToggleEdit = { viewModel.toggleEditMode() },
                                onToggleFind = {
                                    if (openNote.findOpen) viewModel.closeInNoteFind() else viewModel.openInNoteFind()
                                },
                                onToggleQuickCopy = { viewModel.toggleQuickCopyMode() },
                                onOpenToc = { modals.showTocSheet = true },
                                onOpenIdViewer = { modals.showIdCardViewer = true },
                                onOpenWifiQr = { modals.showWifiQrDialog = true },
                                onOpenRotatePassword = { modals.showRotatePasswordDialog = true },
                                onConvertToLogin = { viewModel.openInteractiveLoginConverterForCurrentNote() },
                                onOpenInfo = { modals.showInfoSheet = true },
                            )

                            // Collapsible In-Note Find Bar
                            AnimatedVisibility(visible = openNote.findOpen) {
                                InNoteFindBar(
                                    query = openNote.findQuery,
                                    matchCount = openNote.findMatches.size,
                                    activeIndex = openNote.activeFindIndex,
                                    onQueryChange = { viewModel.updateFindQuery(it) },
                                    onPrev = { viewModel.prevFindMatch() },
                                    onNext = { viewModel.nextFindMatch() },
                                    onClose = { viewModel.closeInNoteFind() },
                                )
                            }
                        }

                        // Main Workspace Body
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                        ) {
                            when {
                                openNote == null -> {
                                    EmptyWorkspaceView(
                                        entryCount = uiState.entries.size,
                                        isOffline = uiState.isOffline,
                                        onOpenSearch = { modals.showSearchDialog = true },
                                        onCreateNote = {
                                            modals.newNoteSensitive = false
                                            modals.showNewNoteDialog = true
                                        },
                                    )
                                }

                                openNote.viewMode == NoteViewMode.RICH_TEXT && openNote.quickCopyMode && !openNote.editMode -> {
                                    QuickCopyLinesView(
                                        openNote = openNote,
                                        shoulderSurfingMode = uiState.shoulderSurfingMode,
                                        onCopyValue = { value, label ->
                                            viewModel.copySecret(text = value, label = label)
                                        },
                                        onCopyFullLine = { full ->
                                            viewModel.copySecret(text = full, label = "Copied line")
                                        },
                                        onCopyRelayStep = { idx -> viewModel.copyLoginRelayStep(idx) },
                                        onOpenCharGrid = { lbl, secret -> viewModel.openCharacterGrid(lbl, secret) },
                                        onOpenExternalUri = { uri -> openSafeExternalUri(uri) },
                                        onOpenWifiQr = { modals.showWifiQrDialog = true },
                                    )
                                }

                                openNote.viewMode == NoteViewMode.RICH_TEXT && !openNote.editMode -> {
                                    NativeRichTextReadOnlyView(
                                        openNote = openNote,
                                        fontScale = uiState.fontScale,
                                        shoulderSurfingMode = uiState.shoulderSurfingMode,
                                        isPrivacyCurtainActive = isPrivacyCurtainActive,
                                        backlinksState = uiState.backlinksState,
                                        tocJumpEvent = modals.tocJumpEvent,
                                        onRevealSecret = { key -> viewModel.revealSecretTemporarily(key) },
                                        onCopySecret = { secret ->
                                            viewModel.copySecret(text = secret, label = "Copied secret")
                                        },
                                        onOpenCharGrid = { lbl, secret -> viewModel.openCharacterGrid(lbl, secret) },
                                        onJumpWikiLink = { target -> viewModel.jumpToWikiLink(target) },
                                        onClickInlineTag = { tag ->
                                            viewModel.setActiveTagFilter(tag)
                                            modals.showSearchDialog = true
                                        },
                                        onOpenExternalUri = { uri -> openSafeExternalUri(uri) },
                                        onLoadBacklinks = { viewModel.loadBacklinksForCurrentNote() },
                                        onOpenBacklinkEntry = { id ->
                                            uiState.entries.firstOrNull { it.id == id }?.let { viewModel.selectNote(it) }
                                        },
                                        onOpenEmbeddedPdf = { pdf -> modals.activePdfSheet = pdf.label to pdf.dataUri },
                                        onOpenIdCardViewer = { modals.showIdCardViewer = true },
                                        onZoomImage = { dataUrl -> modals.fullscreenZoomDataUrl = dataUrl },
                                    )
                                }

                                openNote.viewMode == NoteViewMode.RICH_TEXT && openNote.editMode -> {
                                    RichTextEditorPane(
                                        openNote = openNote,
                                        fontScale = uiState.fontScale,
                                        isPrivacyCurtainActive = isPrivacyCurtainActive,
                                        pendingInsertion = modals.pendingEditorInsertion,
                                        onConsumePendingInsertion = { modals.pendingEditorInsertion = null },
                                        onUpdateBlocks = { blocks -> viewModel.updateBlocks(blocks) },
                                        onUndo = { viewModel.undo() },
                                        onRedo = { viewModel.redo() },
                                        onInsertImage = onPickInlineImage,
                                        onScanDocument = { modals.showScanChooserDialog = true },
                                        onRecordVoiceMemo = {
                                            onRequestAudioPermission { modals.showVoiceRecorderDialog = true }
                                        },
                                        onAttachPdf = onPickAttachPdf,
                                        onInsertAudio = onPickInlineAudio,
                                        onOpenTemplates = { modals.showTemplatePicker = true },
                                        onOpenPasswordGen = { modals.showPasswordGenerator = true },
                                        onOpenRotatePassword = { modals.showRotatePasswordDialog = true },
                                        onRequestSplitSelection = { text, start, end, embeds ->
                                            val preview = SmartNoteParser.splitNoteSelection(
                                                sourceText = text,
                                                selectionStart = start,
                                                selectionEnd = end,
                                                sourceTitle = openNote.name,
                                                existingNames = uiState.entries.map { it.name },
                                                embeds = embeds,
                                            )
                                            if (preview != null) {
                                                modals.pendingSplitSelection = PendingSplitSelection(
                                                    sourceText = text,
                                                    selectionStart = start,
                                                    selectionEnd = end,
                                                    embeds = embeds,
                                                    suggestedTitle = preview.suggestedTitle,
                                                )
                                            }
                                        },
                                        onOpenEmbeddedPdf = { pdf -> modals.activePdfSheet = pdf.label to pdf.dataUri },
                                        onOpenIdCardViewer = { modals.showIdCardViewer = true },
                                        onReadClipboard = { readSanitizedClipboardText(context) },
                                        onZoomImage = { dataUrl -> modals.fullscreenZoomDataUrl = dataUrl },
                                    )
                                }

                                else -> {
                                    UploadedMediaViewer(
                                        openNote = openNote,
                                        maxOfflineMb = LocalVaultRepository.resolveMaxOfflineFileMb(uiState.settings),
                                        isPrivacyCurtainActive = isPrivacyCurtainActive,
                                        onOpenInfo = { modals.showInfoSheet = true },
                                        onExport = { exportCurrentNote() },
                                        onConnectSync = onConnectSync,
                                        onOpenFullscreenPdf = { title, dataUri -> modals.activePdfSheet = title to dataUri },
                                        onZoomImage = { dataUrl -> modals.fullscreenZoomDataUrl = dataUrl },
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    MainScreenModals(
        uiState = uiState,
        viewModel = viewModel,
        modals = modals,
        openNote = openNote,
        isOnlineMode = isOnlineMode,
        isRichText = isRichText,
        isEditing = isEditing,
        isPrivacyCurtainActive = isPrivacyCurtainActive,
        onExportCurrentNote = exportCurrentNote,
        onScanDocumentCamera = onScanDocumentCamera,
        onScanDocumentGallery = onScanDocumentGallery,
        onPickBackupFile = onPickBackupFile,
        onPickCsvFile = onPickCsvFile,
    )
}

@Composable
private fun MainScreenDrawerContent(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    modals: MainScreenModalState,
    onCloseDrawer: () -> Unit,
    onGuardUnsaved: (String, () -> Unit) -> Unit,
    onOpenDecryptSensitive: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    ModalDrawerSheet(
        modifier = Modifier.width(304.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(vertical = 12.dp),
        ) {
            // Drawer header
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Surface(
                        shape = CircleShape,
                        color = MaterialTheme.colorScheme.primaryContainer,
                        modifier = Modifier.size(40.dp),
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "eNotesMgr",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = uiState.fullName.ifBlank { uiState.username }.ifBlank { "Vault" },
                            style = MaterialTheme.typography.bodySmall,
                            color = extended.nameAccent,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                if (uiState.userEmail.isNotBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = uiState.userEmail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(modifier = Modifier.height(8.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = if (uiState.isOffline) {
                        extended.sensitiveContainer
                    } else {
                        MaterialTheme.colorScheme.secondaryContainer
                    },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = if (uiState.isOffline) Icons.Rounded.CloudOff else Icons.Rounded.CloudDone,
                            contentDescription = null,
                            tint = if (uiState.isOffline) extended.onSensitiveContainer else MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier.size(14.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = when {
                                uiState.canEditOffline -> "Offline (Edit & Queue)"
                                uiState.isOffline -> "Offline Read-Only"
                                else -> "Connected to Drive"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (uiState.isOffline) extended.onSensitiveContainer else MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                    }
                }
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

            // Wave 3 Multi-Vault & Migration Tools
            NavigationDrawerItem(
                label = {
                    Column {
                        Text("Switch Vault Account")
                        if (uiState.trustedAccounts.size > 1) {
                            Text(
                                text = "${uiState.trustedAccounts.size} trusted accounts on device",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    onGuardUnsaved("You have unsaved changes. Save before switching vault accounts?") {
                        modals.showAccountSwitcherDialog = true
                    }
                },
                icon = { Icon(Icons.Rounded.AccountCircle, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Batch Convert Logins") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    viewModel.openBatchLoginConverter()
                },
                icon = { Icon(Icons.Rounded.Key, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Encrypted Backup & Restore") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    viewModel.openBackupRestoreDialog()
                },
                icon = { Icon(Icons.Rounded.Save, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Import Password CSV") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    viewModel.openCsvImportDialog()
                },
                icon = { Icon(Icons.Rounded.UploadFile, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

            // Wave 2 Vault Intelligence & Productivity Tools
            NavigationDrawerItem(
                label = { Text("Quick Scratchpad") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    viewModel.openScratchpad()
                },
                icon = { Icon(Icons.AutoMirrored.Rounded.StickyNote2, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Expiry Radar") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    viewModel.openExpiryRadar()
                },
                icon = { Icon(Icons.Rounded.CalendarMonth, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Security & Breach Audit") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    viewModel.openSecurityAudit()
                },
                icon = { Icon(Icons.Rounded.Security, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = {
                    Column {
                        Text("Encrypted Trash")
                        if (uiState.isOffline) {
                            Text(
                                text = "Online only",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                badge = if (uiState.trashedCount > 0) {
                    { Badge { Text(uiState.trashedCount.toString()) } }
                } else null,
                selected = false,
                onClick = {
                    if (!uiState.isOffline) {
                        onCloseDrawer()
                        viewModel.openTrashDialog()
                    }
                },
                icon = { Icon(Icons.Rounded.DeleteOutline, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Create Encrypted Dead Drop") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    modals.showDeadDropDialog = true
                },
                icon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Print Emergency Sheet") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    modals.showPrintEmergencyDialog = true
                },
                icon = { Icon(Icons.Rounded.Print, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

            // Core Tools & Vault Actions
            NavigationDrawerItem(
                label = {
                    Column {
                        Text("Recovery Codes")
                        if (uiState.isOffline) {
                            Text(
                                text = "Online only",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                selected = false,
                onClick = {
                    if (!uiState.isOffline) {
                        onCloseDrawer()
                        onGuardUnsaved("You have unsaved changes. Save before generating recovery codes?") {
                            modals.showRecoveryConfirmDialog = true
                        }
                    }
                },
                icon = {
                    Icon(
                        imageVector = Icons.Rounded.Key,
                        contentDescription = null,
                        tint = if (uiState.isOffline) {
                            MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f)
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Password Generator") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    modals.showPasswordGenerator = true
                },
                icon = { Icon(Icons.Rounded.Password, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            NavigationDrawerItem(
                label = { Text("Decrypt .sensitive File") },
                selected = false,
                onClick = {
                    onCloseDrawer()
                    onOpenDecryptSensitive()
                },
                icon = { Icon(Icons.Rounded.LockOpen, contentDescription = null) },
                modifier = Modifier.padding(horizontal = 12.dp),
            )

            if (uiState.trustedDevice || uiState.hasTrustedDeviceMeta) {
                NavigationDrawerItem(
                    label = { Text("Forget this device") },
                    selected = false,
                    onClick = {
                        onCloseDrawer()
                        onGuardUnsaved("You have unsaved changes. Save before forgetting this device?") {
                            modals.showForgetDeviceDialog = true
                        }
                    },
                    icon = { Icon(Icons.Rounded.PhonelinkErase, contentDescription = null) },
                    modifier = Modifier.padding(horizontal = 12.dp),
                )
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 12.dp))

            // Danger Zone
            Text(
                text = "DANGER ZONE",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 4.dp),
            )

            NavigationDrawerItem(
                label = {
                    Column {
                        Text(
                            text = "Wipe all App Data",
                            color = if (uiState.isOffline) {
                                MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f)
                            } else {
                                MaterialTheme.colorScheme.error
                            },
                        )
                        if (uiState.isOffline) {
                            Text(
                                text = "Online only",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                selected = false,
                onClick = {
                    if (!uiState.isOffline) {
                        onCloseDrawer()
                        onGuardUnsaved("You have unsaved changes. Save before wiping app data?") {
                            modals.showWipeDataDialog = true
                        }
                    }
                },
                icon = {
                    Icon(
                        imageVector = Icons.Rounded.DeleteForever,
                        contentDescription = null,
                        tint = if (uiState.isOffline) {
                            MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f)
                        } else {
                            MaterialTheme.colorScheme.error
                        },
                    )
                },
                modifier = Modifier.padding(horizontal = 12.dp),
            )
        }
    }
}

@Composable
private fun MainScreenModals(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    modals: MainScreenModalState,
    openNote: OpenNoteState?,
    isOnlineMode: Boolean,
    isRichText: Boolean,
    isEditing: Boolean,
    isPrivacyCurtainActive: Boolean,
    onExportCurrentNote: () -> Unit,
    onScanDocumentCamera: () -> Unit,
    onScanDocumentGallery: () -> Unit,
    onPickBackupFile: () -> Unit,
    onPickCsvFile: () -> Unit,
) {
    if (modals.showSearchDialog) {
        SearchDialog(
            uiState = uiState,
            onSelectEntry = { entry -> viewModel.selectNote(entry) },
            onRunRamFullTextSearch = { query -> viewModel.runRamFullTextSearch(query) },
            onClearRamSearch = { viewModel.closeRamSearch() },
            onDismiss = { modals.showSearchDialog = false },
            onChangeSortMode = { mode -> viewModel.setSortMode(mode) },
            onToggleBulkMode = { viewModel.toggleBulkMode() },
            onToggleBulkSelection = { id -> viewModel.toggleBulkSelection(id) },
            onBulkPin = { pin -> viewModel.bulkPinSelected(pin) },
            onBulkRequestTag = { modals.showBulkTagDialog = true },
            onBulkMoveToTrash = { viewModel.bulkMoveSelectedToTrash() },
        )
    }

    if (modals.showNewNoteDialog) {
        NewNoteDialog(
            sensitive = modals.newNoteSensitive,
            onConfirm = { name, pwd ->
                modals.showNewNoteDialog = false
                viewModel.createNewNote(name = name, sensitive = modals.newNoteSensitive, notePassword = pwd)
            },
            onDismiss = { modals.showNewNoteDialog = false },
        )
    }

    uiState.pendingSensitiveUnlock?.let { pending ->
        SensitiveNoteUnlockDialog(
            noteName = pending.entry.name,
            error = pending.error,
            onUnlock = { pwd -> viewModel.submitSensitiveNotePassword(pwd) },
            onCancel = { viewModel.cancelSensitiveNotePrompt() },
        )
    }

    if (modals.showRenameDialog && openNote != null) {
        RenameNoteDialog(
            currentName = openNote.name,
            onRename = { newName ->
                modals.showRenameDialog = false
                viewModel.renameCurrentNote(newName)
            },
            onDismiss = { modals.showRenameDialog = false },
        )
    }

    if (modals.showDeleteDialog && openNote != null) {
        val trashDays = uiState.settings.trashDays
        val usesTrash = trashDays > 0
        AlertDialog(
            onDismissRequest = { modals.showDeleteDialog = false },
            icon = {
                Icon(
                    imageVector = if (usesTrash) Icons.Rounded.DeleteOutline else Icons.Rounded.Delete,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                )
            },
            title = { Text(if (usesTrash) "Move note to Trash?" else "Delete note?") },
            text = {
                Text(
                    if (usesTrash) {
                        "Move \"${openNote.name}\" to Encrypted Trash? You can restore it for $trashDays days before it is permanently purged."
                    } else {
                        "Permanently delete \"${openNote.name}\" from Google Drive and offline cache? This cannot be undone."
                    },
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        modals.showDeleteDialog = false
                        viewModel.deleteCurrentNote(permanent = !usesTrash)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(if (usesTrash) "Move to Trash" else "Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { modals.showDeleteDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    // ViewModel-driven Unsaved Changes dialog
    uiState.unsavedChangesPrompt?.let { prompt ->
        UnsavedChangesDialog(
            message = prompt.message,
            onSave = { viewModel.exitEditModeWithChoice(UnsavedChoice.SAVE) },
            onDiscard = { viewModel.exitEditModeWithChoice(UnsavedChoice.DISCARD) },
            onCancel = { viewModel.exitEditModeWithChoice(UnsavedChoice.CANCEL) },
        )
    }

    // Local guarded Unsaved Changes dialog (Lock Now, Drawer navigation, New/Upload)
    modals.localGuardedPrompt?.let { prompt ->
        UnsavedChangesDialog(
            message = prompt.message,
            onSave = {
                val action = prompt.action
                modals.localGuardedPrompt = null
                modals.pendingPostSaveAction = action
                viewModel.saveCurrentNote()
            },
            onDiscard = {
                val action = prompt.action
                modals.localGuardedPrompt = null
                viewModel.exitEditModeWithChoice(UnsavedChoice.DISCARD)
                action()
            },
            onCancel = { modals.localGuardedPrompt = null },
        )
    }

    if (modals.showInfoSheet && openNote != null) {
        NoteInfoActionsModal(
            openNote = openNote,
            uiState = uiState,
            onTogglePin = { viewModel.togglePinCurrentNote() },
            onAddTag = { tag -> viewModel.addTagToCurrentNote(tag) },
            onRemoveTag = { tag -> viewModel.removeTagFromCurrentNote(tag) },
            onExport = {
                modals.showInfoSheet = false
                onExportCurrentNote()
            },
            onOpenRevisions = {
                modals.showInfoSheet = false
                viewModel.loadRevisionsForCurrentNote()
            },
            onDuplicateNote = {
                modals.showInfoSheet = false
                viewModel.duplicateCurrentNote()
            },
            onRotatePassword = {
                modals.showInfoSheet = false
                modals.showRotatePasswordDialog = true
            },
            onOpenExpiryEditor = {
                modals.showInfoSheet = false
                modals.showExpiryEditorDialog = true
            },
            onSaveAsTemplate = {
                modals.showInfoSheet = false
                modals.showSaveTemplateDialog = true
            },
            onCreateDeadDrop = {
                modals.showInfoSheet = false
                modals.showDeadDropDialog = true
            },
            onSetAsScratchpad = {
                val already = uiState.settings.scratchpadNoteId == openNote.id
                viewModel.setScratchpadNote(if (already) null else openNote.id)
            },
            onToggleOfflineSelected = {
                viewModel.toggleNoteOfflineSelected(openNote.id)
            },
            onLoadBacklinks = { viewModel.loadBacklinksForCurrentNote() },
            onOpenBacklink = { id ->
                modals.showInfoSheet = false
                uiState.entries.firstOrNull { it.id == id }?.let { viewModel.selectNote(it) }
            },
            onDismiss = { modals.showInfoSheet = false },
        )
    }

    uiState.revisionsState?.let { revState ->
        RevisionsDialog(
            state = revState,
            fontScale = uiState.fontScale,
            canRestoreToEditor = !uiState.isOffline && openNote?.viewMode == NoteViewMode.RICH_TEXT,
            onPreviewRevision = { revId -> viewModel.previewRevision(revId) },
            onCopyRevision = { html ->
                val plain = HtmlCodec.extractPlainText(html).ifBlank { html }
                viewModel.copySecret(text = plain, label = "Copied revision", seconds = 30)
            },
            onRestoreToEditor = { html -> viewModel.restoreRevisionToEditor(html) },
            onDismiss = { viewModel.closeRevisionsDialog() },
        )
    }

    if (modals.showPasswordGenerator) {
        PasswordGeneratorDialog(
            canInsert = isRichText && isEditing,
            onCopy = { pwd ->
                viewModel.copySecret(text = pwd, label = "Copied password", seconds = 30)
            },
            onInsert = { pwd ->
                if (isRichText && isEditing) {
                    modals.editorInsertionNonce += 1
                    modals.pendingEditorInsertion = modals.editorInsertionNonce to pwd
                } else {
                    viewModel.insertTextIntoCurrentBlock(pwd)
                }
                modals.showPasswordGenerator = false
            },
            onDismiss = { modals.showPasswordGenerator = false },
        )
    }

    if (modals.showTemplatePicker) {
        TemplatePickerDialog(
            customTemplates = uiState.settings.customTemplates,
            onDeleteCustomTemplate = if (isOnlineMode) { id -> viewModel.deleteCustomTemplate(id) } else null,
            onSelect = { templateHtml ->
                if (isRichText && isEditing) {
                    val draft = FreeFlowingTextCodec.documentToFreeFlowingText(
                        HtmlCodec.parseHtml(templateHtml),
                    )
                    if (draft.text.isNotEmpty()) {
                        modals.editorInsertionNonce += 1
                        modals.pendingEditorInsertion = modals.editorInsertionNonce to draft.text
                    } else {
                        viewModel.insertTemplate(templateHtml)
                    }
                } else {
                    viewModel.insertTemplate(templateHtml)
                }
                modals.showTemplatePicker = false
            },
            onDismiss = { modals.showTemplatePicker = false },
        )
    }

    // Wave 2 Smart Note & Vault Tools Modals
    uiState.characterGrid?.let { gridState ->
        CharacterGridDialog(
            state = gridState,
            shoulderSurfingMode = uiState.shoulderSurfingMode,
            onDismiss = { viewModel.closeCharacterGrid() },
        )
    }

    if (modals.showTocSheet && openNote != null) {
        TableOfContentsSheet(
            headings = openNote.headings,
            canSplitOnline = isOnlineMode && isRichText,
            onJumpToHeading = { heading ->
                modals.tocJumpNonce += 1
                modals.tocJumpEvent = modals.tocJumpNonce to heading
            },
            onSplitSection = { idx -> viewModel.splitSectionIntoNewNote(idx) },
            onDismiss = { modals.showTocSheet = false },
        )
    }

    if (modals.showRotatePasswordDialog && openNote != null) {
        RotatePasswordDialog(
            candidates = openNote.rotatablePasswords,
            onConfirmRotate = { newPwd, targetOcc ->
                viewModel.rotatePasswordInCurrentNote(
                    newPassword = newPwd,
                    targetOccurrence = targetOcc,
                    autoSave = true,
                )
            },
            onDismiss = { modals.showRotatePasswordDialog = false },
        )
    }

    modals.pendingSplitSelection?.let { split ->
        SplitNoteConfirmDialog(
            suggestedTitle = split.suggestedTitle,
            onConfirm = { title ->
                viewModel.splitSelectionIntoNewNote(
                    sourceText = split.sourceText,
                    selectionStart = split.selectionStart,
                    selectionEnd = split.selectionEnd,
                    embeds = split.embeds,
                    customTitle = title,
                )
            },
            onDismiss = { modals.pendingSplitSelection = null },
        )
    }

    if (modals.showSaveTemplateDialog && openNote != null && isRichText) {
        val noteHtml = remember(openNote.blocks) { HtmlCodec.serializeBlocksToHtml(openNote.blocks) }
        SaveCustomTemplateDialog(
            defaultName = "${openNote.name} Template",
            noteHtml = noteHtml,
            onConfirm = { name, strip ->
                viewModel.saveCurrentNoteAsCustomTemplate(name = name, stripSecrets = strip)
            },
            onDismiss = { modals.showSaveTemplateDialog = false },
        )
    }

    if (modals.showVoiceRecorderDialog) {
        VoiceMemoRecorderDialog(
            isPrivacyCurtainActive = isPrivacyCurtainActive,
            onMemoRecorded = { memo -> viewModel.insertVoiceMemo(memo) },
            onDismiss = { modals.showVoiceRecorderDialog = false },
        )
    }

    if (modals.showWifiQrDialog && openNote?.wifiBlock != null) {
        WifiQrDialog(
            wifi = openNote.wifiBlock,
            onCopyPassword = {
                viewModel.copySecret(openNote.wifiBlock.password, label = "Wi-Fi password", seconds = 30)
            },
            onDismiss = { modals.showWifiQrDialog = false },
        )
    }

    if (uiState.scratchpadState.isOpen) {
        ScratchpadSheetDialog(
            state = uiState.scratchpadState,
            isOffline = uiState.isOffline,
            onAppendLine = { line -> viewModel.appendToScratchpad(line) },
            onOpenFullNote = { id ->
                uiState.entries.firstOrNull { it.id == id }?.let { viewModel.selectNote(it) }
            },
            onDismiss = { viewModel.closeScratchpad() },
        )
    }

    if (modals.showExpiryEditorDialog && openNote != null) {
        NoteExpiryEditorDialog(
            noteName = openNote.name,
            existingEntries = uiState.settings.noteExpiries[openNote.id]?.allEntries().orEmpty(),
            isOffline = uiState.isOffline,
            onAddExpiry = { date, label -> viewModel.setNoteExpiry(openNote.id, date, label) },
            onRemoveExpiry = { date -> viewModel.removeNoteExpiry(openNote.id, date) },
            onExportIcs = { title, iso -> viewModel.exportExpiryIcs(title, iso) },
            onDismiss = { modals.showExpiryEditorDialog = false },
        )
    }

    if (modals.showBulkTagDialog) {
        BulkTagDialog(
            selectedCount = uiState.bulkMode.selectedIds.size,
            existingTags = uiState.allTags,
            onConfirmTag = { tag -> viewModel.bulkAddTagToSelected(tag) },
            onDismiss = { modals.showBulkTagDialog = false },
        )
    }

    if (modals.showScanChooserDialog) {
        AlertDialog(
            onDismissRequest = { modals.showScanChooserDialog = false },
            icon = { Icon(Icons.Rounded.DocumentScanner, contentDescription = null) },
            title = { Text("Scan Document") },
            text = {
                Text("Capture a photo with your camera or choose an image from Gallery. All GPS & camera EXIF metadata is stripped automatically.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        modals.showScanChooserDialog = false
                        onScanDocumentCamera()
                    },
                ) {
                    Text("Camera")
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            modals.showScanChooserDialog = false
                            onScanDocumentGallery()
                        },
                    ) {
                        Text("Gallery (Strip EXIF)")
                    }
                    TextButton(onClick = { modals.showScanChooserDialog = false }) {
                        Text("Cancel")
                    }
                }
            },
        )
    }

    if (uiState.trashState.isOpen) {
        TrashDialog(
            state = uiState.trashState,
            trashDays = uiState.settings.trashDays,
            onRestore = { id -> viewModel.restoreTrashedNote(id) },
            onDeleteForever = { id -> viewModel.permanentlyDeleteTrashedNote(id) },
            onEmptyTrash = { viewModel.emptyTrash() },
            onDismiss = { viewModel.closeTrashDialog() },
        )
    }

    if (uiState.expiryRadarState.isOpen) {
        ExpiryRadarDialog(
            state = uiState.expiryRadarState,
            onOpenNote = { id ->
                uiState.entries.firstOrNull { it.id == id }?.let { viewModel.selectNote(it) }
            },
            onExportIcs = { title, iso -> viewModel.exportExpiryIcs(title, iso) },
            onDismiss = { viewModel.closeExpiryRadar() },
        )
    }

    if (uiState.securityAuditState.isOpen) {
        SecurityAuditDialog(
            state = uiState.securityAuditState,
            isOffline = uiState.isOffline,
            onRunHibp = { viewModel.runHibpBreachCheck() },
            onOpenNote = { id ->
                uiState.entries.firstOrNull { it.id == id }?.let { viewModel.selectNote(it) }
            },
            onPreviewMerge = { cluster, primaryId -> viewModel.previewDuplicateMerge(cluster, primaryId) },
            onClearMergePreview = { viewModel.clearDuplicateMergePreview() },
            onApplyMerge = { preview, moveTrash -> viewModel.applyDuplicateSafeMerge(preview, moveTrash) },
            onDismiss = { viewModel.closeSecurityAudit() },
        )
    }

    if (modals.showDeadDropDialog) {
        val defaultTitle = openNote?.name ?: "Shared Secret"
        val defaultBody = remember(openNote?.id, openNote?.blocks) {
            if (openNote != null && openNote.viewMode == NoteViewMode.RICH_TEXT) {
                HtmlCodec.serializeBlocksToHtml(openNote.blocks)
            } else {
                ""
            }
        }
        DeadDropDialog(
            initialTitle = defaultTitle,
            initialContent = defaultBody,
            onCopyPassphrase = { pass ->
                viewModel.copySecret(pass, label = "Dead Drop passphrase", seconds = 30)
            },
            onCreateAndShare = { title, content, pass, hrs ->
                viewModel.createAndShareDeadDrop(title, content, pass, hrs)
            },
            onDismiss = { modals.showDeadDropDialog = false },
        )
    }

    if (modals.showPrintEmergencyDialog) {
        PrintEmergencySheetDialog(
            accountEmail = uiState.userEmail,
            recoveryCodes = emptyList(),
            onPrint = { hint, _ ->
                viewModel.requestPrintEmergencyRecoverySheet(masterHint = hint)
            },
            onDismiss = { modals.showPrintEmergencyDialog = false },
        )
    }

    modals.activePdfSheet?.let { (pdfTitle, pdfDataUri) ->
        PdfViewerSheet(
            title = pdfTitle,
            pdfDataUri = pdfDataUri,
            isPrivacyCurtainActive = isPrivacyCurtainActive,
            onDismiss = { modals.activePdfSheet = null },
            onExportDownload = if (openNote != null && openNote.viewMode == NoteViewMode.PDF) {
                { onExportCurrentNote() }
            } else null,
        )
    }

    if (modals.showIdCardViewer && openNote != null && openNote.pairedIdImages.isNotEmpty()) {
        IdCardViewerDialog(
            images = openNote.pairedIdImages,
            noteName = openNote.name,
            isPrivacyCurtainActive = isPrivacyCurtainActive,
            onDismiss = { modals.showIdCardViewer = false },
        )
    }

    if (modals.showForgetDeviceDialog) {
        AlertDialog(
            onDismissRequest = { modals.showForgetDeviceDialog = false },
            icon = { Icon(Icons.Rounded.PhonelinkErase, contentDescription = null) },
            title = { Text("Forget this device?") },
            text = {
                Text(
                    "Clears this device's encrypted offline vault, trusted metadata, and biometric enrollment. " +
                        "Your notes in Google Drive are NOT affected.",
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        modals.showForgetDeviceDialog = false
                        viewModel.forgetThisDevice()
                    },
                ) {
                    Text("Forget Device")
                }
            },
            dismissButton = {
                TextButton(onClick = { modals.showForgetDeviceDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (modals.showRecoveryConfirmDialog) {
        AlertDialog(
            onDismissRequest = { modals.showRecoveryConfirmDialog = false },
            icon = { Icon(Icons.Rounded.Key, contentDescription = null) },
            title = { Text("Generate new recovery codes?") },
            text = {
                Text(
                    "Creates 10 new single-use 16-digit recovery codes. Your existing recovery codes remain valid until you save and confirm the new set.",
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        modals.showRecoveryConfirmDialog = false
                        viewModel.regenerateRecoveryCodes()
                    },
                ) {
                    Text("Generate Codes")
                }
            },
            dismissButton = {
                TextButton(onClick = { modals.showRecoveryConfirmDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (modals.showWipeDataDialog) {
        WipeAppDataDialog(
            onConfirm = { masterPwd ->
                modals.showWipeDataDialog = false
                viewModel.wipeAllAppData(masterPwd)
            },
            onDismiss = { modals.showWipeDataDialog = false },
        )
    }

    modals.fullscreenZoomDataUrl?.let { dataUrl ->
        FullscreenImageZoomDialog(
            dataUrl = dataUrl,
            onDismiss = { modals.fullscreenZoomDataUrl = null },
        )
    }

    if (modals.showAccountSwitcherDialog) {
        AccountSwitcherDialog(
            accounts = uiState.trustedAccounts,
            activeAccountKey = uiState.activeAccountKey,
            currentEmail = uiState.userEmail,
            onSwitchAccount = { key -> viewModel.switchTrustedAccount(key) },
            onRemoveAccount = { key -> viewModel.removeTrustedAccount(key) },
            onAddAnotherAccount = { viewModel.addAnotherAccount() },
            onDismiss = { modals.showAccountSwitcherDialog = false },
        )
    }

    if (modals.showConflictResolverDialog && uiState.outboxConflicts.isNotEmpty()) {
        OfflineConflictResolverDialog(
            conflicts = uiState.outboxConflicts,
            onResolve = { opId, choice -> viewModel.resolveOfflineConflict(opId, choice) },
            onDismiss = { modals.showConflictResolverDialog = false },
        )
    }

    if (uiState.backupRestoreState.isOpen) {
        EncryptedBackupRestoreDialog(
            state = uiState.backupRestoreState,
            isOnline = isOnlineMode,
            onExportSaveFile = { viewModel.exportEncryptedVaultBackup(useShareSheet = false) },
            onExportShareSheet = { viewModel.exportEncryptedVaultBackup(useShareSheet = true) },
            onPickBackupFile = onPickBackupFile,
            onVerifyPassword = { pwd, mode -> viewModel.verifyBackupPasswordAndPlan(pwd, mode) },
            onSelectMode = { mode -> viewModel.setBackupRestoreMode(mode) },
            onExecuteRestore = { viewModel.executeBackupRestore() },
            onDismiss = { viewModel.closeBackupRestoreDialog() },
        )
    }

    if (uiState.csvImportState.isOpen) {
        CsvImportDialog(
            state = uiState.csvImportState,
            onPickCsvFile = onPickCsvFile,
            onToggleRecord = { id -> viewModel.toggleCsvRecordSelection(id) },
            onSelectAll = { all -> viewModel.selectAllCsvRecords(all) },
            onExecuteImport = { viewModel.executeCsvImport() },
            onDismiss = { viewModel.closeCsvImportDialog() },
        )
    }

    if (uiState.batchLoginState.isOpen) {
        BatchLoginConverterDialog(
            state = uiState.batchLoginState,
            onToggleSelect = { id -> viewModel.toggleBatchLoginCandidate(id) },
            onSelectAll = { all -> viewModel.selectAllBatchLoginCandidates(all) },
            onCustomizeCandidate = { id -> viewModel.openBatchCandidateInInteractiveMapper(id) },
            onConvertSelected = { viewModel.executeBatchLoginConversion() },
            onDismiss = { viewModel.closeBatchLoginConverter() },
        )
    }

    if (uiState.loginConverterState.isOpen) {
        InteractiveLoginConverterDialog(
            state = uiState.loginConverterState,
            onSelectEntry = { idx -> viewModel.setLoginMapperActiveEntry(idx) },
            onAddEntry = { viewModel.addLoginMapperEntry() },
            onRemoveEntry = { idx -> viewModel.removeLoginMapperEntry(idx) },
            onUpdateField = { idx, field, value -> viewModel.updateLoginMapperField(idx, field, value) },
            onAssignBlock = { blockIdx, field -> viewModel.assignLoginMapperBlock(blockIdx, field) },
            onAssignSelection = { text, field -> viewModel.assignLoginMapperSelection(text, field) },
            onReturnBlockToNotes = { blockIdx -> viewModel.returnLoginMapperBlockToNotes(blockIdx) },
            onUndo = { viewModel.undoLoginMapper() },
            onReset = { viewModel.resetLoginMapperToAutoDetected() },
            onTogglePreserveOriginal = { preserve -> viewModel.setLoginMapperPreserveOriginal(preserve) },
            onApply = { viewModel.applyInteractiveLoginConversion() },
            onDismiss = { viewModel.closeInteractiveLoginConverter() },
        )
    }

    // Wave 4 Share Target (#1) & Autofill Save Confirmation (`F1`) dialogs
    uiState.pendingSharePrompt?.let { sharePrompt ->
        IncomingShareTargetDialog(
            state = sharePrompt,
            entries = uiState.entries,
            isOnline = isOnlineMode,
            canEditInCurrentMode = uiState.canEditInCurrentMode,
            onSaveAsNewNote = { title -> viewModel.saveIncomingShareAsNewNote(title) },
            onAppendToNote = { noteId -> viewModel.appendIncomingShareToNote(noteId) },
            onAppendToScratchpad = { viewModel.appendIncomingShareToScratchpad() },
            onDismiss = { viewModel.dismissIncomingShare() },
        )
    }

    uiState.pendingAutofillSavePrompt?.let { savePrompt ->
        AutofillSaveConfirmationDialog(
            state = savePrompt,
            entries = uiState.entries,
            canEditInCurrentMode = uiState.canEditInCurrentMode,
            onSaveAsNewNote = { title -> viewModel.confirmAutofillSaveAsNewNote(title) },
            onUpdateExistingNote = { noteId -> viewModel.confirmAutofillUpdateExistingNote(noteId) },
            onDismiss = { viewModel.dismissAutofillSavePrompt() },
        )
    }
}

/**
 * Responsive master-detail sidebar shown automatically on Tablets / Foldables / Chromebooks
 * (`maxWidth >= 840.dp`). Includes instant filter, Sort menu, Tag chips, and Bulk Actions.
 */
@Composable
private fun TabletNotesSidebar(
    uiState: VaultUiState,
    onSelectEntry: (DriveFileEntry) -> Unit,
    onQueryChange: (String) -> Unit,
    onSelectTag: (String?) -> Unit,
    onChangeSortMode: (NoteSortMode) -> Unit,
    onToggleBulkMode: () -> Unit,
    onToggleBulkSelection: (String) -> Unit,
    onBulkPin: (Boolean) -> Unit,
    onBulkRequestTag: () -> Unit,
    onBulkTrash: () -> Unit,
    onNewNote: () -> Unit,
    onOpenRamSearch: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val extended = LocalENotesExtendedColors.current
    var sortMenuExpanded by remember { mutableStateOf(false) }
    val bulkMode = uiState.bulkMode

    Surface(
        modifier = modifier,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "Notes (${uiState.filteredEntries.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
                Row {
                    Box {
                        IconButton(onClick = { sortMenuExpanded = true }, modifier = Modifier.size(34.dp)) {
                            Icon(Icons.AutoMirrored.Rounded.Sort, contentDescription = "Sort notes", modifier = Modifier.size(18.dp))
                        }
                        DropdownMenu(
                            expanded = sortMenuExpanded,
                            onDismissRequest = { sortMenuExpanded = false },
                        ) {
                            listOf(
                                NoteSortMode.ALPHA_ASC to "Title A–Z",
                                NoteSortMode.ALPHA_DESC to "Title Z–A",
                                NoteSortMode.MODIFIED_NEWEST to "Updated Newest",
                                NoteSortMode.MODIFIED_OLDEST to "Updated Oldest",
                                NoteSortMode.RECENT to "Recent",
                                NoteSortMode.EXPIRY_SOONEST to "Expiry Soonest",
                            ).forEach { (mode, label) ->
                                DropdownMenuItem(
                                    text = { Text(if (uiState.sortMode == mode) "✓ $label" else label) },
                                    onClick = {
                                        sortMenuExpanded = false
                                        onChangeSortMode(mode)
                                    },
                                )
                            }
                        }
                    }
                    if (!uiState.isOffline) {
                        IconButton(onClick = onToggleBulkMode, modifier = Modifier.size(34.dp)) {
                            Icon(
                                Icons.Rounded.Checklist,
                                contentDescription = "Bulk select",
                                modifier = Modifier.size(18.dp),
                                tint = if (bulkMode.enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        IconButton(onClick = onNewNote, modifier = Modifier.size(34.dp)) {
                            Icon(Icons.Rounded.Add, contentDescription = "New note", modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }

            SecureOutlinedTextField(
                value = uiState.searchFilterQuery,
                onValueChange = onQueryChange,
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("Filter notes...") },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                isPassword = false,
                singleLine = true,
            )

            if (uiState.allTags.isNotEmpty()) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    item(key = "__sidebar_all__") {
                        FilterChip(
                            selected = uiState.activeTagFilter == null,
                            onClick = { onSelectTag(null) },
                            label = { Text("All") },
                        )
                    }
                    items(uiState.allTags, key = { "sb_tag_$it" }) { tag ->
                        val active = uiState.activeTagFilter.equals(tag, ignoreCase = true)
                        FilterChip(
                            selected = active,
                            onClick = { onSelectTag(if (active) null else tag) },
                            label = { Text("#$tag") },
                        )
                    }
                }
            }

            if (bulkMode.enabled && !uiState.isOffline) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("${bulkMode.selectedIds.size} selected", style = MaterialTheme.typography.labelMedium)
                        Row {
                            IconButton(onClick = { onBulkPin(true) }, enabled = bulkMode.selectedIds.isNotEmpty(), modifier = Modifier.size(32.dp)) {
                                Icon(Icons.Rounded.PushPin, contentDescription = "Pin", modifier = Modifier.size(16.dp))
                            }
                            IconButton(onClick = onBulkRequestTag, enabled = bulkMode.selectedIds.isNotEmpty(), modifier = Modifier.size(32.dp)) {
                                Icon(Icons.AutoMirrored.Rounded.Label, contentDescription = "Tag", modifier = Modifier.size(16.dp))
                            }
                            IconButton(onClick = onBulkTrash, enabled = bulkMode.selectedIds.isNotEmpty(), modifier = Modifier.size(32.dp)) {
                                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Trash", tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }
            }

            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(uiState.filteredEntries, key = { "sb_${it.id}" }) { entry ->
                    val isOpen = uiState.openNote?.id == entry.id
                    val isPinned = entry.id in uiState.pinnedIds
                    val isSensitive = entry.appProperties["Sensitive"] == "yes"
                    val isBulkChecked = entry.id in bulkMode.selectedIds
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                if (bulkMode.enabled) {
                                    onToggleBulkSelection(entry.id)
                                } else {
                                    onSelectEntry(entry)
                                }
                            },
                        shape = RoundedCornerShape(12.dp),
                        color = when {
                            isBulkChecked -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f)
                            isOpen -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
                            else -> MaterialTheme.colorScheme.surface
                        },
                        border = BorderStroke(
                            1.dp,
                            if (isOpen || isBulkChecked) MaterialTheme.colorScheme.primary.copy(alpha = 0.5f) else MaterialTheme.colorScheme.outlineVariant,
                        ),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (bulkMode.enabled) {
                                Checkbox(
                                    checked = isBulkChecked,
                                    onCheckedChange = { onToggleBulkSelection(entry.id) },
                                    modifier = Modifier.size(24.dp),
                                )
                                Spacer(Modifier.width(6.dp))
                            }
                            if (isPinned) {
                                Icon(
                                    Icons.Rounded.Star,
                                    contentDescription = null,
                                    tint = extended.sensitive,
                                    modifier = Modifier.size(14.dp),
                                )
                                Spacer(Modifier.width(4.dp))
                            }
                            Text(
                                text = if (isSensitive) "🔒 ${entry.name}" else entry.name,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = if (isOpen) FontWeight.SemiBold else FontWeight.Normal,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            }

            OutlinedButton(
                onClick = onOpenRamSearch,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
            ) {
                Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Full-Text RAM Search")
            }
        }
    }
}

// ============================================================================
// Offline Banner & Note Toolbar
// ============================================================================

@Composable
private fun OfflineSyncBanner(
    isOnline: Boolean,
    isSyncing: Boolean,
    lastSyncAt: Long?,
    onConnectSync: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val container = if (isOnline) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        extended.sensitiveContainer
    }
    val content = if (isOnline) {
        MaterialTheme.colorScheme.onPrimaryContainer
    } else {
        extended.onSensitiveContainer
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = container,
        contentColor = content,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = if (isOnline) Icons.Rounded.Sync else Icons.Rounded.CloudOff,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = if (isOnline) {
                    "Back online — tap Connect & Sync"
                } else {
                    "Offline (no internet) · Last synced ${formatTimestamp(lastSyncAt)}"
                },
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.weight(1f),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (isOnline) {
                Spacer(modifier = Modifier.width(8.dp))
                FilledTonalButton(
                    onClick = onConnectSync,
                    enabled = !isSyncing,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    modifier = Modifier.height(34.dp),
                ) {
                    Text(
                        text = if (isSyncing) "Syncing..." else "Connect & Sync",
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NoteToolbarSection(
    uiState: VaultUiState,
    sortedEntries: List<DriveFileEntry>,
    openNote: OpenNoteState?,
    isOnlineMode: Boolean,
    isRichText: Boolean,
    isEditing: Boolean,
    isMedia: Boolean,
    onSelectEntry: (DriveFileEntry) -> Unit,
    onOpenSearch: () -> Unit,
    onRefresh: () -> Unit,
    onNewNote: (sensitive: Boolean) -> Unit,
    onUploadFile: (sensitive: Boolean) -> Unit,
    onExport: () -> Unit,
    onSave: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    var dropdownExpanded by remember { mutableStateOf(false) }

    val hasNote = openNote != null
    val canEditHere = uiState.canEditInCurrentMode
    val canDownload = hasNote &&
        (!uiState.isOffline || openNote!!.cached) &&
        openNote!!.viewMode != NoteViewMode.OFFLINE_NOT_CACHED
    val canSave = canEditHere && isRichText && isEditing
    val canRename = canEditHere && hasNote && (isMedia || isEditing)
    val canDelete = canEditHere && hasNote && (isMedia || isEditing)

    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        tonalElevation = 1.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            // Row 1: ExposedDropdownMenuBox + Search + Refresh
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                ExposedDropdownMenuBox(
                    expanded = dropdownExpanded,
                    onExpandedChange = { dropdownExpanded = it },
                    modifier = Modifier.weight(1f),
                ) {
                    val displayText = if (openNote != null) {
                        val pinPrefix = if (openNote.id in uiState.pinnedIds) "★ " else ""
                        val lockPrefix = if (openNote.isSensitive) "🔒 " else ""
                        "$pinPrefix$lockPrefix${openNote.name}"
                    } else {
                        "Select a note (${sortedEntries.size})"
                    }
                    OutlinedTextField(
                        value = displayText,
                        onValueChange = {},
                        readOnly = true,
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyMedium,
                        trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = dropdownExpanded) },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                            .fillMaxWidth(),
                    )
                    ExposedDropdownMenu(
                        expanded = dropdownExpanded,
                        onDismissRequest = { dropdownExpanded = false },
                        modifier = Modifier.heightIn(max = 360.dp),
                    ) {
                        if (sortedEntries.isEmpty()) {
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        text = "No notes yet",
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                },
                                onClick = { dropdownExpanded = false },
                                enabled = false,
                            )
                        } else {
                            sortedEntries.forEach { entry ->
                                val isPinned = entry.id in uiState.pinnedIds
                                val isSensitive = entry.appProperties["Sensitive"] == "yes"
                                DropdownMenuItem(
                                    text = {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            if (isPinned) {
                                                Text(
                                                    text = "★ ",
                                                    color = extended.sensitive,
                                                    fontWeight = FontWeight.Bold,
                                                )
                                            }
                                            Text(
                                                text = entry.name,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f),
                                                fontWeight = if (openNote?.id == entry.id) {
                                                    FontWeight.Bold
                                                } else {
                                                    FontWeight.Normal
                                                },
                                            )
                                            if (isSensitive) {
                                                Spacer(modifier = Modifier.width(6.dp))
                                                Text(text = "🔒", style = MaterialTheme.typography.labelMedium)
                                            }
                                        }
                                    },
                                    onClick = {
                                        dropdownExpanded = false
                                        onSelectEntry(entry)
                                    },
                                )
                            }
                        }
                    }
                }

                FilledTonalIconButton(onClick = onOpenSearch) {
                    Icon(Icons.Rounded.Search, contentDescription = "Search notes")
                }

                FilledTonalIconButton(
                    onClick = onRefresh,
                    enabled = hasNote,
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Refresh note")
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            // Row 2: Horizontal Scrollable Note Actions
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                ToolbarActionChip(
                    label = "New",
                    icon = Icons.Rounded.Add,
                    enabled = canEditHere,
                    onClick = { onNewNote(false) },
                )
                ToolbarActionChip(
                    label = "Upload",
                    icon = Icons.Rounded.UploadFile,
                    enabled = isOnlineMode,
                    onClick = { onUploadFile(false) },
                )
                ToolbarActionChip(
                    label = "🔒 New",
                    icon = Icons.Rounded.Lock,
                    enabled = canEditHere,
                    accentContainer = extended.sensitiveContainer,
                    accentContent = extended.onSensitiveContainer,
                    onClick = { onNewNote(true) },
                )
                ToolbarActionChip(
                    label = "🔒 Upload",
                    icon = Icons.Rounded.UploadFile,
                    enabled = isOnlineMode,
                    accentContainer = extended.sensitiveContainer,
                    accentContent = extended.onSensitiveContainer,
                    onClick = { onUploadFile(true) },
                )
                ToolbarActionChip(
                    label = "Export",
                    icon = Icons.Rounded.Download,
                    enabled = canDownload,
                    onClick = onExport,
                )
                ToolbarActionChip(
                    label = if (openNote?.isDirty == true) "Save •" else "Save",
                    icon = Icons.Rounded.Save,
                    enabled = canSave,
                    accentContainer = if (openNote?.isDirty == true) MaterialTheme.colorScheme.primary else null,
                    accentContent = if (openNote?.isDirty == true) MaterialTheme.colorScheme.onPrimary else null,
                    onClick = onSave,
                )
                ToolbarActionChip(
                    label = "Rename",
                    icon = Icons.Rounded.DriveFileRenameOutline,
                    enabled = canRename,
                    onClick = onRename,
                )
                ToolbarActionChip(
                    label = "Delete",
                    icon = Icons.Rounded.Delete,
                    enabled = canDelete,
                    accentContainer = if (canDelete) MaterialTheme.colorScheme.errorContainer else null,
                    accentContent = if (canDelete) MaterialTheme.colorScheme.onErrorContainer else null,
                    onClick = onDelete,
                )
            }
        }
    }
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
}

@Composable
private fun ToolbarActionChip(
    label: String,
    icon: ImageVector,
    enabled: Boolean,
    accentContainer: Color? = null,
    accentContent: Color? = null,
    onClick: () -> Unit,
) {
    val bg = when {
        !enabled -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
        accentContainer != null -> accentContainer
        else -> MaterialTheme.colorScheme.surface
    }
    val fg = when {
        !enabled -> MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f)
        accentContent != null -> accentContent
        else -> MaterialTheme.colorScheme.onSurface
    }
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        color = bg,
        contentColor = fg,
        border = BorderStroke(
            width = 1.dp,
            color = if (enabled) MaterialTheme.colorScheme.outlineVariant else Color.Transparent,
        ),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(16.dp),
            )
            Spacer(modifier = Modifier.width(5.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
            )
        }
    }
}

// ============================================================================
// Clean Read-Only Bar & Collapsible In-Note Find Bar
// ============================================================================

@Composable
private fun ReadOnlyActionBar(
    openNote: OpenNoteState,
    isOffline: Boolean,
    canEdit: Boolean,
    onToggleEdit: () -> Unit,
    onToggleFind: () -> Unit,
    onToggleQuickCopy: () -> Unit,
    onOpenToc: () -> Unit,
    onOpenIdViewer: () -> Unit,
    onOpenWifiQr: () -> Unit,
    onOpenRotatePassword: () -> Unit,
    onConvertToLogin: () -> Unit,
    onOpenInfo: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    Surface(
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 0.dp,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // Mode pill
            val modeLabel = when {
                !canEdit -> "🔒 Read-Only (Offline)"
                openNote.editMode && isOffline -> if (openNote.isDirty) "✏️ Offline Edit • · Done" else "✏️ Offline Edit · Done"
                openNote.editMode -> if (openNote.isDirty) "✏️ Editing • · Done" else "✏️ Editing · Done"
                isOffline -> "🔒 Offline · Edit"
                else -> "🔒 Read-Only · Edit"
            }
            val modeBg = when {
                !canEdit -> extended.sensitiveContainer
                openNote.editMode -> MaterialTheme.colorScheme.primaryContainer
                isOffline -> extended.sensitiveContainer
                else -> MaterialTheme.colorScheme.secondaryContainer
            }
            val modeFg = when {
                !canEdit -> extended.onSensitiveContainer
                openNote.editMode -> MaterialTheme.colorScheme.onPrimaryContainer
                isOffline -> extended.onSensitiveContainer
                else -> MaterialTheme.colorScheme.onSecondaryContainer
            }
            Surface(
                onClick = onToggleEdit,
                enabled = canEdit,
                shape = RoundedCornerShape(14.dp),
                color = modeBg,
                contentColor = modeFg,
            ) {
                Text(
                    text = modeLabel,
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                )
            }

            // Find button
            FilterChip(
                selected = openNote.findOpen,
                onClick = onToggleFind,
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                },
                label = { Text("Find") },
            )

            // Quick-Copy Mode (Read-Only mode only)
            if (!openNote.editMode) {
                FilterChip(
                    selected = openNote.quickCopyMode,
                    onClick = onToggleQuickCopy,
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.ContentCopy,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = { Text("Quick-Copy") },
                )
            }

            // Jump-to-Section TOC (#25)
            if (openNote.headings.isNotEmpty()) {
                AssistChip(
                    onClick = onOpenToc,
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ListAlt,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = { Text("TOC (${openNote.headings.size})") },
                )
            }

            // Paired Front/Back ID Card Flip Viewer (#31)
            if (openNote.pairedIdImages.size >= 2) {
                AssistChip(
                    onClick = onOpenIdViewer,
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.Badge,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = { Text("ID Flip") },
                )
            }

            // Wi-Fi QR chip (#3)
            if (openNote.wifiBlock != null) {
                AssistChip(
                    onClick = onOpenWifiQr,
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.Wifi,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = { Text("Wi-Fi QR") },
                )
            }

            // One-Tap Rotate Password (#30)
            if (!isOffline && openNote.rotatablePasswords.isNotEmpty()) {
                AssistChip(
                    onClick = onOpenRotatePassword,
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.Password,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = { Text("Rotate PW") },
                )
            }

            // Smart Interactive Login Converter (#35 / v17)
            if (canEdit) {
                AssistChip(
                    onClick = onConvertToLogin,
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.Key,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = { Text("Convert to Login") },
                )
            }

            // Info & Actions
            AssistChip(
                onClick = onOpenInfo,
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Rounded.Info,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                },
                label = { Text("Info & Actions") },
            )
        }
    }
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
}

@Composable
private fun InNoteFindBar(
    query: String,
    matchCount: Int,
    activeIndex: Int,
    onQueryChange: (String) -> Unit,
    onPrev: () -> Unit,
    onNext: () -> Unit,
    onClose: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            SecureOutlinedTextField(
                value = query,
                onValueChange = onQueryChange,
                modifier = Modifier.weight(1f),
                placeholder = { Text("Find in note...") },
                isPassword = false,
                singleLine = true,
                imeAction = ImeAction.Search,
                keyboardActions = KeyboardActions(onSearch = { onNext() }),
            )
            if (query.isNotEmpty()) {
                Text(
                    text = if (matchCount == 0) "0 / 0" else "${activeIndex + 1} / $matchCount",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (matchCount == 0) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
            }
            IconButton(
                onClick = onPrev,
                enabled = matchCount > 0,
                modifier = Modifier.size(36.dp),
            ) {
                Icon(Icons.Rounded.KeyboardArrowUp, contentDescription = "Previous match")
            }
            IconButton(
                onClick = onNext,
                enabled = matchCount > 0,
                modifier = Modifier.size(36.dp),
            ) {
                Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = "Next match")
            }
            IconButton(
                onClick = onClose,
                modifier = Modifier.size(36.dp),
            ) {
                Icon(Icons.Rounded.Close, contentDescription = "Close find bar")
            }
        }
    }
}

// ============================================================================
// One-Tap Quick-Copy Mode (#2) + 2-Step Mobile Login Relay (#24) + #123 Grid (#29)
// ============================================================================

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun QuickCopyLinesView(
    openNote: OpenNoteState,
    shoulderSurfingMode: Boolean,
    onCopyValue: (value: String, label: String) -> Unit,
    onCopyFullLine: (fullText: String) -> Unit,
    onCopyRelayStep: (Int) -> Unit,
    onOpenCharGrid: (label: String, secret: String) -> Unit,
    onOpenExternalUri: (String) -> Unit,
    onOpenWifiQr: () -> Unit,
) {
    val fields = openNote.quickCopyFields
    val fallbackLines = remember(openNote.blocks, openNote.quickCopyLines) {
        if (openNote.quickCopyLines.isNotEmpty()) openNote.quickCopyLines
        else HtmlCodec.extractQuickCopyLines(openNote.blocks)
    }
    val extended = LocalENotesExtendedColors.current

    // Volatile per-session peek set for Shoulder-Surfing Mode (never rememberSaveable)
    var peekedKeys by remember(openNote.id, shoulderSurfingMode) { mutableStateOf<Set<String>>(emptySet()) }

    // Live 1s clock for in-note TOTP cards
    val hasTotp = remember(fields, openNote.loginRelay) {
        fields.any { it.totpSpec != null } || openNote.loginRelay.steps.any { it.totpSpec != null }
    }
    var nowMs by remember(openNote.id) { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(hasTotp, openNote.id) {
        if (!hasTotp) return@LaunchedEffect
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(1_000L)
        }
    }

    if (fields.isEmpty() && fallbackLines.isEmpty()) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "No copyable fields found in this note.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item(key = "qc_hint") {
            Text(
                text = if (shoulderSurfingMode) {
                    "Shoulder-Surfing Mode ON: sensitive values are hidden. Tap Copy directly or tap the eye to peek."
                } else {
                    "Tap any card to copy (clipboard auto-clears in 30s). Press C or 1–9 on a hardware keyboard."
                },
                style = MaterialTheme.typography.labelMedium,
                color = if (shoulderSurfingMode) extended.sensitive else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 2.dp),
            )
        }

        // 2-Step Mobile Login Relay Banner (#24)
        if (openNote.loginRelay.steps.size >= 2) {
            item(key = "qc_login_relay") {
                val steps = openNote.loginRelay.steps
                val activeIdx = openNote.activeRelayStepIndex.coerceIn(0, steps.lastIndex)
                val activeStep = steps[activeIdx]
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "Mobile Login Relay",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = "Step ${activeIdx + 1} of ${steps.size}",
                                style = MaterialTheme.typography.labelMedium,
                            )
                        }
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            steps.forEachIndexed { idx, step ->
                                val stepLabel = when (step.role) {
                                    RelayRole.USERNAME -> "${idx + 1}. Username"
                                    RelayRole.PASSWORD -> "${idx + 1}. Password"
                                    RelayRole.TOTP -> "${idx + 1}. 2FA Code"
                                }
                                FilterChip(
                                    selected = idx == activeIdx,
                                    onClick = { onCopyRelayStep(idx) },
                                    label = { Text(stepLabel) },
                                )
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Button(
                                onClick = { onCopyRelayStep(activeIdx) },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                val cta = when (activeStep.role) {
                                    RelayRole.USERNAME -> "Copy Username"
                                    RelayRole.PASSWORD -> "Copy Password"
                                    RelayRole.TOTP -> "Copy Live 2FA"
                                }
                                Text(cta)
                            }
                            if (openNote.loginCombo != null) {
                                OutlinedButton(
                                    onClick = {
                                        onCopyValue(openNote.loginCombo.password, "Copied password")
                                        onOpenExternalUri(openNote.loginCombo.url)
                                    },
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Open")
                                }
                            }
                        }
                    }
                }
            }
        }

        // Wi-Fi QR quick card (#3)
        if (openNote.wifiBlock != null) {
            item(key = "qc_wifi_banner") {
                Surface(
                    onClick = onOpenWifiQr,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.Wifi, contentDescription = null)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Wi-Fi: ${openNote.wifiBlock.ssid}",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "Tap to show scannable offline Wi-Fi QR code (${openNote.wifiBlock.security})",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }

        if (fields.isNotEmpty()) {
            itemsIndexed(fields, key = { idx, f -> "qcf_${idx}_${f.lineIndex}_${f.label}" }) { idx, field ->
                val isSensitiveField = isQuickCopyFieldSensitive(field)
                val fieldKey = "qcf_$idx"
                val isPeeked = fieldKey in peekedKeys
                val shouldMaskValue = field.isMasked || (shoulderSurfingMode && isSensitiveField && !isPeeked)
                val showCharGridButton = isCharGridEligible(field)
                val slotBadge = if (idx < 9) "${idx + 1}" else null

                val totpSpec = field.totpSpec
                val liveTotpCode = if (totpSpec != null) {
                    runCatching { SmartNoteParser.computeTotpCode(totpSpec, nowMs) }.getOrNull()
                } else null
                val liveTotpRemaining = if (totpSpec != null) {
                    SmartNoteParser.remainingTotpSeconds(totpSpec.period, nowMs)
                } else 0
                val copyPayload = liveTotpCode ?: field.value
                val formattedDisplay = when {
                    totpSpec != null && liveTotpCode != null -> {
                        if (shoulderSurfingMode && !isPeeked) {
                            "••• ••• (${liveTotpRemaining}s)"
                        } else {
                            val grouped = if (liveTotpCode.length == 6) {
                                "${liveTotpCode.substring(0, 3)} ${liveTotpCode.substring(3)}"
                            } else liveTotpCode
                            "$grouped  (${liveTotpRemaining}s)"
                        }
                    }
                    shouldMaskValue -> "••••••••"
                    else -> field.displayValue.ifBlank { field.value }
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    tonalElevation = 1.dp,
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onCopyValue(copyPayload, "Copied ${field.label}") }
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    if (slotBadge != null) {
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = MaterialTheme.colorScheme.surfaceVariant,
                                        ) {
                                            Text(
                                                text = slotBadge,
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FontFamily.Monospace,
                                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                            )
                                        }
                                    }
                                    Text(
                                        text = field.label.ifBlank { field.fieldType.name.replace('_', ' ') },
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    if (field.card != null) {
                                        Text(
                                            text = if (field.card.luhnValid) "✓ ${field.card.brand}" else "⚠ Checksum",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (field.card.luhnValid) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                                Spacer(modifier = Modifier.height(3.dp))
                                Text(
                                    text = formattedDisplay,
                                    style = MaterialTheme.typography.bodyLarge.copy(
                                        fontFamily = if (shouldMaskValue || totpSpec != null || isSensitiveField) {
                                            FontFamily.Monospace
                                        } else {
                                            FontFamily.SansSerif
                                        },
                                    ),
                                    color = if (shouldMaskValue) extended.hintAccent else MaterialTheme.colorScheme.onSurface,
                                )
                            }

                            if (isSensitiveField) {
                                IconButton(
                                    onClick = {
                                        peekedKeys = if (isPeeked) peekedKeys - fieldKey else peekedKeys + fieldKey
                                    },
                                    modifier = Modifier.size(34.dp),
                                ) {
                                    Icon(
                                        imageVector = if (isPeeked) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                        contentDescription = if (isPeeked) "Hide value" else "Peek value",
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }

                            if (showCharGridButton && copyPayload.isNotEmpty()) {
                                IconButton(
                                    onClick = { onOpenCharGrid(field.label.ifBlank { "Secret" }, copyPayload) },
                                    modifier = Modifier.size(34.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.GridOn,
                                        contentDescription = "Character-Position Grid #123",
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }

                            FilledTonalButton(
                                onClick = { onCopyValue(copyPayload, "Copied ${field.label}") },
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(15.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Copy")
                            }
                        }

                        // Contextual safe line actions (Open URL / Mail / Call / UPI / Maps)
                        val externalActions = field.actions.filter { it.type != LineActionType.TOTP && it.href.isNotBlank() }
                        if (externalActions.isNotEmpty()) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                externalActions.forEach { action ->
                                    val icon = when (action.type) {
                                        LineActionType.OPEN -> Icons.AutoMirrored.Rounded.OpenInNew
                                        LineActionType.MAIL -> Icons.Rounded.Email
                                        LineActionType.CALL -> Icons.Rounded.Call
                                        LineActionType.UPI -> Icons.Rounded.Link
                                        LineActionType.MAPS -> Icons.Rounded.Place
                                        LineActionType.TOTP -> Icons.Rounded.Key
                                    }
                                    AssistChip(
                                        onClick = { onOpenExternalUri(action.href) },
                                        leadingIcon = { Icon(icon, contentDescription = null, modifier = Modifier.size(15.dp)) },
                                        label = { Text(action.label.ifBlank { action.type.name }) },
                                    )
                                }
                            }
                        }
                    }
                }
            }
        } else {
            itemsIndexed(fallbackLines, key = { idx, _ -> "qc_fallback_$idx" }) { _, line ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    tonalElevation = 1.dp,
                ) {
                    when (line) {
                        is QuickCopyLine.KeyValue -> {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onCopyValue(line.value, "Copied ${line.label}") }
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = line.label,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Spacer(modifier = Modifier.height(3.dp))
                                    Text(
                                        text = if (line.valueMasked || shoulderSurfingMode) "••••••••" else line.valueDisplay,
                                        style = MaterialTheme.typography.bodyLarge.copy(
                                            fontFamily = if (line.valueMasked) FontFamily.Monospace else FontFamily.SansSerif,
                                        ),
                                        color = if (line.valueMasked) extended.hintAccent else MaterialTheme.colorScheme.onSurface,
                                    )
                                }
                                FilledTonalButton(
                                    onClick = { onCopyValue(line.value, "Copied ${line.label}") },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                ) {
                                    Text("Copy")
                                }
                                TextButton(
                                    onClick = { onCopyFullLine(line.fullText) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                ) {
                                    Text("Line", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }

                        is QuickCopyLine.Plain -> {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onCopyFullLine(line.fullText) }
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = if (line.hasSecret && shoulderSurfingMode) "••••••••" else line.displayText,
                                    style = MaterialTheme.typography.bodyLarge.copy(
                                        fontFamily = if (line.hasSecret) FontFamily.Monospace else FontFamily.SansSerif,
                                    ),
                                    modifier = Modifier.weight(1f),
                                )
                                FilledTonalButton(
                                    onClick = { onCopyFullLine(line.fullText) },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                ) {
                                    Text("Copy")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun isQuickCopyFieldSensitive(field: QuickCopyField): Boolean = when (field.fieldType) {
    SmartFieldType.PASSWORD,
    SmartFieldType.CVV,
    SmartFieldType.CARD_NUMBER,
    SmartFieldType.API_KEY,
    SmartFieldType.TOTP,
    SmartFieldType.MASKED_SECRET,
    SmartFieldType.IBAN_ACCOUNT,
    -> true
    else -> field.isMasked
}

private fun isCharGridEligible(field: QuickCopyField): Boolean = when (field.fieldType) {
    SmartFieldType.PASSWORD,
    SmartFieldType.CVV,
    SmartFieldType.CARD_NUMBER,
    SmartFieldType.API_KEY,
    SmartFieldType.MASKED_SECRET,
    SmartFieldType.IBAN_ACCOUNT,
    -> true
    else -> field.isMasked
}

// ============================================================================
// Pure Native Compose Rich-Text Read-Only Viewer (ZERO WebView)
// ============================================================================

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NativeRichTextReadOnlyView(
    openNote: OpenNoteState,
    fontScale: NoteFontScale,
    shoulderSurfingMode: Boolean,
    isPrivacyCurtainActive: Boolean,
    backlinksState: BacklinksState,
    tocJumpEvent: Pair<Int, NoteHeading>?,
    onRevealSecret: (String) -> Unit,
    onCopySecret: (String) -> Unit,
    onOpenCharGrid: (label: String, secret: String) -> Unit,
    onJumpWikiLink: (String) -> Unit,
    onClickInlineTag: (String) -> Unit,
    onOpenExternalUri: (String) -> Unit,
    onLoadBacklinks: () -> Unit,
    onOpenBacklinkEntry: (String) -> Unit,
    onOpenEmbeddedPdf: (EmbeddedPdfItem) -> Unit,
    onOpenIdCardViewer: () -> Unit,
    onZoomImage: (String) -> Unit,
) {
    val listState = rememberLazyListState()

    // Scroll to active Find match block whenever match index updates
    LaunchedEffect(openNote.activeFindIndex, openNote.findMatches) {
        val activeMatch = openNote.findMatches.getOrNull(openNote.activeFindIndex) ?: return@LaunchedEffect
        val idx = activeMatch.blockIndex.coerceIn(0, (openNote.blocks.size - 1).coerceAtLeast(0))
        if (openNote.blocks.isNotEmpty()) {
            listState.animateScrollToItem(idx)
        }
    }

    // Jump-to-Section TOC scroll (#25)
    LaunchedEffect(tocJumpEvent) {
        val heading = tocJumpEvent?.second ?: return@LaunchedEffect
        if (openNote.blocks.isEmpty()) return@LaunchedEffect
        val matchedIdx = openNote.blocks.indexOfFirst { block ->
            val plain = when (block) {
                is NoteBlock.ParagraphBlock -> block.segments.joinToString("") { it.text }.trim()
                is NoteBlock.BulletBlock -> block.segments.joinToString("") { it.text }.trim()
                is NoteBlock.ChecklistBlock -> block.segments.joinToString("") { it.text }.trim()
                else -> ""
            }
            plain.equals(heading.label, ignoreCase = true) ||
                plain.contains(heading.label, ignoreCase = true)
        }
        val target = if (matchedIdx >= 0) matchedIdx else heading.lineIndex.coerceIn(0, openNote.blocks.lastIndex)
        listState.animateScrollToItem(target)
    }

    // Live 1s clock if the note contains any TOTP token
    val hasAnyTotp = remember(openNote.blocks) {
        openNote.blocks.any { blk ->
            val text = when (blk) {
                is NoteBlock.ParagraphBlock -> blk.segments.joinToString("") { it.text }
                is NoteBlock.BulletBlock -> blk.segments.joinToString("") { it.text }
                is NoteBlock.ChecklistBlock -> blk.segments.joinToString("") { it.text }
                else -> ""
            }
            text.contains("otpauth://", ignoreCase = true) ||
                text.contains("totp", ignoreCase = true) ||
                text.contains("2fa", ignoreCase = true)
        }
    }
    var nowMs by remember(openNote.id) { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(hasAnyTotp, openNote.id) {
        if (!hasAnyTotp) return@LaunchedEffect
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(1_000L)
        }
    }

    val indexedMatchesByBlock = remember(openNote.findMatches) {
        openNote.findMatches
            .withIndex()
            .groupBy { it.value.blockId }
    }

    if (openNote.blocks.isEmpty()) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "This note is empty. Tap \"Read-Only · Edit\" above to start writing.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    SelectionContainer(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.surface),
            contentPadding = PaddingValues(horizontal = 18.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // Quick Attachments Strip (Embedded PDFs & Paired Front/Back ID Card viewer)
            if (openNote.embeddedPdfs.isNotEmpty() || openNote.pairedIdImages.size >= 2) {
                item(key = "ro_smart_attachments") {
                    FlowRow(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        if (openNote.pairedIdImages.size >= 2) {
                            AssistChip(
                                onClick = onOpenIdCardViewer,
                                leadingIcon = {
                                    Icon(Icons.Rounded.Badge, contentDescription = null, modifier = Modifier.size(16.dp))
                                },
                                label = { Text("View Front / Back ID (${openNote.pairedIdImages.size})") },
                            )
                        }
                        openNote.embeddedPdfs.forEach { pdf ->
                            AssistChip(
                                onClick = { onOpenEmbeddedPdf(pdf) },
                                leadingIcon = {
                                    Icon(Icons.Rounded.PictureAsPdf, contentDescription = null, modifier = Modifier.size(16.dp))
                                },
                                label = { Text(pdf.label.ifBlank { "PDF Attachment" }) },
                            )
                        }
                    }
                }
            }

            items(openNote.blocks, key = { it.id }) { block ->
                val blockMatches = indexedMatchesByBlock[block.id].orEmpty()
                ReadOnlyBlockItem(
                    block = block,
                    fontScale = fontScale,
                    nowMs = nowMs,
                    shoulderSurfingMode = shoulderSurfingMode,
                    isPrivacyCurtainActive = isPrivacyCurtainActive,
                    blockMatches = blockMatches,
                    activeFindIndex = openNote.activeFindIndex,
                    revealedSecretKeys = openNote.revealedSecretKeys,
                    onRevealSecret = onRevealSecret,
                    onCopySecret = onCopySecret,
                    onOpenCharGrid = onOpenCharGrid,
                    onJumpWikiLink = onJumpWikiLink,
                    onClickInlineTag = onClickInlineTag,
                    onOpenExternalUri = onOpenExternalUri,
                    onZoomImage = onZoomImage,
                )
            }

            // Incoming Backlinks footer (#18)
            item(key = "ro_backlinks_footer") {
                Spacer(modifier = Modifier.height(10.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(8.dp))
                val isForThisNote = backlinksState.noteId == openNote.id
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = if (isForThisNote) {
                                "Backlinks (${backlinksState.items.size})"
                            } else {
                                "Backlinks"
                            },
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (!isForThisNote && !backlinksState.isLoading) {
                            TextButton(onClick = onLoadBacklinks) {
                                Text("Scan backlinks")
                            }
                        } else if (backlinksState.isLoading) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        }
                    }
                    if (isForThisNote && backlinksState.items.isNotEmpty()) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            backlinksState.items.forEach { ref ->
                                AssistChip(
                                    onClick = { onOpenBacklinkEntry(ref.id) },
                                    leadingIcon = {
                                        Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(15.dp))
                                    },
                                    label = { Text(ref.name) },
                                )
                            }
                        }
                    } else if (isForThisNote && !backlinksState.isLoading) {
                        Text(
                            text = "No other notes link to [[${openNote.name}]].",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReadOnlyBlockItem(
    block: NoteBlock,
    fontScale: NoteFontScale,
    nowMs: Long,
    shoulderSurfingMode: Boolean,
    isPrivacyCurtainActive: Boolean,
    blockMatches: List<IndexedValue<FindMatch>>,
    activeFindIndex: Int,
    revealedSecretKeys: Set<String>,
    onRevealSecret: (String) -> Unit,
    onCopySecret: (String) -> Unit,
    onOpenCharGrid: (label: String, secret: String) -> Unit,
    onJumpWikiLink: (String) -> Unit,
    onClickInlineTag: (String) -> Unit,
    onOpenExternalUri: (String) -> Unit,
    onZoomImage: (String) -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val monoBg = MaterialTheme.colorScheme.surfaceVariant
    val findHighlightBg = MaterialTheme.colorScheme.secondaryContainer
    val activeFindHighlightBg = extended.sensitiveContainer
    val activeFindHighlightFg = extended.onSensitiveContainer

    when (block) {
        is NoteBlock.ParagraphBlock -> {
            if (block.isDivider) {
                HorizontalDivider(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 8.dp),
                    color = MaterialTheme.colorScheme.outlineVariant,
                )
                return
            }
            val isHeading = block.headingLevel in 1..6
            val textStyle = MaterialTheme.typography.bodyLarge.copy(
                fontSize = if (isHeading) fontScale.headingSp(block.headingLevel) else fontScale.bodySp,
                lineHeight = if (isHeading) (fontScale.headingSp(block.headingLevel).value * 1.32f).sp else fontScale.lineHeightSp,
                fontWeight = if (isHeading) FontWeight.Bold else FontWeight.Normal,
                color = MaterialTheme.colorScheme.onSurface,
            )
            if (block.segments.isEmpty()) {
                Spacer(modifier = Modifier.height(10.dp))
            } else {
                RichSegmentsReadOnlyContent(
                    blockId = block.id,
                    segments = block.segments,
                    textStyle = textStyle,
                    monoBg = monoBg,
                    nowMs = nowMs,
                    shoulderSurfingMode = shoulderSurfingMode,
                    isPrivacyCurtainActive = isPrivacyCurtainActive,
                    blockMatches = blockMatches,
                    activeFindIndex = activeFindIndex,
                    findHighlightBg = findHighlightBg,
                    activeFindHighlightBg = activeFindHighlightBg,
                    activeFindHighlightFg = activeFindHighlightFg,
                    revealedSecretKeys = revealedSecretKeys,
                    onRevealSecret = onRevealSecret,
                    onCopySecret = onCopySecret,
                    onOpenCharGrid = onOpenCharGrid,
                    onJumpWikiLink = onJumpWikiLink,
                    onClickInlineTag = onClickInlineTag,
                    onOpenExternalUri = onOpenExternalUri,
                )
            }
        }

        is NoteBlock.BulletBlock -> {
            val textStyle = MaterialTheme.typography.bodyLarge.copy(
                fontSize = fontScale.bodySp,
                lineHeight = fontScale.lineHeightSp,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 6.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Text(
                    text = "•",
                    style = textStyle.copy(fontWeight = FontWeight.Bold),
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(end = 10.dp),
                )
                Box(modifier = Modifier.weight(1f)) {
                    RichSegmentsReadOnlyContent(
                        blockId = block.id,
                        segments = block.segments,
                        textStyle = textStyle,
                        monoBg = monoBg,
                        nowMs = nowMs,
                        shoulderSurfingMode = shoulderSurfingMode,
                        isPrivacyCurtainActive = isPrivacyCurtainActive,
                        blockMatches = blockMatches,
                        activeFindIndex = activeFindIndex,
                        findHighlightBg = findHighlightBg,
                        activeFindHighlightBg = activeFindHighlightBg,
                        activeFindHighlightFg = activeFindHighlightFg,
                        revealedSecretKeys = revealedSecretKeys,
                        onRevealSecret = onRevealSecret,
                        onCopySecret = onCopySecret,
                        onOpenCharGrid = onOpenCharGrid,
                        onJumpWikiLink = onJumpWikiLink,
                        onClickInlineTag = onClickInlineTag,
                        onOpenExternalUri = onOpenExternalUri,
                    )
                }
            }
        }

        is NoteBlock.ChecklistBlock -> {
            val textStyle = MaterialTheme.typography.bodyLarge.copy(
                fontSize = fontScale.bodySp,
                lineHeight = fontScale.lineHeightSp,
                color = if (block.checked) {
                    MaterialTheme.colorScheme.onSurfaceVariant
                } else {
                    MaterialTheme.colorScheme.onSurface
                },
                textDecoration = if (block.checked) TextDecoration.LineThrough else null,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(
                    checked = block.checked,
                    onCheckedChange = null,
                    enabled = false,
                )
                Spacer(modifier = Modifier.width(6.dp))
                Box(modifier = Modifier.weight(1f)) {
                    RichSegmentsReadOnlyContent(
                        blockId = block.id,
                        segments = block.segments,
                        textStyle = textStyle,
                        monoBg = monoBg,
                        nowMs = nowMs,
                        shoulderSurfingMode = shoulderSurfingMode,
                        isPrivacyCurtainActive = isPrivacyCurtainActive,
                        blockMatches = blockMatches,
                        activeFindIndex = activeFindIndex,
                        findHighlightBg = findHighlightBg,
                        activeFindHighlightBg = activeFindHighlightBg,
                        activeFindHighlightFg = activeFindHighlightFg,
                        revealedSecretKeys = revealedSecretKeys,
                        onRevealSecret = onRevealSecret,
                        onCopySecret = onCopySecret,
                        onOpenCharGrid = onOpenCharGrid,
                        onJumpWikiLink = onJumpWikiLink,
                        onClickInlineTag = onClickInlineTag,
                        onOpenExternalUri = onOpenExternalUri,
                    )
                }
            }
        }

        is NoteBlock.ImageEmbedBlock -> {
            InlineImageCard(
                dataUrl = block.dataUrl,
                alt = block.alt,
                showDelete = false,
                onDelete = {},
                onTapZoom = { onZoomImage(block.dataUrl) },
            )
        }

        is NoteBlock.AudioEmbedBlock -> {
            NativeAudioPlayerCard(
                dataUrl = block.dataUrl,
                title = "Embedded Audio",
                isPrivacyCurtainActive = isPrivacyCurtainActive,
                showDelete = false,
                onDelete = {},
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RichSegmentsReadOnlyContent(
    blockId: String,
    segments: List<StyledSegment>,
    textStyle: androidx.compose.ui.text.TextStyle,
    monoBg: Color,
    nowMs: Long,
    shoulderSurfingMode: Boolean,
    isPrivacyCurtainActive: Boolean,
    blockMatches: List<IndexedValue<FindMatch>>,
    activeFindIndex: Int,
    findHighlightBg: Color,
    activeFindHighlightBg: Color,
    activeFindHighlightFg: Color,
    revealedSecretKeys: Set<String>,
    onRevealSecret: (String) -> Unit,
    onCopySecret: (String) -> Unit,
    onOpenCharGrid: (label: String, secret: String) -> Unit,
    onJumpWikiLink: (String) -> Unit,
    onClickInlineTag: (String) -> Unit,
    onOpenExternalUri: (String) -> Unit,
) {
    val linkColor = MaterialTheme.colorScheme.primary

    // Check if any segment needs interactive smart chips (masked secrets, TOTP, [[wiki]], #tags, URL/MAILTO/UPI)
    val tokenizedSegments = remember(segments) {
        segments.map { seg ->
            if (seg.isMasked) {
                seg to emptyList()
            } else {
                seg to SmartNoteParser.tokenizeReadOnlyText(
                    text = seg.text,
                    includeMaskedSecrets = true,
                    includeInlineTags = true,
                )
            }
        }
    }
    val hasInteractiveTokens = remember(tokenizedSegments) {
        tokenizedSegments.any { (seg, tokens) ->
            seg.isMasked || tokens.any { it.type != ReadOnlyTokenType.TEXT }
        }
    }

    if (!hasInteractiveTokens) {
        val annotated = remember(
            segments,
            blockMatches,
            activeFindIndex,
            monoBg,
            linkColor,
            findHighlightBg,
            activeFindHighlightBg,
            activeFindHighlightFg,
        ) {
            buildAnnotatedString {
                for (seg in segments) {
                    withStyle(segmentToSpanStyle(seg, monoBg, linkColor)) {
                        append(seg.text)
                    }
                }
                val totalLen = length
                for ((globalIdx, match) in blockMatches) {
                    val start = match.blockCharStart.coerceIn(0, totalLen)
                    val end = match.blockCharEnd.coerceIn(start, totalLen)
                    if (end > start) {
                        val isActive = globalIdx == activeFindIndex
                        addStyle(
                            style = SpanStyle(
                                background = if (isActive) activeFindHighlightBg else findHighlightBg,
                                color = if (isActive) activeFindHighlightFg else Color.Unspecified,
                                fontWeight = if (isActive) FontWeight.Bold else null,
                            ),
                            start = start,
                            end = end,
                        )
                    }
                }
            }
        }
        Text(text = annotated, style = textStyle)
        return
    }

    // Mixed rich text + interactive chips (Masked Secrets + #123, Live 2FA TOTP, [[Wiki Links]], #tags, Safe Links)
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        var charCursor = 0
        var runStart = 0
        val normalRun = mutableListOf<StyledSegment>()

        @Composable
        fun flushNormalRun(startOffsetInBlock: Int) {
            if (normalRun.isEmpty()) return
            val runSnapshot = normalRun.toList()
            normalRun.clear()
            val runText = buildAnnotatedString {
                for (seg in runSnapshot) {
                    withStyle(segmentToSpanStyle(seg, monoBg, linkColor)) {
                        append(seg.text)
                    }
                }
                val runLen = length
                val runEnd = startOffsetInBlock + runLen
                for ((globalIdx, match) in blockMatches) {
                    val ovStart = maxOf(match.blockCharStart, startOffsetInBlock) - startOffsetInBlock
                    val ovEnd = minOf(match.blockCharEnd, runEnd) - startOffsetInBlock
                    if (ovEnd > ovStart) {
                        val isActive = globalIdx == activeFindIndex
                        addStyle(
                            style = SpanStyle(
                                background = if (isActive) activeFindHighlightBg else findHighlightBg,
                                color = if (isActive) activeFindHighlightFg else Color.Unspecified,
                                fontWeight = if (isActive) FontWeight.Bold else null,
                            ),
                            start = ovStart.coerceIn(0, runLen),
                            end = ovEnd.coerceIn(0, runLen),
                        )
                    }
                }
            }
            if (runText.isNotEmpty()) {
                Text(
                    text = runText,
                    style = textStyle,
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
            }
        }

        tokenizedSegments.forEachIndexed { segIndex, (seg, tokens) ->
            if (seg.isMasked) {
                flushNormalRun(runStart)
                val secretKey = "$blockId:$segIndex"
                val isRevealed = !isPrivacyCurtainActive && (secretKey in revealedSecretKeys)
                SecretSegmentChip(
                    secretText = seg.text,
                    segment = seg,
                    isRevealed = isRevealed,
                    textStyle = textStyle,
                    onToggleReveal = { if (!isPrivacyCurtainActive) onRevealSecret(secretKey) },
                    onSilentCopy = { onCopySecret(seg.text) },
                    onOpenCharGrid = { onOpenCharGrid("Masked Secret", seg.text) },
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
                charCursor += seg.text.length
                runStart = charCursor
            } else {
                tokens.forEachIndexed { tokIndex, tok ->
                    when (tok.type) {
                        ReadOnlyTokenType.TEXT -> {
                            if (normalRun.isEmpty()) runStart = charCursor
                            normalRun.add(seg.copy(text = tok.raw))
                        }
                        ReadOnlyTokenType.MASKED_SECRET -> {
                            flushNormalRun(runStart)
                            val secret = tok.secretValue.orEmpty()
                            val secretKey = "$blockId:$segIndex:tok:$tokIndex"
                            val isRevealed = !isPrivacyCurtainActive && (secretKey in revealedSecretKeys)
                            SecretSegmentChip(
                                secretText = secret,
                                segment = seg,
                                isRevealed = isRevealed,
                                textStyle = textStyle,
                                onToggleReveal = { if (!isPrivacyCurtainActive) onRevealSecret(secretKey) },
                                onSilentCopy = { onCopySecret(secret) },
                                onOpenCharGrid = { onOpenCharGrid("Masked Secret", secret) },
                                modifier = Modifier.align(Alignment.CenterVertically),
                            )
                            runStart = charCursor + tok.raw.length
                        }
                        ReadOnlyTokenType.TOTP -> {
                            flushNormalRun(runStart)
                            val spec = tok.totp
                            if (spec != null) {
                                LiveTotpChip(
                                    spec = spec,
                                    nowMs = nowMs,
                                    shoulderSurfingMode = shoulderSurfingMode || isPrivacyCurtainActive,
                                    onCopyCode = { code -> onCopySecret(code) },
                                    modifier = Modifier.align(Alignment.CenterVertically),
                                )
                            } else {
                                if (normalRun.isEmpty()) runStart = charCursor
                                normalRun.add(seg.copy(text = tok.raw))
                            }
                            runStart = charCursor + tok.raw.length
                        }
                        ReadOnlyTokenType.WIKI -> {
                            flushNormalRun(runStart)
                            val target = tok.target.orEmpty()
                            Surface(
                                onClick = { if (target.isNotBlank()) onJumpWikiLink(target) },
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.align(Alignment.CenterVertically),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(14.dp))
                                    Text(
                                        text = target.ifBlank { tok.raw },
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                }
                            }
                            runStart = charCursor + tok.raw.length
                        }
                        ReadOnlyTokenType.TAG -> {
                            flushNormalRun(runStart)
                            val tag = tok.tag.orEmpty()
                            Surface(
                                onClick = { if (tag.isNotBlank()) onClickInlineTag(tag) },
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.tertiaryContainer,
                                contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                                modifier = Modifier.align(Alignment.CenterVertically),
                            ) {
                                Text(
                                    text = "#$tag",
                                    style = MaterialTheme.typography.labelMedium,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                )
                            }
                            runStart = charCursor + tok.raw.length
                        }
                        ReadOnlyTokenType.URL,
                        ReadOnlyTokenType.MAILTO,
                        ReadOnlyTokenType.UPI,
                        -> {
                            flushNormalRun(runStart)
                            val href = tok.href
                            if (!href.isNullOrBlank()) {
                                Text(
                                    text = tok.raw,
                                    style = textStyle.copy(
                                        color = linkColor,
                                        textDecoration = TextDecoration.Underline,
                                    ),
                                    modifier = Modifier
                                        .align(Alignment.CenterVertically)
                                        .clickable { onOpenExternalUri(href) },
                                )
                            } else {
                                if (normalRun.isEmpty()) runStart = charCursor
                                normalRun.add(seg.copy(text = tok.raw))
                            }
                            runStart = charCursor + tok.raw.length
                        }
                    }
                    charCursor += tok.raw.length
                }
            }
        }
        flushNormalRun(runStart)
    }
}

@Composable
private fun LiveTotpChip(
    spec: TotpSpec,
    nowMs: Long,
    shoulderSurfingMode: Boolean,
    onCopyCode: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val code = runCatching { SmartNoteParser.computeTotpCode(spec, nowMs) }.getOrNull() ?: "------"
    val remaining = SmartNoteParser.remainingTotpSeconds(spec.period, nowMs)
    val display = if (shoulderSurfingMode) {
        "2FA ••• ••• (${remaining}s)"
    } else {
        val grouped = if (code.length == 6) "${code.substring(0, 3)} ${code.substring(3)}" else code
        "2FA $grouped (${remaining}s)"
    }
    Surface(
        onClick = { onCopyCode(code) },
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = if (remaining <= 5) {
            MaterialTheme.colorScheme.errorContainer
        } else {
            MaterialTheme.colorScheme.primaryContainer
        },
        contentColor = if (remaining <= 5) {
            MaterialTheme.colorScheme.onErrorContainer
        } else {
            MaterialTheme.colorScheme.onPrimaryContainer
        },
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(14.dp))
            Text(
                text = display,
                style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                fontWeight = FontWeight.Bold,
            )
            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy 2FA code", modifier = Modifier.size(13.dp))
        }
    }
}

@Composable
private fun SecretSegmentChip(
    secretText: String,
    segment: StyledSegment,
    isRevealed: Boolean,
    textStyle: androidx.compose.ui.text.TextStyle,
    onToggleReveal: () -> Unit,
    onSilentCopy: () -> Unit,
    onOpenCharGrid: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val extended = LocalENotesExtendedColors.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = extended.secretMaskBackground,
        border = BorderStroke(1.dp, extended.secretMaskBorder),
    ) {
        Row(
            modifier = Modifier
                .clickable(onClick = onToggleReveal)
                .padding(start = 8.dp, end = 4.dp, top = 3.dp, bottom = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = if (isRevealed) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                contentDescription = if (isRevealed) "Hide secret" else "Tap to reveal for 10s",
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(15.dp),
            )
            Spacer(modifier = Modifier.width(5.dp))
            Text(
                text = if (isRevealed) secretText else "••••••••",
                style = textStyle.copy(
                    fontFamily = if (segment.mono || !isRevealed) FontFamily.Monospace else textStyle.fontFamily,
                    fontWeight = if (segment.bold) FontWeight.Bold else textStyle.fontWeight,
                    fontStyle = if (segment.italic) FontStyle.Italic else FontStyle.Normal,
                    textDecoration = if (segment.underline) TextDecoration.Underline else null,
                ),
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(modifier = Modifier.width(2.dp))
            IconButton(
                onClick = onOpenCharGrid,
                modifier = Modifier.size(26.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.GridOn,
                    contentDescription = "Open Character-Position Grid #123",
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(15.dp),
                )
            }
            IconButton(
                onClick = onSilentCopy,
                modifier = Modifier.size(26.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "Copy secret without revealing",
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(15.dp),
                )
            }
        }
    }
}

private fun segmentToSpanStyle(
    segment: StyledSegment,
    monoBg: Color,
    linkColor: Color,
): SpanStyle = SpanStyle(
    fontWeight = if (segment.bold) FontWeight.Bold else null,
    fontStyle = if (segment.italic) FontStyle.Italic else null,
    textDecoration = if (segment.underline || segment.linkHref != null) TextDecoration.Underline else null,
    color = if (segment.linkHref != null) linkColor else Color.Unspecified,
    fontFamily = if (segment.mono) FontFamily.Monospace else null,
    background = if (segment.mono) monoBg else Color.Unspecified,
)

// ============================================================================
// Pure Native Compose Free-Flowing Rich-Text Editor (Edit Mode)
// ============================================================================

@Composable
private fun RichTextEditorPane(
    openNote: OpenNoteState,
    fontScale: NoteFontScale,
    isPrivacyCurtainActive: Boolean,
    pendingInsertion: Pair<Int, String>?,
    onConsumePendingInsertion: () -> Unit,
    onUpdateBlocks: (List<NoteBlock>) -> Unit,
    onUndo: () -> Unit,
    onRedo: () -> Unit,
    onInsertImage: () -> Unit,
    onScanDocument: () -> Unit,
    onRecordVoiceMemo: () -> Unit,
    onAttachPdf: () -> Unit,
    onInsertAudio: () -> Unit,
    onOpenTemplates: () -> Unit,
    onOpenPasswordGen: () -> Unit,
    onOpenRotatePassword: () -> Unit,
    onRequestSplitSelection: (text: String, start: Int, end: Int, embeds: List<EmbeddedMediaItem>) -> Unit,
    onOpenEmbeddedPdf: (EmbeddedPdfItem) -> Unit,
    onOpenIdCardViewer: () -> Unit,
    onReadClipboard: () -> String,
    onZoomImage: (String) -> Unit,
) {
    val initialDraft = remember(openNote.id) {
        FreeFlowingTextCodec.blocksToFreeFlowingDraft(openNote.blocks)
    }
    // Keep decrypted note plaintext strictly in volatile RAM (never rememberSaveable / Bundle).
    var textFieldValue by remember(openNote.id) {
        mutableStateOf(
            TextFieldValue(
                text = initialDraft.text,
                selection = TextRange(initialDraft.text.length),
            ),
        )
    }
    var embeds by remember(openNote.id) { mutableStateOf(initialDraft.embeds) }
    var lastEmittedBlocks by remember(openNote.id) { mutableStateOf<List<NoteBlock>?>(openNote.blocks) }
    var horizontalScrollEnabled by remember(openNote.id) { mutableStateOf(false) }
    var previewAudioEmbed by remember { mutableStateOf<EmbeddedMediaItem?>(null) }

    val verticalScrollState = rememberScrollState()
    val horizontalScrollState = rememberScrollState()
    val hasSelection = textFieldValue.selection.start != textFieldValue.selection.end

    fun emitDocument(nextText: String, nextEmbeds: List<EmbeddedMediaItem>) {
        val nextBlocks = FreeFlowingTextCodec.freeFlowingTextToBlocks(nextText, nextEmbeds)
        lastEmittedBlocks = nextBlocks
        onUpdateBlocks(nextBlocks)
    }

    fun applyTextEdit(result: TextEditResult) {
        val sanitized = sanitizeEditorInput(result.text)
        val clampedStart = result.selectionStart.coerceIn(0, sanitized.length)
        val clampedEnd = result.selectionEnd.coerceIn(0, sanitized.length)
        val textChanged = sanitized != textFieldValue.text
        textFieldValue = TextFieldValue(
            text = sanitized,
            selection = TextRange(clampedStart, clampedEnd),
        )
        if (textChanged) {
            emitDocument(sanitized, embeds)
        }
    }

    // Sync external mutations (Undo, Redo, Discard, Revision Restore, Image/Audio embed inserts, Rotate PW, Split)
    // without clobbering the user's live cursor or partial typing during local edits.
    LaunchedEffect(openNote.id, openNote.blocks) {
        if (openNote.blocks === lastEmittedBlocks || openNote.blocks == lastEmittedBlocks) {
            return@LaunchedEffect
        }
        val externalDraft = FreeFlowingTextCodec.blocksToFreeFlowingDraft(openNote.blocks)
        embeds = externalDraft.embeds
        if (externalDraft.text != textFieldValue.text) {
            val clampedCursor = textFieldValue.selection.end.coerceIn(0, externalDraft.text.length)
            textFieldValue = TextFieldValue(
                text = externalDraft.text,
                selection = TextRange(clampedCursor),
            )
        }
        lastEmittedBlocks = openNote.blocks
    }

    // Apply cursor-targeted insertions from Template Picker or Password Generator
    LaunchedEffect(pendingInsertion) {
        val insertion = pendingInsertion ?: return@LaunchedEffect
        val raw = sanitizeEditorInput(insertion.second)
        onConsumePendingInsertion()
        if (raw.isEmpty()) return@LaunchedEffect

        val selStart = minOf(textFieldValue.selection.start, textFieldValue.selection.end)
            .coerceIn(0, textFieldValue.text.length)
        val selEnd = maxOf(textFieldValue.selection.start, textFieldValue.selection.end)
            .coerceIn(0, textFieldValue.text.length)
        val isMultiline = raw.contains('\n')
        val prefixNewline = if (
            isMultiline &&
            selStart > 0 &&
            textFieldValue.text[selStart - 1] != '\n'
        ) {
            "\n"
        } else {
            ""
        }
        val suffixNewline = if (
            isMultiline &&
            selEnd < textFieldValue.text.length &&
            textFieldValue.text[selEnd] != '\n'
        ) {
            "\n"
        } else {
            ""
        }
        applyTextEdit(
            FreeFlowingTextCodec.insertAtCursor(
                text = textFieldValue.text,
                selectionStart = selStart,
                selectionEnd = selEnd,
                insertion = prefixNewline + raw + suffixNewline,
            ),
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surface),
    ) {
        // Single Compact Horizontal-Scrolling Formatting & Capture Ribbon
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainer,
            tonalElevation = 2.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FormatIconButton(
                    icon = Icons.AutoMirrored.Rounded.Undo,
                    contentDescription = "Undo",
                    enabled = openNote.canUndo,
                    onClick = onUndo,
                )
                FormatIconButton(
                    icon = Icons.AutoMirrored.Rounded.Redo,
                    contentDescription = "Redo",
                    enabled = openNote.canRedo,
                    onClick = onRedo,
                )
                FormatDivider()
                FormatIconButton(
                    icon = Icons.Rounded.FormatBold,
                    contentDescription = "Bold",
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.applyInlineWrap(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                prefix = "**",
                                placeholder = "bold",
                            ),
                        )
                    },
                )
                FormatIconButton(
                    icon = Icons.Rounded.FormatItalic,
                    contentDescription = "Italic",
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.applyInlineWrap(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                prefix = "*",
                                placeholder = "italic",
                            ),
                        )
                    },
                )
                FormatIconButton(
                    icon = Icons.Rounded.FormatUnderlined,
                    contentDescription = "Underline",
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.applyInlineWrap(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                prefix = "__",
                                placeholder = "underline",
                            ),
                        )
                    },
                )
                FormatIconButton(
                    icon = Icons.Rounded.Code,
                    contentDescription = "Monospace",
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.applyInlineWrap(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                prefix = "`",
                                placeholder = "code",
                            ),
                        )
                    },
                )
                FormatDivider()
                FormatIconButton(
                    icon = Icons.AutoMirrored.Rounded.FormatListBulleted,
                    contentDescription = "Bullet list",
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.toggleLinePrefix(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                prefix = "• ",
                            ),
                        )
                    },
                )
                FormatIconButton(
                    icon = Icons.Rounded.CheckBox,
                    contentDescription = "Checklist",
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.toggleLinePrefix(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                prefix = "[ ] ",
                            ),
                        )
                    },
                )
                FormatTextButton(
                    label = "🙈 Mask",
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.applyInlineWrap(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                prefix = "||",
                                placeholder = "secret",
                            ),
                        )
                    },
                )
                if (hasSelection) {
                    FormatTextButton(
                        label = "Split",
                        icon = Icons.Rounded.ContentCut,
                        active = true,
                        onClick = {
                            onRequestSplitSelection(
                                textFieldValue.text,
                                textFieldValue.selection.start,
                                textFieldValue.selection.end,
                                embeds,
                            )
                        },
                    )
                }
                FormatDivider()
                FormatTextButton(
                    label = "YYYY-MM-DD",
                    icon = Icons.Rounded.CalendarToday,
                    onClick = {
                        applyTextEdit(
                            FreeFlowingTextCodec.insertAtCursor(
                                text = textFieldValue.text,
                                selectionStart = textFieldValue.selection.start,
                                selectionEnd = textFieldValue.selection.end,
                                insertion = LocalDate.now().toString(),
                            ),
                        )
                    },
                )
                FormatTextButton(
                    label = "Templates",
                    icon = Icons.Rounded.PostAdd,
                    onClick = onOpenTemplates,
                )
                FormatTextButton(
                    label = "🔑 Password",
                    onClick = onOpenPasswordGen,
                )
                if (openNote.rotatablePasswords.isNotEmpty()) {
                    FormatTextButton(
                        label = "Rotate PW",
                        icon = Icons.Rounded.Password,
                        onClick = onOpenRotatePassword,
                    )
                }
                FormatTextButton(
                    label = if (horizontalScrollEnabled) "↔ Wrap" else "↔ Scroll",
                    active = horizontalScrollEnabled,
                    onClick = { horizontalScrollEnabled = !horizontalScrollEnabled },
                )
                FormatDivider()
                FormatIconButton(
                    icon = Icons.Rounded.DocumentScanner,
                    contentDescription = "Scan document (EXIF stripped)",
                    onClick = onScanDocument,
                )
                FormatIconButton(
                    icon = Icons.Rounded.Mic,
                    contentDescription = "Record encrypted voice memo",
                    onClick = onRecordVoiceMemo,
                )
                FormatIconButton(
                    icon = Icons.Rounded.PictureAsPdf,
                    contentDescription = "Attach PDF",
                    onClick = onAttachPdf,
                )
                FormatIconButton(
                    icon = Icons.Rounded.AddPhotoAlternate,
                    contentDescription = "Insert image",
                    onClick = onInsertImage,
                )
                FormatIconButton(
                    icon = Icons.Rounded.AudioFile,
                    contentDescription = "Insert audio file",
                    onClick = onInsertAudio,
                )
                FormatTextButton(
                    label = "Paste",
                    icon = Icons.Rounded.ContentPaste,
                    onClick = {
                        val pasted = onReadClipboard()
                        if (pasted.isNotEmpty()) {
                            applyTextEdit(
                                FreeFlowingTextCodec.insertAtCursor(
                                    text = textFieldValue.text,
                                    selectionStart = textFieldValue.selection.start,
                                    selectionEnd = textFieldValue.selection.end,
                                    insertion = pasted,
                                ),
                            )
                        }
                    },
                )
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Single Generous Free-Flowing Multiline Editor
        Surface(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLowest,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            IncognitoKeyboardHost {
                BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
                    val minFieldWidth = (maxWidth - 28.dp).coerceAtLeast(200.dp)
                    val minFieldHeight = (maxHeight - 24.dp).coerceAtLeast(240.dp)
                    val scrollContainerModifier = if (horizontalScrollEnabled) {
                        Modifier
                            .fillMaxSize()
                            .verticalScroll(verticalScrollState)
                            .horizontalScroll(horizontalScrollState)
                            .padding(horizontal = 14.dp, vertical = 12.dp)
                    } else {
                        Modifier
                            .fillMaxSize()
                            .verticalScroll(verticalScrollState)
                            .padding(horizontal = 14.dp, vertical = 12.dp)
                    }
                    val fieldModifier = if (horizontalScrollEnabled) {
                        Modifier
                            .widthIn(min = minFieldWidth)
                            .heightIn(min = minFieldHeight)
                    } else {
                        Modifier
                            .fillMaxWidth()
                            .heightIn(min = minFieldHeight)
                    }

                    Box(modifier = scrollContainerModifier) {
                        BasicTextField(
                            value = textFieldValue,
                            onValueChange = { incoming ->
                                val sanitized = sanitizeEditorInput(incoming.text)
                                val nextValue = if (sanitized == incoming.text) {
                                    incoming
                                } else {
                                    incoming.copy(
                                        text = sanitized,
                                        selection = TextRange(
                                            incoming.selection.start.coerceIn(0, sanitized.length),
                                            incoming.selection.end.coerceIn(0, sanitized.length),
                                        ),
                                    )
                                }
                                val textChanged = nextValue.text != textFieldValue.text
                                textFieldValue = nextValue
                                if (textChanged) {
                                    emitDocument(nextValue.text, embeds)
                                }
                            },
                            modifier = fieldModifier,
                            textStyle = MaterialTheme.typography.bodyLarge.copy(
                                fontSize = fontScale.bodySp,
                                lineHeight = fontScale.lineHeightSp,
                                color = MaterialTheme.colorScheme.onSurface,
                            ),
                            cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                            singleLine = false,
                            minLines = 14,
                            maxLines = Int.MAX_VALUE,
                            keyboardOptions = KeyboardOptions(
                                capitalization = KeyboardCapitalization.Sentences,
                                autoCorrectEnabled = false,
                                keyboardType = KeyboardType.Text,
                                imeAction = ImeAction.Default,
                                platformImeOptions = PlatformImeOptions(privateImeOptions = "nm"),
                            ),
                            decorationBox = { innerTextField ->
                                Box(modifier = Modifier.fillMaxWidth()) {
                                    if (textFieldValue.text.isEmpty()) {
                                        Text(
                                            text = "Start writing your note…\nWrap ||secret|| to mask sensitive values, [[Title]] to link notes, or #tag to categorize.",
                                            style = MaterialTheme.typography.bodyLarge.copy(
                                                fontSize = fontScale.bodySp,
                                                lineHeight = fontScale.lineHeightSp,
                                            ),
                                            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f),
                                        )
                                    }
                                    innerTextField()
                                }
                            },
                        )
                    }
                }
            }
        }

        // Compact Embedded Media / PDF / ID Flip Strip
        if (embeds.isNotEmpty() || openNote.embeddedPdfs.isNotEmpty() || openNote.pairedIdImages.size >= 2) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            EmbeddedMediaStrip(
                embeds = embeds,
                embeddedPdfs = openNote.embeddedPdfs,
                showIdFlipChip = openNote.pairedIdImages.size >= 2,
                onPreviewImage = onZoomImage,
                onPreviewAudio = { item -> previewAudioEmbed = item },
                onOpenEmbeddedPdf = onOpenEmbeddedPdf,
                onOpenIdCardViewer = onOpenIdCardViewer,
                onRemoveEmbed = { item ->
                    val nextEmbeds = embeds.filterNot { it.id == item.id }
                    embeds = nextEmbeds
                    emitDocument(textFieldValue.text, nextEmbeds)
                },
            )
        }
    }

    previewAudioEmbed?.let { audioItem ->
        AlertDialog(
            onDismissRequest = { previewAudioEmbed = null },
            title = { Text("Embedded Audio") },
            text = {
                NativeAudioPlayerCard(
                    dataUrl = audioItem.dataUrl,
                    title = "Audio Memo",
                    isPrivacyCurtainActive = isPrivacyCurtainActive,
                    showDelete = false,
                    onDelete = {},
                )
            },
            confirmButton = {
                TextButton(onClick = { previewAudioEmbed = null }) {
                    Text("Close")
                }
            },
        )
    }
}

@Composable
private fun EmbeddedMediaStrip(
    embeds: List<EmbeddedMediaItem>,
    embeddedPdfs: List<EmbeddedPdfItem> = emptyList(),
    showIdFlipChip: Boolean = false,
    onPreviewImage: (String) -> Unit,
    onPreviewAudio: (EmbeddedMediaItem) -> Unit,
    onOpenEmbeddedPdf: (EmbeddedPdfItem) -> Unit = {},
    onOpenIdCardViewer: () -> Unit = {},
    onRemoveEmbed: (EmbeddedMediaItem) -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth(),
    ) {
        LazyRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (showIdFlipChip) {
                item(key = "__id_flip__") {
                    AssistChip(
                        onClick = onOpenIdCardViewer,
                        leadingIcon = {
                            Icon(Icons.Rounded.Badge, contentDescription = null, modifier = Modifier.size(16.dp))
                        },
                        label = { Text("ID Flip") },
                    )
                }
            }
            items(embeddedPdfs, key = { "epdf_${it.index}_${it.label}" }) { pdf ->
                AssistChip(
                    onClick = { onOpenEmbeddedPdf(pdf) },
                    leadingIcon = {
                        Icon(Icons.Rounded.PictureAsPdf, contentDescription = null, modifier = Modifier.size(16.dp))
                    },
                    label = { Text(pdf.label.ifBlank { "PDF" }) },
                )
            }
            items(embeds, key = { it.id }) { item ->
                EmbeddedMediaChip(
                    item = item,
                    onPreview = {
                        when (item.kind) {
                            EmbeddedMediaKind.IMAGE -> onPreviewImage(item.dataUrl)
                            EmbeddedMediaKind.AUDIO -> onPreviewAudio(item)
                        }
                    },
                    onRemove = { onRemoveEmbed(item) },
                )
            }
        }
    }
}

@Composable
private fun EmbeddedMediaChip(
    item: EmbeddedMediaItem,
    onPreview: () -> Unit,
    onRemove: () -> Unit,
) {
    var thumbnail by remember(item.dataUrl) { mutableStateOf<ImageBitmap?>(null) }
    if (item.kind == EmbeddedMediaKind.IMAGE) {
        LaunchedEffect(item.dataUrl) {
            thumbnail = withContext(Dispatchers.Default) { decodeDataUrlBitmap(item.dataUrl) }
        }
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier
                .clickable(onClick = onPreview)
                .padding(start = 6.dp, end = 4.dp, top = 5.dp, bottom = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (item.kind == EmbeddedMediaKind.IMAGE && thumbnail != null) {
                Image(
                    bitmap = thumbnail!!,
                    contentDescription = item.alt.ifBlank { "Embedded photo" },
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(8.dp)),
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(MaterialTheme.colorScheme.secondaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = if (item.kind == EmbeddedMediaKind.IMAGE) {
                            Icons.Rounded.Image
                        } else {
                            Icons.Rounded.GraphicEq
                        },
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = when (item.kind) {
                    EmbeddedMediaKind.IMAGE -> item.alt.ifBlank { "Photo" }
                    EmbeddedMediaKind.AUDIO -> "Audio"
                },
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.widthIn(max = 110.dp),
            )
            Spacer(modifier = Modifier.width(4.dp))
            IconButton(
                onClick = onRemove,
                modifier = Modifier.size(26.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Close,
                    contentDescription = "Remove attachment",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(16.dp),
                )
            }
        }
    }
}

@Composable
private fun FormatIconButton(
    icon: ImageVector,
    contentDescription: String,
    active: Boolean = false,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(10.dp),
        color = if (active) MaterialTheme.colorScheme.primaryContainer else Color.Transparent,
        contentColor = when {
            !enabled -> MaterialTheme.colorScheme.onSurface.copy(alpha = 0.35f)
            active -> MaterialTheme.colorScheme.onPrimaryContainer
            else -> MaterialTheme.colorScheme.onSurface
        },
        modifier = Modifier.size(36.dp),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = icon,
                contentDescription = contentDescription,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
private fun FormatTextButton(
    label: String,
    icon: ImageVector? = null,
    active: Boolean = false,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        color = if (active) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
        contentColor = if (active) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (icon != null) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    modifier = Modifier.size(15.dp),
                )
                Spacer(modifier = Modifier.width(4.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun FormatDivider() {
    Box(
        modifier = Modifier
            .padding(horizontal = 2.dp)
            .width(1.dp)
            .height(22.dp)
            .background(MaterialTheme.colorScheme.outlineVariant),
    )
}

// ============================================================================
// Uploaded Media Viewer, Pinch-to-Zoom Images & Native MediaPlayer Audio
// ============================================================================

@Composable
private fun UploadedMediaViewer(
    openNote: OpenNoteState,
    maxOfflineMb: Int,
    isPrivacyCurtainActive: Boolean,
    onOpenInfo: () -> Unit,
    onExport: () -> Unit,
    onConnectSync: () -> Unit,
    onOpenFullscreenPdf: (title: String, dataUri: String) -> Unit,
    onZoomImage: (String) -> Unit,
) {
    val extended = LocalENotesExtendedColors.current

    Column(modifier = Modifier.fillMaxSize()) {
        // Media top bar with Info & Actions at top-right
        Surface(
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 0.dp,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val badgeText = when (openNote.viewMode) {
                    NoteViewMode.IMAGE -> "Image"
                    NoteViewMode.AUDIO -> "Audio"
                    NoteViewMode.PDF -> "PDF"
                    NoteViewMode.OFFLINE_NOT_CACHED -> "Not Cached Offline"
                    else -> openNote.mediaMimeType ?: "File"
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = if (openNote.isSensitive) {
                        extended.sensitiveContainer
                    } else {
                        MaterialTheme.colorScheme.secondaryContainer
                    },
                ) {
                    Text(
                        text = if (openNote.isSensitive) "🔒 Sensitive · $badgeText" else badgeText,
                        style = MaterialTheme.typography.labelMedium,
                        color = if (openNote.isSensitive) {
                            extended.onSensitiveContainer
                        } else {
                            MaterialTheme.colorScheme.onSecondaryContainer
                        },
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    )
                }
                Spacer(modifier = Modifier.weight(1f))
                if (openNote.viewMode == NoteViewMode.PDF && !openNote.mediaDataUrl.isNullOrBlank()) {
                    AssistChip(
                        onClick = { onOpenFullscreenPdf(openNote.name, openNote.mediaDataUrl) },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Rounded.ZoomIn,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                        },
                        label = { Text("Fullscreen") },
                    )
                }
                AssistChip(
                    onClick = onOpenInfo,
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.Info,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = { Text("Info & Actions") },
                )
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(if (openNote.viewMode == NoteViewMode.PDF) 0.dp else 16.dp),
            contentAlignment = Alignment.Center,
        ) {
            when (openNote.viewMode) {
                NoteViewMode.IMAGE -> {
                    val dataUrl = openNote.mediaDataUrl.orEmpty()
                    PinchToZoomImageCanvas(
                        dataUrl = dataUrl,
                        modifier = Modifier.fillMaxSize(),
                        onOpenFullscreen = { onZoomImage(dataUrl) },
                    )
                }

                NoteViewMode.AUDIO -> {
                    NativeAudioPlayerCard(
                        dataUrl = openNote.mediaDataUrl.orEmpty(),
                        title = openNote.name,
                        isPrivacyCurtainActive = isPrivacyCurtainActive,
                        showDelete = false,
                        onDelete = {},
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                NoteViewMode.PDF -> {
                    PdfViewerContent(
                        title = openNote.name,
                        pdfDataUri = openNote.mediaDataUrl,
                        isPrivacyCurtainActive = isPrivacyCurtainActive,
                        showCloseButton = false,
                        onExportDownload = onExport,
                        modifier = Modifier.fillMaxSize(),
                    )
                }

                NoteViewMode.OFFLINE_NOT_CACHED -> {
                    val notice = openNote.viewerNotice ?: (
                        "This file exceeds the $maxOfflineMb MB offline cache limit. " +
                            "Tap Connect & Sync Google to view or download it."
                        )
                    Surface(
                        shape = RoundedCornerShape(22.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CloudOff,
                                contentDescription = null,
                                tint = extended.sensitive,
                                modifier = Modifier.size(44.dp),
                            )
                            Spacer(modifier = Modifier.height(12.dp))
                            Text(
                                text = openNote.name,
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = notice,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(modifier = Modifier.height(16.dp))
                            Button(onClick = onConnectSync) {
                                Icon(Icons.Rounded.Sync, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Connect & Sync Google")
                            }
                        }
                    }
                }

                else -> {
                    Surface(
                        shape = RoundedCornerShape(22.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.InsertDriveFile,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(48.dp),
                            )
                            Spacer(modifier = Modifier.height(12.dp))
                            Text(
                                text = openNote.name,
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Download this note to view",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            if (!openNote.mediaMimeType.isNullOrBlank()) {
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = "${openNote.mediaMimeType} · ${formatByteSize(openNote.approxBytes)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Spacer(modifier = Modifier.height(16.dp))
                            Button(onClick = onExport) {
                                Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Export / Download")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun InlineImageCard(
    dataUrl: String,
    alt: String,
    showDelete: Boolean,
    onDelete: () -> Unit,
    onTapZoom: () -> Unit,
) {
    var bitmap by remember(dataUrl) { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(dataUrl) {
        bitmap = withContext(Dispatchers.Default) { decodeDataUrlBitmap(dataUrl) }
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            if (bitmap != null) {
                Image(
                    bitmap = bitmap!!,
                    contentDescription = alt.ifBlank { "Embedded image" },
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp, max = 360.dp)
                        .clickable(onClick = onTapZoom)
                        .padding(8.dp),
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.inverseSurface.copy(alpha = 0.72f),
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(14.dp),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ZoomIn,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.inverseOnSurface,
                            modifier = Modifier.size(14.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = "Tap to zoom",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.inverseOnSurface,
                        )
                    }
                }
            } else {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(18.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Image,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Image preview unavailable",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (showDelete) {
                Surface(
                    onClick = onDelete,
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(10.dp)
                        .size(32.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = "Remove embedded image",
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun PinchToZoomImageCanvas(
    dataUrl: String,
    modifier: Modifier = Modifier,
    onOpenFullscreen: (() -> Unit)? = null,
) {
    var bitmap by remember(dataUrl) { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(dataUrl) {
        bitmap = withContext(Dispatchers.Default) { decodeDataUrlBitmap(dataUrl) }
    }
    var scale by remember(dataUrl) { mutableFloatStateOf(1f) }
    var offset by remember(dataUrl) { mutableStateOf(Offset.Zero) }
    var boxSize by remember { mutableStateOf(IntSize.Zero) }

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLowest)
            .onSizeChanged { boxSize = it }
            .pointerInput(dataUrl) {
                detectTransformGestures { _, pan, zoom, _ ->
                    val nextScale = (scale * zoom).coerceIn(1f, 4f)
                    if (nextScale <= 1.01f) {
                        scale = 1f
                        offset = Offset.Zero
                    } else {
                        val maxX = ((boxSize.width * (nextScale - 1f)) / 2f).coerceAtLeast(0f)
                        val maxY = ((boxSize.height * (nextScale - 1f)) / 2f).coerceAtLeast(0f)
                        scale = nextScale
                        offset = Offset(
                            x = (offset.x + pan.x).coerceIn(-maxX, maxX),
                            y = (offset.y + pan.y).coerceIn(-maxY, maxY),
                        )
                    }
                }
            }
            .pointerInput(dataUrl) {
                detectTapGestures(
                    onDoubleTap = {
                        if (scale > 1.05f) {
                            scale = 1f
                            offset = Offset.Zero
                        } else {
                            scale = 2.5f
                        }
                    },
                )
            },
        contentAlignment = Alignment.Center,
    ) {
        if (bitmap != null) {
            Image(
                bitmap = bitmap!!,
                contentDescription = "Zoomable image",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer(
                        scaleX = scale,
                        scaleY = scale,
                        translationX = offset.x,
                        translationY = offset.y,
                    ),
            )
            Row(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(12.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (scale > 1.05f) {
                    FilledTonalButton(
                        onClick = {
                            scale = 1f
                            offset = Offset.Zero
                        },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    ) {
                        Text(String.format(Locale.US, "Reset (%.1fx)", scale))
                    }
                }
                if (onOpenFullscreen != null) {
                    FilledTonalIconButton(onClick = onOpenFullscreen) {
                        Icon(Icons.Rounded.ZoomIn, contentDescription = "Fullscreen zoom")
                    }
                }
            }
        } else {
            Text(
                text = "Could not decode image.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun FullscreenImageZoomDialog(
    dataUrl: String,
    onDismiss: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = Color.Black.copy(alpha = 0.94f),
        ) {
            Box(modifier = Modifier.fillMaxSize()) {
                PinchToZoomImageCanvas(
                    dataUrl = dataUrl,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(12.dp),
                )
                FilledTonalIconButton(
                    onClick = onDismiss,
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(16.dp),
                ) {
                    Icon(Icons.Rounded.Close, contentDescription = "Close fullscreen viewer")
                }
            }
        }
    }
}

@Composable
private fun NativeAudioPlayerCard(
    dataUrl: String,
    title: String,
    showDelete: Boolean,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
    isPrivacyCurtainActive: Boolean = false,
) {
    val player = remember(dataUrl) { VoiceMemoPlayer() }
    var isPreparing by remember(dataUrl) { mutableStateOf(true) }
    var isPlaying by remember(dataUrl) { mutableStateOf(false) }
    var durationMs by remember(dataUrl) { mutableIntStateOf(0) }
    var positionMs by remember(dataUrl) { mutableIntStateOf(0) }
    var errorMessage by remember(dataUrl) { mutableStateOf<String?>(null) }

    // Prepare pure in-RAM ByteArrayMediaDataSource off the main thread (ZERO disk writes)
    LaunchedEffect(dataUrl) {
        isPreparing = true
        isPlaying = false
        errorMessage = null
        durationMs = 0
        positionMs = 0

        val preparedDuration = withContext(Dispatchers.IO) {
            runCatching {
                player.prepareFromDataUri(
                    dataUri = dataUrl,
                    onCompletion = {
                        isPlaying = false
                        positionMs = 0
                        runCatching { player.seekTo(0) }
                    },
                )
            }.getOrNull()
        }

        if (preparedDuration == null) {
            isPreparing = false
            errorMessage = "Could not load audio track."
        } else {
            durationMs = preparedDuration.coerceAtLeast(0)
            isPreparing = false
        }
    }

    // Immediately pause playback whenever Privacy Curtain engages
    LaunchedEffect(isPrivacyCurtainActive) {
        if (isPrivacyCurtainActive && isPlaying) {
            runCatching { player.pause() }
            isPlaying = false
        }
    }

    // Track playback progress while playing
    LaunchedEffect(isPlaying, player) {
        while (isPlaying) {
            positionMs = player.currentPositionMs()
            delay(200L)
        }
    }

    // Strictly release VoiceMemoPlayer and zero-wipe decrypted RAM buffer on dispose
    DisposableEffect(dataUrl) {
        onDispose {
            runCatching { player.release() }
        }
    }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.GraphicEq,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (showDelete) {
                        Spacer(modifier = Modifier.width(34.dp))
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                when {
                    isPreparing -> {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = "Preparing audio...",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    errorMessage != null -> {
                        Text(
                            text = errorMessage!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }

                    else -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            FilledTonalIconButton(
                                onClick = {
                                    if (isPlaying) {
                                        runCatching { player.pause() }
                                        isPlaying = false
                                    } else if (!isPrivacyCurtainActive) {
                                        runCatching { player.play() }
                                        isPlaying = true
                                    }
                                },
                            ) {
                                Icon(
                                    imageVector = if (isPlaying) Icons.Rounded.Pause else Icons.Rounded.PlayArrow,
                                    contentDescription = if (isPlaying) "Pause" else "Play",
                                )
                            }
                            Spacer(modifier = Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                val maxDur = durationMs.coerceAtLeast(1)
                                Slider(
                                    value = positionMs.coerceIn(0, maxDur).toFloat(),
                                    onValueChange = { newVal ->
                                        val target = newVal.toInt()
                                        positionMs = target
                                        runCatching { player.seekTo(target) }
                                    },
                                    valueRange = 0f..maxDur.toFloat(),
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = formatDurationMs(positionMs),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Text(
                                        text = formatDurationMs(durationMs),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (showDelete) {
                Surface(
                    onClick = onDelete,
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(8.dp)
                        .size(30.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = "Remove embedded audio",
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }
    }
}

// ============================================================================
// Unified ⓘ Note Info & Actions Modal + Previous Versions (Revisions) Dialog
// ============================================================================

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun NoteInfoActionsModal(
    openNote: OpenNoteState,
    uiState: VaultUiState,
    onTogglePin: () -> Unit,
    onAddTag: (String) -> Unit,
    onRemoveTag: (String) -> Unit,
    onExport: () -> Unit,
    onOpenRevisions: () -> Unit,
    onDuplicateNote: () -> Unit,
    onRotatePassword: () -> Unit,
    onOpenExpiryEditor: () -> Unit,
    onSaveAsTemplate: () -> Unit,
    onCreateDeadDrop: () -> Unit,
    onSetAsScratchpad: () -> Unit,
    onToggleOfflineSelected: () -> Unit,
    onLoadBacklinks: () -> Unit,
    onOpenBacklink: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var tagInput by remember { mutableStateOf("") }
    val isPinned = openNote.id in uiState.pinnedIds
    val noteTags = uiState.noteTagsMap[openNote.id].orEmpty()
    val isOffline = uiState.isOffline
    val isRichText = openNote.viewMode == NoteViewMode.RICH_TEXT
    val isScratchpad = uiState.settings.scratchpadNoteId == openNote.id
    val isOfflineSelected = openNote.id in uiState.settings.offlineSelectedIds
    val extended = LocalENotesExtendedColors.current

    val offlineCacheStatus = when {
        !uiState.trustedDevice -> "Not synced (device not trusted)"
        openNote.cached -> "Cached locally (encrypted)"
        else -> "Not cached (offline scope / limit)"
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = "Note Info & Actions",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )

            // Metadata Card
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    MetadataRow("Name", openNote.name)
                    MetadataRow("Created", openNote.meta["DateTimeCreated"].orEmpty().ifBlank { "—" })
                    MetadataRow("Modified", openNote.meta["DateTimeModified"].orEmpty().ifBlank { "—" })
                    MetadataRow(
                        "Type",
                        openNote.meta["FileType"].orEmpty().ifBlank {
                            if (isRichText) "richtext" else openNote.mediaMimeType ?: "file"
                        },
                    )
                    MetadataRow("Size", formatByteSize(openNote.approxBytes))
                    MetadataRow(
                        "Sensitive",
                        if (openNote.isSensitive) "🔒 Yes (Note Password)" else "No",
                    )
                    MetadataRow("Offline Cache", offlineCacheStatus)
                }
            }

            // Pin ★ Toggle
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = if (isPinned) Icons.Rounded.Star else Icons.Rounded.StarBorder,
                        contentDescription = null,
                        tint = if (isPinned) extended.sensitive else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isPinned) "Pinned Note ★" else "Pin this Note",
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = if (isOffline) "Connect online to change pins" else "Pinned notes appear at the top",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    FilledTonalButton(
                        onClick = onTogglePin,
                        enabled = !isOffline,
                    ) {
                        Text(if (isPinned) "Unpin" else "Pin ★")
                    }
                }
            }

            // Encrypted Tags 🏷
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "🏷 Encrypted Tags",
                        style = MaterialTheme.typography.titleSmall,
                    )
                    if (noteTags.isEmpty()) {
                        Text(
                            text = "No tags yet. Tags are stored encrypted inside settings.json.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            noteTags.forEach { tag ->
                                InputChip(
                                    selected = true,
                                    onClick = { if (!isOffline) onRemoveTag(tag) },
                                    label = { Text(tag) },
                                    trailingIcon = if (!isOffline) {
                                        {
                                            Icon(
                                                imageVector = Icons.Rounded.Close,
                                                contentDescription = "Remove tag $tag",
                                                modifier = Modifier.size(16.dp),
                                            )
                                        }
                                    } else {
                                        null
                                    },
                                )
                            }
                        }
                    }
                    if (!isOffline) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            SecureOutlinedTextField(
                                value = tagInput,
                                onValueChange = { tagInput = it },
                                modifier = Modifier.weight(1f),
                                placeholder = { Text("Add tag...") },
                                isPassword = false,
                                singleLine = true,
                                imeAction = ImeAction.Done,
                                keyboardActions = KeyboardActions(
                                    onDone = {
                                        val cleaned = tagInput.trim()
                                        if (cleaned.isNotEmpty()) {
                                            onAddTag(cleaned)
                                            tagInput = ""
                                        }
                                    },
                                ),
                            )
                            FilledTonalButton(
                                onClick = {
                                    val cleaned = tagInput.trim()
                                    if (cleaned.isNotEmpty()) {
                                        onAddTag(cleaned)
                                        tagInput = ""
                                    }
                                },
                                enabled = tagInput.trim().isNotEmpty(),
                            ) {
                                Text("Add")
                            }
                        }
                    }
                }
            }

            // Wave 2 Smart Note Actions Grid
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Smart Actions", style = MaterialTheme.typography.titleSmall)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (isRichText && !isOffline) {
                            AssistChip(
                                onClick = onDuplicateNote,
                                leadingIcon = { Icon(Icons.Rounded.FileCopy, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                label = { Text("Duplicate") },
                            )
                            if (openNote.rotatablePasswords.isNotEmpty()) {
                                AssistChip(
                                    onClick = onRotatePassword,
                                    leadingIcon = { Icon(Icons.Rounded.Password, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                    label = { Text("Rotate Password") },
                                )
                            }
                            AssistChip(
                                onClick = onSaveAsTemplate,
                                leadingIcon = { Icon(Icons.Rounded.BookmarkAdd, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                label = { Text("Save as Template") },
                            )
                            AssistChip(
                                onClick = onSetAsScratchpad,
                                leadingIcon = { Icon(Icons.AutoMirrored.Rounded.StickyNote2, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                label = { Text(if (isScratchpad) "Unset Scratchpad" else "Set as Scratchpad") },
                            )
                        }
                        if (!isOffline) {
                            AssistChip(
                                onClick = onOpenExpiryEditor,
                                leadingIcon = { Icon(Icons.Rounded.CalendarMonth, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                label = { Text("Expiry Dates") },
                            )
                        }
                        if (isRichText) {
                            AssistChip(
                                onClick = onCreateDeadDrop,
                                leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                label = { Text("Dead Drop Share") },
                            )
                        }
                        if (!isOffline && uiState.settings.offlineCacheScope == "selected") {
                            FilterChip(
                                selected = isOfflineSelected,
                                onClick = onToggleOfflineSelected,
                                leadingIcon = {
                                    Icon(
                                        if (isOfflineSelected) Icons.Rounded.CloudDone else Icons.Rounded.CloudOff,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                },
                                label = { Text(if (isOfflineSelected) "Keep Offline ✓" else "Keep Offline") },
                            )
                        }
                    }
                }
            }

            // Backlinks Section (#18)
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val isForThisNote = uiState.backlinksState.noteId == openNote.id
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("Backlinks", style = MaterialTheme.typography.titleSmall)
                        if (uiState.backlinksState.isLoading) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            TextButton(onClick = onLoadBacklinks) {
                                Text(if (isForThisNote) "Rescan" else "Scan")
                            }
                        }
                    }
                    if (isForThisNote && uiState.backlinksState.items.isNotEmpty()) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            uiState.backlinksState.items.forEach { ref ->
                                AssistChip(
                                    onClick = { onOpenBacklink(ref.id) },
                                    leadingIcon = { Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(15.dp)) },
                                    label = { Text(ref.name) },
                                )
                            }
                        }
                    } else if (isForThisNote) {
                        Text(
                            text = "No notes reference [[${openNote.name}]].",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        Text(
                            text = "Tap Scan to find other cached notes linking to this note.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            // Export & Previous Versions Actions
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onExport,
                    enabled = (!isOffline || openNote.cached) && openNote.viewMode != NoteViewMode.OFFLINE_NOT_CACHED,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Export Note")
                }
                FilledTonalButton(
                    onClick = onOpenRevisions,
                    enabled = !isOffline,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Rounded.History, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Versions 🕒")
                }
            }
        }
    }
}

@Composable
private fun MetadataRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            fontWeight = FontWeight.Medium,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun RevisionsDialog(
    state: RevisionsDialogState,
    fontScale: NoteFontScale,
    canRestoreToEditor: Boolean,
    onPreviewRevision: (String) -> Unit,
    onCopyRevision: (String) -> Unit,
    onRestoreToEditor: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var showDiffView by remember(state.preview?.revision?.id) { mutableStateOf(true) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(0.94f)
                .heightIn(min = 320.dp, max = 660.dp),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.History,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Previous Versions",
                            style = MaterialTheme.typography.titleLarge,
                        )
                        Text(
                            text = state.noteName,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Rounded.Close, contentDescription = "Close")
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(10.dp))

                if (state.isLoading) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(140.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator()
                    }
                } else if (state.error != null) {
                    Text(
                        text = state.error,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                } else if (state.preview != null) {
                    val preview = state.preview
                    val diff = preview.diffAgainstCurrent
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "Revision · ${preview.revision.modifiedTime ?: preview.revision.id}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (preview.isRichText && diff != null) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                FilterChip(
                                    selected = showDiffView,
                                    onClick = { showDiffView = true },
                                    label = { Text("Diff (+${diff.addedCount}/-${diff.removedCount})") },
                                )
                                FilterChip(
                                    selected = !showDiffView,
                                    onClick = { showDiffView = false },
                                    label = { Text("Full") },
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                            .heightIn(max = 360.dp),
                    ) {
                        if (preview.isRichText && showDiffView && diff != null) {
                            if (!diff.hasChanges) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(16.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        text = "Identical to current note content.",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            } else {
                                SelectionContainer {
                                    LazyColumn(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 6.dp),
                                    ) {
                                        itemsIndexed(diff.lines, key = { idx, _ -> "diff_$idx" }) { _, line ->
                                            val bg = when (line.type) {
                                                DiffLineType.ADDED -> Color(0x282E7D32)
                                                DiffLineType.REMOVED -> Color(0x28C62828)
                                                DiffLineType.UNCHANGED -> Color.Transparent
                                            }
                                            val prefix = when (line.type) {
                                                DiffLineType.ADDED -> "+ "
                                                DiffLineType.REMOVED -> "- "
                                                DiffLineType.UNCHANGED -> "  "
                                            }
                                            val fg = when (line.type) {
                                                DiffLineType.ADDED -> Color(0xFF1B5E20)
                                                DiffLineType.REMOVED -> MaterialTheme.colorScheme.error
                                                DiffLineType.UNCHANGED -> MaterialTheme.colorScheme.onSurface
                                            }
                                            Text(
                                                text = "$prefix${line.text}",
                                                style = MaterialTheme.typography.bodySmall.copy(
                                                    fontFamily = FontFamily.Monospace,
                                                ),
                                                color = fg,
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .background(bg)
                                                    .padding(horizontal = 10.dp, vertical = 2.dp),
                                            )
                                        }
                                    }
                                }
                            }
                        } else if (preview.isRichText) {
                            val plainPreview = remember(preview.html) {
                                HtmlCodec.extractPlainText(preview.html)
                            }
                            SelectionContainer {
                                Column(
                                    modifier = Modifier
                                        .verticalScroll(rememberScrollState())
                                        .padding(12.dp),
                                ) {
                                    Text(
                                        text = plainPreview.ifBlank { "(Empty revision)" },
                                        style = MaterialTheme.typography.bodyMedium.copy(
                                            fontSize = fontScale.bodySp,
                                            lineHeight = fontScale.lineHeightSp,
                                        ),
                                    )
                                }
                            }
                        } else {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(16.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = "Binary / media revision (${formatByteSize(preview.revision.size)}).",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (preview.isRichText) {
                            OutlinedButton(
                                onClick = { onCopyRevision(preview.html) },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Copy (30s)")
                            }
                            if (canRestoreToEditor) {
                                Button(
                                    onClick = { onRestoreToEditor(preview.html) },
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("Restore to Editor")
                                }
                            }
                        }
                    }
                } else if (state.revisions.isEmpty()) {
                    Text(
                        text = "No Drive revisions available for this note.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    val orderedRevisions = state.revisions
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 380.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        itemsIndexed(orderedRevisions, key = { _, rev -> rev.id }) { idx, rev ->
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = if (idx == 0) "Latest · ${rev.modifiedTime ?: rev.id}" else (rev.modifiedTime ?: rev.id),
                                            style = MaterialTheme.typography.titleSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "Size: ${formatByteSize(rev.size)}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    FilledTonalButton(onClick = { onPreviewRevision(rev.id) }) {
                                        Text("Decrypt")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// Standard Workspace Dialogs
// ============================================================================

@Composable
private fun EmptyWorkspaceView(
    entryCount: Int,
    isOffline: Boolean,
    onOpenSearch: () -> Unit,
    onCreateNote: () -> Unit,
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Surface(
                shape = CircleShape,
                color = MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.size(68.dp),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = Icons.Rounded.Description,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.size(32.dp),
                    )
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = if (entryCount == 0) "Your vault is ready" else "Select a note to view",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = if (entryCount == 0) {
                    "Create an encrypted note or upload a file to get started."
                } else {
                    "Choose from the dropdown above or search across $entryCount encrypted note(s)."
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.height(18.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                if (entryCount > 0) {
                    FilledTonalButton(onClick = onOpenSearch) {
                        Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Search Notes")
                    }
                }
                if (!isOffline) {
                    Button(onClick = onCreateNote) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("New Note")
                    }
                }
            }
        }
    }
}

@Composable
private fun NewNoteDialog(
    sensitive: Boolean,
    onConfirm: (name: String, notePassword: String?) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val extended = LocalENotesExtendedColors.current

    fun submit() {
        val trimmed = name.trim()
        if (trimmed.isEmpty()) {
            error = "Please enter a note name."
            return
        }
        if (sensitive) {
            val pwdErr = SensitiveNote.validateNotePassword(password)
            if (pwdErr != null) {
                error = pwdErr
                return
            }
            if (password != confirmPassword) {
                error = "The two note passwords do not match."
                return
            }
        }
        onConfirm(trimmed, if (sensitive) password else null)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = if (sensitive) Icons.Rounded.Lock else Icons.Rounded.Add,
                contentDescription = null,
                tint = if (sensitive) extended.sensitive else MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text(if (sensitive) "New Sensitive Note" else "New Note") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (sensitive) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = extended.sensitiveContainer,
                    ) {
                        Text(
                            text = "Locked with its own extra password (min 8 chars). Cannot be recovered if forgotten.",
                            style = MaterialTheme.typography.bodySmall,
                            color = extended.onSensitiveContainer,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }
                SecureOutlinedTextField(
                    value = name,
                    onValueChange = {
                        name = it
                        error = null
                    },
                    label = { Text("Note name") },
                    isPassword = false,
                    singleLine = true,
                    imeAction = if (sensitive) ImeAction.Next else ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { if (!sensitive) submit() }),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (sensitive) {
                    SecureOutlinedTextField(
                        value = password,
                        onValueChange = {
                            password = it
                            error = null
                        },
                        label = { Text("Note password (8+ chars)") },
                        isPassword = true,
                        passwordVisible = passwordVisible,
                        onTogglePasswordVisibility = { passwordVisible = !passwordVisible },
                        singleLine = true,
                        imeAction = ImeAction.Next,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    SecureOutlinedTextField(
                        value = confirmPassword,
                        onValueChange = {
                            confirmPassword = it
                            error = null
                        },
                        label = { Text("Confirm note password") },
                        isPassword = true,
                        passwordVisible = passwordVisible,
                        onTogglePasswordVisibility = { passwordVisible = !passwordVisible },
                        singleLine = true,
                        imeAction = ImeAction.Done,
                        keyboardActions = KeyboardActions(onDone = { submit() }),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (error != null) {
                    Text(
                        text = error!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = { submit() }) {
                Text("Create")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun SensitiveNoteUnlockDialog(
    noteName: String,
    error: String?,
    onUnlock: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    val extended = LocalENotesExtendedColors.current

    AlertDialog(
        onDismissRequest = onCancel,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Lock,
                contentDescription = null,
                tint = extended.sensitive,
            )
        },
        title = { Text("Unlock Sensitive Note") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Enter the note password for \"$noteName\".",
                    style = MaterialTheme.typography.bodyMedium,
                )
                SecureOutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Note password") },
                    isPassword = true,
                    passwordVisible = visible,
                    onTogglePasswordVisibility = { visible = !visible },
                    isError = error != null,
                    singleLine = true,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(
                        onDone = { if (password.isNotEmpty()) onUnlock(password) },
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (error != null) {
                    Text(
                        text = error,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onUnlock(password) },
                enabled = password.isNotEmpty(),
            ) {
                Text("Unlock")
            }
        },
        dismissButton = {
            TextButton(onClick = onCancel) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun RenameNoteDialog(
    currentName: String,
    onRename: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var newName by remember(currentName) { mutableStateOf(currentName) }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.DriveFileRenameOutline, contentDescription = null) },
        title = { Text("Rename Note") },
        text = {
            SecureOutlinedTextField(
                value = newName,
                onValueChange = { newName = it },
                label = { Text("New name") },
                isPassword = false,
                singleLine = true,
                imeAction = ImeAction.Done,
                keyboardActions = KeyboardActions(
                    onDone = { if (newName.trim().isNotEmpty()) onRename(newName.trim()) },
                ),
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            Button(
                onClick = { onRename(newName.trim()) },
                enabled = newName.trim().isNotEmpty() && newName.trim() != currentName,
            ) {
                Text("Rename")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun UnsavedChangesDialog(
    message: String,
    onSave: () -> Unit,
    onDiscard: () -> Unit,
    onCancel: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onCancel,
        icon = { Icon(Icons.Rounded.Edit, contentDescription = null) },
        title = { Text("Unsaved changes") },
        text = { Text(message) },
        confirmButton = {
            Button(onClick = onSave) {
                Text("Save")
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = onCancel) {
                    Text("Cancel")
                }
                TextButton(
                    onClick = onDiscard,
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Text("Discard")
                }
            }
        },
    )
}

@Composable
private fun WipeAppDataDialog(
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var masterPassword by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.DeleteForever,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
            )
        },
        title = { Text("Wipe all App Data?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "This permanently deletes your entire eNotes Manager folder (all notes, config, settings, and recovery codes) from Google Drive AND clears this device's offline vault. This cannot be undone!",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
                SecureOutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    label = { Text("Confirm with Master Password") },
                    isPassword = true,
                    passwordVisible = visible,
                    onTogglePasswordVisibility = { visible = !visible },
                    singleLine = true,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(
                        onDone = { if (masterPassword.isNotEmpty()) onConfirm(masterPassword) },
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(masterPassword) },
                enabled = masterPassword.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
            ) {
                Text("Wipe Everything")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

private fun sanitizeEditorInput(input: String): String =
    input.replace("\r\n", "\n")
        .replace('\r', '\n')
        .filter { ch -> ch == '\n' || ch == '\t' || !ch.isISOControl() }

private fun readSanitizedClipboardText(context: Context): String {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return ""
    val clip = cm.primaryClip ?: return ""
    if (clip.itemCount <= 0) return ""
    val item = clip.getItemAt(0)
    val raw = item.coerceToText(context)?.toString().orEmpty()
    if (raw.isEmpty()) return ""
    val stripped = if (raw.contains('<') && raw.contains('>')) {
        HtmlCodec.extractPlainText(raw).ifBlank { raw }
    } else {
        raw
    }
    return sanitizeEditorInput(stripped)
}

private fun decodeDataUrlBitmap(dataUrl: String): ImageBitmap? {
    val (_, bytes) = NoteExport.dataUrlToBytes(dataUrl) ?: return null
    val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: return null
    return bmp.asImageBitmap()
}

private fun formatDurationMs(ms: Int): String {
    val totalSeconds = (ms / 1000).coerceAtLeast(0)
    val mins = totalSeconds / 60
    val secs = totalSeconds % 60
    return String.format(Locale.US, "%d:%02d", mins, secs)
}

private fun formatByteSize(bytes: Long?): String {
    if (bytes == null || bytes < 0L) return "—"
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
        else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
    }
}

private fun formatTimestamp(epochMs: Long?): String {
    if (epochMs == null || epochMs <= 0L) return "never"
    return runCatching {
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(epochMs))
    }.getOrDefault("recently")
}
