package com.ddastoor.enotesmgr.ui.main

import android.content.ClipboardManager
import android.content.Context
import android.graphics.BitmapFactory
import android.media.MediaPlayer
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
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.FormatListBulleted
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.Redo
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AddPhotoAlternate
import androidx.compose.material.icons.rounded.AudioFile
import androidx.compose.material.icons.rounded.CalendarToday
import androidx.compose.material.icons.rounded.CheckBox
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDone
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.DriveFileRenameOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FormatBold
import androidx.compose.material.icons.rounded.FormatItalic
import androidx.compose.material.icons.rounded.FormatUnderlined
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Menu
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PhonelinkErase
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.PostAdd
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarBorder
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.ZoomIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DrawerValue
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
import androidx.compose.material3.rememberDrawerState
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.richtext.FindMatch
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.newBlockId
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.search.SearchDialog
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.ui.theme.NoteFontScale
import com.ddastoor.enotesmgr.ui.tools.PasswordGeneratorDialog
import com.ddastoor.enotesmgr.ui.tools.TemplatePickerDialog
import com.ddastoor.enotesmgr.viewmodel.NoteViewMode
import com.ddastoor.enotesmgr.viewmodel.OpenNoteState
import com.ddastoor.enotesmgr.viewmodel.RevisionsDialogState
import com.ddastoor.enotesmgr.viewmodel.UnsavedChoice
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import java.io.File
import java.io.RandomAccessFile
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    onPickUploadFile: (sensitive: Boolean) -> Unit,
    onPickInlineImage: () -> Unit,
    onPickInlineAudio: () -> Unit,
    onSaveExportedNote: (ExportedNote) -> Unit,
    onOpenDecryptSensitive: () -> Unit,
    onConnectSync: () -> Unit,
) {
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val extended = LocalENotesExtendedColors.current

    // Modal & dialog flags
    var showSearchDialog by rememberSaveable { mutableStateOf(false) }
    var showNewNoteDialog by rememberSaveable { mutableStateOf(false) }
    var newNoteSensitive by rememberSaveable { mutableStateOf(false) }
    var showRenameDialog by rememberSaveable { mutableStateOf(false) }
    var showDeleteDialog by rememberSaveable { mutableStateOf(false) }
    var showInfoSheet by rememberSaveable { mutableStateOf(false) }
    var showPasswordGenerator by rememberSaveable { mutableStateOf(false) }
    var showTemplatePicker by rememberSaveable { mutableStateOf(false) }
    var showWipeDataDialog by rememberSaveable { mutableStateOf(false) }
    var showForgetDeviceDialog by rememberSaveable { mutableStateOf(false) }
    var showRecoveryConfirmDialog by rememberSaveable { mutableStateOf(false) }
    var fullscreenZoomDataUrl by remember { mutableStateOf<String?>(null) }

    // Local unsaved-changes guard for actions leaving Main or replacing the current note
    var localGuardedPrompt by remember { mutableStateOf<LocalGuardedPrompt?>(null) }
    var pendingPostSaveAction by remember { mutableStateOf<(() -> Unit)?>(null) }

    val openNote = uiState.openNote
    val isOnlineMode = !uiState.isOffline
    val hasNote = openNote != null
    val isRichText = openNote?.viewMode == NoteViewMode.RICH_TEXT
    val isEditing = openNote?.editMode == true
    val isMedia = openNote?.isMediaNote == true

    // Complete deferred local action once a requested Save finishes cleanly
    LaunchedEffect(uiState.busyMessage, openNote?.isDirty, pendingPostSaveAction) {
        val pending = pendingPostSaveAction ?: return@LaunchedEffect
        if (uiState.busyMessage == null && (openNote == null || !openNote.isDirty)) {
            pendingPostSaveAction = null
            pending()
        }
    }

    fun guardUnsaved(
        message: String,
        action: () -> Unit,
    ) {
        if (viewModel.hasUnsavedChanges()) {
            localGuardedPrompt = LocalGuardedPrompt(message = message, action = action)
        } else {
            action()
        }
    }

    fun exportCurrentNote() {
        val exported = viewModel.buildCurrentNoteExport() ?: return
        onSaveExportedNote(exported)
        viewModel.consumeExportedNote()
    }

    // Intercept system Back gesture while editing with unsaved changes
    BackHandler(enabled = isEditing && viewModel.hasUnsavedChanges()) {
        viewModel.toggleEditMode()
    }

    val sortedEntries = remember(uiState.entries, uiState.pinnedIds) {
        val pins = uiState.pinnedIds
        uiState.entries.sortedWith(
            compareByDescending<DriveFileEntry> { it.id in pins }
                .thenBy { it.name.lowercase() },
        )
    }

    ModalNavigationDrawer(
        drawerState = drawerState,
        drawerContent = {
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
                                    text = if (uiState.isOffline) "Offline Read-Only" else "Connected to Drive",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (uiState.isOffline) extended.onSensitiveContainer else MaterialTheme.colorScheme.onSecondaryContainer,
                                )
                            }
                        }
                    }

                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

                    // Tools & Vault Actions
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
                                scope.launch { drawerState.close() }
                                guardUnsaved("You have unsaved changes. Save before generating recovery codes?") {
                                    showRecoveryConfirmDialog = true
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
                            scope.launch { drawerState.close() }
                            showPasswordGenerator = true
                        },
                        icon = { Icon(Icons.Rounded.Password, contentDescription = null) },
                        modifier = Modifier.padding(horizontal = 12.dp),
                    )

                    NavigationDrawerItem(
                        label = { Text("Decrypt .sensitive File") },
                        selected = false,
                        onClick = {
                            scope.launch { drawerState.close() }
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
                                scope.launch { drawerState.close() }
                                guardUnsaved("You have unsaved changes. Save before forgetting this device?") {
                                    showForgetDeviceDialog = true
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
                                scope.launch { drawerState.close() }
                                guardUnsaved("You have unsaved changes. Save before wiping app data?") {
                                    showWipeDataDialog = true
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
        },
    ) {
        Scaffold(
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
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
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
                    onOpenSearch = { showSearchDialog = true },
                    onRefresh = { viewModel.refreshCurrentNote() },
                    onNewNote = { sensitive ->
                        guardUnsaved("You have unsaved changes. Save before creating a new note?") {
                            newNoteSensitive = sensitive
                            showNewNoteDialog = true
                        }
                    },
                    onUploadFile = { sensitive ->
                        guardUnsaved("You have unsaved changes. Save before uploading a file?") {
                            onPickUploadFile(sensitive)
                        }
                    },
                    onExport = { exportCurrentNote() },
                    onSave = { viewModel.saveCurrentNote() },
                    onRename = { showRenameDialog = true },
                    onDelete = { showDeleteDialog = true },
                )

                // Clean Read-Only Bar (rich-text note open)
                if (openNote != null && isRichText) {
                    ReadOnlyActionBar(
                        openNote = openNote,
                        isOffline = uiState.isOffline,
                        onToggleEdit = { viewModel.toggleEditMode() },
                        onToggleFind = {
                            if (openNote.findOpen) viewModel.closeInNoteFind() else viewModel.openInNoteFind()
                        },
                        onToggleQuickCopy = { viewModel.toggleQuickCopyMode() },
                        onOpenInfo = { showInfoSheet = true },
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
                                onOpenSearch = { showSearchDialog = true },
                                onCreateNote = {
                                    newNoteSensitive = false
                                    showNewNoteDialog = true
                                },
                            )
                        }

                        openNote.viewMode == NoteViewMode.RICH_TEXT && openNote.quickCopyMode && !openNote.editMode -> {
                            QuickCopyLinesView(
                                blocks = openNote.blocks,
                                onCopyValue = { value, label ->
                                    viewModel.copySecret(text = value, label = label)
                                },
                                onCopyFullLine = { full ->
                                    viewModel.copySecret(text = full, label = "Copied line")
                                },
                            )
                        }

                        openNote.viewMode == NoteViewMode.RICH_TEXT && !openNote.editMode -> {
                            NativeRichTextReadOnlyView(
                                openNote = openNote,
                                fontScale = uiState.fontScale,
                                onRevealSecret = { key -> viewModel.revealSecretTemporarily(key) },
                                onCopySecret = { secret ->
                                    viewModel.copySecret(text = secret, label = "Copied secret")
                                },
                                onZoomImage = { dataUrl -> fullscreenZoomDataUrl = dataUrl },
                            )
                        }

                        openNote.viewMode == NoteViewMode.RICH_TEXT && openNote.editMode -> {
                            NativeRichTextEditorView(
                                openNote = openNote,
                                fontScale = uiState.fontScale,
                                onUpdateBlocks = { blocks -> viewModel.updateBlocks(blocks) },
                                onFocusBlock = { blockId -> viewModel.setFocusedBlockId(blockId) },
                                onUndo = { viewModel.undo() },
                                onRedo = { viewModel.redo() },
                                onInsertImage = onPickInlineImage,
                                onInsertAudio = onPickInlineAudio,
                                onInsertDate = {
                                    viewModel.insertTextIntoCurrentBlock(LocalDate.now().toString())
                                },
                                onOpenTemplates = { showTemplatePicker = true },
                                onOpenPasswordGen = { showPasswordGenerator = true },
                                onSanitizedPaste = {
                                    val pasted = readSanitizedClipboardText(context)
                                    if (pasted.isNotEmpty()) {
                                        viewModel.insertTextIntoCurrentBlock(pasted)
                                    }
                                },
                                onZoomImage = { dataUrl -> fullscreenZoomDataUrl = dataUrl },
                            )
                        }

                        else -> {
                            UploadedMediaViewer(
                                openNote = openNote,
                                maxOfflineMb = LocalVaultRepository.resolveMaxOfflineFileMb(uiState.settings),
                                onOpenInfo = { showInfoSheet = true },
                                onExport = { exportCurrentNote() },
                                onConnectSync = onConnectSync,
                                onZoomImage = { dataUrl -> fullscreenZoomDataUrl = dataUrl },
                            )
                        }
                    }
                }
            }
        }
    }

    // ---- Modals & Dialogs ---------------------------------------------------

    if (showSearchDialog) {
        SearchDialog(
            uiState = uiState,
            onSelectEntry = { entry -> viewModel.selectNote(entry) },
            onRunRamFullTextSearch = { query -> viewModel.runRamFullTextSearch(query) },
            onClearRamSearch = { viewModel.closeRamSearch() },
            onDismiss = { showSearchDialog = false },
        )
    }

    if (showNewNoteDialog) {
        NewNoteDialog(
            sensitive = newNoteSensitive,
            onConfirm = { name, pwd ->
                showNewNoteDialog = false
                viewModel.createNewNote(name = name, sensitive = newNoteSensitive, notePassword = pwd)
            },
            onDismiss = { showNewNoteDialog = false },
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

    if (showRenameDialog && openNote != null) {
        RenameNoteDialog(
            currentName = openNote.name,
            onRename = { newName ->
                showRenameDialog = false
                viewModel.renameCurrentNote(newName)
            },
            onDismiss = { showRenameDialog = false },
        )
    }

    if (showDeleteDialog && openNote != null) {
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            icon = {
                Icon(
                    imageVector = Icons.Rounded.Delete,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                )
            },
            title = { Text("Delete note?") },
            text = {
                Text("Permanently delete \"${openNote.name}\" from Google Drive and offline cache? This cannot be undone.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteDialog = false
                        viewModel.deleteCurrentNote()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text("Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteDialog = false }) {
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
    localGuardedPrompt?.let { prompt ->
        UnsavedChangesDialog(
            message = prompt.message,
            onSave = {
                val action = prompt.action
                localGuardedPrompt = null
                pendingPostSaveAction = action
                viewModel.saveCurrentNote()
            },
            onDiscard = {
                val action = prompt.action
                localGuardedPrompt = null
                viewModel.exitEditModeWithChoice(UnsavedChoice.DISCARD)
                action()
            },
            onCancel = { localGuardedPrompt = null },
        )
    }

    if (showInfoSheet && openNote != null) {
        NoteInfoActionsModal(
            openNote = openNote,
            uiState = uiState,
            onTogglePin = { viewModel.togglePinCurrentNote() },
            onAddTag = { tag -> viewModel.addTagToCurrentNote(tag) },
            onRemoveTag = { tag -> viewModel.removeTagFromCurrentNote(tag) },
            onExport = {
                showInfoSheet = false
                exportCurrentNote()
            },
            onOpenRevisions = {
                showInfoSheet = false
                viewModel.loadRevisionsForCurrentNote()
            },
            onDismiss = { showInfoSheet = false },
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

    if (showPasswordGenerator) {
        PasswordGeneratorDialog(
            canInsert = isRichText && isEditing,
            onCopy = { pwd ->
                viewModel.copySecret(text = pwd, label = "Copied password", seconds = 30)
            },
            onInsert = { pwd ->
                viewModel.insertTextIntoCurrentBlock(pwd)
                showPasswordGenerator = false
            },
            onDismiss = { showPasswordGenerator = false },
        )
    }

    if (showTemplatePicker) {
        TemplatePickerDialog(
            onSelect = { templateHtml ->
                viewModel.insertTemplate(templateHtml)
                showTemplatePicker = false
            },
            onDismiss = { showTemplatePicker = false },
        )
    }

    if (showForgetDeviceDialog) {
        AlertDialog(
            onDismissRequest = { showForgetDeviceDialog = false },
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
                        showForgetDeviceDialog = false
                        viewModel.forgetThisDevice()
                    },
                ) {
                    Text("Forget Device")
                }
            },
            dismissButton = {
                TextButton(onClick = { showForgetDeviceDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (showRecoveryConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showRecoveryConfirmDialog = false },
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
                        showRecoveryConfirmDialog = false
                        viewModel.regenerateRecoveryCodes()
                    },
                ) {
                    Text("Generate Codes")
                }
            },
            dismissButton = {
                TextButton(onClick = { showRecoveryConfirmDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (showWipeDataDialog) {
        WipeAppDataDialog(
            onConfirm = { masterPwd ->
                showWipeDataDialog = false
                viewModel.wipeAllAppData(masterPwd)
            },
            onDismiss = { showWipeDataDialog = false },
        )
    }

    fullscreenZoomDataUrl?.let { dataUrl ->
        FullscreenImageZoomDialog(
            dataUrl = dataUrl,
            onDismiss = { fullscreenZoomDataUrl = null },
        )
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
    val canDownload = hasNote &&
        (!uiState.isOffline || openNote!!.cached) &&
        openNote!!.viewMode != NoteViewMode.OFFLINE_NOT_CACHED
    val canSave = isOnlineMode && isRichText && isEditing
    val canRename = isOnlineMode && hasNote && (isMedia || isEditing)
    val canDelete = isOnlineMode && hasNote && (isMedia || isEditing)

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
                    enabled = isOnlineMode,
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
                    enabled = isOnlineMode,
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
    onToggleEdit: () -> Unit,
    onToggleFind: () -> Unit,
    onToggleQuickCopy: () -> Unit,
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
                isOffline -> "🔒 Read-Only (Offline)"
                openNote.editMode -> if (openNote.isDirty) "✏️ Editing • · Done" else "✏️ Editing · Done"
                else -> "🔒 Read-Only · Edit"
            }
            val modeBg = when {
                isOffline -> extended.sensitiveContainer
                openNote.editMode -> MaterialTheme.colorScheme.primaryContainer
                else -> MaterialTheme.colorScheme.secondaryContainer
            }
            val modeFg = when {
                isOffline -> extended.onSensitiveContainer
                openNote.editMode -> MaterialTheme.colorScheme.onPrimaryContainer
                else -> MaterialTheme.colorScheme.onSecondaryContainer
            }
            Surface(
                onClick = onToggleEdit,
                enabled = !isOffline,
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

            // Copy Lines (Read-Only mode only)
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
                    label = { Text("Copy Lines") },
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
// One-Tap Quick-Copy View
// ============================================================================

@Composable
private fun QuickCopyLinesView(
    blocks: List<NoteBlock>,
    onCopyValue: (value: String, label: String) -> Unit,
    onCopyFullLine: (fullText: String) -> Unit,
) {
    val lines = remember(blocks) { HtmlCodec.extractQuickCopyLines(blocks) }
    val extended = LocalENotesExtendedColors.current

    if (lines.isEmpty()) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "No copyable lines found in this note.",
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
                text = "Tap Copy for one-tap secret copy (auto-clears clipboard in 30s).",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 2.dp),
            )
        }
        itemsIndexed(lines, key = { idx, _ -> "qc_$idx" }) { _, line ->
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
                                .clickable {
                                    onCopyValue(line.value, "Copied ${line.label}")
                                }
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
                                    text = line.valueDisplay,
                                    style = MaterialTheme.typography.bodyLarge.copy(
                                        fontFamily = if (line.valueMasked) FontFamily.Monospace else FontFamily.SansSerif,
                                    ),
                                    color = if (line.valueMasked) {
                                        extended.hintAccent
                                    } else {
                                        MaterialTheme.colorScheme.onSurface
                                    },
                                )
                            }
                            Spacer(modifier = Modifier.width(8.dp))
                            FilledTonalButton(
                                onClick = { onCopyValue(line.value, "Copied ${line.label}") },
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Copy")
                            }
                            Spacer(modifier = Modifier.width(4.dp))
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
                                text = line.displayText,
                                style = MaterialTheme.typography.bodyLarge.copy(
                                    fontFamily = if (line.hasSecret) FontFamily.Monospace else FontFamily.SansSerif,
                                ),
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            FilledTonalButton(
                                onClick = { onCopyFullLine(line.fullText) },
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Copy")
                            }
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// Pure Native Compose Rich-Text Read-Only Viewer (ZERO WebView)
// ============================================================================

@Composable
private fun NativeRichTextReadOnlyView(
    openNote: OpenNoteState,
    fontScale: NoteFontScale,
    onRevealSecret: (String) -> Unit,
    onCopySecret: (String) -> Unit,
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
            items(openNote.blocks, key = { it.id }) { block ->
                val blockMatches = indexedMatchesByBlock[block.id].orEmpty()
                ReadOnlyBlockItem(
                    block = block,
                    fontScale = fontScale,
                    blockMatches = blockMatches,
                    activeFindIndex = openNote.activeFindIndex,
                    revealedSecretKeys = openNote.revealedSecretKeys,
                    onRevealSecret = onRevealSecret,
                    onCopySecret = onCopySecret,
                    onZoomImage = onZoomImage,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReadOnlyBlockItem(
    block: NoteBlock,
    fontScale: NoteFontScale,
    blockMatches: List<IndexedValue<FindMatch>>,
    activeFindIndex: Int,
    revealedSecretKeys: Set<String>,
    onRevealSecret: (String) -> Unit,
    onCopySecret: (String) -> Unit,
    onZoomImage: (String) -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val monoBg = MaterialTheme.colorScheme.surfaceVariant
    val findHighlightBg = MaterialTheme.colorScheme.secondaryContainer
    val activeFindHighlightBg = extended.sensitiveContainer
    val activeFindHighlightFg = extended.onSensitiveContainer

    when (block) {
        is NoteBlock.ParagraphBlock -> {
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
                    blockMatches = blockMatches,
                    activeFindIndex = activeFindIndex,
                    findHighlightBg = findHighlightBg,
                    activeFindHighlightBg = activeFindHighlightBg,
                    activeFindHighlightFg = activeFindHighlightFg,
                    revealedSecretKeys = revealedSecretKeys,
                    onRevealSecret = onRevealSecret,
                    onCopySecret = onCopySecret,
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
                        blockMatches = blockMatches,
                        activeFindIndex = activeFindIndex,
                        findHighlightBg = findHighlightBg,
                        activeFindHighlightBg = activeFindHighlightBg,
                        activeFindHighlightFg = activeFindHighlightFg,
                        revealedSecretKeys = revealedSecretKeys,
                        onRevealSecret = onRevealSecret,
                        onCopySecret = onCopySecret,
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
                        blockMatches = blockMatches,
                        activeFindIndex = activeFindIndex,
                        findHighlightBg = findHighlightBg,
                        activeFindHighlightBg = activeFindHighlightBg,
                        activeFindHighlightFg = activeFindHighlightFg,
                        revealedSecretKeys = revealedSecretKeys,
                        onRevealSecret = onRevealSecret,
                        onCopySecret = onCopySecret,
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
    blockMatches: List<IndexedValue<FindMatch>>,
    activeFindIndex: Int,
    findHighlightBg: Color,
    activeFindHighlightBg: Color,
    activeFindHighlightFg: Color,
    revealedSecretKeys: Set<String>,
    onRevealSecret: (String) -> Unit,
    onCopySecret: (String) -> Unit,
) {
    val hasSecrets = remember(segments) { segments.any { it.isMasked } }

    if (!hasSecrets) {
        val annotated = remember(
            segments,
            blockMatches,
            activeFindIndex,
            monoBg,
            findHighlightBg,
            activeFindHighlightBg,
            activeFindHighlightFg,
        ) {
            buildAnnotatedString {
                for (seg in segments) {
                    withStyle(segmentToSpanStyle(seg, monoBg)) {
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

    // Mixed normal text + inline Tap-to-Reveal (10s) + Silent Copy chips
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
                    withStyle(segmentToSpanStyle(seg, monoBg)) {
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

        segments.forEachIndexed { segIndex, seg ->
            if (seg.isMasked) {
                flushNormalRun(runStart)
                val secretKey = "$blockId:$segIndex"
                val isRevealed = secretKey in revealedSecretKeys
                SecretSegmentChip(
                    segment = seg,
                    isRevealed = isRevealed,
                    textStyle = textStyle,
                    onToggleReveal = { onRevealSecret(secretKey) },
                    onSilentCopy = { onCopySecret(seg.text) },
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
                charCursor += seg.text.length
                runStart = charCursor
            } else {
                if (normalRun.isEmpty()) runStart = charCursor
                normalRun.add(seg)
                charCursor += seg.text.length
            }
        }
        flushNormalRun(runStart)
    }
}

@Composable
private fun SecretSegmentChip(
    segment: StyledSegment,
    isRevealed: Boolean,
    textStyle: androidx.compose.ui.text.TextStyle,
    onToggleReveal: () -> Unit,
    onSilentCopy: () -> Unit,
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
                text = if (isRevealed) segment.text else "••••••••",
                style = textStyle.copy(
                    fontFamily = if (segment.mono || !isRevealed) FontFamily.Monospace else textStyle.fontFamily,
                    fontWeight = if (segment.bold) FontWeight.Bold else textStyle.fontWeight,
                    fontStyle = if (segment.italic) FontStyle.Italic else FontStyle.Normal,
                    textDecoration = if (segment.underline) TextDecoration.Underline else null,
                ),
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(modifier = Modifier.width(4.dp))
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

private fun segmentToSpanStyle(segment: StyledSegment, monoBg: Color): SpanStyle = SpanStyle(
    fontWeight = if (segment.bold) FontWeight.Bold else null,
    fontStyle = if (segment.italic) FontStyle.Italic else null,
    textDecoration = if (segment.underline) TextDecoration.Underline else null,
    fontFamily = if (segment.mono) FontFamily.Monospace else null,
    background = if (segment.mono) monoBg else Color.Unspecified,
)

// ============================================================================
// Pure Native Compose Rich-Text Block Editor (Edit Mode)
// ============================================================================

@Composable
private fun NativeRichTextEditorView(
    openNote: OpenNoteState,
    fontScale: NoteFontScale,
    onUpdateBlocks: (List<NoteBlock>) -> Unit,
    onFocusBlock: (String) -> Unit,
    onUndo: () -> Unit,
    onRedo: () -> Unit,
    onInsertImage: () -> Unit,
    onInsertAudio: () -> Unit,
    onInsertDate: () -> Unit,
    onOpenTemplates: () -> Unit,
    onOpenPasswordGen: () -> Unit,
    onSanitizedPaste: () -> Unit,
    onZoomImage: (String) -> Unit,
) {
    val blocks = openNote.blocks
    val focusedId = openNote.focusedBlockId ?: blocks.firstOrNull()?.id
    val focusedBlock = blocks.firstOrNull { it.id == focusedId }
    val focusedSegments = blockSegmentsOf(focusedBlock)

    val isBoldActive = focusedSegments.isNotEmpty() && focusedSegments.all { it.bold }
    val isItalicActive = focusedSegments.isNotEmpty() && focusedSegments.all { it.italic }
    val isUnderlineActive = focusedSegments.isNotEmpty() && focusedSegments.all { it.underline }
    val isMonoActive = focusedSegments.isNotEmpty() && focusedSegments.all { it.mono }
    val isSecretActive = focusedSegments.isNotEmpty() && focusedSegments.any { it.isMasked }
    val isBulletActive = focusedBlock is NoteBlock.BulletBlock
    val isChecklistActive = focusedBlock is NoteBlock.ChecklistBlock

    fun mutateFocusedBlock(transform: (NoteBlock) -> NoteBlock) {
        val current = blocks.toMutableList()
        val idx = current.indexOfFirst { it.id == focusedId }.takeIf { it >= 0 } ?: current.lastIndex
        if (idx < 0) return
        current[idx] = transform(current[idx])
        onUpdateBlocks(current)
    }

    fun toggleFocusedStyle(
        predicate: (StyledSegment) -> Boolean,
        applyFlag: (StyledSegment, Boolean) -> StyledSegment,
    ) {
        mutateFocusedBlock { blk ->
            val segs = blockSegmentsOf(blk)
            if (segs.isEmpty()) return@mutateFocusedBlock blk
            val turnOn = !segs.all(predicate)
            val updated = segs.map { applyFlag(it, turnOn) }
            withSegmentsOf(blk, updated)
        }
    }

    fun toggleBulletOnFocused() {
        val current = blocks.toMutableList()
        val idx = current.indexOfFirst { it.id == focusedId }
        if (idx < 0) {
            val added = NoteBlock.BulletBlock(id = newBlockId(), segments = emptyList())
            current.add(added)
            onUpdateBlocks(current)
            onFocusBlock(added.id)
            return
        }
        when (val blk = current[idx]) {
            is NoteBlock.BulletBlock -> {
                current[idx] = NoteBlock.ParagraphBlock(id = blk.id, segments = blk.segments)
            }
            is NoteBlock.ParagraphBlock -> {
                current[idx] = NoteBlock.BulletBlock(id = blk.id, segments = blk.segments)
            }
            is NoteBlock.ChecklistBlock -> {
                current[idx] = NoteBlock.BulletBlock(id = blk.id, segments = blk.segments)
            }
            else -> {
                val added = NoteBlock.BulletBlock(id = newBlockId(), segments = emptyList())
                current.add(idx + 1, added)
                onFocusBlock(added.id)
            }
        }
        onUpdateBlocks(current)
    }

    fun toggleChecklistOnFocused() {
        val current = blocks.toMutableList()
        val idx = current.indexOfFirst { it.id == focusedId }
        if (idx < 0) {
            val added = NoteBlock.ChecklistBlock(id = newBlockId(), checked = false, segments = emptyList())
            current.add(added)
            onUpdateBlocks(current)
            onFocusBlock(added.id)
            return
        }
        when (val blk = current[idx]) {
            is NoteBlock.ChecklistBlock -> {
                current[idx] = NoteBlock.ParagraphBlock(id = blk.id, segments = blk.segments)
            }
            is NoteBlock.ParagraphBlock -> {
                current[idx] = NoteBlock.ChecklistBlock(id = blk.id, checked = false, segments = blk.segments)
            }
            is NoteBlock.BulletBlock -> {
                current[idx] = NoteBlock.ChecklistBlock(id = blk.id, checked = false, segments = blk.segments)
            }
            else -> {
                val added = NoteBlock.ChecklistBlock(id = newBlockId(), checked = false, segments = emptyList())
                current.add(idx + 1, added)
                onFocusBlock(added.id)
            }
        }
        onUpdateBlocks(current)
    }

    fun toggleSecretOnFocused() {
        mutateFocusedBlock { blk ->
            val segs = blockSegmentsOf(blk)
            if (segs.isEmpty()) {
                return@mutateFocusedBlock withSegmentsOf(
                    blk,
                    listOf(StyledSegment(text = "secret", secret = true, pipeSecret = true)),
                )
            }
            val anyMasked = segs.any { it.isMasked }
            if (anyMasked) {
                return@mutateFocusedBlock withSegmentsOf(
                    blk,
                    segs.map { it.copy(secret = false, pipeSecret = false) },
                )
            }
            // If Key: Value line, mask only the value part so label remains readable!
            val full = segs.joinToString("") { it.text }
            val colonIdx = full.indexOf(':')
            if (colonIdx in 1 until (full.length - 1)) {
                val prefix = full.substring(0, colonIdx + 1)
                val rest = full.substring(colonIdx + 1)
                val leadingSpaces = rest.takeWhile { it.isWhitespace() }
                val value = rest.drop(leadingSpaces.length)
                if (value.isNotEmpty()) {
                    val baseStyle = segs.first()
                    return@mutateFocusedBlock withSegmentsOf(
                        blk,
                        listOf(
                            baseStyle.copy(text = prefix + leadingSpaces, secret = false, pipeSecret = false),
                            StyledSegment(
                                text = value,
                                mono = baseStyle.mono,
                                secret = true,
                                pipeSecret = true,
                            ),
                        ),
                    )
                }
            }
            withSegmentsOf(blk, segs.map { it.copy(secret = true, pipeSecret = true) })
        }
    }

    fun addBlockAtEnd(kind: String) {
        val newBlk: NoteBlock = when (kind) {
            "bullet" -> NoteBlock.BulletBlock(id = newBlockId(), segments = emptyList())
            "checklist" -> NoteBlock.ChecklistBlock(id = newBlockId(), checked = false, segments = emptyList())
            else -> NoteBlock.ParagraphBlock(id = newBlockId(), segments = emptyList())
        }
        onUpdateBlocks(blocks + newBlk)
        onFocusBlock(newBlk.id)
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // Compact Horizontal Formatting Bar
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
                    active = isBoldActive,
                    onClick = { toggleFocusedStyle({ it.bold }) { s, v -> s.copy(bold = v) } },
                )
                FormatIconButton(
                    icon = Icons.Rounded.FormatItalic,
                    contentDescription = "Italic",
                    active = isItalicActive,
                    onClick = { toggleFocusedStyle({ it.italic }) { s, v -> s.copy(italic = v) } },
                )
                FormatIconButton(
                    icon = Icons.Rounded.FormatUnderlined,
                    contentDescription = "Underline",
                    active = isUnderlineActive,
                    onClick = { toggleFocusedStyle({ it.underline }) { s, v -> s.copy(underline = v) } },
                )
                FormatIconButton(
                    icon = Icons.Rounded.Code,
                    contentDescription = "Monospace",
                    active = isMonoActive,
                    onClick = { toggleFocusedStyle({ it.mono }) { s, v -> s.copy(mono = v) } },
                )
                FormatDivider()
                FormatIconButton(
                    icon = Icons.AutoMirrored.Rounded.FormatListBulleted,
                    contentDescription = "Bullet list",
                    active = isBulletActive,
                    onClick = { toggleBulletOnFocused() },
                )
                FormatIconButton(
                    icon = Icons.Rounded.CheckBox,
                    contentDescription = "Checklist",
                    active = isChecklistActive,
                    onClick = { toggleChecklistOnFocused() },
                )
                FormatDivider()
                FormatIconButton(
                    icon = Icons.Rounded.AddPhotoAlternate,
                    contentDescription = "Insert image",
                    onClick = onInsertImage,
                )
                FormatIconButton(
                    icon = Icons.Rounded.AudioFile,
                    contentDescription = "Insert audio",
                    onClick = onInsertAudio,
                )
                FormatTextButton(
                    label = "YYYY-MM-DD",
                    icon = Icons.Rounded.CalendarToday,
                    onClick = onInsertDate,
                )
                FormatTextButton(
                    label = "Template",
                    icon = Icons.Rounded.PostAdd,
                    onClick = onOpenTemplates,
                )
                FormatTextButton(
                    label = "🙈 Secret",
                    active = isSecretActive,
                    onClick = { toggleSecretOnFocused() },
                )
                FormatTextButton(
                    label = "🔑 Password",
                    onClick = onOpenPasswordGen,
                )
                FormatTextButton(
                    label = "Paste",
                    icon = Icons.Rounded.ContentPaste,
                    onClick = onSanitizedPaste,
                )
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Block-level Native Editor List
        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            itemsIndexed(blocks, key = { _, blk -> blk.id }) { index, block ->
                EditableBlockRow(
                    block = block,
                    isFocused = block.id == focusedId,
                    fontScale = fontScale,
                    canRemove = blocks.size > 1 || block is NoteBlock.ImageEmbedBlock || block is NoteBlock.AudioEmbedBlock,
                    onFocus = { onFocusBlock(block.id) },
                    onTextChanged = { newText ->
                        val sanitizedText = sanitizeEditorInput(newText)
                        val lines = sanitizedText.split('\n')
                        val updated = blocks.toMutableList()
                        val prevSegments = blockSegmentsOf(block)
                        if (lines.size <= 1) {
                            val newSegs = parseEditableTextToSegments(sanitizedText, prevSegments)
                            updated[index] = withSegmentsOf(block, newSegs)
                            onUpdateBlocks(updated)
                        } else {
                            val firstSegs = parseEditableTextToSegments(lines.first(), prevSegments)
                            updated[index] = withSegmentsOf(block, firstSegs)
                            var lastCreatedId = block.id
                            for (lineIdx in 1 until lines.size) {
                                val segs = parseEditableTextToSegments(lines[lineIdx], emptyList())
                                val nextBlock: NoteBlock = when (block) {
                                    is NoteBlock.BulletBlock -> NoteBlock.BulletBlock(
                                        id = newBlockId(),
                                        segments = segs,
                                    )
                                    is NoteBlock.ChecklistBlock -> NoteBlock.ChecklistBlock(
                                        id = newBlockId(),
                                        checked = false,
                                        segments = segs,
                                    )
                                    else -> NoteBlock.ParagraphBlock(
                                        id = newBlockId(),
                                        segments = segs,
                                    )
                                }
                                updated.add(index + lineIdx, nextBlock)
                                lastCreatedId = nextBlock.id
                            }
                            onUpdateBlocks(updated)
                            onFocusBlock(lastCreatedId)
                        }
                    },
                    onToggleChecklist = { checked ->
                        if (block is NoteBlock.ChecklistBlock) {
                            val updated = blocks.toMutableList()
                            updated[index] = block.copy(checked = checked)
                            onUpdateBlocks(updated)
                        }
                    },
                    onRemoveBlock = {
                        val updated = blocks.toMutableList()
                        updated.removeAt(index)
                        if (updated.isEmpty()) {
                            updated.add(NoteBlock.ParagraphBlock(id = newBlockId(), segments = emptyList()))
                        }
                        onUpdateBlocks(updated)
                    },
                    onZoomImage = onZoomImage,
                )
            }

            item(key = "editor_add_controls") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp, bottom = 32.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { addBlockAtEnd("paragraph") },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Paragraph", style = MaterialTheme.typography.labelMedium)
                    }
                    OutlinedButton(
                        onClick = { addBlockAtEnd("bullet") },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Icon(
                            Icons.AutoMirrored.Rounded.FormatListBulleted,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Bullet", style = MaterialTheme.typography.labelMedium)
                    }
                    OutlinedButton(
                        onClick = { addBlockAtEnd("checklist") },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Icon(Icons.Rounded.CheckBox, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Checklist", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }
    }
}

@Composable
private fun EditableBlockRow(
    block: NoteBlock,
    isFocused: Boolean,
    fontScale: NoteFontScale,
    canRemove: Boolean,
    onFocus: () -> Unit,
    onTextChanged: (String) -> Unit,
    onToggleChecklist: (Boolean) -> Unit,
    onRemoveBlock: () -> Unit,
    onZoomImage: (String) -> Unit,
) {
    when (block) {
        is NoteBlock.ImageEmbedBlock -> {
            InlineImageCard(
                dataUrl = block.dataUrl,
                alt = block.alt,
                showDelete = true,
                onDelete = onRemoveBlock,
                onTapZoom = { onZoomImage(block.dataUrl) },
            )
        }

        is NoteBlock.AudioEmbedBlock -> {
            NativeAudioPlayerCard(
                dataUrl = block.dataUrl,
                title = "Embedded Audio",
                showDelete = true,
                onDelete = onRemoveBlock,
            )
        }

        is NoteBlock.ParagraphBlock,
        is NoteBlock.BulletBlock,
        is NoteBlock.ChecklistBlock,
        -> {
            val segments = blockSegmentsOf(block)
            val editableText = remember(segments) { encodeSegmentsToEditableText(segments) }
            val styleSummary = remember(block, segments) { buildBlockStyleSummary(block, segments) }

            Surface(
                shape = RoundedCornerShape(14.dp),
                color = if (isFocused) {
                    MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.16f)
                } else {
                    MaterialTheme.colorScheme.surfaceContainerLowest
                },
                border = BorderStroke(
                    width = if (isFocused) 1.5.dp else 1.dp,
                    color = if (isFocused) {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)
                    } else {
                        MaterialTheme.colorScheme.outlineVariant
                    },
                ),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        when (block) {
                            is NoteBlock.BulletBlock -> {
                                Text(
                                    text = "•",
                                    fontSize = fontScale.bodySp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.padding(horizontal = 8.dp),
                                )
                            }
                            is NoteBlock.ChecklistBlock -> {
                                Checkbox(
                                    checked = block.checked,
                                    onCheckedChange = onToggleChecklist,
                                )
                            }
                            else -> Unit
                        }

                        SecureOutlinedTextField(
                            value = editableText,
                            onValueChange = onTextChanged,
                            modifier = Modifier
                                .weight(1f)
                                .onFocusChanged { focusState ->
                                    if (focusState.isFocused) onFocus()
                                },
                            placeholder = {
                                Text(
                                    text = when (block) {
                                        is NoteBlock.BulletBlock -> "Bullet item (wrap ||secret|| to mask)"
                                        is NoteBlock.ChecklistBlock -> "Checklist item..."
                                        else -> "Type text or ||secret||..."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            },
                            isPassword = false,
                            singleLine = false,
                            maxLines = 8,
                            imeAction = ImeAction.Default,
                        )

                        if (canRemove) {
                            IconButton(
                                onClick = onRemoveBlock,
                                modifier = Modifier.size(34.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = "Remove block",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    }

                    if (styleSummary.isNotEmpty()) {
                        Text(
                            text = styleSummary,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(start = 8.dp, top = 3.dp),
                        )
                    }
                }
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
    onOpenInfo: () -> Unit,
    onExport: () -> Unit,
    onConnectSync: () -> Unit,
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
            ) {
                val badgeText = when (openNote.viewMode) {
                    NoteViewMode.IMAGE -> "Image"
                    NoteViewMode.AUDIO -> "Audio"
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
                .padding(16.dp),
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
                        showDelete = false,
                        onDelete = {},
                        modifier = Modifier.fillMaxWidth(),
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
) {
    val context = LocalContext.current
    var mediaPlayer by remember(dataUrl) { mutableStateOf<MediaPlayer?>(null) }
    var tempFile by remember(dataUrl) { mutableStateOf<File?>(null) }
    var isPreparing by remember(dataUrl) { mutableStateOf(true) }
    var isPlaying by remember(dataUrl) { mutableStateOf(false) }
    var durationMs by remember(dataUrl) { mutableIntStateOf(0) }
    var positionMs by remember(dataUrl) { mutableIntStateOf(0) }
    var errorMessage by remember(dataUrl) { mutableStateOf<String?>(null) }

    // Prepare temp audio file and native MediaPlayer off the main thread
    LaunchedEffect(dataUrl) {
        isPreparing = true
        isPlaying = false
        errorMessage = null
        durationMs = 0
        positionMs = 0

        val prepared = withContext(Dispatchers.IO) {
            runCatching {
                val (mime, bytes) = NoteExport.dataUrlToBytes(dataUrl)
                    ?: throw IllegalArgumentException("Invalid audio payload")
                val ext = audioExtForMime(mime)
                val file = File.createTempFile("enotes_audio_", ".$ext", context.cacheDir)
                file.writeBytes(bytes)
                val mp = MediaPlayer().apply {
                    setDataSource(file.absolutePath)
                    prepare()
                }
                file to mp
            }.getOrNull()
        }

        if (prepared == null) {
            isPreparing = false
            errorMessage = "Could not load audio track."
        } else {
            val (file, mp) = prepared
            tempFile = file
            mediaPlayer = mp
            durationMs = mp.duration.coerceAtLeast(0)
            mp.setOnCompletionListener {
                isPlaying = false
                positionMs = 0
                runCatching { mp.seekTo(0) }
            }
            isPreparing = false
        }
    }

    // Track playback progress while playing
    LaunchedEffect(isPlaying, mediaPlayer) {
        val mp = mediaPlayer ?: return@LaunchedEffect
        while (isPlaying) {
            positionMs = runCatching { mp.currentPosition }.getOrDefault(positionMs)
            delay(200L)
        }
    }

    // Strictly release MediaPlayer and wipe temp audio file on dispose
    DisposableEffect(dataUrl) {
        onDispose {
            runCatching {
                val mp = mediaPlayer
                if (mp != null) {
                    if (mp.isPlaying) mp.stop()
                    mp.release()
                }
            }
            mediaPlayer = null
            tempFile?.let { file ->
                secureDeleteTempFile(file)
            }
            tempFile = null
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
                                    val mp = mediaPlayer ?: return@FilledTonalIconButton
                                    if (isPlaying) {
                                        runCatching { mp.pause() }
                                        isPlaying = false
                                    } else {
                                        runCatching { mp.start() }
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
                                        runCatching { mediaPlayer?.seekTo(target) }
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
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var tagInput by rememberSaveable { mutableStateOf("") }
    val isPinned = openNote.id in uiState.pinnedIds
    val noteTags = uiState.noteTagsMap[openNote.id].orEmpty()
    val isOffline = uiState.isOffline
    val extended = LocalENotesExtendedColors.current

    val offlineCacheStatus = when {
        !uiState.trustedDevice -> "Not synced (device not trusted)"
        openNote.cached -> "Cached locally (encrypted)"
        else -> "Not cached (exceeds offline limit)"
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
                            if (openNote.viewMode == NoteViewMode.RICH_TEXT) "richtext" else openNote.mediaMimeType ?: "file"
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
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(0.94f)
                .heightIn(min = 320.dp, max = 640.dp),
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
                    Text(
                        text = "Decrypted revision · ${preview.revision.modifiedTime ?: preview.revision.id}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                            .heightIn(max = 320.dp),
                    ) {
                        if (preview.isRichText) {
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
                    val orderedRevisions = remember(state.revisions) { state.revisions.reversed() }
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
    var name by rememberSaveable { mutableStateOf("") }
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

private val PIPE_SECRET_EDIT_RE = Regex("\\|\\|([^\\n|]+)\\|\\|")

private fun blockSegmentsOf(block: NoteBlock?): List<StyledSegment> = when (block) {
    is NoteBlock.ParagraphBlock -> block.segments
    is NoteBlock.BulletBlock -> block.segments
    is NoteBlock.ChecklistBlock -> block.segments
    else -> emptyList()
}

private fun withSegmentsOf(block: NoteBlock, segments: List<StyledSegment>): NoteBlock = when (block) {
    is NoteBlock.ParagraphBlock -> block.copy(segments = segments)
    is NoteBlock.BulletBlock -> block.copy(segments = segments)
    is NoteBlock.ChecklistBlock -> block.copy(segments = segments)
    else -> block
}

private fun encodeSegmentsToEditableText(segments: List<StyledSegment>): String = buildString {
    for (seg in segments) {
        if (seg.isMasked) {
            append("||").append(seg.text).append("||")
        } else {
            append(seg.text)
        }
    }
}

private fun parseEditableTextToSegments(
    text: String,
    previousSegments: List<StyledSegment>,
): List<StyledSegment> {
    if (text.isEmpty()) return emptyList()

    // Preserve uniform non-secret inline styles if the entire previous block shared them
    val nonMaskedPrev = previousSegments.filterNot { it.isMasked }
    val uniformBold = nonMaskedPrev.isNotEmpty() && nonMaskedPrev.all { it.bold }
    val uniformItalic = nonMaskedPrev.isNotEmpty() && nonMaskedPrev.all { it.italic }
    val uniformUnderline = nonMaskedPrev.isNotEmpty() && nonMaskedPrev.all { it.underline }
    val uniformMono = nonMaskedPrev.isNotEmpty() && nonMaskedPrev.all { it.mono }

    // Preserve a template-style bold label prefix (e.g. "Password:" followed by non-bold value)
    val boldLeadPrefix = previousSegments.firstOrNull()
        ?.takeIf { it.bold && !it.isMasked && previousSegments.size > 1 && !uniformBold }
        ?.text

    val out = ArrayList<StyledSegment>()

    fun appendPlainSpan(span: String, startInLine: Int) {
        if (span.isEmpty()) return
        if (
            startInLine == 0 &&
            boldLeadPrefix != null &&
            boldLeadPrefix.isNotEmpty() &&
            span.startsWith(boldLeadPrefix)
        ) {
            out.add(
                StyledSegment(
                    text = boldLeadPrefix,
                    bold = true,
                    italic = uniformItalic,
                    underline = uniformUnderline,
                    mono = uniformMono,
                ),
            )
            val tail = span.substring(boldLeadPrefix.length)
            if (tail.isNotEmpty()) {
                out.add(
                    StyledSegment(
                        text = tail,
                        bold = false,
                        italic = uniformItalic,
                        underline = uniformUnderline,
                        mono = uniformMono,
                    ),
                )
            }
        } else {
            out.add(
                StyledSegment(
                    text = span,
                    bold = uniformBold,
                    italic = uniformItalic,
                    underline = uniformUnderline,
                    mono = uniformMono,
                ),
            )
        }
    }

    var pos = 0
    for (match in PIPE_SECRET_EDIT_RE.findAll(text)) {
        val start = match.range.first
        if (start > pos) {
            appendPlainSpan(text.substring(pos, start), pos)
        }
        out.add(
            StyledSegment(
                text = match.groupValues[1],
                bold = uniformBold,
                italic = uniformItalic,
                underline = uniformUnderline,
                mono = uniformMono,
                secret = true,
                pipeSecret = true,
            ),
        )
        pos = match.range.last + 1
    }
    if (pos < text.length) {
        appendPlainSpan(text.substring(pos), pos)
    }
    return out
}

private fun buildBlockStyleSummary(block: NoteBlock, segments: List<StyledSegment>): String {
    val badges = mutableListOf<String>()
    if (block is NoteBlock.ParagraphBlock && block.headingLevel in 1..6) {
        badges.add("H${block.headingLevel}")
    }
    if (segments.isNotEmpty()) {
        if (segments.all { it.bold }) badges.add("Bold")
        if (segments.all { it.italic }) badges.add("Italic")
        if (segments.all { it.underline }) badges.add("Underline")
        if (segments.all { it.mono }) badges.add("Mono")
        if (segments.any { it.isMasked }) badges.add("🙈 Masked secret")
    }
    return badges.joinToString(" · ")
}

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

private fun audioExtForMime(mime: String): String = when (mime.lowercase()) {
    "audio/mpeg" -> "mp3"
    "audio/wav", "audio/x-wav" -> "wav"
    "audio/ogg" -> "ogg"
    "audio/mp4", "audio/x-m4a" -> "m4a"
    "audio/aac" -> "aac"
    "audio/flac" -> "flac"
    "audio/webm" -> "webm"
    else -> "m4a"
}

private fun secureDeleteTempFile(file: File) {
    runCatching {
        if (file.exists() && file.isFile) {
            val len = file.length()
            if (len in 1..4_194_304L) {
                RandomAccessFile(file, "rw").use { raf ->
                    val zeros = ByteArray(4096)
                    var remaining = len
                    raf.seek(0L)
                    while (remaining > 0L) {
                        val toWrite = minOf(remaining, zeros.size.toLong()).toInt()
                        raf.write(zeros, 0, toWrite)
                        remaining -= toWrite
                    }
                }
            }
            file.delete()
        }
    }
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
