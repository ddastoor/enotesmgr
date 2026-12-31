package com.ddastoor.enotesmgr.ui.tools

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.login.BatchLoginCandidate
import com.ddastoor.enotesmgr.core.login.LoginConfidence
import com.ddastoor.enotesmgr.core.login.LoginFieldSlot
import com.ddastoor.enotesmgr.core.login.LoginSourceBlock
import com.ddastoor.enotesmgr.core.login.ParsedLoginDraft
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.BatchLoginConverterState
import com.ddastoor.enotesmgr.viewmodel.InteractiveLoginConverterState

@Stable
private class InteractiveMapperUiHolder(initialSourceText: String) {
    var showPassword by mutableStateOf(false)
    var showHighlightBox by mutableStateOf(false)
    var sourceFieldValue by mutableStateOf(TextFieldValue(initialSourceText))
}

/**
 * Single-Note Interactive Login Converter modal (`#35` / `v17`).
 * Supports multi-login tabs, editable fields, 1-tap block assignment chips,
 * highlight-to-assign read-only text selection, Undo, Reset, and lossless original preservation.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun InteractiveLoginConverterDialog(
    state: InteractiveLoginConverterState,
    onSelectEntry: (Int) -> Unit,
    onAddEntry: () -> Unit,
    onRemoveEntry: (Int) -> Unit,
    onUpdateField: (Int, LoginFieldSlot, String) -> Unit,
    onAssignBlock: (Int, LoginFieldSlot) -> Unit,
    onAssignSelection: (String, LoginFieldSlot) -> Unit,
    onReturnBlockToNotes: (Int) -> Unit,
    onUndo: () -> Unit,
    onReset: () -> Unit,
    onTogglePreserveOriginal: (Boolean) -> Unit,
    onApply: () -> Unit,
    onDismiss: () -> Unit,
) {
    val mapper = state.mapperState ?: return
    val uiHolder = remember(state.noteId) { InteractiveMapperUiHolder(mapper.sourceText) }
    LaunchedEffect(mapper.sourceText) {
        if (uiHolder.sourceFieldValue.text != mapper.sourceText) {
            uiHolder.sourceFieldValue = TextFieldValue(mapper.sourceText)
        }
    }

    val activeIdx = mapper.activeEntryIndex.coerceIn(0, (mapper.entries.size - 1).coerceAtLeast(0))
    val activeEntry = mapper.entries.getOrNull(activeIdx) ?: ParsedLoginDraft()

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(12.dp),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = "Convert to Login Template",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = state.noteName,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Default.Close, contentDescription = "Close")
                        }
                    },
                    actions = {
                        IconButton(onClick = onUndo, enabled = mapper.canUndo) {
                            Icon(Icons.AutoMirrored.Filled.Undo, contentDescription = "Undo")
                        }
                        IconButton(onClick = onReset) {
                            Icon(Icons.Default.Refresh, contentDescription = "Reset to auto-detected")
                        }
                    },
                )
                HorizontalDivider()

                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    item { Spacer(modifier = Modifier.height(4.dp)) }

                    if (!state.error.isNullOrBlank()) {
                        item {
                            Surface(
                                color = MaterialTheme.colorScheme.errorContainer,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = state.error,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(12.dp),
                                )
                            }
                        }
                    }

                    // Multi-login tab bar
                    item {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            mapper.entries.forEachIndexed { idx, entry ->
                                val tabTitle = entry.label.ifBlank { "Login ${idx + 1}" }
                                FilterChip(
                                    selected = idx == activeIdx,
                                    onClick = { onSelectEntry(idx) },
                                    label = {
                                        Text(
                                            text = tabTitle,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.widthIn(max = 180.dp),
                                        )
                                    },
                                )
                            }
                            AssistChip(
                                onClick = onAddEntry,
                                label = { Text("+ Add Login") },
                                leadingIcon = {
                                    Icon(
                                        Icons.Default.Add,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                },
                            )
                        }
                    }

                    // Active Login editable form card
                    item {
                        ActiveLoginFieldsCard(
                            entryIndex = activeIdx,
                            entryCount = mapper.entries.size,
                            entry = activeEntry,
                            showPassword = uiHolder.showPassword,
                            onToggleShowPassword = { uiHolder.showPassword = !uiHolder.showPassword },
                            onUpdateField = { field, value -> onUpdateField(activeIdx, field, value) },
                            onRemoveEntry = { onRemoveEntry(activeIdx) },
                        )
                    }

                    // Highlight-to-assign toggle & read-only selectable box
                    item {
                        HighlightAssignSection(
                            expanded = uiHolder.showHighlightBox,
                            fieldValue = uiHolder.sourceFieldValue,
                            onToggleExpanded = { uiHolder.showHighlightBox = !uiHolder.showHighlightBox },
                            onValueChange = { updated ->
                                // Strictly read-only text: preserve original text while tracking selection!
                                uiHolder.sourceFieldValue = updated.copy(text = mapper.sourceText)
                            },
                            onAssignSelection = { selected, slot ->
                                onAssignSelection(selected, slot)
                            },
                        )
                    }

                    // 1-Tap source blocks mapper
                    item {
                        Text(
                            text = "Original Note Lines — 1-Tap Assign (${mapper.assignedCount}/${mapper.blocks.size} mapped)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }

                    items(mapper.blocks, key = { it.blockIndex }) { block ->
                        SourceBlockAssignCard(
                            block = block,
                            onAssign = { slot -> onAssignBlock(block.blockIndex, slot) },
                            onReturnToNotes = { onReturnBlockToNotes(block.blockIndex) },
                        )
                    }

                    // Preserve original toggle
                    item {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "Preserve original note lines",
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        text = "Keeps unassigned lines & original context safely under Notes.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Switch(
                                    checked = state.preserveVerbatimOriginal,
                                    onCheckedChange = onTogglePreserveOriginal,
                                )
                            }
                        }
                    }

                    item { Spacer(modifier = Modifier.height(8.dp)) }
                }

                // Sticky bottom action footer (wrap-safe on narrow screens & large font scales)
                HorizontalDivider()
                FlowRow(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        onClick = onDismiss,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = onApply,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text(
                            text = if (state.preserveVerbatimOriginal) {
                                "Convert & Preserve Original"
                            } else {
                                "Convert to Login"
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ActiveLoginFieldsCard(
    entryIndex: Int,
    entryCount: Int,
    entry: ParsedLoginDraft,
    showPassword: Boolean,
    onToggleShowPassword: () -> Unit,
    onUpdateField: (LoginFieldSlot, String) -> Unit,
    onRemoveEntry: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.25f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(
                        Icons.Default.Key,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Text(
                        text = "Login ${entryIndex + 1} Details",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (entryCount > 1) {
                    TextButton(
                        onClick = onRemoveEntry,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Icon(
                            Icons.Default.DeleteOutline,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Remove")
                    }
                }
            }

            SecureOutlinedTextField(
                value = entry.label,
                onValueChange = { onUpdateField(LoginFieldSlot.LABEL, it) },
                label = { Text("Label / Service Name") },
                isPassword = false,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            SecureOutlinedTextField(
                value = entry.website,
                onValueChange = { onUpdateField(LoginFieldSlot.WEBSITE, it) },
                label = { Text("Website / URL") },
                isPassword = false,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            SecureOutlinedTextField(
                value = entry.username,
                onValueChange = { onUpdateField(LoginFieldSlot.USERNAME, it) },
                label = { Text("Username / Email") },
                isPassword = false,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            SecureOutlinedTextField(
                value = entry.password,
                onValueChange = { onUpdateField(LoginFieldSlot.PASSWORD, it) },
                label = { Text("Password") },
                isPassword = true,
                passwordVisible = showPassword,
                onTogglePasswordVisibility = onToggleShowPassword,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            SecureOutlinedTextField(
                value = entry.totpRaw,
                onValueChange = { onUpdateField(LoginFieldSlot.TOTP, it) },
                label = { Text("2FA / TOTP Secret (Optional)") },
                placeholder = { Text("Base32 secret or otpauth:// URI") },
                supportingText = { Text("Base32 secret or otpauth:// URI") },
                isPassword = false,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HighlightAssignSection(
    expanded: Boolean,
    fieldValue: TextFieldValue,
    onToggleExpanded: () -> Unit,
    onValueChange: (TextFieldValue) -> Unit,
    onAssignSelection: (String, LoginFieldSlot) -> Unit,
) {
    val sel = fieldValue.selection
    val start = minOf(sel.start, sel.end).coerceIn(0, fieldValue.text.length)
    val end = maxOf(sel.start, sel.end).coerceIn(0, fieldValue.text.length)
    val selectedText = if (end > start) fieldValue.text.substring(start, end).trim() else ""

    Surface(
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Highlight-to-Assign Substring",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.weight(1f),
                )
                TextButton(
                    onClick = onToggleExpanded,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Text(if (expanded) "Hide Text" else "Highlight Text")
                }
            }
            if (expanded) {
                Text(
                    text = "Long-press & drag to highlight any word or token below, then tap a field button:",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 84.dp, max = 220.dp)
                            .verticalScroll(rememberScrollState())
                            .horizontalScroll(rememberScrollState()),
                    ) {
                        BasicTextField(
                            value = fieldValue,
                            onValueChange = onValueChange,
                            readOnly = true,
                            textStyle = TextStyle(
                                color = MaterialTheme.colorScheme.onSurface,
                                fontFamily = FontFamily.Monospace,
                                fontSize = MaterialTheme.typography.bodySmall.fontSize,
                            ),
                            cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                            modifier = Modifier
                                .widthIn(min = 240.dp)
                                .padding(10.dp),
                        )
                    }
                }
                if (selectedText.isNotEmpty()) {
                    Text(
                        text = "Mark selection as:",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        AssistChip(
                            onClick = { onAssignSelection(selectedText, LoginFieldSlot.WEBSITE) },
                            label = { Text("Website") },
                        )
                        AssistChip(
                            onClick = { onAssignSelection(selectedText, LoginFieldSlot.USERNAME) },
                            label = { Text("Username") },
                        )
                        AssistChip(
                            onClick = { onAssignSelection(selectedText, LoginFieldSlot.PASSWORD) },
                            label = { Text("Password") },
                        )
                        AssistChip(
                            onClick = { onAssignSelection(selectedText, LoginFieldSlot.TOTP) },
                            label = { Text("2FA") },
                        )
                        AssistChip(
                            onClick = { onAssignSelection(selectedText, LoginFieldSlot.EXTRA_NOTES) },
                            label = { Text("Extra Notes") },
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SourceBlockAssignCard(
    block: LoginSourceBlock,
    onAssign: (LoginFieldSlot) -> Unit,
    onReturnToNotes: () -> Unit,
) {
    val extColors = LocalENotesExtendedColors.current
    val assignedSummary = block.assignments.joinToString(", ") { a ->
        "Login ${a.entryIndex + 1} · ${a.field.wireName}"
    }
    val hasAssignment = block.assignments.isNotEmpty()

    Surface(
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(
            1.dp,
            if (hasAssignment) extColors.success.copy(alpha = 0.6f) else MaterialTheme.colorScheme.outlineVariant,
        ),
        color = if (hasAssignment) {
            extColors.success.copy(alpha = 0.14f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = if (block.isImage) "[Embedded Image — preserved in Notes]" else block.text.ifBlank { "(empty line)" },
                style = MaterialTheme.typography.bodySmall,
                fontFamily = if (!block.isImage) FontFamily.Monospace else FontFamily.Default,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )
            if (hasAssignment) {
                Text(
                    text = "Assigned: $assignedSummary",
                    style = MaterialTheme.typography.labelSmall,
                    color = extColors.success,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (!block.isImage && block.text.isNotBlank()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    AssistChip(onClick = { onAssign(LoginFieldSlot.WEBSITE) }, label = { Text("Website") })
                    AssistChip(onClick = { onAssign(LoginFieldSlot.USERNAME) }, label = { Text("Username") })
                    AssistChip(onClick = { onAssign(LoginFieldSlot.PASSWORD) }, label = { Text("Password") })
                    AssistChip(onClick = { onAssign(LoginFieldSlot.TOTP) }, label = { Text("2FA") })
                    if (hasAssignment) {
                        AssistChip(onClick = onReturnToNotes, label = { Text("Return to Notes") })
                    }
                }
            }
        }
    }
}

/**
 * Batch Login Converter Wizard modal (`#35` / `v17`).
 * Strictly skips locked Sensitive Notes & binary files, masks all passwords, and allows
 * opening any individual candidate in [InteractiveLoginConverterDialog].
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun BatchLoginConverterDialog(
    state: BatchLoginConverterState,
    onToggleSelect: (String) -> Unit,
    onSelectAll: (Boolean) -> Unit,
    onCustomizeCandidate: (String) -> Unit,
    onConvertSelected: () -> Unit,
    onDismiss: () -> Unit,
) {
    val report = state.report
    val selectedCount = state.selectedEntryIds.size
    val allSelected = report != null &&
        report.candidates.isNotEmpty() &&
        state.selectedEntryIds.size == report.candidates.size

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(14.dp),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = "Batch Convert Logins",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "Free-flowing credentials -> Login Template",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Default.Close, contentDescription = "Close")
                        }
                    },
                )
                HorizontalDivider()

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                ) {
                    when {
                        state.isScanning -> {
                            Column(
                                modifier = Modifier
                                    .align(Alignment.Center)
                                    .verticalScroll(rememberScrollState())
                                    .padding(24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                CircularProgressIndicator()
                                Text("Scanning unlocked notes in RAM...")
                            }
                        }

                        !state.error.isNullOrBlank() -> {
                            Column(
                                modifier = Modifier
                                    .align(Alignment.Center)
                                    .verticalScroll(rememberScrollState())
                                    .padding(24.dp),
                            ) {
                                Text(
                                    text = state.error,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }

                        report == null || report.candidates.isEmpty() -> {
                            Column(
                                modifier = Modifier
                                    .align(Alignment.Center)
                                    .verticalScroll(rememberScrollState())
                                    .padding(24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = "No unconverted login candidates found",
                                    style = MaterialTheme.typography.titleMedium,
                                )
                                if (report != null) {
                                    Text(
                                        text = "Scanned ${report.totalScanned} entries · " +
                                            "${report.skippedAlreadyStructuredCount} already structured · " +
                                            "${report.skippedSensitiveCount} locked Sensitive Notes skipped",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }

                        else -> {
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(horizontal = 16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                item { Spacer(modifier = Modifier.height(6.dp)) }

                                item {
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(12.dp),
                                            verticalArrangement = Arrangement.spacedBy(4.dp),
                                        ) {
                                            Text(
                                                text = "Found ${report.candidates.size} login candidate(s)",
                                                style = MaterialTheme.typography.titleSmall,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                            Text(
                                                text = "Locked Sensitive Notes skipped: ${report.skippedSensitiveCount} · " +
                                                    "Already structured: ${report.skippedAlreadyStructuredCount} · " +
                                                    "Binary files skipped: ${report.skippedBinaryCount}",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.End,
                                            ) {
                                                TextButton(
                                                    onClick = { onSelectAll(!allSelected) },
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                                ) {
                                                    Text(if (allSelected) "Deselect All" else "Select All")
                                                }
                                            }
                                        }
                                    }
                                }

                                items(report.candidates, key = { it.entryId }) { candidate ->
                                    BatchCandidateRow(
                                        candidate = candidate,
                                        selected = candidate.entryId in state.selectedEntryIds,
                                        onToggle = { onToggleSelect(candidate.entryId) },
                                        onCustomize = { onCustomizeCandidate(candidate.entryId) },
                                    )
                                }

                                item { Spacer(modifier = Modifier.height(8.dp)) }
                            }
                        }
                    }
                }

                HorizontalDivider()
                FlowRow(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        onClick = onDismiss,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = onConvertSelected,
                        enabled = selectedCount > 0 && !state.isConverting && !state.isScanning,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Convert Selected ($selectedCount)")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BatchCandidateRow(
    candidate: BatchLoginCandidate,
    selected: Boolean,
    onToggle: () -> Unit,
    onCustomize: () -> Unit,
) {
    val extColors = LocalENotesExtendedColors.current
    val badgeColor = when (candidate.confidence) {
        LoginConfidence.HIGH -> extColors.success
        LoginConfidence.MEDIUM -> extColors.sensitive
        LoginConfidence.LOW -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Checkbox(checked = selected, onCheckedChange = { onToggle() })
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(start = 4.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = candidate.entryName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = candidate.previewSummary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = candidate.confidence.name,
                        style = MaterialTheme.typography.labelSmall,
                        color = badgeColor,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.align(Alignment.CenterVertically),
                    )
                    OutlinedButton(
                        onClick = onCustomize,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Map")
                    }
                }
            }
        }
    }
}
