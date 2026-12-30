package com.ddastoor.enotesmgr.ui.main

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CalendarMonth
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentCut
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.media.VoiceMemoRecorder
import com.ddastoor.enotesmgr.core.media.VoiceMemoResult
import com.ddastoor.enotesmgr.core.pwgen.PasswordGenerator
import com.ddastoor.enotesmgr.core.smart.CharCellKind
import com.ddastoor.enotesmgr.core.smart.NoteHeading
import com.ddastoor.enotesmgr.core.smart.PasswordCandidateInfo
import com.ddastoor.enotesmgr.core.smart.WifiBlock
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import com.ddastoor.enotesmgr.core.totp.QrGenerator
import com.ddastoor.enotesmgr.data.model.NoteExpiryEntry
import com.ddastoor.enotesmgr.ui.components.QrCodeCard
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.CharacterGridState
import com.ddastoor.enotesmgr.viewmodel.ScratchpadSheetState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

/**
 * 10-second auto-closing indexed Character-Position Grid (#29) for banking / partial-character
 * password prompts ("enter 3rd, 7th, and 11th characters").
 * Strictly RAM-only (zero `rememberSaveable`), color-coded by character class.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CharacterGridDialog(
    state: CharacterGridState,
    shoulderSurfingMode: Boolean,
    onDismiss: () -> Unit,
    onConfirmPeek: () -> Unit = {},
) {
    val extended = LocalENotesExtendedColors.current
    var localPeekConfirmed by remember(state.label, state.cells.size, shoulderSurfingMode) {
        mutableStateOf(!shoulderSurfingMode && state.countdownStarted)
    }
    val peekConfirmed = if (shoulderSurfingMode) localPeekConfirmed else true

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 16.dp)
                .widthIn(max = 520.dp),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            Column(
                modifier = Modifier
                    .padding(20.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "#123 Character Positions",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = if (shoulderSurfingMode && !peekConfirmed) {
                                "Protected Secret • ${state.cells.size} chars"
                            } else {
                                "${state.label} • ${state.cells.size} chars"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Surface(
                        color = if (peekConfirmed) {
                            MaterialTheme.colorScheme.errorContainer
                        } else {
                            MaterialTheme.colorScheme.secondaryContainer
                        },
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text(
                            text = if (peekConfirmed) "${state.remainingSeconds}s" else "Waiting",
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = if (peekConfirmed) {
                                MaterialTheme.colorScheme.onErrorContainer
                            } else {
                                MaterialTheme.colorScheme.onSecondaryContainer
                            },
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                }

                // Legend
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    GridLegendDot("A-Z", MaterialTheme.colorScheme.primary)
                    GridLegendDot("a-z", MaterialTheme.colorScheme.secondary)
                    GridLegendDot("0-9", extended.success)
                    GridLegendDot("Symbol", extended.sensitive)
                }

                if (!peekConfirmed) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Filled.VisibilityOff,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                            )
                            Text(
                                text = "Shoulder-Surfing Mode is ON. Tap below when nobody is looking — the 10-second timer starts after you confirm.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Button(
                                onClick = {
                                    localPeekConfirmed = true
                                    onConfirmPeek()
                                },
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                            ) {
                                Icon(Icons.Filled.Visibility, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Peek Characters")
                            }
                        }
                    }
                } else {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        state.cells.forEach { cell ->
                            val (bg, fg) = when (cell.kind) {
                                CharCellKind.UPPER -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
                                CharCellKind.LOWER -> MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
                                CharCellKind.DIGIT -> extended.success.copy(alpha = 0.16f) to extended.success
                                CharCellKind.SPACE -> MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
                                CharCellKind.SYMBOL -> extended.sensitiveContainer to extended.onSensitiveContainer
                            }
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = bg,
                                border = BorderStroke(1.dp, fg.copy(alpha = 0.35f)),
                            ) {
                                Column(
                                    modifier = Modifier
                                        .padding(horizontal = 8.dp, vertical = 6.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                ) {
                                    Text(
                                        text = cell.index.toString(),
                                        fontSize = 10.sp,
                                        color = fg.copy(alpha = 0.75f),
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        text = if (cell.kind == CharCellKind.SPACE) "␣" else cell.char,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 16.sp,
                                        color = fg,
                                    )
                                }
                            }
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Close")
                    }
                }
            }
        }
    }
}

@Composable
private fun GridLegendDot(label: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color),
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/**
 * Compact Table of Contents sheet (#25) with optional "Split section into new note" (#26).
 */
@Composable
fun TableOfContentsSheet(
    headings: List<NoteHeading>,
    canSplitOnline: Boolean,
    onJumpToHeading: (NoteHeading) -> Unit,
    onSplitSection: (Int) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Jump to Section") },
        text = {
            if (headings.isEmpty()) {
                Text(
                    text = "No section headings detected in this note.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    itemsIndexed(headings) { idx, heading ->
                        val indent = ((heading.level - 1).coerceIn(0, 3) * 12).dp
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = indent),
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        onJumpToHeading(heading)
                                        onDismiss()
                                    }
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = heading.label,
                                    modifier = Modifier.weight(1f),
                                    style = if (heading.level <= 1) {
                                        MaterialTheme.typography.titleSmall
                                    } else {
                                        MaterialTheme.typography.bodyMedium
                                    },
                                    fontWeight = if (heading.level <= 2) FontWeight.SemiBold else FontWeight.Normal,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (canSplitOnline) {
                                    IconButton(
                                        onClick = {
                                            onDismiss()
                                            onSplitSection(idx)
                                        },
                                        modifier = Modifier.size(32.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Filled.ContentCut,
                                            contentDescription = "Split section into new note",
                                            modifier = Modifier.size(16.dp),
                                            tint = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        },
    )
}

@Stable
private class RotatePasswordDialogHolder(initialOccurrence: Int) {
    var selectedOccurrence by mutableIntStateOf(initialOccurrence)
    var length by mutableIntStateOf(20)
    var useUpper by mutableStateOf(true)
    var useLower by mutableStateOf(true)
    var useDigits by mutableStateOf(true)
    var useSymbols by mutableStateOf(true)
    var regenNonce by mutableIntStateOf(0)
    var customPassword by mutableStateOf("")
    var useCustom by mutableStateOf(false)
    var customVisible by mutableStateOf(false)
}

/**
 * One-Tap Rotate Password dialog (#30 + v17 multi-login target selector).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RotatePasswordDialog(
    candidates: List<PasswordCandidateInfo>,
    onConfirmRotate: (newPassword: String, targetOccurrence: Int?) -> Unit,
    onDismiss: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val holder = remember(candidates) {
        RotatePasswordDialogHolder(candidates.firstOrNull()?.occurrenceIndex ?: 0)
    }

    val generated = remember(
        holder.length,
        holder.useUpper,
        holder.useLower,
        holder.useDigits,
        holder.useSymbols,
        holder.regenNonce,
    ) {
        PasswordGenerator.generateRandomPassword(
            length = holder.length,
            upper = holder.useUpper,
            lower = holder.useLower,
            digits = holder.useDigits,
            symbols = holder.useSymbols,
            excludeAmbiguous = false,
        )
    }
    val activePassword = if (holder.useCustom) holder.customPassword else generated.value

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Rotate Password") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Replaces the targeted password and archives the previous value masked with today's date.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (candidates.size > 1) {
                    Text(
                        text = "Select login password to rotate (${candidates.size} detected):",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                    candidates.forEach { cand ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable { holder.selectedOccurrence = cand.occurrenceIndex }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = holder.selectedOccurrence == cand.occurrenceIndex,
                                onClick = { holder.selectedOccurrence = cand.occurrenceIndex },
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "#${cand.occurrenceIndex + 1} • ${cand.label}",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium,
                                )
                                Text(
                                    text = if (cand.isMultiline) "Multi-line value (line ${cand.valueLineIndex + 1})" else "Line ${cand.lineIndex + 1}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    HorizontalDivider()
                }

                if (!holder.useCustom) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = generated.value,
                                modifier = Modifier.weight(1f),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            IconButton(onClick = { holder.regenNonce++ }) {
                                Icon(Icons.Filled.Refresh, contentDescription = "Regenerate password")
                            }
                        }
                    }

                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text("Length: ${holder.length}", style = MaterialTheme.typography.labelMedium)
                        Text(
                            text = "${PasswordGenerator.strengthLabel(generated.entropyBits)} (${generated.entropyBits} bits)",
                            style = MaterialTheme.typography.labelSmall,
                            color = extended.success,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    Slider(
                        value = holder.length.toFloat(),
                        onValueChange = { holder.length = it.roundToInt().coerceIn(12, 48) },
                        valueRange = 12f..48f,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        val enabledCount = listOf(
                            holder.useUpper,
                            holder.useLower,
                            holder.useDigits,
                            holder.useSymbols,
                        ).count { it }
                        FilterChip(
                            selected = holder.useUpper,
                            onClick = { if (!holder.useUpper || enabledCount > 1) holder.useUpper = !holder.useUpper },
                            label = { Text("A-Z") },
                        )
                        FilterChip(
                            selected = holder.useLower,
                            onClick = { if (!holder.useLower || enabledCount > 1) holder.useLower = !holder.useLower },
                            label = { Text("a-z") },
                        )
                        FilterChip(
                            selected = holder.useDigits,
                            onClick = { if (!holder.useDigits || enabledCount > 1) holder.useDigits = !holder.useDigits },
                            label = { Text("0-9") },
                        )
                        FilterChip(
                            selected = holder.useSymbols,
                            onClick = { if (!holder.useSymbols || enabledCount > 1) holder.useSymbols = !holder.useSymbols },
                            label = { Text("!@#") },
                        )
                    }
                } else {
                    SecureOutlinedTextField(
                        value = holder.customPassword,
                        onValueChange = { holder.customPassword = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Custom new password") },
                        isPassword = true,
                        passwordVisible = holder.customVisible,
                        onTogglePasswordVisibility = { holder.customVisible = !holder.customVisible },
                    )
                }

                TextButton(
                    onClick = { holder.useCustom = !holder.useCustom },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Text(if (holder.useCustom) "Use generated password" else "Enter custom password instead")
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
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
                    onClick = {
                        if (activePassword.isNotBlank()) {
                            onConfirmRotate(
                                activePassword,
                                if (candidates.size > 1) holder.selectedOccurrence else null,
                            )
                            onDismiss()
                        }
                    },
                    enabled = activePassword.isNotBlank(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Rotate & Save")
                }
            }
        },
    )
}

/**
 * Confirm title before splitting highlighted text into a new encrypted note (#26).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SplitNoteConfirmDialog(
    suggestedTitle: String,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var title by remember(suggestedTitle) { mutableStateOf(suggestedTitle) }
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Split Selection to New Note") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = "The selected text will be moved into a new encrypted note and trimmed from this note.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SecureOutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("New note title") },
                    isPassword = false,
                )
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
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
                    onClick = {
                        if (title.isNotBlank()) {
                            onConfirm(title.trim())
                            onDismiss()
                        }
                    },
                    enabled = title.isNotBlank(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Split Note")
                }
            }
        },
    )
}

/**
 * Save current note as a reusable Custom Template (#34) with automatic secret detection & stripping.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SaveCustomTemplateDialog(
    defaultName: String,
    noteHtml: String,
    onConfirm: (name: String, stripSecrets: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    var name by remember(defaultName) { mutableStateOf(defaultName) }
    var stripSecrets by remember { mutableStateOf(true) }
    val secretReport = remember(noteHtml) { NoteTemplates.detectTemplateSecrets(noteHtml) }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Save as Custom Template") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                SecureOutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Template name") },
                    isPassword = false,
                )
                if (secretReport.hasSecrets) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = extended.sensitiveContainer,
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Shield,
                                    contentDescription = null,
                                    tint = extended.onSensitiveContainer,
                                    modifier = Modifier.size(16.dp),
                                )
                                Text(
                                    text = "${secretReport.count} potential secret(s) detected",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = extended.onSensitiveContainer,
                                )
                            }
                            secretReport.warnings.take(4).forEach { w ->
                                Text(
                                    text = "• $w",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = extended.onSensitiveContainer,
                                )
                            }
                        }
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { stripSecrets = !stripSecrets },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = stripSecrets, onCheckedChange = { stripSecrets = it })
                        Text(
                            text = "Strip passwords, cards, TOTP & API keys before saving (recommended)",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                } else {
                    Text(
                        text = "No obvious secrets detected. Template is stored encrypted in settings.json.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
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
                    onClick = {
                        if (name.isNotBlank()) {
                            onConfirm(name.trim(), stripSecrets)
                            onDismiss()
                        }
                    },
                    enabled = name.isNotBlank(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Save Template")
                }
            }
        },
    )
}

/**
 * In-app Voice Memo Recorder (#10) with live elapsed timer (max 2:00 / 5 MB) and guaranteed
 * zero-overwrite ephemeral cleanup on cancel, Privacy Curtain, `ON_STOP`, or dispose.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun VoiceMemoRecorderDialog(
    isPrivacyCurtainActive: Boolean,
    onMemoRecorded: (VoiceMemoResult) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()

    val recorder = remember(context) { VoiceMemoRecorder(context) }
    var isRecording by remember { mutableStateOf(false) }
    var isFinalizing by remember { mutableStateOf(false) }
    var elapsedMs by remember { mutableLongStateOf(0L) }
    var errorText by remember { mutableStateOf<String?>(null) }

    fun cancelAndClose() {
        runCatching { recorder.cancel() }
        isRecording = false
        onDismiss()
    }

    fun finishAndAttach() {
        if (!isRecording || isFinalizing) return
        isFinalizing = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { recorder.stopAndEncode() }
            }
            isRecording = false
            isFinalizing = false
            result.onSuccess { memo ->
                onMemoRecorded(memo)
                onDismiss()
            }.onFailure { err ->
                errorText = err.message ?: "Could not encode voice memo."
            }
        }
    }

    LaunchedEffect(isPrivacyCurtainActive) {
        if (isPrivacyCurtainActive && isRecording) {
            cancelAndClose()
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && recorder.isRecording()) {
                runCatching { recorder.cancel() }
                isRecording = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            runCatching { recorder.cancel() }
        }
    }

    LaunchedEffect(isRecording) {
        while (isRecording) {
            elapsedMs = recorder.elapsedMs()
            delay(200L)
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isFinalizing) cancelAndClose() },
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        icon = {
            Icon(
                imageVector = if (isRecording) Icons.Filled.GraphicEq else Icons.Filled.Mic,
                contentDescription = null,
                tint = if (isRecording) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text("Voice Memo") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "${MediaCaptureHelper.formatDuration(elapsedMs)} / ${MediaCaptureHelper.formatDuration(MediaCaptureHelper.MAX_VOICE_DURATION_MS.toLong())}",
                    style = MaterialTheme.typography.headlineSmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                )
                LinearProgressIndicator(
                    progress = {
                        (elapsedMs.toFloat() / MediaCaptureHelper.MAX_VOICE_DURATION_MS.toFloat()).coerceIn(0f, 1f)
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    text = if (isFinalizing) {
                        "Encrypting & zero-wiping temporary recording..."
                    } else if (isRecording) {
                        "Recording privately (auto-stops at 2:00)."
                    } else {
                        "Tap Start to record an encrypted voice memo embedded directly inside this note."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (!errorText.isNullOrBlank()) {
                    Text(
                        text = errorText!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = { cancelAndClose() },
                    enabled = !isFinalizing,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Cancel")
                }
                if (isFinalizing) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.dp)
                } else if (!isRecording) {
                    Button(
                        onClick = {
                            errorText = null
                            runCatching {
                                recorder.start(onLimitReached = { finishAndAttach() })
                                isRecording = true
                            }.onFailure { err ->
                                errorText = err.message ?: "Could not start microphone."
                            }
                        },
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(Icons.Filled.Mic, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Start")
                    }
                } else {
                    Button(
                        onClick = { finishAndAttach() },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Stop & Attach")
                    }
                }
            }
        },
    )
}

/**
 * Pure Kotlin QR Code dialog for detected Wi-Fi credential blocks.
 */
@Composable
fun WifiQrDialog(
    wifi: WifiBlock,
    onCopyPassword: () -> Unit,
    onDismiss: () -> Unit,
    shoulderSurfingMode: Boolean = false,
) {
    val matrix = remember(wifi.payload) {
        runCatching { QrGenerator.encodeQrMatrix(wifi.payload) }.getOrNull()
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        icon = { Icon(Icons.Filled.Wifi, contentDescription = null) },
        title = { Text("Wi-Fi QR Code") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = if (shoulderSurfingMode) {
                        "Network: ••••••"
                    } else {
                        "Network: ${wifi.ssid} (${wifi.security})"
                    },
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                if (wifi.tooLong || matrix == null) {
                    Text(
                        text = "Wi-Fi credentials are too long to fit safely in a QR code.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                } else {
                    QrCodeCard(
                        matrix = matrix,
                        modifier = Modifier.size(220.dp),
                    )
                }
                if (wifi.password.isNotBlank()) {
                    OutlinedButton(
                        onClick = onCopyPassword,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Copy Wi-Fi Password")
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = onDismiss,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
            ) {
                Text("Close")
            }
        },
    )
}

/**
 * Quick Scratchpad modal (#32) for 1-tap timestamped line append into the designated scratchpad note.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScratchpadSheetDialog(
    state: ScratchpadSheetState,
    isOffline: Boolean,
    onAppendLine: (String) -> Unit,
    onOpenFullNote: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var lineInput by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = state.noteName.ifBlank { "Scratchpad" },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (!state.noteId.isNullOrBlank()) {
                    IconButton(
                        onClick = {
                            onDismiss()
                            onOpenFullNote(state.noteId)
                        },
                    ) {
                        Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = "Open full scratchpad note")
                    }
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (state.isLoading) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 16.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.dp)
                    }
                } else {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 80.dp),
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                    ) {
                        Text(
                            text = state.previewText.ifBlank {
                                if (state.noteId == null) {
                                    "No scratchpad note designated yet. Adding a line below will automatically create & link \"Scratchpad\"."
                                } else {
                                    "Scratchpad is empty."
                                }
                            },
                            modifier = Modifier.padding(12.dp),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }

                if (!isOffline) {
                    SecureOutlinedTextField(
                        value = lineInput,
                        onValueChange = { lineInput = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Quick note line") },
                        placeholder = { Text("Appends with [YYYY-MM-DD HH:mm]") },
                        isPassword = false,
                        singleLine = false,
                        maxLines = 3,
                    )
                } else {
                    Text(
                        text = "Connect online to append new lines to Scratchpad.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = onDismiss,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Close")
                }
                if (!isOffline) {
                    Button(
                        onClick = {
                            if (lineInput.isNotBlank()) {
                                onAppendLine(lineInput)
                                lineInput = ""
                            }
                        },
                        enabled = lineInput.isNotBlank() && !state.isLoading,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Append")
                    }
                }
            }
        },
    )
}

/**
 * Per-note Expiry Date manager (#4) with 1-tap safe `.ics` calendar export (zero secrets!).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NoteExpiryEditorDialog(
    noteName: String,
    existingEntries: List<NoteExpiryEntry>,
    isOffline: Boolean,
    onAddExpiry: (date: String, label: String) -> Unit,
    onRemoveExpiry: (date: String) -> Unit,
    onExportIcs: (title: String, isoDate: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var dateInput by remember { mutableStateOf("") }
    var labelInput by remember { mutableStateOf("Renewal") }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        icon = { Icon(Icons.Filled.CalendarMonth, contentDescription = null) },
        title = { Text("Expiry & Renewal Dates") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (existingEntries.isNotEmpty()) {
                    existingEntries.forEach { entry ->
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = entry.date,
                                        style = MaterialTheme.typography.titleSmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                    Text(
                                        text = entry.label,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                IconButton(
                                    onClick = { onExportIcs("$noteName — ${entry.label}", entry.date) },
                                ) {
                                    Icon(
                                        imageVector = Icons.Filled.CalendarMonth,
                                        contentDescription = "Export .ics reminder",
                                    )
                                }
                                if (!isOffline) {
                                    IconButton(onClick = { onRemoveExpiry(entry.date) }) {
                                        Icon(
                                            imageVector = Icons.Filled.Delete,
                                            contentDescription = "Remove expiry",
                                            tint = MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Text(
                        text = "No explicit expiry date saved for this note yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                if (!isOffline) {
                    HorizontalDivider()
                    SecureOutlinedTextField(
                        value = dateInput,
                        onValueChange = { dateInput = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Expiry Date (YYYY-MM-DD / MM/YY)") },
                        isPassword = false,
                    )
                    SecureOutlinedTextField(
                        value = labelInput,
                        onValueChange = { labelInput = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Label (Passport, Card, License)") },
                        isPassword = false,
                    )
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = onDismiss,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Close")
                }
                if (!isOffline) {
                    Button(
                        onClick = {
                            if (dateInput.isNotBlank()) {
                                onAddExpiry(dateInput.trim(), labelInput.trim().ifEmpty { "Expiry" })
                                dateInput = ""
                            }
                        },
                        enabled = dateInput.isNotBlank(),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Add Date")
                    }
                }
            }
        },
    )
}

/**
 * Bulk Tag input modal (#27).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun BulkTagDialog(
    selectedCount: Int,
    existingTags: List<String>,
    onConfirmTag: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var tagInput by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Tag $selectedCount Selected Notes") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                SecureOutlinedTextField(
                    value = tagInput,
                    onValueChange = { tagInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Tag name") },
                    placeholder = { Text("e.g. banking, travel") },
                    isPassword = false,
                )
                if (existingTags.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        existingTags.take(10).forEach { tag ->
                            FilterChip(
                                selected = tagInput.equals(tag, ignoreCase = true),
                                onClick = { tagInput = tag },
                                label = { Text("#$tag") },
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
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
                    onClick = {
                        if (tagInput.isNotBlank()) {
                            onConfirmTag(tagInput.trim())
                            onDismiss()
                        }
                    },
                    enabled = tagInput.isNotBlank(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Apply Tag")
                }
            }
        },
    )
}
