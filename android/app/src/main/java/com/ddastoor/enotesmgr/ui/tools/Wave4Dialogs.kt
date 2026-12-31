package com.ddastoor.enotesmgr.ui.tools

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.AutofillSavePromptState
import com.ddastoor.enotesmgr.viewmodel.IncomingSharePromptState

@Stable
private class ShareDialogHolder {
    // Strictly empty by default so the user explicitly chooses a custom title.
    var title by mutableStateOf("")
    var showNotePicker by mutableStateOf(false)
    var isSensitive by mutableStateOf(false)
    var notePassword by mutableStateOf("")
    var confirmPassword by mutableStateOf("")
    var passwordVisible by mutableStateOf(false)
    var validationError by mutableStateOf<String?>(null)
}

@Stable
private class AutofillSaveDialogHolder(initialTitle: String) {
    var title by mutableStateOf(initialTitle)
    var showNotePicker by mutableStateOf(false)
}

/**
 * Confirmation dialog for incoming Android Share Target payloads (`ACTION_SEND` /
 * `ACTION_SEND_MULTIPLE`), allowing users to save as a new Regular OR Sensitive Note
 * (with an empty custom title by default), append to an existing non-sensitive note,
 * or append plain text directly to Scratchpad.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun IncomingShareTargetDialog(
    state: IncomingSharePromptState,
    entries: List<DriveFileEntry>,
    isOnline: Boolean,
    canEditInCurrentMode: Boolean,
    onSaveAsNewNote: (title: String, sensitive: Boolean, notePassword: String?) -> Unit,
    onAppendToNote: (String) -> Unit,
    onAppendToScratchpad: () -> Unit,
    onDismiss: () -> Unit,
) {
    // Strictly volatile RAM state — NEVER use rememberSaveable.
    val holder = remember(state) { ShareDialogHolder() }
    val extended = LocalENotesExtendedColors.current
    val appendableEntries = remember(entries) {
        entries.filter { entry ->
            entry.appProperties["Sensitive"] != "yes" &&
                (entry.appProperties["FileType"].isNullOrBlank() ||
                    entry.appProperties["FileType"].equals("richtext", ignoreCase = true))
        }
    }

    fun submitNewNote() {
        val cleanTitle = holder.title.trim()
        if (cleanTitle.isEmpty()) {
            holder.validationError = "Please enter a title for the new note."
            return
        }
        if (holder.isSensitive) {
            val pwdErr = SensitiveNote.validateNotePassword(holder.notePassword)
            if (pwdErr != null) {
                holder.validationError = pwdErr
                return
            }
            if (holder.notePassword != holder.confirmPassword) {
                holder.validationError = "The two note passwords do not match."
                return
            }
            holder.validationError = null
            onSaveAsNewNote(cleanTitle, true, holder.notePassword)
        } else {
            holder.validationError = null
            onSaveAsNewNote(cleanTitle, false, null)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        icon = {
            Icon(
                imageVector = if (holder.isSensitive) Icons.Rounded.Lock else Icons.Rounded.Share,
                contentDescription = null,
                tint = if (holder.isSensitive) extended.sensitive else MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text("Save Shared ${state.kindLabel}") },
        text = {
            if (!holder.showNotePicker) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (state.previewText.isNotBlank()) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = state.previewText,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                    }

                    OutlinedTextField(
                        value = holder.title,
                        onValueChange = {
                            holder.title = it
                            holder.validationError = null
                        },
                        label = { Text("New Note Title") },
                        placeholder = { Text("Enter a custom note title") },
                        singleLine = true,
                        isError = holder.validationError != null && holder.title.isBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    )

                    if (state.suggestedTitle.isNotBlank() && holder.title != state.suggestedTitle) {
                        AssistChip(
                            onClick = {
                                holder.title = state.suggestedTitle
                                holder.validationError = null
                            },
                            label = {
                                Text(
                                    text = "Use shared title",
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            },
                        )
                    }

                    // Regular Note vs Sensitive Note selector
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        FilterChip(
                            selected = !holder.isSensitive,
                            onClick = {
                                holder.isSensitive = false
                                holder.notePassword = ""
                                holder.confirmPassword = ""
                                holder.validationError = null
                            },
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Rounded.Description,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                            },
                            label = { Text("Regular Note") },
                        )
                        FilterChip(
                            selected = holder.isSensitive,
                            onClick = {
                                holder.isSensitive = true
                                holder.validationError = null
                            },
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Rounded.Lock,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                            },
                            label = { Text("Sensitive Note") },
                        )
                    }

                    if (holder.isSensitive) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = extended.sensitiveContainer,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = "Double-encrypted with an extra per-note password (8+ chars). Cannot be recovered if forgotten and never synced to Autofill.",
                                style = MaterialTheme.typography.bodySmall,
                                color = extended.onSensitiveContainer,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                        SecureOutlinedTextField(
                            value = holder.notePassword,
                            onValueChange = {
                                holder.notePassword = it
                                holder.validationError = null
                            },
                            label = { Text("Note password (8+ chars)") },
                            isPassword = true,
                            passwordVisible = holder.passwordVisible,
                            onTogglePasswordVisibility = { holder.passwordVisible = !holder.passwordVisible },
                            singleLine = true,
                            imeAction = ImeAction.Next,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        SecureOutlinedTextField(
                            value = holder.confirmPassword,
                            onValueChange = {
                                holder.confirmPassword = it
                                holder.validationError = null
                            },
                            label = { Text("Confirm note password") },
                            isPassword = true,
                            passwordVisible = holder.passwordVisible,
                            onTogglePasswordVisibility = { holder.passwordVisible = !holder.passwordVisible },
                            singleLine = true,
                            imeAction = ImeAction.Done,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    holder.validationError?.let { err ->
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }

                    if (!holder.isSensitive) {
                        if (state.isPlainText && isOnline) {
                            FilledTonalButton(
                                onClick = onAppendToScratchpad,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                            ) {
                                Text("Append to Scratchpad")
                            }
                        }

                        if (!state.isPdf && appendableEntries.isNotEmpty() && canEditInCurrentMode) {
                            OutlinedButton(
                                onClick = { holder.showNotePicker = true },
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                            ) {
                                Text("Append to Existing Note...")
                            }
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 300.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (state.previewText.isNotBlank()) {
                        item(key = "share_preview") {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = state.previewText,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 3,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                    }
                    item(key = "share_picker_label") {
                        Text(
                            text = "Choose a non-sensitive note to append to:",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    items(appendableEntries, key = { it.id }) { entry ->
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onAppendToNote(entry.id) },
                        ) {
                            Text(
                                text = entry.name,
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            )
                        }
                    }
                    item(key = "share_back") {
                        TextButton(
                            onClick = { holder.showNotePicker = false },
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        ) {
                            Text("Back to New Note")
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
                    Text("Discard")
                }
                if (!holder.showNotePicker) {
                    Button(
                        onClick = { submitNewNote() },
                        enabled = canEditInCurrentMode && (!state.isPdf || isOnline),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(
                            imageVector = if (holder.isSensitive) Icons.Rounded.Lock else Icons.Rounded.Add,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (holder.isSensitive) "Save Sensitive Note" else "Save as New Note")
                    }
                }
            }
        },
    )
}

/**
 * Explicit user-approval dialog for logins captured by `ENotesMgrAutofillService.onSaveRequest`.
 * Security invariant: renders masked bullet placeholder only — never displays plaintext password.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AutofillSaveConfirmationDialog(
    state: AutofillSavePromptState,
    entries: List<DriveFileEntry>,
    canEditInCurrentMode: Boolean,
    onSaveAsNewNote: (String) -> Unit,
    onUpdateExistingNote: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    // Strictly volatile RAM state — NEVER use rememberSaveable.
    val holder = remember(state) { AutofillSaveDialogHolder(state.suggestedTitle) }
    val updatableEntries = remember(entries) {
        entries.filter { entry ->
            entry.appProperties["Sensitive"] != "yes" &&
                (entry.appProperties["FileType"].isNullOrBlank() ||
                    entry.appProperties["FileType"].equals("richtext", ignoreCase = true))
        }
    }
    val maskedBullets = "•".repeat(state.passwordLength.coerceIn(6, 16))

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        icon = {
            Icon(
                imageVector = Icons.Rounded.Key,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text("Save Login to eNotesMgr?") },
        text = {
            if (!holder.showNotePicker) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    AutofillCredentialSummaryCard(
                        state = state,
                        maskedBullets = maskedBullets,
                    )

                    OutlinedTextField(
                        value = holder.title,
                        onValueChange = { holder.title = it },
                        label = { Text("Note Title") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )

                    if (!state.matchingNoteId.isNullOrBlank() && !state.matchingNoteName.isNullOrBlank()) {
                        FilledTonalButton(
                            onClick = { onUpdateExistingNote(state.matchingNoteId) },
                            enabled = canEditInCurrentMode,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            Text(
                                text = "Update \"${state.matchingNoteName}\"",
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    if (updatableEntries.isNotEmpty() && canEditInCurrentMode) {
                        OutlinedButton(
                            onClick = { holder.showNotePicker = true },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            Text("Update Another Existing Note...")
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 300.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    item(key = "autofill_summary") {
                        AutofillCredentialSummaryCard(
                            state = state,
                            maskedBullets = maskedBullets,
                        )
                    }
                    item(key = "autofill_picker_label") {
                        Text(
                            text = "Select a non-sensitive note to update:",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    items(updatableEntries, key = { it.id }) { entry ->
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onUpdateExistingNote(entry.id) },
                        ) {
                            Text(
                                text = entry.name,
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            )
                        }
                    }
                    item(key = "autofill_divider") {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    item(key = "autofill_back") {
                        TextButton(
                            onClick = { holder.showNotePicker = false },
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        ) {
                            Text("Back to Save as New")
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
                    Text("Dismiss")
                }
                if (!holder.showNotePicker) {
                    Button(
                        onClick = { onSaveAsNewNote(holder.title) },
                        enabled = canEditInCurrentMode,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Save as New")
                    }
                }
            }
        },
    )
}

@Composable
private fun AutofillCredentialSummaryCard(
    state: AutofillSavePromptState,
    maskedBullets: String,
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = state.websiteDisplay,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (state.username.isNotBlank()) {
                Text(
                    text = "Username: ${state.username}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = "Password: $maskedBullets (${state.passwordLength} chars)",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
