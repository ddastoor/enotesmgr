package com.ddastoor.enotesmgr.ui.tools

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.viewmodel.AutofillSavePromptState
import com.ddastoor.enotesmgr.viewmodel.IncomingSharePromptState

@Stable
private class ShareDialogHolder(initialTitle: String) {
    var title by mutableStateOf(initialTitle)
    var showNotePicker by mutableStateOf(false)
}

@Stable
private class AutofillSaveDialogHolder(initialTitle: String) {
    var title by mutableStateOf(initialTitle)
    var showNotePicker by mutableStateOf(false)
}

/**
 * Confirmation dialog for incoming Android Share Target payloads (`ACTION_SEND` /
 * `ACTION_SEND_MULTIPLE`), allowing users to save as a new note, append to an existing
 * non-sensitive note, or append plain text directly to Quick Scratchpad.
 */
@Composable
fun IncomingShareTargetDialog(
    state: IncomingSharePromptState,
    entries: List<DriveFileEntry>,
    isOnline: Boolean,
    canEditInCurrentMode: Boolean,
    onSaveAsNewNote: (String) -> Unit,
    onAppendToNote: (String) -> Unit,
    onAppendToScratchpad: () -> Unit,
    onDismiss: () -> Unit,
) {
    // Strictly volatile RAM state — NEVER use rememberSaveable.
    val holder = remember(state) { ShareDialogHolder(state.suggestedTitle) }
    val appendableEntries = remember(entries) {
        entries.filter { entry ->
            entry.appProperties["Sensitive"] != "yes" &&
                (entry.appProperties["FileType"].isNullOrBlank() ||
                    entry.appProperties["FileType"].equals("richtext", ignoreCase = true))
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Share,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text("Save Shared ${state.kindLabel}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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

                if (!holder.showNotePicker) {
                    OutlinedTextField(
                        value = holder.title,
                        onValueChange = { holder.title = it },
                        label = { Text("New Note Title") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )

                    if (state.isPlainText && isOnline) {
                        FilledTonalButton(
                            onClick = onAppendToScratchpad,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("Append to Quick Scratchpad")
                        }
                    }

                    if (!state.isPdf && appendableEntries.isNotEmpty() && canEditInCurrentMode) {
                        OutlinedButton(
                            onClick = { holder.showNotePicker = true },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("Append to Existing Note...")
                        }
                    }
                } else {
                    Text(
                        text = "Choose a non-sensitive note to append to:",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 220.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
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
                    }
                    TextButton(onClick = { holder.showNotePicker = false }) {
                        Text("Back to New Note")
                    }
                }
            }
        },
        confirmButton = {
            if (!holder.showNotePicker) {
                Button(
                    onClick = { onSaveAsNewNote(holder.title) },
                    enabled = canEditInCurrentMode && (!state.isPdf || isOnline),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Add,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Save as New Note")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Discard")
            }
        },
    )
}

/**
 * Explicit user-approval dialog for logins captured by `ENotesMgrAutofillService.onSaveRequest`.
 * Security invariant: renders masked bullet placeholder only — never displays plaintext password.
 */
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
        icon = {
            Icon(
                imageVector = Icons.Rounded.Key,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text("Save Login to eNotesMgr?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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

                if (!holder.showNotePicker) {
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
                        ) {
                            Text(
                                text = "Update \"${state.matchingNoteName}\"",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    if (updatableEntries.isNotEmpty() && canEditInCurrentMode) {
                        OutlinedButton(
                            onClick = { holder.showNotePicker = true },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("Update Another Existing Note...")
                        }
                    }
                } else {
                    Text(
                        text = "Select a non-sensitive note to update:",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 200.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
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
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    TextButton(onClick = { holder.showNotePicker = false }) {
                        Text("Back to Save as New")
                    }
                }
            }
        },
        confirmButton = {
            if (!holder.showNotePicker) {
                Button(
                    onClick = { onSaveAsNewNote(holder.title) },
                    enabled = canEditInCurrentMode,
                ) {
                    Text("Save as New")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Dismiss")
            }
        },
    )
}
