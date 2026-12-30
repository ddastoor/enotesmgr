package com.ddastoor.enotesmgr.ui.tools

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.backup.BackupRestoreMode
import com.ddastoor.enotesmgr.core.device.ConsoleDeviceItem
import com.ddastoor.enotesmgr.core.device.DeviceConsolePolicy
import com.ddastoor.enotesmgr.core.diff.DiffLineType
import com.ddastoor.enotesmgr.data.model.TrustedAccountSummary
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.BackupRestoreDialogState
import com.ddastoor.enotesmgr.viewmodel.ConflictResolutionChoice
import com.ddastoor.enotesmgr.viewmodel.CsvImportDialogState
import com.ddastoor.enotesmgr.viewmodel.LockoutUiState
import com.ddastoor.enotesmgr.viewmodel.OfflineConflictItem
import com.ddastoor.enotesmgr.viewmodel.TrustedDevicesConsoleState
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private val WAVE3_TIME_FMT: DateTimeFormatter =
    DateTimeFormatter.ofPattern("MMM d, HH:mm").withZone(ZoneId.systemDefault())

private fun formatEpochShort(epochMs: Long): String {
    if (epochMs <= 0L) return "Never"
    return runCatching { WAVE3_TIME_FMT.format(Instant.ofEpochMilli(epochMs)) }.getOrDefault("Unknown")
}

// =============================================================================
// 1. Multi-Account / Multi-Vault Switcher Dialog (#20)
// =============================================================================

@Composable
fun AccountSwitcherDialog(
    accounts: List<TrustedAccountSummary>,
    activeAccountKey: String,
    currentEmail: String,
    onSwitchAccount: (String) -> Unit,
    onRemoveAccount: (String) -> Unit,
    onAddAnotherAccount: () -> Unit,
    onDismiss: () -> Unit,
    allowSelectCurrent: Boolean = false,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Switch Vault Account") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Switching vaults immediately scrubs all in-RAM keys and plaintext.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (accounts.isEmpty()) {
                    Text(
                        text = if (currentEmail.isNotBlank()) {
                            "Signed in as $currentEmail (not synced offline yet)."
                        } else {
                            "No offline trusted accounts stored on this device."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                } else {
                    accounts.forEach { acct ->
                        val isCurrent = if (currentEmail.isNotBlank()) {
                            acct.accountEmail.equals(currentEmail.trim(), ignoreCase = true)
                        } else {
                            acct.accountKey == activeAccountKey
                        }
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(
                                1.dp,
                                if (isCurrent) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                            ),
                            color = if (isCurrent) {
                                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f)
                            } else {
                                MaterialTheme.colorScheme.surface
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    onDismiss()
                                    if (!isCurrent || allowSelectCurrent) onSwitchAccount(acct.accountKey)
                                },
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    Icons.Default.AccountCircle,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                                Spacer(modifier = Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = acct.accountEmail,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = buildString {
                                            if (isCurrent) append("Active · ")
                                            append("Synced ${formatEpochShort(acct.lastSyncAt)}")
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                IconButton(onClick = { onRemoveAccount(acct.accountKey) }) {
                                    Icon(
                                        Icons.Default.DeleteOutline,
                                        contentDescription = "Remove offline account",
                                    )
                                }
                            }
                        }
                    }
                }
                OutlinedButton(
                    onClick = {
                        onDismiss()
                        onAddAnotherAccount()
                    },
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Sign in with Another Google Account")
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

// =============================================================================
// 2. Offline Outbox Conflict Diff Resolver Dialog (Bonus B)
// =============================================================================

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun OfflineConflictResolverDialog(
    conflicts: List<OfflineConflictItem>,
    onResolve: (String, ConflictResolutionChoice) -> Unit,
    onDismiss: () -> Unit,
) {
    if (conflicts.isEmpty()) return
    val extColors = LocalENotesExtendedColors.current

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
                                text = "Resolve Sync Conflicts",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${conflicts.size} note(s) changed both offline and on Drive",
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

                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    items(conflicts, key = { it.opId }) { item ->
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = item.noteName,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = "Offline action: ${item.opType.uppercase()} · Local edit ${formatEpochShort(item.localUpdatedAt)}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )

                                if (item.isSensitive) {
                                    Text(
                                        text = "Sensitive Note content stays end-to-end encrypted. Choose which encrypted version to keep or save both.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.primary,
                                    )
                                } else if (item.diffResult != null && item.diffResult.lines.isNotEmpty()) {
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(modifier = Modifier.padding(8.dp)) {
                                            Text(
                                                text = "Cloud (-) vs Local (+) · +${item.diffResult.addedCount} / -${item.diffResult.removedCount}",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                            Spacer(modifier = Modifier.height(4.dp))
                                            Column(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .horizontalScroll(rememberScrollState()),
                                            ) {
                                                Column(modifier = Modifier.width(IntrinsicSize.Max)) {
                                                    item.diffResult.lines.take(40).forEach { line ->
                                                        val bg = when (line.type) {
                                                            DiffLineType.ADDED -> extColors.success.copy(alpha = 0.22f)
                                                            DiffLineType.REMOVED -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.55f)
                                                            DiffLineType.UNCHANGED -> MaterialTheme.colorScheme.surface.copy(alpha = 0f)
                                                        }
                                                        val prefix = when (line.type) {
                                                            DiffLineType.ADDED -> "+ "
                                                            DiffLineType.REMOVED -> "- "
                                                            DiffLineType.UNCHANGED -> "  "
                                                        }
                                                        Text(
                                                            text = prefix + line.text,
                                                            style = MaterialTheme.typography.bodySmall,
                                                            fontFamily = FontFamily.Monospace,
                                                            softWrap = false,
                                                            modifier = Modifier
                                                                .fillMaxWidth()
                                                                .background(bg)
                                                                .padding(horizontal = 4.dp, vertical = 1.dp),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                FlowRow(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Button(
                                        onClick = { onResolve(item.opId, ConflictResolutionChoice.KEEP_LOCAL) },
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                    ) {
                                        Text("Keep Local")
                                    }
                                    OutlinedButton(
                                        onClick = { onResolve(item.opId, ConflictResolutionChoice.KEEP_CLOUD) },
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                    ) {
                                        Text("Keep Cloud")
                                    }
                                    if (!item.localCipher.isNullOrBlank()) {
                                        OutlinedButton(
                                            onClick = { onResolve(item.opId, ConflictResolutionChoice.SAVE_BOTH) },
                                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                        ) {
                                            Text("Save Both")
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
}

// =============================================================================
// 3. Encrypted Vault Backup & Restore Dialog (#6)
// =============================================================================

@Stable
private class BackupDialogInputHolder {
    var masterPassword by mutableStateOf("")
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EncryptedBackupRestoreDialog(
    state: BackupRestoreDialogState,
    isOnline: Boolean,
    onExportSaveFile: () -> Unit,
    onExportShareSheet: () -> Unit,
    onPickBackupFile: () -> Unit,
    onVerifyPassword: (String, BackupRestoreMode) -> Unit,
    onSelectMode: (BackupRestoreMode) -> Unit,
    onExecuteRestore: () -> Unit,
    onDismiss: () -> Unit,
) {
    val holder = remember(state.fileName) { BackupDialogInputHolder() }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Encrypted Vault Backup & Restore") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Backups use schema enotesmgr-backup-v1 (100% compatible with PC Web & CLI) and contain ONLY encrypted ciphertext — zero plaintext.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                // Export section
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "Export Encrypted Backup",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = onExportSaveFile,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            ) {
                                Icon(Icons.Default.Save, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Save File")
                            }
                            OutlinedButton(
                                onClick = onExportShareSheet,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            ) {
                                Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Share")
                            }
                        }
                    }
                }

                HorizontalDivider()

                // Restore section
                Text(
                    text = "Restore .enotesmgr-backup.json",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                OutlinedButton(
                    onClick = onPickBackupFile,
                    enabled = !state.isWorking,
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(Icons.Default.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (state.fileName.isNotBlank()) "Selected: ${state.fileName}" else "Choose Backup File...",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                if (!state.error.isNullOrBlank()) {
                    Text(
                        text = state.error,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                val parsed = state.parsedBackup
                if (parsed != null) {
                    Text(
                        text = "Contains ${parsed.counts.entries} active note(s) and ${parsed.counts.trash} trashed item(s)" +
                            if (parsed.accountEmailHint.isNotBlank()) " · ${parsed.accountEmailHint}" else "",
                        style = MaterialTheme.typography.bodySmall,
                    )

                    if (!state.verified) {
                        SecureOutlinedTextField(
                            value = holder.masterPassword,
                            onValueChange = { holder.masterPassword = it },
                            label = { Text("Backup Master Password") },
                            isPassword = true,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = { onVerifyPassword(holder.masterPassword, state.mode) },
                            enabled = holder.masterPassword.isNotEmpty() && !state.isWorking,
                            modifier = Modifier.fillMaxWidth(),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            Text("Verify Backup Password")
                        }
                    } else {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = state.mode == BackupRestoreMode.MERGE,
                                onClick = { onSelectMode(BackupRestoreMode.MERGE) },
                                label = { Text("Merge (Keep Existing)") },
                            )
                            FilterChip(
                                selected = state.mode == BackupRestoreMode.OVERWRITE,
                                onClick = { onSelectMode(BackupRestoreMode.OVERWRITE) },
                                label = { Text("Overwrite Matching") },
                            )
                        }
                        state.plan?.let { plan ->
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(10.dp),
                                    verticalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    Text("Restore Preview", style = MaterialTheme.typography.labelLarge)
                                    Text("• Create new: ${plan.toCreate.size}", style = MaterialTheme.typography.bodySmall)
                                    Text("• Overwrite existing: ${plan.toOverwrite.size}", style = MaterialTheme.typography.bodySmall)
                                    Text("• Skipped / kept: ${plan.skipped.size}", style = MaterialTheme.typography.bodySmall)
                                }
                            }
                            if (!isOnline) {
                                Text(
                                    text = "Connect online to restore entries to Google Drive.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                    }
                }

                if (state.isWorking) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.Center,
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp))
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
                    Text("Close")
                }
                if (state.verified && state.plan != null) {
                    Button(
                        onClick = onExecuteRestore,
                        enabled = isOnline && !state.isWorking &&
                            (state.plan.toCreate.isNotEmpty() || state.plan.toOverwrite.isNotEmpty()),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Restore Now")
                    }
                }
            }
        },
    )
}

// =============================================================================
// 4. 4-Dialect Password Manager CSV Importer Dialog (#6)
// =============================================================================

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun CsvImportDialog(
    state: CsvImportDialogState,
    onPickCsvFile: () -> Unit,
    onToggleRecord: (String) -> Unit,
    onSelectAll: (Boolean) -> Unit,
    onExecuteImport: () -> Unit,
    onDismiss: () -> Unit,
) {
    val preview = state.preview
    val selectedCount = state.selectedRecordIds.size
    val allSelected = preview != null &&
        preview.records.isNotEmpty() &&
        selectedCount == preview.records.size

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
                                text = "Import Password Manager CSV",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "Bitwarden · 1Password · Chrome/Edge · KeePassXC",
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

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = onPickCsvFile,
                        enabled = !state.isImporting,
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(Icons.Default.CloudDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (state.fileName.isNotBlank()) "File: ${state.fileName}" else "Select .csv Export File...",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }

                    if (!state.error.isNullOrBlank()) {
                        Text(
                            text = state.error,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }

                    if (preview != null) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = "Detected: ${preview.dialect.displayName} (${preview.records.size} entries)",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(
                                        onClick = { onSelectAll(!allSelected) },
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                    ) {
                                        Text(if (allSelected) "None" else "All")
                                    }
                                }
                                preview.warnings.forEach { warn ->
                                    Text(
                                        text = "• $warn",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }

                        LazyColumn(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(preview.records, key = { it.id }) { rec ->
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(8.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Checkbox(
                                            checked = rec.id in state.selectedRecordIds,
                                            onCheckedChange = { onToggleRecord(rec.id) },
                                        )
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = rec.title,
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            val subtitle = listOfNotNull(
                                                rec.username.takeIf { it.isNotBlank() },
                                                rec.url.takeIf { it.isNotBlank() },
                                                if (rec.password.isNotBlank()) "Password: ••••••" else null,
                                                if (rec.totp.isNotBlank()) "2FA" else null,
                                            ).joinToString(" · ")
                                            Text(
                                                text = subtitle,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 2,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = "CSV is parsed strictly in RAM. Passwords stay masked and are encrypted with Libsodium before saving.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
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
                        onClick = onExecuteImport,
                        enabled = selectedCount > 0 && !state.isImporting,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Import ($selectedCount)")
                    }
                }
            }
        }
    }
}

// =============================================================================
// 5. 160-Bit Local Override .key Management & Panic/Duress Password Dialogs
// =============================================================================

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OverrideKeyManagementDialog(
    lockout: LockoutUiState,
    isOnline: Boolean,
    onGenerateOrRotate: () -> Unit,
    onCopyKey: (String) -> Unit,
    onShareKeyFile: (String) -> Unit,
    onRevoke: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("160-Bit Local Override Key") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "A Local Override Key (.key) clears brute-force lockouts and unlocks the Emergency Escape Hatch without containing your Master Password or vault encryption key.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = if (lockout.hasOverrideKeyConfigured) {
                        "Status: Configured on Google Drive (Config/override.json)"
                    } else {
                        "Status: Not configured"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                val generated = lockout.generatedOverrideKey
                if (!generated.isNullOrBlank()) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = "Save this Override Key offline now (shown once):",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = generated,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { onCopyKey(generated) },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                ) {
                                    Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Copy")
                                }
                                Button(
                                    onClick = { onShareKeyFile(generated) },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                ) {
                                    Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Save .key")
                                }
                            }
                        }
                    }
                }
                if (!isOnline) {
                    Text(
                        text = "Connect online to generate, rotate, or revoke your Override Key.",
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
                if (lockout.hasOverrideKeyConfigured) {
                    TextButton(
                        onClick = onRevoke,
                        enabled = isOnline,
                        colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Revoke")
                    }
                }
                TextButton(
                    onClick = onDismiss,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Done")
                }
                Button(
                    onClick = onGenerateOrRotate,
                    enabled = isOnline,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text(if (lockout.hasOverrideKeyConfigured) "Rotate Key" else "Generate Key")
                }
            }
        },
    )
}

@Stable
private class DuressDialogInputHolder {
    var currentMaster by mutableStateOf("")
    var newDuress by mutableStateOf("")
    var confirmDuress by mutableStateOf("")
    var localError by mutableStateOf<String?>(null)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DuressPasswordDialog(
    hasDuressConfigured: Boolean,
    inlineError: String?,
    onSaveDuress: (duressPassword: String, currentMasterPassword: String) -> Unit,
    onClearDuress: () -> Unit,
    onDismiss: () -> Unit,
) {
    val holder = remember { DuressDialogInputHolder() }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Panic / Duress Master Password") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Stored strictly on this device (NEVER synced to Google Drive). Entering this password on the unlock screen silently wipes all local caches, keys, and offline vaults while leaving Google Drive untouched.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SecureOutlinedTextField(
                    value = holder.currentMaster,
                    onValueChange = {
                        holder.currentMaster = it
                        holder.localError = null
                    },
                    label = { Text("Current Master Password") },
                    isPassword = true,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                SecureOutlinedTextField(
                    value = holder.newDuress,
                    onValueChange = {
                        holder.newDuress = it
                        holder.localError = null
                    },
                    label = { Text("Panic / Duress Password (min 4 chars)") },
                    isPassword = true,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                SecureOutlinedTextField(
                    value = holder.confirmDuress,
                    onValueChange = {
                        holder.confirmDuress = it
                        holder.localError = null
                    },
                    label = { Text("Confirm Panic Password") },
                    isPassword = true,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                val err = holder.localError ?: inlineError
                if (!err.isNullOrBlank()) {
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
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
                if (hasDuressConfigured) {
                    TextButton(
                        onClick = {
                            onClearDuress()
                            onDismiss()
                        },
                        colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Remove")
                    }
                }
                TextButton(
                    onClick = onDismiss,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Cancel")
                }
                Button(
                    onClick = {
                        if (holder.newDuress != holder.confirmDuress) {
                            holder.localError = "Panic passwords do not match."
                        } else if (holder.currentMaster.isEmpty() || holder.newDuress.isEmpty()) {
                            holder.localError = "Fill in both your Master Password and Panic Password."
                        } else {
                            onSaveDuress(holder.newDuress, holder.currentMaster)
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text(if (hasDuressConfigured) "Update Panic Password" else "Save Panic Password")
                }
            }
        },
    )
}

// =============================================================================
// 6. Strict PC-Only Trusted Devices Admin Console & Emergency Escape Hatch (v18)
// =============================================================================

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TrustedDevicesAdminCard(
    console: TrustedDevicesConsoleState,
    isOnline: Boolean,
    onOpenEscapeHatch: () -> Unit,
    onLockEscapeHatch: () -> Unit,
    onRevokeDevice: (String) -> Unit,
    onRenameDevice: (String, String) -> Unit,
    onRevokeAllOthers: (Boolean) -> Unit,
) {
    var renameTarget by remember { mutableStateOf<ConsoleDeviceItem?>(null) }
    var confirmRevokeAll by remember { mutableStateOf(false) }
    val extColors = LocalENotesExtendedColors.current

    Surface(
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(Icons.Default.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text(
                    text = "Trusted Devices Admin Console",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            if (!console.access.allowed) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.5f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(Icons.Default.Computer, contentDescription = null, modifier = Modifier.size(18.dp))
                            Text(
                                text = "Managed from PC Web Console Only",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Text(
                            text = "Mobile and Android devices cannot manage or revoke your PC by default. Open ${DeviceConsolePolicy.PC_ADMIN_CONSOLE_URL} on your PC to manage trusted devices.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                        if (console.devices.isNotEmpty()) {
                            val activeCount = console.devices.count { !it.isRevoked }
                            Text(
                                text = "$activeCount active trusted device(s) registered in your encrypted vault.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        OutlinedButton(
                            onClick = onOpenEscapeHatch,
                            enabled = isOnline,
                            modifier = Modifier.fillMaxWidth(),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            Icon(Icons.Default.Key, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Lost PC? Unlock Emergency Escape Hatch")
                        }
                    }
                }
            } else {
                // Emergency Escape Hatch session-only unlocked banner
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = extColors.sensitiveContainer.copy(alpha = 0.65f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Emergency Escape Hatch Active",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = "Session-only (never persisted). Locks automatically on background or logout.",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        TextButton(
                            onClick = onLockEscapeHatch,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        ) {
                            Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Lock")
                        }
                    }
                }

                if (console.devices.isEmpty()) {
                    Text(
                        text = "No trusted devices registered yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    console.devices.forEach { dev ->
                        ConsoleDeviceRow(
                            device = dev,
                            onRename = { renameTarget = dev },
                            onRevoke = { onRevokeDevice(dev.deviceId) },
                        )
                    }
                }

                OutlinedButton(
                    onClick = { confirmRevokeAll = true },
                    enabled = isOnline,
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(Icons.Default.Warning, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Revoke All Other Devices")
                }
            }
        }
    }

    renameTarget?.let { target ->
        RenameTrustedDeviceDialog(
            currentLabel = target.label,
            onConfirm = { newLabel ->
                renameTarget = null
                onRenameDevice(target.deviceId, newLabel)
            },
            onDismiss = { renameTarget = null },
        )
    }

    if (confirmRevokeAll) {
        AlertDialog(
            onDismissRequest = { confirmRevokeAll = false },
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 520.dp),
            properties = DialogProperties(usePlatformDefaultWidth = false),
            title = { Text("Revoke All Other Devices?") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text("This increments your vault device epoch and marks all other devices revoked so their offline caches wipe on next reconnect.")
                }
            },
            confirmButton = {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        onClick = { confirmRevokeAll = false },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            confirmRevokeAll = false
                            onRevokeAllOthers(true)
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Revoke All Others")
                    }
                }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ConsoleDeviceRow(
    device: ConsoleDeviceItem,
    onRename: () -> Unit,
    onRevoke: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = if (device.isMobile) Icons.Default.PhoneAndroid else Icons.Default.Computer,
                    contentDescription = null,
                    tint = if (device.isRevoked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                )
                Spacer(modifier = Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = device.label,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    val metaText = buildString {
                        if (device.isCurrent) append("This device · ")
                        if (device.isAdmin) append("PC Admin · ")
                        if (device.isRevoked) {
                            append("Revoked ${formatEpochShort(device.revokedAt ?: 0L)}")
                        } else {
                            append("Synced ${formatEpochShort(device.lastSyncAt)}")
                        }
                    }
                    Text(
                        text = metaText,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (device.isRevoked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (!device.isRevoked) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    TextButton(
                        onClick = onRename,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    ) {
                        Icon(Icons.Default.Edit, contentDescription = "Rename device", modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Rename")
                    }
                    if (!device.isCurrent) {
                        TextButton(
                            onClick = onRevoke,
                            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text("Revoke")
                        }
                    }
                }
            }
        }
    }
}

@Stable
private class EscapeHatchInputHolder {
    var selectedTab by mutableIntStateOf(0)
    var recoveryCode by mutableStateOf("")
    var overrideKey by mutableStateOf("")
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun EscapeHatchDialog(
    error: String?,
    onUnlockWithRecoveryCode: (String) -> Unit,
    onUnlockWithOverrideKey: (String) -> Unit,
    onPickOverrideKeyFile: () -> Unit,
    onDismiss: () -> Unit,
) {
    val holder = remember { EscapeHatchInputHolder() }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Emergency Escape Hatch") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Lost access to your PC? Verify a 16-digit Recovery Code or Local Override .key to manage devices for this session only. Your phone will NOT be added as a permanent admin.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                PrimaryTabRow(
                    selectedTabIndex = holder.selectedTab,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Tab(
                        selected = holder.selectedTab == 0,
                        onClick = { holder.selectedTab = 0 },
                    ) {
                        Text(
                            text = "Recovery Code",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 6.dp, vertical = 12.dp),
                            textAlign = TextAlign.Center,
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Tab(
                        selected = holder.selectedTab == 1,
                        onClick = { holder.selectedTab = 1 },
                    ) {
                        Text(
                            text = "Override .key",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 6.dp, vertical = 12.dp),
                            textAlign = TextAlign.Center,
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                if (holder.selectedTab == 0) {
                    SecureOutlinedTextField(
                        value = holder.recoveryCode,
                        onValueChange = { holder.recoveryCode = it },
                        label = { Text("16-Digit Recovery Code") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                    SecureOutlinedTextField(
                        value = holder.overrideKey,
                        onValueChange = { holder.overrideKey = it },
                        label = { Text("32-Char Override Key or .key contents") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = onPickOverrideKeyFile,
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(Icons.Default.FileOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Load Override .key File")
                    }
                }
                if (!error.isNullOrBlank()) {
                    Text(
                        text = error,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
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
                        if (holder.selectedTab == 0) {
                            onUnlockWithRecoveryCode(holder.recoveryCode)
                        } else {
                            onUnlockWithOverrideKey(holder.overrideKey)
                        }
                    },
                    enabled = if (holder.selectedTab == 0) {
                        holder.recoveryCode.isNotBlank()
                    } else {
                        holder.overrideKey.isNotBlank()
                    },
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Unlock Session")
                }
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RenameTrustedDeviceDialog(
    currentLabel: String,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var label by remember(currentLabel) { mutableStateOf(currentLabel) }
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Rename Device") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                SecureOutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Device Name (max 48 chars)") },
                    isPassword = false,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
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
                    onClick = { onConfirm(label) },
                    enabled = label.trim().isNotEmpty(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Rename")
                }
            }
        },
    )
}
