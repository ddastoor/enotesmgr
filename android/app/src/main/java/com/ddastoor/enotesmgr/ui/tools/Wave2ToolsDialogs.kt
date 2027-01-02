package com.ddastoor.enotesmgr.ui.tools

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.MergeType
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.CalendarMonth
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Compress
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FolderZip
import androidx.compose.material.icons.filled.Print
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.RestoreFromTrash
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.audit.DuplicateCluster
import com.ddastoor.enotesmgr.core.audit.SafeMergePreview
import com.ddastoor.enotesmgr.core.deaddrop.DeadDropBuilder
import com.ddastoor.enotesmgr.core.expiry.ExpiryStatus
import com.ddastoor.enotesmgr.core.media.StorageCategory
import com.ddastoor.enotesmgr.core.media.VaultStorageAnalyzer
import com.ddastoor.enotesmgr.core.totp.AuthenticatorHub
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.AuthenticatorHubDialogState
import com.ddastoor.enotesmgr.viewmodel.EmergencyBinderDialogState
import com.ddastoor.enotesmgr.viewmodel.ExpiryRadarDialogState
import com.ddastoor.enotesmgr.viewmodel.SecurityAuditDialogState
import com.ddastoor.enotesmgr.viewmodel.StorageAnalyzerDialogState
import com.ddastoor.enotesmgr.viewmodel.TrashDialogState
import kotlinx.coroutines.delay

/**
 * 30-Day Encrypted Trash dialog (#17) supporting Restore, Permanent Delete, and Empty Trash.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun TrashDialog(
    state: TrashDialogState,
    trashDays: Int,
    onRestore: (String) -> Unit,
    onDeleteForever: (String) -> Unit,
    onEmptyTrash: () -> Unit,
    onDismiss: () -> Unit,
) {
    var confirmEmpty by remember { mutableStateOf(false) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(16.dp),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = "Encrypted Trash",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "Auto-purged after $trashDays days",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Filled.Close, contentDescription = "Close Trash")
                        }
                    },
                    actions = {
                        if (state.items.isNotEmpty() && !state.isLoading) {
                            TextButton(
                                onClick = { confirmEmpty = true },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                            ) {
                                Text("Empty", color = MaterialTheme.colorScheme.error)
                            }
                        }
                    },
                )

                if (state.isLoading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                if (!state.error.isNullOrBlank()) {
                    Text(
                        text = state.error,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                if (!state.isLoading && state.items.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(
                            modifier = Modifier
                                .verticalScroll(rememberScrollState())
                                .padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Filled.DeleteOutline,
                                contentDescription = null,
                                modifier = Modifier.size(44.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = "Trash is empty",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(state.items, key = { it.id }) { item ->
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = if (item.sensitive) "🔒 ${item.name}" else item.name,
                                            style = MaterialTheme.typography.titleSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "${item.daysRemaining} day(s) left before auto-purge",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    IconButton(onClick = { onRestore(item.id) }) {
                                        Icon(
                                            imageVector = Icons.Filled.RestoreFromTrash,
                                            contentDescription = "Restore note",
                                            tint = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                    IconButton(onClick = { onDeleteForever(item.id) }) {
                                        Icon(
                                            imageVector = Icons.Filled.DeleteForever,
                                            contentDescription = "Delete forever",
                                            tint = MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (confirmEmpty) {
        AlertDialog(
            onDismissRequest = { confirmEmpty = false },
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 520.dp),
            properties = DialogProperties(usePlatformDefaultWidth = false),
            title = { Text("Empty Trash?") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text("Permanently delete all ${state.items.size} note(s) in Trash? This cannot be undone.")
                }
            },
            confirmButton = {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        onClick = { confirmEmpty = false },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            confirmEmpty = false
                            onEmptyTrash()
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Empty Trash")
                    }
                }
            },
        )
    }
}

/**
 * Expiry Radar dialog (#4) showing Expired / Urgent (<=30d) / Upcoming (<=90d) / OK items
 * with 1-tap safe `.ics` calendar export (zero secrets!) and jump-to-note.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ExpiryRadarDialog(
    state: ExpiryRadarDialogState,
    onOpenNote: (String) -> Unit,
    onExportIcs: (title: String, isoDate: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(16.dp),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Text(
                            text = "Expiry Radar",
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Filled.Close, contentDescription = "Close Expiry Radar")
                        }
                    },
                )

                if (state.isLoading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = "Scanning notes in RAM for renewal & expiry dates...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    val report = state.report
                    if (report != null) {
                        FlowRow(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            SummaryPill("Expired: ${report.expiredCount}", MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
                            SummaryPill("<= 30d: ${report.urgentCount}", extended.sensitiveContainer, extended.onSensitiveContainer)
                            SummaryPill("<= 90d: ${report.upcomingCount}", MaterialTheme.colorScheme.primaryContainer, MaterialTheme.colorScheme.onPrimaryContainer)
                            SummaryPill("OK: ${report.okCount}", extended.success.copy(alpha = 0.16f), extended.success)
                        }
                    }

                    val items = report?.items.orEmpty()
                    if (items.isEmpty()) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .padding(24.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = "No expiring cards, passports, domains, or renewal dates detected.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    } else {
                        LazyColumn(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(items) { item ->
                                val (badgeBg, badgeFg, statusText) = when (item.status) {
                                    ExpiryStatus.EXPIRED -> Triple(
                                        MaterialTheme.colorScheme.errorContainer,
                                        MaterialTheme.colorScheme.onErrorContainer,
                                        "Expired ${-item.daysRemaining}d ago",
                                    )
                                    ExpiryStatus.URGENT_30_DAYS -> Triple(
                                        extended.sensitiveContainer,
                                        extended.onSensitiveContainer,
                                        "In ${item.daysRemaining}d",
                                    )
                                    ExpiryStatus.UPCOMING_90_DAYS -> Triple(
                                        MaterialTheme.colorScheme.primaryContainer,
                                        MaterialTheme.colorScheme.onPrimaryContainer,
                                        "In ${item.daysRemaining}d",
                                    )
                                    ExpiryStatus.OK -> Triple(
                                        extended.success.copy(alpha = 0.16f),
                                        extended.success,
                                        "In ${item.daysRemaining}d",
                                    )
                                }
                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            onDismiss()
                                            onOpenNote(item.noteId)
                                        },
                                    shape = RoundedCornerShape(14.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(12.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = item.noteName,
                                                style = MaterialTheme.typography.titleSmall,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                text = "${item.label} • ${item.date}",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                            Spacer(Modifier.height(4.dp))
                                            SummaryPill(statusText, badgeBg, badgeFg)
                                        }
                                        OutlinedButton(
                                            onClick = { onExportIcs("${item.noteName} — ${item.label}", item.date) },
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                        ) {
                                            Icon(Icons.Filled.CalendarMonth, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text(".ics")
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

/**
 * Security & Hygiene Audit dialog (#13 HIBP k-anonymity + Local Password Audit + #33 Duplicate Safe Merge).
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SecurityAuditDialog(
    state: SecurityAuditDialogState,
    isOffline: Boolean,
    onRunHibp: () -> Unit,
    onOpenNote: (String) -> Unit,
    onPreviewMerge: (DuplicateCluster, String?) -> Unit,
    onClearMergePreview: () -> Unit,
    onApplyMerge: (SafeMergePreview, Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    var selectedTab by remember { mutableIntStateOf(0) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(16.dp),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Text(
                            text = "Security & Hygiene Audit",
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Filled.Close, contentDescription = "Close Security Audit")
                        }
                    },
                )

                PrimaryScrollableTabRow(
                    selectedTabIndex = selectedTab,
                    edgePadding = 8.dp,
                ) {
                    Tab(
                        selected = selectedTab == 0,
                        onClick = { selectedTab = 0 },
                        text = {
                            Text(
                                text = "Strength",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                    Tab(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        text = {
                            Text(
                                text = "Breaches",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                    Tab(
                        selected = selectedTab == 2,
                        onClick = { selectedTab = 2 },
                        text = {
                            val dupCount = state.duplicateReport?.clusters?.size ?: 0
                            Text(
                                text = if (dupCount > 0) "Duplicates ($dupCount)" else "Duplicates",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                }

                if (state.isScanningLocal) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("Analyzing non-sensitive notes locally in RAM...")
                    }
                } else {
                    if (state.skippedSensitiveCount > 0) {
                        Text(
                            text = "Skipped ${state.skippedSensitiveCount} locked Sensitive Note(s) (never auto-decrypted).",
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (!state.error.isNullOrBlank()) {
                        Text(
                            text = state.error,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }

                    when (selectedTab) {
                        0 -> {
                            val local = state.localReport
                            LazyColumn(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentPadding = PaddingValues(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                item {
                                    FlowRow(
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        SummaryPill("Checked: ${local?.totalChecked ?: 0}", MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.colorScheme.onSurfaceVariant)
                                        SummaryPill("Weak: ${local?.weak?.size ?: 0}", MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
                                        SummaryPill("Reused groups: ${local?.reusedGroups?.size ?: 0}", extended.sensitiveContainer, extended.onSensitiveContainer)
                                    }
                                }
                                if (local != null && local.weak.isEmpty() && local.reusedGroups.isEmpty()) {
                                    item {
                                        Text(
                                            text = "No weak or reused passwords found across scanned notes.",
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = extended.success,
                                        )
                                    }
                                }
                                if (!local?.weak.isNullOrEmpty()) {
                                    item {
                                        Text(
                                            text = "Weak Passwords",
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                        )
                                    }
                                    items(local!!.weak) { finding ->
                                        Surface(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clickable {
                                                    onDismiss()
                                                    onOpenNote(finding.noteId)
                                                },
                                            shape = RoundedCornerShape(12.dp),
                                            color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.45f),
                                        ) {
                                            Column(modifier = Modifier.padding(12.dp)) {
                                                Text(
                                                    text = "${finding.noteName} • ${finding.label}",
                                                    style = MaterialTheme.typography.titleSmall,
                                                )
                                                Text(
                                                    text = "${finding.strengthLabel} (${finding.entropyBits} bits) — ${finding.reasons.joinToString(", ")}",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                                )
                                            }
                                        }
                                    }
                                }
                                if (!local?.reusedGroups.isNullOrEmpty()) {
                                    item {
                                        Text(
                                            text = "Reused Passwords",
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                        )
                                    }
                                    items(local!!.reusedGroups) { group ->
                                        Surface(
                                            modifier = Modifier.fillMaxWidth(),
                                            shape = RoundedCornerShape(12.dp),
                                            color = extended.sensitiveContainer.copy(alpha = 0.5f),
                                        ) {
                                            Column(
                                                modifier = Modifier.padding(12.dp),
                                                verticalArrangement = Arrangement.spacedBy(4.dp),
                                            ) {
                                                Text(
                                                    text = "Shared across ${group.count} entries:",
                                                    style = MaterialTheme.typography.labelLarge,
                                                    fontWeight = FontWeight.SemiBold,
                                                )
                                                group.entries.forEach { e ->
                                                    Text(
                                                        text = "• ${e.noteName} (${e.label})",
                                                        modifier = Modifier.clickable {
                                                            onDismiss()
                                                            onOpenNote(e.noteId)
                                                        },
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.primary,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        1 -> {
                            val hibp = state.hibpReport
                            LazyColumn(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentPadding = PaddingValues(16.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                item(key = "hibp_header") {
                                    Surface(
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(14.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(12.dp),
                                            verticalArrangement = Arrangement.spacedBy(6.dp),
                                        ) {
                                            Text(
                                                text = "Privacy-Preserving Breach Check (HIBP k-Anonymity)",
                                                style = MaterialTheme.typography.titleSmall,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                            Text(
                                                text = "Opt-in only. Sends strictly the first 5 characters of each password's SHA-1 hash with Add-Padding: true. Plaintext passwords never leave your device.",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                            Button(
                                                onClick = onRunHibp,
                                                enabled = !state.isCheckingHibp && !isOffline &&
                                                    (state.localReport?.candidates?.isNotEmpty() == true),
                                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                                            ) {
                                                Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                                                Spacer(Modifier.width(6.dp))
                                                Text(if (state.isCheckingHibp) "Checking..." else "Check Passwords Against HIBP")
                                            }
                                        }
                                    }
                                }

                                if (state.isCheckingHibp) {
                                    item(key = "hibp_progress") {
                                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            val prog = state.hibpProgress
                                            if (prog != null && prog.total > 0) {
                                                LinearProgressIndicator(
                                                    progress = { prog.completed.toFloat() / prog.total.toFloat() },
                                                    modifier = Modifier.fillMaxWidth(),
                                                )
                                                Text(
                                                    text = "Checked ${prog.completed} / ${prog.total} hash prefixes...",
                                                    style = MaterialTheme.typography.labelSmall,
                                                )
                                            } else {
                                                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                                            }
                                        }
                                    }
                                }

                                if (hibp != null) {
                                    if (hibp.breached.isEmpty()) {
                                        item(key = "hibp_clean") {
                                            Text(
                                                text = "Good news: 0 of ${hibp.checkedCount} checked passwords appeared in known data breaches.",
                                                style = MaterialTheme.typography.bodyMedium,
                                                color = extended.success,
                                            )
                                        }
                                    } else {
                                        items(hibp.breached) { b ->
                                            Surface(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clickable {
                                                        onDismiss()
                                                        onOpenNote(b.noteId)
                                                    },
                                                shape = RoundedCornerShape(12.dp),
                                                color = MaterialTheme.colorScheme.errorContainer,
                                            ) {
                                                Column(modifier = Modifier.padding(12.dp)) {
                                                    Text(
                                                        text = "${b.noteName} • ${b.label}",
                                                        style = MaterialTheme.typography.titleSmall,
                                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                                    )
                                                    Text(
                                                        text = "Seen ${b.count} times in public breaches — rotate immediately.",
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        2 -> {
                            val dupReport = state.duplicateReport
                            val clusters = dupReport?.clusters.orEmpty()
                            LazyColumn(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentPadding = PaddingValues(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                if (clusters.isEmpty()) {
                                    item {
                                        Text(
                                            text = "No duplicate login clusters found across ${dupReport?.scannedCount ?: 0} scanned notes.",
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = extended.success,
                                        )
                                    }
                                } else {
                                    items(clusters, key = { it.id }) { cluster ->
                                        Surface(
                                            modifier = Modifier.fillMaxWidth(),
                                            shape = RoundedCornerShape(14.dp),
                                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                        ) {
                                            Column(
                                                modifier = Modifier.padding(12.dp),
                                                verticalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                Text(
                                                    text = "${cluster.reasonLabel}: ${cluster.matchDetail}",
                                                    style = MaterialTheme.typography.titleSmall,
                                                    fontWeight = FontWeight.SemiBold,
                                                )
                                                cluster.items.forEach { item ->
                                                    Text(
                                                        text = "• ${item.name}" +
                                                            (if (item.username.isNotBlank()) " (${item.username})" else ""),
                                                        style = MaterialTheme.typography.bodySmall,
                                                    )
                                                }
                                                FlowRow(
                                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                                ) {
                                                    OutlinedButton(
                                                        onClick = { onPreviewMerge(cluster, cluster.items.firstOrNull()?.id) },
                                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                                    ) {
                                                        Icon(Icons.AutoMirrored.Filled.MergeType, contentDescription = null, modifier = Modifier.size(16.dp))
                                                        Spacer(Modifier.width(4.dp))
                                                        Text("Preview Safe Merge")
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
        }
    }

    val preview = state.mergePreview
    if (preview != null) {
        var trashSecondaries by remember(preview) { mutableStateOf(true) }
        AlertDialog(
            onDismissRequest = onClearMergePreview,
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 520.dp),
            properties = DialogProperties(usePlatformDefaultWidth = false),
            title = { Text("Safe Merge Preview") },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Target: \"${preview.mergedTitle}\" (+${preview.addedLineCount} unique lines, ${preview.deduplicatedLineCount} duplicates removed)",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                                .padding(10.dp),
                        ) {
                            Text(
                                text = preview.mergedLines.joinToString("\n"),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                softWrap = false,
                            )
                        }
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { trashSecondaries = !trashSecondaries },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = trashSecondaries, onCheckedChange = { trashSecondaries = it })
                        Text(
                            text = "Move merged duplicate note(s) to 30-Day Trash",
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
                        onClick = onClearMergePreview,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = { onApplyMerge(preview, trashSecondaries) },
                        enabled = !isOffline,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Apply Safe Merge")
                    }
                }
            },
        )
    }
}

/**
 * Self-Contained Encrypted HTML Dead Drop dialog (#9).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeadDropDialog(
    initialTitle: String,
    initialContent: String,
    onCopyPassphrase: (String) -> Unit,
    onCreateAndShare: (title: String, content: String, passphrase: String, expiresInHours: Int?) -> Unit,
    onDismiss: () -> Unit,
) {
    var title by remember(initialTitle) { mutableStateOf(initialTitle) }
    var content by remember(initialContent) { mutableStateOf(initialContent) }
    var passphrase by remember { mutableStateOf(DeadDropBuilder.generatePassphrase().value) }
    var passphraseVisible by remember { mutableStateOf(true) }
    var expiryHours by remember { mutableStateOf<Int?>(72) }

    val validation = remember(passphrase) { DeadDropBuilder.validatePassphrase(passphrase) }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Create Encrypted Dead Drop") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Generates a standalone offline .html file encrypted with WebCrypto AES-256-GCM + PBKDF2-SHA256. Share the passphrase separately.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SecureOutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Title") },
                    isPassword = false,
                )
                SecureOutlinedTextField(
                    value = content,
                    onValueChange = { content = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Secret message or note content") },
                    isPassword = false,
                    singleLine = false,
                    maxLines = 5,
                )
                SecureOutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Unlock passphrase (min ${DeadDropBuilder.MIN_PASSPHRASE_LENGTH} chars)") },
                    isPassword = true,
                    passwordVisible = passphraseVisible,
                    onTogglePasswordVisibility = { passphraseVisible = !passphraseVisible },
                    isError = !validation.ok,
                    supportingText = if (!validation.ok) {
                        { Text(validation.reason) }
                    } else null,
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { passphrase = DeadDropBuilder.generatePassphrase().value },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Icon(Icons.Filled.AutoAwesome, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Generate")
                    }
                    OutlinedButton(
                        onClick = { onCopyPassphrase(passphrase) },
                        enabled = passphrase.isNotBlank(),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Copy Pass")
                    }
                }
                Text("Optional expiry notice:", style = MaterialTheme.typography.labelMedium)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(null to "None", 24 to "24h", 72 to "3 days", 168 to "7 days").forEach { (hrs, lbl) ->
                        FilterChip(
                            selected = expiryHours == hrs,
                            onClick = { expiryHours = hrs },
                            label = { Text(lbl) },
                        )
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
                        onCreateAndShare(title.trim(), content, passphrase, expiryHours)
                        onDismiss()
                    },
                    enabled = validation.ok && content.isNotBlank(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(Icons.Filled.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Encrypt & Share")
                }
            }
        },
    )
}

/**
 * Printable Emergency Recovery Sheet prompt (#16) -> native Android PrintManager (zero WebView).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PrintEmergencySheetDialog(
    accountEmail: String,
    recoveryCodes: List<String> = emptyList(),
    onPrint: (masterHint: String, includeCodes: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    var masterHint by remember { mutableStateOf("") }
    var includeCodes by remember(recoveryCodes) { mutableStateOf(recoveryCodes.isNotEmpty()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        icon = { Icon(Icons.Filled.Print, contentDescription = null) },
        title = { Text("Print Emergency Recovery Sheet") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Prints a clean offline Emergency Recovery Sheet for $accountEmail using Android's native print engine (zero WebView, zero network).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = extended.sensitiveContainer,
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Filled.Warning, contentDescription = null, tint = extended.onSensitiveContainer, modifier = Modifier.size(18.dp))
                        Text(
                            text = "NEVER type your actual Master Password into the hint box — store only a personal memory cue.",
                            style = MaterialTheme.typography.bodySmall,
                            color = extended.onSensitiveContainer,
                        )
                    }
                }
                SecureOutlinedTextField(
                    value = masterHint,
                    onValueChange = { masterHint = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Optional Master Password hint") },
                    isPassword = false,
                )
                if (recoveryCodes.isNotEmpty()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { includeCodes = !includeCodes },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = includeCodes, onCheckedChange = { includeCodes = it })
                        Text(
                            text = "Include ${recoveryCodes.size} recovery codes on printed sheet",
                            style = MaterialTheme.typography.bodySmall,
                        )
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
                        onPrint(masterHint, includeCodes)
                        onDismiss()
                    },
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(Icons.Filled.Print, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Print Sheet")
                }
            }
        },
    )
}

/**
 * Multi-select note picker for Selective Offline Caching (`offlineCacheScope == "selected"`, #22).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SelectiveOfflinePickerDialog(
    entries: List<DriveFileEntry>,
    initialSelectedIds: List<String>,
    onSave: (List<String>) -> Unit,
    onDismiss: () -> Unit,
) {
    var selected by remember(initialSelectedIds) { mutableStateOf(initialSelectedIds.toSet()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        title = { Text("Select Offline Notes (${selected.size})") },
        text = {
            if (entries.isEmpty()) {
                Text("No notes in vault yet.", style = MaterialTheme.typography.bodyMedium)
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    items(entries, key = { it.id }) { entry ->
                        val checked = entry.id in selected
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    selected = if (checked) selected - entry.id else selected + entry.id
                                }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = {
                                    selected = if (it) selected + entry.id else selected - entry.id
                                },
                            )
                            Text(
                                text = if (entry.appProperties["Sensitive"] == "yes") "🔒 ${entry.name}" else entry.name,
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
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
                        onSave(selected.toList())
                        onDismiss()
                    },
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Save Selection")
                }
            }
        },
    )
}

@Composable
private fun SummaryPill(text: String, bg: Color, fg: Color) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = bg,
        border = BorderStroke(1.dp, fg.copy(alpha = 0.25f)),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = fg,
            maxLines = 1,
            softWrap = false,
        )
    }
}

// ============================================================================
// Phase 6 Wave A Productivity Dialogs (#10, #23, #22)
// ============================================================================

/**
 * Live 2FA Authenticator Hub dialog (#10).
 *
 * Displays live RFC 6238 TOTP codes aggregated across normal notes plus any currently unlocked
 * Sensitive Note in RAM (strictly skipping locked Sensitive Notes), with 1-second countdown rings,
 * instant search filtering, and tap-to-copy via `SecureClipboardManager` (30s auto-clear).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AuthenticatorHubDialog(
    state: AuthenticatorHubDialogState,
    shoulderSurfingMode: Boolean = false,
    isPrivacyCurtainActive: Boolean = false,
    initialNowMs: Long? = null,
    onCopyCode: (code: String, label: String) -> Unit,
    onOpenNote: (String) -> Unit,
    onDismiss: () -> Unit,
    onScanQr: (() -> Unit)? = null,
) {
    val extended = LocalENotesExtendedColors.current
    var query by remember { mutableStateOf("") }
    var nowMs by remember(initialNowMs) { mutableLongStateOf(initialNowMs ?: System.currentTimeMillis()) }

    if (initialNowMs == null) {
        LaunchedEffect(Unit) {
            while (true) {
                delay(1_000L)
                nowMs = System.currentTimeMillis()
            }
        }
    }

    val filtered = remember(state.entries, query) {
        AuthenticatorHub.filterEntries(state.entries, query)
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(16.dp)
                .testTag("authenticator_hub_dialog"),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = "2FA Authenticator Hub",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${state.entries.size} live code(s) • Tap to copy (30s)",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Filled.Close, contentDescription = "Close 2FA Hub")
                        }
                    },
                    actions = {
                        if (onScanQr != null) {
                            TextButton(onClick = onScanQr) {
                                Icon(
                                    Icons.Filled.QrCodeScanner,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(Modifier.width(4.dp))
                                Text("Scan QR", maxLines = 1, softWrap = false)
                            }
                        }
                    },
                )

                if (state.isLoading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = "Scanning notes in RAM for 2FA codes...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    if (!state.error.isNullOrBlank()) {
                        Text(
                            text = state.error,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }

                    if (state.skippedSensitiveCount > 0) {
                        Text(
                            text = "Skipped ${state.skippedSensitiveCount} locked Sensitive Note(s). Unlock a Sensitive Note to include its 2FA codes.",
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    if (state.entries.isNotEmpty()) {
                        SecureOutlinedTextField(
                            value = query,
                            onValueChange = { query = it },
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 6.dp),
                            placeholder = { Text("Search issuer, account, or note...") },
                            leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                            isPassword = false,
                            singleLine = true,
                        )
                    }

                    if (filtered.isEmpty()) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .padding(24.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Timer,
                                    contentDescription = null,
                                    modifier = Modifier.size(40.dp),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = if (state.entries.isEmpty()) {
                                        "No 2FA authenticator codes found in unlocked notes."
                                    } else {
                                        "No 2FA entries match \"$query\"."
                                    },
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    } else {
                        LazyColumn(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            items(filtered, key = { it.id }) { entry ->
                                val live = AuthenticatorHub.computeLiveCode(entry, nowMs)
                                val displayTitle = if (shoulderSurfingMode) "••••••" else entry.label
                                val displaySub = if (shoulderSurfingMode) {
                                    "Tap to copy (30s auto-clear)"
                                } else {
                                    buildString {
                                        append(entry.noteName)
                                        if (entry.isFromSensitive) append(" • Unlocked Sensitive")
                                    }
                                }
                                val displayCode = if (isPrivacyCurtainActive) "••• •••" else live.formattedCode
                                val urgentColor = if (live.remainingSeconds <= 5) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    MaterialTheme.colorScheme.primary
                                }

                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            if (!isPrivacyCurtainActive) {
                                                onCopyCode(live.code, entry.label)
                                            }
                                        },
                                    shape = RoundedCornerShape(16.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                    border = BorderStroke(
                                        1.dp,
                                        if (entry.isFromSensitive) {
                                            extended.sensitive.copy(alpha = 0.45f)
                                        } else {
                                            MaterialTheme.colorScheme.outlineVariant
                                        },
                                    ),
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(12.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        Box(
                                            modifier = Modifier.size(44.dp),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            CircularProgressIndicator(
                                                progress = { live.progress },
                                                modifier = Modifier.fillMaxSize(),
                                                color = urgentColor,
                                                strokeWidth = 3.5.dp,
                                            )
                                            Text(
                                                text = "${live.remainingSeconds}s",
                                                style = MaterialTheme.typography.labelSmall,
                                                fontWeight = FontWeight.Bold,
                                                color = urgentColor,
                                                maxLines = 1,
                                                softWrap = false,
                                            )
                                        }

                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = displayTitle,
                                                style = MaterialTheme.typography.titleSmall,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                text = displaySub,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Spacer(Modifier.height(4.dp))
                                            Text(
                                                text = displayCode,
                                                style = MaterialTheme.typography.titleLarge.copy(
                                                    fontFamily = FontFamily.Monospace,
                                                    fontWeight = FontWeight.Bold,
                                                ),
                                                color = urgentColor,
                                                maxLines = 1,
                                                softWrap = false,
                                            )
                                        }

                                        Column(horizontalAlignment = Alignment.End) {
                                            IconButton(
                                                onClick = {
                                                    if (!isPrivacyCurtainActive) {
                                                        onCopyCode(live.code, entry.label)
                                                    }
                                                },
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Filled.ContentCopy,
                                                    contentDescription = "Copy 2FA code",
                                                    tint = MaterialTheme.colorScheme.primary,
                                                )
                                            }
                                            IconButton(
                                                onClick = {
                                                    onDismiss()
                                                    onOpenNote(entry.noteId)
                                                },
                                            ) {
                                                Icon(
                                                    imageVector = Icons.AutoMirrored.Filled.OpenInNew,
                                                    contentDescription = "Open note",
                                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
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
}

/**
 * Vault Storage Analyzer & One-Tap Media Compressor dialog (#23).
 *
 * Breaks down encrypted vault storage across Rich-Text Notes, Uploaded Media & PDFs, and
 * Sensitive Notes, and lets users compress oversized embedded images (>= 300 KB) in place
 * while Google Drive retains 30-day Previous Versions.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun StorageAnalyzerDialog(
    state: StorageAnalyzerDialogState,
    isOffline: Boolean,
    onCompressNote: (String) -> Unit,
    onOpenNote: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(16.dp)
                .testTag("storage_analyzer_dialog"),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Text(
                            text = "Vault Storage & Compressor",
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Filled.Close, contentDescription = "Close Storage Analyzer")
                        }
                    },
                )

                if (state.isLoading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = "Analyzing encrypted vault storage...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    val report = state.report
                    LazyColumn(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        if (!state.error.isNullOrBlank()) {
                            item(key = "storage_err") {
                                Text(
                                    text = state.error,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }

                        if (!state.lastCompressionSummary.isNullOrBlank()) {
                            item(key = "storage_summary_banner") {
                                Surface(
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(14.dp),
                                    color = extended.success.copy(alpha = 0.14f),
                                    border = BorderStroke(1.dp, extended.success.copy(alpha = 0.4f)),
                                ) {
                                    Text(
                                        text = state.lastCompressionSummary,
                                        modifier = Modifier.padding(12.dp),
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = extended.success,
                                    )
                                }
                            }
                        }

                        if (report != null) {
                            item(key = "storage_totals") {
                                Surface(
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(16.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(14.dp),
                                        verticalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            Icon(
                                                imageVector = Icons.Filled.Storage,
                                                contentDescription = null,
                                                tint = MaterialTheme.colorScheme.primary,
                                            )
                                            Column {
                                                Text(
                                                    text = "Total Vault Size: ${VaultStorageAnalyzer.formatBytes(report.totalBytes)}",
                                                    style = MaterialTheme.typography.titleSmall,
                                                    fontWeight = FontWeight.Bold,
                                                )
                                                Text(
                                                    text = "${report.totalNoteCount} encrypted note(s)",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                            }
                                        }
                                        FlowRow(
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            verticalArrangement = Arrangement.spacedBy(6.dp),
                                        ) {
                                            SummaryPill(
                                                "Notes: ${VaultStorageAnalyzer.formatBytes(report.richTextBytes)}",
                                                MaterialTheme.colorScheme.primaryContainer,
                                                MaterialTheme.colorScheme.onPrimaryContainer,
                                            )
                                            SummaryPill(
                                                "Media: ${VaultStorageAnalyzer.formatBytes(report.mediaBytes)}",
                                                MaterialTheme.colorScheme.secondaryContainer,
                                                MaterialTheme.colorScheme.onSecondaryContainer,
                                            )
                                            SummaryPill(
                                                "Sensitive: ${VaultStorageAnalyzer.formatBytes(report.sensitiveBytes)}",
                                                extended.sensitiveContainer,
                                                extended.onSensitiveContainer,
                                            )
                                        }
                                    }
                                }
                            }

                            item(key = "storage_compressible_hdr") {
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        text = "Compressible Embedded Images (${report.compressibleEntries.size})",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        text = "Re-encodes oversized embedded photos (>= 300 KB) to <= 1600px EXIF-free JPEG in place. Google Drive preserves 30-day Previous Versions.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }

                            if (report.compressibleEntries.isEmpty()) {
                                item(key = "storage_no_compressible") {
                                    Text(
                                        text = "All normal notes are already well-optimized (zero embedded images >= 300 KB).",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = extended.success,
                                    )
                                }
                            } else {
                                items(report.compressibleEntries, key = { "comp_${it.noteId}" }) { item ->
                                    val isCompressing = state.compressingNoteId == item.noteId
                                    Surface(
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(14.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(12.dp),
                                            verticalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            Text(
                                                text = item.noteName,
                                                style = MaterialTheme.typography.titleSmall,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                text = "${item.oversizedImageCount} large image(s) • ${VaultStorageAnalyzer.formatBytes(item.embeddedImageBytes)} embedded",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                            FlowRow(
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                verticalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                Button(
                                                    onClick = { onCompressNote(item.noteId) },
                                                    enabled = !isOffline && state.compressingNoteId == null,
                                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                                ) {
                                                    Icon(Icons.Filled.Compress, contentDescription = null, modifier = Modifier.size(16.dp))
                                                    Spacer(Modifier.width(6.dp))
                                                    Text(if (isCompressing) "Compressing..." else "Compress Images")
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            item(key = "storage_largest_hdr") {
                                Text(
                                    text = "Largest Notes",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                            }

                            items(report.largestNotes.take(15), key = { "largest_${it.noteId}" }) { item ->
                                val catBadge = when (item.category) {
                                    StorageCategory.SENSITIVE -> "Sensitive"
                                    StorageCategory.MEDIA -> "Media"
                                    StorageCategory.RICH_TEXT -> "Note"
                                }
                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            onDismiss()
                                            onOpenNote(item.noteId)
                                        },
                                    shape = RoundedCornerShape(12.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 12.dp, vertical = 10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = if (item.isSensitive) "🔒 ${item.noteName}" else item.noteName,
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                text = catBadge,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        Text(
                                            text = VaultStorageAnalyzer.formatBytes(item.sizeBytes),
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.Bold,
                                            color = MaterialTheme.colorScheme.primary,
                                            maxLines = 1,
                                            softWrap = false,
                                        )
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

@Stable
private class EmergencyBinderFormState(
    initialSelectedIds: Set<String>,
) {
    var title by mutableStateOf("Emergency Family Binder")
    var selectedIds by mutableStateOf(initialSelectedIds)
    var passphrase by mutableStateOf(DeadDropBuilder.generatePassphrase().value)
    var passphraseVisible by mutableStateOf(true)
}

/**
 * Multi-Note Encrypted Emergency Family Binder dialog (#22).
 *
 * Lets the user pick eligible normal rich-text notes by Tag pills and/or individual checkboxes,
 * set a strong passphrase, and export one self-contained offline encrypted `.html` binder via
 * Android Share Sheet (`ephemeral_share/`).
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun EmergencyBinderDialog(
    state: EmergencyBinderDialogState,
    onCopyPassphrase: (String) -> Unit,
    onCreateAndShare: (title: String, selectedIds: Set<String>, passphrase: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val form = remember(state.candidates) {
        EmergencyBinderFormState(
            initialSelectedIds = state.candidates.map { it.noteId }.toSet(),
        )
    }
    val validation = remember(form.passphrase) {
        DeadDropBuilder.validatePassphrase(form.passphrase)
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(16.dp)
                .testTag("emergency_binder_dialog"),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Text(
                            text = "Emergency Family Binder",
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Filled.Close, contentDescription = "Close Emergency Binder")
                        }
                    },
                )

                if (state.isLoading || state.isBuilding) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }

                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    item(key = "binder_intro") {
                        Text(
                            text = "Packages selected normal notes into one self-contained, passphrase-encrypted offline .html binder with search and Print Binder support. Zero CDN and zero external requests.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    if (state.skippedSensitiveCount > 0 || state.skippedBinaryCount > 0) {
                        item(key = "binder_skips") {
                            Text(
                                text = "Excluded automatically: ${state.skippedSensitiveCount} locked Sensitive Note(s), ${state.skippedBinaryCount} binary upload(s).",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    if (!state.error.isNullOrBlank()) {
                        item(key = "binder_error") {
                            Text(
                                text = state.error,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }

                    item(key = "binder_title") {
                        SecureOutlinedTextField(
                            value = form.title,
                            onValueChange = { form.title = it },
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("Binder Title") },
                            isPassword = false,
                        )
                    }

                    if (state.availableTags.isNotEmpty()) {
                        item(key = "binder_tags") {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("Quick-select by tag:", style = MaterialTheme.typography.labelMedium)
                                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    items(state.availableTags, key = { "btag_$it" }) { tag ->
                                        val taggedIds = state.candidates
                                            .filter { c -> c.tags.any { it.equals(tag, ignoreCase = true) } }
                                            .map { it.noteId }
                                            .toSet()
                                        val allTaggedSelected = taggedIds.isNotEmpty() && taggedIds.all { it in form.selectedIds }
                                        FilterChip(
                                            selected = allTaggedSelected,
                                            onClick = {
                                                form.selectedIds = if (allTaggedSelected) {
                                                    form.selectedIds - taggedIds
                                                } else {
                                                    form.selectedIds + taggedIds
                                                }
                                            },
                                            label = { Text("#$tag") },
                                        )
                                    }
                                }
                            }
                        }
                    }

                    item(key = "binder_select_bar") {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = "Notes (${form.selectedIds.size}/${state.candidates.size} selected)",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                TextButton(
                                    onClick = { form.selectedIds = state.candidates.map { it.noteId }.toSet() },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                                ) {
                                    Text("Select All")
                                }
                                TextButton(
                                    onClick = { form.selectedIds = emptySet() },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                                ) {
                                    Text("Clear")
                                }
                            }
                        }
                    }

                    if (!state.isLoading && state.candidates.isEmpty()) {
                        item(key = "binder_empty") {
                            Text(
                                text = "No eligible normal rich-text notes available to include.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    } else {
                        items(state.candidates, key = { "bcand_${it.noteId}" }) { cand ->
                            val checked = cand.noteId in form.selectedIds
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        form.selectedIds = if (checked) {
                                            form.selectedIds - cand.noteId
                                        } else {
                                            form.selectedIds + cand.noteId
                                        }
                                    },
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Checkbox(
                                        checked = checked,
                                        onCheckedChange = { isChecked ->
                                            form.selectedIds = if (isChecked) {
                                                form.selectedIds + cand.noteId
                                            } else {
                                                form.selectedIds - cand.noteId
                                            }
                                        },
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = cand.noteName,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        val sub = buildString {
                                            append(VaultStorageAnalyzer.formatBytes(cand.approxBytes))
                                            if (cand.tags.isNotEmpty()) {
                                                append(" • ")
                                                append(cand.tags.joinToString(" ") { "#$it" })
                                            }
                                        }
                                        Text(
                                            text = sub,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                    }

                    item(key = "binder_passphrase") {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            SecureOutlinedTextField(
                                value = form.passphrase,
                                onValueChange = { form.passphrase = it },
                                modifier = Modifier.fillMaxWidth(),
                                label = { Text("Binder Passphrase (min ${DeadDropBuilder.MIN_PASSPHRASE_LENGTH} chars)") },
                                isPassword = true,
                                passwordVisible = form.passphraseVisible,
                                onTogglePasswordVisibility = { form.passphraseVisible = !form.passphraseVisible },
                                isError = !validation.ok,
                                supportingText = if (!validation.ok) {
                                    { Text(validation.reason) }
                                } else null,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { form.passphrase = DeadDropBuilder.generatePassphrase().value },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                ) {
                                    Icon(Icons.Filled.AutoAwesome, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Generate")
                                }
                                OutlinedButton(
                                    onClick = { onCopyPassphrase(form.passphrase) },
                                    enabled = form.passphrase.isNotBlank(),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                ) {
                                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Copy Pass")
                                }
                            }
                        }
                    }
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    tonalElevation = 2.dp,
                ) {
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
                            onClick = {
                                onCreateAndShare(
                                    form.title.trim().ifEmpty { "Emergency Family Binder" },
                                    form.selectedIds,
                                    form.passphrase,
                                )
                            },
                            enabled = validation.ok && form.selectedIds.isNotEmpty() && !state.isLoading && !state.isBuilding,
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            Icon(Icons.Filled.FolderZip, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (state.isBuilding) "Encrypting..." else "Encrypt & Share")
                        }
                    }
                }
            }
        }
    }
}
