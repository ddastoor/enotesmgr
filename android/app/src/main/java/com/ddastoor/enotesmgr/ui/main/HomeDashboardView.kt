package com.ddastoor.enotesmgr.ui.main

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.StickyNote2
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CalendarMonth
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.DocumentScanner
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.ddastoor.enotesmgr.core.expiry.ExpiryStatus
import com.ddastoor.enotesmgr.core.smart.ChecklistProgress
import com.ddastoor.enotesmgr.core.smart.DashboardNoteCard
import com.ddastoor.enotesmgr.core.smart.HomeDashboardModel
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors

/**
 * Landing Home Dashboard (#21) shown whenever no note is open.
 *
 * Displays Pinned notes (up to 6), Recent notes (up to 6), Expiring Soon alerts (`<= 30d`),
 * 2FA Authenticator Hub shortcut, and Quick Scratchpad shortcut, honoring Shoulder-Surfing Mode.
 * Zero local `var`s — strictly stateless and responsive down to `360dp @ 1.3x` font scale.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeDashboardView(
    model: HomeDashboardModel,
    isOffline: Boolean,
    canEdit: Boolean,
    onOpenNote: (String) -> Unit,
    onOpenAuthenticatorHub: () -> Unit,
    onOpenExpiryRadar: () -> Unit,
    onOpenScratchpad: () -> Unit,
    onOpenSearch: () -> Unit,
    onCreateNote: () -> Unit,
    modifier: Modifier = Modifier,
    availableUpdateVersion: String? = null,
    onOpenUpdateDownload: (() -> Unit)? = null,
    onOpenMultiPageScan: (() -> Unit)? = null,
) {
    val extended = LocalENotesExtendedColors.current

    Column(
        modifier = modifier
            .fillMaxSize()
            .testTag("home_dashboard_view")
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Subtle Update Available Banner (#1)
        if (!availableUpdateVersion.isNullOrBlank() && onOpenUpdateDownload != null) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("home_update_banner"),
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.SystemUpdate,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Text(
                        text = "eNotesMgr v$availableUpdateVersion available",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.weight(1f),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    FilledTonalButton(
                        onClick = onOpenUpdateDownload,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text("Update", maxLines = 1, softWrap = false)
                    }
                }
            }
        }

        // Header & Vault Summary Banner
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Surface(
                        shape = CircleShape,
                        color = MaterialTheme.colorScheme.primaryContainer,
                        modifier = Modifier.size(44.dp),
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Description,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.size(22.dp),
                            )
                        }
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Home Dashboard",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = if (model.totalNotes == 0) {
                                "Your encrypted vault is ready"
                            } else {
                                "${model.totalNotes} encrypted note(s) in vault"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                // Quick Action Buttons (FlowRow wraps cleanly at 360dp @ 1.3x)
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (canEdit) {
                        Button(
                            onClick = onCreateNote,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("New Note")
                        }
                    }
                    FilledTonalButton(
                        onClick = onOpenAuthenticatorHub,
                        modifier = Modifier.testTag("home_2fa_hub_btn"),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Rounded.Timer, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(if (model.totpCount > 0) "2FA Hub (${model.totpCount})" else "2FA Hub")
                    }
                    OutlinedButton(
                        onClick = onOpenScratchpad,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.StickyNote2, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(if (model.scratchpadEntry != null) "Scratchpad" else "Quick Pad")
                    }
                    if (canEdit && !isOffline && onOpenMultiPageScan != null) {
                        OutlinedButton(
                            onClick = onOpenMultiPageScan,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.DocumentScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Scan PDF")
                        }
                    }
                    if (model.totalNotes > 0) {
                        OutlinedButton(
                            onClick = onOpenSearch,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Search")
                        }
                    }
                }
            }
        }

        // Expiring Soon Alert Card (Expired + <= 30 days)
        if (model.expiringSoon.isNotEmpty()) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("home_expiring_card"),
                shape = RoundedCornerShape(16.dp),
                color = extended.sensitiveContainer.copy(alpha = 0.65f),
                border = BorderStroke(1.dp, extended.sensitive.copy(alpha = 0.4f)),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CalendarMonth,
                                contentDescription = null,
                                tint = extended.onSensitiveContainer,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "Expiring Soon (${model.expiringSoon.size})",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = extended.onSensitiveContainer,
                            )
                        }
                        TextButton(
                            onClick = onOpenExpiryRadar,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        ) {
                            Text("View All")
                        }
                    }

                    model.expiringSoon.take(4).forEach { item ->
                        val statusLabel = when (item.status) {
                            ExpiryStatus.EXPIRED -> "Expired ${-item.daysRemaining}d ago"
                            else -> "In ${item.daysRemaining}d"
                        }
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onOpenNote(item.noteId) },
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surface,
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 9.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = item.noteName,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = "${item.label} • ${item.date}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = if (item.status == ExpiryStatus.EXPIRED) {
                                        MaterialTheme.colorScheme.errorContainer
                                    } else {
                                        extended.sensitiveContainer
                                    },
                                ) {
                                    Text(
                                        text = statusLabel,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = if (item.status == ExpiryStatus.EXPIRED) {
                                            MaterialTheme.colorScheme.onErrorContainer
                                        } else {
                                            extended.onSensitiveContainer
                                        },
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

        // Pinned Notes Section (up to 6)
        if (model.pinnedNotes.isNotEmpty()) {
            DashboardSectionHeader(title = "Pinned Notes", count = model.pinnedNotes.size)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                model.pinnedNotes.forEach { card ->
                    DashboardNoteRowCard(
                        card = card,
                        onClick = { onOpenNote(card.noteId) },
                    )
                }
            }
        }

        // Recent Notes Section (up to 6)
        if (model.recentNotes.isNotEmpty()) {
            DashboardSectionHeader(title = "Recent Notes", count = model.recentNotes.size)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                model.recentNotes.forEach { card ->
                    DashboardNoteRowCard(
                        card = card,
                        onClick = { onOpenNote(card.noteId) },
                    )
                }
            }
        }

        // Empty Vault Welcome Card
        if (model.totalNotes == 0) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "No notes yet",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = if (isOffline) {
                            "Connect online to create or sync encrypted notes from Google Drive."
                        } else {
                            "Create your first encrypted note or upload a file to get started."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))
    }
}

@Composable
private fun DashboardSectionHeader(
    title: String,
    count: Int,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary,
        )
        Text(
            text = count.toString(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun DashboardNoteRowCard(
    card: DashboardNoteCard,
    onClick: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val leadingIcon = when {
        card.isSensitive -> Icons.Rounded.Lock
        card.fileType == "image" -> Icons.Rounded.Image
        card.fileType == "audio" -> Icons.Rounded.GraphicEq
        card.fileType != "richtext" -> Icons.AutoMirrored.Rounded.InsertDriveFile
        else -> Icons.Rounded.Description
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = if (card.isSensitive) extended.sensitive else MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = card.displayTitle,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (card.tags.isNotEmpty()) {
                    Text(
                        text = card.tags.joinToString(" ") { "#$it" },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            if (card.isPinned) {
                Icon(
                    imageVector = Icons.Rounded.Star,
                    contentDescription = "Pinned",
                    tint = extended.sensitive,
                    modifier = Modifier.size(16.dp),
                )
            }
        }
    }
}

/**
 * Reusable Checklist progress & one-tap Reset All bar (#24) rendered above rich-text note body
 * whenever `progress.total > 0`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ChecklistProgressBar(
    progress: ChecklistProgress,
    canReset: Boolean,
    onResetAll: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (!progress.hasItems) return
    val extended = LocalENotesExtendedColors.current
    val fraction = (progress.done.toFloat() / progress.total.coerceAtLeast(1).toFloat()).coerceIn(0f, 1f)
    val allDone = progress.done == progress.total

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .testTag("checklist_progress_bar")
            .padding(horizontal = 12.dp, vertical = 6.dp),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = if (allDone) extended.success else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Text(
                        text = "${progress.done}/${progress.total} done (${progress.percent}%)",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = if (allDone) extended.success else MaterialTheme.colorScheme.onSurface,
                    )
                }

                TextButton(
                    onClick = onResetAll,
                    enabled = canReset && progress.done > 0,
                    modifier = Modifier.testTag("checklist_reset_all_btn"),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.RestartAlt,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                    Text("Reset All")
                }
            }

            LinearProgressIndicator(
                progress = { fraction },
                modifier = Modifier.fillMaxWidth(),
                color = if (allDone) extended.success else MaterialTheme.colorScheme.primary,
            )
        }
    }
}
