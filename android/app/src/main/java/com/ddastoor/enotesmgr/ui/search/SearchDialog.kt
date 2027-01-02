package com.ddastoor.enotesmgr.ui.search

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
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.automirrored.rounded.Sort
import androidx.compose.material.icons.rounded.Checklist
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.FindInPage
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.smart.NoteSortMode
import com.ddastoor.enotesmgr.core.smart.SmartNoteFilter
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.RamSearchResult
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
import kotlinx.coroutines.delay

/**
 * Full-featured Material 3 Note Search dialog supporting:
 * - Instant title & encrypted-tag filtering with horizontal tag filter chips
 * - Sort selector (`Title A-Z / Z-A`, `Updated`, `Recent`, `Expiry Soonest`) & Bulk Mode
 * - Deduplicated `Recent` (RAM-only last 5), `Pinned` (`★`), and `All Notes` sections when query is empty
 * - Opt-in `Search inside notes (RAM)` full-text decryption scan (normal notes only, sensitive notes skipped,
 *   all plaintext snippets cleared immediately when closed)
 *
 * Security invariant: uses strictly volatile `remember` (NEVER `rememberSaveable`) so queries & tags
 * never leak into Android's SavedState Bundle.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SearchDialog(
    uiState: VaultUiState,
    onSelectEntry: (DriveFileEntry) -> Unit,
    onRunRamFullTextSearch: (String) -> Unit,
    onClearRamSearch: () -> Unit,
    onDismiss: () -> Unit,
    onChangeSortMode: ((NoteSortMode) -> Unit)? = null,
    onToggleBulkMode: (() -> Unit)? = null,
    onToggleBulkSelection: ((String) -> Unit)? = null,
    onBulkPin: ((Boolean) -> Unit)? = null,
    onBulkRequestTag: (() -> Unit)? = null,
    onBulkMoveToTrash: (() -> Unit)? = null,
    onSelectSmartFilter: ((SmartNoteFilter) -> Unit)? = null,
) {
    // Strictly volatile RAM state — NEVER use rememberSaveable for search queries!
    var query by remember { mutableStateOf("") }
    var selectedTag by remember { mutableStateOf<String?>(null) }
    var ramSearchMode by remember { mutableStateOf(false) }
    var sortMenuExpanded by remember { mutableStateOf(false) }

    val extended = LocalENotesExtendedColors.current
    val pinnedIds = uiState.pinnedIds
    val tagsMap = uiState.noteTagsMap
    val allTags = uiState.allTags
    val bulkMode = uiState.bulkMode

    // Guarantee RAM search results are cleared whenever this dialog leaves composition.
    DisposableEffect(Unit) {
        onDispose {
            onClearRamSearch()
        }
    }

    // Trigger RAM full-text search automatically once query >= 2 chars while toggled on.
    LaunchedEffect(ramSearchMode, query) {
        if (!ramSearchMode) {
            onClearRamSearch()
            return@LaunchedEffect
        }
        val trimmed = query.trim()
        if (trimmed.length >= 2) {
            delay(220L)
            onRunRamFullTextSearch(trimmed)
        } else {
            onClearRamSearch()
        }
    }

    fun closeDialog() {
        onClearRamSearch()
        onDismiss()
    }

    fun pickEntry(entry: DriveFileEntry) {
        if (bulkMode.enabled && onToggleBulkSelection != null) {
            onToggleBulkSelection(entry.id)
            return
        }
        onClearRamSearch()
        onSelectEntry(entry)
        onDismiss()
    }

    val tagFilteredEntries = remember(
        uiState.entries,
        uiState.activeSmartFilter,
        uiState.smartFilterCategoriesByNoteId,
        tagsMap,
        selectedTag,
        uiState.sortMode,
        pinnedIds,
        uiState.recentNoteIds,
        uiState.explicitExpiryDaysByNoteId,
    ) {
        val smartBase = if (uiState.activeSmartFilter == SmartNoteFilter.ALL) {
            uiState.entries
        } else {
            uiState.entries.filter { uiState.matchesSmartFilter(it, uiState.activeSmartFilter) }
        }
        val tag = selectedTag?.trim()?.takeIf { it.isNotEmpty() }
        val filtered = if (tag == null) {
            smartBase
        } else {
            smartBase.filter { entry ->
                tagsMap[entry.id].orEmpty().any { it.equals(tag, ignoreCase = true) }
            }
        }
        SmartNoteParser.sortVaultEntries(
            entries = filtered,
            mode = uiState.sortMode,
            pinnedIds = pinnedIds,
            recentIds = uiState.recentNoteIds,
            expiryDaysByNoteId = uiState.explicitExpiryDaysByNoteId,
        )
    }

    val trimmedQuery = query.trim()

    Dialog(
        onDismissRequest = { closeDialog() },
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxWidth(0.94f)
                .fillMaxHeight(0.88f),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            shadowElevation = 12.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp, vertical = 14.dp),
            ) {
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (ramSearchMode) "Search Inside Notes" else "Search Notes",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "${uiState.entries.size} total notes",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    if (onChangeSortMode != null) {
                        Box {
                            IconButton(onClick = { sortMenuExpanded = true }) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.Sort,
                                    contentDescription = "Sort notes",
                                )
                            }
                            DropdownMenu(
                                expanded = sortMenuExpanded,
                                onDismissRequest = { sortMenuExpanded = false },
                            ) {
                                val options = listOf(
                                    NoteSortMode.ALPHA_ASC to "Title A–Z",
                                    NoteSortMode.ALPHA_DESC to "Title Z–A",
                                    NoteSortMode.MODIFIED_NEWEST to "Updated Newest",
                                    NoteSortMode.MODIFIED_OLDEST to "Updated Oldest",
                                    NoteSortMode.RECENT to "Recently Opened",
                                    NoteSortMode.EXPIRY_SOONEST to "Expiry Soonest",
                                )
                                options.forEach { (mode, label) ->
                                    DropdownMenuItem(
                                        text = {
                                            Text(
                                                text = if (uiState.sortMode == mode) "✓ $label" else label,
                                                fontWeight = if (uiState.sortMode == mode) FontWeight.Bold else FontWeight.Normal,
                                            )
                                        },
                                        onClick = {
                                            sortMenuExpanded = false
                                            onChangeSortMode(mode)
                                        },
                                    )
                                }
                            }
                        }
                    }
                    if (onToggleBulkMode != null && !uiState.isOffline) {
                        IconButton(onClick = onToggleBulkMode) {
                            Icon(
                                imageVector = Icons.Rounded.Checklist,
                                contentDescription = if (bulkMode.enabled) "Exit bulk select" else "Bulk select notes",
                                tint = if (bulkMode.enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    IconButton(onClick = { closeDialog() }) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = "Close search",
                        )
                    }
                }

                // Bulk Actions Bar
                if (bulkMode.enabled && !uiState.isOffline) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "${bulkMode.selectedIds.size} selected",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                if (onBulkPin != null) {
                                    IconButton(
                                        onClick = { onBulkPin(true) },
                                        enabled = bulkMode.selectedIds.isNotEmpty(),
                                    ) {
                                        Icon(Icons.Rounded.PushPin, contentDescription = "Bulk pin", modifier = Modifier.size(18.dp))
                                    }
                                }
                                if (onBulkRequestTag != null) {
                                    IconButton(
                                        onClick = onBulkRequestTag,
                                        enabled = bulkMode.selectedIds.isNotEmpty(),
                                    ) {
                                        Icon(Icons.AutoMirrored.Rounded.Label, contentDescription = "Bulk tag", modifier = Modifier.size(18.dp))
                                    }
                                }
                                if (onBulkMoveToTrash != null) {
                                    IconButton(
                                        onClick = onBulkMoveToTrash,
                                        enabled = bulkMode.selectedIds.isNotEmpty(),
                                    ) {
                                        Icon(
                                            Icons.Rounded.DeleteOutline,
                                            contentDescription = "Bulk move to Trash",
                                            tint = MaterialTheme.colorScheme.error,
                                            modifier = Modifier.size(18.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                // Incognito search input
                SecureOutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Search notes...") },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.Search,
                            contentDescription = null,
                        )
                    },
                    trailingIcon = if (query.isNotEmpty()) {
                        {
                            IconButton(onClick = { query = "" }) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = "Clear query",
                                )
                            }
                        }
                    } else {
                        null
                    },
                    isPassword = false,
                    singleLine = true,
                    imeAction = ImeAction.Search,
                    keyboardActions = KeyboardActions(
                        onSearch = {
                            if (ramSearchMode && query.trim().length >= 2) {
                                onRunRamFullTextSearch(query.trim())
                            }
                        },
                    ),
                )

                // Smart Filter Pills (#11) composing with search & tag filters
                if (onSelectSmartFilter != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    LazyRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(SmartNoteFilter.entries, key = { "sf_${it.name}" }) { filter ->
                            val count = uiState.smartFilterCounts[filter] ?: 0
                            FilterChip(
                                selected = uiState.activeSmartFilter == filter,
                                onClick = { onSelectSmartFilter(filter) },
                                label = { Text("${filter.label} ($count)", maxLines = 1) },
                            )
                        }
                    }
                }

                // Encrypted Tag Filter Chips (hidden during Shoulder-Surfing Mode)
                if (allTags.isNotEmpty() && !uiState.shoulderSurfingMode) {
                    Spacer(modifier = Modifier.height(10.dp))
                    LazyRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        item(key = "__all_tags__") {
                            FilterChip(
                                selected = selectedTag == null,
                                onClick = { selectedTag = null },
                                label = { Text("All") },
                            )
                        }
                        items(allTags, key = { "tag_$it" }) { tag ->
                            val isSelected = selectedTag.equals(tag, ignoreCase = true)
                            FilterChip(
                                selected = isSelected,
                                onClick = { selectedTag = if (isSelected) null else tag },
                                label = { Text(tag) },
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                // RAM Full-Text Search Toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    FilterChip(
                        selected = ramSearchMode,
                        onClick = {
                            val next = !ramSearchMode
                            ramSearchMode = next
                            if (!next) {
                                onClearRamSearch()
                            }
                        },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Rounded.FindInPage,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        label = { Text("Search inside notes (RAM)") },
                    )
                }
                if (ramSearchMode) {
                    Text(
                        text = "Normal notes only (sensitive notes skipped)",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(start = 4.dp, top = 2.dp),
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(6.dp))

                // Results Area
                if (ramSearchMode) {
                    val ram = uiState.ramSearchState
                    val filteredRamResults = remember(ram.results, tagsMap, selectedTag) {
                        val tag = selectedTag?.trim()?.takeIf { it.isNotEmpty() }
                        if (tag == null) {
                            ram.results
                        } else {
                            ram.results.filter { res ->
                                tagsMap[res.entry.id].orEmpty().any { it.equals(tag, ignoreCase = true) }
                            }
                        }
                    }

                    if (ram.isSearching) {
                        val progress = if (ram.totalCount > 0) {
                            ram.scannedCount.toFloat() / ram.totalCount.toFloat()
                        } else {
                            0f
                        }
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 6.dp),
                        ) {
                            LinearProgressIndicator(
                                progress = { progress.coerceIn(0f, 1f) },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "Scanning ${ram.scannedCount} / ${ram.totalCount} notes in RAM...",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    when {
                        trimmedQuery.length < 2 -> {
                            EmptySearchPlaceholder(
                                title = "Search inside encrypted notes",
                                subtitle = "Type at least 2 characters. Normal notes are decrypted in RAM only and wiped immediately on close. Sensitive notes are skipped.",
                            )
                        }
                        !ram.isSearching && filteredRamResults.isEmpty() -> {
                            val skippedNote = if (ram.skippedSensitiveCount > 0) {
                                " (${ram.skippedSensitiveCount} sensitive note(s) skipped)"
                            } else {
                                ""
                            }
                            EmptySearchPlaceholder(
                                title = "No matches for \"$trimmedQuery\"",
                                subtitle = "No normal notes matched your search$skippedNote.",
                            )
                        }
                        else -> {
                            val statusLine = buildString {
                                append("${filteredRamResults.size} note(s) matched")
                                if (ram.skippedSensitiveCount > 0) {
                                    append(" · ${ram.skippedSensitiveCount} sensitive skipped")
                                }
                            }
                            Text(
                                text = statusLine,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                            )
                            LazyColumn(
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(vertical = 4.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                items(filteredRamResults, key = { "ram_${it.entry.id}" }) { result ->
                                    RamSearchResultCard(
                                        result = result,
                                        query = trimmedQuery,
                                        isPinned = result.entry.id in pinnedIds,
                                        tags = tagsMap[result.entry.id].orEmpty(),
                                        isCurrentlyOpen = uiState.openNote?.id == result.entry.id,
                                        shoulderSurfingMode = uiState.shoulderSurfingMode,
                                        onClick = { pickEntry(result.entry) },
                                    )
                                }
                            }
                        }
                    }
                } else {
                    // Title & tag search mode
                    if (trimmedQuery.isEmpty()) {
                        val entryById = remember(tagFilteredEntries) {
                            tagFilteredEntries.associateBy { it.id }
                        }
                        val recentEntries = remember(uiState.recentNoteIds, entryById) {
                            uiState.recentNoteIds.mapNotNull { entryById[it] }.take(5)
                        }
                        val recentIdSet = remember(recentEntries) {
                            recentEntries.map { it.id }.toSet()
                        }
                        val pinnedEntries = remember(tagFilteredEntries, pinnedIds, recentIdSet) {
                            tagFilteredEntries
                                .filter { it.id in pinnedIds && it.id !in recentIdSet }
                        }
                        val pinnedIdSet = remember(pinnedEntries) {
                            pinnedEntries.map { it.id }.toSet()
                        }
                        val remainingEntries = remember(tagFilteredEntries, recentIdSet, pinnedIdSet) {
                            tagFilteredEntries
                                .filter { it.id !in recentIdSet && it.id !in pinnedIdSet }
                        }

                        if (tagFilteredEntries.isEmpty()) {
                            EmptySearchPlaceholder(
                                title = if (selectedTag != null) "No notes tagged \"$selectedTag\"" else "No notes yet",
                                subtitle = if (selectedTag != null) {
                                    "Try clearing the tag filter to see all notes."
                                } else {
                                    "Create a new note or upload a file to get started."
                                },
                            )
                        } else {
                            LazyColumn(
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(vertical = 4.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                if (recentEntries.isNotEmpty()) {
                                    item(key = "hdr_recent") {
                                        SearchSectionHeader(title = "Recent", count = recentEntries.size)
                                    }
                                    items(recentEntries, key = { "recent_${it.id}" }) { entry ->
                                        SearchEntryRow(
                                            entry = entry,
                                            isPinned = entry.id in pinnedIds,
                                            tags = tagsMap[entry.id].orEmpty(),
                                            isOffline = uiState.isOffline,
                                            isCurrentlyOpen = uiState.openNote?.id == entry.id,
                                            shoulderSurfingMode = uiState.shoulderSurfingMode,
                                            bulkModeEnabled = bulkMode.enabled,
                                            isBulkSelected = entry.id in bulkMode.selectedIds,
                                            sensitiveTint = extended.sensitive,
                                            sensitiveContainer = extended.sensitiveContainer,
                                            onSensitiveContainer = extended.onSensitiveContainer,
                                            onClick = { pickEntry(entry) },
                                        )
                                    }
                                }

                                if (pinnedEntries.isNotEmpty()) {
                                    item(key = "hdr_pinned") {
                                        SearchSectionHeader(title = "★ Pinned", count = pinnedEntries.size)
                                    }
                                    items(pinnedEntries, key = { "pinned_${it.id}" }) { entry ->
                                        SearchEntryRow(
                                            entry = entry,
                                            isPinned = true,
                                            tags = tagsMap[entry.id].orEmpty(),
                                            isOffline = uiState.isOffline,
                                            isCurrentlyOpen = uiState.openNote?.id == entry.id,
                                            shoulderSurfingMode = uiState.shoulderSurfingMode,
                                            bulkModeEnabled = bulkMode.enabled,
                                            isBulkSelected = entry.id in bulkMode.selectedIds,
                                            sensitiveTint = extended.sensitive,
                                            sensitiveContainer = extended.sensitiveContainer,
                                            onSensitiveContainer = extended.onSensitiveContainer,
                                            onClick = { pickEntry(entry) },
                                        )
                                    }
                                }

                                if (remainingEntries.isNotEmpty()) {
                                    item(key = "hdr_all") {
                                        SearchSectionHeader(title = "All Notes", count = remainingEntries.size)
                                    }
                                    items(remainingEntries, key = { "all_${it.id}" }) { entry ->
                                        SearchEntryRow(
                                            entry = entry,
                                            isPinned = entry.id in pinnedIds,
                                            tags = tagsMap[entry.id].orEmpty(),
                                            isOffline = uiState.isOffline,
                                            isCurrentlyOpen = uiState.openNote?.id == entry.id,
                                            shoulderSurfingMode = uiState.shoulderSurfingMode,
                                            bulkModeEnabled = bulkMode.enabled,
                                            isBulkSelected = entry.id in bulkMode.selectedIds,
                                            sensitiveTint = extended.sensitive,
                                            sensitiveContainer = extended.sensitiveContainer,
                                            onSensitiveContainer = extended.onSensitiveContainer,
                                            onClick = { pickEntry(entry) },
                                        )
                                    }
                                }
                            }
                        }
                    } else {
                        val qLower = trimmedQuery.lowercase()
                        val matching = remember(tagFilteredEntries, tagsMap, qLower) {
                            tagFilteredEntries
                                .filter { entry ->
                                    entry.name.lowercase().contains(qLower) ||
                                        tagsMap[entry.id].orEmpty().any { it.lowercase().contains(qLower) }
                                }
                        }

                        if (matching.isEmpty()) {
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentAlignment = Alignment.Center,
                            ) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .verticalScroll(rememberScrollState())
                                        .padding(24.dp),
                                ) {
                                    Text(
                                        text = "No titles match \"$trimmedQuery\"",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(
                                        text = "Try searching inside note contents (RAM-only).",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    if (trimmedQuery.length >= 2) {
                                        Spacer(modifier = Modifier.height(10.dp))
                                        TextButton(onClick = { ramSearchMode = true }) {
                                            Text("Search inside notes (RAM)")
                                        }
                                    }
                                }
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(vertical = 4.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                item(key = "hdr_matches") {
                                    SearchSectionHeader(title = "Matches", count = matching.size)
                                }
                                items(matching, key = { "match_${it.id}" }) { entry ->
                                    SearchEntryRow(
                                        entry = entry,
                                        isPinned = entry.id in pinnedIds,
                                        tags = tagsMap[entry.id].orEmpty(),
                                        isOffline = uiState.isOffline,
                                        isCurrentlyOpen = uiState.openNote?.id == entry.id,
                                        shoulderSurfingMode = uiState.shoulderSurfingMode,
                                        bulkModeEnabled = bulkMode.enabled,
                                        isBulkSelected = entry.id in bulkMode.selectedIds,
                                        sensitiveTint = extended.sensitive,
                                        sensitiveContainer = extended.sensitiveContainer,
                                        onSensitiveContainer = extended.onSensitiveContainer,
                                        onClick = { pickEntry(entry) },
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

@Composable
private fun SearchSectionHeader(
    title: String,
    count: Int,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp, bottom = 2.dp, start = 4.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = count.toString(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SearchEntryRow(
    entry: DriveFileEntry,
    isPinned: Boolean,
    tags: List<String>,
    isOffline: Boolean,
    isCurrentlyOpen: Boolean,
    shoulderSurfingMode: Boolean = false,
    bulkModeEnabled: Boolean = false,
    isBulkSelected: Boolean = false,
    sensitiveTint: androidx.compose.ui.graphics.Color,
    sensitiveContainer: androidx.compose.ui.graphics.Color,
    onSensitiveContainer: androidx.compose.ui.graphics.Color,
    onClick: () -> Unit,
) {
    val isSensitive = entry.appProperties["Sensitive"] == "yes"
    val fileType = entry.appProperties["FileType"]?.lowercase().orEmpty()
    val leadingIcon = when {
        isSensitive -> Icons.Rounded.Lock
        fileType == "image" -> Icons.Rounded.Image
        fileType == "audio" -> Icons.Rounded.GraphicEq
        fileType.isNotEmpty() && fileType != "richtext" -> Icons.AutoMirrored.Rounded.InsertDriveFile
        else -> Icons.Rounded.Description
    }

    val containerColor = when {
        isBulkSelected -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f)
        isCurrentlyOpen -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
        else -> MaterialTheme.colorScheme.surfaceContainerLow
    }
    val borderColor = if (isCurrentlyOpen || isBulkSelected) {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
    } else {
        MaterialTheme.colorScheme.outlineVariant
    }
    val displayTitle = if (shoulderSurfingMode && !isCurrentlyOpen) "••••••" else entry.name

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (bulkModeEnabled) {
                Checkbox(
                    checked = isBulkSelected,
                    onCheckedChange = { onClick() },
                )
            }
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = if (isSensitive) sensitiveTint else MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp),
            )
            Spacer(modifier = Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (isPinned) {
                        Icon(
                            imageVector = Icons.Rounded.Star,
                            contentDescription = "Pinned",
                            tint = sensitiveTint,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                    }
                    Text(
                        text = displayTitle,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (isSensitive) {
                        Spacer(modifier = Modifier.width(6.dp))
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = sensitiveContainer,
                        ) {
                            Text(
                                text = "Sensitive",
                                style = MaterialTheme.typography.labelSmall,
                                color = onSensitiveContainer,
                                maxLines = 1,
                                softWrap = false,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
                if (isOffline && !entry.cached) {
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "Not cached offline (exceeds limit)",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                if (tags.isNotEmpty() && !shoulderSurfingMode) {
                    Spacer(modifier = Modifier.height(4.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        tags.forEach { tag ->
                            SmallTagBadge(tag = tag)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RamSearchResultCard(
    result: RamSearchResult,
    query: String,
    isPinned: Boolean,
    tags: List<String>,
    isCurrentlyOpen: Boolean,
    shoulderSurfingMode: Boolean = false,
    onClick: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val highlightBg = MaterialTheme.colorScheme.primaryContainer
    val highlightFg = MaterialTheme.colorScheme.onPrimaryContainer

    val annotatedSnippet = remember(result.snippet, query, highlightBg, highlightFg) {
        buildAnnotatedString {
            val text = result.snippet
            if (query.isBlank()) {
                append(text)
            } else {
                val lower = text.lowercase()
                val qLower = query.lowercase()
                var pos = 0
                while (pos < text.length) {
                    val idx = lower.indexOf(qLower, startIndex = pos)
                    if (idx < 0) {
                        append(text.substring(pos))
                        break
                    }
                    if (idx > pos) {
                        append(text.substring(pos, idx))
                    }
                    withStyle(
                        SpanStyle(
                            background = highlightBg,
                            color = highlightFg,
                            fontWeight = FontWeight.SemiBold,
                        ),
                    ) {
                        append(text.substring(idx, idx + qLower.length))
                    }
                    pos = idx + qLower.length
                }
            }
        }
    }
    val displayTitle = if (shoulderSurfingMode && !isCurrentlyOpen) "••••••" else result.entry.name

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = if (isCurrentlyOpen) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
        } else {
            MaterialTheme.colorScheme.surfaceContainerLow
        },
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isPinned) {
                    Icon(
                        imageVector = Icons.Rounded.Star,
                        contentDescription = "Pinned",
                        tint = extended.sensitive,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                }
                Text(
                    text = displayTitle,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer,
                ) {
                    Text(
                        text = "${result.matchCount} match${if (result.matchCount == 1) "" else "es"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }
            if (result.snippet.isNotBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                if (shoulderSurfingMode) {
                    Text(
                        text = "Snippet hidden (Shoulder-Surfing Mode ON)",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Text(
                        text = annotatedSnippet,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 3,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            if (tags.isNotEmpty() && !shoulderSurfingMode) {
                Spacer(modifier = Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    tags.forEach { tag ->
                        SmallTagBadge(tag = tag)
                    }
                }
            }
        }
    }
}

@Composable
private fun SmallTagBadge(tag: String) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.7f),
    ) {
        Text(
            text = "#$tag",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSecondaryContainer,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

@Composable
private fun EmptySearchPlaceholder(
    title: String,
    subtitle: String,
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
