package com.ddastoor.enotesmgr.ui.tools

import android.graphics.BitmapFactory
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AddAPhoto
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.media.MultiPagePdfScanner
import com.ddastoor.enotesmgr.core.media.ScannedPdfPage
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.MultiPageScanDialogState
import java.util.Locale

@Stable
private class MultiPageScanFormState(
    defaultFileName: String,
) {
    var fileName by mutableStateOf(defaultFileName)
    var sensitive by mutableStateOf(false)
    var password by mutableStateOf("")
    var confirmPassword by mutableStateOf("")
    var passwordVisible by mutableStateOf(false)
    var localError by mutableStateOf<String?>(null)
}

/**
 * Multi-Page Camera Scan -> Single Encrypted PDF dialog (#2).
 *
 * Security invariants:
 * - Strictly volatile RAM-only state (zero `rememberSaveable`).
 * - `< 10` local `var`s via `@Stable` [MultiPageScanFormState].
 * - Responsive down to `360dp x 640dp` at `1.3x` font scale.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun MultiPageScanDialog(
    state: MultiPageScanDialogState,
    defaultFileName: String = MultiPagePdfScanner.defaultPdfFileName(),
    onAddFromCamera: () -> Unit,
    onAddFromGallery: () -> Unit,
    onMovePageUp: (Int) -> Unit,
    onMovePageDown: (Int) -> Unit,
    onRemovePage: (String) -> Unit,
    onUploadPdf: (fileName: String, sensitive: Boolean, notePassword: String?) -> Unit,
    onDismiss: () -> Unit,
) {
    val form = remember(defaultFileName) { MultiPageScanFormState(defaultFileName) }
    val extended = LocalENotesExtendedColors.current
    val canAddMore = state.pages.size < MultiPagePdfScanner.MAX_PAGES && !state.isBuilding

    fun submitUpload() {
        if (state.pages.isEmpty()) {
            form.localError = "Capture or pick at least 1 page first."
            return
        }
        if (form.sensitive) {
            val pwdErr = SensitiveNote.validateNotePassword(form.password)
            if (pwdErr != null) {
                form.localError = pwdErr
                return
            }
            if (form.password != form.confirmPassword) {
                form.localError = "The two note passwords do not match."
                return
            }
        }
        form.localError = null
        onUploadPdf(
            form.fileName.trim().ifEmpty { defaultFileName },
            form.sensitive,
            if (form.sensitive) form.password else null,
        )
    }

    Dialog(
        onDismissRequest = { if (!state.isBuilding) onDismiss() },
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !state.isBuilding,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxSize()
                .padding(14.dp)
                .testTag("multi_page_scan_dialog"),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = "Multi-Page PDF Scan",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${state.pages.size} / ${MultiPagePdfScanner.MAX_PAGES} pages • EXIF stripped",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss, enabled = !state.isBuilding) {
                            Icon(Icons.Rounded.Close, contentDescription = "Close multi-page scan")
                        }
                    },
                )

                if (state.isBuilding) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }

                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    // Add Page Controls
                    item(key = "add_page_controls") {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilledTonalButton(
                                onClick = onAddFromCamera,
                                enabled = canAddMore,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.testTag("btn_scan_pdf_camera"),
                            ) {
                                Icon(Icons.Rounded.AddAPhoto, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Add Camera Page")
                            }
                            OutlinedButton(
                                onClick = onAddFromGallery,
                                enabled = canAddMore,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.testTag("btn_scan_pdf_gallery"),
                            ) {
                                Icon(Icons.Rounded.PhotoLibrary, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Add from Gallery")
                            }
                        }
                    }

                    // Pages List or Empty Hint
                    if (state.pages.isEmpty()) {
                        item(key = "empty_pages") {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(18.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.PictureAsPdf,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(34.dp),
                                    )
                                    Text(
                                        text = "No pages added yet",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = "Scan up to ${MultiPagePdfScanner.MAX_PAGES} pages to combine into one encrypted A4 PDF.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    } else {
                        itemsIndexed(state.pages, key = { _, p -> p.id }) { index, page ->
                            ScannedPageRowCard(
                                pageNumber = index + 1,
                                totalPages = state.pages.size,
                                page = page,
                                enabled = !state.isBuilding,
                                onMoveUp = { onMovePageUp(index) },
                                onMoveDown = { onMovePageDown(index) },
                                onDelete = { onRemovePage(page.id) },
                            )
                        }
                    }

                    // Filename & Sensitivity Configuration
                    item(key = "pdf_settings") {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            SecureOutlinedTextField(
                                value = form.fileName,
                                onValueChange = {
                                    form.fileName = it
                                    form.localError = null
                                },
                                label = { Text("PDF filename") },
                                isPassword = false,
                                singleLine = true,
                                enabled = !state.isBuilding,
                                imeAction = ImeAction.Next,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("input_scan_pdf_filename"),
                            )

                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                FilterChip(
                                    selected = !form.sensitive,
                                    onClick = {
                                        form.sensitive = false
                                        form.localError = null
                                    },
                                    enabled = !state.isBuilding,
                                    label = { Text("Normal PDF", maxLines = 1, softWrap = false) },
                                )
                                FilterChip(
                                    selected = form.sensitive,
                                    onClick = {
                                        form.sensitive = true
                                        form.localError = null
                                    },
                                    enabled = !state.isBuilding,
                                    leadingIcon = {
                                        Icon(
                                            Icons.Rounded.Lock,
                                            contentDescription = null,
                                            tint = extended.sensitive,
                                            modifier = Modifier.size(16.dp),
                                        )
                                    },
                                    label = { Text("Sensitive PDF", maxLines = 1, softWrap = false) },
                                )
                            }

                            if (form.sensitive) {
                                Text(
                                    text = "Double-encrypted with its own note password (min 8 chars). Cannot be recovered if forgotten.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = extended.sensitive,
                                )
                                SecureOutlinedTextField(
                                    value = form.password,
                                    onValueChange = {
                                        form.password = it
                                        form.localError = null
                                    },
                                    label = { Text("Note password (8+ chars)") },
                                    isPassword = true,
                                    passwordVisible = form.passwordVisible,
                                    onTogglePasswordVisibility = { form.passwordVisible = !form.passwordVisible },
                                    singleLine = true,
                                    enabled = !state.isBuilding,
                                    imeAction = ImeAction.Next,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                SecureOutlinedTextField(
                                    value = form.confirmPassword,
                                    onValueChange = {
                                        form.confirmPassword = it
                                        form.localError = null
                                    },
                                    label = { Text("Confirm note password") },
                                    isPassword = true,
                                    passwordVisible = form.passwordVisible,
                                    onTogglePasswordVisibility = { form.passwordVisible = !form.passwordVisible },
                                    singleLine = true,
                                    enabled = !state.isBuilding,
                                    imeAction = ImeAction.Done,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }

                            val displayedError = form.localError ?: state.error
                            if (!displayedError.isNullOrBlank()) {
                                Text(
                                    text = displayedError,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                    }
                }

                // Bottom Action Bar
                Surface(
                    tonalElevation = 2.dp,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    FlowRow(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        TextButton(
                            onClick = onDismiss,
                            enabled = !state.isBuilding,
                        ) {
                            Text("Cancel")
                        }
                        Button(
                            onClick = { submitUpload() },
                            enabled = state.pages.isNotEmpty() && !state.isBuilding,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.testTag("btn_upload_scanned_pdf"),
                        ) {
                            Icon(Icons.Rounded.PictureAsPdf, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (form.sensitive) "Encrypt & Upload PDF" else "Upload PDF")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ScannedPageRowCard(
    pageNumber: Int,
    totalPages: Int,
    page: ScannedPdfPage,
    enabled: Boolean,
    onMoveUp: () -> Unit,
    onMoveDown: () -> Unit,
    onDelete: () -> Unit,
) {
    val thumbnail: ImageBitmap? = remember(page.jpegDataUrl) {
        runCatching {
            val parsed = MediaCaptureHelper.parseAndValidateImageDataUri(page.jpegDataUrl) ?: return@runCatching null
            try {
                val opts = BitmapFactory.Options().apply { inSampleSize = 4 }
                BitmapFactory.decodeByteArray(parsed.bytes, 0, parsed.bytes.size, opts)?.asImageBitmap()
            } finally {
                parsed.wipe()
            }
        }.getOrNull()
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (thumbnail != null) {
                Image(
                    bitmap = thumbnail,
                    contentDescription = "Page $pageNumber preview",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(8.dp)),
                )
            } else {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.size(44.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text(
                            text = "#$pageNumber",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                    }
                }
            }

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Page $pageNumber",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "${page.width}×${page.height} · ${formatScanBytes(page.sizeBytes)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            IconButton(
                onClick = onMoveUp,
                enabled = enabled && pageNumber > 1,
                modifier = Modifier.size(34.dp),
            ) {
                Icon(Icons.Rounded.ArrowUpward, contentDescription = "Move page up", modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = onMoveDown,
                enabled = enabled && pageNumber < totalPages,
                modifier = Modifier.size(34.dp),
            ) {
                Icon(Icons.Rounded.ArrowDownward, contentDescription = "Move page down", modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = onDelete,
                enabled = enabled,
                modifier = Modifier.size(34.dp),
            ) {
                Icon(
                    Icons.Rounded.Delete,
                    contentDescription = "Delete page",
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

private fun formatScanBytes(bytes: Int): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}
