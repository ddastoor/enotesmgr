package com.ddastoor.enotesmgr.ui.viewer

import android.graphics.Bitmap
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.automirrored.rounded.RotateRight
import androidx.compose.material.icons.rounded.ZoomIn
import androidx.compose.material.icons.rounded.ZoomOut
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.ddastoor.enotesmgr.core.pdf.EphemeralPdfSession
import com.ddastoor.enotesmgr.core.pdf.InRamPdfHelper
import com.ddastoor.enotesmgr.core.pdf.PdfErrorCode
import com.ddastoor.enotesmgr.core.pdf.PdfViewerException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

private data class RenderedPdfPage(
    val androidBitmap: Bitmap,
    val imageBitmap: ImageBitmap,
    val pageIndex: Int,
    val rotationDegrees: Int,
)

/**
 * Full-screen Material 3 modal sheet for native in-RAM PDF viewing (#31) via [EphemeralPdfSession].
 *
 * Security invariants:
 * - Zero writes to public `Downloads/` or external storage.
 * - Zero `rememberSaveable` usage: all PDF handles, bitmaps, and labels stay strictly in volatile RAM.
 * - Immediately recycles rendered [Bitmap]s and closes/zero-wipes [EphemeralPdfSession] when
 *   [isPrivacyCurtainActive] engages, app backgrounds (`ON_STOP`), or the sheet disposes.
 */
@Composable
fun PdfViewerSheet(
    title: String = "PDF Preview",
    pdfDataUri: String? = null,
    pdfBytes: ByteArray? = null,
    isPrivacyCurtainActive: Boolean = false,
    onDismiss: () -> Unit,
    onExportDownload: (() -> Unit)? = null,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = true,
            dismissOnClickOutside = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxSize()
                .navigationBarsPadding(),
            color = MaterialTheme.colorScheme.background,
        ) {
            PdfViewerContent(
                title = title,
                pdfDataUri = pdfDataUri,
                pdfBytes = pdfBytes,
                isPrivacyCurtainActive = isPrivacyCurtainActive,
                showCloseButton = true,
                onClose = onDismiss,
                onExportDownload = onExportDownload,
                modifier = Modifier.fillMaxSize(),
            )
        }
    }
}

/**
 * Embeddable native Material 3 PDF viewer pane backed by [EphemeralPdfSession].
 * Can be mounted inline inside a media note screen OR full-screen inside [PdfViewerSheet].
 */
@Composable
fun PdfViewerContent(
    modifier: Modifier = Modifier,
    title: String = "PDF Preview",
    pdfDataUri: String? = null,
    pdfBytes: ByteArray? = null,
    isPrivacyCurtainActive: Boolean = false,
    showCloseButton: Boolean = false,
    onClose: (() -> Unit)? = null,
    onExportDownload: (() -> Unit)? = null,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val density = LocalDensity.current

    // Strictly volatile RAM state — NEVER use rememberSaveable for PDF data or metadata!
    val sourceKey = remember(pdfDataUri, pdfBytes) { Pair(pdfDataUri, pdfBytes) }
    var session by remember(sourceKey) { mutableStateOf<EphemeralPdfSession?>(null) }
    var pageCount by remember(sourceKey) { mutableIntStateOf(0) }
    var currentPageIndex by remember(sourceKey) { mutableIntStateOf(0) }
    var zoomScale by remember(sourceKey) { mutableFloatStateOf(InRamPdfHelper.PDF_DEFAULT_ZOOM) }
    var rotationDegrees by remember(sourceKey) { mutableIntStateOf(0) }
    var panOffset by remember(sourceKey) { mutableStateOf(Offset.Zero) }
    var viewportSize by remember(sourceKey) { mutableStateOf(IntSize.Zero) }

    var renderedPage by remember(sourceKey) { mutableStateOf<RenderedPdfPage?>(null) }
    var isOpening by remember(sourceKey) { mutableStateOf(true) }
    var isRenderingPage by remember(sourceKey) { mutableStateOf(false) }
    var errorCode by remember(sourceKey) { mutableStateOf<PdfErrorCode?>(null) }
    var errorMessage by remember(sourceKey) { mutableStateOf<String?>(null) }
    var pausedForPrivacy by remember(sourceKey) { mutableStateOf(isPrivacyCurtainActive) }
    var resumeNonce by remember(sourceKey) { mutableIntStateOf(0) }

    fun closeSessionAndClearVolatileState(markPaused: Boolean) {
        val activeSession = session
        session = null
        renderedPage = null
        isOpening = false
        isRenderingPage = false
        panOffset = Offset.Zero
        if (markPaused) {
            pausedForPrivacy = true
        }
        if (activeSession != null) {
            runCatching { activeSession.close() }
        }
    }

    // Recycle each rendered Android Bitmap safely as soon as Compose detaches it from composition.
    DisposableEffect(renderedPage) {
        val pageToRecycle = renderedPage
        onDispose {
            if (pageToRecycle != null && !pageToRecycle.androidBitmap.isRecycled) {
                pageToRecycle.androidBitmap.recycle()
            }
        }
    }

    // Engage privacy scrub immediately whenever Privacy Curtain activates.
    LaunchedEffect(isPrivacyCurtainActive) {
        if (isPrivacyCurtainActive) {
            closeSessionAndClearVolatileState(markPaused = true)
        }
    }

    // Defense-in-depth: also scrub bitmap and close ephemeral PDF file when Activity stops.
    DisposableEffect(lifecycleOwner, sourceKey) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                closeSessionAndClearVolatileState(markPaused = true)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            closeSessionAndClearVolatileState(markPaused = false)
        }
    }

    // Open EphemeralPdfSession off the main thread when active & unpaused.
    LaunchedEffect(sourceKey, isPrivacyCurtainActive, pausedForPrivacy, resumeNonce) {
        if (isPrivacyCurtainActive || pausedForPrivacy) {
            closeSessionAndClearVolatileState(markPaused = true)
            return@LaunchedEffect
        }
        if (session != null && session?.isClosed == false) {
            return@LaunchedEffect
        }

        isOpening = true
        errorCode = null
        errorMessage = null

        val openResult: Result<EphemeralPdfSession> = withContext(Dispatchers.IO) {
            try {
                val opened = when {
                    !pdfDataUri.isNullOrBlank() -> EphemeralPdfSession.openFromDataUri(
                        context = context,
                        dataUri = pdfDataUri,
                    )
                    pdfBytes != null -> EphemeralPdfSession.openFromBytes(
                        context = context,
                        // Copy so the session zeroes its own working buffer on pause/close cleanly.
                        pdfBytes = pdfBytes.copyOf(),
                        zeroSourceOnClose = true,
                    )
                    else -> throw PdfViewerException(
                        PdfErrorCode.EMPTY,
                        "Unable to preview this PDF (no PDF payload provided).",
                    )
                }
                if (!isActive) {
                    runCatching { opened.close() }
                    throw CancellationException("PDF viewer cancelled during open")
                }
                Result.success(opened)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: PdfViewerException) {
                Result.failure(e)
            } catch (e: Exception) {
                Result.failure(
                    PdfViewerException(
                        PdfErrorCode.CORRUPTED,
                        "Unable to preview this PDF (file may be corrupted or unsupported).",
                        e,
                    ),
                )
            }
        }

        if (isPrivacyCurtainActive || pausedForPrivacy) {
            openResult.getOrNull()?.let { runCatching { it.close() } }
            isOpening = false
            return@LaunchedEffect
        }

        openResult.fold(
            onSuccess = { opened ->
                session = opened
                pageCount = opened.pageCount
                currentPageIndex = currentPageIndex.coerceIn(0, (opened.pageCount - 1).coerceAtLeast(0))
                isOpening = false
            },
            onFailure = { err ->
                val pdfErr = err as? PdfViewerException
                errorCode = pdfErr?.code ?: PdfErrorCode.CORRUPTED
                errorMessage = pdfErr?.message ?: "Unable to preview this PDF."
                pageCount = 0
                isOpening = false
            },
        )
    }

    // Compute crisp base render width from measured viewport (capped safely inside InRamPdfHelper).
    val targetRenderWidthPx = remember(viewportSize, density) {
        val measured = if (viewportSize.width > 0) {
            (viewportSize.width * 1.35f).roundToInt()
        } else {
            with(density) { 420.dp.roundToPx() * 2 }
        }
        measured.coerceIn(InRamPdfHelper.MIN_RENDER_WIDTH_PX, 2200)
    }

    // Render active page off the main thread whenever session, page, or rotation changes.
    LaunchedEffect(session, currentPageIndex, rotationDegrees, targetRenderWidthPx, isPrivacyCurtainActive, pausedForPrivacy) {
        val activeSession = session
        if (isPrivacyCurtainActive || pausedForPrivacy || activeSession == null || activeSession.isClosed) {
            renderedPage = null
            isRenderingPage = false
            return@LaunchedEffect
        }

        isRenderingPage = true
        var newlyRendered: Bitmap? = null
        try {
            val bmp = withContext(Dispatchers.IO) {
                val rendered = activeSession.renderPage(
                    pageIndex = currentPageIndex,
                    targetWidthPx = targetRenderWidthPx,
                    rotationDegrees = rotationDegrees,
                )
                if (!isActive) {
                    if (!rendered.isRecycled) rendered.recycle()
                    throw CancellationException("PDF render cancelled")
                }
                rendered
            }
            newlyRendered = bmp
            if (isPrivacyCurtainActive || pausedForPrivacy || activeSession.isClosed) {
                if (!bmp.isRecycled) bmp.recycle()
                newlyRendered = null
                return@LaunchedEffect
            }
            val pageObj = RenderedPdfPage(
                androidBitmap = bmp,
                imageBitmap = bmp.asImageBitmap(),
                pageIndex = currentPageIndex,
                rotationDegrees = rotationDegrees,
            )
            newlyRendered = null
            renderedPage = pageObj
            errorCode = null
            errorMessage = null
        } catch (ce: CancellationException) {
            newlyRendered?.let { if (!it.isRecycled) it.recycle() }
            throw ce
        } catch (e: PdfViewerException) {
            newlyRendered?.let { if (!it.isRecycled) it.recycle() }
            if (e.code != PdfErrorCode.CLOSED) {
                errorCode = e.code
                errorMessage = e.message ?: "Unable to render PDF page."
            }
        } catch (_: Exception) {
            newlyRendered?.let { if (!it.isRecycled) it.recycle() }
            errorCode = PdfErrorCode.RENDER_FAILED
            errorMessage = "Unable to render PDF page ${currentPageIndex + 1}."
        } finally {
            isRenderingPage = false
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        // Privacy Curtain / Paused Shield — zero sensitive pixels or metadata while hidden.
        if (isPrivacyCurtainActive || pausedForPrivacy) {
            PdfPrivacyPausedView(
                isPrivacyCurtainActive = isPrivacyCurtainActive,
                showCloseButton = showCloseButton && onClose != null,
                onResume = {
                    pausedForPrivacy = false
                    resumeNonce++
                },
                onClose = onClose,
            )
            return@Column
        }

        // Top Header Bar
        Surface(
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 1.dp,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Rounded.PictureAsPdf,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = title.ifBlank { "PDF Preview" },
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = if (pageCount > 0) {
                            "Page ${currentPageIndex + 1} of $pageCount · In-RAM preview"
                        } else {
                            "In-RAM preview · Zero Downloads writes"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (onExportDownload != null) {
                    IconButton(onClick = onExportDownload) {
                        Icon(
                            imageVector = Icons.Rounded.Download,
                            contentDescription = "Export PDF",
                        )
                    }
                }
                if (showCloseButton && onClose != null) {
                    IconButton(onClick = onClose) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = "Close PDF viewer",
                        )
                    }
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Zoom & Rotation Control Ribbon
        val hasDocument = session != null && pageCount > 0 && errorMessage == null
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilledTonalIconButton(
                    onClick = {
                        val next = InRamPdfHelper.clampZoom(zoomScale - InRamPdfHelper.PDF_ZOOM_STEP)
                        zoomScale = next
                        if (next <= InRamPdfHelper.PDF_DEFAULT_ZOOM + 0.01f) {
                            panOffset = Offset.Zero
                        }
                    },
                    enabled = hasDocument && zoomScale > InRamPdfHelper.PDF_MIN_ZOOM + 0.01f,
                    modifier = Modifier.size(36.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ZoomOut,
                        contentDescription = "Zoom out",
                        modifier = Modifier.size(18.dp),
                    )
                }

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer,
                ) {
                    Text(
                        text = "${(zoomScale * 100f).roundToInt()}%",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }

                FilledTonalIconButton(
                    onClick = {
                        zoomScale = InRamPdfHelper.clampZoom(zoomScale + InRamPdfHelper.PDF_ZOOM_STEP)
                    },
                    enabled = hasDocument && zoomScale < InRamPdfHelper.PDF_MAX_ZOOM - 0.01f,
                    modifier = Modifier.size(36.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ZoomIn,
                        contentDescription = "Zoom in",
                        modifier = Modifier.size(18.dp),
                    )
                }

                FilledTonalButton(
                    onClick = {
                        zoomScale = InRamPdfHelper.PDF_DEFAULT_ZOOM
                        panOffset = Offset.Zero
                    },
                    enabled = hasDocument && (zoomScale > InRamPdfHelper.PDF_DEFAULT_ZOOM + 0.01f || panOffset != Offset.Zero),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("1x")
                }

                FilledTonalButton(
                    onClick = {
                        rotationDegrees = InRamPdfHelper.normalizeRotationDegrees(rotationDegrees + 90)
                        panOffset = Offset.Zero
                    },
                    enabled = hasDocument,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.RotateRight,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("90°")
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // Main PDF Page Viewport (dark-safe crisp white page surface)
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surfaceContainerHighest)
                .onSizeChanged { viewportSize = it }
                .pointerInput(sourceKey, hasDocument) {
                    if (!hasDocument) return@pointerInput
                    detectTransformGestures { _, pan, zoom, _ ->
                        val nextScale = InRamPdfHelper.clampZoom(zoomScale * zoom)
                        if (nextScale <= InRamPdfHelper.PDF_DEFAULT_ZOOM + 0.01f) {
                            zoomScale = InRamPdfHelper.PDF_DEFAULT_ZOOM
                            panOffset = Offset.Zero
                        } else {
                            val maxX = ((viewportSize.width * (nextScale - 1f)) / 2f).coerceAtLeast(0f)
                            val maxY = ((viewportSize.height * (nextScale - 1f)) / 2f).coerceAtLeast(0f)
                            zoomScale = nextScale
                            panOffset = Offset(
                                x = (panOffset.x + pan.x).coerceIn(-maxX, maxX),
                                y = (panOffset.y + pan.y).coerceIn(-maxY, maxY),
                            )
                        }
                    }
                }
                .pointerInput(sourceKey, hasDocument) {
                    if (!hasDocument) return@pointerInput
                    detectTapGestures(
                        onDoubleTap = {
                            if (zoomScale > 1.05f) {
                                zoomScale = InRamPdfHelper.PDF_DEFAULT_ZOOM
                                panOffset = Offset.Zero
                            } else {
                                zoomScale = 2.0f
                            }
                        },
                    )
                },
            contentAlignment = Alignment.Center,
        ) {
            when {
                errorMessage != null -> {
                    PdfErrorCard(
                        errorCode = errorCode,
                        message = errorMessage!!,
                        onExportDownload = onExportDownload,
                    )
                }

                isOpening -> {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        CircularProgressIndicator()
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(
                            text = "Opening PDF in secure RAM…",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                else -> {
                    val activePage = renderedPage
                    if (activePage != null && !activePage.androidBitmap.isRecycled) {
                        // Crisp white document page surface so dark theme never washes out PDF ink.
                        Surface(
                            color = Color.White,
                            shape = RoundedCornerShape(8.dp),
                            shadowElevation = 4.dp,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            modifier = Modifier
                                .padding(12.dp)
                                .graphicsLayer(
                                    scaleX = zoomScale,
                                    scaleY = zoomScale,
                                    translationX = panOffset.x,
                                    translationY = panOffset.y,
                                ),
                        ) {
                            Image(
                                bitmap = activePage.imageBitmap,
                                contentDescription = "PDF page ${activePage.pageIndex + 1} of $pageCount",
                                contentScale = ContentScale.Fit,
                                modifier = Modifier
                                    .fillMaxSize()
                                    .clip(RoundedCornerShape(8.dp)),
                            )
                        }
                    }

                    if (isRenderingPage) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.88f),
                            shadowElevation = 2.dp,
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp,
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = "Rendering page ${currentPageIndex + 1}…",
                                    style = MaterialTheme.typography.labelMedium,
                                )
                            }
                        }
                    }
                }
            }
        }

        // Bottom Page Navigation Bar
        if (hasDocument) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Surface(
                color = MaterialTheme.colorScheme.surface,
                tonalElevation = 1.dp,
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilledTonalButton(
                        onClick = {
                            if (currentPageIndex > 0) {
                                currentPageIndex--
                                panOffset = Offset.Zero
                            }
                        },
                        enabled = currentPageIndex > 0,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowLeft,
                            contentDescription = "Previous page",
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Prev")
                    }

                    Text(
                        text = "Page ${currentPageIndex + 1} of $pageCount",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )

                    FilledTonalButton(
                        onClick = {
                            if (currentPageIndex < pageCount - 1) {
                                currentPageIndex++
                                panOffset = Offset.Zero
                            }
                        },
                        enabled = currentPageIndex < pageCount - 1,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Text("Next")
                        Spacer(modifier = Modifier.width(4.dp))
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                            contentDescription = "Next page",
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PdfPrivacyPausedView(
    isPrivacyCurtainActive: Boolean,
    showCloseButton: Boolean,
    onResume: () -> Unit,
    onClose: (() -> Unit)?,
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            shape = RoundedCornerShape(22.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Lock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(44.dp),
                )
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = "PDF preview paused for privacy",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    textAlign = TextAlign.Center,
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Rendered page memory and ephemeral cache were cleared automatically.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                if (!isPrivacyCurtainActive) {
                    Spacer(modifier = Modifier.height(16.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = onResume,
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            Text("Resume Preview")
                        }
                        if (showCloseButton && onClose != null) {
                            OutlinedButton(
                                onClick = onClose,
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                            ) {
                                Text("Close")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PdfErrorCard(
    errorCode: PdfErrorCode?,
    message: String,
    onExportDownload: (() -> Unit)?,
) {
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier
            .fillMaxWidth()
            .padding(20.dp),
    ) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                imageVector = if (errorCode == PdfErrorCode.PASSWORD_PROTECTED) {
                    Icons.Rounded.Lock
                } else {
                    Icons.Rounded.ErrorOutline
                },
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
                modifier = Modifier.size(44.dp),
            )
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = when (errorCode) {
                    PdfErrorCode.PASSWORD_PROTECTED -> "Password-Protected PDF"
                    PdfErrorCode.TOO_LARGE -> "PDF Too Large for In-App Preview"
                    else -> "PDF Preview Unavailable"
                },
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            if (onExportDownload != null) {
                Spacer(modifier = Modifier.height(16.dp))
                Button(
                    onClick = onExportDownload,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Download,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Export / Download")
                }
            }
        }
    }
}
