package com.ddastoor.enotesmgr.ui.viewer

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.material.icons.automirrored.rounded.RotateRight
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Flip
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.ViewAgenda
import androidx.compose.material.icons.rounded.ZoomIn
import androidx.compose.material.icons.rounded.ZoomOut
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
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
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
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
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.pdf.InRamPdfHelper
import com.ddastoor.enotesmgr.core.pdf.PairedIdImage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

/**
 * Display mode for [IdCardViewerDialog] (#31).
 */
enum class IdCardViewMode {
    /** Single active side with smooth tap/button 3D Front ↔ Back flip. */
    FLIP,

    /** Shows Front and Back simultaneously (side-by-side on wide screens, stacked on narrow phones). */
    SIDE_BY_SIDE,
}

private data class DecodedIdBitmap(
    val androidBitmap: Bitmap,
    val imageBitmap: ImageBitmap,
)

@Stable
private class IdCardViewerStateHolder(initialPrivacyPaused: Boolean) {
    var decodedMap by mutableStateOf<Map<Int, DecodedIdBitmap>>(emptyMap())
    var isDecoding by mutableStateOf(false)
    var viewMode by mutableStateOf(IdCardViewMode.FLIP)
    var currentIndex by mutableIntStateOf(0)
    var isFlippedBack by mutableStateOf(false)
    var zoomScale by mutableFloatStateOf(InRamPdfHelper.PDF_DEFAULT_ZOOM)
    var rotationDegrees by mutableIntStateOf(0)
    var panOffset by mutableStateOf(Offset.Zero)
    var viewportSize by mutableStateOf(IntSize.Zero)
    var pausedForPrivacy by mutableStateOf(initialPrivacyPaused)
    var resumeNonce by mutableIntStateOf(0)
    var pendingSensitiveSave by mutableStateOf<Pair<String, String>?>(null)
}

private const val MAX_ID_DECODE_EDGE: Int = 2048

/**
 * Full-screen Material 3 Paired Front/Back ID Card Viewer (#31).
 *
 * Features:
 * - Smooth **Flip View** (tap card or Flip button for 3D Front ↔ Back flip) AND responsive
 *   **Side-by-Side / Stacked View** toggle, plus pinch & button zoom (`1x`–`3x`), 90° rotation,
 *   and 1-tap / long-press Save-to-Phone (with explicit confirmation for Sensitive Notes).
 * - Handles 1 image, 2 paired images (Front/Back), or N images cleanly.
 *
 * Security invariants:
 * - Zero `rememberSaveable` usage: bitmaps, labels, and state live strictly in volatile RAM.
 * - Defensively validates every image URI via [MediaCaptureHelper.isSafeImageDataUri] (blocks SVG/XSS).
 * - Immediately clears and recycles all decoded [Bitmap]s when [isPrivacyCurtainActive] engages,
 *   when the Activity backgrounds (`ON_STOP`), or when the dialog dismisses/disposes.
 */
@Composable
fun IdCardViewerDialog(
    images: List<PairedIdImage>,
    noteName: String = "",
    isPrivacyCurtainActive: Boolean = false,
    onDismiss: () -> Unit,
    isSensitiveNote: Boolean = false,
    onSaveImage: ((dataUrl: String, suggestedBaseName: String) -> Unit)? = null,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    val density = LocalDensity.current

    // Defensively filter to strictly safe raster data:image/ URIs (zero SVG/external/XSS).
    val validImages = remember(images) {
        images.filter { MediaCaptureHelper.isSafeImageDataUri(it.src) }
    }

    // Strictly volatile RAM state holder — NEVER use rememberSaveable!
    val holder = remember(validImages) { IdCardViewerStateHolder(isPrivacyCurtainActive) }

    fun scrubBitmaps(markPaused: Boolean) {
        holder.decodedMap = emptyMap()
        holder.isDecoding = false
        holder.panOffset = Offset.Zero
        holder.pendingSensitiveSave = null
        if (markPaused) {
            holder.pausedForPrivacy = true
        }
    }

    fun requestSaveAt(index: Int) {
        val saveCallback = onSaveImage ?: return
        val item = validImages.getOrNull(index) ?: return
        val sideSuffix = item.label.trim().ifBlank { "side_${index + 1}" }
        val base = buildString {
            if (noteName.isNotBlank()) {
                append(noteName.trim())
                append("_")
            }
            append(sideSuffix)
        }
        if (isSensitiveNote) {
            holder.pendingSensitiveSave = item.src to base
        } else {
            saveCallback(item.src, base)
        }
    }

    // Recycle every Android Bitmap safely as soon as decodedMap is replaced or cleared.
    DisposableEffect(holder.decodedMap) {
        val snapshot = holder.decodedMap
        onDispose {
            snapshot.values.forEach { entry ->
                if (!entry.androidBitmap.isRecycled) {
                    entry.androidBitmap.recycle()
                }
            }
        }
    }

    // Immediately scrub & recycle bitmaps when Privacy Curtain engages.
    LaunchedEffect(isPrivacyCurtainActive) {
        if (isPrivacyCurtainActive) {
            scrubBitmaps(markPaused = true)
        }
    }

    // Also scrub & recycle bitmaps when Activity backgrounds (ON_STOP) or dialog disposes.
    DisposableEffect(lifecycleOwner, validImages) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                scrubBitmaps(markPaused = true)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            scrubBitmaps(markPaused = false)
        }
    }

    // Decode safe raster ID images in RAM off the main thread when active & unpaused.
    LaunchedEffect(validImages, isPrivacyCurtainActive, holder.pausedForPrivacy, holder.resumeNonce) {
        if (isPrivacyCurtainActive || holder.pausedForPrivacy || validImages.isEmpty()) {
            holder.decodedMap = emptyMap()
            holder.isDecoding = false
            return@LaunchedEffect
        }
        if (holder.decodedMap.size == validImages.size && holder.decodedMap.values.none { it.androidBitmap.isRecycled }) {
            return@LaunchedEffect
        }

        holder.isDecoding = true
        val freshlyDecoded = LinkedHashMap<Int, DecodedIdBitmap>()
        try {
            withContext(Dispatchers.Default) {
                for (idx in validImages.indices) {
                    if (!isActive) {
                        throw CancellationException("ID viewer decode cancelled")
                    }
                    val bmp = decodeBoundedIdBitmap(validImages[idx].src)
                    if (bmp != null) {
                        if (!isActive) {
                            if (!bmp.isRecycled) bmp.recycle()
                            throw CancellationException("ID viewer decode cancelled")
                        }
                        freshlyDecoded[idx] = DecodedIdBitmap(
                            androidBitmap = bmp,
                            imageBitmap = bmp.asImageBitmap(),
                        )
                    }
                }
            }

            if (isPrivacyCurtainActive || holder.pausedForPrivacy) {
                freshlyDecoded.values.forEach { if (!it.androidBitmap.isRecycled) it.androidBitmap.recycle() }
                holder.decodedMap = emptyMap()
            } else {
                holder.decodedMap = freshlyDecoded.toMap()
            }
        } catch (ce: CancellationException) {
            freshlyDecoded.values.forEach { if (!it.androidBitmap.isRecycled) it.androidBitmap.recycle() }
            throw ce
        } catch (_: Exception) {
            freshlyDecoded.values.forEach { if (!it.androidBitmap.isRecycled) it.androidBitmap.recycle() }
            holder.decodedMap = emptyMap()
        } finally {
            holder.isDecoding = false
        }
    }

    val flipTargetAngle = if (validImages.size == 2 && holder.isFlippedBack) 180f else 0f
    val animatedFlipY by animateFloatAsState(
        targetValue = flipTargetAngle,
        animationSpec = tween(durationMillis = 320),
        label = "idCardFlipY",
    )

    fun activeFaceIndex(): Int {
        if (validImages.isEmpty()) return 0
        return if (validImages.size == 2 && holder.viewMode == IdCardViewMode.FLIP) {
            if (animatedFlipY >= 90f) 1 else 0
        } else {
            holder.currentIndex.coerceIn(0, validImages.size - 1)
        }
    }

    fun flipCard() {
        if (validImages.size < 2) return
        holder.panOffset = Offset.Zero
        if (validImages.size == 2) {
            holder.isFlippedBack = !holder.isFlippedBack
            holder.currentIndex = if (holder.isFlippedBack) 1 else 0
        } else {
            holder.currentIndex = (holder.currentIndex + 1) % validImages.size
        }
    }

    fun stepCard(delta: Int) {
        if (validImages.size < 2) return
        val next = (holder.currentIndex + delta).coerceIn(0, validImages.size - 1)
        if (next != holder.currentIndex) {
            holder.currentIndex = next
            if (validImages.size == 2) {
                holder.isFlippedBack = (next == 1)
            }
            holder.panOffset = Offset.Zero
        }
    }

    fun resetTransform() {
        holder.zoomScale = InRamPdfHelper.PDF_DEFAULT_ZOOM
        holder.rotationDegrees = 0
        holder.panOffset = Offset.Zero
    }

    Dialog(
        onDismissRequest = {
            scrubBitmaps(markPaused = false)
            onDismiss()
        },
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
            if (isPrivacyCurtainActive || holder.pausedForPrivacy) {
                IdViewerPrivacyPausedView(
                    isPrivacyCurtainActive = isPrivacyCurtainActive,
                    onResume = {
                        holder.pausedForPrivacy = false
                        holder.resumeNonce++
                    },
                    onClose = {
                        scrubBitmaps(markPaused = false)
                        onDismiss()
                    },
                )
                return@Surface
            }

            Column(modifier = Modifier.fillMaxSize()) {
                // Header Bar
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
                            imageVector = Icons.Rounded.Badge,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (noteName.isNotBlank()) {
                                    "$noteName — ID Card"
                                } else {
                                    "ID Card Viewer"
                                },
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            if (validImages.isNotEmpty()) {
                                val displayedIndex = activeFaceIndex()
                                val subtitle = if (holder.viewMode == IdCardViewMode.SIDE_BY_SIDE && validImages.size >= 2) {
                                    "Showing all ${validImages.size} sides · In-RAM"
                                } else {
                                    InRamPdfHelper.formatIdSideBadge(
                                        index = displayedIndex,
                                        total = validImages.size,
                                        customLabel = validImages[displayedIndex].label,
                                    )
                                }
                                Text(
                                    text = subtitle,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }

                        if (validImages.size >= 2) {
                            FilledTonalButton(
                                onClick = {
                                    holder.viewMode = if (holder.viewMode == IdCardViewMode.FLIP) {
                                        IdCardViewMode.SIDE_BY_SIDE
                                    } else {
                                        IdCardViewMode.FLIP
                                    }
                                    holder.panOffset = Offset.Zero
                                },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                            ) {
                                Icon(
                                    imageVector = if (holder.viewMode == IdCardViewMode.FLIP) {
                                        Icons.Rounded.ViewAgenda
                                    } else {
                                        Icons.Rounded.Flip
                                    },
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = if (holder.viewMode == IdCardViewMode.FLIP) "All Sides" else "Flip View",
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            }
                            Spacer(modifier = Modifier.width(4.dp))
                        }

                        IconButton(
                            onClick = {
                                scrubBitmaps(markPaused = false)
                                onDismiss()
                            },
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Close,
                                contentDescription = "Close ID Card Viewer",
                            )
                        }
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                // Main Content Area
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surfaceContainerHighest),
                    contentAlignment = Alignment.Center,
                ) {
                    when {
                        validImages.isEmpty() -> {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier
                                    .verticalScroll(rememberScrollState())
                                    .padding(24.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Image,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(44.dp),
                                )
                                Spacer(modifier = Modifier.height(10.dp))
                                Text(
                                    text = "No displayable ID card images found.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                            }
                        }

                        holder.isDecoding && holder.decodedMap.isEmpty() -> {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                CircularProgressIndicator()
                                Spacer(modifier = Modifier.height(12.dp))
                                Text(
                                    text = "Decoding ID images in RAM…",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }

                        holder.viewMode == IdCardViewMode.SIDE_BY_SIDE && validImages.size >= 2 -> {
                            IdCardSideBySidePane(
                                images = validImages,
                                decodedMap = holder.decodedMap,
                                zoomScale = holder.zoomScale,
                                rotationDegrees = holder.rotationDegrees,
                                onCardTap = { tappedIndex ->
                                    holder.currentIndex = tappedIndex
                                    if (validImages.size == 2) {
                                        holder.isFlippedBack = (tappedIndex == 1)
                                    }
                                    holder.viewMode = IdCardViewMode.FLIP
                                    holder.panOffset = Offset.Zero
                                },
                                onCardLongPress = if (onSaveImage != null) { idx -> requestSaveAt(idx) } else null,
                            )
                        }

                        else -> {
                            val faceIndex = activeFaceIndex()
                            val activeItem = validImages[faceIndex]
                            val decoded = holder.decodedMap[faceIndex]
                            val cameraDist = 12f * density.density

                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(14.dp)
                                    .onSizeChanged { holder.viewportSize = it }
                                    .pointerInput(validImages) {
                                        detectTransformGestures { _, pan, zoom, _ ->
                                            val nextScale = InRamPdfHelper.clampZoom(holder.zoomScale * zoom)
                                            if (nextScale <= InRamPdfHelper.PDF_DEFAULT_ZOOM + 0.01f) {
                                                holder.zoomScale = InRamPdfHelper.PDF_DEFAULT_ZOOM
                                                holder.panOffset = Offset.Zero
                                            } else {
                                                val maxX = ((holder.viewportSize.width * (nextScale - 1f)) / 2f).coerceAtLeast(0f)
                                                val maxY = ((holder.viewportSize.height * (nextScale - 1f)) / 2f).coerceAtLeast(0f)
                                                holder.zoomScale = nextScale
                                                holder.panOffset = Offset(
                                                    x = (holder.panOffset.x + pan.x).coerceIn(-maxX, maxX),
                                                    y = (holder.panOffset.y + pan.y).coerceIn(-maxY, maxY),
                                                )
                                            }
                                        }
                                    }
                                    .pointerInput(validImages, onSaveImage != null) {
                                        detectTapGestures(
                                            onTap = {
                                                // Quick 1-tap flip at 1x zoom when viewing paired cards.
                                                if (validImages.size >= 2 && holder.zoomScale <= 1.05f) {
                                                    flipCard()
                                                }
                                            },
                                            onDoubleTap = {
                                                if (holder.zoomScale > 1.05f) {
                                                    holder.zoomScale = InRamPdfHelper.PDF_DEFAULT_ZOOM
                                                    holder.panOffset = Offset.Zero
                                                } else {
                                                    holder.zoomScale = 2.0f
                                                }
                                            },
                                            onLongPress = {
                                                requestSaveAt(activeFaceIndex())
                                            },
                                        )
                                    },
                                contentAlignment = Alignment.Center,
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(18.dp),
                                    color = MaterialTheme.colorScheme.surface,
                                    shadowElevation = 4.dp,
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .graphicsLayer {
                                            scaleX = holder.zoomScale
                                            scaleY = holder.zoomScale
                                            translationX = holder.panOffset.x
                                            translationY = holder.panOffset.y
                                            rotationZ = holder.rotationDegrees.toFloat()
                                            if (validImages.size == 2) {
                                                rotationY = animatedFlipY
                                                cameraDistance = cameraDist
                                            }
                                        },
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .graphicsLayer {
                                                // Un-mirror back face past 90 deg so ID text stays readable!
                                                if (validImages.size == 2 && animatedFlipY >= 90f) {
                                                    rotationY = 180f
                                                }
                                            },
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        if (decoded != null && !decoded.androidBitmap.isRecycled) {
                                            Image(
                                                bitmap = decoded.imageBitmap,
                                                contentDescription = activeItem.alt.ifBlank {
                                                    InRamPdfHelper.formatIdSideBadge(
                                                        index = faceIndex,
                                                        total = validImages.size,
                                                        customLabel = activeItem.label,
                                                    )
                                                },
                                                contentScale = ContentScale.Fit,
                                                modifier = Modifier
                                                    .fillMaxSize()
                                                    .padding(8.dp)
                                                    .clip(RoundedCornerShape(12.dp)),
                                            )
                                        } else {
                                            Text(
                                                text = "Unable to decode this image.",
                                                style = MaterialTheme.typography.bodyMedium,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }

                                // Subtle bottom hint pill for 1-tap flip / long-press save at default zoom
                                if (holder.zoomScale <= 1.05f && (validImages.size >= 2 || onSaveImage != null)) {
                                    val hintText = when {
                                        validImages.size >= 2 && onSaveImage != null ->
                                            "Tap to flip · Pinch to zoom · Hold to save"
                                        validImages.size >= 2 ->
                                            "Tap card to flip · Double-tap or pinch to zoom"
                                        else ->
                                            "Double-tap or pinch to zoom · Hold to save"
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = MaterialTheme.colorScheme.inverseSurface.copy(alpha = 0.78f),
                                        modifier = Modifier
                                            .align(Alignment.BottomCenter)
                                            .padding(bottom = 12.dp),
                                    ) {
                                        Text(
                                            text = hintText,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.inverseOnSurface,
                                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                // Bottom Control Toolbar
                if (validImages.isNotEmpty()) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Surface(
                        color = MaterialTheme.colorScheme.surface,
                        tonalElevation = 1.dp,
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (validImages.size >= 2 && holder.viewMode == IdCardViewMode.FLIP) {
                                Button(
                                    onClick = { flipCard() },
                                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Flip,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = if (validImages.size == 2) "Flip Front ↔ Back" else "Next Side",
                                    )
                                }
                            }

                            if (onSaveImage != null) {
                                FilledTonalButton(
                                    onClick = { requestSaveAt(activeFaceIndex()) },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Download,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Save")
                                }
                            }

                            if (validImages.size > 2 && holder.viewMode == IdCardViewMode.FLIP) {
                                FilledTonalIconButton(
                                    onClick = { stepCard(-1) },
                                    enabled = holder.currentIndex > 0,
                                    modifier = Modifier.size(36.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowLeft,
                                        contentDescription = "Previous ID image",
                                    )
                                }
                                FilledTonalIconButton(
                                    onClick = { stepCard(1) },
                                    enabled = holder.currentIndex < validImages.size - 1,
                                    modifier = Modifier.size(36.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                                        contentDescription = "Next ID image",
                                    )
                                }
                            }

                            FilledTonalIconButton(
                                onClick = {
                                    val next = InRamPdfHelper.clampZoom(holder.zoomScale - InRamPdfHelper.PDF_ZOOM_STEP)
                                    holder.zoomScale = next
                                    if (next <= InRamPdfHelper.PDF_DEFAULT_ZOOM + 0.01f) {
                                        holder.panOffset = Offset.Zero
                                    }
                                },
                                enabled = holder.zoomScale > InRamPdfHelper.PDF_MIN_ZOOM + 0.01f,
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
                                    text = "${(holder.zoomScale * 100f).roundToInt()}%",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                )
                            }

                            FilledTonalIconButton(
                                onClick = {
                                    holder.zoomScale = InRamPdfHelper.clampZoom(holder.zoomScale + InRamPdfHelper.PDF_ZOOM_STEP)
                                },
                                enabled = holder.zoomScale < InRamPdfHelper.PDF_MAX_ZOOM - 0.01f,
                                modifier = Modifier.size(36.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ZoomIn,
                                    contentDescription = "Zoom in",
                                    modifier = Modifier.size(18.dp),
                                )
                            }

                            FilledTonalButton(
                                onClick = { resetTransform() },
                                enabled = holder.zoomScale > InRamPdfHelper.PDF_DEFAULT_ZOOM + 0.01f ||
                                    holder.rotationDegrees != 0 ||
                                    holder.panOffset != Offset.Zero,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Refresh,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Reset")
                            }

                            FilledTonalButton(
                                onClick = {
                                    holder.rotationDegrees = InRamPdfHelper.normalizeRotationDegrees(holder.rotationDegrees + 90)
                                    holder.panOffset = Offset.Zero
                                },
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
                }
            }
        }
    }

    holder.pendingSensitiveSave?.let { (src, base) ->
        AlertDialog(
            onDismissRequest = { holder.pendingSensitiveSave = null },
            icon = { Icon(Icons.Rounded.Lock, contentDescription = null) },
            title = { Text("Export unencrypted image to device?") },
            text = {
                Text(
                    "This image belongs to a Sensitive Note. Saving it to your phone writes an unencrypted file outside eNotesMgr.",
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        holder.pendingSensitiveSave = null
                        onSaveImage?.invoke(src, base)
                    },
                ) {
                    Text("Save Image")
                }
            },
            dismissButton = {
                TextButton(onClick = { holder.pendingSensitiveSave = null }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@Composable
private fun IdCardSideBySidePane(
    images: List<PairedIdImage>,
    decodedMap: Map<Int, DecodedIdBitmap>,
    zoomScale: Float,
    rotationDegrees: Int,
    onCardTap: (Int) -> Unit,
    onCardLongPress: ((Int) -> Unit)? = null,
) {
    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
    ) {
        val useHorizontalRow = maxWidth >= 600.dp && images.size == 2

        if (useHorizontalRow) {
            Row(
                modifier = Modifier.fillMaxSize(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                images.forEachIndexed { idx, item ->
                    IdSideCardTile(
                        item = item,
                        badge = InRamPdfHelper.formatIdSideBadge(idx, images.size, item.label),
                        decoded = decodedMap[idx],
                        zoomScale = zoomScale,
                        rotationDegrees = rotationDegrees,
                        onClick = { onCardTap(idx) },
                        onLongClick = onCardLongPress?.let { cb -> { cb(idx) } },
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxSize(),
                    )
                }
            }
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                images.forEachIndexed { idx, item ->
                    IdSideCardTile(
                        item = item,
                        badge = InRamPdfHelper.formatIdSideBadge(idx, images.size, item.label),
                        decoded = decodedMap[idx],
                        zoomScale = zoomScale,
                        rotationDegrees = rotationDegrees,
                        onClick = { onCardTap(idx) },
                        onLongClick = onCardLongPress?.let { cb -> { cb(idx) } },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 210.dp, max = 360.dp),
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun IdSideCardTile(
    item: PairedIdImage,
    badge: String,
    decoded: DecodedIdBitmap?,
    zoomScale: Float,
    rotationDegrees: Int,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    onLongClick: (() -> Unit)? = null,
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        shadowElevation = 2.dp,
        modifier = modifier.combinedClickable(
            onClick = onClick,
            onLongClick = onLongClick,
        ),
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceContainerLow)
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = badge,
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = if (onLongClick != null) "Tap focus · Hold save" else "Tap to focus",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(bottomStart = 16.dp, bottomEnd = 16.dp))
                    .padding(8.dp),
                contentAlignment = Alignment.Center,
            ) {
                if (decoded != null && !decoded.androidBitmap.isRecycled) {
                    Image(
                        bitmap = decoded.imageBitmap,
                        contentDescription = item.alt.ifBlank { badge },
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxSize()
                            .graphicsLayer(
                                scaleX = zoomScale,
                                scaleY = zoomScale,
                                rotationZ = rotationDegrees.toFloat(),
                            ),
                    )
                } else {
                    Text(
                        text = "Preview unavailable",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun IdViewerPrivacyPausedView(
    isPrivacyCurtainActive: Boolean,
    onResume: () -> Unit,
    onClose: () -> Unit,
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
                    text = "ID viewer paused for privacy",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    textAlign = TextAlign.Center,
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Decoded ID card images were scrubbed from memory automatically.",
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
                            Text("Resume Viewer")
                        }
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

private fun decodeBoundedIdBitmap(dataUri: String): Bitmap? {
    val parsed = MediaCaptureHelper.parseAndValidateImageDataUri(dataUri) ?: return null
    return try {
        val bytes = parsed.bytes
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val rawW = bounds.outWidth
        val rawH = bounds.outHeight
        if (rawW <= 0 || rawH <= 0) return null

        var sample = 1
        while ((rawW / (sample * 2)) >= MAX_ID_DECODE_EDGE || (rawH / (sample * 2)) >= MAX_ID_DECODE_EDGE) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
    } finally {
        parsed.wipe()
    }
}
