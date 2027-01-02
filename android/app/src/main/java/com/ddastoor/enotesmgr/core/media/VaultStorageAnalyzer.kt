package com.ddastoor.enotesmgr.core.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Locale
import kotlin.math.max

/**
 * Threshold in bytes above which an embedded `data:image/` URI inside a rich-text note is
 * flagged as compressible by [VaultStorageAnalyzer].
 */
const val EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES: Int = 300 * 1024

/**
 * High-level storage category for a vault entry.
 */
enum class StorageCategory(val label: String) {
    RICH_TEXT("Rich-Text Notes"),
    MEDIA("Uploaded Media & PDFs"),
    SENSITIVE("Sensitive Notes"),
}

/**
 * Per-note storage breakdown item used by [VaultStorageReport].
 */
data class StorageNoteBreakdown(
    val noteId: String,
    val noteName: String,
    val sizeBytes: Long,
    val category: StorageCategory,
    val isSensitive: Boolean,
    val fileType: String,
    val oversizedImageCount: Int = 0,
    val embeddedImageBytes: Long = 0L,
)

/**
 * Complete vault storage usage report including largest notes and compressible normal notes (#23).
 */
data class VaultStorageReport(
    val totalBytes: Long = 0L,
    val richTextBytes: Long = 0L,
    val mediaBytes: Long = 0L,
    val sensitiveBytes: Long = 0L,
    val totalNoteCount: Int = 0,
    val largestNotes: List<StorageNoteBreakdown> = emptyList(),
    val compressibleEntries: List<StorageNoteBreakdown> = emptyList(),
)

/**
 * Result of running [VaultStorageAnalyzer.compressOversizedImagesInHtml] on a rich-text note.
 */
data class CompressionResult(
    val html: String,
    val beforeBytes: Long,
    val afterBytes: Long,
    val savedBytes: Long,
    val imagesCompressed: Int,
)

/**
 * Vault Storage Analyzer & One-Tap Embedded Media Compressor (#23).
 *
 * Security invariants:
 * - Strictly skips locked Sensitive Notes (`Sensitive == "yes"` or `SensitiveNote.isSensitiveContent`).
 * - Replaces an embedded `data:image/` payload ONLY when the re-encoded image is strictly smaller
 *   and passes [MediaCaptureHelper.isSafeImageDataUri].
 * - Default Android compressor strips 100% of EXIF/GPS/XMP metadata via [Bitmap] re-encoding
 *   plus binary JPEG marker scrubbing (`MediaCaptureHelper.stripJpegExifAndValidate`).
 */
object VaultStorageAnalyzer {
    const val EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES: Int = 300 * 1024
    const val COMPRESS_MAX_EDGE_PX: Int = 1600
    const val COMPRESS_JPEG_QUALITY: Int = 80

    private val EMBEDDED_DATA_IMAGE_RE = Regex(
        """(<img\b[^>]*?\bsrc\s*=\s*)(["'])(data:image/[^"']+)\2""",
        RegexOption.IGNORE_CASE,
    )

    /**
     * Compute total encrypted vault bytes, per-category breakdown, sorted largest notes, and
     * normal rich-text notes containing embedded `data:image/` payloads >= [thresholdBytes].
     */
    fun analyzeVaultStorage(
        entries: List<DriveFileEntry>,
        decryptedNormalNotes: Map<String, String> = emptyMap(),
        thresholdBytes: Int = EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES,
    ): VaultStorageReport {
        var totalBytes = 0L
        var richTextBytes = 0L
        var mediaBytes = 0L
        var sensitiveBytes = 0L

        val allItems = ArrayList<StorageNoteBreakdown>(entries.size)
        val compressible = ArrayList<StorageNoteBreakdown>()

        for (entry in entries) {
            if (entry.id.isBlank()) continue
            val isSensitiveMeta = entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true
            val fileType = entry.appProperties["FileType"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
            val rawNormal = if (!isSensitiveMeta) decryptedNormalNotes[entry.id] else null
            val isSensitiveEnvelope = rawNormal != null && SensitiveNote.isSensitiveContent(rawNormal)
            val isSensitive = isSensitiveMeta || isSensitiveEnvelope

            val effectiveBytes = entry.size?.takeIf { it > 0L }
                ?: rawNormal?.toByteArray(StandardCharsets.UTF_8)?.size?.toLong()
                ?: 0L

            val isMediaUpload = !isSensitive && (
                (fileType.isNotEmpty() && fileType != "richtext") ||
                    (rawNormal != null && NoteExport.inferNoteType(rawNormal) != "richtext")
                )

            val category = when {
                isSensitive -> StorageCategory.SENSITIVE
                isMediaUpload -> StorageCategory.MEDIA
                else -> StorageCategory.RICH_TEXT
            }

            totalBytes += effectiveBytes
            when (category) {
                StorageCategory.RICH_TEXT -> richTextBytes += effectiveBytes
                StorageCategory.MEDIA -> mediaBytes += effectiveBytes
                StorageCategory.SENSITIVE -> sensitiveBytes += effectiveBytes
            }

            var oversizedCount = 0
            var totalEmbeddedBytes = 0L
            if (category == StorageCategory.RICH_TEXT && !rawNormal.isNullOrBlank()) {
                for (m in EMBEDDED_DATA_IMAGE_RE.findAll(rawNormal)) {
                    val dataUrl = m.groupValues[3]
                    if (!MediaCaptureHelper.isSafeImageDataUri(dataUrl)) continue
                    val imgBytes = dataUrl.toByteArray(StandardCharsets.UTF_8).size.toLong()
                    totalEmbeddedBytes += imgBytes
                    if (imgBytes >= thresholdBytes.toLong()) {
                        oversizedCount++
                    }
                }
            }

            val breakdown = StorageNoteBreakdown(
                noteId = entry.id,
                noteName = entry.name.ifBlank { "Untitled" },
                sizeBytes = effectiveBytes,
                category = category,
                isSensitive = isSensitive,
                fileType = fileType.ifEmpty { if (isMediaUpload) "file" else "richtext" },
                oversizedImageCount = oversizedCount,
                embeddedImageBytes = totalEmbeddedBytes,
            )
            allItems.add(breakdown)
            if (oversizedCount > 0) {
                compressible.add(breakdown)
            }
        }

        allItems.sortWith(
            compareByDescending<StorageNoteBreakdown> { it.sizeBytes }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.noteName },
        )
        compressible.sortWith(
            compareByDescending<StorageNoteBreakdown> { it.embeddedImageBytes }
                .thenByDescending { it.sizeBytes }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.noteName },
        )

        return VaultStorageReport(
            totalBytes = totalBytes,
            richTextBytes = richTextBytes,
            mediaBytes = mediaBytes,
            sensitiveBytes = sensitiveBytes,
            totalNoteCount = allItems.size,
            largestNotes = allItems,
            compressibleEntries = compressible,
        )
    }

    /**
     * Pure testable helper that scans [html] for embedded `data:image/` URLs whose byte size is
     * `>= thresholdBytes` and replaces each ONLY when [compressDataUrl] returns a valid, strictly
     * smaller safe image `data:` URL.
     */
    fun compressOversizedImagesInHtml(
        html: String,
        compressDataUrl: (String) -> String? = ::defaultAndroidImageCompressor,
        thresholdBytes: Int = EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES,
    ): CompressionResult {
        val beforeBytes = html.toByteArray(StandardCharsets.UTF_8).size.toLong()
        if (html.isEmpty() || SensitiveNote.isSensitiveContent(html)) {
            return CompressionResult(
                html = html,
                beforeBytes = beforeBytes,
                afterBytes = beforeBytes,
                savedBytes = 0L,
                imagesCompressed = 0,
            )
        }

        var compressedCount = 0
        val out = StringBuilder(html.length)
        var lastEnd = 0

        for (match in EMBEDDED_DATA_IMAGE_RE.findAll(html)) {
            val range = match.range
            if (range.first > lastEnd) {
                out.append(html, lastEnd, range.first)
            }
            val prefix = match.groupValues[1]
            val quote = match.groupValues[2]
            val originalDataUrl = match.groupValues[3]
            val origBytes = originalDataUrl.toByteArray(StandardCharsets.UTF_8).size

            var replacementUrl = originalDataUrl
            if (
                origBytes >= thresholdBytes &&
                MediaCaptureHelper.isSafeImageDataUri(originalDataUrl)
            ) {
                val candidate = runCatching { compressDataUrl(originalDataUrl) }.getOrNull()?.trim()
                if (
                    candidate != null &&
                    MediaCaptureHelper.isSafeImageDataUri(candidate) &&
                    candidate.toByteArray(StandardCharsets.UTF_8).size < origBytes
                ) {
                    replacementUrl = candidate
                    compressedCount++
                }
            }

            out.append(prefix).append(quote).append(replacementUrl).append(quote)
            lastEnd = range.last + 1
        }
        if (lastEnd < html.length) {
            out.append(html, lastEnd, html.length)
        }

        val updatedHtml = if (compressedCount > 0) out.toString() else html
        val afterBytes = updatedHtml.toByteArray(StandardCharsets.UTF_8).size.toLong()
        val savedBytes = (beforeBytes - afterBytes).coerceAtLeast(0L)
        return CompressionResult(
            html = updatedHtml,
            beforeBytes = beforeBytes,
            afterBytes = afterBytes,
            savedBytes = savedBytes,
            imagesCompressed = compressedCount,
        )
    }

    /**
     * Default Android image compressor: decodes [dataUrl] safely via [BitmapFactory], scales
     * aspect-fit to `<= 1600px` longest edge without upscaling, flattens alpha onto white,
     * encodes as EXIF-free JPEG @ quality 80, and scrubs binary JPEG metadata markers.
     */
    fun defaultAndroidImageCompressor(dataUrl: String): String? {
        val parsed = MediaCaptureHelper.parseAndValidateImageDataUri(dataUrl) ?: return null
        var decodedBitmap: Bitmap? = null
        var scaledBitmap: Bitmap? = null
        var flattenedBitmap: Bitmap? = null
        var jpegBytes: ByteArray? = null
        var cleanJpeg: ByteArray? = null

        return try {
            val raw = parsed.bytes
            val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(raw, 0, raw.size, boundsOpts)
            val srcW = boundsOpts.outWidth
            val srcH = boundsOpts.outHeight
            if (srcW <= 0 || srcH <= 0) return null

            var sampleSize = 1
            val longest = max(srcW, srcH)
            while (longest / (sampleSize * 2) >= COMPRESS_MAX_EDGE_PX) {
                sampleSize *= 2
            }

            val decodeOpts = BitmapFactory.Options().apply {
                inSampleSize = sampleSize
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            decodedBitmap = BitmapFactory.decodeByteArray(raw, 0, raw.size, decodeOpts) ?: return null

            val target = MediaCaptureHelper.computeScaledDimensions(
                width = decodedBitmap.width,
                height = decodedBitmap.height,
                maxEdge = COMPRESS_MAX_EDGE_PX,
            )

            val resized = if (target.width != decodedBitmap.width || target.height != decodedBitmap.height) {
                Bitmap.createScaledBitmap(decodedBitmap, target.width, target.height, true).also {
                    scaledBitmap = it
                }
            } else {
                decodedBitmap
            }

            val opaqueBitmap = if (resized.hasAlpha()) {
                Bitmap.createBitmap(resized.width, resized.height, Bitmap.Config.ARGB_8888).also { flat ->
                    flattenedBitmap = flat
                    val canvas = Canvas(flat)
                    canvas.drawColor(Color.WHITE)
                    canvas.drawBitmap(resized, 0f, 0f, null)
                }
            } else {
                resized
            }

            val baos = ByteArrayOutputStream()
            if (!opaqueBitmap.compress(Bitmap.CompressFormat.JPEG, COMPRESS_JPEG_QUALITY, baos)) {
                return null
            }
            jpegBytes = baos.toByteArray()
            val stripped = MediaCaptureHelper.stripJpegExifAndValidate(jpegBytes)
            cleanJpeg = stripped.cleanJpegBytes ?: jpegBytes
            "data:image/jpeg;base64,${Base64.getEncoder().encodeToString(cleanJpeg)}"
        } catch (_: Throwable) {
            null
        } finally {
            parsed.wipe()
            jpegBytes?.fill(0)
            cleanJpeg?.fill(0)
            if (flattenedBitmap != null && flattenedBitmap !== scaledBitmap && flattenedBitmap !== decodedBitmap) {
                flattenedBitmap?.recycle()
            }
            if (scaledBitmap != null && scaledBitmap !== decodedBitmap) {
                scaledBitmap?.recycle()
            }
            decodedBitmap?.recycle()
        }
    }

    /**
     * Format byte count cleanly for UI summaries (e.g. `"1.4 MB"`, `"380 KB"`, `"512 B"`).
     */
    fun formatBytes(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", safe.toDouble() / (1024.0 * 1024.0))
            safe >= 1024L -> String.format(Locale.US, "%.1f KB", safe.toDouble() / 1024.0)
            else -> "$safe B"
        }
    }
}
