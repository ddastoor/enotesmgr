package com.ddastoor.enotesmgr.core.media

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.net.Uri
import android.os.Build
import androidx.core.content.FileProvider
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaItem
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaKind
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.util.Base64
import java.util.UUID
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Pure scaled pixel dimensions preserving aspect ratio without upscaling.
 */
data class ScaledDimensions(
    val width: Int,
    val height: Int,
)

/**
 * Result of scanning/processing a document image with EXIF stripped and size bounded.
 */
data class CapturedImageResult(
    val dataUrl: String,
    val mimeType: String,
    val width: Int,
    val height: Int,
    val originalBytes: Int,
    val compressedBytes: Int,
    val exifStripped: Boolean,
) {
    fun toEmbeddedMediaItem(alt: String = "Scanned document"): EmbeddedMediaItem =
        EmbeddedMediaItem(
            kind = EmbeddedMediaKind.IMAGE,
            dataUrl = dataUrl,
            alt = alt,
        )

    fun toHtmlSnippet(alt: String = "Scanned document"): String =
        MediaCaptureHelper.buildImageEmbedHtml(dataUrl = dataUrl, alt = alt)
}

/**
 * Result of recording and encoding an encrypted-ready voice memo in RAM.
 */
data class VoiceMemoResult(
    val dataUrl: String,
    val mimeType: String,
    val durationMs: Long,
    val byteCount: Int,
) {
    fun toEmbeddedMediaItem(): EmbeddedMediaItem =
        EmbeddedMediaItem(
            kind = EmbeddedMediaKind.AUDIO,
            dataUrl = dataUrl,
        )

    fun toHtmlSnippet(): String =
        MediaCaptureHelper.buildAudioEmbedHtml(dataUrl = dataUrl)
}

/**
 * Validated in-RAM media payload decoded from a `data:` URI.
 * Call [wipe] in a `finally` block as soon as playback/decoding finishes.
 */
data class ParsedMediaDataUri(
    val mimeType: String,
    val bytes: ByteArray,
) {
    fun wipe() {
        bytes.fill(0)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedMediaDataUri) return false
        return mimeType == other.mimeType && bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = mimeType.hashCode()
        result = 31 * result + bytes.contentHashCode()
        return result
    }
}

/**
 * Result of pure-JVM JPEG structural validation and metadata (EXIF/XMP/IPTC/COM) stripping.
 */
data class ExifInspectionResult(
    val isValidJpeg: Boolean,
    val hasExifApp1: Boolean,
    val hasXmpOrIptc: Boolean,
    val strippedSegmentMarkers: List<Int>,
    val cleanJpegBytes: ByteArray?,
    val errorMessage: String? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ExifInspectionResult) return false
        return isValidJpeg == other.isValidJpeg &&
            hasExifApp1 == other.hasExifApp1 &&
            hasXmpOrIptc == other.hasXmpOrIptc &&
            strippedSegmentMarkers == other.strippedSegmentMarkers &&
            ((cleanJpegBytes == null && other.cleanJpegBytes == null) ||
                (cleanJpegBytes != null && other.cleanJpegBytes != null && cleanJpegBytes.contentEquals(other.cleanJpegBytes))) &&
            errorMessage == other.errorMessage
    }

    override fun hashCode(): Int {
        var result = isValidJpeg.hashCode()
        result = 31 * result + hasExifApp1.hashCode()
        result = 31 * result + hasXmpOrIptc.hashCode()
        result = 31 * result + strippedSegmentMarkers.hashCode()
        result = 31 * result + (cleanJpegBytes?.contentHashCode() ?: 0)
        result = 31 * result + (errorMessage?.hashCode() ?: 0)
        return result
    }
}

/**
 * Native Camera Document Scanner (#8) and Encrypted Voice Memo (#10) core utilities for eNotesMgr.
 *
 * Security invariants:
 * - Zero writes to public `Downloads/`, `Pictures/`, `Music/`, `MediaStore`, or external storage.
 * - All ephemeral capture/recording files live exclusively under app-private `noBackupFilesDir`
 *   (fallback `cacheDir`) with owner-only permissions and are zero-overwritten + unlinked immediately.
 * - 100% EXIF/GPS/XMP/IPTC/comment metadata is stripped via bitmap re-encoding AND binary JPEG
 *   marker scrubbing (`stripJpegExifAndValidate`).
 * - Voice playback runs strictly in RAM via [ByteArrayMediaDataSource] with zero disk writes.
 */
object MediaCaptureHelper {
    const val DEFAULT_MAX_IMAGE_EDGE: Int = 1600
    const val MAX_IMAGE_PIXELS: Int = 12_000_000
    const val DEFAULT_JPEG_QUALITY: Int = 82
    const val MAX_IMAGE_DECODED_BYTES: Int = 20 * 1024 * 1024

    const val MAX_VOICE_DURATION_MS: Int = 120_000
    const val MAX_VOICE_BYTES: Int = 5 * 1024 * 1024
    const val DEFAULT_VOICE_BITRATE: Int = 48_000
    const val DEFAULT_VOICE_SAMPLE_RATE: Int = 44_100
    const val DEFAULT_VOICE_MIME: String = "audio/mp4"
    const val DEFAULT_IMAGE_MIME: String = "image/jpeg"

    const val EPHEMERAL_MEDIA_DIR_NAME: String = "ephemeral_media"
    const val EPHEMERAL_CAMERA_DIR_NAME: String = "ephemeral_camera"
    const val EPHEMERAL_SHARE_DIR_NAME: String = "ephemeral_share"
    const val EPHEMERAL_APK_DIR_NAME: String = "ephemeral_apk"

    val ALLOWED_IMAGE_MIMES: Set<String> = setOf(
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/gif",
        "image/bmp",
        "image/avif",
        "image/heic",
    )

    val ALLOWED_AUDIO_MIMES: Set<String> = setOf(
        "audio/mp4",
        "audio/x-m4a",
        "audio/webm",
        "audio/ogg",
        "audio/mpeg",
        "audio/aac",
        "audio/wav",
        "audio/x-wav",
        "audio/flac",
    )

    private val CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")
    private val DATA_URI_BASE64_RE = Regex(
        "^data:([^;,]+)(?:;[^;,]*)*;base64,([\\s\\S]+)$",
        RegexOption.IGNORE_CASE,
    )
    private val WHITESPACE_RE = Regex("\\s+")

    // ---- Pure-JVM Dimension, Formatting & Data URI Helpers -------------------

    /**
     * Compute target integer dimensions preserving aspect ratio without upscaling,
     * capping the longest edge to [maxEdge] and total pixel count strictly below [MAX_IMAGE_PIXELS]
     * (exact parity with `www/js/lib/mediaCapture.js#computeScaledDimensions`).
     */
    fun computeScaledDimensions(
        width: Int,
        height: Int,
        maxEdge: Int = DEFAULT_MAX_IMAGE_EDGE,
    ): ScaledDimensions {
        if (width <= 0 || height <= 0) {
            return ScaledDimensions(1, 1)
        }
        val effectiveMaxEdge = if (maxEdge > 0) maxEdge else DEFAULT_MAX_IMAGE_EDGE
        val longest = max(width, height)

        var targetW: Int
        var targetH: Int
        if (longest > effectiveMaxEdge) {
            val scale = effectiveMaxEdge.toDouble() / longest.toDouble()
            targetW = min(effectiveMaxEdge, max(1, (width * scale).roundToInt()))
            targetH = min(effectiveMaxEdge, max(1, (height * scale).roundToInt()))
        } else {
            targetW = max(1, width)
            targetH = max(1, height)
        }

        val totalPixels = targetW.toLong() * targetH.toLong()
        if (totalPixels >= MAX_IMAGE_PIXELS.toLong()) {
            val maxPixels = (MAX_IMAGE_PIXELS - 1).toDouble()
            val pixelScale = sqrt(maxPixels / totalPixels.toDouble())
            targetW = max(1, floor(targetW * pixelScale).toInt())
            targetH = max(1, floor(targetH * pixelScale).toInt())

            if (targetW.toLong() * targetH.toLong() >= MAX_IMAGE_PIXELS.toLong()) {
                if (targetW >= targetH) {
                    targetW = max(1, ((MAX_IMAGE_PIXELS - 1) / targetH))
                } else {
                    targetH = max(1, ((MAX_IMAGE_PIXELS - 1) / targetW))
                }
            }
        }

        return ScaledDimensions(targetW, targetH)
    }

    /**
     * Strip `;codecs=...` and other MIME parameters (matching `mediaCapture.js#stripCodecParams`).
     */
    fun stripCodecParams(mime: String?, fallback: String = DEFAULT_VOICE_MIME): String {
        if (mime.isNullOrBlank()) return fallback
        val semiIdx = mime.indexOf(';')
        val base = (if (semiIdx == -1) mime else mime.substring(0, semiIdx)).trim().lowercase()
        return base.ifEmpty { fallback }
    }

    /**
     * Format a millisecond duration as `"0:00"` / `"1:23"` (matching `mediaCapture.js#formatDuration`).
     */
    fun formatDuration(durationMs: Long): String {
        if (durationMs <= 0L) return "0:00"
        val totalSeconds = durationMs / 1000L
        val minutes = totalSeconds / 60L
        val seconds = totalSeconds % 60L
        return "$minutes:${seconds.toString().padStart(2, '0')}"
    }

    /**
     * Validate whether [uri] is a safe non-SVG base64 `data:image/...` URI.
     */
    fun isSafeImageDataUri(uri: String?): Boolean {
        if (uri.isNullOrBlank()) return false
        if (CONTROL_CHAR_RE.containsMatchIn(uri)) return false
        val trimmed = uri.trim()
        val match = DATA_URI_BASE64_RE.matchEntire(trimmed) ?: return false
        val mime = stripCodecParams(match.groupValues[1], fallback = "")
        if (mime.startsWith("image/svg") || mime !in ALLOWED_IMAGE_MIMES) return false
        return match.groupValues[2].any { !it.isWhitespace() }
    }

    /**
     * Validate whether [uri] is a safe allowlisted base64 `data:audio/...` URI.
     */
    fun isSafeAudioDataUri(uri: String?): Boolean {
        if (uri.isNullOrBlank()) return false
        if (CONTROL_CHAR_RE.containsMatchIn(uri)) return false
        val trimmed = uri.trim()
        val match = DATA_URI_BASE64_RE.matchEntire(trimmed) ?: return false
        val mime = stripCodecParams(match.groupValues[1], fallback = "")
        if (mime !in ALLOWED_AUDIO_MIMES) return false
        return match.groupValues[2].any { !it.isWhitespace() }
    }

    /**
     * Parse and strictly validate a base64 `data:image/...` URI with size-cap enforcement
     * before allocating the full decoded buffer.
     */
    fun parseAndValidateImageDataUri(
        dataUri: String,
        maxBytes: Int = MAX_IMAGE_DECODED_BYTES,
    ): ParsedMediaDataUri? = parseValidatedMediaDataUri(
        dataUri = dataUri,
        allowedMimes = ALLOWED_IMAGE_MIMES,
        maxBytes = maxBytes,
    )

    /**
     * Parse and strictly validate a base64 `data:audio/...` URI against [ALLOWED_AUDIO_MIMES]
     * with size-cap enforcement (default 5 MiB).
     */
    fun parseAndValidateAudioDataUri(
        dataUri: String,
        maxBytes: Int = MAX_VOICE_BYTES,
    ): ParsedMediaDataUri? = parseValidatedMediaDataUri(
        dataUri = dataUri,
        allowedMimes = ALLOWED_AUDIO_MIMES,
        maxBytes = maxBytes,
    )

    private fun parseValidatedMediaDataUri(
        dataUri: String,
        allowedMimes: Set<String>,
        maxBytes: Int,
    ): ParsedMediaDataUri? {
        if (maxBytes <= 0) return null
        if (CONTROL_CHAR_RE.containsMatchIn(dataUri)) return null
        val trimmed = dataUri.trim()
        if (trimmed.isEmpty()) return null
        val match = DATA_URI_BASE64_RE.matchEntire(trimmed) ?: return null
        val cleanMime = stripCodecParams(match.groupValues[1], fallback = "")
        if (cleanMime !in allowedMimes) return null

        val compactPayload = WHITESPACE_RE.replace(match.groupValues[2], "")
        if (compactPayload.isEmpty()) return null

        val estimatedBytes = estimateBase64DecodedBytes(compactPayload)
        if (estimatedBytes <= 0L || estimatedBytes > maxBytes.toLong()) return null

        val decoded = try {
            Base64.getDecoder().decode(compactPayload)
        } catch (_: IllegalArgumentException) {
            return null
        }

        if (decoded.isEmpty() || decoded.size > maxBytes) {
            decoded.fill(0)
            return null
        }

        return ParsedMediaDataUri(mimeType = cleanMime, bytes = decoded)
    }

    internal fun estimateBase64DecodedBytes(compactBase64: String): Long {
        if (compactBase64.isEmpty()) return 0L
        val padding = when {
            compactBase64.endsWith("==") -> 2L
            compactBase64.endsWith("=") -> 1L
            else -> 0L
        }
        return ((compactBase64.length.toLong() * 3L) / 4L) - padding
    }

    /**
     * Map an allowlisted raster image MIME type to a clean lowercase filename extension.
     */
    fun imageExtensionForMime(mime: String?): String = when (stripCodecParams(mime, fallback = "")) {
        "image/jpeg", "image/jpg" -> "jpg"
        "image/png" -> "png"
        "image/webp" -> "webp"
        "image/gif" -> "gif"
        "image/bmp" -> "bmp"
        "image/avif" -> "avif"
        "image/heic" -> "heic"
        else -> "img"
    }

    /**
     * Validate and decode a raster `data:image/...` URI into an [ExportedNote] ready for SAF
     * `CreateDocument` export (strictly rejects SVG/malformed/oversized inputs and zero-wipes
     * decoded buffers on any error).
     */
    fun buildImageExport(dataUri: String, baseName: String = "image"): ExportedNote? {
        val parsed = parseAndValidateImageDataUri(dataUri) ?: return null
        return try {
            val ext = imageExtensionForMime(parsed.mimeType)
            val cleanedBase = baseName.trim()
                .replace(Regex("[/\\\\:*?\"<>|\\u0000-\\u001f]"), "_")
                .replace(Regex("\\.(?:jpe?g|png|webp|gif|bmp|avif|heic)$", RegexOption.IGNORE_CASE), "")
                .trim('.', ' ', '_')
                .take(80)
                .ifEmpty { "image" }
            ExportedNote(
                fileName = "$cleanedBase.$ext",
                mimeType = parsed.mimeType,
                bytes = parsed.bytes,
            )
        } catch (_: Throwable) {
            parsed.wipe()
            null
        }
    }

    /**
     * Build a Web/Android-compatible `.media-embed` HTML snippet for an embedded image,
     * matching `HtmlCodec.serializeBlocksToHtml` and `www/js/pages/main.js`.
     */
    fun buildImageEmbedHtml(dataUrl: String, alt: String = ""): String {
        if (!isSafeImageDataUri(dataUrl)) return ""
        val cleanSrc = escapeHtmlAttr(dataUrl.trim())
        val cleanAlt = alt.trim()
        return if (cleanAlt.isNotEmpty()) {
            "<span class=\"media-embed\" contenteditable=\"false\"><img src=\"$cleanSrc\" alt=\"${escapeHtmlAttr(cleanAlt)}\"></span>"
        } else {
            "<span class=\"media-embed\" contenteditable=\"false\"><img src=\"$cleanSrc\"></span>"
        }
    }

    /**
     * Build a Web/Android-compatible `.media-embed` HTML snippet for an embedded audio memo,
     * matching `HtmlCodec.serializeBlocksToHtml` and `www/js/pages/main.js`.
     */
    fun buildAudioEmbedHtml(dataUrl: String): String {
        if (!isSafeAudioDataUri(dataUrl)) return ""
        val cleanSrc = escapeHtmlAttr(dataUrl.trim())
        return "<span class=\"media-embed\" contenteditable=\"false\"><audio controls src=\"$cleanSrc\"></audio></span>"
    }

    private fun escapeHtmlAttr(value: String): String {
        val sb = StringBuilder(value.length)
        for (ch in value) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    // ---- Pure-JVM JPEG EXIF Marker Scanner & Stripper ------------------------

    /**
     * Returns `true` if [jpegBytes] contains any JPEG APP1 (`0xFFE1`) segment
     * (EXIF, GPS, camera model, timestamp, thumbnail, or XMP).
     */
    fun hasJpegExifApp1(jpegBytes: ByteArray): Boolean {
        val inspection = stripJpegExifAndValidate(jpegBytes)
        return inspection.hasExifApp1
    }

    /**
     * Validate a JPEG binary stream (SOI `0xFFD8`, well-formed segment lengths, entropy scan,
     * EOI `0xFFD9`) and strip 100% of metadata segments:
     * - APP1 (`0xFFE1`: EXIF, GPS, camera model, timestamp, thumbnails, XMP)
     * - APP3..APP13 (`0xFFE3..0xFFED`: IPTC, Photoshop, Meta, maker metadata)
     * - APP15 (`0xFFEF`)
     * - COM (`0xFFFE`: JPEG comment strings)
     *
     * Preserves essential image markers (SOI, APP0 JFIF, APP2 ICC, APP14 Adobe color transform,
     * DQT, DHT, DRI, SOFn, SOS entropy scan with `0xFF 0x00` stuffing, and EOI).
     */
    fun stripJpegExifAndValidate(
        jpegBytes: ByteArray,
        maxBytes: Int = MAX_IMAGE_DECODED_BYTES,
    ): ExifInspectionResult {
        if (jpegBytes.size < 4) {
            return ExifInspectionResult(
                isValidJpeg = false,
                hasExifApp1 = false,
                hasXmpOrIptc = false,
                strippedSegmentMarkers = emptyList(),
                cleanJpegBytes = null,
                errorMessage = "JPEG data is too short",
            )
        }
        if (jpegBytes.size > maxBytes) {
            return ExifInspectionResult(
                isValidJpeg = false,
                hasExifApp1 = false,
                hasXmpOrIptc = false,
                strippedSegmentMarkers = emptyList(),
                cleanJpegBytes = null,
                errorMessage = "JPEG exceeds maximum allowed size ($maxBytes bytes)",
            )
        }
        if (u8(jpegBytes, 0) != 0xFF || u8(jpegBytes, 1) != 0xD8) {
            return ExifInspectionResult(
                isValidJpeg = false,
                hasExifApp1 = false,
                hasXmpOrIptc = false,
                strippedSegmentMarkers = emptyList(),
                cleanJpegBytes = null,
                errorMessage = "Missing JPEG SOI header (0xFFD8)",
            )
        }

        val out = ByteArrayOutputStream(jpegBytes.size)
        out.write(0xFF)
        out.write(0xD8)

        var pos = 2
        var hasExifApp1 = false
        var hasXmpOrIptc = false
        val strippedMarkers = ArrayList<Int>()
        var sawEoi = false

        while (pos < jpegBytes.size) {
            // Every JPEG segment starts with one or more 0xFF fill bytes.
            if (u8(jpegBytes, pos) != 0xFF) {
                return invalidJpeg("Expected JPEG marker prefix 0xFF at offset $pos")
            }
            while (pos < jpegBytes.size && u8(jpegBytes, pos) == 0xFF) {
                pos++
            }
            if (pos >= jpegBytes.size) {
                return invalidJpeg("Truncated JPEG marker at end of stream")
            }

            val marker = u8(jpegBytes, pos)
            pos++

            when {
                marker == 0xD9 -> {
                    // EOI: End of Image
                    out.write(0xFF)
                    out.write(0xD9)
                    sawEoi = true
                    break
                }
                marker == 0xD8 -> {
                    // Unexpected duplicate SOI inside top-level stream
                    return invalidJpeg("Unexpected duplicate SOI marker at offset ${pos - 1}")
                }
                marker == 0x00 -> {
                    return invalidJpeg("Invalid stuffed marker 0xFF00 outside scan data")
                }
                marker == 0x01 || marker in 0xD0..0xD7 -> {
                    // Standalone markers (TEM, RST0..RST7) carry no length field.
                    out.write(0xFF)
                    out.write(marker)
                }
                marker == 0xDA -> {
                    // SOS: Start of Scan (length-prefixed header followed by entropy-coded data)
                    if (pos + 2 > jpegBytes.size) {
                        return invalidJpeg("Truncated SOS segment length")
                    }
                    val segLen = u16be(jpegBytes, pos)
                    if (segLen < 2 || pos + segLen > jpegBytes.size) {
                        return invalidJpeg("Corrupted SOS segment length ($segLen)")
                    }
                    out.write(0xFF)
                    out.write(0xDA)
                    out.write(jpegBytes, pos, segLen)
                    pos += segLen

                    // Copy entropy-coded scan bytes until next non-stuffed, non-RST marker.
                    val scanStart = pos
                    var foundNextMarker = false
                    while (pos < jpegBytes.size) {
                        if (u8(jpegBytes, pos) == 0xFF) {
                            if (pos + 1 >= jpegBytes.size) {
                                return invalidJpeg("Truncated entropy scan before EOI")
                            }
                            val next = u8(jpegBytes, pos + 1)
                            if (next == 0x00 || next in 0xD0..0xD7) {
                                // Byte-stuffed literal 0xFF or inline restart marker: stay in scan.
                                pos += 2
                                continue
                            }
                            if (next == 0xFF) {
                                // Fill byte inside stream: advance 1 and re-check.
                                pos++
                                continue
                            }
                            // Real marker (e.g., EOI 0xD9, another SOS/DHT/APPn in progressive JPEG).
                            out.write(jpegBytes, scanStart, pos - scanStart)
                            foundNextMarker = true
                            break
                        }
                        pos++
                    }
                    if (!foundNextMarker) {
                        return invalidJpeg("JPEG stream ended inside scan data without EOI (0xFFD9)")
                    }
                }
                else -> {
                    // Standard length-prefixed JPEG segment.
                    if (pos + 2 > jpegBytes.size) {
                        return invalidJpeg("Truncated segment length for marker 0x${marker.toString(16)}")
                    }
                    val segLen = u16be(jpegBytes, pos)
                    if (segLen < 2 || pos + segLen > jpegBytes.size) {
                        return invalidJpeg("Invalid segment length ($segLen) for marker 0x${marker.toString(16)}")
                    }

                    val payloadStart = pos + 2
                    val payloadLen = segLen - 2

                    val shouldStrip = when {
                        marker == 0xE1 -> {
                            hasExifApp1 = true
                            if (startsWithAscii(jpegBytes, payloadStart, payloadLen, "http://ns.adobe.com/xap/")) {
                                hasXmpOrIptc = true
                            }
                            true
                        }
                        marker == 0xED -> {
                            hasXmpOrIptc = true
                            true
                        }
                        marker in 0xE3..0xEC || marker == 0xEF || marker == 0xFE -> true
                        else -> false
                    }

                    if (shouldStrip) {
                        strippedMarkers.add(marker)
                    } else {
                        out.write(0xFF)
                        out.write(marker)
                        out.write(jpegBytes, pos, segLen)
                    }
                    pos += segLen
                }
            }
        }

        if (!sawEoi) {
            return invalidJpeg("Missing JPEG EOI trailer (0xFFD9)")
        }

        val cleanBytes = out.toByteArray()
        return ExifInspectionResult(
            isValidJpeg = true,
            hasExifApp1 = hasExifApp1,
            hasXmpOrIptc = hasXmpOrIptc,
            strippedSegmentMarkers = strippedMarkers,
            cleanJpegBytes = cleanBytes,
        )
    }

    private fun invalidJpeg(message: String): ExifInspectionResult =
        ExifInspectionResult(
            isValidJpeg = false,
            hasExifApp1 = false,
            hasXmpOrIptc = false,
            strippedSegmentMarkers = emptyList(),
            cleanJpegBytes = null,
            errorMessage = message,
        )

    private fun u8(bytes: ByteArray, index: Int): Int = bytes[index].toInt() and 0xFF

    private fun u16be(bytes: ByteArray, index: Int): Int =
        ((bytes[index].toInt() and 0xFF) shl 8) or (bytes[index + 1].toInt() and 0xFF)

    private fun startsWithAscii(bytes: ByteArray, offset: Int, len: Int, prefix: String): Boolean {
        if (len < prefix.length || offset + prefix.length > bytes.size) return false
        for (i in prefix.indices) {
            if ((bytes[offset + i].toInt() and 0xFF) != prefix[i].code) return false
        }
        return true
    }

    // ---- Ephemeral App-Private Storage & Secure Zero-Wipe --------------------

    /**
     * Resolve an app-private, non-backed-up ephemeral directory (`noBackupFilesDir`, fallback `cacheDir`).
     * Never touches public `Downloads/`, `Pictures/`, `Music/`, `MediaStore`, or external storage.
     */
    fun getEphemeralMediaDir(context: Context): File =
        resolvePrivateEphemeralDir(context, EPHEMERAL_MEDIA_DIR_NAME)

    fun getEphemeralCameraDir(context: Context): File =
        resolveCacheEphemeralDir(context, EPHEMERAL_CAMERA_DIR_NAME)

    fun getEphemeralShareDir(context: Context): File =
        resolveCacheEphemeralDir(context, EPHEMERAL_SHARE_DIR_NAME)

    fun getEphemeralApkDir(context: Context): File =
        resolveCacheEphemeralDir(context, EPHEMERAL_APK_DIR_NAME)

    internal fun resolvePrivateEphemeralDir(context: Context, subdirName: String): File {
        val base = context.noBackupFilesDir ?: context.cacheDir
        val dir = File(base, subdirName)
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return dir
    }

    internal fun resolveCacheEphemeralDir(context: Context, subdirName: String): File {
        val dir = File(context.cacheDir, subdirName)
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return dir
    }

    /**
     * Create a unique owner-only ephemeral file inside app-private [EPHEMERAL_MEDIA_DIR_NAME].
     */
    fun createEphemeralCaptureFile(context: Context, prefix: String = "scan", extension: String = "jpg"): File {
        val dir = getEphemeralMediaDir(context)
        val safeExt = extension.filter { it.isLetterOrDigit() }.ifEmpty { "tmp" }
        val file = File(dir, "${prefix}_${UUID.randomUUID()}.$safeExt")
        if (file.createNewFile()) {
            applyOwnerOnlyPermissions(file)
        }
        return file
    }

    /**
     * Create an ephemeral app-private file inside `cacheDir/ephemeral_camera` (mapped in `file_paths.xml`)
     * and a `FileProvider` [Uri] for camera capture without touching `MediaStore` or public `Pictures/`.
     * Caller MUST invoke [processAndWipeCapturedFile] or [secureWipeFile] in `finally`.
     */
    fun createEphemeralCaptureUri(
        context: Context,
        authority: String = "${context.packageName}.fileprovider",
    ): Pair<File, Uri> {
        val dir = getEphemeralCameraDir(context)
        val file = File(dir, "cam_scan_${UUID.randomUUID()}.jpg")
        if (file.createNewFile()) {
            applyOwnerOnlyPermissions(file)
        }
        val uri = FileProvider.getUriForFile(context, authority, file)
        return file to uri
    }

    /**
     * Stage a temporary share file (such as a zero-secret `.ics` reminder or an offline encrypted
     * Dead Drop `.html`) strictly inside `cacheDir/ephemeral_share` (mapped in `file_paths.xml`)
     * and return a `FileProvider` [Uri] for Android Share Sheet (zero `Downloads/` writes).
     */
    fun createEphemeralShareUri(
        context: Context,
        fileName: String,
        bytes: ByteArray,
        authority: String = "${context.packageName}.fileprovider",
    ): Pair<File, Uri> {
        val dir = getEphemeralShareDir(context)
        val safeName = fileName.trim()
            .replace(Regex("[/\\\\:*?\"<>|\\u0000-\\u001f]"), "_")
            .take(96)
            .ifEmpty { "share_${UUID.randomUUID()}.dat" }
        val file = File(dir, safeName)
        if (file.exists()) {
            secureWipeFile(file, deleteAfterWipe = true)
        }
        file.writeBytes(bytes)
        applyOwnerOnlyPermissions(file)
        val uri = FileProvider.getUriForFile(context, authority, file)
        return file to uri
    }

    internal fun applyOwnerOnlyPermissions(file: File) {
        runCatching {
            file.setReadable(false, false)
            file.setWritable(false, false)
            file.setExecutable(false, false)
            file.setReadable(true, true)
            file.setWritable(true, true)
        }
    }

    /**
     * Overwrite every byte of [file] with `0x00`, sync to storage, and delete it (when [deleteAfterWipe] is true).
     * Handles arbitrary file sizes without truncation caps and recursively wipes directories.
     */
    fun secureWipeFile(file: File?, deleteAfterWipe: Boolean = true): Boolean {
        if (file == null || !file.exists()) return false
        return runCatching {
            if (file.isDirectory) {
                file.listFiles()?.forEach { child ->
                    secureWipeFile(child, deleteAfterWipe = true)
                }
                return@runCatching if (deleteAfterWipe) file.delete() else true
            }

            val fileLength = file.length()
            if (fileLength > 0L) {
                val mode = "rw"
                RandomAccessFile(file, mode).use { raf ->
                    val zeros = ByteArray(8192)
                    var remaining = fileLength
                    raf.seek(0L)
                    while (remaining > 0L) {
                        val toWrite = min(remaining, zeros.size.toLong()).toInt()
                        raf.write(zeros, 0, toWrite)
                        remaining -= toWrite.toLong()
                    }
                    runCatching { raf.fd.sync() }
                    if (deleteAfterWipe) {
                        runCatching { raf.setLength(0L) }
                    }
                }
            }

            if (deleteAfterWipe) {
                file.delete()
            } else {
                true
            }
        }.getOrDefault(false)
    }

    /**
     * Sweep and securely zero-wipe all stale files inside an ephemeral directory (e.g. after crash/lock).
     * Returns the count of wiped files.
     */
    fun sweepStaleEphemeralFiles(dir: File?): Int {
        if (dir == null || !dir.exists() || !dir.isDirectory) return 0
        var count = 0
        val children = dir.listFiles() ?: return 0
        for (child in children) {
            if (child.isDirectory) {
                count += sweepStaleEphemeralFiles(child)
                child.delete()
            } else if (secureWipeFile(child, deleteAfterWipe = true)) {
                count++
            }
        }
        return count
    }

    /**
     * Convenience overload to sweep stale ephemeral media, camera, and share files from app-private storage.
     */
    fun sweepStaleEphemeralFiles(context: Context): Int {
        var total = 0
        total += runCatching { sweepStaleEphemeralFiles(getEphemeralMediaDir(context)) }.getOrDefault(0)
        total += runCatching { sweepStaleEphemeralFiles(getEphemeralCameraDir(context)) }.getOrDefault(0)
        total += runCatching { sweepStaleEphemeralFiles(getEphemeralShareDir(context)) }.getOrDefault(0)
        total += runCatching { sweepStaleEphemeralFiles(getEphemeralApkDir(context)) }.getOrDefault(0)
        return total
    }

    // ---- Android Camera / Gallery Image Processing (#8) ----------------------

    /**
     * Encode an in-memory [Bitmap] (for example from `TakePicturePreview`) into an EXIF-free,
     * dimension-bounded `data:image/jpeg;base64,...` [CapturedImageResult].
     */
    fun processCameraPreviewBitmap(
        bitmap: Bitmap,
        maxEdge: Int = DEFAULT_MAX_IMAGE_EDGE,
        quality: Int = DEFAULT_JPEG_QUALITY,
    ): CapturedImageResult = encodeBitmapToExifFreeJpeg(
        bitmap = bitmap,
        maxEdge = maxEdge,
        quality = quality,
        originalBytes = 0,
    )

    /**
     * Read a captured ephemeral camera file, orient + downscale + strip 100% EXIF,
     * and ALWAYS securely wipe + delete [captureFile] in `finally`.
     */
    fun processAndWipeCapturedFile(
        captureFile: File,
        maxEdge: Int = DEFAULT_MAX_IMAGE_EDGE,
        quality: Int = DEFAULT_JPEG_QUALITY,
    ): CapturedImageResult {
        var rawBytes: ByteArray? = null
        try {
            if (!captureFile.exists() || !captureFile.isFile) {
                throw IOException("Captured image file does not exist")
            }
            val length = captureFile.length()
            if (length <= 0L || length > MAX_IMAGE_DECODED_BYTES.toLong()) {
                throw IOException("Captured image size out of bounds ($length bytes)")
            }
            rawBytes = captureFile.readBytes()
            return decodeAndStripImageBytes(
                rawBytes = rawBytes,
                maxEdge = maxEdge,
                quality = quality,
            )
        } finally {
            rawBytes?.fill(0)
            secureWipeFile(captureFile, deleteAfterWipe = true)
        }
    }

    /**
     * Read an image from a SAF/gallery/camera [Uri] strictly into RAM (never copying to public storage),
     * apply EXIF orientation, downscale to <= [maxEdge], strip 100% EXIF/GPS/XMP metadata,
     * and return a Web-compatible `data:image/jpeg;base64,...` result.
     */
    fun decodeAndStripImageFromUri(
        context: Context,
        uri: Uri,
        maxEdge: Int = DEFAULT_MAX_IMAGE_EDGE,
        quality: Int = DEFAULT_JPEG_QUALITY,
    ): CapturedImageResult {
        val rawBytes = readUriBytesBounded(context, uri, MAX_IMAGE_DECODED_BYTES)
        return try {
            decodeAndStripImageBytes(
                rawBytes = rawBytes,
                maxEdge = maxEdge,
                quality = quality,
            )
        } finally {
            rawBytes.fill(0)
        }
    }

    /**
     * Decode raw image bytes (JPEG/PNG/WebP/HEIC), honor EXIF orientation before stripping,
     * resize cleanly to <= [maxEdge], and re-encode to an EXIF-free JPEG data URI.
     */
    fun decodeAndStripImageBytes(
        rawBytes: ByteArray,
        maxEdge: Int = DEFAULT_MAX_IMAGE_EDGE,
        quality: Int = DEFAULT_JPEG_QUALITY,
    ): CapturedImageResult {
        if (rawBytes.isEmpty()) {
            throw IllegalArgumentException("Image payload is empty")
        }
        if (rawBytes.size > MAX_IMAGE_DECODED_BYTES) {
            throw IllegalArgumentException("Image payload exceeds $MAX_IMAGE_DECODED_BYTES bytes")
        }

        val orientation = readExifOrientation(rawBytes)

        val boundsOpts = BitmapFactory.Options().apply {
            inJustDecodeBounds = true
        }
        BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, boundsOpts)
        val rawW = boundsOpts.outWidth
        val rawH = boundsOpts.outHeight
        if (rawW <= 0 || rawH <= 0) {
            throw IllegalArgumentException("Unable to decode image dimensions")
        }

        val effectiveMaxEdge = if (maxEdge > 0) maxEdge else DEFAULT_MAX_IMAGE_EDGE
        val sampleSize = computeInSampleSize(rawW, rawH, effectiveMaxEdge)
        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }

        val decoded = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts)
            ?: throw IllegalArgumentException("Unable to decode image bitmap")

        var oriented: Bitmap = decoded
        try {
            val matrix = matrixForExifOrientation(orientation)
            if (matrix != null) {
                oriented = Bitmap.createBitmap(
                    decoded,
                    0,
                    0,
                    decoded.width,
                    decoded.height,
                    matrix,
                    true,
                )
            }
            return encodeBitmapToExifFreeJpeg(
                bitmap = oriented,
                maxEdge = effectiveMaxEdge,
                quality = quality,
                originalBytes = rawBytes.size,
            )
        } finally {
            if (oriented !== decoded && !oriented.isRecycled) {
                oriented.recycle()
            }
            if (!decoded.isRecycled) {
                decoded.recycle()
            }
        }
    }

    /**
     * Resize [bitmap] without upscaling onto an opaque white backing (preventing black transparency
     * artifacts), encode to JPEG, and run [stripJpegExifAndValidate] as defense-in-depth to
     * guarantee zero EXIF APP1 segments survive.
     */
    fun encodeBitmapToExifFreeJpeg(
        bitmap: Bitmap,
        maxEdge: Int = DEFAULT_MAX_IMAGE_EDGE,
        quality: Int = DEFAULT_JPEG_QUALITY,
        originalBytes: Int = 0,
    ): CapturedImageResult {
        if (bitmap.isRecycled || bitmap.width <= 0 || bitmap.height <= 0) {
            throw IllegalArgumentException("Bitmap is recycled or has invalid dimensions")
        }

        val clampedQuality = quality.coerceIn(1, 100)
        val target = computeScaledDimensions(bitmap.width, bitmap.height, maxEdge)

        var rendered: Bitmap? = null
        var rawJpeg: ByteArray? = null
        var finalJpeg: ByteArray? = null
        try {
            rendered = Bitmap.createBitmap(target.width, target.height, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(rendered)
            canvas.drawColor(Color.WHITE)
            val destRect = android.graphics.Rect(0, 0, target.width, target.height)
            val paint = android.graphics.Paint(
                android.graphics.Paint.ANTI_ALIAS_FLAG or android.graphics.Paint.FILTER_BITMAP_FLAG,
            )
            canvas.drawBitmap(bitmap, null, destRect, paint)

            val baos = ByteArrayOutputStream()
            val ok = rendered.compress(Bitmap.CompressFormat.JPEG, clampedQuality, baos)
            if (!ok) {
                throw IOException("Failed to compress image to JPEG")
            }
            rawJpeg = baos.toByteArray()

            // Defense-in-depth: scrub any APP1/EXIF/XMP/IPTC/COM marker injected by OEM encoders.
            val inspection = stripJpegExifAndValidate(rawJpeg)
            finalJpeg = if (inspection.isValidJpeg && inspection.cleanJpegBytes != null) {
                inspection.cleanJpegBytes
            } else {
                throw IOException(inspection.errorMessage ?: "JPEG validation failed after compression")
            }

            val b64 = Base64.getEncoder().encodeToString(finalJpeg)
            val dataUrl = "data:$DEFAULT_IMAGE_MIME;base64,$b64"
            return CapturedImageResult(
                dataUrl = dataUrl,
                mimeType = DEFAULT_IMAGE_MIME,
                width = target.width,
                height = target.height,
                originalBytes = if (originalBytes > 0) originalBytes else finalJpeg.size,
                compressedBytes = finalJpeg.size,
                exifStripped = true,
            )
        } finally {
            if (rendered != null && !rendered.isRecycled) {
                rendered.recycle()
            }
            rawJpeg?.fill(0)
            finalJpeg?.fill(0)
        }
    }

    private fun readUriBytesBounded(context: Context, uri: Uri, maxBytes: Int): ByteArray {
        val input = context.contentResolver.openInputStream(uri)
            ?: throw IOException("Unable to open image URI")
        input.use { stream ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16_384)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    buf.fill(0)
                    throw IllegalArgumentException("Selected image exceeds maximum allowed size ($maxBytes bytes)")
                }
                out.write(buf, 0, n)
            }
            buf.fill(0)
            return out.toByteArray()
        }
    }

    // minSdk is 26+, where android.media.ExifInterface(InputStream) is built-in; we only
    // read orientation inside runCatching before re-encoding pixels to strip all EXIF metadata.
    @SuppressLint("ExifInterface")
    private fun readExifOrientation(bytes: ByteArray): Int =
        runCatching {
            android.media.ExifInterface(ByteArrayInputStream(bytes)).getAttributeInt(
                android.media.ExifInterface.TAG_ORIENTATION,
                android.media.ExifInterface.ORIENTATION_NORMAL,
            )
        }.getOrDefault(android.media.ExifInterface.ORIENTATION_NORMAL)

    @SuppressLint("ExifInterface")
    private fun matrixForExifOrientation(orientation: Int): Matrix? {
        val matrix = Matrix()
        when (orientation) {
            android.media.ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.setScale(-1f, 1f)
            android.media.ExifInterface.ORIENTATION_ROTATE_180 -> matrix.setRotate(180f)
            android.media.ExifInterface.ORIENTATION_FLIP_VERTICAL -> {
                matrix.setRotate(180f)
                matrix.postScale(-1f, 1f)
            }
            android.media.ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.setRotate(90f)
                matrix.postScale(-1f, 1f)
            }
            android.media.ExifInterface.ORIENTATION_ROTATE_90 -> matrix.setRotate(90f)
            android.media.ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.setRotate(-90f)
                matrix.postScale(-1f, 1f)
            }
            android.media.ExifInterface.ORIENTATION_ROTATE_270 -> matrix.setRotate(270f)
            else -> return null
        }
        return matrix
    }

    private fun computeInSampleSize(width: Int, height: Int, maxEdge: Int): Int {
        var sample = 1
        val target = max(1, maxEdge)
        while ((width / (sample * 2)) >= target && (height / (sample * 2)) >= target) {
            sample *= 2
        }
        return sample
    }
}

/**
 * Ephemeral encrypted-ready Voice Memo recorder (#10).
 *
 * Records AAC/M4A (`audio/mp4`) strictly into an owner-only file in app-private
 * `noBackupFilesDir/ephemeral_media` (fallback `cacheDir`) with hard duration (default 120s)
 * and size (default 5 MiB) caps. Immediately reads into RAM and securely zero-overwrites + deletes
 * the ephemeral file in `stopAndEncode()`, `cancel()`, `close()`, or on any error.
 */
class VoiceMemoRecorder(
    private val context: Context,
    maxDurationMs: Int = MediaCaptureHelper.MAX_VOICE_DURATION_MS,
    maxBytes: Long = MediaCaptureHelper.MAX_VOICE_BYTES.toLong(),
) : Closeable {
    private val effectiveMaxDurationMs: Int = maxDurationMs.coerceIn(1_000, MediaCaptureHelper.MAX_VOICE_DURATION_MS)
    private val effectiveMaxBytes: Long = maxBytes.coerceIn(16_384L, MediaCaptureHelper.MAX_VOICE_BYTES.toLong())

    private val lock = Any()
    private var recorder: MediaRecorder? = null
    private var tempFile: File? = null
    private var startedAtMs: Long = 0L
    private var recording: Boolean = false

    fun isRecording(): Boolean = synchronized(lock) { recording }

    fun elapsedMs(): Long = synchronized(lock) {
        if (!recording || startedAtMs <= 0L) 0L
        else (System.currentTimeMillis() - startedAtMs).coerceIn(0L, effectiveMaxDurationMs.toLong())
    }

    /**
     * Start microphone recording into a private ephemeral file.
     * Caller must hold `RECORD_AUDIO` permission before calling.
     *
     * @param onLimitReached optional callback invoked if hard max duration or max size is reached.
     */
    fun start(onLimitReached: (() -> Unit)? = null) {
        synchronized(lock) {
            if (recording) {
                throw IllegalStateException("VoiceMemoRecorder is already recording")
            }

            val file = MediaCaptureHelper.createEphemeralCaptureFile(
                context = context,
                prefix = "voice_memo",
                extension = "m4a",
            )
            val mr = createPlatformMediaRecorder(context)
            try {
                mr.setAudioSource(MediaRecorder.AudioSource.MIC)
                mr.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
                mr.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
                mr.setAudioEncodingBitRate(MediaCaptureHelper.DEFAULT_VOICE_BITRATE)
                mr.setAudioSamplingRate(MediaCaptureHelper.DEFAULT_VOICE_SAMPLE_RATE)
                mr.setAudioChannels(1)
                mr.setMaxDuration(effectiveMaxDurationMs)
                mr.setMaxFileSize(effectiveMaxBytes)
                mr.setOutputFile(file.absolutePath)
                if (onLimitReached != null) {
                    mr.setOnInfoListener { _, what, _ ->
                        if (
                            what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_DURATION_REACHED ||
                            what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_FILESIZE_REACHED
                        ) {
                            onLimitReached()
                        }
                    }
                }
                mr.prepare()
                mr.start()

                recorder = mr
                tempFile = file
                startedAtMs = System.currentTimeMillis()
                recording = true
            } catch (e: Exception) {
                runCatching { mr.reset() }
                runCatching { mr.release() }
                MediaCaptureHelper.secureWipeFile(file, deleteAfterWipe = true)
                recorder = null
                tempFile = null
                startedAtMs = 0L
                recording = false
                throw e
            }
        }
    }

    /**
     * Stop recording, read audio bytes into RAM, immediately zero-wipe and delete the ephemeral file,
     * and return a Web-compatible `data:audio/mp4;base64,...` [VoiceMemoResult].
     */
    fun stopAndEncode(): VoiceMemoResult {
        val mr: MediaRecorder?
        val file: File?
        val durationMs: Long

        synchronized(lock) {
            if (!recording && recorder == null) {
                throw IllegalStateException("VoiceMemoRecorder is not currently recording")
            }
            mr = recorder
            file = tempFile
            durationMs = if (startedAtMs > 0L) {
                (System.currentTimeMillis() - startedAtMs).coerceIn(0L, effectiveMaxDurationMs.toLong())
            } else {
                0L
            }
            recorder = null
            tempFile = null
            startedAtMs = 0L
            recording = false
        }

        var audioBytes: ByteArray? = null
        try {
            if (mr != null) {
                try {
                    mr.stop()
                } finally {
                    runCatching { mr.reset() }
                    runCatching { mr.release() }
                }
            }
            if (file == null || !file.exists() || !file.isFile) {
                throw IOException("Recorded voice memo file is missing")
            }
            val length = file.length()
            if (length <= 0L) {
                throw IOException("Recorded voice memo is empty")
            }
            if (length > effectiveMaxBytes) {
                throw IllegalStateException("Voice memo exceeds maximum allowed size ($effectiveMaxBytes bytes)")
            }

            audioBytes = file.readBytes()
            val b64 = Base64.getEncoder().encodeToString(audioBytes)
            val dataUrl = "data:${MediaCaptureHelper.DEFAULT_VOICE_MIME};base64,$b64"
            return VoiceMemoResult(
                dataUrl = dataUrl,
                mimeType = MediaCaptureHelper.DEFAULT_VOICE_MIME,
                durationMs = durationMs,
                byteCount = audioBytes.size,
            )
        } finally {
            audioBytes?.fill(0)
            MediaCaptureHelper.secureWipeFile(file, deleteAfterWipe = true)
        }
    }

    /**
     * Abort recording immediately and securely zero-wipe + delete the ephemeral file.
     * Safe to invoke from lifecycle `onPause`/`onStop`, Privacy Curtain engagement, or `onDispose`.
     */
    fun cancel() {
        val mr: MediaRecorder?
        val file: File?
        synchronized(lock) {
            mr = recorder
            file = tempFile
            recorder = null
            tempFile = null
            startedAtMs = 0L
            recording = false
        }

        if (mr != null) {
            runCatching { mr.stop() }
            runCatching { mr.reset() }
            runCatching { mr.release() }
        }
        MediaCaptureHelper.secureWipeFile(file, deleteAfterWipe = true)
    }

    override fun close() {
        cancel()
    }

    private fun createPlatformMediaRecorder(ctx: Context): MediaRecorder =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            MediaRecorder(ctx)
        } else {
            @Suppress("DEPRECATION")
            MediaRecorder()
        }
}

/**
 * Pure in-RAM [MediaDataSource] backed by a [ByteArray] (API 23+, zero disk writes).
 * Overwrites its backing bytes with `0x00` on [close].
 */
class ByteArrayMediaDataSource(
    private val data: ByteArray,
) : MediaDataSource() {
    @Volatile
    private var closed: Boolean = false

    @Synchronized
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (closed || position < 0L || position >= data.size.toLong()) {
            return -1
        }
        if (size <= 0) {
            return 0
        }
        val available = (data.size.toLong() - position).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val toRead = min(size, available)
        System.arraycopy(data, position.toInt(), buffer, offset, toRead)
        return toRead
    }

    @Synchronized
    override fun getSize(): Long = if (closed) -1L else data.size.toLong()

    @Synchronized
    override fun close() {
        if (!closed) {
            closed = true
            data.fill(0)
        }
    }
}

/**
 * Pure in-RAM voice memo player powered by [ByteArrayMediaDataSource] — plays decrypted
 * `data:audio/...;base64,...` memos directly from memory with ZERO disk writes and zeroes
 * the decrypted audio buffer on [release] / [close].
 */
class VoiceMemoPlayer : Closeable {
    private val lock = Any()
    private var mediaPlayer: MediaPlayer? = null
    private var dataSource: ByteArrayMediaDataSource? = null

    /**
     * Decode [dataUri] into RAM, attach a [ByteArrayMediaDataSource] to [MediaPlayer],
     * prepare synchronously (call off the main thread!), and return duration in ms.
     */
    fun prepareFromDataUri(
        dataUri: String,
        maxBytes: Int = MediaCaptureHelper.MAX_VOICE_BYTES,
        onCompletion: (() -> Unit)? = null,
    ): Int {
        val parsed = MediaCaptureHelper.parseAndValidateAudioDataUri(dataUri, maxBytes)
            ?: throw IllegalArgumentException("Invalid or disallowed audio data URI")

        val source = ByteArrayMediaDataSource(parsed.bytes)
        val mp = MediaPlayer()
        try {
            mp.setDataSource(source)
            mp.prepare()
            if (onCompletion != null) {
                mp.setOnCompletionListener { onCompletion() }
            }
            val duration = mp.duration.coerceAtLeast(0)
            synchronized(lock) {
                releaseLocked()
                mediaPlayer = mp
                dataSource = source
            }
            return duration
        } catch (e: Exception) {
            runCatching { mp.release() }
            runCatching { source.close() }
            throw e
        }
    }

    fun play() = synchronized(lock) {
        mediaPlayer?.let { mp ->
            if (!mp.isPlaying) {
                mp.start()
            }
        }
    }

    fun pause() = synchronized(lock) {
        mediaPlayer?.let { mp ->
            if (mp.isPlaying) {
                mp.pause()
            }
        }
    }

    fun seekTo(positionMs: Int) = synchronized(lock) {
        mediaPlayer?.seekTo(positionMs.coerceAtLeast(0))
    }

    fun isPlaying(): Boolean = synchronized(lock) {
        runCatching { mediaPlayer?.isPlaying == true }.getOrDefault(false)
    }

    fun currentPositionMs(): Int = synchronized(lock) {
        runCatching { mediaPlayer?.currentPosition?.coerceAtLeast(0) ?: 0 }.getOrDefault(0)
    }

    fun durationMs(): Int = synchronized(lock) {
        runCatching { mediaPlayer?.duration?.coerceAtLeast(0) ?: 0 }.getOrDefault(0)
    }

    fun release() = synchronized(lock) {
        releaseLocked()
    }

    override fun close() {
        release()
    }

    private fun releaseLocked() {
        val mp = mediaPlayer
        val ds = dataSource
        mediaPlayer = null
        dataSource = null
        if (mp != null) {
            runCatching {
                if (mp.isPlaying) mp.stop()
            }
            runCatching { mp.reset() }
            runCatching { mp.release() }
        }
        if (ds != null) {
            runCatching { ds.close() }
        }
    }
}
