package com.ddastoor.enotesmgr.core.totp

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.TotpSpec
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Arrays
import java.util.EnumMap

sealed interface TotpQrResult {
    data class Valid(
        val uri: String,
        val spec: TotpSpec,
        val displayIssuer: String,
        val displayAccount: String,
    ) : TotpQrResult

    data class Invalid(
        val reason: String,
    ) : TotpQrResult
}

/**
 * Pure-Java offline 2FA QR Code Scanner powered by `com.google.zxing:core` (#14).
 *
 * Security invariants:
 * - 100% offline decoding (zero network requests, zero ML cloud calls).
 * - Strictly accepts valid `otpauth://totp/...` URIs validated via [SmartNoteParser.parseOtpAuthUri]
 *   and [TotpEngine.base32Decode] (rejects `http://`, `https://`, `javascript:`, `data:`, `hotp`).
 * - Immediately wipes pixel arrays and ephemeral captured camera files in `finally`.
 */
object QrTotpScanner {
    private const val MAX_DECODE_EDGE: Int = 1600

    private val DECODE_HINTS: Map<DecodeHintType, Any> = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
        put(DecodeHintType.TRY_HARDER, true)
        put(DecodeHintType.POSSIBLE_FORMATS, listOf(BarcodeFormat.QR_CODE))
    }

    /**
     * Pure-JVM QR code decoder operating directly on ARGB pixel luminance arrays.
     * Tries [HybridBinarizer] first, falling back to [GlobalHistogramBinarizer] for uneven lighting.
     */
    fun decodeQrFromLuminance(
        pixels: IntArray,
        width: Int,
        height: Int,
    ): String? {
        if (width <= 0 || height <= 0 || pixels.size < width * height) return null
        val source = RGBLuminanceSource(width, height, pixels)
        val reader = QRCodeReader()

        val hybrid = runCatching {
            reader.decode(BinaryBitmap(HybridBinarizer(source)), DECODE_HINTS).text
        }.getOrNull()
        if (!hybrid.isNullOrBlank()) return hybrid.trim()

        reader.reset()
        val global = runCatching {
            reader.decode(BinaryBitmap(GlobalHistogramBinarizer(source)), DECODE_HINTS).text
        }.getOrNull()
        return global?.trim()?.takeIf { it.isNotEmpty() }
    }

    /**
     * Strictly validate a decoded QR payload as an `otpauth://totp/...` authenticator URI.
     * Rejects non-TOTP schemes (`http://`, `https://`, `javascript:`, `otpauth://hotp/...`)
     * and malformed Base32 secrets.
     */
    fun extractValidatedTotpUri(rawQrText: String?): TotpQrResult {
        val trimmed = rawQrText?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return TotpQrResult.Invalid("No QR code found in the selected image.")
        }
        if (!trimmed.startsWith("otpauth://totp/", ignoreCase = true)) {
            return TotpQrResult.Invalid(
                "Only 2FA authenticator QR codes (otpauth://totp/...) are accepted.",
            )
        }
        val spec = SmartNoteParser.parseOtpAuthUri(trimmed)
            ?: return TotpQrResult.Invalid("Invalid 2FA QR code: malformed TOTP parameters or Base32 secret.")

        // Sanity-verify code generation succeeds cleanly
        val codeOk = runCatching {
            SmartNoteParser.computeTotpCode(spec = spec, timeMs = 59_000L)
        }.isSuccess
        if (!codeOk) {
            return TotpQrResult.Invalid("Unsupported 2FA TOTP configuration.")
        }

        val issuer = spec.issuer.trim().ifEmpty { "Authenticator" }
        val account = spec.label.trim()
        return TotpQrResult.Valid(
            uri = trimmed,
            spec = spec,
            displayIssuer = issuer,
            displayAccount = account,
        )
    }

    /**
     * Decode a QR code directly from an Android [Bitmap], downscaling oversized frames cleanly
     * and wiping the pixel buffer before returning.
     */
    fun decodeQrFromBitmap(bitmap: Bitmap): String? {
        if (bitmap.isRecycled || bitmap.width <= 0 || bitmap.height <= 0) return null
        val target = MediaCaptureHelper.computeScaledDimensions(
            width = bitmap.width,
            height = bitmap.height,
            maxEdge = MAX_DECODE_EDGE,
        )
        val working = if (target.width != bitmap.width || target.height != bitmap.height) {
            Bitmap.createScaledBitmap(bitmap, target.width, target.height, true)
        } else {
            bitmap
        }
        val pixels = IntArray(working.width * working.height)
        return try {
            working.getPixels(pixels, 0, working.width, 0, 0, working.width, working.height)
            decodeQrFromLuminance(pixels, working.width, working.height)
        } finally {
            Arrays.fill(pixels, 0)
            if (working !== bitmap && !working.isRecycled) {
                working.recycle()
            }
        }
    }

    /**
     * Decode a QR code from an ephemeral camera capture file and ALWAYS securely wipe + delete [file].
     */
    fun decodeQrFromCapturedFileAndWipe(file: File): TotpQrResult {
        var rawBytes: ByteArray? = null
        var bitmap: Bitmap? = null
        return try {
            if (!file.isFile || file.length() <= 0L || file.length() > MediaCaptureHelper.MAX_IMAGE_DECODED_BYTES) {
                return TotpQrResult.Invalid("Captured photo is empty or too large.")
            }
            rawBytes = file.readBytes()
            bitmap = decodeBoundedBitmap(rawBytes)
                ?: return TotpQrResult.Invalid("Could not decode captured photo.")
            extractValidatedTotpUri(decodeQrFromBitmap(bitmap))
        } catch (_: Exception) {
            TotpQrResult.Invalid("Could not scan QR code from camera photo.")
        } finally {
            rawBytes?.let { Arrays.fill(it, 0.toByte()) }
            if (bitmap != null && !bitmap.isRecycled) bitmap.recycle()
            MediaCaptureHelper.secureWipeFile(file, deleteAfterWipe = true)
        }
    }

    /**
     * Decode a QR code from a Gallery / SAF [Uri] strictly in RAM.
     */
    fun decodeQrFromUri(context: Context, uri: Uri): TotpQrResult {
        var rawBytes: ByteArray? = null
        var bitmap: Bitmap? = null
        return try {
            val stream = context.contentResolver.openInputStream(uri)
                ?: return TotpQrResult.Invalid("Unable to open selected QR image.")
            rawBytes = stream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16_384)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MediaCaptureHelper.MAX_IMAGE_DECODED_BYTES) {
                        Arrays.fill(buf, 0.toByte())
                        return TotpQrResult.Invalid("Selected image exceeds maximum allowed size.")
                    }
                    out.write(buf, 0, n)
                }
                Arrays.fill(buf, 0.toByte())
                out.toByteArray()
            }
            bitmap = decodeBoundedBitmap(rawBytes)
                ?: return TotpQrResult.Invalid("Could not decode selected image.")
            extractValidatedTotpUri(decodeQrFromBitmap(bitmap))
        } catch (_: Exception) {
            TotpQrResult.Invalid("Could not scan QR code from selected image.")
        } finally {
            rawBytes?.let { Arrays.fill(it, 0.toByte()) }
            if (bitmap != null && !bitmap.isRecycled) bitmap.recycle()
        }
    }

    fun formatTotpLineForNote(uri: String): String = "2FA: ${uri.trim()}"

    fun buildSuggestedLoginNoteTitle(valid: TotpQrResult.Valid): String {
        val base = valid.spec.issuer.trim().ifEmpty { valid.spec.label.trim() }.ifEmpty { "2FA Account" }
        return "$base Login"
    }

    fun buildNewLoginNoteHtmlWithTotp(valid: TotpQrResult.Valid): String {
        val title = escapeHtml(valid.displayIssuer)
        val account = escapeHtml(valid.displayAccount)
        val uriEsc = escapeHtml(valid.uri)
        return buildString {
            append("<h3>").append(title).append("</h3>")
            if (account.isNotEmpty()) {
                append("<div><strong>Username:</strong> ").append(account).append("</div>")
            } else {
                append("<div><strong>Username:</strong> </div>")
            }
            append("<div><strong>Password:</strong> </div>")
            append("<div><strong>2FA:</strong> ").append(uriEsc).append("</div>")
        }
    }

    private fun decodeBoundedBitmap(rawBytes: ByteArray): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        while ((bounds.outWidth / (sample * 2)) >= MAX_DECODE_EDGE &&
            (bounds.outHeight / (sample * 2)) >= MAX_DECODE_EDGE
        ) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, opts)
    }

    private fun escapeHtml(raw: String): String = buildString(raw.length) {
        for (ch in raw) {
            when (ch) {
                '&' -> append("&amp;")
                '<' -> append("&lt;")
                '>' -> append("&gt;")
                '"' -> append("&quot;")
                '\'' -> append("&#39;")
                else -> append(ch)
            }
        }
    }
}
