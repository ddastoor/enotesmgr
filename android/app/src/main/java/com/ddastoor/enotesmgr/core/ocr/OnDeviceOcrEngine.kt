package com.ddastoor.enotesmgr.core.ocr

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import com.google.mlkit.common.MlKitException
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Outcome of an on-device offline OCR extraction pass.
 */
sealed interface OcrResult {
    data class Success(
        val text: String,
        val blockCount: Int,
    ) : OcrResult

    data object Empty : OcrResult

    data class Unavailable(
        val reason: String,
    ) : OcrResult

    data class Failure(
        val reason: String,
    ) : OcrResult
}

/**
 * Pluggable on-device offline OCR engine contract (injectable for deterministic JVM tests).
 */
interface OcrEngine {
    suspend fun recognizeText(imageBytes: ByteArray): OcrResult
}

/**
 * Formats extracted OCR text with a clean separator so it can be appended directly beneath
 * an embedded scanned document photo inside a rich-text note (and immediately indexed by RAM search).
 */
fun formatAppendedOcrBlock(extractedText: String): String {
    val cleaned = extractedText
        .replace("\r\n", "\n")
        .replace("\r", "\n")
        .trim()
    if (cleaned.isEmpty()) return ""
    return "$OCR_SEPARATOR_HEADER\n$cleaned"
}

internal const val OCR_SEPARATOR_HEADER: String = "--- Extracted Text (OCR) ---"

/**
 * Unbundled Play Services ML Kit Latin on-device OCR engine (#5).
 *
 * Security & memory invariants:
 * - 100% on-device inference (no image bytes ever leave the device).
 * - Downsamples images whose longest edge exceeds [MAX_OCR_IMAGE_DIMENSION] (2048px) before
 *   decoding to prevent OOM on high-resolution phone camera scans, and always recycles bitmaps.
 * - Gracefully returns [OcrResult.Unavailable] on offline first-run before the Play Services
 *   unbundled model has been provisioned, or on de-Googled devices without Play Services.
 */
class MlKitOnDeviceOcrEngine(
    @Suppress("unused")
    private val context: Context,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.Default,
) : OcrEngine {

    override suspend fun recognizeText(imageBytes: ByteArray): OcrResult {
        if (imageBytes.isEmpty()) {
            return OcrResult.Failure("Image data is empty.")
        }

        return withContext(ioDispatcher) {
            var bitmap: Bitmap? = null
            var recognizerClosed = false
            val recognizer = try {
                TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                return@withContext OcrResult.Unavailable(
                    reason = buildUnavailableMessage(t),
                )
            }

            try {
                bitmap = decodeBoundedBitmap(imageBytes)
                    ?: return@withContext OcrResult.Failure("Could not decode image for text extraction.")

                val inputImage = InputImage.fromBitmap(bitmap, 0)
                val visionText = suspendCancellableCoroutine { continuation ->
                    recognizer.process(inputImage)
                        .addOnSuccessListener { result ->
                            if (continuation.isActive) {
                                continuation.resume(result)
                            }
                        }
                        .addOnFailureListener { exc ->
                            if (continuation.isActive) {
                                continuation.resumeWithException(exc)
                            }
                        }
                        .addOnCanceledListener {
                            if (continuation.isActive) {
                                continuation.cancel()
                            }
                        }
                }

                val cleaned = visionText.text
                    .replace("\r\n", "\n")
                    .replace("\r", "\n")
                    .trim()

                if (cleaned.isEmpty()) {
                    OcrResult.Empty
                } else {
                    OcrResult.Success(
                        text = cleaned,
                        blockCount = visionText.textBlocks.size.coerceAtLeast(1),
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (mle: MlKitException) {
                if (isModelOrServiceUnavailable(mle)) {
                    OcrResult.Unavailable(buildUnavailableMessage(mle))
                } else {
                    OcrResult.Failure(mle.message?.takeIf { it.isNotBlank() } ?: "Text recognition failed.")
                }
            } catch (t: Throwable) {
                if (isMissingPlayServicesThrowable(t)) {
                    OcrResult.Unavailable(buildUnavailableMessage(t))
                } else {
                    OcrResult.Failure(t.message?.takeIf { it.isNotBlank() } ?: "Text recognition failed.")
                }
            } finally {
                runCatching { bitmap?.recycle() }
                if (!recognizerClosed) {
                    recognizerClosed = true
                    runCatching { recognizer.close() }
                }
            }
        }
    }

    private fun decodeBoundedBitmap(imageBytes: ByteArray): Bitmap? {
        val boundsOpts = BitmapFactory.Options().apply {
            inJustDecodeBounds = true
        }
        BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size, boundsOpts)
        val rawW = boundsOpts.outWidth
        val rawH = boundsOpts.outHeight
        if (rawW <= 0 || rawH <= 0) {
            return null
        }

        val sampleSize = computeInSampleSize(rawW, rawH, MAX_OCR_IMAGE_DIMENSION)
        val decodeOpts = BitmapFactory.Options().apply {
            inJustDecodeBounds = false
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val decoded = BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size, decodeOpts)
            ?: return null

        val maxDim = max(decoded.width, decoded.height)
        if (maxDim <= MAX_OCR_IMAGE_DIMENSION) {
            return decoded
        }

        val scale = MAX_OCR_IMAGE_DIMENSION.toFloat() / maxDim.toFloat()
        val targetW = (decoded.width * scale).roundToInt().coerceAtLeast(1)
        val targetH = (decoded.height * scale).roundToInt().coerceAtLeast(1)
        val scaled = Bitmap.createScaledBitmap(decoded, targetW, targetH, true)
        if (scaled !== decoded) {
            decoded.recycle()
        }
        return scaled
    }

    companion object {
        internal const val MAX_OCR_IMAGE_DIMENSION: Int = 2048

        internal fun computeInSampleSize(width: Int, height: Int, maxDimension: Int): Int {
            if (width <= 0 || height <= 0 || maxDimension <= 0) return 1
            var inSampleSize = 1
            var halfW = width
            var halfH = height
            while (max(halfW, halfH) > maxDimension) {
                inSampleSize *= 2
                halfW /= 2
                halfH /= 2
            }
            return inSampleSize.coerceAtLeast(1)
        }

        private fun isModelOrServiceUnavailable(mle: MlKitException): Boolean {
            if (
                mle.errorCode == MlKitException.UNAVAILABLE ||
                mle.errorCode == MlKitException.NOT_FOUND ||
                mle.errorCode == MlKitException.ABORTED ||
                mle.errorCode == MlKitException.FAILED_PRECONDITION
            ) {
                return true
            }
            val msg = mle.message.orEmpty().lowercase()
            return msg.contains("waiting for") ||
                msg.contains("model") ||
                msg.contains("download") ||
                msg.contains("play services") ||
                msg.contains("dynamite") ||
                msg.contains("unavailable")
        }

        private fun isMissingPlayServicesThrowable(t: Throwable): Boolean {
            if (t is NoClassDefFoundError || t is UnsatisfiedLinkError || t is LinkageError) {
                return true
            }
            val msg = t.message.orEmpty().lowercase()
            return msg.contains("play services") ||
                msg.contains("dynamite") ||
                msg.contains("mlkit") ||
                msg.contains("model")
        }

        private fun buildUnavailableMessage(t: Throwable): String {
            val detail = t.message?.trim().orEmpty()
            return if (detail.contains("waiting for", ignoreCase = true) || detail.contains("download", ignoreCase = true)) {
                "On-device OCR model is still downloading via Google Play Services. Connect briefly to finish the one-time offline model download, then try again."
            } else {
                "On-device OCR is currently unavailable on this device. Ensure Google Play Services is installed and connect briefly once to provision the offline OCR module."
            }
        }
    }
}
