package com.ddastoor.enotesmgr.security

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

/**
 * Outcome of a Class-3 hardware biometric authentication prompt backed by a [Cipher].
 */
sealed interface BiometricResult {
    data class Success(val cipher: Cipher) : BiometricResult
    data object Cancelled : BiometricResult
    data object KeyInvalidated : BiometricResult
    data class Error(val message: String) : BiometricResult
}

/**
 * Helper for strictly Class-3 (`BIOMETRIC_STRONG`) Android biometric authentication
 * bound to a Keystore [Cipher] via `BiometricPrompt.CryptoObject`.
 */
object BiometricAuthHelper {

    /**
     * Returns true strictly when Class-3 strong biometric hardware is present and enrolled.
     */
    fun isStrongBiometricAvailable(context: Context): Boolean {
        val status = BiometricManager.from(context)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return status == BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * Launches Android's `BiometricPrompt` on the main dispatcher bound to [cipher],
     * requiring Class-3 strong biometric verification with explicit confirmation.
     */
    suspend fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        negativeText: String = "Use Master Password",
        cipher: Cipher,
    ): BiometricResult = withContext(Dispatchers.Main.immediate) {
        suspendCancellableCoroutine { continuation ->
            val completed = AtomicBoolean(false)

            fun finish(result: BiometricResult) {
                if (completed.compareAndSet(false, true) && continuation.isActive) {
                    continuation.resume(result)
                }
            }

            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticatedCipher = result.cryptoObject?.cipher
                    if (authenticatedCipher != null) {
                        finish(BiometricResult.Success(authenticatedCipher))
                    } else {
                        finish(
                            BiometricResult.Error(
                                "Biometric authentication succeeded without returning a cipher.",
                            ),
                        )
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    when (errorCode) {
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_CANCELED,
                        -> finish(BiometricResult.Cancelled)

                        else -> {
                            val message = errString.toString().ifBlank {
                                "Biometric authentication failed (error $errorCode)."
                            }
                            finish(BiometricResult.Error(message))
                        }
                    }
                }

                override fun onAuthenticationFailed() {
                    // Intentionally ignored: Android keeps the prompt open for additional retries
                    // until the user succeeds, cancels, or hits lockout (which triggers onAuthenticationError).
                }
            }

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText(negativeText)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(true)
                .build()

            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                callback,
            )

            continuation.invokeOnCancellation {
                if (completed.compareAndSet(false, true)) {
                    prompt.cancelAuthentication()
                }
            }

            try {
                prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
            } catch (_: KeyPermanentlyInvalidatedException) {
                finish(BiometricResult.KeyInvalidated)
            } catch (_: BiometricKeyInvalidatedException) {
                finish(BiometricResult.KeyInvalidated)
            } catch (e: Exception) {
                finish(
                    BiometricResult.Error(
                        e.message?.takeIf { it.isNotBlank() } ?: "Unable to start biometric prompt.",
                    ),
                )
            }
        }
    }
}
