package com.ddastoor.enotesmgr.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps and unwraps sensitive local blobs (such as cached vaults or metadata)
 * with a device-local hardware-backed key.
 */
interface BlobProtector {
    fun wrap(plaintext: String): String
    fun unwrap(wrapped: String): String
    fun destroyAllKeys()
    fun hardwareBackingDescription(): String
}

/**
 * Thrown when the biometric-bound Android Keystore key has been permanently invalidated
 * (for example after a new fingerprint/face enrollment or lock-screen removal) or is missing.
 */
class BiometricKeyInvalidatedException(
    message: String = "Biometric key was permanently invalidated due to enrollment or lock-screen changes.",
    cause: Throwable? = null,
) : GeneralSecurityException(message, cause)

/**
 * Android Keystore hardware-backed key manager providing:
 * 1. A non-biometric device wrapping key (`enotesmgr_device_wrap_v1`) for local blob protection.
 * 2. A per-use Class-3 biometric-bound key (`enotesmgr_biometric_v1`) invalidated on new biometric enrollment.
 */
class AndroidKeystoreManager : BlobProtector {

    private val keyLock = Any()

    @Volatile
    private var deviceKeyStrongBoxCreated: Boolean = false

    override fun wrap(plaintext: String): String {
        val key = ensureDeviceWrapKey()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)

        val plaintextBytes = plaintext.toByteArray(Charsets.UTF_8)
        return try {
            val ciphertext = cipher.doFinal(plaintextBytes)
            val iv = cipher.iv
                ?: throw IllegalStateException("Android Keystore cipher did not generate an IV.")
            encodeWrappedBlob(iv, ciphertext)
        } finally {
            plaintextBytes.fill(0)
        }
    }

    override fun unwrap(wrapped: String): String {
        val (iv, ciphertext) = decodeWrappedBlob(wrapped) ?: return wrapped
        val key = getExistingKey(DEVICE_WRAP_ALIAS)
            ?: throw IllegalStateException("Device wrapping key is not present in Android Keystore.")

        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))

        val plaintextBytes = cipher.doFinal(ciphertext)
        return try {
            String(plaintextBytes, Charsets.UTF_8)
        } finally {
            plaintextBytes.fill(0)
        }
    }

    override fun destroyAllKeys() {
        synchronized(keyLock) {
            deviceKeyStrongBoxCreated = false
            val keyStore = loadKeyStore()
            var firstError: Throwable? = null
            for (alias in listOf(DEVICE_WRAP_ALIAS, BIOMETRIC_ALIAS)) {
                try {
                    if (keyStore.containsAlias(alias)) {
                        keyStore.deleteEntry(alias)
                    }
                } catch (t: Throwable) {
                    if (firstError == null) firstError = t
                }
            }
            if (firstError != null) {
                throw firstError
            }
        }
    }

    override fun hardwareBackingDescription(): String {
        return try {
            val key = ensureDeviceWrapKey()
            val factory = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE_PROVIDER)
            val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            describeSecurityLevel(keyInfo)
        } catch (_: Throwable) {
            "Software Keystore"
        }
    }

    /**
     * Ensures the Class-3 biometric-bound AES-256-GCM key exists in Android Keystore.
     */
    fun ensureBiometricKey(): SecretKey = synchronized(keyLock) {
        getExistingKey(BIOMETRIC_ALIAS)?.let { return it }
        val (key, _) = generateAesGcmKey(
            alias = BIOMETRIC_ALIAS,
            requireBiometric = true,
        )
        key
    }

    /**
     * Returns true if the biometric-bound key alias exists in Android Keystore.
     */
    fun hasBiometricKey(): Boolean = synchronized(keyLock) {
        loadKeyStore().containsAlias(BIOMETRIC_ALIAS)
    }

    /**
     * Deletes the biometric-bound key from Android Keystore if present.
     */
    fun deleteBiometricKey() {
        synchronized(keyLock) {
            val keyStore = loadKeyStore()
            if (keyStore.containsAlias(BIOMETRIC_ALIAS)) {
                keyStore.deleteEntry(BIOMETRIC_ALIAS)
            }
        }
    }

    /**
     * Prepares an AES-256-GCM ENCRYPT [Cipher] backed by the biometric key for use with
     * `BiometricPrompt.CryptoObject`. If an existing biometric key was permanently invalidated,
     * recreates a fresh key so re-enrollment succeeds cleanly.
     */
    fun prepareBiometricEncryptCipher(): Cipher {
        val key = ensureBiometricKey()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        return try {
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher
        } catch (_: KeyPermanentlyInvalidatedException) {
            deleteBiometricKey()
            val freshKey = ensureBiometricKey()
            try {
                cipher.init(Cipher.ENCRYPT_MODE, freshKey)
                cipher
            } catch (retryEx: KeyPermanentlyInvalidatedException) {
                throw BiometricKeyInvalidatedException(cause = retryEx)
            }
        }
    }

    /**
     * Prepares an AES-256-GCM DECRYPT [Cipher] backed by the biometric key for use with
     * `BiometricPrompt.CryptoObject`.
     *
     * @throws BiometricKeyInvalidatedException if the key is missing or permanently invalidated.
     */
    fun prepareBiometricDecryptCipher(iv: ByteArray): Cipher {
        require(iv.size == GCM_IV_BYTES) {
            "Expected $GCM_IV_BYTES-byte GCM IV, got ${iv.size}."
        }
        val key = getExistingKey(BIOMETRIC_ALIAS)
            ?: throw BiometricKeyInvalidatedException("Biometric key is not present in Android Keystore.")

        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        return try {
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw BiometricKeyInvalidatedException(cause = e)
        }
    }

    /**
     * Encrypts [plaintext] using an authenticated [Cipher] returned by `BiometricPrompt`
     * and returns `iv to ciphertext`.
     */
    fun encryptWithCipher(cipher: Cipher, plaintext: ByteArray): Pair<ByteArray, ByteArray> {
        val ciphertext = cipher.doFinal(plaintext)
        val iv = cipher.iv?.copyOf()
            ?: throw IllegalStateException("Cipher did not provide an IV.")
        require(iv.size == GCM_IV_BYTES) {
            "Expected $GCM_IV_BYTES-byte GCM IV, got ${iv.size}."
        }
        return iv to ciphertext
    }

    /**
     * Decrypts [ciphertext] using an authenticated [Cipher] returned by `BiometricPrompt`.
     */
    fun decryptWithCipher(cipher: Cipher, ciphertext: ByteArray): ByteArray {
        return cipher.doFinal(ciphertext)
    }

    private fun ensureDeviceWrapKey(): SecretKey = synchronized(keyLock) {
        getExistingKey(DEVICE_WRAP_ALIAS)?.let { return it }
        val (key, isStrongBox) = generateAesGcmKey(
            alias = DEVICE_WRAP_ALIAS,
            requireBiometric = false,
        )
        deviceKeyStrongBoxCreated = isStrongBox
        key
    }

    private fun getExistingKey(alias: String): SecretKey? {
        val keyStore = loadKeyStore()
        if (!keyStore.containsAlias(alias)) return null
        return keyStore.getKey(alias, null) as? SecretKey
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }

    private fun generateAesGcmKey(
        alias: String,
        requireBiometric: Boolean,
    ): Pair<SecretKey, Boolean> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val strongBoxKey = tryGenerateStrongBoxKey(alias, requireBiometric)
            if (strongBoxKey != null) {
                return strongBoxKey to true
            }
        }
        val teeKey = generateKeyInternal(
            alias = alias,
            requireBiometric = requireBiometric,
            useStrongBox = false,
        )
        return teeKey to false
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun tryGenerateStrongBoxKey(
        alias: String,
        requireBiometric: Boolean,
    ): SecretKey? = try {
        generateKeyInternal(
            alias = alias,
            requireBiometric = requireBiometric,
            useStrongBox = true,
        )
    } catch (_: StrongBoxUnavailableException) {
        null
    } catch (e: ProviderException) {
        if (e.cause is StrongBoxUnavailableException ||
            e.message?.contains("StrongBox", ignoreCase = true) == true
        ) {
            null
        } else {
            throw e
        }
    }

    private fun generateKeyInternal(
        alias: String,
        requireBiometric: Boolean,
        useStrongBox: Boolean,
    ): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(AES_KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)

        if (requireBiometric) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG,
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun describeSecurityLevel(keyInfo: KeyInfo): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (keyInfo.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox Hardware"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
                -> "Hardware TEE"
                else -> "Software Keystore"
            }
        }
        @Suppress("DEPRECATION")
        return when {
            !keyInfo.isInsideSecureHardware -> "Software Keystore"
            deviceKeyStrongBoxCreated -> "StrongBox Hardware"
            else -> "Hardware TEE"
        }
    }

    companion object {
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val DEVICE_WRAP_ALIAS = "enotesmgr_device_wrap_v1"
        const val BIOMETRIC_ALIAS = "enotesmgr_biometric_v1"
        const val WRAPPED_PREFIX = "aksv1:"

        private const val AES_GCM_TRANSFORMATION =
            "${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/${KeyProperties.ENCRYPTION_PADDING_NONE}"
        private const val AES_KEY_SIZE_BITS = 256
        private const val GCM_TAG_BITS = 128
        private const val GCM_TAG_BYTES = GCM_TAG_BITS / 8
        private const val GCM_IV_BYTES = 12

        internal fun encodeWrappedBlob(iv: ByteArray, ciphertext: ByteArray): String {
            require(iv.size == GCM_IV_BYTES) {
                "Expected $GCM_IV_BYTES-byte GCM IV, got ${iv.size}."
            }
            require(ciphertext.size >= GCM_TAG_BYTES) {
                "Ciphertext must contain at least a $GCM_TAG_BYTES-byte GCM tag."
            }
            val encoder = Base64.getEncoder()
            return "$WRAPPED_PREFIX${encoder.encodeToString(iv)}:${encoder.encodeToString(ciphertext)}"
        }

        internal fun decodeWrappedBlob(wrapped: String): Pair<ByteArray, ByteArray>? {
            if (!wrapped.startsWith(WRAPPED_PREFIX)) return null
            val payload = wrapped.removePrefix(WRAPPED_PREFIX)
            val parts = payload.split(':')
            if (parts.size != 2 || parts[0].isEmpty() || parts[1].isEmpty()) {
                throw IllegalArgumentException("Malformed wrapped keystore blob.")
            }
            val decoder = Base64.getDecoder()
            val iv = decoder.decode(parts[0])
            if (iv.size != GCM_IV_BYTES) {
                throw IllegalArgumentException("Expected $GCM_IV_BYTES-byte GCM IV, got ${iv.size}.")
            }
            val ciphertext = decoder.decode(parts[1])
            if (ciphertext.size < GCM_TAG_BYTES) {
                throw IllegalArgumentException("Wrapped keystore ciphertext is truncated.")
            }
            return iv to ciphertext
        }
    }
}
