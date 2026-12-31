package com.ddastoor.enotesmgr.core.crypto

import com.goterl.lazysodium.LazySodium
import com.goterl.lazysodium.interfaces.PwHash
import com.sun.jna.NativeLong
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays
import java.util.Base64

/**
 * Symmetric vault encryption contract matching eNotesMgr's canonical web WASM format:
 * Argon2id (opslimit=2, memlimit=64 MiB) + XSalsa20-Poly1305 (`crypto_secretbox_easy`).
 */
interface VaultCrypto {
    fun encryptData(plaintext: String, password: CharArray): String
    fun encryptVerified(plaintext: String, password: CharArray): String
    fun decryptData(base64Cipher: String, password: CharArray): String
    fun sha256Hex(input: String): String
}

/**
 * Convenience overload that encodes a [String] password into a temporary [CharArray]
 * and wipes it immediately after encryption.
 */
fun VaultCrypto.encryptData(plaintext: String, password: String): String {
    val chars = password.toCharArray()
    return try {
        encryptData(plaintext, chars)
    } finally {
        chars.fill('\u0000')
    }
}

/**
 * Convenience overload that encodes a [String] password into a temporary [CharArray]
 * and wipes it immediately after verified encryption.
 */
fun VaultCrypto.encryptVerified(plaintext: String, password: String): String {
    val chars = password.toCharArray()
    return try {
        encryptVerified(plaintext, chars)
    } finally {
        chars.fill('\u0000')
    }
}

/**
 * Convenience overload that encodes a [String] password into a temporary [CharArray]
 * and wipes it immediately after decryption.
 */
fun VaultCrypto.decryptData(base64Cipher: String, password: String): String {
    val chars = password.toCharArray()
    return try {
        decryptData(base64Cipher, chars)
    } finally {
        chars.fill('\u0000')
    }
}

/**
 * Libsodium-backed [VaultCrypto] with 100% byte-for-byte wire compatibility against
 * `www/js/crypto/crypto.wasm`:
 * `Base64(salt[16] || nonce[24] || crypto_secretbox_easy(msg, nonce, argon2id(pw, salt)))`.
 */
class SodiumCryptoEngine private constructor(
    private val sodiumProvider: () -> LazySodium,
) : VaultCrypto {

    constructor(sodium: LazySodium) : this({ sodium })

    private val sodium: LazySodium by kotlin.lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        sodiumProvider()
    }

    companion object {
        val ARGON2ID_ALG: PwHash.Alg = PwHash.Alg.PWHASH_ALG_ARGON2ID13
        const val OPSLIMIT: Long = 2L
        const val MEMLIMIT: Long = 67_108_864L
        const val SALT_LEN: Int = 16
        const val KEY_LEN: Int = 32
        const val NONCE_LEN: Int = 24
        const val MAC_LEN: Int = 16
        const val HEADER_OVERHEAD: Int = SALT_LEN + NONCE_LEN + MAC_LEN

        private val HEX_CHARS = "0123456789abcdef".toCharArray()

        fun lazy(provider: () -> LazySodium): SodiumCryptoEngine = SodiumCryptoEngine(provider)
    }

    override fun encryptData(plaintext: String, password: CharArray): String {
        if (password.isEmpty()) {
            throw IllegalArgumentException("Missing password")
        }

        val pwBytes = charArrayToUtf8Bytes(password)
        val msgBytes = plaintext.toByteArray(StandardCharsets.UTF_8)
        val key = ByteArray(KEY_LEN)

        try {
            val salt = sodium.randomBytesBuf(SALT_LEN)
            val nonce = sodium.randomBytesBuf(NONCE_LEN)
            check(salt.size == SALT_LEN && nonce.size == NONCE_LEN) {
                "CSPRNG returned unexpected buffer length"
            }

            val kdfOk = sodium.cryptoPwHash(
                key,
                KEY_LEN,
                pwBytes,
                pwBytes.size,
                salt,
                OPSLIMIT,
                NativeLong(MEMLIMIT),
                ARGON2ID_ALG,
            )
            if (!kdfOk) {
                throw IllegalStateException("Key derivation failed")
            }

            val cipher = ByteArray(msgBytes.size + MAC_LEN)
            val encOk = sodium.cryptoSecretBoxEasy(
                cipher,
                msgBytes,
                msgBytes.size.toLong(),
                nonce,
                key,
            )
            if (!encOk) {
                throw IllegalStateException("Encryption failed")
            }

            val combined = ByteArray(SALT_LEN + NONCE_LEN + cipher.size)
            System.arraycopy(salt, 0, combined, 0, SALT_LEN)
            System.arraycopy(nonce, 0, combined, SALT_LEN, NONCE_LEN)
            System.arraycopy(cipher, 0, combined, SALT_LEN + NONCE_LEN, cipher.size)

            return Base64.getEncoder().encodeToString(combined)
        } finally {
            Arrays.fill(pwBytes, 0.toByte())
            Arrays.fill(key, 0.toByte())
            Arrays.fill(msgBytes, 0.toByte())
        }
    }

    override fun encryptVerified(plaintext: String, password: CharArray): String {
        val cipher = encryptData(plaintext, password)
        val roundTrip = try {
            decryptData(cipher, password)
        } catch (_: Exception) {
            throw IllegalStateException("ENCRYPT_VERIFY_FAILED")
        }
        if (roundTrip != plaintext) {
            throw IllegalStateException("ENCRYPT_VERIFY_FAILED")
        }
        return cipher
    }

    override fun decryptData(base64Cipher: String, password: CharArray): String {
        if (password.isEmpty()) {
            throw IllegalArgumentException("Missing password")
        }

        val combined = try {
            Base64.getDecoder().decode(base64Cipher.trim())
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Decryption failed", e)
        }

        if (combined.size < HEADER_OVERHEAD) {
            throw IllegalArgumentException("Decryption failed")
        }

        val salt = combined.copyOfRange(0, SALT_LEN)
        val nonce = combined.copyOfRange(SALT_LEN, SALT_LEN + NONCE_LEN)
        val cipher = combined.copyOfRange(SALT_LEN + NONCE_LEN, combined.size)
        val plain = ByteArray(cipher.size - MAC_LEN)

        val pwBytes = charArrayToUtf8Bytes(password)
        val key = ByteArray(KEY_LEN)

        try {
            val kdfOk = sodium.cryptoPwHash(
                key,
                KEY_LEN,
                pwBytes,
                pwBytes.size,
                salt,
                OPSLIMIT,
                NativeLong(MEMLIMIT),
                ARGON2ID_ALG,
            )
            if (!kdfOk) {
                throw IllegalStateException("Key derivation failed")
            }

            val openOk = sodium.cryptoSecretBoxOpenEasy(
                plain,
                cipher,
                cipher.size.toLong(),
                nonce,
                key,
            )
            if (!openOk) {
                throw IllegalArgumentException("Decryption failed")
            }

            return String(plain, StandardCharsets.UTF_8)
        } finally {
            Arrays.fill(pwBytes, 0.toByte())
            Arrays.fill(key, 0.toByte())
            Arrays.fill(plain, 0.toByte())
        }
    }

    override fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(StandardCharsets.UTF_8))
        val out = CharArray(digest.size * 2)
        for (i in digest.indices) {
            val v = digest[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }

    private fun charArrayToUtf8Bytes(chars: CharArray): ByteArray {
        val byteBuf = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars))
        val bytes = ByteArray(byteBuf.remaining())
        byteBuf.get(bytes)
        if (byteBuf.hasArray()) {
            Arrays.fill(byteBuf.array(), 0.toByte())
        }
        return bytes
    }
}
