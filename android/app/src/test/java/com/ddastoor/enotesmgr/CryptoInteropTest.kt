package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptData
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.util.Base64

class CryptoInteropTest {

    companion object {
        private lateinit var crypto: SodiumCryptoEngine

        @JvmStatic
        @BeforeClass
        fun setUpClass() {
            crypto = SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }

        private fun locateRepoFile(relativePath: String): File {
            val candidates = listOf(
                File("../$relativePath"),
                File("../../$relativePath"),
                File(relativePath),
            )
            return candidates.firstOrNull { it.exists() }
                ?: error("Could not locate fixture $relativePath from ${File(".").absolutePath}")
        }
    }

    @Test
    fun decryptsCanonicalOriginalWebAppFixture() {
        val fixtureFile = locateRepoFile("tests/fixtures/ciphertext-from-original-app.txt")
        val cipher = fixtureFile.readText(Charsets.UTF_8).trim()
        val expected = "BANK-PIN-918273645-" + "x".repeat(200)

        val actual = crypto.decryptData(cipher, "MyMasterPassw0rd!!".toCharArray())
        assertEquals(expected, actual)
    }

    @Test
    fun roundTripsEmptyAsciiUnicodeAndLargePlaintexts() {
        val cases = listOf(
            "",
            "hello",
            "héllo ✓ café 日本語 🔐",
            "x".repeat(100_000),
        )
        for (plain in cases) {
            val cipher = crypto.encryptData(plain, "pw-12345".toCharArray())
            val decrypted = crypto.decryptData(cipher, "pw-12345".toCharArray())
            assertEquals("Round-trip mismatch for length=${plain.length}", plain, decrypted)
        }
    }

    @Test
    fun producesUniqueCiphertextsForSamePlaintextAndPassword() {
        val c1 = crypto.encryptData("same plaintext", "pw")
        val c2 = crypto.encryptData("same plaintext", "pw")
        assertNotEquals(c1, c2)
        assertEquals("same plaintext", crypto.decryptData(c1, "pw"))
        assertEquals("same plaintext", crypto.decryptData(c2, "pw"))
    }

    @Test
    fun enforcesExact56ByteWireFormatOverhead() {
        val cases = listOf(
            "" to 56,
            "abc" to 59,
            "héllo" to 62, // 6 UTF-8 bytes + 56 overhead
        )
        for ((plain, expectedLen) in cases) {
            val b64 = crypto.encryptData(plain, "pw")
            val raw = Base64.getDecoder().decode(b64)
            assertEquals("Wire length mismatch for '$plain'", expectedLen, raw.size)
        }
    }

    @Test
    fun encryptVerifiedSucceedsAndRoundTrips() {
        val cipher = crypto.encryptVerified("verified payload ✓", "MasterPass1!".toCharArray())
        assertEquals("verified payload ✓", crypto.decryptData(cipher, "MasterPass1!".toCharArray()))
    }

    @Test
    fun rejectsWrongPasswordTamperedTruncatedAndMalformedCiphertext() {
        val valid = crypto.encryptData("top secret", "correct-pw")

        // Wrong password
        assertThrowsIllegalArgument {
            crypto.decryptData(valid, "wrong-pw".toCharArray())
        }

        // Tampered last byte
        val raw = Base64.getDecoder().decode(valid)
        raw[raw.lastIndex] = (raw[raw.lastIndex].toInt() xor 1).toByte()
        val tampered = Base64.getEncoder().encodeToString(raw)
        assertThrowsIllegalArgument {
            crypto.decryptData(tampered, "correct-pw".toCharArray())
        }

        // Truncated (< 56 bytes)
        val shortB64 = Base64.getEncoder().encodeToString(ByteArray(55))
        assertThrowsIllegalArgument {
            crypto.decryptData(shortB64, "correct-pw".toCharArray())
        }

        // Malformed Base64
        assertThrowsIllegalArgument {
            crypto.decryptData("!!!not-base64!!!", "correct-pw".toCharArray())
        }
    }

    @Test
    fun rejectsEmptyPasswordOnEncryptAndDecrypt() {
        val valid = crypto.encryptData("x", "pw")

        val encErr = assertThrowsIllegalArgument {
            crypto.encryptData("x", CharArray(0))
        }
        assertEquals("Missing password", encErr.message)

        val decErr = assertThrowsIllegalArgument {
            crypto.decryptData(valid, CharArray(0))
        }
        assertEquals("Missing password", decErr.message)
    }

    @Test
    fun sha256HexMatchesStandardVectors() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            crypto.sha256Hex(""),
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            crypto.sha256Hex("abc"),
        )
    }

    @Test
    fun sensitiveNoteEnvelopeAndTwoLayerEncryptionParity() {
        val prefix = SensitiveNote.SENSITIVE_PREFIX
        assertEquals("<<eNotesMgr-sensitive-note-v1>>", prefix)
        assertTrue(SensitiveNote.isSensitiveContent(prefix + "QUJD"))

        val nonSensitive = listOf(
            "",
            "<div>hi</div>",
            "data:image/png;base64,AAA",
            "[metadata begin]\nx=y\n[metadata end]\nhi",
            "&lt;&lt;eNotesMgr-sensitive-note-v1&gt;&gt;QUJD",
            " ${prefix}QUJD",
            null,
        )
        for (item in nonSensitive) {
            assertFalse("Should not be sensitive: $item", SensitiveNote.isSensitiveContent(item))
        }

        assertEquals("QUJD+/9=", SensitiveNote.unwrapSensitive(SensitiveNote.wrapSensitive("QUJD+/9=")))
        assertNull(SensitiveNote.unwrapSensitiveOrNull(prefix + "not base64!"))
        assertNull(SensitiveNote.unwrapSensitiveOrNull("QUJD"))
        assertThrowsIllegalArgument { SensitiveNote.unwrapSensitive("QUJD") }

        val legacyHtml = "<!DOCTYPE html><html><body><div class=\"editor\">${prefix}QUJDRA==</div></body></html>"
        assertEquals("QUJDRA==", SensitiveNote.findSensitivePayload(prefix + "QUJDRA=="))
        assertEquals("QUJDRA==", SensitiveNote.findSensitivePayload(legacyHtml))
        assertNull(SensitiveNote.findSensitivePayload("<div>hello</div>"))
        assertNull(SensitiveNote.findSensitivePayload(null))

        assertEquals("bank", SensitiveNote.sensitiveBaseName("bank.sensitive"))
        assertEquals("photo.png", SensitiveNote.sensitiveBaseName("photo.png.sensitive"))
        assertEquals("BANK", SensitiveNote.sensitiveBaseName("BANK.SENSITIVE"))
        assertEquals("bank", SensitiveNote.sensitiveBaseName("bank.html"))
        assertEquals("note", SensitiveNote.sensitiveBaseName(".sensitive"))
        assertEquals("note", SensitiveNote.sensitiveBaseName(""))

        assertEquals("The password must be at least 8 characters long.", SensitiveNote.validateNotePassword("1234567"))
        assertNull(SensitiveNote.validateNotePassword("12345678"))

        // Full two-layer encryption parity: note password inside, file password outside
        val content = "<div>PIN 4242 ✓ café</div>"
        val innerCipher = crypto.encryptVerified(content, "NotePass1")
        val envelope = SensitiveNote.wrapSensitive(innerCipher)
        val stored = crypto.encryptData(envelope, "file-pw-9")

        val afterFile = crypto.decryptData(stored, "file-pw-9")
        assertTrue(SensitiveNote.isSensitiveContent(afterFile))
        assertFalse(afterFile.contains("PIN"))

        val revealed = crypto.decryptData(SensitiveNote.unwrapSensitive(afterFile), "NotePass1")
        assertEquals(content, revealed)

        assertThrowsIllegalArgument {
            crypto.decryptData(SensitiveNote.unwrapSensitive(afterFile), "file-pw-9".toCharArray())
        }
        assertThrowsIllegalArgument {
            crypto.decryptData(stored, "NotePass1".toCharArray())
        }
    }

    private fun assertThrowsIllegalArgument(block: () -> Unit): IllegalArgumentException {
        try {
            block()
        } catch (e: IllegalArgumentException) {
            return e
        }
        throw AssertionError("Expected IllegalArgumentException")
    }
}
