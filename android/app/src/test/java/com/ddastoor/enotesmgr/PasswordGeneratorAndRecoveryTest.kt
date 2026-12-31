package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.pwgen.PasswordGenerator
import com.ddastoor.enotesmgr.core.pwgen.Wordlist
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.LocalDate
import kotlin.math.ln
import kotlin.math.roundToInt

class PasswordGeneratorAndRecoveryTest {

    private fun locateRepoFile(relativePath: String): File {
        val candidates = listOf(
            File("../$relativePath"),
            File("../../$relativePath"),
            File(relativePath),
        )
        return candidates.firstOrNull { it.exists() }
            ?: error("Could not locate $relativePath from ${File(".").absolutePath}")
    }

    @Test
    fun wordlistHas2048UniqueValidWordsAndExactWebParity() {
        val words = Wordlist.WORDS
        assertEquals(2048, words.size)
        assertEquals(2048, words.toSet().size)
        val validWordRe = Regex("^[a-z]{4,7}$")
        assertTrue(words.all { validWordRe.matches(it) })

        // Verify exact word-for-word match against canonical www/js/lib/wordlist.js
        val jsText = locateRepoFile("www/js/lib/wordlist.js").readText(Charsets.UTF_8)
        val webWords = Regex("\"([a-z ]+)\"")
            .findAll(jsText)
            .map { it.groupValues[1] }
            .joinToString("")
            .trim()
            .split(" ")
        assertEquals(webWords, words)
    }

    @Test
    fun randomPasswordGeneratorConstraintsEntropyAndAmbiguousExclusion() {
        for (len in listOf(8, 20, 64)) {
            assertEquals(len, PasswordGenerator.generateRandomPassword(length = len).value.length)
        }
        assertEquals(8, PasswordGenerator.generateRandomPassword(length = 3).value.length)
        assertEquals(64, PasswordGenerator.generateRandomPassword(length = 99).value.length)

        val upperRe = Regex("[A-Z]")
        val lowerRe = Regex("[a-z]")
        val digitRe = Regex("[0-9]")
        val symbolRe = Regex("[!@#\$%^&*()\\-_=+\\[\\]{}|;:,.<>?]")
        val ambigRe = Regex("[0Oo1lI|]")

        repeat(50) {
            val pw = PasswordGenerator.generateRandomPassword(length = 12).value
            assertTrue(upperRe.containsMatchIn(pw))
            assertTrue(lowerRe.containsMatchIn(pw))
            assertTrue(digitRe.containsMatchIn(pw))
            assertTrue(symbolRe.containsMatchIn(pw))
        }

        repeat(50) {
            val pw = PasswordGenerator.generateRandomPassword(
                length = 16,
                upper = true,
                lower = false,
                digits = true,
                symbols = false,
            ).value
            assertTrue(upperRe.containsMatchIn(pw))
            assertTrue(digitRe.containsMatchIn(pw))
            assertFalse(lowerRe.containsMatchIn(pw))
            assertFalse(symbolRe.containsMatchIn(pw))
        }

        repeat(50) {
            val pw = PasswordGenerator.generateRandomPassword(length = 64, excludeAmbiguous = true).value
            assertFalse("Ambiguous char found in $pw", ambigRe.containsMatchIn(pw))
        }

        var threwOnEmpty = false
        try {
            PasswordGenerator.generateRandomPassword(
                upper = false,
                lower = false,
                digits = false,
                symbols = false,
            )
        } catch (_: IllegalArgumentException) {
            threwOnEmpty = true
        }
        assertTrue(threwOnEmpty)

        // Exact entropy calculations (pool 88, excludeAmbiguous pool 81, digits-only pool 10)
        assertEquals((20 * ln(88.0) / ln(2.0)).roundToInt(), PasswordGenerator.generateRandomPassword(length = 20).entropyBits)
        assertEquals((20 * ln(81.0) / ln(2.0)).roundToInt(), PasswordGenerator.generateRandomPassword(length = 20, excludeAmbiguous = true).entropyBits)
        assertEquals(
            (12 * ln(10.0) / ln(2.0)).roundToInt(),
            PasswordGenerator.generateRandomPassword(length = 12, upper = false, lower = false, digits = true, symbols = false).entropyBits,
        )

        val distinct10 = (1..10).map { PasswordGenerator.generateRandomPassword().value }.toSet()
        assertEquals(10, distinct10.size)

        val r = PasswordGenerator.randomInt(100)
        assertTrue(r in 0 until 100)

        val buckets = listOf(
            0 to "Weak",
            44 to "Weak",
            45 to "Fair",
            59 to "Fair",
            60 to "Strong",
            79 to "Strong",
            80 to "Very Strong",
            128 to "Very Strong",
        )
        for ((bits, label) in buckets) {
            assertEquals("strengthLabel($bits)", label, PasswordGenerator.strengthLabel(bits))
        }
    }

    @Test
    fun passphraseGeneratorOptionsAndEntropy() {
        val wordSet = Wordlist.WORDS.toSet()
        for (n in 3..8) {
            val parts = PasswordGenerator.generatePassphrase(words = n, separator = "-").value.split("-")
            assertEquals(n, parts.size)
            assertTrue(parts.all { it in wordSet })
        }
        assertEquals(3, PasswordGenerator.generatePassphrase(words = 1).value.split("-").size)
        assertEquals(8, PasswordGenerator.generatePassphrase(words = 20).value.split("-").size)

        for (sep in listOf("-", " ", ".", "_")) {
            val parts = PasswordGenerator.generatePassphrase(words = 4, separator = sep).value.split(sep)
            assertEquals(4, parts.size)
            assertTrue(parts.all { it in wordSet })
        }

        val capParts = PasswordGenerator.generatePassphrase(words = 5, capitalize = true).value.split("-")
        assertTrue(capParts.all { Regex("^[A-Z][a-z]{3,6}$").matches(it) && it.lowercase() in wordSet })

        val expectedWithNumBits = (5 * ln(2048.0) / ln(2.0) + ln(50.0) / ln(2.0)).roundToInt()
        repeat(30) {
            val res = PasswordGenerator.generatePassphrase(words = 5, includeNumber = true)
            val parts = res.value.split("-")
            val withDigit = parts.filter { Regex("\\d$").containsMatchIn(it) }
            assertEquals(1, withDigit.size)
            assertTrue(parts.all { it.replace(Regex("\\d$"), "") in wordSet })
            assertEquals(expectedWithNumBits, res.entropyBits)
        }

        assertEquals(55, PasswordGenerator.generatePassphrase().entropyBits)
    }

    @Test
    fun masterPasswordRulesAnd16DigitRecoveryCodes() {
        assertEquals(
            "Master password must be at least 8 characters long.",
            PasswordRules.validateMasterPassword("abc1234"),
        )
        assertEquals(
            "Master password must contain at least 1 digit.",
            PasswordRules.validateMasterPassword("abcdefgh"),
        )
        assertEquals(
            "Master password can't be exactly 16 digits (that format is reserved for recovery codes).",
            PasswordRules.validateMasterPassword("0123456789012345"),
        )
        assertNull(PasswordRules.validateMasterPassword("abcdefg1"))
        assertNull(PasswordRules.validateMasterPassword("123456789012345")) // 15 digits allowed
        assertNull(PasswordRules.validateMasterPassword("12345678901234567")) // 17 digits allowed
        assertNull(PasswordRules.validateMasterPassword("123456789012345a")) // 16 chars with letter allowed

        assertTrue(PasswordRules.isRecoveryCodeFormat("0000111122223333"))
        assertFalse(PasswordRules.isRecoveryCodeFormat("000011112222333"))
        assertFalse(PasswordRules.isRecoveryCodeFormat("00001111222233334"))
        assertFalse(PasswordRules.isRecoveryCodeFormat("000011112222333a"))

        val codes = PasswordRules.generateRecoveryCodes()
        assertEquals(10, codes.size)
        assertEquals(10, codes.toSet().size)
        assertTrue(codes.all { PasswordRules.isRecoveryCodeFormat(it) })

        val fileName = PasswordRules.randomRecoveryFileName()
        assertTrue(Regex("^recovery-[0-9a-f-]{36}$").matches(fileName))

        val dlName = PasswordRules.recoveryCodesFilename("alice+test", LocalDate.of(2026, 4, 5))
        assertEquals("EnotesMgrRecoveryCodes__alice_test__2026-04-05.txt", dlName)
    }

    @Test
    fun noteTemplatesHaveAllFiveTemplatesAndStrictSafety() {
        assertEquals(5, NoteTemplates.ALL.size)
        assertEquals(listOf("login", "bank", "server", "identity", "recovery"), NoteTemplates.ALL.map { it.id })
        for (tpl in NoteTemplates.ALL) {
            assertNotNull(NoteTemplates.byId(tpl.id))
            assertTrue(tpl.name.isNotBlank())
            assertTrue(tpl.html.isNotBlank())
            assertFalse(Regex("<script\\b", RegexOption.IGNORE_CASE).containsMatchIn(tpl.html))
            assertFalse(Regex("\\bon[a-z]+\\s*=", RegexOption.IGNORE_CASE).containsMatchIn(tpl.html))
            assertFalse(Regex("javascript:", RegexOption.IGNORE_CASE).containsMatchIn(tpl.html))
        }
        assertTrue(NoteTemplates.byId("server")!!.html.contains("class=\"mono-inline\""))
        assertTrue(NoteTemplates.byId("recovery")!!.html.contains("class=\"checklist-row\""))
        assertTrue(NoteTemplates.byId("recovery")!!.html.contains("class=\"checklist-box\""))
    }
}
