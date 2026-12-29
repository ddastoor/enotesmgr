package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.totp.QrGenerator
import com.ddastoor.enotesmgr.core.totp.QrMatrix
import com.ddastoor.enotesmgr.core.totp.TotpEngine
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import kotlin.math.abs

class TotpAndQrTest {

    @Test
    fun base32Rfc4648VectorsAndBinaryRoundTrip() {
        val vectors = listOf(
            "" to "",
            "f" to "MY",
            "fo" to "MZXQ",
            "foo" to "MZXW6",
            "foob" to "MZXW6YQ",
            "fooba" to "MZXW6YTB",
            "foobar" to "MZXW6YTBOI",
            "12345678901234567890" to "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        for ((plain, expected) in vectors) {
            val raw = plain.toByteArray(StandardCharsets.UTF_8)
            val encoded = TotpEngine.base32Encode(raw)
            assertEquals("Base32 encode '$plain'", expected, encoded)
            if (plain.isNotEmpty()) {
                assertArrayEquals("Base32 decode '$encoded'", raw, TotpEngine.base32Decode(encoded))
            }
        }

        val rng = SecureRandom()
        for (len in 1..40) {
            val raw = ByteArray(len)
            rng.nextBytes(raw)
            val back = TotpEngine.base32Decode(TotpEngine.base32Encode(raw))
            assertArrayEquals("Round-trip length $len", raw, back)
        }

        val messy = "  gezd-gnbv gy3t\tqojq\ngezd-gnbv gy3t qojq==== "
        assertEquals(
            "12345678901234567890",
            String(TotpEngine.base32Decode(messy), StandardCharsets.UTF_8),
        )

        val invalid = listOf("", "   ", "---", "====", "GEZD0GNB", "GEZD1GNB", "GEZD8GNB", "GEZD9GNB", "GEZD!GNB", "GE=ZDGNB", "A")
        for (bad in invalid) {
            var threw = false
            try {
                TotpEngine.base32Decode(bad)
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Expected Base32 decode rejection for '$bad'", threw)
        }
    }

    @Test
    fun rfc6238AppendixBSha1Vectors() {
        val secretB32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"
        val vectors = listOf(
            Triple(59L, "94287082", "287082"),
            Triple(1111111109L, "07081804", "081804"),
            Triple(1111111111L, "14050471", "050471"),
            Triple(1234567890L, "89005924", "005924"),
            Triple(2000000000L, "69279037", "279037"),
            Triple(20000000000L, "65353130", "353130"),
        )
        for ((sec, expected8, expected6) in vectors) {
            val timeMs = sec * 1000L
            assertEquals("t=$sec (8-digit)", expected8, TotpEngine.computeTotp(secretB32, timeMs, period = 30, digits = 8))
            assertEquals("t=$sec (6-digit)", expected6, TotpEngine.computeTotp(secretB32, timeMs, period = 30, digits = 6))
        }
    }

    @Test
    fun secretGenerationDisplayFormattingOtpAuthUriAndConstantTimeEqual() {
        val secrets = HashSet<String>()
        val base32Re = Regex("^[A-Z2-7]{32}$")
        repeat(20) {
            val s = TotpEngine.generateTotpSecret()
            assertTrue("Secret format invalid: $s", base32Re.matches(s))
            assertEquals(20, TotpEngine.base32Decode(s).size)
            secrets.add(s)
        }
        assertEquals(20, secrets.size)
        assertTrue(Regex("^[A-Z2-7]{16}$").matches(TotpEngine.generateTotpSecret(10)))

        assertEquals("GEZD GNBV GY3T QOJQ", TotpEngine.formatSecretForDisplay("gezd-gnbv gy3t qojq"))
        assertEquals("JBSW Y3DP EHPK 3PXP", TotpEngine.formatSecretForDisplay("JBSWY3DPEHPK3PXP"))

        val uriStr = TotpEngine.buildOtpAuthUri(
            email = "alice+notes@example.com",
            secret = "gezd-gnbv gy3t qojq gezd gnbv gy3t qojq",
        )
        val parsed = URI(uriStr)
        assertEquals("otpauth", parsed.scheme)
        assertEquals("totp", parsed.host)
        assertEquals("/eNotesMgr:alice%2Bnotes%40example.com", parsed.rawPath)
        assertEquals(
            "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=eNotesMgr&algorithm=SHA1&digits=6&period=30",
            parsed.rawQuery,
        )

        assertTrue(TotpEngine.constantTimeEqual("123456", "123456"))
        assertFalse(TotpEngine.constantTimeEqual("123456", "123457"))
        assertFalse(TotpEngine.constantTimeEqual("123456", "12345"))
    }

    @Test
    fun verifyTotpClockSkewWindowAndMalformedCodeRejection() {
        val secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        val baseTimeMs = 1234567890L * 1000L
        val stepMs = 30_000L

        val cMinus2 = TotpEngine.computeTotp(secret, baseTimeMs - 2 * stepMs)
        val cMinus1 = TotpEngine.computeTotp(secret, baseTimeMs - stepMs)
        val cZero = TotpEngine.computeTotp(secret, baseTimeMs)
        val cPlus1 = TotpEngine.computeTotp(secret, baseTimeMs + stepMs)
        val cPlus2 = TotpEngine.computeTotp(secret, baseTimeMs + 2 * stepMs)

        assertTrue(TotpEngine.verifyTotp(secret, cMinus1, timeMs = baseTimeMs, window = 1))
        assertTrue(TotpEngine.verifyTotp(secret, cZero, timeMs = baseTimeMs, window = 1))
        assertTrue(TotpEngine.verifyTotp(secret, cPlus1, timeMs = baseTimeMs, window = 1))
        assertFalse(TotpEngine.verifyTotp(secret, cMinus2, timeMs = baseTimeMs, window = 1))
        assertFalse(TotpEngine.verifyTotp(secret, cPlus2, timeMs = baseTimeMs, window = 1))
        assertTrue(TotpEngine.verifyTotp(secret, " ${cZero.substring(0, 3)} ${cZero.substring(3)} ", timeMs = baseTimeMs))
        assertFalse(TotpEngine.verifyTotp(secret, cMinus1, timeMs = baseTimeMs, window = 0))
        assertTrue(TotpEngine.verifyTotp(secret, cZero, timeMs = baseTimeMs, window = 0))

        for (bad in listOf("", "   ", "12345", "1234567", "12345a", "abcdef", "12-3456")) {
            assertFalse("Should reject malformed '$bad'", TotpEngine.verifyTotp(secret, bad, timeMs = baseTimeMs))
        }
    }

    @Test
    fun qrGeneratorVersions1To10StructuralRsSyndromeAndDecodeVerification() {
        val sampleUri = TotpEngine.buildOtpAuthUri(
            email = "user.name@example.com",
            secret = TotpEngine.generateTotpSecret(),
        )
        val uriQr = QrGenerator.encodeQrMatrix(sampleUri)
        verifyAndDecodeQr(uriQr, sampleUri)

        val cases = listOf(
            Triple("short v1", "hi", 1),
            Triple("UTF-8 v1", "café ✓", 1),
            Triple("max v1 (14B)", "a".repeat(14), 1),
            Triple("v2 (20B)", "b".repeat(20), 2),
            Triple("v3 (40B)", "c".repeat(40), 3),
            Triple("v4 (60B)", "d".repeat(60), 4),
            Triple("v5 (80B)", "e".repeat(80), 5),
            Triple("v6 (100B)", "f".repeat(100), 6),
            Triple("v7 (120B)", "g".repeat(120), 7),
            Triple("v8 (150B)", "h".repeat(150), 8),
            Triple("v9 (180B)", "i".repeat(180), 9),
            Triple("v10 (213B max)", "j".repeat(213), 10),
        )
        for ((label, text, expectVer) in cases) {
            val qr = QrGenerator.encodeQrMatrix(text)
            assertEquals("$label version mismatch", expectVer, qr.version)
            verifyAndDecodeQr(qr, text)
        }

        // Oversized inputs (> 213 UTF-8 bytes) rejected
        for (oversized in listOf("x".repeat(214), "✓".repeat(72))) {
            var threw = false
            try {
                QrGenerator.encodeQrMatrix(oversized)
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Expected oversized QR input rejection", threw)
        }
    }

    // ---- Independent ISO/IEC 18004 QR Structural + GF(256) RS Syndrome Verifier ----

    private fun verifyAndDecodeQr(qr: QrMatrix, expectedText: String) {
        val verSpecs = arrayOf(
            intArrayOf(),
            intArrayOf(26, 16, 10, 1, 16, 0, 0),
            intArrayOf(44, 28, 16, 1, 28, 0, 0),
            intArrayOf(70, 44, 26, 1, 44, 0, 0),
            intArrayOf(100, 64, 18, 2, 32, 0, 0),
            intArrayOf(134, 86, 24, 2, 43, 0, 0),
            intArrayOf(172, 108, 16, 4, 27, 0, 0),
            intArrayOf(196, 124, 18, 4, 31, 0, 0),
            intArrayOf(242, 154, 22, 2, 38, 2, 39),
            intArrayOf(292, 182, 22, 3, 36, 2, 37),
            intArrayOf(346, 216, 26, 4, 43, 1, 44),
        )
        val align = arrayOf(
            intArrayOf(),
            intArrayOf(),
            intArrayOf(6, 18),
            intArrayOf(6, 22),
            intArrayOf(6, 26),
            intArrayOf(6, 30),
            intArrayOf(6, 34),
            intArrayOf(6, 22, 38),
            intArrayOf(6, 24, 42),
            intArrayOf(6, 26, 46),
            intArrayOf(6, 28, 50),
        )
        val exp = IntArray(512)
        val log = IntArray(256)
        var x = 1
        for (i in 0 until 255) {
            exp[i] = x
            log[x] = i
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) exp[i] = exp[i - 255]
        fun gfMul(a: Int, b: Int): Int = if (a == 0 || b == 0) 0 else exp[log[a] + log[b]]

        val version = qr.version
        val size = qr.size
        val m = qr.modules
        assertEquals(21 + (version - 1) * 4, size)
        assertEquals(size, m.size)
        assertTrue(m.all { it.size == size })

        fun checkFinder(topR: Int, leftC: Int) {
            for (r in 0 until 7) {
                for (c in 0 until 7) {
                    val dist = maxOf(abs(r - 3), abs(c - 3))
                    assertEquals(dist != 2, m[topR + r][leftC + c])
                }
            }
        }
        checkFinder(0, 0)
        checkFinder(0, size - 7)
        checkFinder(size - 7, 0)

        // Separators
        for (i in 0 until 8) {
            assertFalse(m[7][i] || m[i][7])
            assertFalse(m[7][size - 1 - i] || m[i][size - 8])
            assertFalse(m[size - 8][i] || m[size - 1 - i][7])
        }
        // Timing patterns
        for (i in 8..(size - 9)) {
            assertEquals(i % 2 == 0, m[6][i])
            assertEquals(i % 2 == 0, m[i][6])
        }
        // Fixed dark module
        assertTrue(m[size - 8][8])

        // Format info copies match, valid BCH, EC Level M == 0
        var c1 = 0
        for (i in 0..5) if (m[i][8]) c1 = c1 or (1 shl i)
        if (m[7][8]) c1 = c1 or (1 shl 6)
        if (m[8][8]) c1 = c1 or (1 shl 7)
        if (m[8][7]) c1 = c1 or (1 shl 8)
        for (i in 9 until 15) if (m[8][14 - i]) c1 = c1 or (1 shl i)

        var c2 = 0
        for (i in 0 until 8) if (m[8][size - 1 - i]) c2 = c2 or (1 shl i)
        for (i in 8 until 15) if (m[size - 15 + i][8]) c2 = c2 or (1 shl i)
        assertEquals("Format info copies disagree", c1, c2)

        val unmaskedFmt = c1 xor 0x5412
        var rem = unmaskedFmt
        for (i in 14 downTo 10) if (((rem ushr i) and 1) != 0) rem = rem xor (0x537 shl (i - 10))
        assertEquals("Format BCH remainder != 0", 0, rem)
        assertEquals("Expected EC Level M (0)", 0, (unmaskedFmt ushr 13) and 3)
        val mask = (unmaskedFmt ushr 10) and 7

        // Version info Golay check for v >= 7
        if (version >= 7) {
            var v1 = 0
            var v2 = 0
            for (i in 0 until 18) {
                val a = size - 11 + (i % 3)
                val b = i / 3
                if (m[b][a]) v1 = v1 or (1 shl i)
                if (m[a][b]) v2 = v2 or (1 shl i)
            }
            assertEquals(v1, v2)
            var vrem = v1
            for (i in 17 downTo 12) if (((vrem ushr i) and 1) != 0) vrem = vrem xor (0x1F25 shl (i - 12))
            assertEquals(0, vrem)
            assertEquals(version, v1 ushr 12)
        }

        // Build function mask & verify alignment patterns
        val isFunc = Array(size) { BooleanArray(size) }
        for (r in 0 until 8) {
            for (c in 0 until 8) {
                isFunc[r][c] = true
                isFunc[r][size - 1 - c] = true
                isFunc[size - 1 - r][c] = true
            }
        }
        for (i in 0 until size) {
            isFunc[6][i] = true
            isFunc[i][6] = true
        }
        for (i in 0 until 9) {
            isFunc[8][i] = true
            isFunc[i][8] = true
        }
        for (i in 0 until 8) {
            isFunc[8][size - 1 - i] = true
            isFunc[size - 1 - i][8] = true
        }
        if (version >= 7) {
            for (i in 0 until 6) {
                for (j in 0 until 3) {
                    isFunc[i][size - 11 + j] = true
                    isFunc[size - 11 + j][i] = true
                }
            }
        }
        val coords = align[version]
        val last = coords.size - 1
        for (i in coords.indices) {
            for (j in coords.indices) {
                if ((i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0)) continue
                val cr = coords[i]
                val cc = coords[j]
                for (dr in -2..2) {
                    for (dc in -2..2) {
                        val expectDark = maxOf(abs(dr), abs(dc)) != 1
                        assertEquals("Bad alignment at ($cr,$cc)", expectDark, m[cr + dr][cc + dc])
                        isFunc[cr + dr][cc + dc] = true
                    }
                }
            }
        }

        fun maskCond(r: Int, c: Int): Boolean = when (mask) {
            0 -> (r + c) % 2 == 0
            1 -> r % 2 == 0
            2 -> c % 3 == 0
            3 -> (r + c) % 3 == 0
            4 -> ((r / 2) + (c / 3)) % 2 == 0
            5 -> ((r * c) % 2) + ((r * c) % 3) == 0
            6 -> (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
            7 -> (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
            else -> false
        }

        // Extract and unmask data bitstream
        val spec = verSpecs[version]
        val totalCW = spec[0]
        val dataCW = spec[1]
        val ecPerBlock = spec[2]
        val g1B = spec[3]
        val g1D = spec[4]
        val g2B = spec[5]
        val g2D = spec[6]

        val rawBits = ArrayList<Int>(totalCW * 8)
        var upward = true
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (step in 0 until size) {
                val r = if (upward) size - 1 - step else step
                for (off in 0 until 2) {
                    val c = right - off
                    if (isFunc[r][c]) continue
                    val bit = if (m[r][c] != maskCond(r, c)) 1 else 0
                    rawBits.add(bit)
                }
            }
            upward = !upward
            right -= 2
        }

        val cw = IntArray(totalCW) { idx ->
            var b = 0
            for (k in 0 until 8) b = (b shl 1) or rawBits[idx * 8 + k]
            b
        }

        // De-interleave & verify ALL Reed-Solomon GF(256) syndromes == 0
        val numBlocks = g1B + g2B
        val dBlocks = Array(numBlocks) { b -> IntArray(if (b < g1B) g1D else g2D) }
        val eBlocks = Array(numBlocks) { IntArray(ecPerBlock) }
        var pos = 0
        val maxD = if (g2B > 0) g2D else g1D
        for (i in 0 until maxD) {
            for (b in 0 until numBlocks) {
                if (i < dBlocks[b].size) dBlocks[b][i] = cw[pos++]
            }
        }
        for (i in 0 until ecPerBlock) {
            for (b in 0 until numBlocks) eBlocks[b][i] = cw[pos++]
        }
        for (b in 0 until numBlocks) {
            val full = IntArray(dBlocks[b].size + ecPerBlock)
            dBlocks[b].copyInto(full, 0)
            eBlocks[b].copyInto(full, dBlocks[b].size)
            for (rootIdx in 0 until ecPerBlock) {
                val alpha = exp[rootIdx]
                var syndrome = 0
                for (coeff in full) {
                    syndrome = gfMul(syndrome, alpha) xor coeff
                }
                assertEquals("RS syndrome failed on block $b root $rootIdx", 0, syndrome)
            }
        }

        // Decode Byte-mode UTF-8 payload and verify exact equality
        val dataStream = IntArray(dataCW)
        var dOff = 0
        for (blk in dBlocks) {
            blk.copyInto(dataStream, dOff)
            dOff += blk.size
        }
        fun readBits(startBit: Int, count: Int): Int {
            var v = 0
            for (i in 0 until count) {
                val bi = startBit + i
                v = (v shl 1) or ((dataStream[bi ushr 3] ushr (7 - (bi and 7))) and 1)
            }
            return v
        }
        assertEquals(4, readBits(0, 4))
        val countBits = if (version <= 9) 8 else 16
        val byteLen = readBits(4, countBits)
        val outBytes = ByteArray(byteLen) { i ->
            readBits(4 + countBits + i * 8, 8).toByte()
        }
        assertEquals(expectedText, String(outBytes, StandardCharsets.UTF_8))
    }
}
