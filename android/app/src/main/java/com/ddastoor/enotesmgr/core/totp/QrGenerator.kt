package com.ddastoor.enotesmgr.core.totp

import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.abs

/**
 * Immutable ISO/IEC 18004 QR Code matrix where `modules[row][col] == true` represents a dark module.
 */
data class QrMatrix(
    val version: Int,
    val size: Int,
    val modules: List<List<Boolean>>,
) {
    fun isDark(row: Int, col: Int): Boolean = modules[row][col]
}

/**
 * Standards-compliant ISO/IEC 18004 QR Code encoder (Byte mode UTF-8, EC Level M, Versions 1–10),
 * exact Kotlin port of `www/js/lib/qr.js` with zero external dependencies.
 */
object QrGenerator {
    private data class VersionSpec(
        val totalCodewords: Int,
        val dataCodewords: Int,
        val ecPerBlock: Int,
        val g1Blocks: Int,
        val g1Data: Int,
        val g2Blocks: Int,
        val g2Data: Int,
        val maxBytes: Int,
    )

    // EC Level M tables for Versions 1–10 (ISO/IEC 18004 Table 9).
    private val VERSION_SPECS: Array<VersionSpec?> = arrayOf(
        null, // 1-indexed
        VersionSpec(26, 16, 10, 1, 16, 0, 0, 14),    // Version 1  (21x21)
        VersionSpec(44, 28, 16, 1, 28, 0, 0, 26),    // Version 2  (25x25)
        VersionSpec(70, 44, 26, 1, 44, 0, 0, 42),    // Version 3  (29x29)
        VersionSpec(100, 64, 18, 2, 32, 0, 0, 62),   // Version 4  (33x33)
        VersionSpec(134, 86, 24, 2, 43, 0, 0, 84),   // Version 5  (37x37)
        VersionSpec(172, 108, 16, 4, 27, 0, 0, 106), // Version 6  (41x41)
        VersionSpec(196, 124, 18, 4, 31, 0, 0, 122), // Version 7  (45x45)
        VersionSpec(242, 154, 22, 2, 38, 2, 39, 152), // Version 8 (49x49)
        VersionSpec(292, 182, 22, 3, 36, 2, 37, 180), // Version 9 (53x53)
        VersionSpec(346, 216, 26, 4, 43, 1, 44, 213), // Version 10 (57x57)
    )

    // Alignment pattern center coordinates per version (ISO/IEC 18004 Annex E).
    private val ALIGNMENT_COORDS: Array<IntArray> = arrayOf(
        intArrayOf(),             // unused index 0
        intArrayOf(),             // v1
        intArrayOf(6, 18),        // v2
        intArrayOf(6, 22),        // v3
        intArrayOf(6, 26),        // v4
        intArrayOf(6, 30),        // v5
        intArrayOf(6, 34),        // v6
        intArrayOf(6, 22, 38),    // v7
        intArrayOf(6, 24, 42),    // v8
        intArrayOf(6, 26, 46),    // v9
        intArrayOf(6, 28, 50),    // v10
    )

    const val MAX_BYTE_CAPACITY: Int = 213
    private const val EC_LEVEL_M_FORMAT_BITS = 0b00

    // GF(256) exp/log lookup tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
    private val GF_EXP = IntArray(512)
    private val GF_LOG = IntArray(256)
    private val generatorCache = ConcurrentHashMap<Int, IntArray>()

    init {
        var x = 1
        for (i in 0 until 255) {
            GF_EXP[i] = x
            GF_LOG[x] = i
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) {
            GF_EXP[i] = GF_EXP[i - 255]
        }
    }

    /**
     * Encode UTF-8 [text] into a QR Code matrix (Byte mode, EC Level M, Versions 1–10).
     * Throws [IllegalArgumentException] if the UTF-8 byte length exceeds 213 bytes.
     */
    fun encodeQrMatrix(text: String): QrMatrix {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        val version = selectVersion(bytes.size)
        val spec = VERSION_SPECS[version]!!
        val size = 21 + (version - 1) * 4

        val dataCodewords = buildDataCodewords(bytes, version, spec.dataCodewords)
        val codewords = buildInterleavedCodewords(dataCodewords, spec)

        val baseModules = Array(size) { BooleanArray(size) }
        val isFunction = Array(size) { BooleanArray(size) }
        drawFunctionPatterns(baseModules, isFunction, size, version)
        placeDataCodewords(baseModules, isFunction, size, codewords)

        var bestModules: Array<BooleanArray>? = null
        var bestPenalty = Int.MAX_VALUE
        for (mask in 0 until 8) {
            val candidate = applyMask(baseModules, isFunction, size, mask)
            val penalty = computePenaltyScore(candidate, size)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                bestModules = candidate
            }
        }

        val finalMatrix = bestModules!!.map { row -> row.toList() }
        return QrMatrix(version = version, size = size, modules = finalMatrix)
    }

    private fun gfMul(a: Int, b: Int): Int {
        if (a == 0 || b == 0) return 0
        return GF_EXP[GF_LOG[a] + GF_LOG[b]]
    }

    private fun rsGeneratorPoly(degree: Int): IntArray {
        return generatorCache.computeIfAbsent(degree) { deg ->
            var poly = intArrayOf(1)
            for (i in 0 until deg) {
                val next = IntArray(poly.size + 1)
                val factor = GF_EXP[i]
                for (j in poly.indices) {
                    next[j] = next[j] xor poly[j]
                    next[j + 1] = next[j + 1] xor gfMul(poly[j], factor)
                }
                poly = next
            }
            poly
        }
    }

    private fun rsComputeRemainder(data: IntArray, ecCount: Int): IntArray {
        val gen = rsGeneratorPoly(ecCount)
        val rem = IntArray(ecCount)
        for (d in data) {
            val factor = d xor rem[0]
            for (j in 0 until ecCount - 1) {
                rem[j] = rem[j + 1]
            }
            rem[ecCount - 1] = 0
            if (factor != 0) {
                for (j in 0 until ecCount) {
                    rem[j] = rem[j] xor gfMul(gen[j + 1], factor)
                }
            }
        }
        return rem
    }

    private fun selectVersion(byteLength: Int): Int {
        for (v in 1..10) {
            if (byteLength <= VERSION_SPECS[v]!!.maxBytes) return v
        }
        throw IllegalArgumentException(
            "QR input length ($byteLength UTF-8 bytes) exceeds maximum Version 10-M capacity ($MAX_BYTE_CAPACITY bytes)"
        )
    }

    private fun buildDataCodewords(bytes: ByteArray, version: Int, dataCapacity: Int): IntArray {
        val bits = ArrayList<Int>(dataCapacity * 8)
        fun pushBits(value: Int, count: Int) {
            for (i in count - 1 downTo 0) {
                bits.add((value ushr i) and 1)
            }
        }

        // Byte mode indicator (0100) + character count indicator (8 bits for v1–9, 16 bits for v10).
        pushBits(0b0100, 4)
        pushBits(bytes.size, if (version <= 9) 8 else 16)
        for (b in bytes) {
            pushBits(b.toInt() and 0xFF, 8)
        }

        val totalDataBits = dataCapacity * 8
        val termLen = minOf(4, totalDataBits - bits.size)
        repeat(termLen) { bits.add(0) }
        while (bits.size % 8 != 0) bits.add(0)

        val codewords = IntArray(dataCapacity)
        var idx = 0
        var i = 0
        while (i < bits.size) {
            var byteVal = 0
            for (b in 0 until 8) {
                byteVal = (byteVal shl 1) or bits[i + b]
            }
            codewords[idx++] = byteVal
            i += 8
        }

        val padBytes = intArrayOf(0xEC, 0x11)
        var padIdx = 0
        while (idx < dataCapacity) {
            codewords[idx++] = padBytes[padIdx]
            padIdx = padIdx xor 1
        }
        return codewords
    }

    private fun buildInterleavedCodewords(dataCodewords: IntArray, spec: VersionSpec): IntArray {
        val dataBlocks = ArrayList<IntArray>(spec.g1Blocks + spec.g2Blocks)
        val ecBlocks = ArrayList<IntArray>(spec.g1Blocks + spec.g2Blocks)
        var offset = 0

        repeat(spec.g1Blocks) {
            val block = dataCodewords.copyOfRange(offset, offset + spec.g1Data)
            offset += spec.g1Data
            dataBlocks.add(block)
            ecBlocks.add(rsComputeRemainder(block, spec.ecPerBlock))
        }
        repeat(spec.g2Blocks) {
            val block = dataCodewords.copyOfRange(offset, offset + spec.g2Data)
            offset += spec.g2Data
            dataBlocks.add(block)
            ecBlocks.add(rsComputeRemainder(block, spec.ecPerBlock))
        }

        val out = IntArray(spec.totalCodewords)
        var pos = 0
        val maxDataLen = if (spec.g2Blocks > 0) spec.g2Data else spec.g1Data
        for (i in 0 until maxDataLen) {
            for (block in dataBlocks) {
                if (i < block.size) {
                    out[pos++] = block[i]
                }
            }
        }
        for (i in 0 until spec.ecPerBlock) {
            for (ec in ecBlocks) {
                out[pos++] = ec[i]
            }
        }
        return out
    }

    private fun setFunctionModule(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        r: Int,
        c: Int,
        dark: Boolean,
    ) {
        modules[r][c] = dark
        isFunction[r][c] = true
    }

    private fun drawFinderPattern(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        size: Int,
        centerR: Int,
        centerC: Int,
    ) {
        for (dr in -4..4) {
            val r = centerR + dr
            if (r < 0 || r >= size) continue
            for (dc in -4..4) {
                val c = centerC + dc
                if (c < 0 || c >= size) continue
                val dist = maxOf(abs(dr), abs(dc))
                val dark = dist != 2 && dist != 4
                setFunctionModule(modules, isFunction, r, c, dark)
            }
        }
    }

    private fun drawAlignmentPattern(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        centerR: Int,
        centerC: Int,
    ) {
        for (dr in -2..2) {
            for (dc in -2..2) {
                val dist = maxOf(abs(dr), abs(dc))
                setFunctionModule(modules, isFunction, centerR + dr, centerC + dc, dist != 1)
            }
        }
    }

    private fun computeFormatBits(maskPattern: Int): Int {
        val data = (EC_LEVEL_M_FORMAT_BITS shl 3) or maskPattern
        var rem = data shl 10
        for (i in 14 downTo 10) {
            if (((rem ushr i) and 1) != 0) {
                rem = rem xor (0x537 shl (i - 10))
            }
        }
        return ((data shl 10) or rem) xor 0x5412
    }

    private fun drawFormatInfo(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        size: Int,
        maskPattern: Int,
    ) {
        val bits = computeFormatBits(maskPattern)

        for (i in 0..5) {
            setFunctionModule(modules, isFunction, i, 8, ((bits ushr i) and 1) != 0)
        }
        setFunctionModule(modules, isFunction, 7, 8, ((bits ushr 6) and 1) != 0)
        setFunctionModule(modules, isFunction, 8, 8, ((bits ushr 7) and 1) != 0)
        setFunctionModule(modules, isFunction, 8, 7, ((bits ushr 8) and 1) != 0)
        for (i in 9 until 15) {
            setFunctionModule(modules, isFunction, 8, 14 - i, ((bits ushr i) and 1) != 0)
        }

        for (i in 0 until 8) {
            setFunctionModule(modules, isFunction, 8, size - 1 - i, ((bits ushr i) and 1) != 0)
        }
        for (i in 8 until 15) {
            setFunctionModule(modules, isFunction, size - 15 + i, 8, ((bits ushr i) and 1) != 0)
        }

        setFunctionModule(modules, isFunction, size - 8, 8, true)
    }

    private fun computeVersionBits(version: Int): Int {
        var rem = version shl 12
        for (i in 17 downTo 12) {
            if (((rem ushr i) and 1) != 0) {
                rem = rem xor (0x1F25 shl (i - 12))
            }
        }
        return (version shl 12) or rem
    }

    private fun drawVersionInfo(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        size: Int,
        version: Int,
    ) {
        if (version < 7) return
        val bits = computeVersionBits(version)
        for (i in 0 until 18) {
            val dark = ((bits ushr i) and 1) != 0
            val a = size - 11 + (i % 3)
            val b = i / 3
            setFunctionModule(modules, isFunction, b, a, dark)
            setFunctionModule(modules, isFunction, a, b, dark)
        }
    }

    private fun drawFunctionPatterns(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        size: Int,
        version: Int,
    ) {
        for (i in 0 until size) {
            setFunctionModule(modules, isFunction, 6, i, i % 2 == 0)
            setFunctionModule(modules, isFunction, i, 6, i % 2 == 0)
        }

        drawFinderPattern(modules, isFunction, size, 3, 3)
        drawFinderPattern(modules, isFunction, size, 3, size - 4)
        drawFinderPattern(modules, isFunction, size, size - 4, 3)

        val coords = ALIGNMENT_COORDS[version]
        val last = coords.size - 1
        for (i in coords.indices) {
            for (j in coords.indices) {
                val overlapsFinder = (i == 0 && j == 0) ||
                    (i == 0 && j == last) ||
                    (i == last && j == 0)
                if (overlapsFinder) continue
                drawAlignmentPattern(modules, isFunction, coords[i], coords[j])
            }
        }

        drawFormatInfo(modules, isFunction, size, 0)
        drawVersionInfo(modules, isFunction, size, version)
    }

    private fun placeDataCodewords(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        size: Int,
        codewords: IntArray,
    ) {
        val totalBits = codewords.size * 8
        var bitIdx = 0
        var upward = true

        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (step in 0 until size) {
                val r = if (upward) size - 1 - step else step
                for (offset in 0 until 2) {
                    val c = right - offset
                    if (isFunction[r][c]) continue
                    var dark = false
                    if (bitIdx < totalBits) {
                        dark = ((codewords[bitIdx ushr 3] ushr (7 - (bitIdx and 7))) and 1) != 0
                        bitIdx++
                    }
                    modules[r][c] = dark
                }
            }
            upward = !upward
            right -= 2
        }
    }

    private fun maskCondition(maskPattern: Int, r: Int, c: Int): Boolean = when (maskPattern) {
        0 -> (r + c) % 2 == 0
        1 -> r % 2 == 0
        2 -> c % 3 == 0
        3 -> (r + c) % 3 == 0
        4 -> ((r / 2) + (c / 3)) % 2 == 0
        5 -> ((r * c) % 2) + ((r * c) % 3) == 0
        6 -> (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        7 -> (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
        else -> throw IllegalArgumentException("Invalid QR mask pattern: $maskPattern")
    }

    private fun applyMask(
        baseModules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        size: Int,
        maskPattern: Int,
    ): Array<BooleanArray> {
        val masked = Array(size) { r -> baseModules[r].copyOf() }
        for (r in 0 until size) {
            for (c in 0 until size) {
                if (!isFunction[r][c] && maskCondition(maskPattern, r, c)) {
                    masked[r][c] = !masked[r][c]
                }
            }
        }
        drawFormatInfo(masked, isFunction, size, maskPattern)
        return masked
    }

    private fun computePenaltyScore(modules: Array<BooleanArray>, size: Int): Int {
        var penalty = 0

        // Rule N1: adjacent same-color modules in rows and columns.
        for (r in 0 until size) {
            var runColor = modules[r][0]
            var runLen = 1
            for (c in 1 until size) {
                if (modules[r][c] == runColor) {
                    runLen++
                } else {
                    if (runLen >= 5) penalty += runLen - 2
                    runColor = modules[r][c]
                    runLen = 1
                }
            }
            if (runLen >= 5) penalty += runLen - 2
        }
        for (c in 0 until size) {
            var runColor = modules[0][c]
            var runLen = 1
            for (r in 1 until size) {
                if (modules[r][c] == runColor) {
                    runLen++
                } else {
                    if (runLen >= 5) penalty += runLen - 2
                    runColor = modules[r][c]
                    runLen = 1
                }
            }
            if (runLen >= 5) penalty += runLen - 2
        }

        // Rule N2: 2x2 blocks of same color (+3 each).
        for (r in 0 until size - 1) {
            for (c in 0 until size - 1) {
                val v = modules[r][c]
                if (v == modules[r][c + 1] && v == modules[r + 1][c] && v == modules[r + 1][c + 1]) {
                    penalty += 3
                }
            }
        }

        // Rule N3: finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules (+40 each).
        fun isPatternA(get: (Int) -> Boolean, i: Int): Boolean =
            get(i) && !get(i + 1) && get(i + 2) && get(i + 3) && get(i + 4) && !get(i + 5) &&
                get(i + 6) && !get(i + 7) && !get(i + 8) && !get(i + 9) && !get(i + 10)

        fun isPatternB(get: (Int) -> Boolean, i: Int): Boolean =
            !get(i) && !get(i + 1) && !get(i + 2) && !get(i + 3) && get(i + 4) && !get(i + 5) &&
                get(i + 6) && get(i + 7) && get(i + 8) && !get(i + 9) && get(i + 10)

        for (r in 0 until size) {
            val row = modules[r]
            val rowGet: (Int) -> Boolean = { idx -> row[idx] }
            for (c in 0..(size - 11)) {
                if (isPatternA(rowGet, c)) penalty += 40
                if (isPatternB(rowGet, c)) penalty += 40
            }
        }
        for (c in 0 until size) {
            val colGet: (Int) -> Boolean = { idx -> modules[idx][c] }
            for (r in 0..(size - 11)) {
                if (isPatternA(colGet, r)) penalty += 40
                if (isPatternB(colGet, r)) penalty += 40
            }
        }

        // Rule N4: balance of dark vs light modules.
        var darkCount = 0
        for (r in 0 until size) {
            for (c in 0 until size) {
                if (modules[r][c]) darkCount++
            }
        }
        val totalModules = size * size
        val k = abs(darkCount * 20 - totalModules * 10) / totalModules
        penalty += k * 10

        return penalty
    }
}
