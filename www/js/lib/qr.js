// Standards-compliant ISO/IEC 18004 QR Code encoder (Byte mode, EC Level M,
// Versions 1-10) with CSP-safe inline SVG rendering. Pure ESM, zero dependencies.

// EC Level M tables for Versions 1-10 (ISO/IEC 18004 Table 9):
// [totalCodewords, dataCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, maxBytes]
const VERSION_SPECS = [
    null, // 1-indexed
    [26, 16, 10, 1, 16, 0, 0, 14],    // Version 1  (21x21)
    [44, 28, 16, 1, 28, 0, 0, 26],    // Version 2  (25x25)
    [70, 44, 26, 1, 44, 0, 0, 42],    // Version 3  (29x29)
    [100, 64, 18, 2, 32, 0, 0, 62],   // Version 4  (33x33)
    [134, 86, 24, 2, 43, 0, 0, 84],   // Version 5  (37x37)
    [172, 108, 16, 4, 27, 0, 0, 106], // Version 6  (41x41)
    [196, 124, 18, 4, 31, 0, 0, 122], // Version 7  (45x45)
    [242, 154, 22, 2, 38, 2, 39, 152], // Version 8  (49x49)
    [292, 182, 22, 3, 36, 2, 37, 180], // Version 9  (53x53)
    [346, 216, 26, 4, 43, 1, 44, 213], // Version 10 (57x57)
];

// Alignment pattern center coordinates per version (ISO/IEC 18004 Annex E).
const ALIGNMENT_COORDS = [
    null,
    [],             // v1
    [6, 18],        // v2
    [6, 22],        // v3
    [6, 26],        // v4
    [6, 30],        // v5
    [6, 34],        // v6
    [6, 22, 38],    // v7
    [6, 24, 42],    // v8
    [6, 26, 46],    // v9
    [6, 28, 50],    // v10
];

export const MAX_QR_UTF8_BYTES = VERSION_SPECS[10][7]; // 213 bytes
const MAX_BYTE_CAPACITY = MAX_QR_UTF8_BYTES;
const EC_LEVEL_M_FORMAT_BITS = 0b00; // ISO/IEC 18004 Table 12: L=01, M=00, Q=11, H=10

// GF(256) exp/log lookup tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
    let x = 1;
    for (let i = 0; i < 255; i++) {
        GF_EXP[i] = x;
        GF_LOG[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) {
        GF_EXP[i] = GF_EXP[i - 255];
    }
}

function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

const generatorCache = new Map();

function rsGeneratorPoly(degree) {
    const cached = generatorCache.get(degree);
    if (cached) return cached;
    let poly = new Uint8Array([1]);
    for (let i = 0; i < degree; i++) {
        const next = new Uint8Array(poly.length + 1);
        const factor = GF_EXP[i];
        for (let j = 0; j < poly.length; j++) {
            next[j] ^= poly[j];
            next[j + 1] ^= gfMul(poly[j], factor);
        }
        poly = next;
    }
    generatorCache.set(degree, poly);
    return poly;
}

function rsComputeRemainder(data, ecCount) {
    const gen = rsGeneratorPoly(ecCount);
    const rem = new Uint8Array(ecCount);
    for (let i = 0; i < data.length; i++) {
        const factor = data[i] ^ rem[0];
        for (let j = 0; j < ecCount - 1; j++) {
            rem[j] = rem[j + 1];
        }
        rem[ecCount - 1] = 0;
        if (factor !== 0) {
            for (let j = 0; j < ecCount; j++) {
                rem[j] ^= gfMul(gen[j + 1], factor);
            }
        }
    }
    return rem;
}

function selectVersion(byteLength) {
    for (let v = 1; v <= 10; v++) {
        if (byteLength <= VERSION_SPECS[v][7]) return v;
    }
    throw new RangeError(
        `QR input length (${byteLength} UTF-8 bytes) exceeds maximum Version 10-M capacity (${MAX_BYTE_CAPACITY} bytes)`
    );
}

function buildDataCodewords(bytes, version, dataCapacity) {
    const bits = [];
    const pushBits = (val, count) => {
        for (let i = count - 1; i >= 0; i--) {
            bits.push((val >>> i) & 1);
        }
    };

    // Byte mode indicator (0100) + character count indicator (8 bits for v1-9, 16 bits for v10).
    pushBits(0b0100, 4);
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    for (let i = 0; i < bytes.length; i++) {
        pushBits(bytes[i], 8);
    }

    const totalDataBits = dataCapacity * 8;
    // Terminator: up to 4 zero bits.
    const termLen = Math.min(4, totalDataBits - bits.length);
    for (let i = 0; i < termLen; i++) bits.push(0);
    // Pad to next 8-bit boundary.
    while (bits.length % 8 !== 0) bits.push(0);

    const codewords = new Uint8Array(dataCapacity);
    let idx = 0;
    for (let i = 0; i < bits.length; i += 8) {
        let byte = 0;
        for (let b = 0; b < 8; b++) {
            byte = (byte << 1) | bits[i + b];
        }
        codewords[idx++] = byte;
    }

    // Pad remaining capacity with alternating 0xEC and 0x11 codewords.
    const padBytes = [0xec, 0x11];
    let padIdx = 0;
    while (idx < dataCapacity) {
        codewords[idx++] = padBytes[padIdx];
        padIdx ^= 1;
    }
    return codewords;
}

function buildInterleavedCodewords(dataCodewords, spec) {
    const [totalCodewords, , ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = spec;
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;

    for (let i = 0; i < g1Blocks; i++) {
        const block = dataCodewords.subarray(offset, offset + g1Data);
        offset += g1Data;
        dataBlocks.push(block);
        ecBlocks.push(rsComputeRemainder(block, ecPerBlock));
    }
    for (let i = 0; i < g2Blocks; i++) {
        const block = dataCodewords.subarray(offset, offset + g2Data);
        offset += g2Data;
        dataBlocks.push(block);
        ecBlocks.push(rsComputeRemainder(block, ecPerBlock));
    }

    const out = new Uint8Array(totalCodewords);
    let pos = 0;
    const maxDataLen = g2Blocks > 0 ? g2Data : g1Data;
    for (let i = 0; i < maxDataLen; i++) {
        for (let b = 0; b < dataBlocks.length; b++) {
            if (i < dataBlocks[b].length) {
                out[pos++] = dataBlocks[b][i];
            }
        }
    }
    for (let i = 0; i < ecPerBlock; i++) {
        for (let b = 0; b < ecBlocks.length; b++) {
            out[pos++] = ecBlocks[b][i];
        }
    }
    return out;
}

function createBoolMatrix(size) {
    return Array.from({ length: size }, () => new Array(size).fill(false));
}

function setFunctionModule(modules, isFunction, r, c, dark) {
    modules[r][c] = dark;
    isFunction[r][c] = true;
}

function drawFinderPattern(modules, isFunction, size, centerR, centerC) {
    for (let dr = -4; dr <= 4; dr++) {
        const r = centerR + dr;
        if (r < 0 || r >= size) continue;
        for (let dc = -4; dc <= 4; dc++) {
            const c = centerC + dc;
            if (c < 0 || c >= size) continue;
            const dist = Math.max(Math.abs(dr), Math.abs(dc));
            const dark = dist !== 2 && dist !== 4;
            setFunctionModule(modules, isFunction, r, c, dark);
        }
    }
}

function drawAlignmentPattern(modules, isFunction, centerR, centerC) {
    for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
            const dist = Math.max(Math.abs(dr), Math.abs(dc));
            setFunctionModule(modules, isFunction, centerR + dr, centerC + dc, dist !== 1);
        }
    }
}

function computeFormatBits(maskPattern) {
    const data = (EC_LEVEL_M_FORMAT_BITS << 3) | maskPattern;
    let rem = data << 10;
    for (let i = 14; i >= 10; i--) {
        if ((rem >>> i) & 1) {
            rem ^= 0x537 << (i - 10);
        }
    }
    return ((data << 10) | rem) ^ 0x5412;
}

function drawFormatInfo(modules, isFunction, size, maskPattern) {
    const bits = computeFormatBits(maskPattern);

    // Copy 1: around top-left finder pattern.
    // Col 8 rows 0..5 -> bits 0..5; (7,8)->6; (8,8)->7; (8,7)->8; row 8 cols 5..0 -> bits 9..14.
    for (let i = 0; i <= 5; i++) {
        setFunctionModule(modules, isFunction, i, 8, ((bits >>> i) & 1) !== 0);
    }
    setFunctionModule(modules, isFunction, 7, 8, ((bits >>> 6) & 1) !== 0);
    setFunctionModule(modules, isFunction, 8, 8, ((bits >>> 7) & 1) !== 0);
    setFunctionModule(modules, isFunction, 8, 7, ((bits >>> 8) & 1) !== 0);
    for (let i = 9; i < 15; i++) {
        setFunctionModule(modules, isFunction, 8, 14 - i, ((bits >>> i) & 1) !== 0);
    }

    // Copy 2: top-right row 8 (bits 0..7 right-to-left) and bottom-left col 8 (bits 8..14 top-to-bottom).
    for (let i = 0; i < 8; i++) {
        setFunctionModule(modules, isFunction, 8, size - 1 - i, ((bits >>> i) & 1) !== 0);
    }
    for (let i = 8; i < 15; i++) {
        setFunctionModule(modules, isFunction, size - 15 + i, 8, ((bits >>> i) & 1) !== 0);
    }

    // Fixed dark module at (4*version + 9, 8) = (size - 8, 8).
    setFunctionModule(modules, isFunction, size - 8, 8, true);
}

function computeVersionBits(version) {
    let rem = version << 12;
    for (let i = 17; i >= 12; i--) {
        if ((rem >>> i) & 1) {
            rem ^= 0x1f25 << (i - 12);
        }
    }
    return (version << 12) | rem;
}

function drawVersionInfo(modules, isFunction, size, version) {
    if (version < 7) return;
    const bits = computeVersionBits(version);
    for (let i = 0; i < 18; i++) {
        const dark = ((bits >>> i) & 1) !== 0;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunctionModule(modules, isFunction, b, a, dark);
        setFunctionModule(modules, isFunction, a, b, dark);
    }
}

function drawFunctionPatterns(modules, isFunction, size, version) {
    // Timing patterns first (finder and alignment patterns cleanly overlay their intersections).
    for (let i = 0; i < size; i++) {
        setFunctionModule(modules, isFunction, 6, i, i % 2 === 0);
        setFunctionModule(modules, isFunction, i, 6, i % 2 === 0);
    }

    // Three 7x7 finder patterns with 1-module light separators.
    drawFinderPattern(modules, isFunction, size, 3, 3);
    drawFinderPattern(modules, isFunction, size, 3, size - 4);
    drawFinderPattern(modules, isFunction, size, size - 4, 3);

    // Alignment patterns (versions 2-10).
    const coords = ALIGNMENT_COORDS[version];
    const last = coords.length - 1;
    for (let i = 0; i < coords.length; i++) {
        for (let j = 0; j < coords.length; j++) {
            const overlapsFinder =
                (i === 0 && j === 0) ||
                (i === 0 && j === last) ||
                (i === last && j === 0);
            if (overlapsFinder) continue;
            drawAlignmentPattern(modules, isFunction, coords[i], coords[j]);
        }
    }

    // Reserve format info (placeholder mask 0) and draw version info (v7-10).
    drawFormatInfo(modules, isFunction, size, 0);
    drawVersionInfo(modules, isFunction, size, version);
}

function placeDataCodewords(modules, isFunction, size, codewords) {
    const totalBits = codewords.length * 8;
    let bitIdx = 0;
    let upward = true;

    for (let right = size - 1; right >= 1; right -= 2) {
        // Skip the vertical timing column at column 6.
        if (right === 6) right = 5;
        for (let step = 0; step < size; step++) {
            const r = upward ? size - 1 - step : step;
            for (let offset = 0; offset < 2; offset++) {
                const c = right - offset;
                if (isFunction[r][c]) continue;
                let dark = false;
                if (bitIdx < totalBits) {
                    dark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
                    bitIdx++;
                }
                modules[r][c] = dark;
            }
        }
        upward = !upward;
    }
}

function maskCondition(maskPattern, r, c) {
    switch (maskPattern) {
        case 0: return (r + c) % 2 === 0;
        case 1: return r % 2 === 0;
        case 2: return c % 3 === 0;
        case 3: return (r + c) % 3 === 0;
        case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
        case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
        case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
        case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
        default: throw new RangeError(`Invalid QR mask pattern: ${maskPattern}`);
    }
}

function applyMask(baseModules, isFunction, size, maskPattern) {
    const masked = baseModules.map((row) => row.slice());
    for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
            if (!isFunction[r][c] && maskCondition(maskPattern, r, c)) {
                masked[r][c] = !masked[r][c];
            }
        }
    }
    drawFormatInfo(masked, isFunction, size, maskPattern);
    return masked;
}

// Compute ISO/IEC 18004 Section 7.8.3.1 total penalty score across Rules N1-N4.
function computePenaltyScore(modules, size) {
    let penalty = 0;

    // Rule N1: adjacent same-color modules in rows and columns (run >= 5 -> 3 + run - 5).
    for (let r = 0; r < size; r++) {
        let runColor = modules[r][0];
        let runLen = 1;
        for (let c = 1; c < size; c++) {
            if (modules[r][c] === runColor) {
                runLen++;
            } else {
                if (runLen >= 5) penalty += runLen - 2;
                runColor = modules[r][c];
                runLen = 1;
            }
        }
        if (runLen >= 5) penalty += runLen - 2;
    }
    for (let c = 0; c < size; c++) {
        let runColor = modules[0][c];
        let runLen = 1;
        for (let r = 1; r < size; r++) {
            if (modules[r][c] === runColor) {
                runLen++;
            } else {
                if (runLen >= 5) penalty += runLen - 2;
                runColor = modules[r][c];
                runLen = 1;
            }
        }
        if (runLen >= 5) penalty += runLen - 2;
    }

    // Rule N2: 2x2 blocks of the same color (+3 each).
    for (let r = 0; r < size - 1; r++) {
        for (let c = 0; c < size - 1; c++) {
            const v = modules[r][c];
            if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
                penalty += 3;
            }
        }
    }

    // Rule N3: finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules (+40 each).
    const isPatternA = (get, i) =>
        get(i) && !get(i + 1) && get(i + 2) && get(i + 3) && get(i + 4) && !get(i + 5) &&
        get(i + 6) && !get(i + 7) && !get(i + 8) && !get(i + 9) && !get(i + 10);
    const isPatternB = (get, i) =>
        !get(i) && !get(i + 1) && !get(i + 2) && !get(i + 3) && get(i + 4) && !get(i + 5) &&
        get(i + 6) && get(i + 7) && get(i + 8) && !get(i + 9) && get(i + 10);

    for (let r = 0; r < size; r++) {
        const rowGet = (i) => modules[r][i];
        for (let c = 0; c <= size - 11; c++) {
            if (isPatternA(rowGet, c)) penalty += 40;
            if (isPatternB(rowGet, c)) penalty += 40;
        }
    }
    for (let c = 0; c < size; c++) {
        const colGet = (i) => modules[i][c];
        for (let r = 0; r <= size - 11; r++) {
            if (isPatternA(colGet, r)) penalty += 40;
            if (isPatternB(colGet, r)) penalty += 40;
        }
    }

    // Rule N4: balance of dark vs light modules.
    let darkCount = 0;
    for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
            if (modules[r][c]) darkCount++;
        }
    }
    const totalModules = size * size;
    const k = Math.floor(Math.abs(darkCount * 20 - totalModules * 10) / totalModules);
    penalty += k * 10;

    return penalty;
}

// Encode UTF-8 text into a QR Code matrix (Byte mode, EC Level M, Versions 1-10).
// Returns { version, size, modules } where modules[r][c] is true for dark modules.
export function encodeQrMatrix(text) {
    if (typeof text !== "string") {
        throw new TypeError("QR input must be a string");
    }
    const bytes = new TextEncoder().encode(text);
    const version = selectVersion(bytes.length);
    const spec = VERSION_SPECS[version];
    const size = 21 + (version - 1) * 4;

    const dataCodewords = buildDataCodewords(bytes, version, spec[1]);
    const codewords = buildInterleavedCodewords(dataCodewords, spec);

    const baseModules = createBoolMatrix(size);
    const isFunction = createBoolMatrix(size);
    drawFunctionPatterns(baseModules, isFunction, size, version);
    placeDataCodewords(baseModules, isFunction, size, codewords);

    let bestModules = null;
    let bestPenalty = Infinity;
    for (let mask = 0; mask < 8; mask++) {
        const candidate = applyMask(baseModules, isFunction, size, mask);
        const penalty = computePenaltyScore(candidate, size);
        if (penalty < bestPenalty) {
            bestPenalty = penalty;
            bestModules = candidate;
        }
    }

    return { version, size, modules: bestModules };
}

const DEFAULT_QR_ARIA_LABEL = "TOTP QR code";

function sanitizeQrAriaLabel(ariaLabel) {
    if (typeof ariaLabel !== "string") return DEFAULT_QR_ARIA_LABEL;
    // Strip ASCII control characters invalid in XML attributes; DOM setAttribute
    // natively escapes XML attribute metacharacters (&, <, >, ", ') on serialization.
    const cleaned = ariaLabel.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
    return cleaned || DEFAULT_QR_ARIA_LABEL;
}

// Render a QR Code as a crisp, CSP-compliant <svg> DOM element with a single <path>.
export function renderQrSvg(text, options = {}) {
    const {
        size = 200,
        quietZone = 4,
        fg = "#1e1b4b",
        bg = "#ffffff",
        ariaLabel = DEFAULT_QR_ARIA_LABEL,
    } = options || {};
    const { size: matrixSize, modules } = encodeQrMatrix(text);
    const total = matrixSize + quietZone * 2;
    const SVG_NS = "http://www.w3.org/2000/svg";

    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", sanitizeQrAriaLabel(ariaLabel));

    const rect = document.createElementNS(SVG_NS, "rect");
    rect.setAttribute("x", "0");
    rect.setAttribute("y", "0");
    rect.setAttribute("width", String(total));
    rect.setAttribute("height", String(total));
    rect.setAttribute("fill", bg);
    svg.appendChild(rect);

    const parts = [];
    for (let r = 0; r < matrixSize; r++) {
        const y = r + quietZone;
        const row = modules[r];
        for (let c = 0; c < matrixSize; c++) {
            if (row[c]) {
                const x = c + quietZone;
                parts.push(`M${x} ${y}h1v1h-1z`);
            }
        }
    }

    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", parts.join(""));
    path.setAttribute("fill", fg);
    svg.appendChild(path);

    return svg;
}
