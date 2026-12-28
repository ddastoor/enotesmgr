// TOTP (RFC 6238 / RFC 4226 / RFC 4648 Base32), QR encoder (ISO/IEC 18004 v1-10 EC-M),
// and localVault tests, run in Node.
// Usage: node tests/totp.test.mjs   (or via tests/run-all.mjs)
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const imp = (p) => import(pathToFileURL(path.join(root, p)).href);

let failures = 0;
const ok = (c, m) => { console.log((c ? "  PASS " : "  FAIL ") + m); if (!c) failures++; };

const T = await imp("www/js/lib/totp.js");
const Q = await imp("www/js/lib/qr.js");

// ============================================================================
// 1. Base32 encoding / decoding
// ============================================================================
console.log("Base32 encode / decode");
{
    const asciiBytes = (s) => new TextEncoder().encode(s);
    const bytesEq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

    // RFC 4648 Section 10 test vectors (unpadded)
    const rfc4648 = [
        ["", ""],
        ["f", "MY"],
        ["fo", "MZXQ"],
        ["foo", "MZXW6"],
        ["foob", "MZXW6YQ"],
        ["fooba", "MZXW6YTB"],
        ["foobar", "MZXW6YTBOI"],
        ["12345678901234567890", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"],
    ];
    for (const [plain, expected] of rfc4648) {
        const enc = T.base32Encode(asciiBytes(plain));
        ok(enc === expected, `RFC 4648 encode "${plain}" -> "${enc}"`);
        if (plain.length > 0) {
            const dec = T.base32Decode(enc);
            ok(bytesEq(dec, asciiBytes(plain)), `RFC 4648 decode "${enc}" -> "${plain}"`);
        }
    }

    // Round-trip across varied binary byte lengths (1..40 bytes)
    let allBinaryOk = true;
    for (let len = 1; len <= 40; len++) {
        const raw = new Uint8Array(len);
        globalThis.crypto.getRandomValues(raw);
        const back = T.base32Decode(T.base32Encode(raw));
        if (!bytesEq(raw, back)) allBinaryOk = false;
    }
    ok(allBinaryOk, "random binary round-trip across lengths 1..40 bytes");

    // Whitespace, hyphens, lowercase, and optional trailing '=' padding tolerance
    const messy = "  gezd-gnbv gy3t\tqojq\ngezd-gnbv gy3t qojq==== ";
    ok(
        new TextDecoder().decode(T.base32Decode(messy)) === "12345678901234567890",
        "base32Decode strips whitespace/hyphens, uppercases, and handles trailing padding"
    );

    // Invalid inputs rejected
    for (const bad of ["", "   ", "---", "====", "GEZD0GNB", "GEZD1GNB", "GEZD8GNB", "GEZD9GNB", "GEZD!GNB", "GE=ZDGNB", "A", null, undefined, 12345]) {
        let threw = false;
        try { T.base32Decode(bad); } catch { threw = true; }
        ok(threw, `base32Decode rejects invalid input ${JSON.stringify(bad)}`);
    }
}

// ============================================================================
// 2. RFC 6238 Appendix B SHA-1 test vectors
// ============================================================================
console.log("RFC 6238 Appendix B SHA-1 TOTP test vectors");
{
    const SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
    const vectors = [
        [59, "94287082", "287082"],
        [1111111109, "07081804", "081804"],
        [1111111111, "14050471", "050471"],
        [1234567890, "89005924", "005924"],
        [2000000000, "69279037", "279037"],
        [20000000000, "65353130", "353130"],
    ];

    for (const [sec, expected8, expected6] of vectors) {
        const timeMs = sec * 1000;
        const got8 = await T.computeTotp(SECRET_B32, timeMs, { period: 30, digits: 8 });
        const got6 = await T.computeTotp(SECRET_B32, timeMs, { period: 30, digits: 6 });
        ok(got8 === expected8, `t=${sec}s (8-digit): got ${got8}, expected ${expected8}`);
        ok(got6 === expected6, `t=${sec}s (6-digit): got ${got6}, expected ${expected6}`);
    }
}

// ============================================================================
// 3. generateTotpSecret, formatSecretForDisplay, buildOtpAuthUri, constantTimeEqual
// ============================================================================
console.log("Secret generation, display formatting, otpauth URI, constantTimeEqual");
{
    ok(T.DEFAULT_TOTP_PERIOD === 30 && T.DEFAULT_TOTP_DIGITS === 6, "default TOTP constants (period=30, digits=6)");

    const secrets = new Set();
    let formatOk = true;
    for (let i = 0; i < 20; i++) {
        const s = T.generateTotpSecret();
        if (!/^[A-Z2-7]{32}$/.test(s)) formatOk = false;
        if (T.base32Decode(s).length !== 20) formatOk = false;
        secrets.add(s);
    }
    ok(formatOk, "generateTotpSecret(20) produces 32-char uppercase unpadded Base32 (20 bytes)");
    ok(secrets.size === 20, "20 generated secrets are all distinct");
    ok(/^[A-Z2-7]{16}$/.test(T.generateTotpSecret(10)), "generateTotpSecret(10) produces 16-char Base32");

    // formatSecretForDisplay
    ok(
        T.formatSecretForDisplay("gezd-gnbv gy3t qojq") === "GEZD GNBV GY3T QOJQ",
        "formatSecretForDisplay groups into 4-char uppercase blocks"
    );
    ok(
        T.formatSecretForDisplay("JBSWY3DPEHPK3PXP") === "JBSW Y3DP EHPK 3PXP",
        "formatSecretForDisplay formats 16-char secret"
    );

    // buildOtpAuthUri
    const uri = T.buildOtpAuthUri({
        email: "alice+notes@example.com",
        secret: "gezd-gnbv gy3t qojq gezd gnbv gy3t qojq",
    });
    const parsed = new URL(uri);
    ok(parsed.protocol === "otpauth:" && parsed.host === "totp", "buildOtpAuthUri produces otpauth://totp/ URI");
    ok(parsed.pathname === "/eNotesMgr:alice%2Bnotes%40example.com", "otpauth label encodes issuer:email");
    ok(
        parsed.searchParams.get("secret") === "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" &&
        parsed.searchParams.get("issuer") === "eNotesMgr" &&
        parsed.searchParams.get("algorithm") === "SHA1" &&
        parsed.searchParams.get("digits") === "6" &&
        parsed.searchParams.get("period") === "30",
        "otpauth query params match normalized secret, issuer, SHA1, digits=6, period=30"
    );

    // constantTimeEqual
    ok(T.constantTimeEqual("123456", "123456") === true, "constantTimeEqual matches equal strings");
    ok(T.constantTimeEqual("123456", "123457") === false, "constantTimeEqual rejects differing strings");
    ok(T.constantTimeEqual("123456", "12345") === false, "constantTimeEqual rejects differing lengths");
    ok(T.constantTimeEqual("123456", 123456) === false, "constantTimeEqual rejects non-strings");
}

// ============================================================================
// 4. verifyTotp (window, edge offsets, malformed inputs)
// ============================================================================
console.log("verifyTotp window and input validation");
{
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const baseTimeMs = 1234567890 * 1000;
    const stepMs = 30 * 1000;

    const cMinus2 = await T.computeTotp(secret, baseTimeMs - 2 * stepMs);
    const cMinus1 = await T.computeTotp(secret, baseTimeMs - 1 * stepMs);
    const cZero = await T.computeTotp(secret, baseTimeMs);
    const cPlus1 = await T.computeTotp(secret, baseTimeMs + 1 * stepMs);
    const cPlus2 = await T.computeTotp(secret, baseTimeMs + 2 * stepMs);

    ok(await T.verifyTotp(secret, cMinus1, { timeMs: baseTimeMs, window: 1 }), "accepts offset -1 in window=1");
    ok(await T.verifyTotp(secret, cZero, { timeMs: baseTimeMs, window: 1 }), "accepts offset 0 in window=1");
    ok(await T.verifyTotp(secret, cPlus1, { timeMs: baseTimeMs, window: 1 }), "accepts offset +1 in window=1");
    ok(!(await T.verifyTotp(secret, cMinus2, { timeMs: baseTimeMs, window: 1 })), "rejects offset -2 in window=1");
    ok(!(await T.verifyTotp(secret, cPlus2, { timeMs: baseTimeMs, window: 1 })), "rejects offset +2 in window=1");
    ok(await T.verifyTotp(secret, ` ${cZero.slice(0, 3)} ${cZero.slice(3)} `, { timeMs: baseTimeMs }), "accepts whitespace inside valid 6-digit code");
    ok(!(await T.verifyTotp(secret, cMinus1, { timeMs: baseTimeMs, window: 0 })), "rejects offset -1 when window=0");
    ok(await T.verifyTotp(secret, cZero, { timeMs: baseTimeMs, window: 0 }), "accepts offset 0 when window=0");

    for (const badCode of ["", "   ", "12345", "1234567", "12345a", "abcdef", "12-3456", null, undefined, 123456]) {
        ok(
            !(await T.verifyTotp(secret, badCode, { timeMs: baseTimeMs })),
            `verifyTotp rejects malformed code ${JSON.stringify(badCode)}`
        );
    }
}

// ============================================================================
// 5. QR Code encoder (ISO/IEC 18004 v1-10 EC-M) structural & round-trip decode
// ============================================================================
console.log("QR Code encoder (Versions 1..10, EC Level M)");
{
    // Independent GF(256) evaluator + QR decoder to prove 100% ISO/IEC 18004 compliance.
    const VER_SPECS = [
        null,
        [26, 16, 10, 1, 16, 0, 0],
        [44, 28, 16, 1, 28, 0, 0],
        [70, 44, 26, 1, 44, 0, 0],
        [100, 64, 18, 2, 32, 0, 0],
        [134, 86, 24, 2, 43, 0, 0],
        [172, 108, 16, 4, 27, 0, 0],
        [196, 124, 18, 4, 31, 0, 0],
        [242, 154, 22, 2, 38, 2, 39],
        [292, 182, 22, 3, 36, 2, 37],
        [346, 216, 26, 4, 43, 1, 44],
    ];
    const ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
    const EXP = new Uint8Array(512);
    const LOG = new Uint8Array(256);
    for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
    const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);

    function checkFinder(modules, topR, leftC) {
        for (let r = 0; r < 7; r++) {
            for (let c = 0; c < 7; c++) {
                const dist = Math.max(Math.abs(r - 3), Math.abs(c - 3));
                const expectDark = dist !== 2;
                if (modules[topR + r][leftC + c] !== expectDark) return false;
            }
        }
        return true;
    }

    function readFormatCopies(modules, size) {
        let c1 = 0;
        for (let i = 0; i <= 5; i++) if (modules[i][8]) c1 |= 1 << i;
        if (modules[7][8]) c1 |= 1 << 6;
        if (modules[8][8]) c1 |= 1 << 7;
        if (modules[8][7]) c1 |= 1 << 8;
        for (let i = 9; i < 15; i++) if (modules[8][14 - i]) c1 |= 1 << i;

        let c2 = 0;
        for (let i = 0; i < 8; i++) if (modules[8][size - 1 - i]) c2 |= 1 << i;
        for (let i = 8; i < 15; i++) if (modules[size - 15 + i][8]) c2 |= 1 << i;
        return [c1, c2];
    }

    function readVersionCopies(modules, size) {
        let v1 = 0, v2 = 0;
        for (let i = 0; i < 18; i++) {
            const a = size - 11 + (i % 3);
            const b = Math.floor(i / 3);
            if (modules[b][a]) v1 |= 1 << i;
            if (modules[a][b]) v2 |= 1 << i;
        }
        return [v1, v2];
    }

    function maskCond(mask, r, c) {
        switch (mask) {
            case 0: return (r + c) % 2 === 0;
            case 1: return r % 2 === 0;
            case 2: return c % 3 === 0;
            case 3: return (r + c) % 3 === 0;
            case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
            case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
            case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
            case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
            default: return false;
        }
    }

    function verifyAndDecodeQr(qr, expectedText) {
        const { version, size, modules } = qr;
        if (size !== 21 + (version - 1) * 4) return { ok: false, reason: "bad dimension formula" };
        if (modules.length !== size || !modules.every((r) => r.length === size)) return { ok: false, reason: "non-square matrix" };

        // 1. Finder patterns at all 3 corners
        if (!checkFinder(modules, 0, 0) || !checkFinder(modules, 0, size - 7) || !checkFinder(modules, size - 7, 0)) {
            return { ok: false, reason: "bad finder pattern" };
        }
        // Light separators around finders
        for (let i = 0; i < 8; i++) {
            if (modules[7][i] || modules[i][7]) return { ok: false, reason: "bad TL separator" };
            if (modules[7][size - 1 - i] || modules[i][size - 8]) return { ok: false, reason: "bad TR separator" };
            if (modules[size - 8][i] || modules[size - 1 - i][7]) return { ok: false, reason: "bad BL separator" };
        }
        // 2. Timing patterns
        for (let i = 8; i <= size - 9; i++) {
            if (modules[6][i] !== (i % 2 === 0) || modules[i][6] !== (i % 2 === 0)) {
                return { ok: false, reason: "bad timing pattern" };
            }
        }
        // 3. Dark module
        if (!modules[size - 8][8]) return { ok: false, reason: "missing dark module" };

        // 4. Format info copies match, valid BCH, EC level M (00)
        const [fmt1, fmt2] = readFormatCopies(modules, size);
        if (fmt1 !== fmt2) return { ok: false, reason: "format info copies disagree" };
        const unmaskedFmt = fmt1 ^ 0x5412;
        // Check BCH remainder mod 0x537 == 0
        let rem = unmaskedFmt;
        for (let i = 14; i >= 10; i--) if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
        if (rem !== 0) return { ok: false, reason: "format BCH failed" };
        const ecLevel = (unmaskedFmt >>> 13) & 3;
        const mask = (unmaskedFmt >>> 10) & 7;
        if (ecLevel !== 0) return { ok: false, reason: `expected EC-M (0), got ${ecLevel}` };

        // 5. Version info for v >= 7
        if (version >= 7) {
            const [v1, v2] = readVersionCopies(modules, size);
            if (v1 !== v2) return { ok: false, reason: "version info copies disagree" };
            let vrem = v1;
            for (let i = 17; i >= 12; i--) if ((vrem >>> i) & 1) vrem ^= 0x1f25 << (i - 12);
            if (vrem !== 0 || (v1 >>> 12) !== version) return { ok: false, reason: "version Golay check failed" };
        }

        // 6. Build function mask & verify alignment patterns
        const isFunc = Array.from({ length: size }, () => new Array(size).fill(false));
        for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) {
            isFunc[r][c] = true;
            isFunc[r][size - 1 - c] = true;
            isFunc[size - 1 - r][c] = true;
        }
        for (let i = 0; i < size; i++) { isFunc[6][i] = true; isFunc[i][6] = true; }
        for (let i = 0; i < 9; i++) { isFunc[8][i] = true; isFunc[i][8] = true; }
        for (let i = 0; i < 8; i++) { isFunc[8][size - 1 - i] = true; isFunc[size - 1 - i][8] = true; }
        if (version >= 7) {
            for (let i = 0; i < 6; i++) for (let j = 0; j < 3; j++) {
                isFunc[i][size - 11 + j] = true;
                isFunc[size - 11 + j][i] = true;
            }
        }
        const coords = ALIGN[version];
        const last = coords.length - 1;
        for (let i = 0; i < coords.length; i++) {
            for (let j = 0; j < coords.length; j++) {
                if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
                const cr = coords[i], cc = coords[j];
                for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
                    const expectDark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
                    if (modules[cr + dr][cc + dc] !== expectDark) return { ok: false, reason: `bad alignment at (${cr},${cc})` };
                    isFunc[cr + dr][cc + dc] = true;
                }
            }
        }

        // 7. Extract and unmask bitstream
        const spec = VER_SPECS[version];
        const [totalCW, dataCW, ecPerBlock, g1B, g1D, g2B, g2D] = spec;
        const rawBits = [];
        let dataDark = 0, dataTotal = 0;
        let upward = true;
        for (let right = size - 1; right >= 1; right -= 2) {
            if (right === 6) right = 5;
            for (let step = 0; step < size; step++) {
                const r = upward ? size - 1 - step : step;
                for (let off = 0; off < 2; off++) {
                    const c = right - off;
                    if (isFunc[r][c]) continue;
                    dataTotal++;
                    if (modules[r][c]) dataDark++;
                    const bit = modules[r][c] !== maskCond(mask, r, c) ? 1 : 0;
                    rawBits.push(bit);
                }
            }
            upward = !upward;
        }
        if (dataDark === 0 || dataDark === dataTotal) return { ok: false, reason: "empty or solid data region" };

        const cw = new Uint8Array(totalCW);
        for (let i = 0; i < totalCW; i++) {
            let b = 0;
            for (let k = 0; k < 8; k++) b = (b << 1) | rawBits[i * 8 + k];
            cw[i] = b;
        }

        // 8. De-interleave blocks & verify ALL Reed-Solomon syndromes == 0
        const numBlocks = g1B + g2B;
        const dBlocks = [];
        const eBlocks = [];
        for (let b = 0; b < numBlocks; b++) {
            dBlocks.push(new Uint8Array(b < g1B ? g1D : g2D));
            eBlocks.push(new Uint8Array(ecPerBlock));
        }
        let pos = 0;
        const maxD = g2B > 0 ? g2D : g1D;
        for (let i = 0; i < maxD; i++) {
            for (let b = 0; b < numBlocks; b++) {
                if (i < dBlocks[b].length) dBlocks[b][i] = cw[pos++];
            }
        }
        for (let i = 0; i < ecPerBlock; i++) {
            for (let b = 0; b < numBlocks; b++) eBlocks[b][i] = cw[pos++];
        }
        for (let b = 0; b < numBlocks; b++) {
            const full = new Uint8Array(dBlocks[b].length + ecPerBlock);
            full.set(dBlocks[b], 0);
            full.set(eBlocks[b], dBlocks[b].length);
            for (let rootIdx = 0; rootIdx < ecPerBlock; rootIdx++) {
                const alpha = EXP[rootIdx];
                let val = 0;
                for (let k = 0; k < full.length; k++) val = gfMul(val, alpha) ^ full[k];
                if (val !== 0) return { ok: false, reason: `RS syndrome failed on block ${b} root ${rootIdx}` };
            }
        }

        // 9. Reassemble data bitstream and decode Byte-mode UTF-8 payload
        const dataStream = new Uint8Array(dataCW);
        let dOff = 0;
        for (const blk of dBlocks) { dataStream.set(blk, dOff); dOff += blk.length; }
        const readBits = (arr, startBit, count) => {
            let v = 0;
            for (let i = 0; i < count; i++) {
                const bi = startBit + i;
                v = (v << 1) | ((arr[bi >>> 3] >>> (7 - (bi & 7))) & 1);
            }
            return v;
        };
        const mode = readBits(dataStream, 0, 4);
        if (mode !== 4) return { ok: false, reason: `expected byte mode 4, got ${mode}` };
        const countBits = version <= 9 ? 8 : 16;
        const len = readBits(dataStream, 4, countBits);
        const outBytes = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
            outBytes[i] = readBits(dataStream, 4 + countBits + i * 8, 8);
        }
        const decoded = new TextDecoder().decode(outBytes);
        if (decoded !== expectedText) return { ok: false, reason: `decoded payload mismatch: got "${decoded}"` };
        return { ok: true, mask };
    }

    // Typical otpauth URI (eNotesMgr)
    const sampleUri = T.buildOtpAuthUri({
        email: "user.name@example.com",
        secret: T.generateTotpSecret(),
    });
    const qrUri = Q.encodeQrMatrix(sampleUri);
    const resUri = verifyAndDecodeQr(qrUri, sampleUri);
    ok(resUri.ok, `otpauth URI (${sampleUri.length}B -> v${qrUri.version}, ${qrUri.size}x${qrUri.size}, mask ${resUri.mask}): full structural, RS syndrome, and decode pass`);

    // Exercise EVERY version 1 through 10 (including boundary capacities & UTF-8)
    const cases = [
        ["short v1", "hi", 1],
        ["UTF-8 v1", "café ✓", 1],
        ["max v1 (14B)", "a".repeat(14), 1],
        ["v2 (20B)", "b".repeat(20), 2],
        ["v3 (40B)", "c".repeat(40), 3],
        ["v4 (60B)", "d".repeat(60), 4],
        ["v5 (80B)", "e".repeat(80), 5],
        ["v6 (100B)", "f".repeat(100), 6],
        ["v7 (120B)", "g".repeat(120), 7],
        ["v8 (150B)", "h".repeat(150), 8],
        ["v9 (180B)", "i".repeat(180), 9],
        ["v10 (213B max)", "j".repeat(213), 10],
    ];
    for (const [label, text, expectVer] of cases) {
        const qr = Q.encodeQrMatrix(text);
        const v = verifyAndDecodeQr(qr, text);
        ok(
            qr.version === expectVer && v.ok,
            `${label} -> v${qr.version} (${qr.size}x${qr.size})` + (v.ok ? "" : ` [${v.reason}]`)
        );
    }

    // Oversized input rejection (> 213 UTF-8 bytes, both ASCII and multibyte UTF-8)
    for (const [label, text] of [["214 ASCII bytes", "x".repeat(214)], ["216 UTF-8 bytes (72 x 3B)", "✓".repeat(72)]]) {
        let threw = false;
        try { Q.encodeQrMatrix(text); } catch { threw = true; }
        ok(threw, `encodeQrMatrix rejects oversized text: ${label}`);
    }
}

// ============================================================================
// 6. localVault.js pure helpers + end-to-end IndexedDB vault smoke test
// ============================================================================
console.log("localVault helpers and encrypted IndexedDB flow");
{
    globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(root, "www/js/crypto/crypto.wasm")).toString("base64");
    const C = await imp("www/js/crypto/crypto.js");
    await C.cryptoReady;
    const V = await imp("www/js/lib/localVault.js");

    ok(V.isLocalVaultSupported() === false, "isLocalVaultSupported() is false in Node without indexedDB");
    ok(V.resolveTtlDays(null) === 30 && V.resolveTtlDays({}) === 30, "resolveTtlDays defaults to 30");
    ok(V.resolveTtlDays({ offline_cache_ttl_days: 7 }) === 7, "resolveTtlDays reads positive ttl");
    ok(V.resolveTtlDays({ offline_cache_ttl_days: 0 }) === 0, "resolveTtlDays allows 0 (no expiry)");
    ok(V.resolveTtlDays({ offline_cache_ttl_days: -5 }) === 30, "resolveTtlDays ignores negative values");

    ok(V.DEFAULT_OFFLINE_MAX_FILE_MB === 25 && V.MAX_OFFLINE_FILE_BYTES === 25 * 1024 * 1024, "default offline max file limit is 25 MB");
    ok(V.resolveMaxOfflineFileMb(null) === 25 && V.resolveMaxOfflineFileMb({}) === 25, "resolveMaxOfflineFileMb defaults to 25");
    ok(V.resolveMaxOfflineFileMb({ offline_max_file_mb: 10 }) === 10, "resolveMaxOfflineFileMb reads positive limit");
    ok(V.resolveMaxOfflineFileMb({ offline_max_file_mb: 0 }) === 0, "resolveMaxOfflineFileMb allows 0 (no limit)");
    ok(V.resolveMaxOfflineFileMb({ offline_max_file_mb: -5 }) === 25, "resolveMaxOfflineFileMb ignores negative values");
    ok(V.resolveMaxOfflineFileBytes(null) === 25 * 1024 * 1024, "resolveMaxOfflineFileBytes defaults to 25 MiB");
    ok(V.resolveMaxOfflineFileBytes({ offline_max_file_mb: 2 }) === 2 * 1024 * 1024, "resolveMaxOfflineFileBytes converts MB to bytes");
    ok(V.resolveMaxOfflineFileBytes({ offline_max_file_mb: 0 }) === Infinity, "resolveMaxOfflineFileBytes maps 0 -> Infinity");

    const dayMs = 24 * 60 * 60 * 1000;
    const t0 = 1_700_000_000_000;
    ok(V.isTrustedVaultExpired({ lastSyncAt: t0, ttlDays: 30 }, t0 + 29 * dayMs) === false, "not expired within TTL");
    ok(V.isTrustedVaultExpired({ lastSyncAt: t0, ttlDays: 30 }, t0 + 31 * dayMs) === true, "expired past TTL");
    ok(V.isTrustedVaultExpired({ lastSyncAt: t0, ttlDays: 0 }, t0 + 3650 * dayMs) === false, "ttlDays=0 never expires");

    // Lightweight in-memory IndexedDB stub for testing localVault.js in Node
    const stores = new Map();
    const fire = (req, val) => queueMicrotask(() => { req.result = val; if (req.onsuccess) req.onsuccess(); });
    globalThis.indexedDB = {
        open() {
            const req = {};
            const db = {
                objectStoreNames: { contains: (n) => stores.has(n) },
                createObjectStore(n, opts = {}) { stores.set(n, { keyPath: opts.keyPath || null, data: new Map() }); },
                transaction(names) {
                    const tx = {};
                    const storeObj = (name) => {
                        const s = stores.get(name);
                        return {
                            get(k) { const r = {}; fire(r, s.data.get(k)); return r; },
                            put(v, k) { const key = s.keyPath ? v[s.keyPath] : k; s.data.set(key, structuredClone(v)); const r = {}; fire(r, key); return r; },
                            delete(k) { s.data.delete(k); const r = {}; fire(r, undefined); return r; },
                            clear() { s.data.clear(); const r = {}; fire(r, undefined); return r; },
                            getAllKeys() { const r = {}; fire(r, Array.from(s.data.keys())); return r; },
                        };
                    };
                    queueMicrotask(() => { if (tx.oncomplete) tx.oncomplete(); });
                    return { objectStore: storeObj, set oncomplete(fn) { tx.oncomplete = fn; }, set onerror(fn) { tx.onerror = fn; }, set onabort(fn) { tx.onabort = fn; } };
                },
                close() {},
            };
            queueMicrotask(() => {
                req.result = db;
                if (req.onupgradeneeded && stores.size === 0) req.onupgradeneeded();
                if (req.onsuccess) req.onsuccess();
            });
            return req;
        },
    };

    try {
        ok(V.isLocalVaultSupported() === true, "isLocalVaultSupported() is true with indexedDB");
        const fp = "file-pw-secret";
        const cfgCipher = C.encryptVerified(JSON.stringify({ file_password: fp }), "Master123");
        const setCipher = C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 14, totp_enabled: true }), fp);
        const note1Cipher = C.encryptVerified("<div>Bank PIN 9999</div>", fp);
        const note2Cipher = C.encryptVerified("<div>Grocery list</div>", fp);
        const testMaxBytes = 1024;
        const hugeCipher = "A".repeat(testMaxBytes + 100);

        let downloads = 0;
        const blobs = { id1: note1Cipher, id2: note2Cipher, id3: hugeCipher };
        const entries = [
            { id: "id1", name: "bank", appProperties: { FileType: "note" }, modifiedTime: "2026-01-01T00:00:00Z", size: note1Cipher.length, md5Checksum: "m1" },
            { id: "id2", name: "list", appProperties: { FileType: "note" }, modifiedTime: "2026-01-01T00:00:00Z", size: note2Cipher.length, md5Checksum: "m2" },
            { id: "id3", name: "huge.mp4", appProperties: { FileType: "note" }, modifiedTime: "2026-01-01T00:00:00Z", size: hugeCipher.length, md5Checksum: "m3" },
        ];

        const s1 = await V.syncVaultFromDrive({
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: setCipher,
            settingsJson: { offline_cache_ttl_days: 14, totp_enabled: true },
            accountEmail: "Alice@Example.com",
            username: "Alice",
            fullName: "Alice Example",
            entriesList: entries,
            maxFileBytes: testMaxBytes,
            downloadFn: async (id) => { downloads++; return blobs[id]; },
        });
        ok(s1.syncedCount === 2 && s1.skippedLargeCount === 1 && s1.removedCount === 0 && downloads === 2, "initial sync caches 2 small notes, skips 1 >maxFileBytes(1024) without downloading it");

        // Verify non-extractable AES-256-GCM WebCrypto wrapping key and wrapped blobs at rest
        const wrapKey = stores.get("device_key").data.get("primary");
        let exportThrew = false;
        if (wrapKey) {
            try { await globalThis.crypto.subtle.exportKey("raw", wrapKey); } catch { exportThrew = true; }
        }
        ok(
            Boolean(wrapKey) && wrapKey.extractable === false && wrapKey.algorithm?.name === "AES-GCM" && exportThrew,
            "device_key stores a non-extractable AES-256-GCM WebCrypto wrapping key"
        );
        const rawMetaObj = stores.get("device_meta").data.get("primary");
        const rawManifestObj = stores.get("vault_manifest").data.get("primary");
        ok(
            rawMetaObj.configCipher?.wrapped === true && rawMetaObj.settingsCipher?.wrapped === true && rawManifestObj.cipher?.wrapped === true,
            "configCipher, settingsCipher, and vault_manifest cipher are AES-GCM wrapped in IndexedDB"
        );
        const unwrappedMeta = await V.getTrustedDeviceMeta();
        ok(
            unwrappedMeta.configCipher === cfgCipher && unwrappedMeta.settingsCipher === setCipher,
            "getTrustedDeviceMeta() unwraps configCipher and settingsCipher cleanly"
        );

        // Verify zero plaintext note names in device_meta or vault_manifest raw storage
        const rawMeta = JSON.stringify(rawMetaObj);
        const rawManifest = JSON.stringify(rawManifestObj);
        ok(!rawMeta.includes("bank") && !rawMeta.includes("huge.mp4") && !rawManifest.includes("bank") && !rawManifest.includes("huge.mp4"), "no plaintext note names in device_meta or encrypted vault_manifest");
        ok(!rawMeta.includes(cfgCipher) && !rawMeta.includes(setCipher), "raw device_meta does not expose unwrapped configCipher or settingsCipher");
        ok(await V.isDeviceTrustedFor("alice@example.com"), "isDeviceTrustedFor matches case-insensitively");

        // Incremental sync: unchanged notes not re-downloaded, deleted note removed
        downloads = 0;
        const s2 = await V.syncVaultFromDrive({
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: setCipher,
            settingsJson: { offline_cache_ttl_days: 14, totp_enabled: true },
            accountEmail: "Alice@Example.com",
            username: "Alice",
            fullName: "Alice Example",
            entriesList: [entries[0]],
            maxFileBytes: testMaxBytes,
            downloadFn: async (id) => { downloads++; return blobs[id]; },
        });
        ok(s2.syncedCount === 1 && s2.removedCount === 2 && downloads === 0 && stores.get("vault_entries").data.size === 1, "incremental sync reuses unchanged cache (0 downloads) and purges deleted localKeys");

        // Write-through helpers: upsert, rename, delete
        const note4Cipher = C.encryptVerified("<div>New note</div>", fp);
        const up = await V.cacheUpsertedNote({ filePassword: fp, entry: { id: "id4", name: "draft" }, cipher: note4Cipher });
        ok(up.cached && (await V.readCachedEntryCipher(up.localKey)) === note4Cipher, "cacheUpsertedNote stores cipher and updates manifest");
        await V.cacheRenamedNote({ filePassword: fp, id: "id4", name: "final" });
        const manAfterRename = await V.readDecryptedManifest(fp);
        ok(manAfterRename.entries.find((e) => e.id === "id4").name === "final", "cacheRenamedNote updates manifest entry name");
        await V.cacheDeletedNote({ filePassword: fp, id: "id4" });
        ok((await V.readCachedEntryCipher(up.localKey)) === null, "cacheDeletedNote removes vault_entries blob and manifest entry");

        // Brute-force TOTP lockout (5) and master password auto-wipe (default 5 + explicit 10)
        for (let i = 1; i <= 5; i++) {
            const r = await V.recordFailedTotpAttempt();
            if (i < 5) ok(r.attempts === i && !r.lockedOut, `TOTP failure ${i}/5 not locked out`);
            else ok(r.attempts === 5 && r.lockedOut, "TOTP failure 5/5 triggers lockedOut");
        }
        await V.resetFailedTotpAttempts();
        ok((await V.getTrustedDeviceMeta()).failedTotpAttempts === 0, "resetFailedTotpAttempts resets counter");

        for (let i = 1; i <= 5; i++) {
            const r = await V.recordFailedMasterAttempt();
            if (i < 5) ok(r.attempts === i && !r.wiped && r.threshold === 5, `master failure ${i}/5 (default) not wiped`);
            else ok(r.attempts === 5 && r.wiped && r.threshold === 5, "master failure 5/5 (default) auto-wipes device");
        }
        ok(
            (await V.getTrustedDeviceMeta()) === null &&
            stores.get("vault_entries").data.size === 0 &&
            stores.get("device_key").data.size === 0,
            "default 5-attempt auto-wipe clears all stores including device_key"
        );

        // Explicit threshold: 10 wipes at 10 (never earlier)
        await V.clearLockoutState("primary");
        await V.syncVaultFromDrive({
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: setCipher,
            settingsJson: { offline_cache_ttl_days: 14, totp_enabled: true, max_failed_attempts: 10 },
            accountEmail: "Alice@Example.com",
            username: "Alice",
            fullName: "Alice Example",
            entriesList: [entries[0]],
            maxFileBytes: testMaxBytes,
            downloadFn: async (id) => blobs[id],
        });
        for (let i = 1; i <= 10; i++) {
            const r = await V.recordFailedMasterAttempt("primary", { threshold: 10 });
            if (i < 10) ok(r.attempts === i && !r.wiped && r.threshold === 10, `master failure ${i}/10 (threshold 10) not wiped`);
            else ok(r.attempts === 10 && r.wiped && r.threshold === 10, "master failure 10/10 (threshold 10) auto-wipes device");
        }
        ok(
            (await V.getTrustedDeviceMeta()) === null &&
            stores.get("vault_entries").data.size === 0 &&
            stores.get("device_key").data.size === 0,
            "explicit threshold=10 auto-wipe clears all stores including device_key"
        );

        // Phase 1 plain-string legacy format: readable without device_key and auto-migrates to wrapped on next write
        const legacyManifest = { schemaVersion: 1, syncedAt: t0, totpEnabled: false, entries: [{ id: "leg1", name: "legacy", cached: false, skipReason: null, localKey: null }] };
        const legacyManifestCipher = C.encryptVerified(JSON.stringify(legacyManifest), fp);
        stores.get("device_key").data.clear();
        stores.get("device_meta").data.set("primary", {
            schemaVersion: 1,
            accountEmail: "Alice@Example.com",
            username: "Alice",
            fullName: "Alice Example",
            lastSyncAt: t0,
            ttlDays: 30,
            failedMasterAttempts: 0,
            failedTotpAttempts: 0,
            totpEnabledHint: false,
            configCipher: cfgCipher,
            settingsCipher: setCipher,
            updatedAt: t0,
        });
        stores.get("vault_manifest").data.set("primary", { cipher: legacyManifestCipher });

        const legMeta = await V.getTrustedDeviceMeta();
        const legMan = await V.readDecryptedManifest(fp);
        ok(
            legMeta.configCipher === cfgCipher && legMeta.settingsCipher === setCipher && legMan.entries[0]?.name === "legacy",
            "Phase 1 plain-string device_meta and vault_manifest read cleanly without device_key"
        );
        await V.cacheUpdatedSettings({
            filePassword: fp,
            settingsCipher: setCipher,
            settingsJson: { offline_cache_ttl_days: 30, offline_max_file_mb: 10 },
        });
        const migratedKey = stores.get("device_key").data.get("primary");
        const migratedMeta = stores.get("device_meta").data.get("primary");
        const migratedManifest = stores.get("vault_manifest").data.get("primary");
        const migratedUnwrapped = await V.getTrustedDeviceMeta();
        const migratedManDec = await V.readDecryptedManifest(fp);
        ok(
            Boolean(migratedKey) && migratedKey.extractable === false &&
            migratedMeta.configCipher?.wrapped === true &&
            migratedMeta.settingsCipher?.wrapped === true &&
            migratedManifest.cipher?.wrapped === true &&
            migratedUnwrapped.configCipher === cfgCipher &&
            migratedUnwrapped.settingsCipher === setCipher &&
            migratedUnwrapped.maxFileMb === 10 &&
            migratedManDec.entries[0]?.name === "legacy",
            "Phase 1 plain-string records auto-migrate to AES-GCM wrapped blobs on write and unwrap cleanly"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 7. CLI -m rotate preserves TOTP block in settings.json under new file_password
// ============================================================================
console.log("CLI -m rotate preserves TOTP config in settings.json");
{
    if (!globalThis.__CRYPTO_WASM_BYTES__) {
        globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(root, "www/js/crypto/crypto.wasm")).toString("base64");
    }
    const C = await imp("www/js/crypto/crypto.js");
    await C.cryptoReady;
    const tryDec = (cipher, pwd) => { try { return C.decryptData(cipher, pwd); } catch { return null; } };

    const FOLDER = "application/vnd.google-apps.folder";
    const EMAIL = "totp-rotate@example.com";
    const OLD_MASTER = "OldMaster123";
    const NEW_MASTER = "NewMaster456";
    const OLD_FP = "11111111-aaaa-4ccc-8ddd-111111111111";
    const NEW_FP = "22222222-bbbb-4ccc-8ddd-222222222222";
    const origTotp = {
        enabled: true,
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        digits: 6,
        period: 30,
    };
    const origSettings = {
        session_timeout_seconds: 600,
        app_theme: "Dark",
        totp: origTotp,
    };
    const meta = (type) => ({
        DateTimeCreated: "2025-01-01T00:00",
        DateTimeModified: "2025-01-02T00:00",
        CreationMethod: type === "richtext" ? "new" : "app",
        FileType: type,
    });

    const beforeTree = [
        { id: "a1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "a2", name: "Config", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a3", name: "Entries", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a4", name: "Recovery", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a5", name: "config.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER), appProperties: meta("config") },
        { id: "a6", name: "settings.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify(origSettings), OLD_FP), appProperties: meta("settings") },
        { id: "a7", name: "recovery-a1", parents: ["a4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"), appProperties: meta("recovery") },
        { id: "a8", name: "totp-note", parents: ["a3"], mimeType: "text/plain", content: C.encryptData("<div>Protected by 2FA</div>", OLD_FP), appProperties: meta("richtext") },
    ];
    const setupTree = [
        { id: "n1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "n2", name: "Config", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n3", name: "Entries", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n4", name: "Recovery", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n5", name: "config.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: NEW_FP }), NEW_MASTER), appProperties: meta("config") },
        { id: "n6", name: "settings.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP), appProperties: meta("settings") },
        { id: "n7", name: "recovery-n1", parents: ["n4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"), appProperties: meta("recovery") },
    ];

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotes-totp-rotate-"));
    try {
        const driveFile = path.join(tmpDir, "drive.json");
        const setupFile = path.join(tmpDir, "setup.json");
        const runDir = path.join(tmpDir, "run");
        fs.mkdirSync(runDir);
        fs.writeFileSync(driveFile, JSON.stringify(beforeTree));
        fs.writeFileSync(setupFile, JSON.stringify(setupTree));

        const cliPath = path.join(root, "www", "enotesmgr-export-cli.js");
        const fakeFetch = path.join(root, "tests", "cli", "fakefetch.cjs");
        const stdin = `GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\nNEWTOKEN\n${NEW_MASTER}\n`;
        const res = spawnSync(process.execPath, ["-r", fakeFetch, cliPath, "-m", "rotate"], {
            cwd: runDir,
            input: stdin,
            encoding: "utf8",
            timeout: 2 * 60 * 1000,
            env: {
                ...process.env,
                FAKE_DRIVE: driveFile,
                FAKE_EMAIL: EMAIL,
                FAKE_SETUP_TREE: setupFile,
            },
        });
        const out = (res.stdout || "") + (res.stderr || "");
        ok(
            res.status === 0 && out.includes(`Rotation finished for ${EMAIL}`),
            `-m rotate exited 0 and completed for ${EMAIL}` + (res.status === 0 ? "" : `: ${out.slice(-500)}`)
        );
        ok(
            [origTotp.secret, OLD_FP, NEW_FP, OLD_MASTER, NEW_MASTER].every((s) => !out.includes(s)),
            "-m rotate output did not leak TOTP secret or passwords"
        );

        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const rotatedSettingsFile = afterTree.find((f) => f.id === "n6" && f.name === "settings.json");
        ok(Boolean(rotatedSettingsFile), "rotated settings.json exists in new Config folder");
        ok(
            rotatedSettingsFile && tryDec(rotatedSettingsFile.content, OLD_FP) === null,
            "rotated settings.json cannot be decrypted with old file_password"
        );

        const decryptedSettingsRaw = rotatedSettingsFile ? tryDec(rotatedSettingsFile.content, NEW_FP) : null;
        const rotatedSettings = decryptedSettingsRaw ? JSON.parse(decryptedSettingsRaw) : null;
        const expectedRotatedSettings = { ...origSettings, device_epoch: (Number(origSettings.device_epoch) || 0) + 1 };
        ok(
            rotatedSettings !== null && JSON.stringify(rotatedSettings) === JSON.stringify(expectedRotatedSettings),
            "rotated settings.json decrypts under new file_password, preserves settings verbatim, and bumps device_epoch +1"
        );
        ok(
            rotatedSettings?.totp && JSON.stringify(rotatedSettings.totp) === JSON.stringify(origTotp),
            "rotated settings.json preserves totp block verbatim ({enabled, secret, digits, period})"
        );

        const rfcTimeMs = 1234567890 * 1000;
        const rfcValid = rotatedSettings?.totp
            ? await T.verifyTotp(rotatedSettings.totp.secret, "005924", {
                timeMs: rfcTimeMs,
                period: rotatedSettings.totp.period,
                digits: rotatedSettings.totp.digits,
            })
            : false;
        const nowMs = Date.now();
        const liveCode = rotatedSettings?.totp
            ? await T.computeTotp(rotatedSettings.totp.secret, nowMs, {
                period: rotatedSettings.totp.period,
                digits: rotatedSettings.totp.digits,
            })
            : "";
        const liveValid = rotatedSettings?.totp
            ? await T.verifyTotp(rotatedSettings.totp.secret, liveCode, {
                timeMs: nowMs,
                period: rotatedSettings.totp.period,
                digits: rotatedSettings.totp.digits,
            })
            : false;
        ok(
            rfcValid && liveValid,
            "preserved TOTP secret verifies RFC 6238 Appendix B vector (005924) and live TOTP code after -m rotate"
        );

        const rotatedNote = afterTree.find((f) => f.parents.includes("n3") && f.name === "totp-note");
        ok(
            Boolean(rotatedNote) &&
            tryDec(rotatedNote.content, OLD_FP) === null &&
            tryDec(rotatedNote.content, NEW_FP) === "<div>Protected by 2FA</div>",
            "vault note also re-encrypted cleanly under new file_password"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

console.log(failures ? `\n${failures} FAILURE(S)` : "\nALL PASSED");
process.exitCode = failures ? 1 : 0;
