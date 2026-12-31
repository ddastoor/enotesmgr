// Phase 3 Wave 1 pure library unit tests:
// - www/js/lib/totp.js (HMAC SHA-1 / SHA-256 / SHA-512 RFC 6238 vectors, parseOtpAuthUri)
// - www/js/lib/qr.js (MAX_QR_UTF8_BYTES, renderQrSvg custom ariaLabel)
// - www/js/lib/smartNote.js (safe URL/UPI/Maps, TOTP lines, Luhn/cards, Wi-Fi QR,
//   Quick-Copy line actions, Login Combo, wiki-links/backlinks, Read-Only tokenizer)
// Usage: node tests/phase3-wave1.test.mjs

import fs from "fs";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const imp = (p) => import(pathToFileURL(path.join(root, p)).href);

let passed = 0;
let failures = 0;
const ok = (cond, msg) => {
    if (cond) {
        passed++;
        console.log("  PASS " + msg);
    } else {
        failures++;
        console.log("  FAIL " + msg);
    }
};

const T = await imp("www/js/lib/totp.js");
const Q = await imp("www/js/lib/qr.js");
const S = await imp("www/js/lib/smartNote.js");

// ============================================================================
// 1. TOTP: RFC 6238 SHA-1 / SHA-256 / SHA-512 vectors & verifyTotp
// ============================================================================
console.log("TOTP multi-algorithm RFC 6238 vectors (www/js/lib/totp.js)");
{
    const enc = (str) => T.base32Encode(new TextEncoder().encode(str));
    const SECRET_SHA1 = enc("12345678901234567890");
    const SECRET_SHA256 = enc("12345678901234567890123456789012");
    const SECRET_SHA512 = enc("1234567890123456789012345678901234567890123456789012345678901234");

    // RFC 6238 Appendix B official 8-digit test vectors
    const rfc6238 = [
        [59, "94287082", "46119246", "90693936"],
        [1111111109, "07081804", "68084774", "25091201"],
        [1111111111, "14050471", "67062674", "99943326"],
        [1234567890, "89005924", "91819424", "93441116"],
        [2000000000, "69279037", "90698825", "38618901"],
        [20000000000, "65353130", "77737706", "47863826"],
    ];

    for (const [sec, expSha1, expSha256, expSha512] of rfc6238) {
        const ts = sec * 1000;
        const got1Legacy = await T.computeTotp(SECRET_SHA1, ts, { period: 30, digits: 8 });
        const got1Obj = await T.computeTotp(SECRET_SHA1, { timestampMs: ts, period: 30, digits: 8, algorithm: "SHA1" });
        const got256 = await T.computeTotp(SECRET_SHA256, { timestampMs: ts, period: 30, digits: 8, algorithm: "SHA256" });
        const got256Dash = await T.computeTotp(SECRET_SHA256, ts, { period: 30, digits: 8, algorithm: "SHA-256" });
        const got512 = await T.computeTotp(SECRET_SHA512, { timestampMs: ts, period: 30, digits: 8, algorithm: "SHA512" });
        const got512Dash = await T.computeTotp(SECRET_SHA512, ts, { period: 30, digits: 8, algorithm: "SHA-512" });

        ok(got1Legacy === expSha1 && got1Obj === expSha1, `RFC 6238 SHA1 t=${sec}s -> ${got1Obj}`);
        ok(got256 === expSha256 && got256Dash === expSha256, `RFC 6238 SHA256/SHA-256 t=${sec}s -> ${got256}`);
        ok(got512 === expSha512 && got512Dash === expSha512, `RFC 6238 SHA512/SHA-512 t=${sec}s -> ${got512}`);
    }

    // verifyTotp with SHA256 and SHA512 + timestampMs/timeMs + cross-algorithm rejection
    const ts = 1234567890 * 1000;
    ok(
        await T.verifyTotp(SECRET_SHA256, "91819424", { timestampMs: ts, digits: 8, period: 30, algorithm: "SHA-256", window: 0 }),
        "verifyTotp accepts valid SHA-256 code with timestampMs"
    );
    ok(
        await T.verifyTotp(SECRET_SHA512, "93441116", { timeMs: ts, digits: 8, period: 30, algorithm: "SHA512", window: 0 }),
        "verifyTotp accepts valid SHA512 code with timeMs"
    );
    ok(
        !(await T.verifyTotp(SECRET_SHA256, "91819424", { timestampMs: ts, digits: 8, period: 30, algorithm: "SHA1", window: 1 })),
        "verifyTotp rejects SHA-256 code when verified under SHA1"
    );

    // Unsupported algorithm throws
    for (const badAlgo of ["MD5", "SHA384", "BLAKE2"]) {
        let threwCompute = false;
        let threwVerify = false;
        try { await T.computeTotp(SECRET_SHA1, { timestampMs: ts, algorithm: badAlgo }); } catch { threwCompute = true; }
        try { await T.verifyTotp(SECRET_SHA1, "123456", { timestampMs: ts, algorithm: badAlgo }); } catch { threwVerify = true; }
        ok(threwCompute && threwVerify, `computeTotp and verifyTotp reject unsupported algorithm ${badAlgo}`);
    }
}

// ============================================================================
// 2. TOTP: parseOtpAuthUri
// ============================================================================
console.log("parseOtpAuthUri (www/js/lib/totp.js)");
{
    const built = T.buildOtpAuthUri({
        email: "alice+dev@example.com",
        secret: "JBSWY3DPEHPK3PXP",
        issuer: "eNotesMgr",
        period: 60,
        digits: 8,
        algorithm: "SHA-256",
    });
    const parsedBuilt = T.parseOtpAuthUri(built);
    ok(
        parsedBuilt !== null &&
        parsedBuilt.label === "alice+dev@example.com" &&
        parsedBuilt.issuer === "eNotesMgr" &&
        parsedBuilt.secret === "JBSWY3DPEHPK3PXP" &&
        parsedBuilt.digits === 8 &&
        parsedBuilt.period === 60 &&
        parsedBuilt.algorithm === "SHA256",
        "buildOtpAuthUri -> parseOtpAuthUri round-trips cleanly"
    );

    // Issuer derived from label prefix when query param omitted
    const fromPrefix = T.parseOtpAuthUri("otpauth://totp/GitHub:octocat%40github.com?secret=jbsw-y3dp-ehpk-3pxp====");
    ok(
        fromPrefix !== null &&
        fromPrefix.issuer === "GitHub" &&
        fromPrefix.label === "octocat@github.com" &&
        fromPrefix.secret === "JBSWY3DPEHPK3PXP" &&
        fromPrefix.digits === 6 &&
        fromPrefix.period === 30 &&
        fromPrefix.algorithm === "SHA1",
        "parseOtpAuthUri extracts issuer from label prefix and normalizes Base32 secret"
    );

    // Clamping digits [6..8] and period [15..120], normalizing SHA-512
    const clampedLow = T.parseOtpAuthUri("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&digits=4&period=5&algorithm=sha-512");
    ok(
        clampedLow !== null &&
        clampedLow.digits === 6 &&
        clampedLow.period === 15 &&
        clampedLow.algorithm === "SHA512",
        "parseOtpAuthUri clamps low digits (4->6), low period (5->15), normalizes sha-512->SHA512"
    );

    const clampedHigh = T.parseOtpAuthUri("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&digits=12&period=999&algorithm=SHA-256");
    ok(
        clampedHigh !== null &&
        clampedHigh.digits === 8 &&
        clampedHigh.period === 120 &&
        clampedHigh.algorithm === "SHA256",
        "parseOtpAuthUri clamps high digits (12->8), high period (999->120), normalizes SHA-256->SHA256"
    );

    // Strict rejections
    const badUris = [
        "otpauth://hotp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&counter=1",
        "https://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP",
        "javascript:alert(1)",
        "otpauth://totp/GitHub:alice",
        "otpauth://totp/GitHub:alice?secret=",
        "otpauth://totp/GitHub:alice?secret=NOT-VALID-0189!",
        "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
        "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA384",
        "otpauth://totp:80/GitHub:alice?secret=JBSWY3DPEHPK3PXP",
        "otpauth://user@totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP\nInjected",
        "otpauth://totp/%ZZ?secret=JBSWY3DPEHPK3PXP",
        "",
        null,
        undefined,
        12345,
    ];
    for (const bad of badUris) {
        ok(T.parseOtpAuthUri(bad) === null, `parseOtpAuthUri rejects ${JSON.stringify(bad)}`);
    }
}

// ============================================================================
// 3. QR Code: MAX_QR_UTF8_BYTES & renderQrSvg custom ariaLabel
// ============================================================================
console.log("QR constants and renderQrSvg ariaLabel (www/js/lib/qr.js)");
{
    ok(Q.MAX_QR_UTF8_BYTES === 213, "MAX_QR_UTF8_BYTES === 213");
    ok(Q.encodeQrMatrix("a".repeat(213)).version === 10, "encodeQrMatrix encodes exact 213-byte payload");
    let threw214 = false;
    try { Q.encodeQrMatrix("a".repeat(214)); } catch { threw214 = true; }
    ok(threw214, "encodeQrMatrix throws on 214-byte payload");

    // Lightweight DOM mock to verify renderQrSvg in Node without innerHTML
    const escapeXmlAttr = (s) =>
        String(s)
            .replace(/&/g, "&amp;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;");

    const prevDoc = globalThis.document;
    globalThis.document = {
        createElementNS(ns, tag) {
            const attrs = new Map();
            const children = [];
            return {
                namespaceURI: ns,
                tagName: tag,
                setAttribute(k, v) { attrs.set(k, String(v)); },
                getAttribute(k) { return attrs.get(k) ?? null; },
                appendChild(c) { children.push(c); return c; },
                children,
                toXmlString() {
                    const attrStr = Array.from(attrs.entries())
                        .map(([k, v]) => `${k}="${escapeXmlAttr(v)}"`)
                        .join(" ");
                    const inner = children.map((c) => c.toXmlString()).join("");
                    return `<${tag} ${attrStr}>${inner}</${tag}>`;
                },
            };
        },
    };
    try {
        const defaultSvg = Q.renderQrSvg("WIFI:T:WPA;S:Home;P:Pass;;");
        ok(
            defaultSvg.getAttribute("aria-label") === "TOTP QR code",
            "renderQrSvg defaults aria-label to 'TOTP QR code' for backward compatibility"
        );

        const customSvg = Q.renderQrSvg("WIFI:T:WPA;S:Home;P:Pass;;", {
            ariaLabel: "Wi-Fi QR code for Home",
            size: 180,
        });
        ok(
            customSvg.getAttribute("aria-label") === "Wi-Fi QR code for Home" &&
            customSvg.getAttribute("width") === "180",
            "renderQrSvg accepts custom ariaLabel and size"
        );

        const xssLabel = 'Wi-Fi "Guest" <script>alert(1)</script> & \n\tCo';
        const safeSvg = Q.renderQrSvg("WIFI:T:WPA;S:Guest;P:12345678;;", { ariaLabel: xssLabel });
        const serialized = safeSvg.toXmlString();
        ok(
            !safeSvg.getAttribute("aria-label").includes("\n") &&
            !safeSvg.getAttribute("aria-label").includes("\t") &&
            !serialized.includes("<script>") &&
            serialized.includes("&quot;Guest&quot;") &&
            serialized.includes("&lt;script&gt;"),
            "renderQrSvg strips control chars and safely serializes XML attribute metacharacters"
        );

        const fallbackSvg = Q.renderQrSvg("hi", { ariaLabel: "   \n\t  " });
        ok(
            fallbackSvg.getAttribute("aria-label") === "TOTP QR code",
            "renderQrSvg falls back to default aria-label on whitespace/control-only ariaLabel"
        );
    } finally {
        if (prevDoc === undefined) delete globalThis.document;
        else globalThis.document = prevDoc;
    }
}

// ============================================================================
// 4. parseSafeUrl, buildUpiUri, buildMapsUrl
// ============================================================================
console.log("Safe URL, UPI, and Maps builders (www/js/lib/smartNote.js)");
{
    ok(S.parseSafeUrl("https://example.com/login?next=1") === "https://example.com/login?next=1", "parseSafeUrl allows https:");
    ok(S.parseSafeUrl("http://localhost:8080/app") === "http://localhost:8080/app", "parseSafeUrl allows http:");
    ok(S.parseSafeUrl("mailto:alice@example.com") === "mailto:alice@example.com", "parseSafeUrl allows mailto:");
    ok(S.parseSafeUrl("tel:+91-9876543210") === "tel:+91-9876543210", "parseSafeUrl allows tel:");
    ok(S.parseSafeUrl("upi://pay?pa=alice%40okicici&cu=INR") === "upi://pay?pa=alice%40okicici&cu=INR", "parseSafeUrl allows upi:");

    const unsafeUrls = [
        "javascript:alert(1)",
        "  JaVaScRiPt:alert(1)  ",
        "java\tscript:alert(1)",
        "java\nscript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "data:image/svg+xml,<svg onload=alert(1)>",
        "blob:https://example.com/550e8400-e29b-41d4-a716-446655440000",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://",
        "http://",
        "mailto:",
        "mailto:not-an-email",
        "tel:",
        "tel:javascript:alert(1)",
        "upi://",
        "https://example.com/\x00evil",
        "https://example.com/\r\nSet-Cookie: a=b",
        "",
        null,
        undefined,
        42,
    ];
    for (const u of unsafeUrls) {
        ok(S.parseSafeUrl(u) === null, `parseSafeUrl rejects ${JSON.stringify(u)}`);
    }

    // buildUpiUri
    ok(
        S.buildUpiUri("alice@okicici") === "upi://pay?pa=alice%40okicici&cu=INR",
        "buildUpiUri builds INR payment URI for @okicici"
    );
    ok(
        S.buildUpiUri("9876543210@ybl", "Alice Store") === "upi://pay?pa=9876543210%40ybl&cu=INR&pn=Alice%20Store",
        "buildUpiUri appends encoded payee name when provided"
    );
    for (const validVpa of ["shop.1@paytm", "user_name-2@upi", "pay@axl", "account@sbi"]) {
        ok(S.buildUpiUri(validVpa) !== null, `buildUpiUri accepts valid VPA ${validVpa}`);
    }
    for (const badVpa of [
        "alice@gmail.com",
        "bob@yahoo.com",
        "carol@outlook.com",
        "dave@icloud.com",
        "eve@hotmail.com",
        "info@bank.co.in",
        "a@okicici",
        "alice@a",
        "alice@ok123",
        "alice",
        "alice@ok\nicici",
        "",
        null,
    ]) {
        ok(S.buildUpiUri(badVpa) === null, `buildUpiUri rejects non-VPA ${JSON.stringify(badVpa)}`);
    }

    // buildMapsUrl
    ok(
        S.buildMapsUrl("  221B Baker St, London  ") === "https://www.google.com/maps/search/?api=1&query=221B%20Baker%20St%2C%20London",
        "buildMapsUrl encodes trimmed address into Google Maps search URL"
    );
    ok(S.buildMapsUrl("   ") === null && S.buildMapsUrl(null) === null, "buildMapsUrl rejects empty/null input");
}

// ============================================================================
// 5. parseTotpLine
// ============================================================================
console.log("parseTotpLine (www/js/lib/smartNote.js)");
{
    const fromUriLine = S.parseTotpLine("Auth URI: otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8&period=60&algorithm=SHA256");
    ok(
        fromUriLine !== null &&
        fromUriLine.issuer === "GitHub" &&
        fromUriLine.label === "alice@example.com" &&
        fromUriLine.secret === "JBSWY3DPEHPK3PXP" &&
        fromUriLine.digits === 8 &&
        fromUriLine.period === 60 &&
        fromUriLine.algorithm === "SHA256" &&
        fromUriLine.raw.startsWith("otpauth://totp/"),
        "parseTotpLine parses embedded otpauth://totp URI"
    );

    for (const [line, expectedSecret] of [
        ["TOTP: JBSWY3DPEHPK3PXP", "JBSWY3DPEHPK3PXP"],
        ["2FA: JBSW Y3DP EHPK 3PXP", "JBSWY3DPEHPK3PXP"],
        ["OTP: jbsw-y3dp-ehpk-3pxp", "JBSWY3DPEHPK3PXP"],
        ["Authenticator: GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"],
        ["GitHub 2FA: ||JBSW Y3DP EHPK 3PXP||", "JBSWY3DPEHPK3PXP"],
    ]) {
        const res = S.parseTotpLine(line);
        ok(
            res !== null && res.secret === expectedSecret && res.digits === 6 && res.period === 30 && res.algorithm === "SHA1",
            `parseTotpLine parses "${line}"`
        );
    }

    for (const badLine of [
        "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1",
        "TOTP: SHORTSECRET",
        "2FA: backup-code",
        "2FA: 123456",
        "2FA: saved on hardware key",
        "Password: JBSWY3DPEHPK3PXP",
        "Notes: JBSWY3DPEHPK3PXP",
        "",
        null,
    ]) {
        ok(S.parseTotpLine(badLine) === null, `parseTotpLine rejects ${JSON.stringify(badLine)}`);
    }
}

// ============================================================================
// 6. Payment cards & Luhn validation
// ============================================================================
console.log("Luhn validation, card grouping, detection & typo scan (www/js/lib/smartNote.js)");
{
    ok(S.isValidLuhn("4111111111111111") === true, "isValidLuhn accepts valid Visa");
    ok(S.isValidLuhn("4111 1111 1111 1111") === true, "isValidLuhn accepts space-grouped Visa");
    ok(S.isValidLuhn("5555-5555-5555-4444") === true, "isValidLuhn accepts hyphen-grouped Mastercard");
    ok(S.isValidLuhn("378282246310005") === true, "isValidLuhn accepts valid 15-digit Amex");
    ok(S.isValidLuhn("4111111111111112") === false, "isValidLuhn rejects single-digit typo");
    ok(S.isValidLuhn("378282246310006") === false, "isValidLuhn rejects Amex typo");
    ok(S.isValidLuhn("411111111111111a") === false && S.isValidLuhn("") === false, "isValidLuhn rejects non-digits/empty");

    const amexFmt = S.formatCardGroups("3782-822463-10005");
    ok(
        amexFmt.formatted === "3782 822463 10005" && amexFmt.rawDigits === "378282246310005",
        "formatCardGroups formats Amex 15-digit as 4-6-5 and returns rawDigits"
    );
    const visaFmt = S.formatCardGroups("4111111111111111");
    ok(
        visaFmt.formatted === "4111 1111 1111 1111" && visaFmt.rawDigits === "4111111111111111",
        "formatCardGroups formats standard 16-digit as 4-4-4-4 and returns rawDigits"
    );
    const card19Fmt = S.formatCardGroups("4111111111111111123");
    ok(
        card19Fmt.formatted === "4111 1111 1111 1111 123" && card19Fmt.rawDigits === "4111111111111111123",
        "formatCardGroups formats 19-digit card cleanly"
    );

    const candVisa = S.detectCardCandidate("Visa: 4111-1111-1111-1111");
    ok(
        candVisa !== null && candVisa.rawDigits === "4111111111111111" && candVisa.luhnValid === true && candVisa.brand === "Visa",
        "detectCardCandidate detects labeled Visa card"
    );
    const candAmex = S.detectCardCandidate("3782 822463 10005");
    ok(
        candAmex !== null && candAmex.formatted === "3782 822463 10005" && candAmex.luhnValid === true && candAmex.brand === "Amex",
        "detectCardCandidate detects Amex 4-6-5 card"
    );
    const candTypo = S.detectCardCandidate("Credit Card: 4111111111111112");
    ok(
        candTypo !== null && candTypo.rawDigits === "4111111111111112" && candTypo.luhnValid === false,
        "detectCardCandidate detects card candidate with luhnValid=false on typo"
    );

    // Must ignore phones, dates, URLs, UUIDs, tokens, PAN card, template placeholders
    for (const nonCard of [
        "+91 98765 43210",
        "+1 4111 1111 1111 1111",
        "tel:+1411111111111111",
        "Phone: 4111 1111 1111 1112",
        "2026-12-27",
        "2026-12-27 14:30:00",
        "https://bank.example/cards/4111111111111111",
        "550e8400-e29b-41d4-a716-446655440000",
        "sk_live_4111111111111111",
        "tok-4111-1111-1111-1111",
        "PAN Card: 4111 1111 1111 1112",
        "Account / Card #: 0000 0000 0000 0000",
        "1234 5678 9012",
        "12345678901234567890",
    ]) {
        ok(S.detectCardCandidate(nonCard) === null, `detectCardCandidate ignores ${JSON.stringify(nonCard)}`);
    }

    // findInvalidLuhnCards multiline note test
    const noteBody = [
        "Visa: 4111 1111 1111 1111",              // L1 valid
        "Mastercard: 5555-5555-5555-4445",        // L2 INVALID
        "Amex: 3782 822463 10005",                // L3 valid
        "Amex Debit: 3782 822463 10006",          // L4 INVALID
        "PAN Card: 4111 1111 1111 1112",          // L5 excluded (PAN card)
        "Support Phone: +1 4111-1111-1111-1112",  // L6 excluded (phone)
        "Call +1 4111-1111-1111-1112 anytime",    // L7 excluded (+phone)
        "Order ID: 1234567890123456",             // L8 excluded (contiguous non-card ID)
        "PIN: 4242",                              // L9 excluded (short)
        "Date: 2026-12-27",                       // L10 excluded (date)
        "Account / Card #: 0000 0000 0000 0000",  // L11 excluded (placeholder)
        "4111 1111 1111 1112",                    // L12 INVALID (explicit 4-4-4-4)
        "RuPay: 6070931111111112",                // L13 check Luhn
        "https://example.com/4111-1111-1111-1112", // L14 excluded (URL)
    ].join("\n");

    const invalidList = S.findInvalidLuhnCards(noteBody);
    const lineNums = invalidList.map((x) => x.lineNum);
    ok(
        invalidList.length === 4 &&
        lineNums[0] === 2 &&
        lineNums[1] === 4 &&
        lineNums[2] === 12 &&
        lineNums[3] === 13,
        `findInvalidLuhnCards flags exact invalid lines [2,4,12,13] with zero false positives (got [${lineNums.join(",")}])`
    );
    ok(
        invalidList[0].masked === "•••• •••• •••• 4445" &&
        invalidList[0].rawDigits === "5555555555554445" &&
        !invalidList[0].masked.includes("5555"),
        "findInvalidLuhnCards masks all but last 4 digits"
    );
}

// ============================================================================
// 7. Wi-Fi block detection & QR payload escaping / 213B boundary
// ============================================================================
console.log("Wi-Fi QR payload escaping, 213B boundary & detectWifiBlock (www/js/lib/smartNote.js)");
{
    const special = S.buildWifiQrPayload({
        ssid: 'Cafe\\5G;Guest,1:2"ok"',
        password: 'p\\a;s,s:w"d',
        security: "WPA",
        hidden: true,
    });
    ok(
        special !== null &&
        special.payload === 'WIFI:T:WPA;S:Cafe\\\\5G\\;Guest\\,1\\:2\\"ok\\";P:p\\\\a\\;s\\,s\\:w\\"d;H:true;;' &&
        special.tooLong === false,
        "buildWifiQrPayload escapes \\, ;, ,, :, \" per ZXing Wi-Fi spec and appends H:true;"
    );

    const openWifi = S.buildWifiQrPayload({ ssid: "AirportFree", password: "", security: "nopass" });
    ok(
        openWifi !== null && openWifi.payload === "WIFI:T:nopass;S:AirportFree;;",
        "buildWifiQrPayload formats open nopass network cleanly"
    );

    // Exact 213-byte boundary ("WIFI:T:WPA;S:A;P:...;;" -> overhead is 19 bytes)
    const exactPass = "p".repeat(213 - "WIFI:T:WPA;S:A;P:;;".length);
    const atLimit = S.buildWifiQrPayload({ ssid: "A", password: exactPass });
    ok(
        atLimit.byteLength === 213 && atLimit.tooLong === false && Q.encodeQrMatrix(atLimit.payload).version === 10,
        "buildWifiQrPayload accepts exact 213 UTF-8 byte boundary and encodes in QR v10"
    );

    const overLimit = S.buildWifiQrPayload({ ssid: "A", password: exactPass + "x" });
    ok(
        overLimit.byteLength === 214 && overLimit.tooLong === true,
        "buildWifiQrPayload flags 214 UTF-8 bytes as tooLong: true"
    );

    // Multibyte UTF-8 check (3-byte emoji/symbol in SSID)
    const utf8Wifi = S.buildWifiQrPayload({ ssid: "Café✓", password: "pass" });
    ok(
        utf8Wifi.byteLength === new TextEncoder().encode(utf8Wifi.payload).length &&
        utf8Wifi.byteLength > utf8Wifi.payload.length,
        "buildWifiQrPayload counts UTF-8 bytes rather than UTF-16 code units"
    );

    // detectWifiBlock variants
    const w1 = S.detectWifiBlock(["Wi-Fi: HomeFiber", "Password: MySecretPassword"]);
    ok(
        w1 !== null && w1.ssid === "HomeFiber" && w1.password === "MySecretPassword" &&
        w1.payload === "WIFI:T:WPA;S:HomeFiber;P:MySecretPassword;;" && !w1.tooLong,
        "detectWifiBlock detects Wi-Fi: + Password:"
    );

    const w2 = S.detectWifiBlock("Network: Office5G\nKey: CorpKey!9\nSecurity: WEP\nHidden: yes");
    ok(
        w2 !== null && w2.ssid === "Office5G" && w2.password === "CorpKey!9" &&
        w2.security === "WEP" && w2.hidden === true &&
        w2.payload === "WIFI:T:WEP;S:Office5G;P:CorpKey!9;H:true;;",
        "detectWifiBlock detects Network: + Key: + Security + Hidden from multiline string"
    );

    const w3 = S.detectWifiBlock([
        { label: "SSID", value: "GuestNet" },
        { label: "Pass", value: "welcome123" },
    ]);
    ok(w3 !== null && w3.ssid === "GuestNet" && w3.password === "welcome123", "detectWifiBlock works with Quick-Copy row objects");

    ok(
        S.detectWifiBlock(["Website: https://example.com", "Password: secret"]) === null &&
        S.detectWifiBlock(["SSID: OnlySsid"]) === null,
        "detectWifiBlock returns null when SSID or Password is missing"
    );
}

// ============================================================================
// 8. extractLineActions & detectLoginCombo
// ============================================================================
console.log("extractLineActions and detectLoginCombo (www/js/lib/smartNote.js)");
{
    const aUrl = S.extractLineActions("Website: https://github.com/login");
    ok(aUrl.length === 1 && aUrl[0].type === "open" && aUrl[0].label === "Open" && aUrl[0].href === "https://github.com/login", "extractLineActions emits open for https URL");

    const aXss = S.extractLineActions("Website: javascript:alert(1)");
    ok(aXss.length === 0, "extractLineActions emits zero actions for javascript: URI");

    const aBlob = S.extractLineActions("Website: blob:https://x.com/1");
    ok(aBlob.length === 0, "extractLineActions emits zero actions for blob:https:// URI");

    const aData = S.extractLineActions("Website: data:text/html,alice@example.com");
    ok(aData.length === 0, "extractLineActions emits zero actions for data: URI");

    const aEmptyUrl = S.extractLineActions("Website: https://");
    ok(aEmptyUrl.length === 0, "extractLineActions ignores empty template placeholder https://");

    const aMail = S.extractLineActions("Email: support@example.com.");
    ok(aMail.length === 1 && aMail[0].type === "mail" && aMail[0].href === "mailto:support@example.com", "extractLineActions emits mail for email address");

    const aCallLabeled = S.extractLineActions("Support Phone: 1800-123-4567");
    ok(aCallLabeled.length === 1 && aCallLabeled[0].type === "call" && aCallLabeled[0].href === "tel:18001234567", "extractLineActions emits call for phone-labeled number");

    const aCallIntl = S.extractLineActions("Emergency: +91 98765 43210");
    ok(aCallIntl.length === 1 && aCallIntl[0].type === "call" && aCallIntl[0].href === "tel:+919876543210", "extractLineActions emits call for explicit +country number");

    const aUpiLabel = S.extractLineActions("UPI: merchant@okicici");
    ok(
        aUpiLabel.length === 1 && aUpiLabel[0].type === "upi" && aUpiLabel[0].vpa === "merchant@okicici" &&
        aUpiLabel[0].href === "upi://pay?pa=merchant%40okicici&cu=INR",
        "extractLineActions emits upi for UPI-labeled VPA"
    );

    const aUpiPlain = S.extractLineActions("Pay 9876543210@ybl for groceries");
    ok(aUpiPlain.length === 1 && aUpiPlain[0].type === "upi" && aUpiPlain[0].vpa === "9876543210@ybl", "extractLineActions emits upi for unlabeled handle without dot");

    const aUpiUri = S.extractLineActions("upi://pay?pa=cafe@paytm&pn=Cafe&cu=INR");
    ok(aUpiUri.length === 1 && aUpiUri[0].type === "upi" && aUpiUri[0].vpa === "cafe@paytm", "extractLineActions emits upi for upi:// URI");

    const aSsh = S.extractLineActions("SSH: root@localhost");
    ok(aSsh.length === 0, "extractLineActions does not misclassify SSH root@localhost as UPI");

    const aMaps = S.extractLineActions("Address: 1600 Amphitheatre Pkwy, Mountain View");
    ok(
        aMaps.length === 1 && aMaps[0].type === "maps" && aMaps[0].label === "Maps" &&
        aMaps[0].href.startsWith("https://www.google.com/maps/search/?api=1&query="),
        "extractLineActions emits maps for Address: label"
    );

    const aVenue = S.extractLineActions("", { label: "Venue", value: "Taj Mahal, Agra" });
    ok(aVenue.length === 1 && aVenue[0].type === "maps", "extractLineActions emits maps for Venue via options");

    const aTotpUri = S.extractLineActions("otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub");
    ok(
        aTotpUri.length === 1 && aTotpUri[0].type === "totp" && aTotpUri[0].spec.secret === "JBSWY3DPEHPK3PXP",
        "extractLineActions emits only totp (not spurious mail) for otpauth:// URI containing email"
    );

    const aTotpLine = S.extractLineActions("2FA: JBSW Y3DP EHPK 3PXP");
    ok(aTotpLine.length === 1 && aTotpLine[0].type === "totp" && aTotpLine[0].spec.secret === "JBSWY3DPEHPK3PXP", "extractLineActions emits totp for 2FA Base32 line");

    // detectLoginCombo
    const combo1 = S.detectLoginCombo([
        { label: "Website", value: "https://portal.example.com/login", isSecret: false },
        { label: "Username", value: "alice@example.com", isSecret: false },
        { label: "Password", value: "S3cr3t!Pass", isSecret: true },
    ]);
    ok(
        combo1 !== null && combo1.url === "https://portal.example.com/login" &&
        combo1.password === "S3cr3t!Pass" && combo1.username === "alice@example.com",
        "detectLoginCombo detects URL + Password + Username"
    );

    // Compatible with main.js Quick-Copy row shape (valueMasked) and missing username
    const combo2 = S.detectLoginCombo([
        { kind: "plain", fullText: "https://app.example.com", hasSecret: false },
        { kind: "kv", label: "Access Code", value: "xyz-987-secret", valueMasked: true },
    ]);
    ok(
        combo2 !== null && combo2.url === "https://app.example.com/" &&
        combo2.password === "xyz-987-secret" && combo2.username === "",
        "detectLoginCombo detects plain URL + masked secret row with empty username"
    );

    // Rejects unsafe URL or unedited placeholder password
    ok(
        S.detectLoginCombo([
            { label: "Website", value: "javascript:alert(1)", isSecret: false },
            { label: "Password", value: "realpass", isSecret: true },
        ]) === null,
        "detectLoginCombo rejects unsafe javascript: URL"
    );
    ok(
        S.detectLoginCombo([
            { label: "Website", value: "blob:https://example.com/123", isSecret: false },
            { label: "Password", value: "realpass", isSecret: true },
        ]) === null,
        "detectLoginCombo rejects unsafe blob:https:// URL"
    );
    ok(
        S.detectLoginCombo([
            { label: "Website", value: "https://example.com", isSecret: false },
            { label: "Password", value: "••••••••••••", isSecret: true },
        ]) === null,
        "detectLoginCombo ignores unedited bullet placeholder password"
    );
    ok(
        S.detectLoginCombo([{ label: "Website", value: "https://example.com", isSecret: false }]) === null,
        "detectLoginCombo returns null when no password/secret row is present"
    );
}

// ============================================================================
// 9. Wiki-links & Backlinks
// ============================================================================
console.log("Wiki-links, target resolution, backlinks & rename (www/js/lib/smartNote.js)");
{
    const sample = "See [[Bank Info]], [[ Wi-Fi ]], [[bank info]], [[]], [[   ]], [[a]], [[Outer [[Inner]]]], [[[Triple]]], [[line1\nline2]]";
    const links = S.extractWikiLinks(sample);
    ok(
        links.length === 3 && links[0] === "Bank Info" && links[1] === "Wi-Fi" && links[2] === "a",
        `extractWikiLinks parses valid links, trims, deduplicates case-insensitively, rejects empty/nested/multiline (got ${JSON.stringify(links)})`
    );

    const exact120 = "x".repeat(120);
    const over121 = "y".repeat(121);
    ok(
        S.extractWikiLinks(`[[${exact120}]] [[${over121}]]`).length === 1 &&
        S.extractWikiLinks(`[[${exact120}]]`)[0] === exact120,
        "extractWikiLinks accepts 120-char target and rejects 121-char target"
    );

    const files = [
        { id: "f1", name: "Bank Info" },
        { id: "f2", name: "Home Wi-Fi" },
    ];
    ok(S.resolveWikiTarget("  bank info ", files)?.id === "f1", "resolveWikiTarget matches case-insensitively with whitespace trimming");
    ok(S.resolveWikiTarget("Missing Note", files) === null, "resolveWikiTarget returns null for missing note");

    const notes = [
        { id: "n1", name: "Bank Info", text: "Self link [[Bank Info]] should not count." },
        { id: "n2", name: "Monthly Budget", text: "Check [[bank info]] and [[Home Wi-Fi]]." },
        { id: "n3", name: "Travel Plan", content: "Backup card in [[Bank Info]]." },
        { id: "n4", name: "Unrelated", plainText: "Nothing here." },
    ];
    const bl = S.findBacklinks("Bank Info", notes);
    ok(
        bl.length === 2 && bl[0].id === "n2" && bl[1].id === "n3",
        "findBacklinks finds all referencing notes case-insensitively and excludes self-links"
    );

    const renamed = S.replaceWikiLinksInText(
        "Links: [[Bank Info]], [[ bank info ]], [[Other]]",
        "Bank Info",
        "HDFC $100 Account"
    );
    ok(
        renamed === "Links: [[HDFC $100 Account]], [[HDFC $100 Account]], [[Other]]",
        "replaceWikiLinksInText renames matching links case-insensitively without $ replacement bugs"
    );
    ok(
        S.replaceWikiLinksInText("Keep [[Old]]", "Old", "Bad[Name]") === "Keep [[Old]]",
        "replaceWikiLinksInText refuses invalid bracket characters in newName"
    );
}

// ============================================================================
// 10. tokenizeReadOnlyText
// ============================================================================
console.log("tokenizeReadOnlyText lossless safe tokenization (www/js/lib/smartNote.js)");
{
    const verifyLossless = (input, label) => {
        const segs = S.tokenizeReadOnlyText(input);
        const joined = segs.map((x) => x.raw).join("");
        ok(joined === input, `tokenizeReadOnlyText lossless round-trip: ${label}`);
        return segs;
    };

    const rich = "Visit (https://en.wikipedia.org/wiki/Foo_(bar)), mail alice@example.com., pay shop@okicici. or upi://pay?pa=cafe@ybl&cu=INR, see [[Bank Info]], and otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub!";
    const segs = verifyLossless(rich, "mixed URL, email, UPI, wiki, otpauth");
    const nonText = segs.filter((s) => s.type !== "text");
    ok(
        nonText.length === 6 &&
        nonText[0].type === "url" && nonText[0].raw === "https://en.wikipedia.org/wiki/Foo_(bar)" &&
        nonText[1].type === "mailto" && nonText[1].raw === "alice@example.com" && nonText[1].href === "mailto:alice@example.com" &&
        nonText[2].type === "upi" && nonText[2].raw === "shop@okicici" && nonText[2].href === "upi://pay?pa=shop%40okicici&cu=INR" &&
        nonText[3].type === "upi" && nonText[3].raw === "upi://pay?pa=cafe@ybl&cu=INR" &&
        nonText[4].type === "wiki" && nonText[4].target === "Bank Info" &&
        nonText[5].type === "totp" && nonText[5].totp.secret === "JBSWY3DPEHPK3PXP",
        "tokenizeReadOnlyText extracts all 6 ordered token types accurately with balanced parens and no email leak from otpauth"
    );

    const xssInput = "Try javascript:alert(1) or data:text/html,<script>alert(1)</script> or vbscript:msgbox(1) or blob:https://x.com/1";
    const xssSegs = verifyLossless(xssInput, "XSS payloads stay plain text");
    ok(
        xssSegs.length === 1 && xssSegs[0].type === "text",
        "tokenizeReadOnlyText never turns javascript:/data:/vbscript:/blob: into clickable tokens"
    );

    const multiTotp = "TOTP: JBSW Y3DP EHPK 3PXP\n2FA: GEZDGNBVGY3TQOJQ\nSSH: root@localhost\nPkg: react@18.2.0";
    const mtSegs = verifyLossless(multiTotp, "consecutive TOTP lines + localhost + semver");
    const mtNonText = mtSegs.filter((s) => s.type !== "text");
    ok(
        mtNonText.length === 2 &&
        mtNonText[0].type === "totp" && mtNonText[0].totp.secret === "JBSWY3DPEHPK3PXP" &&
        mtNonText[1].type === "totp" && mtNonText[1].totp.secret === "GEZDGNBVGY3TQOJQ",
        "tokenizeReadOnlyText tokenizes consecutive labeled TOTP lines and leaves root@localhost & react@18.2.0 as text"
    );

    ok(S.tokenizeReadOnlyText("").length === 0, "tokenizeReadOnlyText returns [] for empty string");
}

// ============================================================================
// 11. Guardrail checks (zero innerHTML, zero bare product name)
// ============================================================================
console.log("Guardrails: zero innerHTML and zero bare product name across Wave 1 files");
{
    const libFiles = ["www/js/lib/totp.js", "www/js/lib/qr.js", "www/js/lib/smartNote.js"];
    for (const rel of libFiles) {
        const src = fs.readFileSync(path.join(root, rel), "utf8");
        ok(!/\binnerHTML\b/.test(src), `${rel} contains zero innerHTML references`);
    }

    const allWave1Files = [...libFiles, "tests/phase3-wave1.test.mjs"];
    const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b", "i");
    for (const rel of allWave1Files) {
        const src = fs.readFileSync(path.join(root, rel), "utf8");
        ok(!bareNameRe.test(src), `${rel} contains zero bare product-name typos`);
    }
}

console.log(`\nSUMMARY: ${passed} passed, ${failures} failed (${passed + failures} total)`);
process.exitCode = failures ? 1 : 0;
