// Pure Node 22 unit tests for eNotesMgr Phase 6 Wave A libraries:
// - www/js/lib/authenticatorHub.js (#10 2FA Authenticator Hub)
// - www/js/lib/noteFilters.js (#11 Smart Filter Pills)
// - www/js/lib/homeDashboard.js (#21 Home / Landing Dashboard)
// - www/js/lib/noteTools.js (#24 Reusable Checklists helpers)
// - www/js/lib/storageAnalyzer.js (#23 Vault Storage Analyzer & Media Compressor)
// - www/js/lib/emergencyBinder.js (#22 Multi-Note Encrypted Emergency Family Binder
//   with real crypto.wasm Argon2id + XSalsa20-Poly1305 VM round-trip & strict CSP audit)
//
// Usage: node tests/phase6-waveA.test.mjs

import fs from "fs";
import path from "path";
import vm from "vm";
import { fileURLToPath, pathToFileURL } from "url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const imp = (rel) => import(pathToFileURL(path.join(root, rel)).href);

let failures = 0;
let passed = 0;
function ok(cond, msg) {
    if (cond) {
        passed++;
        console.log(`  PASS ${msg}`);
    } else {
        failures++;
        console.log(`  FAIL ${msg}`);
    }
}

const AuthHub = await imp("www/js/lib/authenticatorHub.js");
const Filters = await imp("www/js/lib/noteFilters.js");
const HomeDash = await imp("www/js/lib/homeDashboard.js");
const NoteTools = await imp("www/js/lib/noteTools.js");
const Storage = await imp("www/js/lib/storageAnalyzer.js");
const Binder = await imp("www/js/lib/emergencyBinder.js");
const DD = await imp("www/js/lib/deadDrop.js");
const Sensitive = await imp("www/js/lib/sensitiveNote.js");

const RFC_SHA1_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
const TEST_SECRET_2 = "JBSWY3DPEHPK3PXP";
const TEST_SECRET_3 = "MFRGGZDFMZTWQ2LK";

// ============================================================================
// 1. authenticatorHub.js (#10)
// ============================================================================
console.log("1. authenticatorHub.js (www/js/lib/authenticatorHub.js)");
{
    const lockedEnvelope = Sensitive.wrapSensitive("fake-encrypted-payload");
    const entries = [
        { id: "n1", name: "GitHub Login", meta: { FileType: "richtext" } },
        { id: "n2", name: "AWS Console", meta: { FileType: "richtext" } },
        { id: "n3", name: "Locked Vault Key", meta: { FileType: "richtext", Sensitive: "yes" } },
        { id: "n4", name: "Smuggled Envelope", meta: { FileType: "richtext" } },
        { id: "n5", name: "Photo.jpg", meta: { FileType: "image", CreationMethod: "upload" } },
        { id: "n6", name: "Unlocked Sensitive 2FA", meta: { FileType: "richtext", Sensitive: "yes" } },
    ];

    const ramNoteTexts = new Map([
        [
            "n1",
            `<div>Website: https://github.com</div>
             <div>2FA: otpauth://totp/GitHub:alice@example.com?secret=${RFC_SHA1_SECRET}&issuer=GitHub&digits=6&period=30</div>
             <div>Duplicate: otpauth://totp/GitHub:alice@example.com?secret=${RFC_SHA1_SECRET}&issuer=GitHub&digits=6&period=30</div>`,
        ],
        [
            "n2",
            `<div>AWS 2FA: ${TEST_SECRET_2}</div>`,
        ],
        // Even if ramNoteTexts somehow had ciphertext or plaintext for a marked-sensitive entry, MUST be skipped!
        [
            "n3",
            `<div>otpauth://totp/Leaked:secret@example.com?secret=${TEST_SECRET_3}&issuer=Leaked</div>`,
        ],
        ["n4", lockedEnvelope],
        ["n5", "data:image/jpeg;base64,/9j/4AAQSkZJRg=="],
    ]);

    // Case A: Without activeUnlockedNote -> strictly skips n3, n4, n5, n6
    const collected = AuthHub.collectAuthenticatorEntries({ entries, ramNoteTexts });
    ok(collected.length === 2, `collects 2 deduplicated TOTP entries from normal notes (got ${collected.length})`);
    ok(
        !collected.some((x) => x.noteId === "n3" || x.noteId === "n4" || x.noteId === "n5"),
        "strictly excludes marked-sensitive notes, sensitive envelopes, and media files"
    );
    ok(
        collected[0].issuer === "AWS" && collected[1].issuer === "GitHub",
        `sorts entries alphabetically by issuer/noteName (${collected.map((x) => x.issuer).join(", ")})`
    );
    ok(
        collected[1].account === "alice@example.com" &&
            collected[1].noteName === "GitHub Login" &&
            collected[1].isFromSensitive === false &&
            !collected[1].id.includes(RFC_SHA1_SECRET),
        "populates issuer/account/noteName/isFromSensitive and never leaks raw Base32 secret in id"
    );

    // Case B: activeUnlockedNote with isUnlocked: false -> strictly rejected!
    const rejectedLocked = AuthHub.collectAuthenticatorEntries({
        entries,
        ramNoteTexts,
        activeUnlockedNote: {
            id: "n6",
            name: "Unlocked Sensitive 2FA",
            html: `<div>otpauth://totp/Bank:me@bank.com?secret=${TEST_SECRET_3}&issuer=Bank</div>`,
            isSensitive: true,
            isUnlocked: false,
        },
    });
    ok(rejectedLocked.length === 2, "rejects activeUnlockedNote when isUnlocked is false");

    // Case C: activeUnlockedNote carrying sensitive envelope -> strictly rejected!
    const rejectedEnvelope = AuthHub.collectAuthenticatorEntries({
        entries,
        ramNoteTexts,
        activeUnlockedNote: {
            id: "n6",
            name: "Unlocked Sensitive 2FA",
            html: lockedEnvelope,
            isSensitive: true,
            isUnlocked: true,
        },
    });
    ok(rejectedEnvelope.length === 2, "rejects activeUnlockedNote when html is still a sensitive envelope");

    // Case D: activeUnlockedNote with isUnlocked: true (sensitive!) -> INCLUDED with isFromSensitive: true
    const withUnlockedSens = AuthHub.collectAuthenticatorEntries({
        entries,
        ramNoteTexts,
        activeUnlockedNote: {
            id: "n6",
            name: "Unlocked Sensitive 2FA",
            html: `<div>otpauth://totp/Bank:me@bank.com?secret=${TEST_SECRET_3}&issuer=Bank</div>`,
            isSensitive: true,
            isUnlocked: true,
        },
    });
    const bankItem = withUnlockedSens.find((x) => x.noteId === "n6");
    ok(
        withUnlockedSens.length === 3 &&
            Boolean(bankItem) &&
            bankItem.isFromSensitive === true &&
            bankItem.issuer === "Bank" &&
            bankItem.account === "me@bank.com",
        "includes activeUnlockedNote when isUnlocked === true (even for Sensitive Notes) with isFromSensitive: true"
    );

    // Filter tests
    ok(
        AuthHub.filterAuthenticatorEntries(withUnlockedSens, "").length === 3,
        "empty query returns all items"
    );
    ok(
        AuthHub.filterAuthenticatorEntries(withUnlockedSens, "ALICE@EXAMPLE").length === 1 &&
            AuthHub.filterAuthenticatorEntries(withUnlockedSens, "ALICE@EXAMPLE")[0].noteId === "n1",
        "filterAuthenticatorEntries matches account case-insensitively"
    );
    ok(
        AuthHub.filterAuthenticatorEntries(withUnlockedSens, "console").length === 1 &&
            AuthHub.filterAuthenticatorEntries(withUnlockedSens, "console")[0].noteId === "n2",
        "filterAuthenticatorEntries matches noteName case-insensitively"
    );
    ok(
        AuthHub.filterAuthenticatorEntries(withUnlockedSens, "bank").length === 1 &&
            AuthHub.filterAuthenticatorEntries(withUnlockedSens, "bank")[0].noteId === "n6",
        "filterAuthenticatorEntries matches issuer case-insensitively"
    );

    // RFC 6238 live code computation (T=59s -> 94287082 -> 6-digit 287082)
    const rfc6 = await AuthHub.computeAuthenticatorCode(
        { secret: RFC_SHA1_SECRET, algorithm: "SHA1", digits: 6, period: 30 },
        59_000
    );
    ok(
        rfc6.code === "287082" &&
            rfc6.formattedCode === "287 082" &&
            rfc6.remainingSeconds === 1 &&
            rfc6.period === 30 &&
            Math.abs(rfc6.progress - 1 / 30) < 1e-6,
        `computeAuthenticatorCode matches RFC 6238 6-digit vector (${rfc6.formattedCode}, ${rfc6.remainingSeconds}s left)`
    );

    const rfc8 = await AuthHub.computeAuthenticatorCode(
        { secret: RFC_SHA1_SECRET, algorithm: "SHA1", digits: 8, period: 30 },
        59_000
    );
    ok(
        rfc8.code === "94287082" && rfc8.formattedCode === "9428 7082",
        `computeAuthenticatorCode formats 8-digit code cleanly (${rfc8.formattedCode})`
    );
}

// ============================================================================
// 2. noteFilters.js (#11)
// ============================================================================
console.log("2. noteFilters.js (www/js/lib/noteFilters.js)");
{
    ok(
        JSON.stringify(Filters.SMART_FILTER_KEYS) ===
            JSON.stringify(["all", "pinned", "logins", "totp", "files", "sensitive"]),
        "SMART_FILTER_KEYS matches exact required order"
    );
    ok(
        Filters.SMART_FILTER_LABELS.totp === "2FA" && Filters.SMART_FILTER_LABELS.logins === "Logins",
        "SMART_FILTER_LABELS provides clean labels for all keys"
    );

    const entries = [
        { id: "e-login", name: "Gmail", meta: { FileType: "richtext" } },
        { id: "e-totp", name: "2FA Only", meta: { FileType: "richtext" } },
        { id: "e-plain", name: "Grocery List", meta: { FileType: "richtext" } },
        { id: "e-pdf", name: "Passport.pdf", meta: { FileType: "application/pdf", CreationMethod: "upload" } },
        { id: "e-sens-locked", name: "Secret Bank", meta: { FileType: "richtext", Sensitive: "yes" } },
        { id: "e-sens-open", name: "Unlocked Secret", meta: { FileType: "richtext", Sensitive: "yes" } },
    ];
    const ramNoteTexts = new Map([
        [
            "e-login",
            `<div>Website: https://mail.google.com</div><div>Username: bob@gmail.com</div><div>Password: Str0ng#Pass99</div><div>2FA: otpauth://totp/Google:bob@gmail.com?secret=${TEST_SECRET_2}&issuer=Google</div>`,
        ],
        ["e-totp", `<div>2FA: ${TEST_SECRET_2}</div>`],
        ["e-plain", "<div>Buy milk and eggs</div>"],
        // Even if ramNoteTexts had plaintext for locked sensitive note, classifier MUST ignore it!
        [
            "e-sens-locked",
            `<div>Website: https://secretbank.com</div><div>Password: UltraSecret1!</div><div>2FA: ${TEST_SECRET_3}</div>`,
        ],
    ]);
    const pinnedIds = new Set(["e-login", "e-pdf"]);
    const activeUnlockedNote = {
        id: "e-sens-open",
        name: "Unlocked Secret",
        html: `<div>Website: https://vault.example.com</div><div>Username: root</div><div>Password: TopSecret#88</div>`,
        isSensitive: true,
        isUnlocked: true,
    };
    const ctx = { pinnedIds, ramNoteTexts, activeUnlockedNote };

    const loginFlags = Filters.classifyEntrySmartFlags(entries[0], ctx);
    ok(
        loginFlags.isPinned && loginFlags.isLogin && loginFlags.hasTotp && !loginFlags.isFile && !loginFlags.isSensitive,
        "classifies pinned login+2FA note accurately"
    );

    const lockedSensFlags = Filters.classifyEntrySmartFlags(entries[4], ctx);
    ok(
        lockedSensFlags.isSensitive && !lockedSensFlags.isLogin && !lockedSensFlags.hasTotp,
        "NEVER classifies locked sensitive note as login or totp even if ramNoteTexts has stray entry"
    );

    const unlockedSensFlags = Filters.classifyEntrySmartFlags(entries[5], ctx);
    ok(
        unlockedSensFlags.isSensitive && unlockedSensFlags.isLogin && !unlockedSensFlags.hasTotp,
        "respects activeUnlockedNote for currently unlocked sensitive note"
    );

    const counts = Filters.countEntriesBySmartFilter(entries, ctx);
    ok(
        counts.all === 6 &&
            counts.pinned === 2 &&
            counts.logins === 2 &&
            counts.totp === 2 &&
            counts.files === 1 &&
            counts.sensitive === 2,
        `countEntriesBySmartFilter returns exact counts (${JSON.stringify(counts)})`
    );

    ok(
        Filters.filterEntriesBySmartFilter(entries, "files", ctx).map((e) => e.id).join(",") === "e-pdf",
        "filters files strictly by non-richtext FileType"
    );
    ok(
        Filters.filterEntriesBySmartFilter(entries, "totp", ctx).map((e) => e.id).join(",") === "e-login,e-totp",
        "filters totp strictly to normal/unlocked notes with TOTP"
    );
    ok(
        Filters.filterEntriesBySmartFilter(entries, "sensitive", ctx).length === 2,
        "filters sensitive notes strictly"
    );
}

// ============================================================================
// 3. homeDashboard.js (#21)
// ============================================================================
console.log("3. homeDashboard.js (www/js/lib/homeDashboard.js)");
{
    const nowMs = Date.UTC(2027, 0, 10, 12, 0, 0); // 2027-01-10
    const entries = Array.from({ length: 9 }, (_, i) => ({
        id: `n${i + 1}`,
        name: i === 7 ? "Scratchpad" : `Note ${i + 1}`,
        meta: i === 8 ? { FileType: "richtext", Sensitive: "yes" } : { FileType: "richtext" },
    }));
    const settingsJson = {
        pinned_ids: ["n1", "n2", "n3", "n4", "n5", "n6", "n7"], // 7 pinned -> capped at 6
        note_expiries: {
            n1: "2027-01-05", // expired (-5d)
            n2: "2027-01-20", // soon (+10d)
            n3: "2027-02-09", // soon (+30d)
            n4: "2027-05-01", // >30d -> excluded from expiringSoon
        },
    };
    const recentNoteIds = ["n7", "n6", "n5", "n4", "n3", "n2", "n1", "missing-id"];
    const ramNoteTexts = new Map([
        ["n1", `<div>2FA: ${TEST_SECRET_2}</div>`],
        ["n5", `<div>Passport Expires: 2027-01-25</div>`],
    ]);

    const dash = HomeDash.buildHomeDashboardModel({
        entries,
        settingsJson,
        recentNoteIds,
        ramNoteTexts,
        nowMs,
        shoulderSurfing: false,
    });
    ok(dash.totalNotes === 9, `totalNotes === 9 (got ${dash.totalNotes})`);
    ok(dash.pinnedNotes.length === 6, `pinnedNotes capped at 6 (got ${dash.pinnedNotes.length})`);
    ok(
        dash.recentNotes.length === 6 && dash.recentNotes[0].id === "n7" && dash.recentNotes[5].id === "n2",
        "recentNotes preserves order, skips missing IDs, and caps at 6"
    );
    ok(
        dash.expiringSoon.length === 4 &&
            dash.expiringSoon[0].noteId === "n1" &&
            dash.expiringSoon[0].status === "expired" &&
            !dash.expiringSoon.some((x) => x.noteId === "n4"),
        `expiringSoon includes expired + <=30d (explicit + extracted), excludes >30d (got ${dash.expiringSoon.length})`
    );
    ok(dash.totpCount === 1, `totpCount === 1 (got ${dash.totpCount})`);
    ok(
        dash.scratchpadEntry && dash.scratchpadEntry.id === "n8" && dash.scratchpadEntry.displayName === "Scratchpad",
        "detects fallback Scratchpad entry"
    );

    // Shoulder-Surfing mode masking
    const maskedDash = HomeDash.buildHomeDashboardModel({
        entries,
        settingsJson,
        recentNoteIds,
        ramNoteTexts,
        nowMs,
        shoulderSurfing: true,
    });
    ok(
        maskedDash.shoulderSurfing === true &&
            maskedDash.pinnedNotes.every((n) => n.displayName === "••••••" && n.name.startsWith("Note")) &&
            maskedDash.recentNotes.every((n) => n.displayName === "••••••" && n.id.startsWith("n")) &&
            maskedDash.expiringSoon.every((x) => x.displayName === "••••••" && x.noteName.startsWith("Note")) &&
            maskedDash.scratchpadEntry.displayName === "••••••" &&
            maskedDash.scratchpadEntry.name === "Scratchpad",
        "Shoulder-Surfing mode masks all displayNames to •••••• while preserving internal id/name for navigation"
    );
}

// ============================================================================
// 4. noteTools.js (#24 Reusable Checklists)
// ============================================================================
console.log("4. noteTools.js checklist helpers (www/js/lib/noteTools.js)");
{
    ok(
        NoteTools.countChecklistProgress("").total === 0 &&
            NoteTools.countChecklistProgress("<div>No boxes here</div>").total === 0,
        "countChecklistProgress returns { done: 0, total: 0 } when no checkboxes exist"
    );

    const sampleChecklistHtml =
        `<div class="checklist-row"><input type="checkbox" class="checklist-box" checked="">&nbsp;Pack passport</div>` +
        `<div class="checklist-row"><input type="checkbox" class="checklist-box">&nbsp;Charge phone</div>` +
        `<div class="checklist-row"><input checked="checked" type="checkbox" class="checklist-box">&nbsp;PIN: <span class="secret-mask">4829</span></div>` +
        `<div class="checklist-row"><input type="checkbox" data-checked="true">&nbsp;Vault ||TopSecret||</div>` +
        `<input type="text" checked="checked" value="not-a-checkbox">` +
        `<span class="media-embed" contenteditable="false"><img src="data:image/png;base64,iVBORw0KGgo=" alt="ticket"></span>`;

    const prog = NoteTools.countChecklistProgress(sampleChecklistHtml);
    ok(
        prog.done === 3 && prog.total === 4,
        `countChecklistProgress counts 3 done / 4 total ignoring non-checkbox inputs (got ${prog.done}/${prog.total})`
    );

    const resetHtml = NoteTools.uncheckAllChecklists(sampleChecklistHtml);
    const afterProg = NoteTools.countChecklistProgress(resetHtml);
    ok(
        afterProg.done === 0 && afterProg.total === 4,
        `uncheckAllChecklists resets progress to 0 / 4 (got ${afterProg.done}/${afterProg.total})`
    );
    ok(
        resetHtml.includes("Pack passport") &&
            resetHtml.includes("Charge phone") &&
            resetHtml.includes('<span class="secret-mask">4829</span>') &&
            resetHtml.includes("||TopSecret||") &&
            resetHtml.includes('<input type="text" checked="checked" value="not-a-checkbox">') &&
            resetHtml.includes('<span class="media-embed" contenteditable="false"><img src="data:image/png;base64,iVBORw0KGgo=" alt="ticket"></span>'),
        "uncheckAllChecklists preserves 100% of text, formatting, masked secrets, non-checkbox inputs, and embedded media"
    );
    ok(
        NoteTools.uncheckAllChecklists(resetHtml) === resetHtml,
        "uncheckAllChecklists is idempotent when already unchecked"
    );
}

// ============================================================================
// 5. storageAnalyzer.js (#23)
// ============================================================================
console.log("5. storageAnalyzer.js (www/js/lib/storageAnalyzer.js)");
{
    ok(
        Storage.EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES === 300 * 1024,
        "EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES === 300 * 1024"
    );

    // Create a deterministic 360 KB raster image data URL & a small 20 KB raster image data URL
    const bigRaw = Buffer.alloc(360 * 1024, 0x41).toString("base64");
    const smallRaw = Buffer.alloc(20 * 1024, 0x42).toString("base64");
    const bigImgUrl = `data:image/png;base64,${bigRaw}`;
    const smallImgUrl = `data:image/jpeg;base64,${smallRaw}`;

    const bigHtml = `<div>Receipt scan</div><span class="media-embed"><img src="${bigImgUrl}" alt="big"></span><img src="${smallImgUrl}" alt="small">`;
    const smallHtml = `<div>Small photo</div><img src="${smallImgUrl}">`;

    const entries = [
        { id: "s1", name: "Big Receipt", meta: { FileType: "richtext" }, size: 520_000 },
        { id: "s2", name: "Small Note", meta: { FileType: "richtext" }, size: 40_000 },
        { id: "s3", name: "ID.pdf", meta: { FileType: "application/pdf", CreationMethod: "upload" }, size: 900_000 },
        { id: "s4", name: "Secret Vault", meta: { FileType: "richtext", Sensitive: "yes" }, size: 600_000 },
    ];
    const ramNoteTexts = new Map([
        ["s1", bigHtml],
        ["s2", smallHtml],
        ["s4", bigHtml], // sensitive note must NEVER be listed in compressibleEntries!
    ]);

    const analysis = Storage.analyzeVaultStorage({ entries, ramNoteTexts });
    ok(
        analysis.totalBytes === 2_060_000 &&
            analysis.categoryBytes.richText === 560_000 &&
            analysis.categoryBytes.media === 900_000 &&
            analysis.categoryBytes.sensitive === 600_000,
        `analyzeVaultStorage computes exact total & category bytes (${JSON.stringify(analysis.categoryBytes)})`
    );
    ok(
        analysis.largestNotes.map((x) => x.id).join(",") === "s3,s4,s1,s2",
        "largestNotes sorted descending by bytes"
    );
    ok(
        analysis.compressibleEntries.length === 1 &&
            analysis.compressibleEntries[0].id === "s1" &&
            analysis.compressibleEntries[0].oversizedImageCount === 1 &&
            analysis.compressibleEntries[0].estimatedEmbeddedBytes === 360 * 1024,
        "compressibleEntries detects only normal rich-text notes with >= 300 KB embedded images and skips sensitive notes"
    );

    // Compression pipeline: compresses big image, leaves small image untouched
    const compressedPayload = `data:image/webp;base64,${Buffer.alloc(45 * 1024, 0x43).toString("base64")}`;
    let callCount = 0;
    const compRes = await Storage.compressOversizedImagesInHtml(bigHtml, async (url) => {
        callCount++;
        ok(url === bigImgUrl, "compressor callback invoked only for >= 300 KB image");
        return compressedPayload;
    });
    ok(
        callCount === 1 &&
            compRes.imagesCompressed === 1 &&
            compRes.savedBytes > 300_000 &&
            compRes.afterBytes === compRes.beforeBytes - compRes.savedBytes &&
            compRes.html.includes(compressedPayload) &&
            compRes.html.includes(smallImgUrl) &&
            compRes.html.includes("<div>Receipt scan</div>"),
        `compressOversizedImagesInHtml replaces oversized image, keeps small image & text (saved ${compRes.savedBytes} B)`
    );

    // Compression guard: rejects larger output and unsafe SVG output
    const biggerPayload = `data:image/png;base64,${Buffer.alloc(400 * 1024, 0x44).toString("base64")}`;
    const noShrinkRes = await Storage.compressOversizedImagesInHtml(bigHtml, async () => biggerPayload);
    ok(
        noShrinkRes.imagesCompressed === 0 && noShrinkRes.savedBytes === 0 && noShrinkRes.html === bigHtml,
        "skips replacement when compressed image is NOT strictly smaller"
    );

    const svgRejectRes = await Storage.compressOversizedImagesInHtml(
        bigHtml,
        async () => "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="
    );
    ok(
        svgRejectRes.imagesCompressed === 0 && svgRejectRes.html === bigHtml,
        "rejects unsafe data:image/svg+xml compressor outputs"
    );
}

// ============================================================================
// 6. emergencyBinder.js (#22) — Real crypto.wasm Argon2id + VM round-trip
// ============================================================================
console.log("6. emergencyBinder.js (www/js/lib/emergencyBinder.js)");
{
    const wasmBytes = fs.readFileSync(path.join(root, "www/js/crypto/crypto.wasm"));
    const cryptoWasmB64 = wasmBytes.toString("base64");
    const wasiShimJs = fs.readFileSync(
        path.join(root, "www/js/crypto/wasi-shim-vendor/dist/wasi-shim.js"),
        "utf8"
    );
    const cryptoJs = fs.readFileSync(path.join(root, "www/js/crypto/crypto.js"), "utf8");

    globalThis.__CRYPTO_WASM_BYTES__ = cryptoWasmB64;
    const cryptoMod = await imp("www/js/crypto/crypto.js");
    await cryptoMod.cryptoReady;

    const lockedEnvelope = Sensitive.wrapSensitive("secret-inner-cipher");
    const allEntries = [
        { id: "b1", name: "Insurance Policy", meta: { FileType: "richtext" } },
        { id: "b2", name: "Emergency Contacts", meta: { FileType: "richtext" } },
        { id: "b3", name: "Tax Notes", meta: { FileType: "richtext" } },
        { id: "b4", name: "Sensitive Will", meta: { FileType: "richtext", Sensitive: "yes" } },
        { id: "b5", name: "Smuggled Envelope", meta: { FileType: "richtext" } },
        { id: "b6", name: "Scan.pdf", meta: { FileType: "application/pdf", CreationMethod: "upload" } },
    ];
    const settingsJson = {
        note_tags: {
            b1: ["Family", "Insurance"],
            b2: ["Family"],
            b3: ["Finance"],
            b4: ["Family"],
        },
    };
    const ramNoteTexts = new Map([
        ["b1", '<div>Policy #: INS-9942</div><img src="data:image/png;base64,iVBORw0KGgo=" alt="card">'],
        ["b2", "<div>Doctor: Dr. Patel +1-555-0102 </script> breakout test</div>"],
        ["b3", "<div>CPA: Jane Smith</div>"],
        ["b4", "<div>Never include sensitive plaintext</div>"],
        ["b5", lockedEnvelope],
        ["b6", "data:application/pdf;base64,JVBERi0="],
    ]);

    const allEligible = Binder.collectEligibleBinderNotes({
        entries: allEntries,
        settingsJson,
        ramNoteTexts,
    });
    ok(
        allEligible.map((n) => n.id).join(",") === "b2,b1,b3",
        `collectEligibleBinderNotes strictly excludes sensitive notes, envelopes & binary uploads (${allEligible.map((n) => n.id).join(",")})`
    );

    const familyTagNotes = Binder.collectEligibleBinderNotes({
        entries: allEntries,
        settingsJson,
        ramNoteTexts,
        selectedTag: "Family",
    });
    ok(
        familyTagNotes.map((n) => n.id).join(",") === "b2,b1",
        "collectEligibleBinderNotes filters by tag cleanly"
    );

    const explicitNotes = Binder.collectEligibleBinderNotes({
        entries: allEntries,
        settingsJson,
        ramNoteTexts,
        selectedTag: "Family",
        selectedIds: new Set(["b1"]),
    });
    ok(
        explicitNotes.length === 1 && explicitNotes[0].id === "b1",
        "collectEligibleBinderNotes composes selectedTag AND selectedIds"
    );

    const BINDER_PASS = "Family-Binder-2027!";
    const BINDER_TITLE = "Family Emergency Binder </script> Kit";

    const binderHtml = await Binder.buildEmergencyBinderHtml({
        title: BINDER_TITLE,
        notes: familyTagNotes,
        passphrase: BINDER_PASS,
        wasmBytes,
        wasiShimJs,
        cryptoJs,
        encryptFn: (pt, pw) => cryptoMod.encryptVerified(pt, pw),
    });

    ok(
        binderHtml.includes(`<meta http-equiv="Content-Security-Policy" content="${DD.DEAD_DROP_CSP}" />`),
        "Emergency Binder HTML embeds exact strict DEAD_DROP_CSP"
    );
    ok(
        !binderHtml.includes("INS-9942") &&
            !binderHtml.includes("Dr. Patel") &&
            !binderHtml.includes(BINDER_PASS),
        "Emergency Binder HTML contains ZERO plaintext note content and ZERO passphrase leak"
    );
    ok(
        !/\binnerHTML\b/.test(binderHtml),
        "Emergency Binder HTML contains ZERO innerHTML usage"
    );
    ok(
        !/https?:\/\/(?!www\.w3\.org\/1999\/xhtml)/i.test(binderHtml),
        "Emergency Binder HTML contains ZERO remote CDN URLs"
    );
    const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b", "i");
    ok(!bareNameRe.test(binderHtml), "Emergency Binder HTML contains ZERO bare product-name typos");

    const scriptMatches = binderHtml.match(/<script>([\s\S]*?)<\/script>/g) || [];
    ok(
        scriptMatches.length === 1,
        "Emergency Binder HTML has exactly one uncorrupted <script> block (no </script> breakout)"
    );

    // Live VM execution with real crypto.wasm decryption!
    const scriptInner = scriptMatches[0].slice("<script>".length, -"</script>".length);
    const sandbox = {
        WebAssembly,
        crypto: globalThis.crypto,
        TextEncoder,
        TextDecoder,
        Uint8Array,
        Int8Array,
        Uint16Array,
        Uint32Array,
        Int32Array,
        BigInt64Array,
        BigUint64Array,
        DataView,
        ArrayBuffer,
        atob,
        btoa,
        console,
        setTimeout,
        clearTimeout,
        Promise,
        Error,
        TypeError,
        RangeError,
        Object,
        Array,
        Set,
        Map,
        RegExp,
        JSON,
        String,
        Number,
        Boolean,
        Math,
        Date,
        BigInt,
    };
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vm.runInContext(scriptInner, ctx);

    await ctx.__ENOTESMGR_EMERGENCY_BINDER__.ready;
    const decrypted = await ctx.__ENOTESMGR_EMERGENCY_BINDER__.decrypt(BINDER_PASS);
    ok(
        decrypted.format === "enotesmgr-emergency-binder-v1" &&
            decrypted.title === BINDER_TITLE &&
            typeof decrypted.createdAt === "string" &&
            decrypted.notes.length === 2 &&
            decrypted.notes[0].name === "Emergency Contacts" &&
            decrypted.notes[0].html.includes("Dr. Patel") &&
            decrypted.notes[1].name === "Insurance Policy" &&
            decrypted.notes[1].html.includes("data:image/png;base64,iVBORw0KGgo=") &&
            decrypted.notes[1].tags.includes("Insurance"),
        "Live VM execution decrypts exact enotesmgr-emergency-binder-v1 JSON with all notes, tags & embedded images"
    );

    let wrongPassErr = "";
    try {
        await ctx.__ENOTESMGR_EMERGENCY_BINDER__.decrypt("Wrong-Binder-Pass-999!");
    } catch (err) {
        wrongPassErr = err.message;
    }
    ok(
        wrongPassErr === "Bad password or corrupted ciphertext",
        `Live VM Emergency Binder rejects wrong passphrase cleanly (${wrongPassErr})`
    );

    // Rejects short passphrase and rejects sensitive envelopes!
    let shortRejected = false;
    try {
        await Binder.buildEmergencyBinderHtml({
            title: "Short",
            notes: familyTagNotes,
            passphrase: "short",
            wasmBytes,
            wasiShimJs,
            cryptoJs,
        });
    } catch {
        shortRejected = true;
    }
    ok(shortRejected, "buildEmergencyBinderHtml rejects passphrases shorter than 8 chars");

    let sensRejected = false;
    try {
        await Binder.buildEmergencyBinderHtml({
            title: "Sneak",
            notes: [{ name: "Bad", tags: [], html: lockedEnvelope }],
            passphrase: BINDER_PASS,
            wasmBytes,
            wasiShimJs,
            cryptoJs,
        });
    } catch {
        sensRejected = true;
    }
    ok(sensRejected, "buildEmergencyBinderHtml strictly rejects notes containing sensitive envelopes");

    // createEmergencyBinderFile filename sanitization
    const fileRes = await Binder.createEmergencyBinderFile({
        title: "Smith Family Binder",
        notes: [familyTagNotes[0]],
        passphrase: BINDER_PASS,
        wasmBytes,
        wasiShimJs,
        cryptoJs,
        encryptFn: (pt, pw) => cryptoMod.encryptVerified(pt, pw),
    });
    ok(
        fileRes.filename === "Smith-Family-Binder-emergency-binder.html" && fileRes.noteCount === 1,
        `createEmergencyBinderFile generates clean filename (${fileRes.filename})`
    );
}

// ============================================================================
// 7. Static Hygiene Audit across all Wave A modules & Service Worker
// ============================================================================
console.log("7. Static Hygiene Audit (branding, SW v26 precache)");
{
    const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b");
    const waveAFiles = [
        "www/js/lib/authenticatorHub.js",
        "www/js/lib/noteFilters.js",
        "www/js/lib/homeDashboard.js",
        "www/js/lib/noteTools.js",
        "www/js/lib/storageAnalyzer.js",
        "www/js/lib/emergencyBinder.js",
        "www/js/pages/main.js",
        "www/js/pages/menu.js",
        "www/js/pages/settings.js",
        "www/sw.js",
    ];
    const badBrand = [];
    for (const rel of waveAFiles) {
        const src = fs.readFileSync(path.join(root, rel), "utf8");
        if (bareNameRe.test(src)) badBrand.push(rel);
    }
    ok(
        badBrand.length === 0,
        "zero bare branding violations across all Wave A files" + (badBrand.length ? `: ${badBrand.join(", ")}` : "")
    );

    const swSrc = fs.readFileSync(path.join(root, "www/sw.js"), "utf8");
    const swVerMatch = /CACHE_NAME\s*=\s*"enotesmgr-shell-v(\d+)"/.exec(swSrc);
    const swVer = swVerMatch ? Number(swVerMatch[1]) : 0;
    ok(
        swVer >= 26 &&
            swSrc.includes('"./js/lib/authenticatorHub.js"') &&
            swSrc.includes('"./js/lib/noteFilters.js"') &&
            swSrc.includes('"./js/lib/homeDashboard.js"') &&
            swSrc.includes('"./js/lib/storageAnalyzer.js"') &&
            swSrc.includes('"./js/lib/emergencyBinder.js"'),
        `www/sw.js at enotesmgr-shell-v${swVer} (>= v26) and precaches all 5 new Wave A modules`
    );
}

console.log(`\nPhase 6 Wave A unit suite: ${passed} passed, ${failures} failed`);
process.exitCode = failures ? 1 : 0;
