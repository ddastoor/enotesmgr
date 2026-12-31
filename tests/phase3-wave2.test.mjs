// Phase 3 Wave 2 pure library unit tests:
// - www/js/lib/diff.js (normalizeTextForDiff, computeLineDiff, htmlToDiffLines)
// - www/js/lib/expiry.js (isValidIsoDate, extractExpiriesFromText, classifyExpiry,
//   collectVaultExpiries, buildSafeCalendarIcs)
// - www/js/lib/breachAudit.js (extractCandidatePasswords, scorePasswordWeakness,
//   sha1HexUpper, sha256Hex, runLocalPasswordAudit, parseHibpRangeResponse,
//   runHibpBreachCheck)
// - www/js/lib/deadDrop.js (DEAD_DROP_CSP, validateDeadDropPassphrase,
//   buildDeadDropHtml, createDeadDropFile with real crypto.wasm round-trip & live VM)
// - CLI -m rotate with Trash/ folder (normal + sensitive trashed notes rotated to new file_password)
// Usage: node tests/phase3-wave2.test.mjs

import fs from "fs";
import os from "os";
import path from "path";
import vm from "vm";
import { spawnSync } from "child_process";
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

const deepEq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const D = await imp("www/js/lib/diff.js");
const E = await imp("www/js/lib/expiry.js");
const B = await imp("www/js/lib/breachAudit.js");
const DD = await imp("www/js/lib/deadDrop.js");
const SN = await imp("www/js/lib/sensitiveNote.js");

// ============================================================================
// 1. diff.js: normalizeTextForDiff, computeLineDiff, htmlToDiffLines
// ============================================================================
console.log("diff.js (www/js/lib/diff.js)");
{
    // normalizeTextForDiff
    ok(deepEq(D.normalizeTextForDiff(""), []), "normalizeTextForDiff('') -> []");
    ok(deepEq(D.normalizeTextForDiff(null), []), "normalizeTextForDiff(null) -> []");
    ok(deepEq(D.normalizeTextForDiff(undefined), []), "normalizeTextForDiff(undefined) -> []");
    ok(deepEq(D.normalizeTextForDiff("\n"), [""]), "normalizeTextForDiff('\\n') -> ['']");
    ok(deepEq(D.normalizeTextForDiff("a\r\nb\rc"), ["a", "b", "c"]), "normalizeTextForDiff normalizes CRLF and CR");
    ok(deepEq(D.normalizeTextForDiff("a\r\nb\r\n"), ["a", "b"]), "normalizeTextForDiff strips single trailing CRLF");
    ok(deepEq(D.normalizeTextForDiff("a\n\nb\n\n"), ["a", "", "b", ""]), "normalizeTextForDiff preserves interior and extra trailing blank lines");

    const checkDiffInvariants = (oldInput, newInput, res, label) => {
        const oldLines = Array.isArray(oldInput) ? oldInput : D.normalizeTextForDiff(oldInput);
        const newLines = Array.isArray(newInput) ? newInput : D.normalizeTextForDiff(newInput);
        const reconOld = res.lines.filter((l) => l.type !== "add").map((l) => l.text);
        const reconNew = res.lines.filter((l) => l.type !== "del").map((l) => l.text);
        const countsOk =
            res.added + res.removed + res.unchanged === res.lines.length &&
            res.unchanged + res.removed === oldLines.length &&
            res.unchanged + res.added === newLines.length;
        let lineNumsOk = true;
        let expectedOld = 1;
        let expectedNew = 1;
        for (const row of res.lines) {
            if (row.type === "same") {
                if (row.oldLine !== expectedOld || row.newLine !== expectedNew) lineNumsOk = false;
                expectedOld++;
                expectedNew++;
            } else if (row.type === "del") {
                if (row.oldLine !== expectedOld || row.newLine !== null) lineNumsOk = false;
                expectedOld++;
            } else if (row.type === "add") {
                if (row.oldLine !== null || row.newLine !== expectedNew) lineNumsOk = false;
                expectedNew++;
            } else {
                lineNumsOk = false;
            }
        }
        ok(
            deepEq(reconOld, oldLines) && deepEq(reconNew, newLines) && countsOk && lineNumsOk,
            `computeLineDiff lossless reconstruction & 1-based line numbers: ${label}`
        );
    };

    // Identical
    const sameRes = D.computeLineDiff("alpha\r\nbeta\r\ngamma", "alpha\nbeta\ngamma\n");
    checkDiffInvariants("alpha\r\nbeta\r\ngamma", "alpha\nbeta\ngamma\n", sameRes, "identical CRLF vs LF");
    ok(sameRes.added === 0 && sameRes.removed === 0 && sameRes.unchanged === 3, "identical texts produce 0 added, 0 removed, 3 unchanged");

    const bothEmpty = D.computeLineDiff("", "");
    ok(bothEmpty.lines.length === 0 && bothEmpty.added === 0 && bothEmpty.removed === 0 && bothEmpty.unchanged === 0, "empty vs empty -> 0 lines");

    // Pure insert
    const insRes = D.computeLineDiff("", "one\ntwo\nthree");
    checkDiffInvariants("", "one\ntwo\nthree", insRes, "pure insert");
    ok(insRes.added === 3 && insRes.removed === 0 && insRes.unchanged === 0, "pure insert counts accurate");

    // Pure delete
    const delRes = D.computeLineDiff("one\ntwo\nthree", "");
    checkDiffInvariants("one\ntwo\nthree", "", delRes, "pure delete");
    ok(delRes.added === 0 && delRes.removed === 3 && delRes.unchanged === 0, "pure delete counts accurate");

    // Mixed edits
    const oldDoc = "Header\nkeep1\noldA\nkeep2\noldB\nFooter";
    const newDoc = "Header\nkeep1\nnewA1\nnewA2\nkeep2\nFooter\nExtra";
    const mixRes = D.computeLineDiff(oldDoc, newDoc);
    checkDiffInvariants(oldDoc, newDoc, mixRes, "mixed edits");
    ok(
        mixRes.unchanged === 4 && mixRes.removed === 2 && mixRes.added === 3,
        `mixed edits exact LCS counts (unchanged=${mixRes.unchanged}, removed=${mixRes.removed}, added=${mixRes.added})`
    );

    // Prefix/suffix trimming fast path even under tiny maxCells
    const bigOld = [];
    const bigNew = [];
    for (let i = 0; i < 4000; i++) {
        bigOld.push(`Line ${i}`);
        bigNew.push(i === 2000 ? "Line 2000 EDITED" : `Line ${i}`);
    }
    const fastRes = D.computeLineDiff(bigOld.join("\n"), bigNew.join("\n"), { maxCells: 10 });
    checkDiffInvariants(bigOld, bigNew, fastRes, "4000-line note with 1 middle edit under maxCells=10");
    ok(
        fastRes.unchanged === 3999 && fastRes.removed === 1 && fastRes.added === 1,
        "prefix/suffix trimming makes large mostly-unchanged notes O(N) exact"
    );

    // Large-file fallback safety (m * n > maxCells)
    const blockOld = ["HEADER", ...Array.from({ length: 40 }, (_, i) => `old-${i}`), "FOOTER"];
    const blockNew = ["HEADER", ...Array.from({ length: 40 }, (_, i) => `new-${i}`), "FOOTER"];
    const fbRes = D.computeLineDiff(blockOld, blockNew, { maxCells: 100 });
    checkDiffInvariants(blockOld, blockNew, fbRes, "fallback block diff preserves prefix/suffix & line numbers");
    ok(
        fbRes.unchanged === 2 && fbRes.removed === 40 && fbRes.added === 40,
        "fallback block diff cleanly emits prefix same + del block + add block + suffix same"
    );

    // htmlToDiffLines
    const tplHtml = [
        "<h3>Login / Account</h3>",
        "<div><strong>Website:</strong> https://example.com</div>",
        "<div><strong>Password:</strong> <span class=\"secret-mask\">My&amp;Pass&lt;1&gt;</span></div>",
        "<div><br></div>",
        "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked /> Done item</div>",
        "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> Open item</div>",
        "<ul><li>First</li><li>Second</li></ul>",
        "<table><tr><th>Key</th><th>Val</th></tr><tr><td>A</td><td>B</td></tr></table>",
        "<img src=\"data:image/png;base64,AAAA\" alt=\"Scan\" />",
        "<audio src=\"data:audio/mpeg;base64,BBBB\" controls></audio>",
        "<script>alert('xss')</script><style>body{color:red}</style><!-- hidden comment -->",
    ].join("\n");

    const htmlLines = D.htmlToDiffLines(tplHtml);
    ok(
        htmlLines[0] === "Login / Account" &&
        htmlLines[1] === "Website: https://example.com" &&
        htmlLines[2] === "Password: My&Pass<1>" &&
        htmlLines[3] === "" &&
        htmlLines[4] === "[x] Done item" &&
        htmlLines[5] === "[ ] Open item" &&
        htmlLines.includes("- First") &&
        htmlLines.includes("- Second") &&
        htmlLines.includes("Key | Val") &&
        htmlLines.includes("A | B") &&
        htmlLines.includes("[Image: Scan]") &&
        htmlLines.includes("[Audio]"),
        "htmlToDiffLines cleanly converts rich-text HTML, checklists, lists, tables, and media"
    );
    ok(
        !htmlLines.some((l) => l.includes("alert") || l.includes("color:red") || l.includes("hidden comment")),
        "htmlToDiffLines strips <script>, <style>, and HTML comments completely"
    );
    ok(
        deepEq(D.htmlToDiffLines("A &amp;lt; B<br><br>C"), ["A &lt; B", "", "C"]),
        "htmlToDiffLines decodes entities single-pass and preserves <br><br> blank lines"
    );
    ok(
        deepEq(D.htmlToDiffLines("<pre>line1\n\nline3</pre>"), ["line1", "", "line3"]),
        "htmlToDiffLines preserves blank lines inside <pre>"
    );
    ok(
        deepEq(D.htmlToDiffLines("Plain 1 < 2 & 3 > 1\nLine 2"), ["Plain 1 < 2 & 3 > 1", "Line 2"]),
        "htmlToDiffLines leaves plain text comparisons intact"
    );
}

// ============================================================================
// 2. expiry.js: date validation, extraction, classification, vault merge, .ics
// ============================================================================
console.log("expiry.js (www/js/lib/expiry.js)");
{
    ok(E.DEFAULT_EXPIRY_SOON_DAYS === 30 && E.DEFAULT_EXPIRY_UPCOMING_DAYS === 60, "default expiry thresholds are 30 / 60 days");

    // isValidIsoDate
    ok(E.isValidIsoDate("2026-12-27") === true, "isValidIsoDate accepts 2026-12-27");
    ok(E.isValidIsoDate("2024-02-29") === true, "isValidIsoDate accepts leap day 2024-02-29");
    ok(E.isValidIsoDate("2000-02-29") === true, "isValidIsoDate accepts century leap day 2000-02-29");
    ok(E.isValidIsoDate("2026-02-30") === false, "isValidIsoDate rejects 2026-02-30");
    ok(E.isValidIsoDate("2026-02-29") === false, "isValidIsoDate rejects non-leap 2026-02-29");
    ok(E.isValidIsoDate("1900-02-29") === false, "isValidIsoDate rejects non-leap century 1900-02-29");
    ok(E.isValidIsoDate("2026-04-31") === false, "isValidIsoDate rejects April 31");
    ok(E.isValidIsoDate("2026-13-01") === false, "isValidIsoDate rejects month 13");
    ok(E.isValidIsoDate("2026-00-10") === false, "isValidIsoDate rejects month 00");
    ok(E.isValidIsoDate("2026-2-5") === false, "isValidIsoDate rejects non-padded date");
    ok(E.isValidIsoDate("2026-05-01 ") === false, "isValidIsoDate rejects trailing space");
    ok(E.isValidIsoDate(null) === false && E.isValidIsoDate("") === false, "isValidIsoDate rejects null/empty");

    // extractExpiriesFromText
    const sampleExpiryText = [
        "Passport Expires: 2029-05-10",
        "Expires: 2027-06-15",
        "expires: 2027-06-15", // duplicate (case-insensitive label + same date)
        "Expiry: 2027-08-20",
        "Valid Until: 2028-01-05",
        "Renewal: 2026-12-31",
        "Exp: 03/28",
        "Card Exp: 02/28", // leap year -> 2028-02-29
        "Backup Exp: 02/26", // non-leap -> 2026-02-28
        "Lease Expiry: 04/2029", // MM/YYYY -> 2029-04-30
        "Issued: 2020-01-01", // ignored (not expiry)
        "Expires: 2026-02-30", // invalid calendar date ignored
        "Exp: 13/28", // invalid month ignored
        "Expiry: MM/YY", // template placeholder ignored
        "Please check before Expires: ||2027-11-30||",
    ].join("\n");

    const extracted = E.extractExpiriesFromText(sampleExpiryText);
    const byDateLabel = new Map(extracted.map((x) => [`${x.date}|${x.label}`, x]));
    ok(extracted.length === 10, `extractExpiriesFromText extracted exactly 10 deduplicated valid dates (got ${extracted.length})`);
    ok(byDateLabel.has("2029-05-10|Passport Expires"), "extracts qualified Passport Expires: YYYY-MM-DD");
    ok(byDateLabel.has("2027-06-15|Expires"), "extracts and deduplicates Expires: YYYY-MM-DD");
    ok(byDateLabel.has("2027-08-20|Expiry"), "extracts Expiry: YYYY-MM-DD");
    ok(byDateLabel.has("2028-01-05|Valid Until"), "extracts Valid Until: YYYY-MM-DD");
    ok(byDateLabel.has("2026-12-31|Renewal"), "extracts Renewal: YYYY-MM-DD");
    ok(byDateLabel.has("2028-03-31|Exp"), "converts Exp: 03/28 -> 2028-03-31 (last day of March)");
    ok(byDateLabel.has("2028-02-29|Card Exp"), "converts Card Exp: 02/28 -> 2028-02-29 (leap year)");
    ok(byDateLabel.has("2026-02-28|Backup Exp"), "converts Backup Exp: 02/26 -> 2026-02-28 (non-leap)");
    ok(byDateLabel.has("2029-04-30|Lease Expiry"), "converts Lease Expiry: 04/2029 -> 2029-04-30");
    ok(byDateLabel.has("2027-11-30|Expires"), "extracts mid-sentence masked Expires without prose prefix");

    // HTML extraction & sensitive-envelope skip
    const htmlExpiry = "<div><strong>Expiry:</strong> 03/28</div><div><strong>Expires:</strong> 2027-09-01</div>";
    const fromHtml = E.extractExpiriesFromText(htmlExpiry);
    ok(
        fromHtml.length === 2 && fromHtml[0].date === "2028-03-31" && fromHtml[1].date === "2027-09-01",
        "extractExpiriesFromText parses HTML note content cleanly"
    );
    ok(
        E.extractExpiriesFromText(SN.wrapSensitive("QWJjZGVmMTIzNDU2")).length === 0,
        "extractExpiriesFromText skips locked sensitive-note envelopes"
    );

    // classifyExpiry
    const today = "2026-06-01";
    ok(deepEq(E.classifyExpiry("2026-05-31", today), { status: "expired", daysRemaining: -1 }), "classifyExpiry: -1d -> expired");
    ok(deepEq(E.classifyExpiry("2026-06-01", today), { status: "soon", daysRemaining: 0 }), "classifyExpiry: 0d -> soon");
    ok(deepEq(E.classifyExpiry("2026-07-01", today), { status: "soon", daysRemaining: 30 }), "classifyExpiry: 30d -> soon");
    ok(deepEq(E.classifyExpiry("2026-07-02", today), { status: "upcoming", daysRemaining: 31 }), "classifyExpiry: 31d -> upcoming");
    ok(deepEq(E.classifyExpiry("2026-07-31", today), { status: "upcoming", daysRemaining: 60 }), "classifyExpiry: 60d -> upcoming");
    ok(deepEq(E.classifyExpiry("2026-08-01", today), { status: "ok", daysRemaining: 61 }), "classifyExpiry: 61d -> ok");
    ok(E.classifyExpiry("2026-02-30", today) === null, "classifyExpiry returns null for invalid date");

    // collectVaultExpiries
    const files = [
        { id: "n1", name: "Passport" },
        { id: "n2", name: "Credit Card" },
        { id: "n3", name: "Domain" },
        { id: "n4", name: "Locked Vault Secret" },
        { id: "n5", name: "Long Term License" },
    ];
    const settingsJson = {
        note_expiries: {
            n1: { date: "2026-05-20", label: "Passport Expiry" }, // expired (-12)
            n3: "2026-07-15", // upcoming (+44), overrides duplicate text date
        },
    };
    const textsMap = new Map([
        ["n1", "Expires: 2026-05-20"], // duplicate of explicit -> deduplicated
        ["n2", "Exp: 06/26"], // 2026-06-30 -> soon (+29)
        ["n3", "Renewal: 2026-07-15\nSSL Expires: 2026-06-15"], // 07-15 deduped, 06-15 soon (+14)
        ["n4", SN.wrapSensitive("QWJjZGVmMTIzNDU2")], // locked sensitive -> skipped!
        ["n5", "Valid Until: 2027-01-01"], // ok (+214)
    ]);
    const vault = E.collectVaultExpiries(files, settingsJson, textsMap, today);
    ok(
        vault.expired === 1 && vault.soon === 2 && vault.upcoming === 1 && vault.ok === 1 && vault.items.length === 5,
        `collectVaultExpiries summary counts exact (expired=${vault.expired}, soon=${vault.soon}, upcoming=${vault.upcoming}, ok=${vault.ok}, total=${vault.items.length})`
    );
    ok(
        vault.items.every((it, idx) => idx === 0 || vault.items[idx - 1].daysRemaining <= it.daysRemaining),
        "collectVaultExpiries sorts items soonest date first"
    );
    ok(
        !vault.items.some((it) => it.noteId === "n4"),
        "collectVaultExpiries never extracts from locked sensitive notes"
    );
    ok(
        vault.items[0].noteId === "n1" && vault.items[0].source === "explicit",
        "explicit settingsJson expiry takes precedence over identical extracted date"
    );

    // buildSafeCalendarIcs (RFC 5545 + escaping + folding + zero-secret guarantee)
    const SECRET_PW = "Sup3rS3cretP@ssword999!";
    const SECRET_CARD = "4532-8910-4455-7788";
    const SECRET_PASSPORT = "Z99887766";
    const ics = E.buildSafeCalendarIcs({
        title: "Passport, Renewal; Dept \\ Office\nLong Title With Extra Unicode \u{1F512}\u{1F4C5} For Line Folding Check",
        isoDate: "2026-12-31",
        alarmDaysBefore: 7,
        // Extra fields intentionally passed to prove zero-secret guarantee ignores them!
        noteContent: `Password: ${SECRET_PW}\nCard: ${SECRET_CARD}\nPassport: ${SECRET_PASSPORT}`,
        password: SECRET_PW,
        cardNumber: SECRET_CARD,
        passportNumber: SECRET_PASSPORT,
    });

    ok(ics.startsWith("BEGIN:VCALENDAR\r\n") && ics.endsWith("END:VCALENDAR\r\n"), "ICS wrapped cleanly in BEGIN/END:VCALENDAR with CRLF");
    ok(!/(?<!\r)\n/.test(ics), "ICS uses strict RFC 5545 CRLF line endings everywhere");
    const rawLines = ics.split("\r\n").filter((l) => l.length > 0);
    const enc = new TextEncoder();
    const maxOctets = Math.max(...rawLines.map((l) => enc.encode(l).length));
    ok(maxOctets <= 75, `ICS folds every line to <= 75 UTF-8 octets (max observed: ${maxOctets})`);

    // Unfold RFC 5545 lines to inspect logical properties
    const unfolded = ics.replace(/\r\n[ \t]/g, "");
    ok(unfolded.includes("DTSTART;VALUE=DATE:20261231\r\n"), "ICS emits all-day DTSTART;VALUE=DATE:20261231");
    ok(unfolded.includes("DTEND;VALUE=DATE:20270101\r\n"), "ICS rolls over year cleanly to DTEND;VALUE=DATE:20270101");
    ok(
        unfolded.includes("SUMMARY:Passport\\, Renewal\\; Dept \\\\ Office\\nLong Title"),
        "ICS properly escapes commas, semicolons, backslashes, and newlines in SUMMARY"
    );
    ok(
        unfolded.includes("DESCRIPTION:Reminder exported from eNotesMgr. Open eNotesMgr to view details.\r\n"),
        "ICS uses safe fixed eNotesMgr DESCRIPTION"
    );
    ok(unfolded.includes("BEGIN:VALARM\r\n") && unfolded.includes("TRIGGER:-P7D\r\n") && unfolded.includes("END:VALARM\r\n"), "ICS includes RFC 5545 VALARM -P7D");
    ok(
        !ics.includes(SECRET_PW) && !ics.includes(SECRET_CARD) && !ics.includes(SECRET_PASSPORT) && !unfolded.includes(SECRET_PW),
        "ICS zero-secret guarantee: contains ZERO passwords, card numbers, passport numbers, or note content"
    );

    // Leap day rollover and alarmDaysBefore=0 in ICS
    const leapIcs = E.buildSafeCalendarIcs({ title: "Leap Check", isoDate: "2028-02-28", alarmDaysBefore: 14 });
    ok(
        leapIcs.includes("DTSTART;VALUE=DATE:20280228\r\n") &&
        leapIcs.includes("DTEND;VALUE=DATE:20280229\r\n") &&
        leapIcs.includes("TRIGGER:-P14D\r\n"),
        "ICS handles leap-day DTEND rollover and custom alarmDaysBefore"
    );
    const zeroAlarmIcs = E.buildSafeCalendarIcs({ title: "Same Day", isoDate: "2026-10-15", alarmDaysBefore: 0 });
    ok(zeroAlarmIcs.includes("TRIGGER:PT0S\r\n"), "ICS uses TRIGGER:PT0S when alarmDaysBefore is 0");

    // Plain object decryptedTextsMap + array note_expiries
    const objVault = E.collectVaultExpiries(
        [{ id: "p1", name: "Multi" }],
        { note_expiries: { p1: ["2026-06-10", { date: "2026-07-20", label: "Secondary" }] } },
        { p1: "Renewal: 2026-12-01" },
        today
    );
    ok(
        objVault.soon === 1 && objVault.upcoming === 1 && objVault.ok === 1 && objVault.items.length === 3,
        "collectVaultExpiries supports plain-object decryptedTextsMap and array explicit expiries"
    );

    let badIcsThrew = false;
    try { E.buildSafeCalendarIcs({ title: "Bad", isoDate: "2026-02-30" }); } catch { badIcsThrew = true; }
    ok(badIcsThrew, "buildSafeCalendarIcs throws on invalid ISO date");
}

// ============================================================================
// 3. breachAudit.js: extraction, weakness scoring, reuse audit, HIBP k-anonymity
// ============================================================================
console.log("breachAudit.js (www/js/lib/breachAudit.js)");
{
    const sampleNote = [
        "Website: https://bank.example.com",
        "Password: changeme",
        "Pass: ||InlinePass99||",
        "Passcode: 4829",
        "ATM PIN: 1234",
        "Secret: K9#mPx2!vQ8$nL4@",
        "API Key: sk_live_example_token_987654",
        "Token: https://ignore-url.example.com/tok",
        "Password: ••••••••••••",
        "Password: x",
        "2FA Secret: JBSWY3DPEHPK3PXP",
        "Password Hint: favorite pet",
        "Extra masked value ||hiddenVal42|| in prose",
    ].join("\n");

    const cands = B.extractCandidatePasswords("n1", "Bank", sampleNote);
    ok(cands.length === 7, `extractCandidatePasswords extracts 7 valid candidates ignoring URLs/bullets/1-char/2FA/hints (got ${cands.length})`);
    ok(cands.some((c) => c.label === "Password" && c.value === "changeme" && !c.isPin), "extracts weak real password 'changeme'");
    ok(
        cands.filter((c) => c.value === "InlinePass99").length === 1,
        "unwraps labeled Pass: ||InlinePass99|| without duplicating as inline mask"
    );
    ok(cands.some((c) => c.label === "Passcode" && c.value === "4829" && c.isPin === true), "flags numeric Passcode as isPin=true");
    ok(cands.some((c) => c.label === "ATM PIN" && c.value === "1234" && c.isPin === true), "flags ATM PIN as isPin=true");
    ok(cands.some((c) => c.label === "Secret" && c.value === "K9#mPx2!vQ8$nL4@"), "extracts Secret: value");
    ok(cands.some((c) => c.label === "API Key" && c.value === "sk_live_example_token_987654"), "extracts API Key: value");
    ok(cands.some((c) => c.value === "hiddenVal42" && c.label === "Masked Secret"), "extracts inline ||hiddenVal42|| mask");
    ok(
        !cands.some((c) => c.value.includes("http") || c.value.includes("•") || c.value === "x" || c.value === "JBSWY3DPEHPK3PXP"),
        "ignores URLs, bullet placeholders, single-char values, and 2FA secrets"
    );
    ok(
        B.extractCandidatePasswords("s1", "Locked", SN.wrapSensitive("QWJjZGVmMTIzNDU2")).length === 0,
        "extractCandidatePasswords skips locked sensitive notes"
    );

    // scorePasswordWeakness
    const wShort = B.scorePasswordWeakness("Ab1!xy");
    ok(wShort.weak && wShort.reasons.some((r) => /12/.test(r)), "flags password < 12 chars");

    const wLowVar = B.scorePasswordWeakness("abcdefghijkl");
    ok(wLowVar.weak && wLowVar.reasons.some((r) => /variety/i.test(r)), "flags single-class 12-char password");

    const wCommon1 = B.scorePasswordWeakness("123456");
    const wCommon2 = B.scorePasswordWeakness("MyPassword2026!");
    const wCommon3 = B.scorePasswordWeakness("qwertyUIOP99!");
    const wCommon4 = B.scorePasswordWeakness("SuperAdmin#2026");
    const wRepeat = B.scorePasswordWeakness("X9!aaaaaaaaaaaa");
    ok(wCommon1.weak && wCommon2.weak && wCommon3.weak && wCommon4.weak, "flags 123456, password, qwerty, admin patterns");
    ok(wRepeat.weak && wRepeat.reasons.some((r) => /repeated/i.test(r)), "flags repeated characters");

    const wPinShort = B.scorePasswordWeakness("8492", { isPin: true });
    const wPinSeq = B.scorePasswordWeakness("123456", { isPin: true });
    const wPinGood = B.scorePasswordWeakness("839204", { isPin: true });
    ok(wPinShort.weak && wPinShort.reasons.some((r) => /6/.test(r)), "flags PIN < 6 chars with PIN note");
    ok(wPinSeq.weak, "flags sequential 6-digit PIN 123456");
    ok(!wPinGood.weak && wPinGood.reasons.length === 0, "accepts random 6-digit PIN 839204");

    const sStrong = B.scorePasswordWeakness("K9#mPx2!vQ8$nL4@");
    const sPassphrase = B.scorePasswordWeakness("maple-river-cobalt-lantern-quartz");
    ok(!sStrong.weak && sStrong.reasons.length === 0, "accepts strong 16-char mixed password");
    ok(!sPassphrase.weak && sPassphrase.reasons.length === 0, "accepts long multi-word passphrase");

    // SHA-1 & SHA-256 test vectors
    const sha1Pw = await B.sha1HexUpper("password");
    ok(
        sha1Pw === "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
        `sha1HexUpper("password") === 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8 (got ${sha1Pw})`
    );
    const sha256Abc = await B.sha256Hex("abc");
    ok(
        sha256Abc === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "sha256Hex('abc') matches NIST vector"
    );

    // runLocalPasswordAudit
    const audit = await B.runLocalPasswordAudit([
        { id: "a", name: "Email", text: "Password: SharedStrong!99Xq\nPIN: 4829" },
        { id: "b", name: "Shopping", text: "Password: SharedStrong!99Xq" },
        { id: "c", name: "Router", text: "Password: password" },
        { id: "d", name: "Locked", text: SN.wrapSensitive("QWJjZGVmMTIzNDU2") },
    ]);
    ok(audit.totalChecked === 4 && audit.candidates.length === 4, "runLocalPasswordAudit checks 4 candidates and skips locked sensitive note");
    ok(audit.weak.length === 2, `runLocalPasswordAudit flags 2 weak entries (4-digit PIN + 'password', got ${audit.weak.length})`);
    ok(
        audit.reusedGroups.length === 1 &&
        audit.reusedGroups[0].count === 2 &&
        audit.reusedGroups[0].entries.length === 2 &&
        audit.reusedGroups[0].hash === (await B.sha256Hex("SharedStrong!99Xq")),
        "runLocalPasswordAudit groups reused passwords by SHA-256 hash"
    );
    ok(
        !JSON.stringify(audit.weak).includes("password") && !JSON.stringify(audit.reusedGroups).includes("SharedStrong!99Xq"),
        "weak and reusedGroups reports omit plaintext password values"
    );

    // parseHibpRangeResponse
    const hibpSample = [
        "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0", // padded zero-count line -> MUST ignore!
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:42",
        "MALFORMED_LINE",
        "SHORT:10",
    ].join("\r\n");
    const parsedRange = B.parseHibpRangeResponse(hibpSample);
    ok(
        parsedRange.size === 2 &&
        parsedRange.get("1E4C9B93F3F0682250B6CF8331B7EE68FD8") === 9545824 &&
        parsedRange.get("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB") === 42 &&
        !parsedRange.has("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        "parseHibpRangeResponse parses valid counts, uppercases suffixes, and ignores 0-count padded lines"
    );

    // runHibpBreachCheck with mocked fetch verifying strict k-anonymity
    const safePw = "Zq9!mK2#vP7$wR4@xT8&";
    const safeSha1 = await B.sha1HexUpper(safePw);
    const pwPrefix = sha1Pw.slice(0, 5);
    const pwSuffix = sha1Pw.slice(5);
    const safePrefix = safeSha1.slice(0, 5);
    const safeSuffix = safeSha1.slice(5);

    const calls = [];
    const progressEvents = [];
    const mockFetch = async (url, init) => {
        calls.push({ url, init });
        if (url === `https://api.pwnedpasswords.com/range/${pwPrefix}`) {
            return {
                ok: true,
                status: 200,
                text: async () =>
                    `${pwSuffix}:3861493\r\n00000000000000000000000000000000000:0\r\n`,
            };
        }
        if (url === `https://api.pwnedpasswords.com/range/${safePrefix}`) {
            // Include exact suffix with count 0 (simulated Add-Padding decoy) -> MUST NOT trigger breach!
            return {
                ok: true,
                status: 200,
                text: async () => `${safeSuffix}:0\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:12\r\n`,
            };
        }
        throw new Error(`Unexpected URL: ${url}`);
    };

    const hibpRes = await B.runHibpBreachCheck(
        [
            { noteId: "n1", noteName: "Router", label: "Password", value: "password" },
            { noteId: "n2", noteName: "Backup", label: "Password", value: "password" }, // same prefix -> deduped!
            { noteId: "n3", noteName: "Vault", label: "Secret", value: safePw },
        ],
        {
            fetchImpl: mockFetch,
            onProgress: (ev) => progressEvents.push(ev),
        }
    );

    ok(
        calls.length === 2 && hibpRes.prefixesQueried === 2 && hibpRes.checkedCount === 3,
        `runHibpBreachCheck deduplicates prefixes (2 fetches for 3 candidates)`
    );
    ok(
        calls.every((c) => {
            const parsed = new URL(c.url);
            return (
                /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/.test(c.url) &&
                !parsed.pathname.includes(sha1Pw) &&
                !parsed.pathname.toLowerCase().includes("password") &&
                !c.url.includes(safePw) &&
                parsed.search === "" &&
                deepEq(c.init, { headers: { "Add-Padding": "true" } })
            );
        }),
        "runHibpBreachCheck sends ONLY 5-char prefix URL + { headers: { 'Add-Padding': 'true' } } (zero password/full-hash leaks)"
    );
    ok(
        hibpRes.breached.length === 2 &&
        hibpRes.breached.every((b) => b.count === 3861493) &&
        !hibpRes.breached.some((b) => b.noteId === "n3"),
        "runHibpBreachCheck returns exact breach count for matched suffixes and ignores 0-count padded decoy"
    );
    ok(progressEvents.length === 2 && progressEvents[1].completed === 2 && progressEvents[1].total === 2, "runHibpBreachCheck fires onProgress callback");

    let emptyCalls = 0;
    const emptyHibp = await B.runHibpBreachCheck([], { fetchImpl: async () => { emptyCalls++; } });
    ok(emptyCalls === 0 && emptyHibp.prefixesQueried === 0 && emptyHibp.checkedCount === 0 && emptyHibp.breached.length === 0, "empty candidate list makes 0 fetch calls");

    // HTML rich-text template extraction
    const htmlPassNote = [
        "<div><strong>Password:</strong> <span class=\"secret-mask\">Hunter22!</span></div>",
        "<div><strong>API Key / Token:</strong> <span class=\"secret-mask\"><code class=\"mono-inline\">tok_prod_998877</code></span></div>",
        "<div><strong>CVV / PIN:</strong> <span class=\"secret-mask\">4829</span></div>",
    ].join("\n");
    const htmlCands = B.extractCandidatePasswords("h1", "Server", htmlPassNote);
    ok(
        htmlCands.length === 3 &&
        htmlCands[0].value === "Hunter22!" &&
        htmlCands[1].value === "tok_prod_998877" &&
        htmlCands[2].value === "4829" && htmlCands[2].isPin === true,
        "extractCandidatePasswords parses HTML template password, API key/token, and PIN fields"
    );

    // Non-OK HIBP HTTP error rejects cleanly
    let hibpErrThrew = false;
    try {
        await B.runHibpBreachCheck(
            [{ noteId: "n1", noteName: "X", label: "Password", value: "password" }],
            { fetchImpl: async () => ({ ok: false, status: 429, text: async () => "rate limited" }) }
        );
    } catch (e) {
        hibpErrThrew = /429/.test(e.message);
    }
    ok(hibpErrThrew, "runHibpBreachCheck rejects cleanly on non-OK HTTP status");
}

// ============================================================================
// 4. deadDrop.js: real crypto.wasm round-trip, CSP, zero leaks, live VM decrypt
// ============================================================================
console.log("deadDrop.js (www/js/lib/deadDrop.js)");
{
    const expectedCsp =
        "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:; object-src 'none'; base-uri 'none'; form-action 'none';";
    ok(DD.DEAD_DROP_CSP === expectedCsp, "DEAD_DROP_CSP matches strict offline policy verbatim");

    // Passphrase validation
    ok(!DD.validateDeadDropPassphrase("").ok, "validateDeadDropPassphrase rejects empty");
    ok(!DD.validateDeadDropPassphrase("        ").ok, "validateDeadDropPassphrase rejects whitespace-only");
    ok(!DD.validateDeadDropPassphrase("short7!").ok, "validateDeadDropPassphrase rejects < 8 chars");
    ok(DD.validateDeadDropPassphrase("valid8!!").ok, "validateDeadDropPassphrase accepts >= 8 chars");

    // Load real crypto.wasm + wasi-shim.js + crypto.js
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

    const NOTE_TITLE = "Emergency Recovery / Info </script><img src=x onerror=alert(1)>";
    const NOTE_SECRET_HTML =
        "<div><strong>Safe Combo:</strong> 42-19-88</div><div><script>alert('bad')</script>Breakout </script> test</div>";
    const ONE_TIME_PASS = "Amber-Falcon-9274!";

    const result = await DD.createDeadDropFile({
        title: NOTE_TITLE,
        noteHtmlOrText: NOTE_SECRET_HTML,
        passphrase: ONE_TIME_PASS,
        encryptFn: (pt, pw) => cryptoMod.encryptVerified(pt, pw),
        loadAssetsFn: async () => ({ cryptoWasmB64, wasiShimJs, cryptoJs }),
        createdIso: "2026-12-27T12:00:00.000Z",
    });

    ok(
        result.filename.endsWith("-deaddrop.html") && !/[\/\\<>:*?"|]/.test(result.filename),
        `createDeadDropFile produces sanitized -deaddrop.html filename (${result.filename})`
    );
    ok(
        result.html.includes(`<meta http-equiv="Content-Security-Policy" content="${DD.DEAD_DROP_CSP}" />`),
        "Dead Drop HTML embeds exact DEAD_DROP_CSP meta tag"
    );
    ok(
        result.html.includes(cryptoWasmB64),
        "Dead Drop HTML embeds valid base64 crypto.wasm payload"
    );
    ok(
        !result.html.includes("42-19-88") && !result.html.includes(ONE_TIME_PASS),
        "Dead Drop HTML contains ZERO plaintext note content and ZERO passphrase leak"
    );
    ok(!/\binnerHTML\b/.test(result.html), "Dead Drop HTML contains ZERO innerHTML references");

    const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b", "i");
    ok(!bareNameRe.test(result.html), "Dead Drop HTML contains ZERO bare product-name typos");

    // Ensure exactly one <script>...</script> tag (no premature </script> breakout!)
    const scriptMatches = result.html.match(/<script>([\s\S]*?)<\/script>/g) || [];
    ok(scriptMatches.length === 1, "Dead Drop HTML contains exactly one uncorrupted <script> block (no </script> breakout)");

    // LIVE EXECUTION TEST: run the generated inline <script> inside an isolated Node VM!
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

    await ctx.__ENOTESMGR_DEAD_DROP__.ready;
    const decryptedRaw = await ctx.__ENOTESMGR_DEAD_DROP__.decrypt(ONE_TIME_PASS);
    const decryptedPayload = JSON.parse(decryptedRaw);

    ok(
        decryptedPayload.v === 1 &&
        decryptedPayload.title === NOTE_TITLE &&
        decryptedPayload.kind === "html" &&
        decryptedPayload.body === NOTE_SECRET_HTML,
        "Live VM execution of generated Dead Drop HTML decrypts exact original payload with one-time passphrase"
    );

    let wrongPassError = "";
    try {
        await ctx.__ENOTESMGR_DEAD_DROP__.decrypt("Wrong-Passphrase-999!");
    } catch (err) {
        wrongPassError = err.message;
    }
    ok(
        wrongPassError === "Bad password or corrupted ciphertext",
        `Live VM Dead Drop rejects wrong passphrase cleanly (${wrongPassError})`
    );

    // Plain-text Dead Drop mode + default encryptVerified path (encryptFn omitted!)
    const plainDrop = await DD.createDeadDropFile({
        title: "Plain Note.html",
        noteHtmlOrText: "Just plain text line 1\nLine 2",
        passphrase: ONE_TIME_PASS,
        loadAssetsFn: async () => ({ cryptoWasmB64, wasiShimJs, cryptoJs }),
    });
    ok(plainDrop.filename === "Plain Note-deaddrop.html", "strips duplicate .html suffix before -deaddrop.html");

    const plainScript = (plainDrop.html.match(/<script>([\s\S]*?)<\/script>/) || [])[1];
    const plainBox = { ...sandbox };
    plainBox.globalThis = plainBox;
    const plainCtx = vm.createContext(plainBox);
    vm.runInContext(plainScript, plainCtx);
    await plainCtx.__ENOTESMGR_DEAD_DROP__.ready;
    const plainDec = JSON.parse(await plainCtx.__ENOTESMGR_DEAD_DROP__.decrypt(ONE_TIME_PASS));
    ok(
        plainDec.kind === "text" && plainDec.body === "Just plain text line 1\nLine 2",
        "createDeadDropFile defaults to encryptVerified, auto-detects plain text kind, and round-trips cleanly"
    );

    // Invalid passphrase rejected by createDeadDropFile
    let shortPassThrew = false;
    try {
        await DD.createDeadDropFile({
            title: "Test",
            noteHtmlOrText: "secret",
            passphrase: "short",
            encryptFn: () => "abc",
            loadAssetsFn: async () => ({ cryptoWasmB64, wasiShimJs, cryptoJs }),
        });
    } catch {
        shortPassThrew = true;
    }
    ok(shortPassThrew, "createDeadDropFile throws on passphrase shorter than 8 characters");

    // buildDeadDropHtml rejects missing required inputs
    let missingArgsThrew = false;
    try { DD.buildDeadDropHtml({ title: "No cipher" }); } catch { missingArgsThrew = true; }
    ok(missingArgsThrew, "buildDeadDropHtml rejects missing ciphertext/assets");
}

// ============================================================================
// 5. CLI -m rotate with Trash/ folder (normal + sensitive trashed notes)
// ============================================================================
console.log("CLI -m rotate with Trash/ folder (www/enotesmgr-export-cli.js)");
{
    if (!globalThis.__CRYPTO_WASM_BYTES__) {
        globalThis.__CRYPTO_WASM_BYTES__ = fs
            .readFileSync(path.join(root, "www/js/crypto/crypto.wasm"))
            .toString("base64");
    }
    const C = await imp("www/js/crypto/crypto.js");
    await C.cryptoReady;
    const tryDec = (cipher, pass) => {
        try { return C.decryptData(cipher, pass); } catch { return null; }
    };

    const CLI = path.join(root, "www", "enotesmgr-export-cli.js");
    const FF = path.join(root, "tests", "cli", "fakefetch.cjs");
    const FOLDER = "application/vnd.google-apps.folder";
    const EMAIL = "trash-rotate@gmail.com";
    const OLD_MASTER = "OldMaster123";
    const OLD_FP = "11111111-2222-4333-8444-555555555555";
    const NEW_MASTER = "NewMaster789";
    const NEW_FP = "99999999-8888-4777-8666-555555555555";
    const SENS_PW_ACTIVE = "ActiveSens99!";
    const SENS_PW_TRASH = "TrashedSens88!";
    const meta = (created, modified, how, type, sensitive) => ({
        DateTimeCreated: created,
        DateTimeModified: modified,
        CreationMethod: how,
        FileType: type,
        ...(sensitive ? { Sensitive: "yes" } : {}),
    });

    const activeNormalContent = "<div>Active normal note body</div>";
    const activeSensInner = "<div>Active sensitive secret 1111</div>";
    const activeSensEnvelope = SN.wrapSensitive(C.encryptVerified(activeSensInner, SENS_PW_ACTIVE));

    const trashNormalContent = "<div>Trashed normal note body</div>";
    const trashSensInner = "<div>Trashed sensitive secret 9999</div>";
    const trashSensEnvelope = SN.wrapSensitive(C.encryptVerified(trashSensInner, SENS_PW_TRASH));

    const origSettings = {
        session_timeout_seconds: 600,
        app_theme: "Dark",
        trash_days: 90,
        trashed_notes: {
            a8: { name: "old-draft", deletedAt: "2026-12-20T10:00:00.000Z", sensitive: false },
            a9: { name: "old-secret", deletedAt: "2026-12-21T11:00:00.000Z", sensitive: true },
        },
    };

    const oldTree = [
        { id: "a1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "a2", name: "Config", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a3", name: "Entries", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a4", name: "Recovery", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a5", name: "Trash", parents: ["a1"], mimeType: FOLDER, content: "" },
        {
            id: "a6",
            name: "config.json",
            parents: ["a2"],
            mimeType: "text/plain",
            content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER),
            appProperties: meta("2025-01-01T00:00", "2025-01-01T00:00", "app", "config"),
        },
        {
            id: "a7",
            name: "settings.json",
            parents: ["a2"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify(origSettings), OLD_FP),
            appProperties: meta("2025-01-01T00:00", "2026-12-21T11:00", "app", "settings"),
        },
        {
            id: "a10",
            name: "recovery-a1",
            parents: ["a4"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"),
            appProperties: meta("2025-01-01T00:00", "2025-01-01T00:00", "app", "recovery"),
        },
        {
            id: "a11",
            name: "active-normal",
            parents: ["a3"],
            mimeType: "text/plain",
            content: C.encryptData(activeNormalContent, OLD_FP),
            appProperties: meta("2025-02-01T10:00", "2026-01-01T10:00", "new", "richtext"),
        },
        {
            id: "a12",
            name: "active-secret",
            parents: ["a3"],
            mimeType: "text/plain",
            content: C.encryptData(activeSensEnvelope, OLD_FP),
            appProperties: meta("2025-02-02T10:00", "2026-01-02T10:00", "new", "richtext", true),
        },
        {
            id: "a8",
            name: "old-draft",
            parents: ["a5"],
            mimeType: "text/plain",
            content: C.encryptData(trashNormalContent, OLD_FP),
            appProperties: meta("2025-03-01T10:00", "2026-12-20T10:00", "new", "richtext"),
        },
        {
            id: "a9",
            name: "old-secret",
            parents: ["a5"],
            mimeType: "text/plain",
            content: C.encryptData(trashSensEnvelope, OLD_FP),
            appProperties: meta("2025-03-02T10:00", "2026-12-21T11:00", "new", "richtext", true),
        },
    ];

    const setupTree = [
        { id: "n1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "n2", name: "Config", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n3", name: "Entries", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n4", name: "Recovery", parents: ["n1"], mimeType: FOLDER, content: "" },
        {
            id: "n5",
            name: "config.json",
            parents: ["n2"],
            mimeType: "text/plain",
            content: C.encryptVerified(JSON.stringify({ file_password: NEW_FP }), NEW_MASTER),
            appProperties: meta("2026-12-27T12:00", "2026-12-27T12:00", "app", "config"),
        },
        {
            id: "n6",
            name: "settings.json",
            parents: ["n2"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP),
            appProperties: meta("2026-12-27T12:00", "2026-12-27T12:00", "app", "settings"),
        },
        {
            id: "n7",
            name: "recovery-n1",
            parents: ["n4"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"),
            appProperties: meta("2026-12-27T12:00", "2026-12-27T12:00", "app", "recovery"),
        },
    ];

    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-w2-rotate-"));
    try {
        const driveFile = path.join(workDir, "drive.json");
        const setupFile = path.join(workDir, "setup.json");
        const runCwd = path.join(workDir, "run");
        fs.mkdirSync(runCwd);
        fs.writeFileSync(driveFile, JSON.stringify(oldTree));
        fs.writeFileSync(setupFile, JSON.stringify(setupTree));

        const stdinSeq = `GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\nNEWTOKEN\n${NEW_MASTER}\n`;
        const res = spawnSync(process.execPath, ["-r", FF, CLI, "-m", "rotate"], {
            cwd: runCwd,
            input: stdinSeq,
            encoding: "utf8",
            timeout: 120_000,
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
            `-m rotate with Trash/ succeeds (exit ${res.status})` + (res.status === 0 ? "" : `: ${out.slice(-500)}`)
        );

        const rotDirs = fs.readdirSync(runCwd).filter((d) => d.startsWith("eNotes Manager Rotation_"));
        ok(rotDirs.length === 1, "created single rotation folder");
        if (rotDirs.length === 1) {
            const rotDir = path.join(runCwd, rotDirs[0]);
            const rotState = JSON.parse(fs.readFileSync(path.join(rotDir, "rotation.json"), "utf8"));
            ok(
                rotState.phase === "done" && rotState.notes === 2 && rotState.trashed === 2 && rotState.settings === true,
                `rotation.json records phase=done, notes=2, trashed=2, settings=true`
            );
            ok(
                fs.existsSync(path.join(rotDir, "trash")) && fs.readdirSync(path.join(rotDir, "trash")).length === 2,
                "rotation folder saved both trashed notes into trash/"
            );
        }

        const after = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const newEntries = after.filter((f) => f.parents && f.parents.includes("n3"));
        const newTrashFolder = after.find((f) => f.name === "Trash" && f.mimeType === FOLDER && f.parents && f.parents.includes("n1"));
        ok(Boolean(newTrashFolder), "recreated Trash/ subfolder under the new eNotes Manager folder");

        const newTrashed = newTrashFolder ? after.filter((f) => f.parents && f.parents.includes(newTrashFolder.id)) : [];
        ok(newEntries.length === 2 && newTrashed.length === 2, `restored 2 active notes and 2 trashed notes (got ${newEntries.length} active, ${newTrashed.length} trashed)`);

        const allRotatedNotes = [...newEntries, ...newTrashed];
        ok(
            allRotatedNotes.every((f) => tryDec(f.content, OLD_FP) === null && tryDec(f.content, NEW_FP) !== null),
            "all active and trashed notes decrypt under NEW file_password and NOT old file_password"
        );

        const rotActiveNormal = newEntries.find((f) => f.name === "active-normal");
        const rotActiveSens = newEntries.find((f) => f.name === "active-secret");
        const rotTrashNormal = newTrashed.find((f) => f.name === "old-draft");
        const rotTrashSens = newTrashed.find((f) => f.name === "old-secret");

        ok(
            rotActiveNormal && tryDec(rotActiveNormal.content, NEW_FP) === activeNormalContent &&
            rotTrashNormal && tryDec(rotTrashNormal.content, NEW_FP) === trashNormalContent,
            "normal active and trashed notes preserve exact plaintext content after rotation"
        );
        ok(
            rotActiveSens && tryDec(rotActiveSens.content, NEW_FP) === activeSensEnvelope &&
            C.decryptData(SN.unwrapSensitive(tryDec(rotActiveSens.content, NEW_FP)), SENS_PW_ACTIVE) === activeSensInner &&
            rotActiveSens.appProperties && rotActiveSens.appProperties.Sensitive === "yes" &&
            rotTrashSens && tryDec(rotTrashSens.content, NEW_FP) === trashSensEnvelope &&
            C.decryptData(SN.unwrapSensitive(tryDec(rotTrashSens.content, NEW_FP)), SENS_PW_TRASH) === trashSensInner &&
            rotTrashSens.appProperties && rotTrashSens.appProperties.Sensitive === "yes",
            "sensitive active and trashed notes preserve exact inner envelope, note password decryption, and Sensitive=yes metadata"
        );

        const newSettingsFile = after.find((f) => f.name === "settings.json" && f.parents && f.parents.includes("n2"));
        const decSettings = newSettingsFile ? JSON.parse(tryDec(newSettingsFile.content, NEW_FP) || "null") : null;
        ok(
            decSettings && decSettings.trash_days === 90 && decSettings.app_theme === "Dark" && decSettings.session_timeout_seconds === 600,
            "settings.json (including trash_days=90) preserved and re-encrypted under NEW file_password"
        );
    } finally {
        fs.rmSync(workDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 6. Guardrail checks (zero innerHTML, zero bare product name across Wave 2)
// ============================================================================
console.log("Guardrails: zero innerHTML and zero bare product name across Wave 2 files");
{
    const libFiles = [
        "www/js/lib/diff.js",
        "www/js/lib/expiry.js",
        "www/js/lib/breachAudit.js",
        "www/js/lib/deadDrop.js",
    ];
    for (const rel of libFiles) {
        const src = fs.readFileSync(path.join(root, rel), "utf8");
        ok(!/\binnerHTML\b/.test(src), `${rel} contains zero innerHTML references`);
    }

    const allWave2Files = [...libFiles, "tests/phase3-wave2.test.mjs"];
    const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b", "i");
    for (const rel of allWave2Files) {
        const src = fs.readFileSync(path.join(root, rel), "utf8");
        ok(!bareNameRe.test(src), `${rel} contains zero bare product-name typos`);
    }
}

console.log(`\nSUMMARY: ${passed} passed, ${failures} failed (${passed + failures} total)`);
process.exitCode = failures ? 1 : 0;
