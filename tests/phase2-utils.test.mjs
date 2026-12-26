// Phase 2 utility module tests (wordlist, password/passphrase generator,
// note templates, and exported HTML strict CSP), run in Node.
// Usage: node tests/phase2-utils.test.mjs   (or via tests/run-all.mjs)

import path from "path";
import { fileURLToPath, pathToFileURL } from "url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const imp = (p) => import(pathToFileURL(path.join(root, p)).href);

let failures = 0;
const ok = (cond, msg) => {
    console.log((cond ? "  PASS " : "  FAIL ") + msg);
    if (!cond) failures++;
};

const { WORDS } = await imp("www/js/lib/wordlist.js");
const {
    randomInt,
    generateRandomPassword,
    generatePassphrase,
    strengthLabel,
} = await imp("www/js/lib/pwgen.js");
const { NOTE_TEMPLATES } = await imp("www/js/lib/templates.js");
const { buildNoteExport } = await imp("www/js/lib/noteExport.js");

console.log("Wordlist (www/js/lib/wordlist.js)");
const wordSet = new Set(WORDS);
ok(Array.isArray(WORDS) && WORDS.length === 2048, `WORDS has exact length 2048 (got ${WORDS.length})`);
ok(wordSet.size === 2048, `all 2048 words are unique (got ${wordSet.size})`);
const badFormat = WORDS.filter((w) => !/^[a-z]{4,7}$/.test(w));
ok(badFormat.length === 0, `every word matches /^[a-z]{4,7}$/${badFormat.length ? ` (bad: ${badFormat.slice(0, 5).join(", ")})` : ""}`);
ok(WORDS.every((w) => !/enotes/i.test(w)), "wordlist contains zero bare eNotes strings");

console.log("Random password generator (www/js/lib/pwgen.js)");
{
    for (const len of [8, 20, 64]) {
        const res = generateRandomPassword({ length: len });
        ok(res.value.length === len, `length ${len} produces exact length ${len}`);
    }
    ok(generateRandomPassword({ length: 3 }).value.length === 8, "length below 8 clamps to 8");
    ok(generateRandomPassword({ length: 99 }).value.length === 64, "length above 64 clamps to 64");

    const upperRe = /[A-Z]/;
    const lowerRe = /[a-z]/;
    const digitRe = /[0-9]/;
    const symbolRe = /[!@#$%^&*()\-_=+\[\]{}|;:,.<>?]/;

    let allPresent50 = true;
    for (let i = 0; i < 50; i++) {
        const { value } = generateRandomPassword({ length: 12 });
        if (!upperRe.test(value) || !lowerRe.test(value) || !digitRe.test(value) || !symbolRe.test(value)) {
            allPresent50 = false;
            break;
        }
    }
    ok(allPresent50, "all 4 enabled charsets guaranteed present across 50 runs");

    let subsetOk = true;
    for (let i = 0; i < 50; i++) {
        const { value } = generateRandomPassword({
            length: 16,
            upper: true,
            lower: false,
            digits: true,
            symbols: false,
        });
        if (!upperRe.test(value) || !digitRe.test(value) || lowerRe.test(value) || symbolRe.test(value)) {
            subsetOk = false;
            break;
        }
    }
    ok(subsetOk, "subset selection (upper + digits only) strictly enforced across 50 runs");

    const ambigRe = /[0Oo1lI|]/;
    let ambigClean = true;
    for (let i = 0; i < 50; i++) {
        const { value } = generateRandomPassword({ length: 64, excludeAmbiguous: true });
        if (ambigRe.test(value)) {
            ambigClean = false;
            break;
        }
    }
    ok(ambigClean, "excludeAmbiguous never produces 0, O, o, 1, l, I, or | across 50 runs (length 64)");

    let threwOnEmpty = false;
    try {
        generateRandomPassword({ upper: false, lower: false, digits: false, symbols: false });
    } catch {
        threwOnEmpty = true;
    }
    ok(threwOnEmpty, "throws when all character sets are disabled");

    // Pool sizes: upper=26, lower=26, digits=10, symbols=26 -> total=88
    // Without ambiguous (0,O,o,1,l,I,|): 24+24+8+25 = 81
    const full20 = generateRandomPassword({ length: 20 });
    const expectedFull20 = Math.round(20 * Math.log2(88));
    ok(full20.entropyBits === expectedFull20, `default 20-char entropy math accurate (${full20.entropyBits} === ${expectedFull20})`);

    const noAmbig20 = generateRandomPassword({ length: 20, excludeAmbiguous: true });
    const expectedNoAmbig20 = Math.round(20 * Math.log2(81));
    ok(noAmbig20.entropyBits === expectedNoAmbig20, `excludeAmbiguous 20-char entropy math accurate (${noAmbig20.entropyBits} === ${expectedNoAmbig20})`);

    const digits12 = generateRandomPassword({ length: 12, upper: false, lower: false, digits: true, symbols: false });
    const expectedDigits12 = Math.round(12 * Math.log2(10));
    ok(digits12.entropyBits === expectedDigits12, `digits-only 12-char entropy math accurate (${digits12.entropyBits} === ${expectedDigits12})`);

    const sampleSet = new Set(Array.from({ length: 10 }, () => generateRandomPassword().value));
    ok(sampleSet.size === 10, "10 consecutive passwords are all distinct");

    const rInt = randomInt(100);
    ok(Number.isInteger(rInt) && rInt >= 0 && rInt < 100, `randomInt(100) returns integer in [0, 100) (got ${rInt})`);

    const buckets = [
        [0, "Weak"],
        [44, "Weak"],
        [45, "Fair"],
        [59, "Fair"],
        [60, "Strong"],
        [79, "Strong"],
        [80, "Very Strong"],
        [128, "Very Strong"],
    ];
    ok(
        buckets.every(([bits, label]) => strengthLabel(bits) === label),
        "strengthLabel buckets accurate across all thresholds (<45 Weak, 45-59 Fair, 60-79 Strong, >=80 Very Strong)"
    );
}

console.log("Passphrase generator (www/js/lib/pwgen.js)");
{
    let countsOk = true;
    for (let n = 3; n <= 8; n++) {
        const res = generatePassphrase({ words: n, separator: "-" });
        const parts = res.value.split("-");
        if (parts.length !== n || !parts.every((w) => wordSet.has(w))) {
            countsOk = false;
            break;
        }
    }
    ok(countsOk, "passphrases of 3-8 words have exact word counts and every word comes from WORDS");

    ok(generatePassphrase({ words: 1 }).value.split("-").length === 3, "word count below 3 clamps to 3");
    ok(generatePassphrase({ words: 20 }).value.split("-").length === 8, "word count above 8 clamps to 8");

    for (const sep of ["-", " ", ".", "_"]) {
        const { value } = generatePassphrase({ words: 4, separator: sep });
        const parts = value.split(sep);
        ok(parts.length === 4 && parts.every((w) => wordSet.has(w)), `separator ${JSON.stringify(sep)} joins 4 valid words`);
    }

    const cap = generatePassphrase({ words: 5, separator: "-", capitalize: true });
    const capParts = cap.value.split("-");
    ok(
        capParts.every((w) => /^[A-Z][a-z]{3,6}$/.test(w) && wordSet.has(w.toLowerCase())),
        "capitalize: true capitalizes first letter of each word from WORDS"
    );

    let numOk = true;
    for (let i = 0; i < 30; i++) {
        const res = generatePassphrase({ words: 5, separator: "-", includeNumber: true });
        const parts = res.value.split("-");
        const withDigit = parts.filter((p) => /\d$/.test(p));
        const strippedAllValid = parts.every((p) => wordSet.has(p.replace(/\d$/, "")));
        const expectedBits = Math.round(5 * Math.log2(WORDS.length) + Math.log2(10 * 5));
        if (withDigit.length !== 1 || !strippedAllValid || res.entropyBits !== expectedBits) {
            numOk = false;
            break;
        }
    }
    ok(numOk, "includeNumber: true appends a digit to one word, keeps all base words in WORDS, and adds log2(10 * words) bits");

    const defaultPhrase = generatePassphrase();
    ok(
        defaultPhrase.entropyBits >= 55 && defaultPhrase.entropyBits === 55,
        `default 5-word passphrase entropy >= 55 bits (got ${defaultPhrase.entropyBits})`
    );
}

console.log("Note templates (www/js/lib/templates.js)");
{
    const expectedIds = ["login", "bank", "server", "identity", "recovery"];
    const actualIds = NOTE_TEMPLATES.map((t) => t.id);
    ok(
        NOTE_TEMPLATES.length === 5 && expectedIds.every((id) => actualIds.includes(id)),
        `all 5 templates present (${actualIds.join(", ")})`
    );

    const byId = Object.fromEntries(NOTE_TEMPLATES.map((t) => [t.id, t]));
    ok(
        NOTE_TEMPLATES.every((t) => typeof t.name === "string" && t.name.length > 0 && typeof t.html === "string" && t.html.trim().length > 0),
        "every template has non-empty name and HTML"
    );
    ok(
        NOTE_TEMPLATES.every((t) => !/<script\b/i.test(t.html) && !/\bon[a-z]+\s*=/i.test(t.html) && !/javascript:/i.test(t.html)),
        "zero <script> tags, on* event handlers, or javascript: URIs in any template"
    );
    ok(
        ["login", "bank", "server", "identity"].every((id) => byId[id].html.includes('class="secret-mask"')),
        "login, bank, server, and identity templates include .secret-mask fields"
    );
    ok(
        byId.server.html.includes('class="mono-inline"') && byId.recovery.html.includes('class="mono-inline"'),
        "server and recovery templates include .mono-inline formatting"
    );
    ok(
        byId.recovery.html.includes('class="checklist-row"') && byId.recovery.html.includes('class="checklist-box"'),
        "recovery template includes .checklist-row and .checklist-box items"
    );
}

console.log("Exported HTML strict CSP (www/js/lib/noteExport.js)");
{
    const sampleTemplate = NOTE_TEMPLATES.find((t) => t.id === "login");
    const exported = buildNoteExport("My Login", sampleTemplate.html);
    const html = Buffer.from(exported.bytes).toString("utf8");

    ok(exported.filename === "My Login.html" && exported.mime === "text/html", "rich-text export produces .html artifact");
    const cspMatch = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"\s*\/?>/i);
    ok(Boolean(cspMatch), "exported HTML includes <meta http-equiv=\"Content-Security-Policy\">");
    const csp = cspMatch ? cspMatch[1] : "";
    ok(
        csp.includes("default-src 'none'") &&
        csp.includes("style-src 'unsafe-inline'") &&
        csp.includes("img-src data: blob:") &&
        csp.includes("media-src data: blob:"),
        `strict CSP directives present (${csp})`
    );
    ok(
        html.includes(".secret-mask") && html.includes(".mono-inline") && html.includes(".checklist-row"),
        "exported HTML embeds standalone styles for .secret-mask, .mono-inline, and .checklist-row"
    );
}

console.log(failures ? `\n${failures} FAILURE(S)` : "\nALL PASSED");
process.exitCode = failures ? 1 : 0;
