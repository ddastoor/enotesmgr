// Phase 4 Wave 7 test suite (Node 22, zero browser required):
//   1. Export CLI `-m rotate` (one-shot): Phase 4 Drive-ID remapping for
//      `offline_selected_ids` & `scratchpad_note_id` alongside `pinned_ids`,
//      `note_tags`, `note_expiries`, `trashed_notes`, `device_epoch + 1`, and
//      verbatim preservation of `offline_cache_scope`, `note_sort_order`,
//      `custom_templates`, and unknown future settings keys.
//   2. Export CLI `-m rotate` (paused & multi-resumed): lossless 1-to-1
//      remapping of `offline_selected_ids` and `scratchpad_note_id` across
//      wipe -> pause -> partial upload failures -> settings retry -> finish,
//      with idempotent `device_epoch + 1` (never double-bumped).
//   3. Export CLI `-m rotate` edge cases: all-stale `offline_selected_ids`,
//      deleted/unmapped `scratchpad_note_id`, non-array / blank values cleanly
//      omitted from rotated settings.json.
//   4. Export CLI `-m off` browser backup decryption (`.enotesmgr-backup.json`):
//      `-b` / `--backup`, `--include-trash`, `-o` / `--out`, `-c` auto-detect,
//      UTF-8 BOM, HTML/CSP/XSS-safe titles, duplicate-title collision handling,
//      byte-for-byte binary PDF/PNG/JPEG/WebM decoding, locked Sensitive Notes
//      + `-m sensitive` round-trip, dotdot filename safety, empty backups, and
//      Node 18 compatibility.
//   5. Export CLI `-m off` backup negative/fault paths: wrong Master Password
//      (zero plaintext written), malformed/empty JSON, unsupported schema,
//      missing config/entries, invalid trash, count mismatch, plaintext guard,
//      missing/nonexistent `-b` path, corrupted/tampered entry & trash ciphers,
//      `--help`/usage docs, and zero bare product-name branding guardrail.
//
// Usage: node tests/phase4-wave7.test.mjs

import { spawnSync } from "child_process";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";
import M from "./lib/media.cjs";

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS_DIR, "..");
const CLI = path.join(ROOT, "www", "enotesmgr-export-cli.js");
const FF = path.join(TESTS_DIR, "cli", "fakefetch.cjs");
const N18 = path.join(TESTS_DIR, "cli", "node18sim.cjs");
const imp = (p) => import(pathToFileURL(path.join(ROOT, p)).href);

globalThis.__CRYPTO_WASM_BYTES__ = fs
    .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
    .toString("base64");
const C = await imp("www/js/crypto/crypto.js");
await C.cryptoReady;
const SN = await imp("www/js/lib/sensitiveNote.js");
const VB = await imp("www/js/lib/vaultBackup.js");
const NE = await imp("www/js/lib/noteExport.js");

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
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const tryDec = (cipher, pwd) => {
    try {
        return C.decryptData(cipher, pwd);
    } catch {
        return null;
    }
};

const isPrivateTree = (dir) => {
    if (process.platform === "win32") return true;
    const check = (p) => {
        const st = fs.statSync(p);
        const mode = st.mode & 0o777;
        if (st.isDirectory()) {
            if (mode !== 0o700) return false;
            return fs.readdirSync(p).every((f) => check(path.join(p, f)));
        }
        return mode === 0o600;
    };
    return check(dir);
};

const listFilesRel = (dir, base = dir) => {
    const out = [];
    if (!fs.existsSync(dir)) return out;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) out.push(...listFilesRel(full, base));
        else out.push(path.relative(base, full).replace(/\\/g, "/"));
    }
    return out.sort();
};

function runCli(args, input, { cwd, env = {}, preload = [] } = {}) {
    const pre = preload.flatMap((p) => ["-r", p]);
    const res = spawnSync(process.execPath, [...pre, CLI, ...args], {
        cwd,
        input,
        encoding: "utf8",
        timeout: 2 * 60 * 1000,
        env: { ...process.env, ...env },
    });
    return {
        code: res.status,
        stdout: res.stdout || "",
        stderr: res.stderr || "",
        out: (res.stdout || "") + (res.stderr || ""),
    };
}

const FOLDER = "application/vnd.google-apps.folder";
const makeMeta = (created, modified, type, sensitive = false) => ({
    DateTimeCreated: created,
    DateTimeModified: modified,
    CreationMethod: type === "richtext" ? "new" : "app",
    FileType: type,
    ...(sensitive ? { Sensitive: "yes" } : {}),
});

// ============================================================================
// 1. CLI `-m rotate` (one-shot): Phase 4 offline_selected_ids & scratchpad_note_id
// ============================================================================
console.log("\n=== 1. CLI -m rotate (one-shot): Phase 4 offline_selected_ids, scratchpad_note_id & verbatim settings ===");
{
    const EMAIL = "wave7-oneshot@example.com";
    const OLD_MASTER = "Wave7OldMaster1!";
    const NEW_MASTER = "Wave7NewMaster2!";
    const OLD_FP = "11111111-aaaa-4ccc-8ddd-111111111111";
    const NEW_FP = "22222222-bbbb-4ccc-8ddd-222222222222";
    const SENS_PW = "Wave7SensPass99!";

    const passportBody = "<div>Passport details & travel ID</div>";
    const dup1Body = "<div>Duplicate note instance ONE</div>";
    const dup2Body = "<div>Duplicate note instance TWO</div>";
    const scratchpadBody = "<div>Quick scratchpad checklist</div>";
    const secretInner = "<div>Top-secret vault code 8675309</div>";
    const secretEnvelope = SN.wrapSensitive(C.encryptVerified(secretInner, SENS_PW));
    const trashAlphaBody = "<div>Trashed alpha note</div>";
    const trashBetaInner = "<div>Trashed sensitive note 5555</div>";
    const trashBetaEnvelope = SN.wrapSensitive(C.encryptVerified(trashBetaInner, SENS_PW));

    const customTemplates = [
        { id: "tpl-ssh", name: "SSH Key", html: "<div><b>Host:</b> </div><div><b>Key:</b> </div>" },
        { id: "tpl-wire", name: "Bank Wire", html: "<div><b>IBAN:</b> </div>" },
    ];
    const futureObj = { nested: ["keep", 42], flag: true };

    const origSettings = {
        session_timeout_seconds: 900,
        app_theme: "Dark",
        device_epoch: 3,
        offline_cache_scope: "selected",
        offline_selected_ids: ["a11", "a10", "stale-offline-id", "a11", "a12", 999],
        scratchpad_note_id: "a14",
        note_sort_order: "modified",
        custom_templates: customTemplates,
        future_unknown_key: futureObj,
        pinned_ids: ["a12", "a10", "stale-pin-id", "a12"],
        note_tags: {
            a10: ["travel", "id"],
            a11: ["dup-one"],
            a12: ["dup-two"],
            "stale-tag-id": ["orphan"],
        },
        note_expiries: {
            a10: [{ date: "2028-05-01", label: "Passport renewal" }],
            a13: [{ date: "2027-12-31", label: "Secret rotation" }],
            "stale-exp-id": [{ date: "2029-01-01", label: "Orphan expiry" }],
        },
        trashed_notes: {
            t1: { name: "trash-alpha", deletedAt: "2026-12-10T08:00:00.000Z", sensitive: false },
            t2: { name: "trash-beta", deletedAt: "2026-12-12T09:00:00.000Z", sensitive: true },
            "stale-trash-id": { name: "ghost", deletedAt: "2026-11-01T00:00:00.000Z", sensitive: false },
        },
    };

    const beforeTree = [
        { id: "a1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "a2", name: "Config", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a3", name: "Entries", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a4", name: "Recovery", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a5", name: "Trash", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a6", name: "config.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER), appProperties: makeMeta("2025-01-01T00:00", "2025-01-01T00:00", "config") },
        { id: "a7", name: "settings.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify(origSettings), OLD_FP), appProperties: makeMeta("2025-01-01T00:00", "2026-12-20T10:00", "settings") },
        { id: "r1", name: "recovery-a1", parents: ["a4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"), appProperties: makeMeta("2025-01-01T00:00", "2025-01-01T00:00", "recovery") },
        { id: "a10", name: "passport", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(passportBody, OLD_FP), appProperties: makeMeta("2025-02-01T10:00", "2026-01-01T10:00", "richtext") },
        { id: "a11", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup1Body, OLD_FP), appProperties: makeMeta("2025-02-02T10:00", "2026-01-02T10:00", "richtext") },
        { id: "a12", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup2Body, OLD_FP), appProperties: makeMeta("2025-02-03T10:00", "2026-01-03T10:00", "richtext") },
        { id: "a13", name: "vault-secret", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(secretEnvelope, OLD_FP), appProperties: makeMeta("2025-02-04T10:00", "2026-01-04T10:00", "richtext", true) },
        { id: "a14", name: "Scratchpad", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(scratchpadBody, OLD_FP), appProperties: makeMeta("2025-02-05T10:00", "2026-01-05T10:00", "richtext") },
        { id: "t1", name: "trash-alpha", parents: ["a5"], mimeType: "text/plain", content: C.encryptData(trashAlphaBody, OLD_FP), appProperties: makeMeta("2025-03-01T10:00", "2026-12-10T08:00", "richtext") },
        { id: "t2", name: "trash-beta", parents: ["a5"], mimeType: "text/plain", content: C.encryptData(trashBetaEnvelope, OLD_FP), appProperties: makeMeta("2025-03-02T10:00", "2026-12-12T09:00", "richtext", true) },
    ];

    const setupTree = [
        { id: "n1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "n2", name: "Config", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n3", name: "Entries", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n4", name: "Recovery", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n5", name: "config.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: NEW_FP }), NEW_MASTER), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "config") },
        { id: "n6", name: "settings.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "settings") },
        { id: "n7", name: "recovery-n1", parents: ["n4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "recovery") },
    ];

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-w7-rotate1-"));
    try {
        const driveFile = path.join(tmpDir, "drive.json");
        const setupFile = path.join(tmpDir, "setup.json");
        const runDir = path.join(tmpDir, "run");
        fs.mkdirSync(runDir);
        fs.writeFileSync(driveFile, JSON.stringify(beforeTree));
        fs.writeFileSync(setupFile, JSON.stringify(setupTree));

        const res = runCli(
            ["-m", "rotate"],
            `GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\nNEWTOKEN\n${NEW_MASTER}\n`,
            {
                cwd: runDir,
                preload: [FF],
                env: { FAKE_DRIVE: driveFile, FAKE_EMAIL: EMAIL, FAKE_SETUP_TREE: setupFile },
            }
        );
        ok(
            res.code === 0 && res.out.includes(`Rotation finished for ${EMAIL}`),
            `one-shot -m rotate completed cleanly (exit ${res.code})` +
                (res.code === 0 ? "" : `: ${res.out.slice(-500)}`)
        );
        ok(
            [OLD_MASTER, NEW_MASTER, OLD_FP, NEW_FP, SENS_PW, "8675309"].every((s) => !res.out.includes(s)),
            "one-shot -m rotate output leaked zero passwords or note secrets"
        );

        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const newEntries = afterTree.filter((f) => f.parents && f.parents.includes("n3"));
        const newTrashFolder = afterTree.find((f) => f.name === "Trash" && f.mimeType === FOLDER && f.parents?.includes("n1"));
        const newTrashed = newTrashFolder ? afterTree.filter((f) => f.parents?.includes(newTrashFolder.id)) : [];

        const findByPlain = (list, plain) => list.find((f) => tryDec(f.content, NEW_FP) === plain);
        const newPassport = findByPlain(newEntries, passportBody);
        const newDup1 = findByPlain(newEntries, dup1Body);
        const newDup2 = findByPlain(newEntries, dup2Body);
        const newSecret = findByPlain(newEntries, secretEnvelope);
        const newScratchpad = findByPlain(newEntries, scratchpadBody);
        const newT1 = findByPlain(newTrashed, trashAlphaBody);
        const newT2 = findByPlain(newTrashed, trashBetaEnvelope);

        ok(
            Boolean(newPassport && newDup1 && newDup2 && newSecret && newScratchpad && newT1 && newT2),
            "all 5 active notes (incl. duplicates & scratchpad) and 2 trashed notes restored under NEW file_password"
        );

        const rotatedSettingsFile = afterTree.find((f) => f.id === "n6" && f.name === "settings.json");
        const rot = rotatedSettingsFile ? JSON.parse(tryDec(rotatedSettingsFile.content, NEW_FP) || "null") : null;
        ok(rot !== null, "rotated settings.json decrypts cleanly under NEW file_password");

        ok(
            deepEq(rot?.offline_selected_ids, [newDup1.id, newPassport.id, newDup2.id]),
            `offline_selected_ids remapped 1-to-1 in order, deduplicated, stale & non-string dropped (${JSON.stringify(rot?.offline_selected_ids)})`
        );
        ok(
            rot?.scratchpad_note_id === newScratchpad.id && rot?.scratchpad_note_id !== "a14",
            `scratchpad_note_id remapped accurately (${rot?.scratchpad_note_id} === ${newScratchpad.id})`
        );
        ok(
            rot?.offline_cache_scope === "selected" &&
                rot?.note_sort_order === "modified" &&
                deepEq(rot?.custom_templates, customTemplates) &&
                deepEq(rot?.future_unknown_key, futureObj),
            "offline_cache_scope, note_sort_order, custom_templates, and future_unknown_key preserved verbatim"
        );
        ok(
            deepEq(rot?.pinned_ids, [newDup2.id, newPassport.id]) &&
                deepEq(rot?.note_tags, {
                    [newPassport.id]: ["travel", "id"],
                    [newDup1.id]: ["dup-one"],
                    [newDup2.id]: ["dup-two"],
                }) &&
                deepEq(rot?.note_expiries, {
                    [newPassport.id]: [{ date: "2028-05-01", label: "Passport renewal" }],
                    [newSecret.id]: [{ date: "2027-12-31", label: "Secret rotation" }],
                }) &&
                deepEq(rot?.trashed_notes, {
                    [newT1.id]: { name: "trash-alpha", deletedAt: "2026-12-10T08:00:00.000Z", sensitive: false },
                    [newT2.id]: { name: "trash-beta", deletedAt: "2026-12-12T09:00:00.000Z", sensitive: true },
                }),
            "pinned_ids, note_tags, note_expiries, and trashed_notes remapped 1-to-1 with zero stale keys"
        );
        ok(rot?.device_epoch === 4, `device_epoch bumped by +1 (3 -> ${rot?.device_epoch})`);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 2. CLI `-m rotate` (paused & multi-resumed): Phase 4 ID remapping across resumes
// ============================================================================
console.log("\n=== 2. CLI -m rotate (paused & multi-resumed): offline_selected_ids & scratchpad_note_id ===");
{
    const EMAIL = "wave7-resume@example.com";
    const OLD_MASTER = "ResumeOldPass1!";
    const NEW_MASTER = "ResumeNewPass2!";
    const OLD_FP = "33333333-aaaa-4ccc-8ddd-333333333333";
    const NEW_FP = "44444444-bbbb-4ccc-8ddd-444444444444";

    const passportBody = "<div>Resumed passport note</div>";
    const dup1Body = "<div>Resumed dup FIRST</div>";
    const dup2Body = "<div>Resumed dup SECOND (scratchpad target)</div>";
    const customTemplates = [{ id: "tpl-1", name: "Daily Log", html: "<div>### Log</div>" }];

    const origSettings = {
        session_timeout_seconds: 600,
        app_theme: "Dark",
        device_epoch: 9,
        offline_cache_scope: "selected",
        offline_selected_ids: ["a10", "a12", "stale-offline-gone", "a10"],
        scratchpad_note_id: "a12", // points specifically to dup #2 (disambiguated by oldId across resumes!)
        note_sort_order: "recent",
        custom_templates: customTemplates,
        pinned_ids: ["a11", "a10"],
        note_tags: { a11: ["one"], a12: ["two"] },
    };

    const beforeTree = [
        { id: "a1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "a2", name: "Config", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a3", name: "Entries", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a4", name: "Recovery", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a6", name: "config.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER), appProperties: makeMeta("2025-01-01T00:00", "2025-01-01T00:00", "config") },
        { id: "a7", name: "settings.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify(origSettings), OLD_FP), appProperties: makeMeta("2025-01-01T00:00", "2026-12-20T10:00", "settings") },
        { id: "r1", name: "recovery-a1", parents: ["a4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"), appProperties: makeMeta("2025-01-01T00:00", "2025-01-01T00:00", "recovery") },
        { id: "a10", name: "passport", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(passportBody, OLD_FP), appProperties: makeMeta("2025-02-01T10:00", "2026-01-01T10:00", "richtext") },
        { id: "a11", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup1Body, OLD_FP), appProperties: makeMeta("2025-02-02T10:00", "2026-01-02T10:00", "richtext") },
        { id: "a12", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup2Body, OLD_FP), appProperties: makeMeta("2025-02-03T10:00", "2026-01-03T10:00", "richtext") },
    ];

    const setupTree = [
        { id: "n1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "n2", name: "Config", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n3", name: "Entries", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n4", name: "Recovery", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n5", name: "config.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: NEW_FP }), NEW_MASTER), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "config") },
        { id: "n6", name: "settings.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "settings") },
        { id: "n7", name: "recovery-n1", parents: ["n4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "recovery") },
    ];

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-w7-rotate2-"));
    try {
        const driveFile = path.join(tmpDir, "drive.json");
        const setupFile = path.join(tmpDir, "setup.json");
        const runDir = path.join(tmpDir, "run");
        fs.mkdirSync(runDir);
        fs.writeFileSync(driveFile, JSON.stringify(beforeTree));
        fs.writeFileSync(setupFile, JSON.stringify(setupTree));

        const baseEnv = { FAKE_DRIVE: driveFile, FAKE_EMAIL: EMAIL, FAKE_SETUP_TREE: setupFile };

        // Run 1: Wipe Drive then pause (no new export token yet)
        const r1 = runCli(["-m", "rotate"], `GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\n`, {
            cwd: runDir,
            preload: [FF],
            env: baseEnv,
        });
        const rotDir = fs.readdirSync(runDir).find((d) => d.startsWith("eNotes Manager Rotation_"));
        const st1 = rotDir ? JSON.parse(fs.readFileSync(path.join(runDir, rotDir, "rotation.json"), "utf8")) : null;
        ok(
            r1.code === 1 && st1?.phase === "wiped" && st1?.targetDeviceEpoch === 10,
            "Run 1 paused after wipe with phase='wiped' and targetDeviceEpoch=10"
        );

        // Run 2: Resume, upload both duplicate notes, fail on 'passport'
        const r2 = runCli(["-m", "rotate"], `y\n${OLD_MASTER}\nNEWTOKEN\n${NEW_MASTER}\n`, {
            cwd: runDir,
            preload: [FF],
            env: { ...baseEnv, FAKE_FAIL_CREATE: "passport" },
        });
        ok(
            r2.code === 1 && r2.out.includes("1 note(s) could not be put back: passport"),
            "Run 2 uploaded partial notes and paused on failed 'passport'"
        );

        // Run 3: Resume, finish 'passport', fail on settings.json update
        const r3 = runCli(["-m", "rotate"], `y\n${OLD_MASTER}\nNEWTOKEN\n${NEW_MASTER}\n`, {
            cwd: runDir,
            preload: [FF],
            env: { ...baseEnv, FAKE_FAIL_UPDATE: "1" },
        });
        ok(
            r3.code === 1 && r3.out.includes("1 note(s) to add, 2 already there") && r3.out.includes("the settings could not be saved"),
            "Run 3 matched 2 already-present notes, uploaded 'passport', paused on settings failure"
        );

        // Run 4: Final resume completes rotation
        const r4 = runCli(["-m", "rotate"], `y\n${OLD_MASTER}\nNEWTOKEN\n${NEW_MASTER}\n`, {
            cwd: runDir,
            preload: [FF],
            env: baseEnv,
        });
        ok(
            r4.code === 0 && r4.out.includes(`Rotation finished for ${EMAIL}`),
            `Run 4 completed resumed rotation cleanly (exit ${r4.code})`
        );

        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const newEntries = afterTree.filter((f) => f.parents?.includes("n3"));
        const newPassport = newEntries.find((f) => tryDec(f.content, NEW_FP) === passportBody);
        const newDup1 = newEntries.find((f) => tryDec(f.content, NEW_FP) === dup1Body);
        const newDup2 = newEntries.find((f) => tryDec(f.content, NEW_FP) === dup2Body);
        const rotatedSettingsFile = afterTree.find((f) => f.id === "n6" && f.name === "settings.json");
        const rot = rotatedSettingsFile ? JSON.parse(tryDec(rotatedSettingsFile.content, NEW_FP) || "null") : null;

        ok(
            newEntries.length === 3 && Boolean(newPassport && newDup1 && newDup2) && rot !== null,
            "resumed rotation restored exact 3 notes and decrypted settings"
        );
        ok(
            deepEq(rot?.offline_selected_ids, [newPassport.id, newDup2.id]),
            `resumed offline_selected_ids remapped accurately across mixed pre-existing/new uploads (${JSON.stringify(rot?.offline_selected_ids)})`
        );
        ok(
            rot?.scratchpad_note_id === newDup2.id && rot?.scratchpad_note_id !== newDup1.id,
            `resumed scratchpad_note_id disambiguated duplicate-named note 1-to-1 (${rot?.scratchpad_note_id} === ${newDup2.id})`
        );
        ok(
            rot?.offline_cache_scope === "selected" &&
                rot?.note_sort_order === "recent" &&
                deepEq(rot?.custom_templates, customTemplates) &&
                rot?.device_epoch === 10,
            "resumed rotation preserved offline_cache_scope, note_sort_order, custom_templates and idempotent device_epoch=10"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 3. CLI `-m rotate` edge cases: all-stale offline_selected_ids & stale scratchpad_note_id
// ============================================================================
console.log("\n=== 3. CLI -m rotate edge cases: stale-only offline_selected_ids & deleted scratchpad_note_id ===");
{
    const EMAIL = "wave7-stale@example.com";
    const OLD_MASTER = "StaleOldPass1!";
    const NEW_MASTER = "StaleNewPass2!";
    const OLD_FP = "55555555-aaaa-4ccc-8ddd-555555555555";
    const NEW_FP = "66666666-bbbb-4ccc-8ddd-666666666666";

    const runStaleCase = (label, origSettings, verifyFn) => {
        const beforeTree = [
            { id: "a1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
            { id: "a2", name: "Config", parents: ["a1"], mimeType: FOLDER, content: "" },
            { id: "a3", name: "Entries", parents: ["a1"], mimeType: FOLDER, content: "" },
            { id: "a4", name: "Recovery", parents: ["a1"], mimeType: FOLDER, content: "" },
            { id: "a6", name: "config.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER), appProperties: makeMeta("2025-01-01T00:00", "2025-01-01T00:00", "config") },
            { id: "a7", name: "settings.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify(origSettings), OLD_FP), appProperties: makeMeta("2025-01-01T00:00", "2026-12-20T10:00", "settings") },
            { id: "r1", name: "recovery-a1", parents: ["a4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"), appProperties: makeMeta("2025-01-01T00:00", "2025-01-01T00:00", "recovery") },
            { id: "a10", name: "solo", parents: ["a3"], mimeType: "text/plain", content: C.encryptData("<div>Solo note</div>", OLD_FP), appProperties: makeMeta("2025-02-01T10:00", "2026-01-01T10:00", "richtext") },
        ];
        const setupTree = [
            { id: "n1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
            { id: "n2", name: "Config", parents: ["n1"], mimeType: FOLDER, content: "" },
            { id: "n3", name: "Entries", parents: ["n1"], mimeType: FOLDER, content: "" },
            { id: "n4", name: "Recovery", parents: ["n1"], mimeType: FOLDER, content: "" },
            { id: "n5", name: "config.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: NEW_FP }), NEW_MASTER), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "config") },
            { id: "n6", name: "settings.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "settings") },
            { id: "n7", name: "recovery-n1", parents: ["n4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"), appProperties: makeMeta("2026-12-28T06:00", "2026-12-28T06:00", "recovery") },
        ];

        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-w7-stale-"));
        try {
            const driveFile = path.join(tmpDir, "drive.json");
            const setupFile = path.join(tmpDir, "setup.json");
            const runDir = path.join(tmpDir, "run");
            fs.mkdirSync(runDir);
            fs.writeFileSync(driveFile, JSON.stringify(beforeTree));
            fs.writeFileSync(setupFile, JSON.stringify(setupTree));
            const res = runCli(
                ["-m", "rotate"],
                `GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\nNEWTOKEN\n${NEW_MASTER}\n`,
                {
                    cwd: runDir,
                    preload: [FF],
                    env: { FAKE_DRIVE: driveFile, FAKE_EMAIL: EMAIL, FAKE_SETUP_TREE: setupFile },
                }
            );
            ok(res.code === 0, `${label}: -m rotate exited 0`);
            const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
            const sf = afterTree.find((f) => f.id === "n6");
            const rot = sf ? JSON.parse(tryDec(sf.content, NEW_FP) || "null") : null;
            verifyFn(rot);
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    };

    runStaleCase(
        "all-stale IDs",
        {
            app_theme: "Dark",
            offline_cache_scope: "selected",
            offline_selected_ids: ["deleted-id-1", "deleted-id-2"],
            scratchpad_note_id: "deleted-scratchpad-id",
            pinned_ids: ["deleted-pin-id"],
            note_sort_order: "modified",
            custom_templates: [{ id: "t1", name: "Keep Me", html: "<div>ok</div>" }],
        },
        (rot) => {
            ok(
                rot !== null &&
                    !Object.prototype.hasOwnProperty.call(rot, "offline_selected_ids") &&
                    !Object.prototype.hasOwnProperty.call(rot, "scratchpad_note_id") &&
                    !Object.prototype.hasOwnProperty.call(rot, "pinned_ids"),
                "all-stale offline_selected_ids, deleted scratchpad_note_id, and all-stale pinned_ids are omitted cleanly"
            );
            ok(
                rot?.offline_cache_scope === "selected" &&
                    rot?.note_sort_order === "modified" &&
                    deepEq(rot?.custom_templates, [{ id: "t1", name: "Keep Me", html: "<div>ok</div>" }]) &&
                    rot?.device_epoch === 1,
                "non-ID Phase 4 settings preserved verbatim and device_epoch initialized to 1"
            );
        }
    );

    runStaleCase(
        "malformed field types",
        {
            app_theme: "Light",
            offline_selected_ids: "not-an-array",
            scratchpad_note_id: "   ",
        },
        (rot) => {
            ok(
                rot !== null &&
                    !Object.prototype.hasOwnProperty.call(rot, "offline_selected_ids") &&
                    !Object.prototype.hasOwnProperty.call(rot, "scratchpad_note_id") &&
                    rot.app_theme === "Light" &&
                    rot.device_epoch === 1,
                "non-array offline_selected_ids and whitespace-only scratchpad_note_id are omitted cleanly"
            );
        }
    );
}

// ============================================================================
// 4. CLI `-m off` Offline Decryption of `.enotesmgr-backup.json` — Happy Paths
// ============================================================================
console.log("\n=== 4. CLI -m off offline decryption of .enotesmgr-backup.json — happy paths ===");
{
    const BACKUP_MASTER = "BackupMaster#2026!";
    const BACKUP_FP = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
    const SENS_PW = "SensVaultPw#42!";
    const TRASH_SENS_PW = "TrashSensPw#88!";

    const configCipher = C.encryptVerified(
        JSON.stringify({ file_password: BACKUP_FP, auth_version: 2 }),
        BACKUP_MASTER
    );
    const settingsCipher = C.encryptData(
        JSON.stringify({ app_theme: "Dark", totp: { enabled: true, secret: "DO_NOT_LEAK_TOTP_SECRET" } }),
        BACKUP_FP
    );

    const htmlRichBody = `<div><b>Weekly Plan</b> café ✓ &lt;tag&gt;</div><span class="media-embed" contenteditable="false"><img src="${M.MEDIA["picture.png"].dataUrl}"></span>`;
    const xssTitle = `<script>alert("xss")</script> / ..\\ :*?"<>|`;
    const xssBody = "<div>Safe body under hostile title</div>";
    const dupBody1 = "<div>Meeting notes session ONE</div>";
    const dupBody2 = "<div>Meeting notes session TWO</div>";
    const sensInner = "<div>TOP_SECRET_BANK_PIN_991122</div>";
    const sensEnvelope = SN.wrapSensitive(C.encryptVerified(sensInner, SENS_PW));
    const trashHtmlBody = "<div>Old trashed draft content</div>";
    const trashSensInner = "<div>TRASHED_SECRET_CODE_443322</div>";
    const trashSensEnvelope = SN.wrapSensitive(C.encryptVerified(trashSensInner, TRASH_SENS_PW));

    const backupPayload = VB.buildEncryptedBackupPayload({
        accountEmailHint: "wave7-backup@example.com",
        configCipher,
        settingsCipher,
        entries: [
            { name: "Weekly Plan", cipher: C.encryptData(htmlRichBody, BACKUP_FP), appProperties: { FileType: "richtext" } },
            { name: xssTitle, cipher: C.encryptData(xssBody, BACKUP_FP), appProperties: { FileType: "richtext" } },
            { name: "Meeting Notes", cipher: C.encryptData(dupBody1, BACKUP_FP), appProperties: { FileType: "richtext" } },
            { name: "Meeting Notes", cipher: C.encryptData(dupBody2, BACKUP_FP), appProperties: { FileType: "richtext" } },
            { name: "contract.pdf", cipher: C.encryptData(M.MEDIA["doc.pdf"].dataUrl, BACKUP_FP), appProperties: { FileType: "application/pdf" } },
            { name: "avatar.png", cipher: C.encryptData(M.MEDIA["picture.png"].dataUrl, BACKUP_FP), appProperties: { FileType: "image" } },
            { name: "scan", cipher: C.encryptData(M.MEDIA["photo.jpg"].dataUrl, BACKUP_FP), appProperties: { FileType: "image" } },
            { name: "clip.webm", cipher: C.encryptData(M.MEDIA["movie.webm"].dataUrl, BACKUP_FP), appProperties: { FileType: "video/webm" } },
            { name: "Bank Vault", cipher: C.encryptData(sensEnvelope, BACKUP_FP), appProperties: { FileType: "richtext", Sensitive: "yes" } },
            { name: "..", cipher: C.encryptData(M.MEDIA["picture.png"].dataUrl, BACKUP_FP), appProperties: { FileType: "image" } },
        ],
        trash: [
            { name: "Old Draft", cipher: C.encryptData(trashHtmlBody, BACKUP_FP), appProperties: { FileType: "richtext" } },
            { name: "old-receipt.pdf", cipher: C.encryptData(M.MEDIA["secret.pdf"].dataUrl, BACKUP_FP), appProperties: { FileType: "application/pdf" } },
            { name: "Old Secret", cipher: C.encryptData(trashSensEnvelope, BACKUP_FP), appProperties: { FileType: "richtext", Sensitive: "yes" } },
        ],
        exportedAt: "2026-12-28T10:00:00.000Z",
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-w7-backup-"));
    try {
        const backupFile = path.join(tmpDir, "vault.enotesmgr-backup.json");
        const bomBackupFile = path.join(tmpDir, "vault-bom.enotesmgr-backup.json");
        const renamedBackupFile = path.join(tmpDir, "renamed-export.json");
        fs.writeFileSync(backupFile, backupPayload, "utf8");
        fs.writeFileSync(bomBackupFile, "\uFEFF" + backupPayload, "utf8");
        fs.writeFileSync(renamedBackupFile, backupPayload, "utf8");

        const verifyActiveExports = (label, outDir, res) => {
            ok(res.code === 0 && res.out.includes("Done."), `${label}: exit 0 and printed Done.`);
            ok(isPrivateTree(outDir), `${label}: output dir/files private (700/600)`);
            ok(
                [BACKUP_MASTER, BACKUP_FP, SENS_PW, TRASH_SENS_PW, "TOP_SECRET_BANK_PIN_991122", "TRASHED_SECRET_CODE_443322", "DO_NOT_LEAK_TOTP_SECRET"].every(
                    (s) => !res.out.includes(s)
                ),
                `${label}: stdout/stderr leaked zero passwords, secrets, or TOTP seed`
            );
            // Verify settings.json is NOT written in plaintext
            ok(!fs.existsSync(path.join(outDir, "settings.json")), `${label}: plaintext settings.json not leaked to disk`);

            // Rich text HTML + CSP + embedded image
            const weekly = fs.readFileSync(path.join(outDir, "Weekly Plan.html"), "utf8");
            ok(
                weekly.includes(NE.EXPORT_HTML_CSP) &&
                    weekly.includes("<b>Weekly Plan</b> café ✓ &lt;tag&gt;") &&
                    weekly.includes(M.MEDIA["picture.png"].b64),
                `${label}: Weekly Plan.html has strict CSP, HTML body, unicode, and embedded PNG`
            );

            // XSS / hostile title safely sanitized in filename and HTML-escaped in <title>
            const safeXssName = NE.sanitizeName(xssTitle) + ".html";
            const xssHtml = fs.readFileSync(path.join(outDir, safeXssName), "utf8");
            ok(
                !safeXssName.includes("<") &&
                    !safeXssName.includes("/") &&
                    xssHtml.includes("<title>&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;") &&
                    !xssHtml.includes("<title><script>") &&
                    xssHtml.includes(xssBody),
                `${label}: hostile XSS title sanitized in filename and escaped in <title>`
            );

            // Duplicate title collision handling
            const m1 = fs.readFileSync(path.join(outDir, "Meeting Notes.html"), "utf8");
            const m2 = fs.readFileSync(path.join(outDir, "Meeting Notes (1).html"), "utf8");
            ok(
                m1.includes(dupBody1) && m2.includes(dupBody2),
                `${label}: duplicate title collision created Meeting Notes.html + Meeting Notes (1).html without overwrite`
            );

            // Byte-for-byte binary decoding (PDF, PNG, extensionless JPEG -> .jpg, WebM)
            ok(
                sha256(fs.readFileSync(path.join(outDir, "contract.pdf"))) === M.MEDIA["doc.pdf"].sha256 &&
                    sha256(fs.readFileSync(path.join(outDir, "avatar.png"))) === M.MEDIA["picture.png"].sha256 &&
                    sha256(fs.readFileSync(path.join(outDir, "scan.jpg"))) === M.MEDIA["photo.jpg"].sha256 &&
                    sha256(fs.readFileSync(path.join(outDir, "clip.webm"))) === M.MEDIA["movie.webm"].sha256,
                `${label}: binary PDF, PNG, JPEG (derived .jpg), and WebM decoded byte-for-byte (SHA-256)`
            );

            // Hostile ".." binary note kept inside output dir (no parent escape)
            ok(
                fs.existsSync(path.join(outDir, "_..")) &&
                    sha256(fs.readFileSync(path.join(outDir, "_.."))) === M.MEDIA["picture.png"].sha256,
                `${label}: hostile '..' note kept safely inside output dir as '_..'`
            );

            // Sensitive note stays locked as .sensitive with zero plaintext leak
            const sensPath = path.join(outDir, "Bank Vault.sensitive");
            const sensText = fs.readFileSync(sensPath, "utf8");
            ok(
                sensText === sensEnvelope &&
                    !sensText.includes("TOP_SECRET_BANK_PIN_991122") &&
                    res.out.includes("sensitive note(s)") &&
                    res.out.includes("-m sensitive"),
                `${label}: Sensitive Note written locked as Bank Vault.sensitive with zero plaintext leak + hint`
            );
        };

        // 4a. Default -m off -b <backup> (WITHOUT --include-trash)
        const cwd4a = path.join(tmpDir, "run-4a");
        fs.mkdirSync(cwd4a);
        const r4a = runCli(["-m", "off", "-b", backupFile], `${BACKUP_MASTER}\n`, { cwd: cwd4a });
        const expDir4aName = fs.readdirSync(cwd4a).find((d) => d.startsWith("eNotes Manager Export_"));
        const expDir4a = expDir4aName ? path.join(cwd4a, expDir4aName) : "";
        ok(Boolean(expDir4aName), "4a (-b default): created dated 'eNotes Manager Export_<stamp>' dir");
        verifyActiveExports("4a (-b default)", expDir4a, r4a);
        ok(
            !fs.existsSync(path.join(expDir4a, "Trash")) &&
                listFilesRel(expDir4a).length === 10 &&
                r4a.out.includes("3 trashed note(s)") &&
                r4a.out.includes("--include-trash"),
            "4a (-b default): Trash/ NOT created, exact 10 active files written, and hint mentions --include-trash"
        );

        // Round-trip the exported Bank Vault.sensitive through `-m sensitive`
        const cwdSens = path.join(tmpDir, "run-4a-sens");
        fs.mkdirSync(cwdSens);
        const rSens = runCli(
            ["-m", "sensitive", "-s", path.join(expDir4a, "Bank Vault.sensitive")],
            `${SENS_PW}\n`,
            { cwd: cwdSens }
        );
        const sensOutDir = fs.readdirSync(cwdSens).find((d) => d.startsWith("eNotes Manager Sensitive_"));
        const sensHtml = sensOutDir ? fs.readFileSync(path.join(cwdSens, sensOutDir, "Bank Vault.html"), "utf8") : "";
        ok(
            rSens.code === 0 && sensHtml.includes("TOP_SECRET_BANK_PIN_991122"),
            "4a: Bank Vault.sensitive decrypts via '-m sensitive' to exact plaintext HTML"
        );

        // 4b. --backup <backup> --include-trash -o <customOutDir>
        const out4b = path.join(tmpDir, "out-4b");
        const r4b = runCli(
            ["-m", "off", "--backup", backupFile, "--include-trash", "-o", out4b],
            `${BACKUP_MASTER}\n`,
            { cwd: tmpDir }
        );
        verifyActiveExports("4b (--backup --include-trash -o)", out4b, r4b);
        const trashDir4b = path.join(out4b, "Trash");
        ok(
            fs.existsSync(trashDir4b) &&
                fs.statSync(trashDir4b).isDirectory() &&
                listFilesRel(trashDir4b).length === 3,
            "4b: created Trash/ subfolder with all 3 trashed items"
        );
        const trashDraft = fs.readFileSync(path.join(trashDir4b, "Old Draft.html"), "utf8");
        const trashPdfSha = sha256(fs.readFileSync(path.join(trashDir4b, "old-receipt.pdf")));
        const trashSensText = fs.readFileSync(path.join(trashDir4b, "Old Secret.sensitive"), "utf8");
        ok(
            trashDraft.includes(trashHtmlBody) &&
                trashDraft.includes(NE.EXPORT_HTML_CSP) &&
                trashPdfSha === M.MEDIA["secret.pdf"].sha256 &&
                trashSensText === trashSensEnvelope &&
                !trashSensText.includes("TRASHED_SECRET_CODE_443322"),
            "4b: Trash/ contains exact decrypted HTML, byte-for-byte PDF, and locked Old Secret.sensitive"
        );
        const cwdTrashSens = path.join(tmpDir, "run-4b-trash-sens");
        fs.mkdirSync(cwdTrashSens);
        const rTrashSens = runCli(
            ["-m", "sensitive", "-s", path.join(trashDir4b, "Old Secret.sensitive")],
            `${TRASH_SENS_PW}\n`,
            { cwd: cwdTrashSens }
        );
        const trashSensOut = fs.readdirSync(cwdTrashSens).find((d) => d.startsWith("eNotes Manager Sensitive_"));
        const trashSensDec = trashSensOut
            ? fs.readFileSync(path.join(cwdTrashSens, trashSensOut, "Old Secret.html"), "utf8")
            : "";
        ok(
            rTrashSens.code === 0 && trashSensDec.includes("TRASHED_SECRET_CODE_443322"),
            "4b: Trash/Old Secret.sensitive round-trips cleanly through '-m sensitive'"
        );

        // 4c. --backup=<path> --out=<dir> equals syntax with UTF-8 BOM backup
        const out4c = path.join(tmpDir, "out-4c");
        const r4c = runCli(
            ["-m", "off", `--backup=${bomBackupFile}`, `--out=${out4c}`],
            `${BACKUP_MASTER}\n`,
            { cwd: tmpDir }
        );
        verifyActiveExports("4c (--backup= --out= UTF-8 BOM)", out4c, r4c);
        ok(!fs.existsSync(path.join(out4c, "Trash")), "4c: Trash/ omitted when --include-trash not passed");

        // 4d. Auto-detect passing .enotesmgr-backup.json to -c (without -d)
        const cwd4d = path.join(tmpDir, "run-4d");
        fs.mkdirSync(cwd4d);
        const r4d = runCli(["-m", "off", "-c", backupFile], `${BACKUP_MASTER}\n`, { cwd: cwd4d });
        const expDir4dName = fs.readdirSync(cwd4d).find((d) => d.startsWith("eNotes Manager Export_"));
        const expDir4d = expDir4dName ? path.join(cwd4d, expDir4dName) : "";
        ok(
            Boolean(expDir4dName) && !r4d.out.includes("Export a single [f]ile"),
            "4d (-c auto-detect): routed seamlessly into backup decryption without prompting [f]/[d]"
        );
        verifyActiveExports("4d (-c auto-detect)", expDir4d, r4d);
        ok(!fs.existsSync(path.join(expDir4d, "Trash")), "4d (-c auto-detect): Trash/ not created by default");

        // Auto-detect renamed .json (without .enotesmgr-backup.json extension) + --include-trash
        const out4dRenamed = path.join(tmpDir, "out-4d-renamed");
        const r4dRen = runCli(
            ["-m", "off", "-c", renamedBackupFile, "--include-trash", "-o", out4dRenamed],
            `${BACKUP_MASTER}\n`,
            { cwd: tmpDir }
        );
        verifyActiveExports("4d (renamed JSON auto-detect + --include-trash)", out4dRenamed, r4dRen);
        ok(
            fs.existsSync(path.join(out4dRenamed, "Trash")) &&
                listFilesRel(path.join(out4dRenamed, "Trash")).length === 3,
            "4d (renamed JSON auto-detect): exported Trash/ cleanly with --include-trash"
        );

        // 4e. Node 18 compatibility
        const out4e = path.join(tmpDir, "out-4e-n18");
        const r4e = runCli(
            ["-m", "off", "-b", backupFile, "--include-trash", "-o", out4e],
            `${BACKUP_MASTER}\n`,
            { cwd: tmpDir, preload: [N18] }
        );
        verifyActiveExports("4e (Node 18 sim)", out4e, r4e);
        ok(listFilesRel(path.join(out4e, "Trash")).length === 3, "4e (Node 18 sim): Trash/ exported cleanly");

        // 4f. Empty backup (entries: [], trash: []) succeeds with 0 exported notes and no Trash/
        const emptyBackupFile = path.join(tmpDir, "empty.enotesmgr-backup.json");
        fs.writeFileSync(
            emptyBackupFile,
            VB.buildEncryptedBackupPayload({
                accountEmailHint: "empty@example.com",
                configCipher,
                entries: [],
                trash: [],
            }),
            "utf8"
        );
        const outEmpty = path.join(tmpDir, "out-empty");
        const rEmpty = runCli(
            ["-m", "off", "-b", emptyBackupFile, "--include-trash", "-o", outEmpty],
            `${BACKUP_MASTER}\n`,
            { cwd: tmpDir }
        );
        ok(
            rEmpty.code === 0 &&
                rEmpty.out.includes("0 of 0 note(s) exported") &&
                rEmpty.out.includes("Done.") &&
                listFilesRel(outEmpty).length === 0 &&
                !fs.existsSync(path.join(outEmpty, "Trash")),
            "4f (empty backup): exits 0 with 0 exported notes and does NOT create empty Trash/ dir"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 5. CLI `-m off` Backup Decryption — Negative / Error / Fault Paths
// ============================================================================
console.log("\n=== 5. CLI -m off offline backup decryption — negative / error / fault paths ===");
{
    const MASTER = "FaultMaster#2026!";
    const FP = "88888888-9999-4aaa-8bbb-cccccccccccc";
    const configCipher = C.encryptVerified(JSON.stringify({ file_password: FP }), MASTER);
    const goodCipher1 = C.encryptData("<div>Good note ONE</div>", FP);
    const goodCipher2 = C.encryptData("<div>Good note TWO</div>", FP);
    const goodTrashCipher = C.encryptData("<div>Good trashed note</div>", FP);
    // Tamper middle bytes of a real ciphertext so base64 decodes cleanly but AEAD auth fails
    const tamperedCipher =
        goodCipher1.slice(0, 12) +
        (goodCipher1[12] === "A" ? "B" : "A") +
        goodCipher1.slice(13);
    const truncatedCipher = goodCipher1.slice(0, 18);

    const hasRawStack = (s) => /\n\s+at\s+\S+:\d+:\d+/.test(s);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-w7-faults-"));
    try {
        const validBackup = path.join(tmpDir, "valid.enotesmgr-backup.json");
        fs.writeFileSync(
            validBackup,
            VB.buildEncryptedBackupPayload({
                configCipher,
                entries: [{ name: "Safe Note", cipher: goodCipher1 }],
                trash: [{ name: "Safe Trash", cipher: goodTrashCipher }],
            }),
            "utf8"
        );

        // 5a. Wrong Master Password -> exit 1, clear error, ZERO files or dirs written
        const cwd5a = path.join(tmpDir, "cwd-5a");
        fs.mkdirSync(cwd5a);
        const r5a = runCli(["-m", "off", "-b", validBackup], "WrongPassword999!\n", { cwd: cwd5a });
        ok(
            r5a.code === 1 &&
                r5a.stderr.includes("Could not decrypt config.json") &&
                !hasRawStack(r5a.stderr) &&
                fs.readdirSync(cwd5a).length === 0,
            "5a (wrong Master Password): exit 1, clear stderr error, no raw stack trace, zero files/dirs written"
        );

        // 5b. Malformed JSON file
        const badJson = path.join(tmpDir, "malformed.enotesmgr-backup.json");
        fs.writeFileSync(badJson, '{"schema":"enotesmgr-backup-v1","entries":[', "utf8");
        const cwd5b = path.join(tmpDir, "cwd-5b");
        fs.mkdirSync(cwd5b);
        const r5b = runCli(["-m", "off", "-b", badJson], `${MASTER}\n`, { cwd: cwd5b });
        ok(
            r5b.code === 1 &&
                /not valid JSON/i.test(r5b.stderr) &&
                !hasRawStack(r5b.stderr) &&
                fs.readdirSync(cwd5b).length === 0,
            "5b (malformed JSON): exit 1, descriptive stderr error, no stack trace, zero files written"
        );

        // 5c. Empty file
        const emptyFile = path.join(tmpDir, "empty.json");
        fs.writeFileSync(emptyFile, "   \n", "utf8");
        const r5c = runCli(["-m", "off", "-b", emptyFile], "", { cwd: tmpDir });
        ok(
            r5c.code === 1 && /empty or unreadable/i.test(r5c.stderr) && !hasRawStack(r5c.stderr),
            "5c (empty file): exit 1, clear stderr error"
        );

        // 5d. Wrong schema / missing config / missing entries / invalid trash / count mismatch / plaintext guard
        const invalidCases = [
            ["wrong schema version", { schema: "enotesmgr-backup-v99", config: { cipher: configCipher }, entries: [], trash: [] }, /Unsupported backup schema/i],
            ["missing schema", { config: { cipher: configCipher }, entries: [], trash: [] }, /missing schema/i],
            ["missing config", { schema: "enotesmgr-backup-v1", entries: [], trash: [] }, /missing encrypted config/i],
            ["string config instead of object", { schema: "enotesmgr-backup-v1", config: configCipher, entries: [], trash: [] }, /missing encrypted config/i],
            ["missing entries array", { schema: "enotesmgr-backup-v1", config: { cipher: configCipher }, trash: [] }, /entries list/i],
            ["non-array trash", { schema: "enotesmgr-backup-v1", config: { cipher: configCipher }, entries: [], trash: "bad" }, /trash list/i],
            ["count mismatch (truncated)", { schema: "enotesmgr-backup-v1", counts: { entries: 5, trash: 0 }, config: { cipher: configCipher }, entries: [{ name: "One", cipher: goodCipher1 }], trash: [] }, /count mismatch/i],
            ["plaintext-contaminated entry cipher", { schema: "enotesmgr-backup-v1", config: { cipher: configCipher }, entries: [{ name: "Leak", cipher: "<p>plaintext</p>" }], trash: [] }, /Security check failed/i],
            ["top-level JSON array", [1, 2, 3], /JSON object/i],
        ];
        for (const [label, obj, pattern] of invalidCases) {
            const p = path.join(tmpDir, `bad-${label.replace(/[^a-z0-9]/gi, "_")}.json`);
            fs.writeFileSync(p, JSON.stringify(obj), "utf8");
            const cwdCase = fs.mkdtempSync(path.join(tmpDir, "case-"));
            const r = runCli(["-m", "off", "-b", p], `${MASTER}\n`, { cwd: cwdCase });
            ok(
                r.code === 1 && pattern.test(r.stderr) && !hasRawStack(r.stderr) && fs.readdirSync(cwdCase).length === 0,
                `5d (${label}): exit 1, clear error (${pattern}), zero files written`
            );
        }

        // 5e. Missing -b path / nonexistent path / directory passed to -b / file passed to -o
        const rNoVal = runCli(["-m", "off", "-b"], "", { cwd: tmpDir });
        ok(rNoVal.code === 1 && /Missing backup file path/i.test(rNoVal.stderr), "5e (-b without value): exit 1 + clear error");

        const rNoValFlag = runCli(["-m", "off", "-b", "--include-trash"], "", { cwd: tmpDir });
        ok(
            rNoValFlag.code === 1 && /Missing backup file path/i.test(rNoValFlag.stderr),
            "5e (-b followed immediately by --include-trash): does not swallow flag, exits 1 cleanly"
        );

        const rMissing = runCli(["-m", "off", "-b", path.join(tmpDir, "does-not-exist.enotesmgr-backup.json")], "", { cwd: tmpDir });
        ok(rMissing.code === 1 && /Backup file not found/i.test(rMissing.stderr), "5e (nonexistent -b path): exit 1 + clear error");

        const rDirAsBackup = runCli(["-m", "off", "-b", tmpDir], "", { cwd: tmpDir });
        ok(rDirAsBackup.code === 1 && /Backup file not found/i.test(rDirAsBackup.stderr), "5e (directory passed to -b): exit 1 + clear error");

        const rFileAsOut = runCli(["-m", "off", "-b", validBackup, "-o", validBackup], `${MASTER}\n`, { cwd: tmpDir });
        ok(rFileAsOut.code === 1 && /not a directory/i.test(rFileAsOut.stderr), "5e (existing file passed to -o): exit 1 + clear error");

        // 5f. Truncated & tampered entry ciphers inside backup.entries
        const tamperedEntryBackup = path.join(tmpDir, "tampered-entry.enotesmgr-backup.json");
        fs.writeFileSync(
            tamperedEntryBackup,
            VB.buildEncryptedBackupPayload({
                configCipher,
                entries: [
                    { name: "Good First", cipher: goodCipher1 },
                    { name: "Tampered Note", cipher: tamperedCipher },
                    { name: "Truncated Note", cipher: truncatedCipher },
                    { name: "Good Last", cipher: goodCipher2 },
                ],
                trash: [],
            }),
            "utf8"
        );
        const outTampered = path.join(tmpDir, "out-tampered");
        const rTamp = runCli(
            ["-m", "off", "-b", tamperedEntryBackup, "-o", outTampered],
            `${MASTER}\n`,
            { cwd: tmpDir }
        );
        const filesTamp = listFilesRel(outTampered);
        ok(
            rTamp.code === 1 &&
                rTamp.stderr.includes("Tampered Note") &&
                rTamp.stderr.includes("Truncated Note") &&
                rTamp.out.includes("2 of 4 note(s) exported, 2 failed") &&
                !rTamp.out.includes("Done.") &&
                !hasRawStack(rTamp.stderr) &&
                deepEq(filesTamp, ["Good First.html", "Good Last.html"]),
            "5f (tampered/truncated entries): exit 1, names failed entries, prints full summary, writes valid notes only (zero corrupted garbage)"
        );

        // 5g. Tampered trash entry: fails WITH --include-trash, succeeds WITHOUT --include-trash
        const tamperedTrashBackup = path.join(tmpDir, "tampered-trash.enotesmgr-backup.json");
        fs.writeFileSync(
            tamperedTrashBackup,
            VB.buildEncryptedBackupPayload({
                configCipher,
                entries: [{ name: "Good Active", cipher: goodCipher1 }],
                trash: [{ name: "Broken Trash", cipher: tamperedCipher }],
            }),
            "utf8"
        );
        const outTrashFail = path.join(tmpDir, "out-trash-fail");
        const rTrashFail = runCli(
            ["-m", "off", "-b", tamperedTrashBackup, "--include-trash", "-o", outTrashFail],
            `${MASTER}\n`,
            { cwd: tmpDir }
        );
        ok(
            rTrashFail.code === 1 &&
                rTrashFail.stderr.includes("Trash/Broken Trash") &&
                !fs.existsSync(path.join(outTrashFail, "Trash")),
            "5g (tampered trash WITH --include-trash): exit 1, reports Trash/Broken Trash, does not create empty Trash/ dir"
        );
        const outTrashSkip = path.join(tmpDir, "out-trash-skip");
        const rTrashSkip = runCli(
            ["-m", "off", "-b", tamperedTrashBackup, "-o", outTrashSkip],
            `${MASTER}\n`,
            { cwd: tmpDir }
        );
        ok(
            rTrashSkip.code === 0 && deepEq(listFilesRel(outTrashSkip), ["Good Active.html"]),
            "5g (tampered trash WITHOUT --include-trash): exits 0 and exports active entries cleanly"
        );

        // 5h. Auto-detect malformed .enotesmgr-backup.json via -c fails cleanly without prompting
        const rAutoBad = runCli(["-m", "off", "-c", badJson], "", { cwd: tmpDir });
        ok(
            rAutoBad.code === 1 &&
                /not valid JSON/i.test(rAutoBad.stderr) &&
                !rAutoBad.out.includes("Export a single [f]ile"),
            "5h (-c malformed .enotesmgr-backup.json): auto-detects and rejects cleanly without prompting [f]/[d]"
        );

        // 5i. Help & usage text document new flags cleanly
        const rHelp = runCli(["--help"], "", { cwd: tmpDir });
        ok(
            rHelp.code === 0 &&
                rHelp.stdout.includes("-b <file>, --backup <file>") &&
                rHelp.stdout.includes("--include-trash") &&
                rHelp.stdout.includes("-o <folder>, --out <folder>") &&
                rHelp.stdout.includes(".enotesmgr-backup.json"),
            "5i (--help): documents -b/--backup, --include-trash, -o/--out, and .enotesmgr-backup.json"
        );
        const rUsage = runCli([], "", { cwd: tmpDir });
        ok(
            rUsage.code === 1 &&
                rUsage.stderr.includes("-b <file.enotesmgr-backup.json>") &&
                rUsage.stderr.includes("--include-trash"),
            "5i (usage): documents -b <file.enotesmgr-backup.json> and --include-trash"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 6. Guardrail: zero bare product name across Wave 7 Export CLI files
// ============================================================================
console.log("\n=== 6. Branding guardrail (zero bare product-name typos) ===");
{
    const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b");
    for (const rel of ["src/export/export-cli.js", "tests/phase4-wave7.test.mjs"]) {
        const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
        ok(!bareNameRe.test(src), `${rel} contains zero bare product-name references`);
    }
}

const cliPassed = passed;
const cliFailures = failures;

// ============================================================================
// Wave 7 Library Unit Tests (Node 22, zero browser required):
//   7. smartNote.js (#29 Character Grid, #30 Password Rotation & Login Combo)
//   8. breachAudit.js (#30 Previous-password exclusion in local audit)
//   9. duplicateAudit.js (#33 Domain normalization, title similarity, clusters)
//  10. templates.js (#34 Secret guard, stripping, validation & normalization)
//  11. pdfViewer.js & vendored pdfjs-dist@6.5.438 (#31 helpers + asset audit)
// ============================================================================
const SM = await imp("www/js/lib/smartNote.js");
const BA = await imp("www/js/lib/breachAudit.js");
const DA = await imp("www/js/lib/duplicateAudit.js");
const TP = await imp("www/js/lib/templates.js");
const PV = await imp("www/js/lib/pdfViewer.js");

// ============================================================================
// 7. smartNote.js (#29 Character Grid & #30 Password Rotation / Login Combo)
// ============================================================================
console.log("\n=== 7. smartNote.js (#29 buildCharacterGrid & #30 rotatePasswordInHtml / detectLoginCombo) ===");
{
    // 7a. isPreviousPasswordLabel
    ok(
        SM.isPreviousPasswordLabel("Previous password") &&
            SM.isPreviousPasswordLabel("Previous password (2026-12-28)") &&
            SM.isPreviousPasswordLabel("  previous PASSWORD (2025-01-01)  ") &&
            SM.isPreviousPasswordLabel("Previous (2024-06-15)") &&
            SM.isPreviousPasswordLabel("Previous"),
        "7a: isPreviousPasswordLabel accepts all valid archived previous-password labels"
    );
    ok(
        !SM.isPreviousPasswordLabel("Password") &&
            !SM.isPreviousPasswordLabel("Login Password") &&
            !SM.isPreviousPasswordLabel("Previous email") &&
            !SM.isPreviousPasswordLabel("Previous password (2026-1-1)") &&
            !SM.isPreviousPasswordLabel("") &&
            !SM.isPreviousPasswordLabel(null) &&
            !SM.isPreviousPasswordLabel(undefined) &&
            !SM.isPreviousPasswordLabel(42),
        "7a: isPreviousPasswordLabel rejects active labels, non-dates, empty, and non-strings"
    );

    // 7b. buildCharacterGrid (#29)
    const mixedGrid = SM.buildCharacterGrid("Ab0 !@");
    ok(
        mixedGrid.length === 6 &&
            deepEq(mixedGrid, [
                { index: 1, char: "A", kind: "upper", ariaLabel: "Position 1: uppercase A" },
                { index: 2, char: "b", kind: "lower", ariaLabel: "Position 2: lowercase b" },
                { index: 3, char: "0", kind: "digit", ariaLabel: "Position 3: digit 0" },
                { index: 4, char: " ", kind: "space", ariaLabel: "Position 4: space" },
                { index: 5, char: "!", kind: "symbol", ariaLabel: "Position 5: symbol !" },
                { index: 6, char: "@", kind: "symbol", ariaLabel: "Position 6: symbol @" },
            ]),
        "7b: buildCharacterGrid classifies upper/lower/digit/space/symbol with exact 1-based positions & ariaLabel"
    );

    const lookalikeGrid = SM.buildCharacterGrid("Il1O0");
    ok(
        deepEq(lookalikeGrid.map((c) => c.kind), ["upper", "lower", "digit", "upper", "digit"]) &&
            deepEq(lookalikeGrid.map((c) => c.index), [1, 2, 3, 4, 5]),
        "7b: buildCharacterGrid distinguishes look-alike glyphs Il1O0 clearly"
    );

    const emojiGrid = SM.buildCharacterGrid("A🔑é9🔒");
    ok(
        emojiGrid.length === 5 &&
            emojiGrid[0].char === "A" &&
            emojiGrid[0].kind === "upper" &&
            emojiGrid[1].index === 2 &&
            emojiGrid[1].char === "🔑" &&
            emojiGrid[1].kind === "symbol" &&
            emojiGrid[1].ariaLabel === "Position 2: symbol 🔑" &&
            emojiGrid[2].char === "é" &&
            emojiGrid[2].kind === "symbol" &&
            emojiGrid[3].char === "9" &&
            emojiGrid[3].kind === "digit" &&
            emojiGrid[4].index === 5 &&
            emojiGrid[4].char === "🔒" &&
            emojiGrid[4].ariaLabel === "Position 5: symbol 🔒",
        "7b: buildCharacterGrid splits Unicode and emoji surrogate pairs cleanly without splitting code units"
    );

    const wsGrid = SM.buildCharacterGrid("\t\n");
    ok(
        wsGrid.length === 2 &&
            wsGrid[0].kind === "space" &&
            wsGrid[0].ariaLabel === "Position 1: space" &&
            wsGrid[1].kind === "space" &&
            wsGrid[1].ariaLabel === "Position 2: space",
        "7b: buildCharacterGrid classifies tab/newline as space"
    );

    ok(
        deepEq(SM.buildCharacterGrid(""), []) &&
            deepEq(SM.buildCharacterGrid(null), []) &&
            deepEq(SM.buildCharacterGrid(undefined), []) &&
            deepEq(SM.buildCharacterGrid(12345), []) &&
            deepEq(SM.buildCharacterGrid({}), []),
        "7b: buildCharacterGrid returns [] for empty, null, undefined, and non-string inputs"
    );

    // 7c. rotatePasswordInHtml (#30) — structured HTML, ||old||, plain, <br>, wrapping inline tag
    const structuredIn = [
        "<div><strong>Website:</strong> https://bank.example</div>",
        '<div><strong>Password:</strong> <span class="secret-mask">OldPass123!</span></div>',
        "<div><strong>Notes:</strong> Keep safe</div>",
    ].join("");
    const rotStruct = SM.rotatePasswordInHtml(structuredIn, "NewStrong#99", { dateStr: "2026-12-28" });
    ok(
        rotStruct.updated === true &&
            rotStruct.oldPassword === "OldPass123!" &&
            rotStruct.archivedOld === true &&
            rotStruct.dateStr === "2026-12-28" &&
            rotStruct.html.includes("<div><strong>Website:</strong> https://bank.example</div>") &&
            rotStruct.html.includes('<div><strong>Password:</strong> <span class="secret-mask">NewStrong#99</span></div>') &&
            rotStruct.html.includes("<div><strong>Notes:</strong> Keep safe</div>") &&
            rotStruct.html.endsWith(
                '<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask">OldPass123!</span></div>'
            ),
        "7c: rotatePasswordInHtml replaces structured .secret-mask password and appends timestamped archive"
    );

    const pipeIn = "<div>Username: alice</div><div>Password: ||PipeOld!99||</div>";
    const rotPipe = SM.rotatePasswordInHtml(pipeIn, "NewPipe#88", { dateStr: "2026-12-28" });
    ok(
        rotPipe.updated === true &&
            rotPipe.oldPassword === "PipeOld!99" &&
            rotPipe.archivedOld === true &&
            rotPipe.html.includes('<div>Password: <span class="secret-mask">NewPipe#88</span></div>') &&
            rotPipe.html.includes(
                '<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask">PipeOld!99</span></div>'
            ) &&
            !rotPipe.html.includes("||PipeOld!99||"),
        "7c: rotatePasswordInHtml unwraps ||old|| mask and archives clean secret"
    );

    const plainIn = "Username: bob\nPassword: plainOld1\nNotes: ok";
    const rotPlain = SM.rotatePasswordInHtml(plainIn, "FreshPlain2!", { dateStr: "2026-12-28" });
    ok(
        rotPlain.updated === true &&
            rotPlain.oldPassword === "plainOld1" &&
            rotPlain.archivedOld === true &&
            rotPlain.html.includes('Password: <span class="secret-mask">FreshPlain2!</span>') &&
            rotPlain.html.includes("Username: bob\n") &&
            rotPlain.html.includes("\nNotes: ok") &&
            rotPlain.html.includes(
                '<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask">plainOld1</span></div>'
            ),
        "7c: rotatePasswordInHtml updates plain-text Password line cleanly"
    );

    const brIn = "Username: carol<br>Password: BrOldPass1<br>Notes: stay";
    const rotBr = SM.rotatePasswordInHtml(brIn, "BrNewPass2!", { dateStr: "2026-12-28" });
    ok(
        rotBr.updated === true &&
            rotBr.oldPassword === "BrOldPass1" &&
            rotBr.archivedOld === true &&
            rotBr.html.startsWith('Username: carol<br>Password: <span class="secret-mask">BrNewPass2!</span><br>Notes: stay') &&
            rotBr.html.includes('Previous password (2026-12-28):</strong> <span class="secret-mask">BrOldPass1</span>'),
        "7c: rotatePasswordInHtml handles <br>-delimited multiline HTML accurately"
    );

    const boldWrapIn = "<div><strong>Login Password = OldBoldPass1</strong></div>";
    const rotBoldWrap = SM.rotatePasswordInHtml(boldWrapIn, "NewBoldPass2!", { dateStr: "2026-12-28" });
    ok(
        rotBoldWrap.updated === true &&
            rotBoldWrap.oldPassword === "OldBoldPass1" &&
            rotBoldWrap.html.startsWith('<div><strong>Login Password = <span class="secret-mask">NewBoldPass2!</span></strong></div>'),
        "7c: rotatePasswordInHtml preserves balanced closing inline tags and '=' separator"
    );

    // 7d. rotatePasswordInHtml — skips Previous password, 2FA, PIN, CVV, Recovery lines
    const skipMixIn = [
        "<div><strong>Previous password (2025-01-01):</strong> ||ArchivedOld1||</div>",
        "<div><strong>Old password:</strong> LegacyOld0</div>",
        "<div><strong>2FA:</strong> JBSWY3DPEHPK3PXP</div>",
        "<div><strong>PIN:</strong> 4829</div>",
        "<div><strong>CVV:</strong> 741</div>",
        "<div><strong>Recovery:</strong> rec-code-1</div>",
        "<div><strong>Password hint:</strong> pet name</div>",
        "<div><strong>Password:</strong> ActiveNow1!</div>",
    ].join("");
    const rotSkipMix = SM.rotatePasswordInHtml(skipMixIn, "RotatedActive2!", { dateStr: "2026-12-28" });
    ok(
        rotSkipMix.updated === true &&
            rotSkipMix.oldPassword === "ActiveNow1!" &&
            rotSkipMix.archivedOld === true &&
            rotSkipMix.html.includes("Previous password (2025-01-01):</strong> ||ArchivedOld1||") &&
            rotSkipMix.html.includes("Old password:</strong> LegacyOld0") &&
            rotSkipMix.html.includes("2FA:</strong> JBSWY3DPEHPK3PXP") &&
            rotSkipMix.html.includes("PIN:</strong> 4829") &&
            rotSkipMix.html.includes("CVV:</strong> 741") &&
            rotSkipMix.html.includes("Recovery:</strong> rec-code-1") &&
            rotSkipMix.html.includes("Password hint:</strong> pet name") &&
            rotSkipMix.html.includes('Password:</strong> <span class="secret-mask">RotatedActive2!</span>') &&
            rotSkipMix.html.endsWith(
                '<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask">ActiveNow1!</span></div>'
            ),
        "7d: rotatePasswordInHtml skips Previous/Old/2FA/PIN/CVV/Recovery/hint lines and rotates active Password only"
    );

    const onlyNonActiveIn = [
        "<div>Previous password (2025-01-01): ||Arch1||</div>",
        "<div>2FA: JBSWY3DPEHPK3PXP</div>",
        "<div>PIN: 1234</div>",
        "<div>CVV: 999</div>",
        "<div>Recovery: code-abc</div>",
    ].join("");
    const rotOnlyNonActive = SM.rotatePasswordInHtml(onlyNonActiveIn, "ShouldNotTouch1!", { dateStr: "2026-12-28" });
    ok(
        rotOnlyNonActive.updated === false &&
            rotOnlyNonActive.reason === "no_password_line" &&
            rotOnlyNonActive.html === onlyNonActiveIn,
        "7d: rotatePasswordInHtml returns no_password_line when only Previous/2FA/PIN/CVV/Recovery lines exist"
    );

    // 7e. rotatePasswordInHtml — consecutive rotations preserve earlier archive history
    const rotTwice = SM.rotatePasswordInHtml(rotStruct.html, "ThirdStrong$77", { dateStr: "2027-01-15" });
    ok(
        rotTwice.updated === true &&
            rotTwice.oldPassword === "NewStrong#99" &&
            rotTwice.archivedOld === true &&
            rotTwice.html.includes('Password:</strong> <span class="secret-mask">ThirdStrong$77</span>') &&
            rotTwice.html.includes('Previous password (2026-12-28):</strong> <span class="secret-mask">OldPass123!</span>') &&
            rotTwice.html.includes('Previous password (2027-01-15):</strong> <span class="secret-mask">NewStrong#99</span>'),
        "7e: consecutive rotations preserve prior archive lines and append new archive entry"
    );

    // 7f. rotatePasswordInHtml — skip archiving for empty, bullet/asterisk placeholder, or identical password
    const rotEmptyOld = SM.rotatePasswordInHtml("<div><strong>Password:</strong> </div>", "FirstReal#1", { dateStr: "2026-12-28" });
    ok(
        rotEmptyOld.updated === true &&
            rotEmptyOld.oldPassword === "" &&
            rotEmptyOld.archivedOld === false &&
            rotEmptyOld.html === '<div><strong>Password:</strong> <span class="secret-mask">FirstReal#1</span></div>' &&
            !rotEmptyOld.html.includes("Previous password"),
        "7f: rotatePasswordInHtml skips archiving when prior password is empty"
    );

    const rotBulletOld = SM.rotatePasswordInHtml(
        '<div><strong>Password:</strong> <span class="secret-mask">••••••</span></div>',
        "FirstReal#2",
        { dateStr: "2026-12-28" }
    );
    const rotStarOld = SM.rotatePasswordInHtml("<div>Password: ********</div>", "FirstReal#3", { dateStr: "2026-12-28" });
    ok(
        rotBulletOld.updated === true &&
            rotBulletOld.archivedOld === false &&
            !rotBulletOld.html.includes("Previous password") &&
            rotStarOld.updated === true &&
            rotStarOld.archivedOld === false &&
            !rotStarOld.html.includes("Previous password"),
        "7f: rotatePasswordInHtml skips archiving when prior password is bullet (••••••) or asterisk placeholder"
    );

    const rotSame = SM.rotatePasswordInHtml(
        '<div><strong>Password:</strong> <span class="secret-mask">SameSecret#1</span></div>',
        "SameSecret#1",
        { dateStr: "2026-12-28" }
    );
    ok(
        rotSame.updated === true &&
            rotSame.oldPassword === "SameSecret#1" &&
            rotSame.archivedOld === false &&
            !rotSame.html.includes("Previous password"),
        "7f: rotatePasswordInHtml skips archiving when new password is identical to old password"
    );

    // 7g. rotatePasswordInHtml — HTML-escaping special characters (<>&"') in both new & old passwords + dateStr
    const specialOldEncoded = "old&lt;1&gt;&amp;&quot;&#39;";
    const specialNew = `<img src=x onerror=alert(1)>&"'`;
    const rotEsc = SM.rotatePasswordInHtml(
        `<div><strong>Password:</strong> <span class="secret-mask">${specialOldEncoded}</span></div>`,
        specialNew,
        { dateStr: `2026<>"'&` }
    );
    ok(
        rotEsc.updated === true &&
            rotEsc.oldPassword === `old<1>&"'` &&
            rotEsc.archivedOld === true &&
            !rotEsc.html.includes("<img") &&
            rotEsc.html.includes("&lt;img src=x onerror=alert(1)&gt;&amp;&quot;&#39;") &&
            rotEsc.html.includes("old&lt;1&gt;&amp;&quot;&#39;") &&
            rotEsc.html.includes("Previous password (2026&lt;&gt;&quot;&#39;&amp;):"),
        "7g: rotatePasswordInHtml safely HTML-escapes <>&\"' in newPassword, oldPassword, and dateStr"
    );

    // 7h. rotatePasswordInHtml — fault / edge cases (empty_new_password, no_password_line, binary data:, targetLineIndex, default date)
    const rEmptyNew = SM.rotatePasswordInHtml(structuredIn, "   ");
    const rNullNew = SM.rotatePasswordInHtml(structuredIn, null);
    const rNoLine = SM.rotatePasswordInHtml("<div>Just a plain shopping list</div>", "ValidPass#1!");
    const rBinary = SM.rotatePasswordInHtml("data:application/pdf;base64,JVBERi0xLjQ=", "ValidPass#1!");
    const rEmptyHtml = SM.rotatePasswordInHtml("", "ValidPass#1!");
    const rBadTarget = SM.rotatePasswordInHtml(structuredIn, "ValidPass#1!", { targetLineIndex: 0 });
    const rDefaultDate = SM.rotatePasswordInHtml("<div>Password: old1</div>", "NewPass#99!");
    ok(
        rEmptyNew.updated === false &&
            rEmptyNew.reason === "empty_new_password" &&
            rEmptyNew.html === structuredIn &&
            rNullNew.updated === false &&
            rNullNew.reason === "empty_new_password" &&
            rNoLine.updated === false &&
            rNoLine.reason === "no_password_line" &&
            rBinary.updated === false &&
            rBinary.reason === "no_password_line" &&
            rEmptyHtml.updated === false &&
            rEmptyHtml.reason === "no_password_line" &&
            rBadTarget.updated === false &&
            rBadTarget.reason === "no_password_line" &&
            rDefaultDate.updated === true &&
            /^\d{4}-\d{2}-\d{2}$/.test(rDefaultDate.dateStr),
        "7h: rotatePasswordInHtml handles empty_new_password, no_password_line, binary data:, invalid targetLineIndex, and ISO default date"
    );

    const twoPassHtml = "<div>Password: FirstPass1!</div><div>App Password: SecondPass2!</div>";
    const rTargetSecond = SM.rotatePasswordInHtml(twoPassHtml, "UpdatedSecond3!", {
        targetLineIndex: 1,
        dateStr: "2026-12-28",
    });
    const emptyThenPopHtml = "<div>Password: </div><div>App Password: RealExisting4!</div>";
    const rPreferPop = SM.rotatePasswordInHtml(emptyThenPopHtml, "UpdatedPop5!", { dateStr: "2026-12-28" });
    ok(
        rTargetSecond.updated === true &&
            rTargetSecond.oldPassword === "SecondPass2!" &&
            rTargetSecond.html.includes("<div>Password: FirstPass1!</div>") &&
            rTargetSecond.html.includes('<div>App Password: <span class="secret-mask">UpdatedSecond3!</span></div>') &&
            rPreferPop.updated === true &&
            rPreferPop.oldPassword === "RealExisting4!" &&
            rPreferPop.archivedOld === true &&
            rPreferPop.html.includes("<div>Password: </div>") &&
            rPreferPop.html.includes('<div>App Password: <span class="secret-mask">UpdatedPop5!</span></div>'),
        "7h: rotatePasswordInHtml honors valid targetLineIndex and prefers populated password line over empty fallback"
    );

    // 7i. detectLoginCombo (#30) — ignores Previous password lines and picks active Password only
    const comboWithPrevFirst = SM.detectLoginCombo([
        { label: "Website", value: "https://portal.example.com/login", isSecret: false },
        { label: "Username", value: "alice@example.com", isSecret: false },
        { label: "Previous password (2026-01-01)", value: "||OldLeaked1||", isSecret: true },
        { label: "Previous (2025-06-01)", value: "AncientPass0", isSecret: true },
        { label: "Password", value: "ActiveStrong#99", isSecret: true },
    ]);
    ok(
        comboWithPrevFirst !== null &&
            comboWithPrevFirst.url === "https://portal.example.com/login" &&
            comboWithPrevFirst.username === "alice@example.com" &&
            comboWithPrevFirst.password === "ActiveStrong#99",
        "7i: detectLoginCombo ignores Previous password rows and selects active Password"
    );

    const comboOnlyPrevLabeled = SM.detectLoginCombo([
        { label: "Website", value: "https://portal.example.com", isSecret: false },
        { label: "Previous password (2026-01-01)", value: "||OldOnly||", isSecret: true },
    ]);
    const comboOnlyPrevRaw = SM.detectLoginCombo([
        { label: "Website", value: "https://portal.example.com", isSecret: false },
        { label: "", value: "Previous password (2026-01-01): ||OldOnlyRaw||", isSecret: true },
    ]);
    ok(
        comboOnlyPrevLabeled === null && comboOnlyPrevRaw === null,
        "7i: detectLoginCombo returns null when only archived Previous password rows exist (labeled or raw)"
    );
}

// ============================================================================
// 8. breachAudit.js (#30 — Archived Previous Password Exclusion)
// ============================================================================
console.log("\n=== 8. breachAudit.js (#30 extractCandidatePasswords & runLocalPasswordAudit) ===");
{
    const mixedArchiveNote = [
        "<div><strong>Website:</strong> https://vault.example.com</div>",
        '<div><strong>Password:</strong> <span class="secret-mask">ActiveWeak1</span></div>',
        "<div><strong>Previous password (2026-12-28):</strong> ||Weak123||</div>",
        "<div>Previous password (2025-11-01): password123</div>",
        '<div><strong>Previous password (2025-06-15):</strong> <span class="secret-mask">qwerty123</span></div>',
        "<ul><li>Previous password (2024-01-01): ||123456||</li></ul>",
        "<div>- Previous password (2023-05-05): ||admin123||</div>",
        "<div>• Previous (2022-03-03): ||letmein||</div>",
        "<div>Previous: ||welcome||</div>",
    ].join("\n");

    const extracted = BA.extractCandidatePasswords("n-arch", "Archive Mix", mixedArchiveNote);
    ok(
        extracted.length === 1 &&
            extracted[0].value === "ActiveWeak1" &&
            extracted[0].label === "Password",
        `8a: extractCandidatePasswords excludes all archived Previous password formats (plain, ||mask||, bold, <li>, bullet) and keeps active Password (got ${extracted.length})`
    );

    // Local password audit: archived weak & archived reused secrets MUST NOT be flagged,
    // while active weak & active reused passwords ARE still flagged.
    const auditRes = await BA.runLocalPasswordAudit([
        {
            id: "note-a",
            name: "Bank Primary",
            text: [
                '<div><strong>Password:</strong> <span class="secret-mask">X9!kM#2pQ7@vL4&amp;z</span></div>',
                "<div><strong>Previous password (2026-12-28):</strong> ||Weak123||</div>",
                "<div><strong>Previous password (2025-02-01):</strong> ||SharedActive#99||</div>",
            ].join(""),
        },
        {
            id: "note-b",
            name: "Forum Account",
            text: "<div><strong>Password:</strong> SharedActive#99</div><div><strong>Portal Password:</strong> password123</div>",
        },
        {
            id: "note-c",
            name: "Shop Account",
            text: '<div><strong>Password:</strong> <span class="secret-mask">SharedActive#99</span></div>',
        },
        {
            id: "note-locked",
            name: "Locked Sensitive",
            text: SN.wrapSensitive("deadbeef-fake-cipher"),
        },
        {
            id: "note-bin",
            name: "Scan.pdf",
            text: "data:application/pdf;base64,JVBERi0xLjQ=",
        },
    ]);

    ok(
        auditRes.totalChecked === 4 &&
            !auditRes.candidates.some((c) => c.value === "Weak123") &&
            auditRes.weak.length === 1 &&
            auditRes.weak[0].noteId === "note-b" &&
            auditRes.weak[0].label === "Portal Password",
        "8b: runLocalPasswordAudit skips archived Weak123 while flagging active weak password"
    );

    ok(
        auditRes.reusedGroups.length === 1 &&
            auditRes.reusedGroups[0].count === 2 &&
            deepEq(
                auditRes.reusedGroups[0].entries.map((e) => e.noteId).sort(),
                ["note-b", "note-c"]
            ),
        "8b: runLocalPasswordAudit flags active reused passwords (note-b & note-c) and excludes archived match in note-a"
    );

    // End-to-end #30 integration: rotate a weak password -> local audit reports 0 weak & 0 reused
    const weakNoteBefore = '<div><strong>Password:</strong> <span class="secret-mask">Weak123</span></div>';
    const rotatedStrong = SM.rotatePasswordInHtml(weakNoteBefore, "V7$rT9@nK2!qW5#x", { dateStr: "2026-12-28" });
    const afterRotateAudit = await BA.runLocalPasswordAudit([
        { id: "n-rot", name: "Rotated Note", text: rotatedStrong.html },
    ]);
    ok(
        rotatedStrong.updated === true &&
            rotatedStrong.archivedOld === true &&
            afterRotateAudit.totalChecked === 1 &&
            afterRotateAudit.weak.length === 0 &&
            afterRotateAudit.reusedGroups.length === 0,
        "8c: end-to-end rotatePasswordInHtml -> runLocalPasswordAudit clears weak finding on archived old password"
    );

    // Fault paths
    const emptyAudit = await BA.runLocalPasswordAudit(null);
    const badNotesAudit = await BA.runLocalPasswordAudit([null, { id: "x", name: "Bad", text: null }]);
    ok(
        emptyAudit.totalChecked === 0 &&
            emptyAudit.weak.length === 0 &&
            emptyAudit.reusedGroups.length === 0 &&
            badNotesAudit.totalChecked === 0,
        "8d: runLocalPasswordAudit handles null/malformed note inputs gracefully"
    );
}

// ============================================================================
// 9. duplicateAudit.js (#33 — Domain Normalization, Similarity & Clusters)
// ============================================================================
console.log("\n=== 9. duplicateAudit.js (#33 normalizeDomainForAudit, computeTitleSimilarity & findDuplicateLoginClusters) ===");
{
    // 9a. normalizeDomainForAudit
    ok(
        DA.normalizeDomainForAudit("https://www.hdfcbank.com/login?next=/home") === "hdfcbank.com" &&
            DA.normalizeDomainForAudit("HTTP://Sub.Example.COM:8443/path#frag") === "example.com" &&
            DA.normalizeDomainForAudit("netbanking.hdfcbank.co.in") === "hdfcbank.co.in" &&
            DA.normalizeDomainForAudit("https://now.hdfc.bank.in/auth") === "hdfc.bank.in" &&
            DA.normalizeDomainForAudit("https://omni.axis.bank.in/login") === "axis.bank.in" &&
            DA.normalizeDomainForAudit("https://retail.sbi.bank.in/retail/login.htm") === "sbi.bank.in" &&
            DA.normalizeDomainForAudit("https://portal.bajaj.fin.in/signin") === "bajaj.fin.in" &&
            DA.normalizeDomainForAudit("https://ib.itau.b.br/login") === "itau.b.br" &&
            DA.normalizeDomainForAudit("https://retail.onlinesbi.co.in/retail/login.htm") === "onlinesbi.co.in" &&
            DA.normalizeDomainForAudit("https://secure.barclays.co.uk/olb/auth") === "barclays.co.uk" &&
            DA.normalizeDomainForAudit("https://netbank.commbank.com.au:443/login") === "commbank.com.au" &&
            DA.normalizeDomainForAudit("netbank.commbank.com.au/login") === "commbank.com.au" &&
            DA.normalizeDomainForAudit("//portal.github.com/login") === "github.com" &&
            DA.normalizeDomainForAudit("https://example.org.:8080/a/b") === "example.org" &&
            DA.normalizeDomainForAudit("http://192.168.1.10:8080/admin") === "192.168.1.10",
        "9a: normalizeDomainForAudit normalizes .com, .co.in, .co.uk, .com.au, subdomains, ports, paths, and IPv4"
    );

    ok(
        DA.normalizeDomainForAudit("co.in") === null &&
            DA.normalizeDomainForAudit("bank.in") === null &&
            DA.normalizeDomainForAudit("fin.in") === null &&
            DA.normalizeDomainForAudit("b.br") === null &&
            DA.normalizeDomainForAudit("co.uk") === null &&
            DA.normalizeDomainForAudit("com.au") === null &&
            DA.normalizeDomainForAudit("localhost") === null &&
            DA.normalizeDomainForAudit("user@example.com") === null &&
            DA.normalizeDomainForAudit("javascript:alert(1)") === null &&
            DA.normalizeDomainForAudit("data:text/html,hi") === null &&
            DA.normalizeDomainForAudit("mailto:user@example.com") === null &&
            DA.normalizeDomainForAudit("ftp://files.example.com") === null &&
            DA.normalizeDomainForAudit("https://bad..example.com") === null &&
            DA.normalizeDomainForAudit("https://-bad.com") === null &&
            DA.normalizeDomainForAudit("https://example.123") === null &&
            DA.normalizeDomainForAudit("https://example.com\ninjected") === null &&
            DA.normalizeDomainForAudit("not a domain") === null &&
            DA.normalizeDomainForAudit("") === null &&
            DA.normalizeDomainForAudit(null) === null &&
            DA.normalizeDomainForAudit(123) === null,
        "9a: normalizeDomainForAudit rejects bare public suffixes, emails, unsafe schemes, control chars, and invalid inputs"
    );

    // 9b. normalizeTitleTokens & computeTitleSimilarity
    ok(
        deepEq(DA.normalizeTitleTokens("HDFC Bank Account (copy 2)"), ["hdfc", "bank"]) &&
            deepEq(DA.normalizeTitleTokens("Café McDonald's Login (old)"), ["cafe", "mcdonalds"]) &&
            deepEq(DA.normalizeTitleTokens("My Login Account (copy)"), []) &&
            deepEq(DA.normalizeTitleTokens(null), []),
        "9b: normalizeTitleTokens strips noise words, accents, apostrophes, and copy/old suffixes"
    );

    const simHdfc1 = DA.computeTitleSimilarity("HDFC", "HDFC Bank");
    const simHdfc2 = DA.computeTitleSimilarity("HDFC Bank", "HDFC Netbanking");
    const simTypo = DA.computeTitleSimilarity("Spotify", "Spotfy");
    const simBoaBoi = DA.computeTitleSimilarity("Bank of America", "Bank of India");
    const simAcronym = DA.computeTitleSimilarity("SBI", "CBI");
    ok(
        simHdfc1 >= 0.75 &&
            simHdfc2 >= 0.75 &&
            simTypo >= 0.75 &&
            simBoaBoi < 0.75 &&
            simAcronym < 0.75 &&
            DA.computeTitleSimilarity("", "HDFC") === 0,
        `9b: computeTitleSimilarity scores HDFC variants & typos >= 0.75 while rejecting BoA/BoI (${simBoaBoi}) & SBI/CBI (${simAcronym})`
    );

    // 9c. findDuplicateLoginClusters — all 3 positive signals + zero password leakage
    const posRes = DA.findDuplicateLoginClusters([
        // Signal 1: same_domain (different titles, subdomains of .co.in)
        {
            id: "d1",
            name: "Salary Acct",
            html: "<div>Website: https://netbanking.hdfcbank.co.in/login</div><div>User: sal01</div><div>Password: SecretDomainPass#111</div>",
        },
        {
            id: "d2",
            name: "Credit Card Portal",
            html: "<div>Portal: hdfcbank.co.in</div><div>Password: ||SecretDomainPass#222||</div>",
        },
        // Signal 2: same_username_service (no URLs, same username, overlapping distinctive token "aws")
        {
            id: "u1",
            name: "AWS Prod",
            html: "<div>Email: alice.dev@work.org</div><div>Password: SecretAwsProd#333</div>",
        },
        {
            id: "u2",
            name: "AWS Staging",
            html: "<div>Username: ALICE.DEV@WORK.ORG</div><div>Password: SecretAwsStage#444</div>",
        },
        // Signal 3: similar_title ("HDFC" vs "HDFC Bank" vs "HDFC Netbanking", no URLs/usernames)
        {
            id: "t1",
            name: "HDFC",
            html: "<div>Password: SecretTitlePass#555</div>",
        },
        {
            id: "t2",
            name: "HDFC Bank",
            html: "<div>Password: SecretTitlePass#666</div>",
        },
        {
            id: "t3",
            name: "HDFC Netbanking",
            html: "<div>Password: SecretTitlePass#777</div>",
        },
    ]);

    const cDomain = posRes.clusters.find((c) => c.reason === "same_domain");
    const cUser = posRes.clusters.find((c) => c.reason === "same_username_service");
    const cTitle = posRes.clusters.find((c) => c.reason === "similar_title");
    ok(
        posRes.scannedCount === 7 &&
            posRes.clusters.length === 3 &&
            Boolean(cDomain && cUser && cTitle),
        "9c: findDuplicateLoginClusters detects same_domain, same_username_service, and similar_title clusters"
    );
    ok(
        cDomain.matchDetail === "hdfcbank.co.in" &&
            deepEq(cDomain.items.map((x) => x.id).sort(), ["d1", "d2"]) &&
            cUser.matchDetail.toLowerCase() === "alice.dev@work.org" &&
            deepEq(cUser.items.map((x) => x.id).sort(), ["u1", "u2"]) &&
            deepEq(cTitle.items.map((x) => x.id).sort(), ["t1", "t2", "t3"]),
        "9c: cluster items and matchDetail accurately reflect each signal"
    );

    const leakedSecrets = [
        "SecretDomainPass#111",
        "SecretDomainPass#222",
        "SecretAwsProd#333",
        "SecretAwsStage#444",
        "SecretTitlePass#555",
        "SecretTitlePass#666",
        "SecretTitlePass#777",
    ];
    const clusterMetaBlob = JSON.stringify(
        posRes.clusters.map((c) => ({
            id: c.id,
            reason: c.reason,
            reasonLabel: c.reasonLabel,
            matchDetail: c.matchDetail,
            items: c.items.map((it) => ({ id: it.id, name: it.name, domain: it.domain, username: it.username })),
        }))
    );
    ok(
        leakedSecrets.every((s) => !clusterMetaBlob.includes(s)),
        "9c: ZERO passwords or secrets leaked into cluster id, reasonLabel, matchDetail, domain, or username"
    );

    // 9d. Negative / false-positive guards
    const negRes = DA.findDuplicateLoginClusters([
        { id: "n1", name: "Bank of America", html: "<div>Notes: US checking</div>" },
        { id: "n2", name: "Bank of India", html: "<div>Notes: IN savings</div>" },
        {
            id: "n3",
            name: "Netflix",
            html: "<div>Website: https://www.netflix.com/login</div><div>Email: personal.me@gmail.com</div>",
        },
        {
            id: "n4",
            name: "Spotify",
            html: "<div>Website: https://accounts.spotify.com</div><div>Email: personal.me@gmail.com</div>",
        },
        {
            id: "n5",
            name: "Hulu",
            html: "<div>Email: personal.me@gmail.com</div>",
        },
        {
            id: "n6",
            name: "Alpha Prod",
            html: "<div>Username: your-email@example.com</div><div>URL: javascript:https://evil.com</div>",
        },
        {
            id: "n7",
            name: "Alpha Staging",
            html: "<div>Username: your-email@example.com</div><div>URL: blob:https://evil.com/123</div>",
        },
        {
            id: "n8",
            name: "Beta Portal",
            html: "<div>Username: ||masked-secret||</div><div>URL: otpauth://totp/Evil:a@b?secret=JBSWY3DPEHPK3PXP</div>",
        },
        {
            id: "n9",
            name: "HDFC Bank",
            html: "<div>Website: https://now.hdfc.bank.in/auth</div><div>Username: 22999919</div>",
        },
        {
            id: "n10",
            name: "Axis Bank",
            html: "<div>Website: https://omni.axis.bank.in/login</div><div>Username: 878788732</div>",
        },
        {
            id: "n11",
            name: "SBI - State Bank Of India",
            html: "<div>Website: https://retail.sbi.bank.in/retail/login.htm</div><div>Username: ddastoor</div>",
        },
    ]);
    ok(
        negRes.clusters.length === 0 && negRes.scannedCount === 11,
        `9d: negative guards prevent false clustering for BoA vs BoI, distinct .bank.in banks, shared personal Gmail across unrelated sites, placeholders, and unsafe schemes (got ${negRes.clusters.length} clusters)`
    );

    // 9e. Sensitive Note & Binary Note security invariants
    const secRes = DA.findDuplicateLoginClusters([
        {
            id: "plain-1",
            name: "Acme Portal",
            html: "<div>Website: https://acme.example.com/login</div>",
            isSensitive: false,
        },
        {
            id: "sens-locked",
            name: "Acme Portal",
            html: "<div>Website: https://acme.example.com/login</div>",
            isSensitive: true,
            isUnlocked: false,
        },
        {
            id: "sens-envelope",
            name: "Acme Portal",
            html: SN.wrapSensitive("fake-encrypted-payload"),
            isSensitive: false,
            isUnlocked: true,
        },
        {
            id: "sens-unlocked",
            name: "Acme Admin",
            html: "<div>Website: https://admin.acme.example.com</div>",
            isSensitive: true,
            isUnlocked: true,
        },
        {
            id: "bin-flag",
            name: "Acme Portal",
            html: "<div>Website: https://acme.example.com</div>",
            isBinary: true,
        },
        {
            id: "bin-data",
            name: "Acme Portal.pdf",
            html: "data:application/pdf;base64,JVBERi0xLjQ=",
        },
    ]);
    ok(
        secRes.skippedSensitiveCount === 2 &&
            secRes.skippedBinaryCount === 2 &&
            secRes.scannedCount === 2 &&
            secRes.clusters.length === 1 &&
            deepEq(secRes.clusters[0].items.map((x) => x.id).sort(), ["plain-1", "sens-unlocked"]) &&
            secRes.clusters[0].items.find((x) => x.id === "sens-unlocked")?.isSensitive === true,
        "9e: strictly skips locked Sensitive Notes & raw envelopes, includes unlocked Sensitive Note, and skips binary notes"
    );

    // 9f. Edge / fault paths
    const emptyDup = DA.findDuplicateLoginClusters(null);
    const singleDup = DA.findDuplicateLoginClusters([{ id: "only", name: "Solo", html: "<div>hi</div>" }, null, "bad"]);
    ok(
        emptyDup.clusters.length === 0 &&
            emptyDup.scannedCount === 0 &&
            singleDup.clusters.length === 0 &&
            singleDup.scannedCount === 1,
        "9f: findDuplicateLoginClusters handles null, empty, malformed items, and single-note inputs cleanly"
    );
}

// ============================================================================
// 10. templates.js (#34 — Secret Guard, Stripping, Validation & Normalization)
// ============================================================================
console.log("\n=== 10. templates.js (#34 NOTE_TEMPLATES, detectTemplateSecrets, stripTemplateSecrets, validation & normalization) ===");
{
    // 10a. Built-in templates and constants unchanged
    ok(
        TP.NOTE_TEMPLATES.length === 5 &&
            deepEq(
                TP.NOTE_TEMPLATES.map((t) => t.id),
                ["login", "bank", "server", "identity", "recovery"]
            ) &&
            TP.MAX_CUSTOM_TEMPLATES === 25 &&
            TP.MAX_CUSTOM_TEMPLATE_BYTES === 16384 &&
            TP.MAX_CUSTOM_TEMPLATE_NAME_LEN === 60,
        "10a: NOTE_TEMPLATES.length === 5 unchanged and custom template constants match spec"
    );

    ok(
        TP.NOTE_TEMPLATES.every((tpl) => {
            const det = TP.detectTemplateSecrets(tpl.html);
            return det.hasSecrets === false && det.count === 0 && det.warnings.length === 0;
        }),
        "10a: all 5 built-in NOTE_TEMPLATES pass detectTemplateSecrets with zero false positives"
    );

    // 10b. detectTemplateSecrets — flags real secrets, ignores placeholders, zero secret leak in warnings
    const secretMaskDet = TP.detectTemplateSecrets('<div><strong>Password:</strong> <span class="secret-mask">RealMaskPass#42</span></div>');
    const pipeMaskDet = TP.detectTemplateSecrets("<div>Secret: ||RealPipeSecret#77||</div>");
    const plainPassDet = TP.detectTemplateSecrets("<div><strong>Password:</strong> realPass123</div>");
    const totpUriDet = TP.detectTemplateSecrets("<div>2FA: otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&amp;issuer=GitHub</div>");
    const cardDet = TP.detectTemplateSecrets("<div><strong>Card Number:</strong> 4242 4242 4242 4242</div>");
    const cvvDet = TP.detectTemplateSecrets("<div><strong>CVV:</strong> 731</div>");
    ok(
        secretMaskDet.hasSecrets &&
            pipeMaskDet.hasSecrets &&
            plainPassDet.hasSecrets &&
            totpUriDet.hasSecrets &&
            cardDet.hasSecrets &&
            cvvDet.hasSecrets,
        "10b: detectTemplateSecrets flags .secret-mask, ||secret||, labeled Password, otpauth://totp/, Luhn card, and CVV"
    );

    const placeholderHtml = [
        '<div><strong>Password:</strong> <span class="secret-mask">••••••••••••</span></div>',
        '<div><strong>2FA / Recovery:</strong> <span class="secret-mask">backup-code</span></div>',
        "<div><strong>API Key:</strong> token-placeholder</div>",
        "<div><strong>Empty Pass:</strong> </div>",
        "<div><strong>Card:</strong> 0000 0000 0000 0000</div>",
        "<div><strong>Website:</strong> https://example.com</div>",
    ].join("\n");
    const placeholderDet = TP.detectTemplateSecrets(placeholderHtml);
    ok(
        placeholderDet.hasSecrets === false &&
            placeholderDet.count === 0 &&
            placeholderDet.warnings.length === 0,
        "10b: detectTemplateSecrets ignores placeholders (••••••••••••, backup-code, empty values, zeros, URLs)"
    );

    const allSecretsHtml = [
        '<div><strong>Password:</strong> <span class="secret-mask">SecretAlpha#11</span></div>',
        "<div><strong>Inline:</strong> ||SecretBeta#22||</div>",
        "<div><strong>Plain Pass:</strong> SecretGamma#33</div>",
        "<div><strong>2FA:</strong> otpauth://totp/Acme:u@e.com?secret=JBSWY3DPEHPK3PXP&amp;issuer=Acme</div>",
        "<div><strong>Card:</strong> 4242 4242 4242 4242</div>",
        "<div><strong>CVV:</strong> 842</div>",
    ].join("\n");
    const allDet = TP.detectTemplateSecrets(allSecretsHtml);
    const warningsBlob = JSON.stringify(allDet.warnings);
    ok(
        allDet.hasSecrets === true &&
            allDet.count >= 6 &&
            ["SecretAlpha#11", "SecretBeta#22", "SecretGamma#33", "JBSWY3DPEHPK3PXP", "4242", "842"].every(
                (s) => !warningsBlob.includes(s)
            ),
        "10b: detectTemplateSecrets returns ZERO actual secret values inside warnings"
    );

    ok(
        deepEq(TP.detectTemplateSecrets(""), { hasSecrets: false, warnings: [], count: 0 }) &&
            deepEq(TP.detectTemplateSecrets(null), { hasSecrets: false, warnings: [], count: 0 }) &&
            deepEq(TP.detectTemplateSecrets(123), { hasSecrets: false, warnings: [], count: 0 }),
        "10b: detectTemplateSecrets handles empty/null/non-string inputs cleanly"
    );

    // 10c. stripTemplateSecrets
    const richSecretNote = [
        "<h3>Prod Account</h3>",
        "<div><strong>Website:</strong> https://prod.example.com</div>",
        '<div><strong>Password:</strong> <span class="secret-mask">RealMaskedPass!9</span></div>',
        "<div><strong>Backup:</strong> ||RealPipeSecret!8||</div>",
        "<div><strong>Plain Pass:</strong> RealPlainPass!7</div>",
        "<div><strong>2FA:</strong> otpauth://totp/Prod:alice@example.com?secret=JBSWY3DPEHPK3PXP&amp;issuer=Prod</div>",
        "<div><strong>Card:</strong> 4242 4242 4242 4242</div>",
        "<div><strong>CVV:</strong> 842</div>",
        '<div><strong>API Token:</strong> <span class="secret-mask"><code class="mono-inline">sk_live_secret_999</code></span></div>',
        '<div><strong>Safe Placeholder:</strong> <span class="secret-mask">backup-code</span></div>',
    ].join("\n");
    const stripped = TP.stripTemplateSecrets(richSecretNote);
    const postStripDet = TP.detectTemplateSecrets(stripped);
    ok(
        [
            "RealMaskedPass!9",
            "RealPipeSecret!8",
            "RealPlainPass!7",
            "JBSWY3DPEHPK3PXP",
            "otpauth://totp/",
            "4242 4242 4242 4242",
            "842",
            "sk_live_secret_999",
        ].every((s) => !stripped.includes(s)) &&
            stripped.includes("<h3>Prod Account</h3>") &&
            stripped.includes("<strong>Website:</strong> https://prod.example.com") &&
            stripped.includes('<div><strong>Backup:</strong> <span class="secret-mask">••••••••••••</span></div>') &&
            stripped.includes('<span class="secret-mask">••••••••••••</span>') &&
            stripped.includes('<code class="mono-inline">••••••••••••</code>') &&
            stripped.includes("your-2fa-secret") &&
            stripped.includes("0000 0000 0000 0000") &&
            stripped.includes("backup-code") &&
            !stripped.includes("||") &&
            postStripDet.hasSecrets === false &&
            postStripDet.count === 0,
        "10c: stripTemplateSecrets removes all live secrets & otpauth:// URIs, converts ||...|| to .secret-mask (zero raw ||), and preserves structure/placeholders"
    );

    // 10c regression: legacy ||...|| secrets & placeholders normalize to WYSIWYG .secret-mask with ZERO raw ||
    const pipeEdgeNote = [
        "<div><strong>Legacy Pass:</strong> ||MyLegacyPass!9||</div>",
        "<div><strong>Legacy Placeholder:</strong> ||backup-code||</div>",
        "<div><strong>Encoded Placeholder:</strong> ||&lt;your-pass&gt;||</div>",
        "<div><strong>Legacy 2FA:</strong> ||otpauth://totp/Prod:alice@example.com?secret=JBSWY3DPEHPK3PXP||</div>",
        "<div><strong>Legacy Card:</strong> ||4242 4242 4242 4242||</div>",
        "<div><strong>Inline Tag Secret:</strong> ||<b>InlineSec#9</b>|| and ||<img src=x onerror=alert(1)>||</div>",
        "<div><strong>Dual Inline:</strong> ||SecretA!1|| / ||token-placeholder||</div>",
        '<div><span data-note="a||b||c">safe</span></div>',
    ].join("\n");
    const strippedPipeEdge = TP.stripTemplateSecrets(pipeEdgeNote);
    const strippedPipeDet = TP.detectTemplateSecrets(strippedPipeEdge);
    const strippedPipeBodyOnly = strippedPipeEdge.replace(/<span data-note="a\|\|b\|\|c">/g, "<span>");
    ok(
        !strippedPipeBodyOnly.includes("||") &&
            !strippedPipeEdge.includes("MyLegacyPass!9") &&
            !strippedPipeEdge.includes("JBSWY3DPEHPK3PXP") &&
            !strippedPipeEdge.includes("4242 4242 4242 4242") &&
            !strippedPipeEdge.includes("InlineSec#9") &&
            !strippedPipeEdge.includes("SecretA!1") &&
            !strippedPipeEdge.includes("onerror=") &&
            strippedPipeEdge.includes('<div><strong>Legacy Pass:</strong> <span class="secret-mask">••••••••••••</span></div>') &&
            strippedPipeEdge.includes('<div><strong>Legacy Placeholder:</strong> <span class="secret-mask">backup-code</span></div>') &&
            strippedPipeEdge.includes('<div><strong>Encoded Placeholder:</strong> <span class="secret-mask">&lt;your-pass&gt;</span></div>') &&
            strippedPipeEdge.includes('<div><strong>Legacy 2FA:</strong> <span class="secret-mask">your-2fa-secret</span></div>') &&
            strippedPipeEdge.includes('<div><strong>Legacy Card:</strong> <span class="secret-mask">0000 0000 0000 0000</span></div>') &&
            strippedPipeEdge.includes('<div><strong>Dual Inline:</strong> <span class="secret-mask">••••••••••••</span> / <span class="secret-mask">token-placeholder</span></div>') &&
            strippedPipeEdge.includes('<span data-note="a||b||c">safe</span>') &&
            strippedPipeDet.hasSecrets === false &&
            strippedPipeDet.count === 0,
        "10c: stripTemplateSecrets converts all legacy ||...|| secrets/placeholders/otpauth/cards to WYSIWYG .secret-mask (zero raw ||, zero XSS, attributes intact) with detectTemplateSecrets.hasSecrets === false"
    );

    ok(
        TP.stripTemplateSecrets("") === "" && TP.stripTemplateSecrets(null) === "",
        "10c: stripTemplateSecrets returns '' for empty/non-string input"
    );

    // 10d. validateCustomTemplate — happy path, trimming, limits, XSS sanitization, fault paths
    const validRes = TP.validateCustomTemplate({
        name: "  SSH\tJump Host\n ",
        html: '<h3>SSH Host</h3><div><strong>Host:</strong> <code class="mono-inline">10.0.0.1</code></div><div class="checklist-row"><input type="checkbox" class="checklist-box" /> Verify key</div>',
    });
    ok(
        validRes.ok === true &&
            validRes.template.name === "SSH Jump Host" &&
            /^tpl_\d+_[a-z0-9]+$/.test(validRes.template.id) &&
            Number.isFinite(Date.parse(validRes.template.createdAt)) &&
            validRes.template.html.includes('class="mono-inline"') &&
            validRes.template.html.includes('type="checkbox"'),
        "10d: validateCustomTemplate accepts valid template, trims name/control chars, generates ID & ISO timestamp"
    );

    const exact60 = TP.validateCustomTemplate({ name: "A".repeat(60), html: "<div>ok</div>" });
    const over60 = TP.validateCustomTemplate({ name: "A".repeat(61), html: "<div>ok</div>" });
    const blankName = TP.validateCustomTemplate({ name: "   \t ", html: "<div>ok</div>" });
    const emptyHtml = TP.validateCustomTemplate({ name: "Empty", html: "<div>   </div>" });
    const scriptOnlyHtml = TP.validateCustomTemplate({ name: "ScriptOnly", html: "<script>alert(1)</script>" });
    const over16kAscii = TP.validateCustomTemplate({ name: "Huge", html: `<div>${"x".repeat(16384)}</div>` });
    const over16kUtf8 = TP.validateCustomTemplate({ name: "HugeUTF8", html: `<div>${"é".repeat(8200)}</div>` });
    const builtinId = TP.validateCustomTemplate({ id: "login", name: "Hijack", html: "<div>ok</div>" });
    const badId = TP.validateCustomTemplate({ id: "../evil", name: "BadId", html: "<div>ok</div>" });
    const badObj = TP.validateCustomTemplate(null);
    ok(
        exact60.ok === true &&
            over60.ok === false &&
            blankName.ok === false &&
            emptyHtml.ok === false &&
            scriptOnlyHtml.ok === false &&
            over16kAscii.ok === false &&
            over16kUtf8.ok === false &&
            builtinId.ok === false &&
            badId.ok === false &&
            badObj.ok === false,
        "10d: validateCustomTemplate enforces blank/60-char name, non-empty HTML, 16 KB UTF-8 byte cap, and safe non-builtin IDs"
    );

    // 25-template cap (blocks 26th new template, allows updating existing ID)
    const twentyFive = Array.from({ length: 25 }, (_, i) => ({
        id: `tpl_existing_${i}`,
        name: `Tpl ${i}`,
        html: `<div>Template ${i}</div>`,
        createdAt: "2026-12-01T00:00:00.000Z",
    }));
    const capBlocked = TP.validateCustomTemplate({ name: "26th Template", html: "<div>Too many</div>" }, twentyFive);
    const capUpdateExisting = TP.validateCustomTemplate(
        { id: "tpl_existing_3", name: "Updated Tpl 3", html: "<div>Updated body</div>" },
        twentyFive
    );
    ok(
        capBlocked.ok === false &&
            /25/.test(capBlocked.error) &&
            capUpdateExisting.ok === true &&
            capUpdateExisting.template.id === "tpl_existing_3" &&
            capUpdateExisting.template.createdAt === "2026-12-01T00:00:00.000Z",
        "10d: validateCustomTemplate enforces MAX_CUSTOM_TEMPLATES (25) cap while allowing in-place update of existing ID"
    );

    // XSS sanitization in custom template HTML
    const xssPayload = [
        '<div onclick="alert(1)" class="secret-mask evil-class"><b>SSH</b>',
        "<script>window.__pwn=1</script>",
        '<img src="x" onerror="alert(2)">',
        '<img src="data:image/svg+xml,<svg onload=alert(3)>">',
        '<img src="data:image/png;base64,iVBORw0KGgo=" alt="ok" onerror="alert(4)">',
        '<iframe src="javascript:alert(5)"></iframe>',
        '<a href="javascript:alert(6)">SafeText</a></div>',
    ].join("");
    const xssRes = TP.validateCustomTemplate({ name: "XSS Test", html: xssPayload });
    ok(
        xssRes.ok === true &&
            xssRes.template.html.includes("<b>SSH</b>") &&
            xssRes.template.html.includes("SafeText") &&
            xssRes.template.html.includes('class="secret-mask"') &&
            xssRes.template.html.includes('src="data:image/png;base64,iVBORw0KGgo="') &&
            !xssRes.template.html.includes("evil-class") &&
            !/<script|__pwn|onclick|onerror|onload|<iframe|javascript:|image\/svg/i.test(xssRes.template.html),
        "10d: validateCustomTemplate sanitizes <script>, onerror/onclick, <iframe>, SVG data URIs, and javascript: payloads"
    );

    // 10e. normalizeCustomTemplates — malformed non-array, deduplication, XSS sanitization, 25 cap
    ok(
        deepEq(TP.normalizeCustomTemplates(null), []) &&
            deepEq(TP.normalizeCustomTemplates(undefined), []) &&
            deepEq(TP.normalizeCustomTemplates("not-an-array"), []) &&
            deepEq(TP.normalizeCustomTemplates(42), []) &&
            deepEq(TP.normalizeCustomTemplates({ a: 1 }), []),
        "10e: normalizeCustomTemplates returns [] cleanly for malformed non-array settings values"
    );

    const messyTemplates = [
        null,
        { id: "bad", name: "   ", html: "<div>blank name</div>" },
        { id: "xss_1", name: "Clean Me", html: "<div>Keep<script>bad()</script></div>" },
        { id: "xss_1", name: "Duplicate ID", html: "<div>Should drop dup</div>" },
        { id: "login", name: "Builtin Collision", html: "<div>drop</div>" },
        ...Array.from({ length: 30 }, (_, i) => ({
            id: `custom_${i}`,
            name: `Custom ${i}`,
            html: `<div>Body ${i}</div>`,
        })),
    ];
    const normTpls = TP.normalizeCustomTemplates(messyTemplates);
    ok(
        normTpls.length === 25 &&
            normTpls[0].id === "xss_1" &&
            normTpls[0].html === "<div>Keep</div>" &&
            normTpls.filter((t) => t.id === "xss_1").length === 1 &&
            !normTpls.some((t) => t.id === "login"),
        "10e: normalizeCustomTemplates drops invalid/duplicate/builtin items, sanitizes HTML, and caps cleanly at 25"
    );
}

// ============================================================================
// 11. pdfViewer.js & Vendored pdfjs-dist@6.5.438 Integrity Audit (#31)
// ============================================================================
console.log("\n=== 11. pdfViewer.js (#31 pure helpers) & vendored pdfjs-dist@6.5.438 integrity audit ===");
{
    // 11a. getPdfJsAssetUrls
    const urls = PV.getPdfJsAssetUrls();
    ok(
        typeof urls.workerSrc === "string" &&
            urls.workerSrc.endsWith("/www/js/vendor/pdfjs/pdf.worker.min.mjs") &&
            typeof urls.wasmUrl === "string" &&
            urls.wasmUrl.endsWith("/www/js/vendor/pdfjs/wasm/") &&
            typeof urls.iccUrl === "string" &&
            urls.iccUrl.endsWith("/www/js/vendor/pdfjs/iccs/") &&
            fs.existsSync(fileURLToPath(urls.workerSrc)) &&
            fs.existsSync(fileURLToPath(urls.wasmUrl)) &&
            fs.existsSync(fileURLToPath(urls.iccUrl)),
        "11a: getPdfJsAssetUrls resolves same-origin workerSrc and trailing-'/' wasmUrl & iccUrl existing on disk"
    );

    // 11b. clampPdfScale
    ok(
        PV.clampPdfScale(1.25) === 1.25 &&
            PV.clampPdfScale(1.3333333) === 1.333 &&
            PV.clampPdfScale(0.1) === PV.PDF_MIN_SCALE &&
            PV.clampPdfScale(-5) === PV.PDF_MIN_SCALE &&
            PV.clampPdfScale(-Infinity) === PV.PDF_MIN_SCALE &&
            PV.clampPdfScale(5) === PV.PDF_MAX_SCALE &&
            PV.clampPdfScale(Infinity) === PV.PDF_MAX_SCALE &&
            PV.clampPdfScale(NaN) === PV.PDF_DEFAULT_SCALE &&
            PV.clampPdfScale(null) === PV.PDF_DEFAULT_SCALE &&
            PV.clampPdfScale(undefined) === PV.PDF_DEFAULT_SCALE &&
            PV.clampPdfScale("") === PV.PDF_DEFAULT_SCALE &&
            PV.clampPdfScale("invalid") === PV.PDF_DEFAULT_SCALE,
        "11b: clampPdfScale clamps [0.5, 3.0], handles ±Infinity/NaN/null/empty, and avoids float drift"
    );

    // 11c. normalizeRotation
    ok(
        PV.normalizeRotation(0) === 0 &&
            PV.normalizeRotation(90) === 90 &&
            PV.normalizeRotation(180) === 180 &&
            PV.normalizeRotation(270) === 270 &&
            PV.normalizeRotation(360) === 0 &&
            PV.normalizeRotation(720) === 0 &&
            PV.normalizeRotation(450) === 90 &&
            PV.normalizeRotation(-90) === 270 &&
            PV.normalizeRotation(-180) === 180 &&
            PV.normalizeRotation(-270) === 90 &&
            Object.is(PV.normalizeRotation(-360), 0) &&
            PV.normalizeRotation(44) === 0 &&
            PV.normalizeRotation(46) === 90 &&
            PV.normalizeRotation(-46) === 270 &&
            PV.normalizeRotation(NaN) === 0 &&
            PV.normalizeRotation(Infinity) === 0 &&
            PV.normalizeRotation(null) === 0 &&
            PV.normalizeRotation("") === 0,
        "11c: normalizeRotation canonicalizes negative, >360, non-multiple, and non-finite angles into {0,90,180,270} without -0"
    );

    // 11d. classifyPdfError
    const ePwd = PV.classifyPdfError(Object.assign(new Error("No password given"), { name: "PasswordException", code: 1 }));
    const eInv = PV.classifyPdfError(Object.assign(new Error("Invalid PDF structure"), { name: "InvalidPDFException" }));
    const eFmt = PV.classifyPdfError(Object.assign(new Error("Bad xref entry"), { name: "FormatError" }));
    const eEmpty = PV.classifyPdfError(Object.assign(new Error("Empty"), { name: "EmptyPDFError", code: "empty" }));
    const eCancel = PV.classifyPdfError(Object.assign(new Error("Aborted"), { name: "RenderingCancelledException" }));
    const eUnk = PV.classifyPdfError(new Error("Unexpected worker failure"));
    const eNull = PV.classifyPdfError(null);
    ok(
        ePwd.code === "password" &&
            /password/i.test(ePwd.message) &&
            eInv.code === "invalid" &&
            eFmt.code === "invalid" &&
            eEmpty.code === "empty" &&
            eCancel.code === "cancelled" &&
            eUnk.code === "load_error" &&
            eNull.code === "load_error",
        "11d: classifyPdfError classifies PasswordException, InvalidPDFException, FormatError, empty, cancelled, and unknown errors"
    );

    // 11e. isSafeViewerImageSrc
    ok(
        PV.isSafeViewerImageSrc("data:image/png;base64,iVBORw0KGgo=") &&
            PV.isSafeViewerImageSrc("data:image/jpeg;base64,/9j/4AAQ") &&
            PV.isSafeViewerImageSrc("data:image/webp;base64,UklGRg==") &&
            PV.isSafeViewerImageSrc("blob:https://vault.example.com/1234-5678") &&
            PV.isSafeViewerImageSrc("blob:http://localhost:8080/abcd") &&
            PV.isSafeViewerImageSrc("blob:null/uuid-123"),
        "11e: isSafeViewerImageSrc accepts non-SVG data:image/* and safe blob: URLs"
    );
    ok(
        !PV.isSafeViewerImageSrc("data:image/svg+xml,<svg onload=alert(1)>") &&
            !PV.isSafeViewerImageSrc("data:image/svg+xml;base64,PHN2Zy8+") &&
            !PV.isSafeViewerImageSrc("DATA:IMAGE/SVG+XML;utf8,<svg/>") &&
            !PV.isSafeViewerImageSrc("javascript:alert(1)") &&
            !PV.isSafeViewerImageSrc("http://evil.com/x.png") &&
            !PV.isSafeViewerImageSrc("https://evil.com/x.png") &&
            !PV.isSafeViewerImageSrc("blob:javascript:alert(1)") &&
            !PV.isSafeViewerImageSrc("data:text/html,<script>alert(1)</script>") &&
            !PV.isSafeViewerImageSrc("data:image/png;base64,abc\nxyz") &&
            !PV.isSafeViewerImageSrc("") &&
            !PV.isSafeViewerImageSrc("   ") &&
            !PV.isSafeViewerImageSrc(null) &&
            !PV.isSafeViewerImageSrc(123),
        "11e: isSafeViewerImageSrc strictly rejects data:image/svg+xml XSS, javascript:, http(s)://, control chars, and empty inputs"
    );

    // 11f. formatIdSideBadge
    ok(
        PV.formatIdSideBadge(0, 2) === "Front (1 / 2)" &&
            PV.formatIdSideBadge(1, 2) === "Back (2 / 2)" &&
            PV.formatIdSideBadge(0, 1) === "Side 1 / 1" &&
            PV.formatIdSideBadge(0, 3) === "Side 1 / 3" &&
            PV.formatIdSideBadge(2, 3) === "Side 3 / 3" &&
            PV.formatIdSideBadge(-5, 2) === "Front (1 / 2)" &&
            PV.formatIdSideBadge(99, 2) === "Back (2 / 2)" &&
            PV.formatIdSideBadge(NaN, 0) === "Side 1 / 1",
        "11f: formatIdSideBadge formats Front/Back pairs, multi-side sets, and clamps out-of-range/NaN indices"
    );

    // 11g. extractEmbeddedImagesFromElement (mock DOM)
    const makeMockImg = ({ attrs = {}, className = "", inToolbarOrButton = false } = {}) => ({
        className,
        src: attrs.src || "",
        getAttribute(name) {
            return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null;
        },
        closest() {
            return inToolbarOrButton ? {} : null;
        },
    });
    const mockImgs = [
        makeMockImg({ attrs: { src: "data:image/png;base64,FRONT", alt: "ID Front", "data-label": "Front Side" } }),
        makeMockImg({ attrs: { src: "data:image/jpeg;base64,BACK", title: "Back Side" } }),
        makeMockImg({ attrs: { src: "blob:https://example.com/side-3", alt: "Visa Page" } }),
        makeMockImg({ attrs: { src: "data:image/png;base64,HIDDEN", "aria-hidden": "true" } }),
        makeMockImg({ attrs: { src: "data:image/png;base64,PRES", role: "presentation" } }),
        makeMockImg({ attrs: { src: "data:image/png;base64,NONE", role: "none" } }),
        makeMockImg({ attrs: { src: "data:image/png;base64,UIICON", "data-ui-icon": "1" } }),
        makeMockImg({ attrs: { src: "data:image/png;base64,CLSICON" }, className: "toolbar-icon" }),
        makeMockImg({ attrs: { src: "data:image/png;base64,BTNICON" }, inToolbarOrButton: true }),
        makeMockImg({ attrs: { src: "data:image/svg+xml,<svg onload=alert(1)>" } }),
        makeMockImg({ attrs: { src: "https://evil.example/tracker.png" } }),
        makeMockImg({ attrs: { src: "javascript:alert(1)" } }),
    ];
    const mockContainer = {
        querySelectorAll(sel) {
            return sel === "img" ? mockImgs : [];
        },
    };
    const extractedImgs = PV.extractEmbeddedImagesFromElement(mockContainer);
    ok(
        extractedImgs.length === 3 &&
            deepEq(extractedImgs, [
                { src: "data:image/png;base64,FRONT", alt: "ID Front", label: "Front Side" },
                { src: "data:image/jpeg;base64,BACK", alt: "", label: "Back Side" },
                { src: "blob:https://example.com/side-3", alt: "Visa Page", label: "Visa Page" },
            ]) &&
            deepEq(PV.extractEmbeddedImagesFromElement(null), []) &&
            deepEq(PV.extractEmbeddedImagesFromElement({}), []),
        "11g: extractEmbeddedImagesFromElement extracts only valid note images and ignores icons, button images, SVG XSS, and external URLs"
    );

    // 11h. Vendored pdfjs-dist@6.5.438 asset integrity audit
    const pdfjsDir = path.join(ROOT, "www/js/vendor/pdfjs");
    const expectedVendorFiles = [
        "LICENSE",
        "iccs/CGATS001Compat-v2-micro.icc",
        "pdf.min.mjs",
        "pdf.worker.min.mjs",
        "wasm/jbig2.wasm",
        "wasm/openjpeg.wasm",
        "wasm/qcms_bg.wasm",
    ].sort();
    const actualVendorFiles = listFilesRel(pdfjsDir);
    ok(
        deepEq(actualVendorFiles, expectedVendorFiles),
        `11h: www/js/vendor/pdfjs/ contains exact 7 minimal vendored files (${actualVendorFiles.length} found)`
    );

    const allNonEmpty = expectedVendorFiles.every((rel) => fs.statSync(path.join(pdfjsDir, rel)).size > 0);
    const wasmMagicOk = ["wasm/jbig2.wasm", "wasm/openjpeg.wasm", "wasm/qcms_bg.wasm"].every((rel) => {
        const buf = fs.readFileSync(path.join(pdfjsDir, rel));
        return buf.length > 8 && buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d;
    });
    ok(allNonEmpty && wasmMagicOk, "11h: all 7 vendored files are non-empty and all 3 Wasm binaries have valid \\0asm magic");

    const licenseText = fs.readFileSync(path.join(pdfjsDir, "LICENSE"), "utf8");
    ok(
        licenseText.includes("Apache License") && licenseText.includes("Version 2.0"),
        "11h: vendored pdfjs LICENSE is Apache-2.0"
    );

    const evalRe = /\beval\s*\(/;
    const newFnRe = /\bnew\s+Function\s*\(/;
    const pdfBundle = fs.readFileSync(path.join(pdfjsDir, "pdf.min.mjs"), "utf8");
    const workerBundle = fs.readFileSync(path.join(pdfjsDir, "pdf.worker.min.mjs"), "utf8");
    ok(
        !evalRe.test(pdfBundle) && !newFnRe.test(pdfBundle),
        "11h: www/js/vendor/pdfjs/pdf.min.mjs contains zero eval( or new Function("
    );
    ok(
        !evalRe.test(workerBundle) && !newFnRe.test(workerBundle),
        "11h: www/js/vendor/pdfjs/pdf.worker.min.mjs contains zero eval( or new Function("
    );

    // 11i. buildSafeImageDownloadSpec (safe image download validation & filename sanitization)
    const tinyPngSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["picture.png"].dataUrl, "Driver License Front");
    const tinyJpgSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["photo.jpg"].dataUrl, "Passport.JPEG");
    const tinyGifSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["anim.gif"].dataUrl, "receipt.gif");
    const tinyWebpSpec = PV.buildSafeImageDownloadSpec("data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=", "card-back");
    const tinyBmpSpec = PV.buildSafeImageDownloadSpec("data:image/bmp;base64,Qk0=", "scan");
    const tinyAvifSpec = PV.buildSafeImageDownloadSpec("data:image/avif;base64,AAAAIGZ0eXBhdmlm", "modern");
    const tinyHeicSpec = PV.buildSafeImageDownloadSpec("data:image/heic;base64,AAAAIGZ0eXBoZWlj", "iphone-photo");

    ok(
        tinyPngSpec !== null &&
            tinyPngSpec.filename === "Driver License Front.png" &&
            tinyPngSpec.mimeType === "image/png" &&
            tinyPngSpec.blob instanceof Blob &&
            tinyPngSpec.blob.type === "image/png" &&
            tinyPngSpec.blob.size === M.MEDIA["picture.png"].bytes.length &&
            sha256(Buffer.from(tinyPngSpec.bytes)) === M.MEDIA["picture.png"].sha256 &&
            tinyJpgSpec?.filename === "Passport.jpg" &&
            tinyJpgSpec?.mimeType === "image/jpeg" &&
            sha256(Buffer.from(tinyJpgSpec.bytes)) === M.MEDIA["photo.jpg"].sha256 &&
            tinyGifSpec?.filename === "receipt.gif" &&
            tinyGifSpec?.mimeType === "image/gif" &&
            tinyWebpSpec?.filename === "card-back.webp" &&
            tinyBmpSpec?.filename === "scan.bmp" &&
            tinyAvifSpec?.filename === "modern.avif" &&
            tinyHeicSpec?.filename === "iphone-photo.heic",
        "11i: buildSafeImageDownloadSpec maps all 7 allowed raster MIME types to clean extensions and decodes exact bytes/Blob"
    );

    const traversalSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["picture.png"].dataUrl, "../../etc/passwd");
    const winTravSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["picture.png"].dataUrl, "..\\..\\windows\\system32\\evil:name?.png");
    const dotsOnlySpec = PV.buildSafeImageDownloadSpec(M.MEDIA["picture.png"].dataUrl, "../../..");
    const ctrlSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["picture.png"].dataUrl, "id\x00card\r\nfront");
    const emptyNameSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["picture.png"].dataUrl, "   ");
    const nullNameSpec = PV.buildSafeImageDownloadSpec(M.MEDIA["photo.jpg"].dataUrl, null);
    ok(
        traversalSpec !== null &&
            !traversalSpec.filename.includes("/") &&
            !traversalSpec.filename.includes("\\") &&
            !traversalSpec.filename.includes("..") &&
            traversalSpec.filename.endsWith(".png") &&
            winTravSpec !== null &&
            !winTravSpec.filename.includes("\\") &&
            !winTravSpec.filename.includes("..") &&
            !winTravSpec.filename.includes(":") &&
            !winTravSpec.filename.includes("?") &&
            winTravSpec.filename.endsWith(".png") &&
            dotsOnlySpec?.filename === "enotesmgr-image.png" &&
            ctrlSpec?.filename === "idcardfront.png" &&
            emptyNameSpec?.filename === "enotesmgr-image.png" &&
            nullNameSpec?.filename === "enotesmgr-image.jpg",
        "11i: buildSafeImageDownloadSpec strips path traversal, separators, control chars, and falls back to enotesmgr-image"
    );

    ok(
        PV.buildSafeImageDownloadSpec("data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSkvPg==", "xss") === null &&
            PV.buildSafeImageDownloadSpec("data:image/svg+xml,<svg onload=alert(1)>", "xss") === null &&
            PV.buildSafeImageDownloadSpec("javascript:alert(1)", "xss") === null &&
            PV.buildSafeImageDownloadSpec("https://evil.example/a.png", "remote") === null &&
            PV.buildSafeImageDownloadSpec("http://evil.example/a.png", "remote") === null &&
            PV.buildSafeImageDownloadSpec("blob:https://vault.example/uuid", "blob") === null &&
            PV.buildSafeImageDownloadSpec("data:text/html;base64,PHNjcmlwdD48L3NjcmlwdD4=", "html") === null &&
            PV.buildSafeImageDownloadSpec("data:image/png,not-base64", "plain") === null &&
            PV.buildSafeImageDownloadSpec("data:image/png;base64,not!valid@base64", "badchars") === null &&
            PV.buildSafeImageDownloadSpec("data:image/png;base64,abcde", "badlen") === null &&
            PV.buildSafeImageDownloadSpec("data:image/png;base64,ab=c", "badpad") === null &&
            PV.buildSafeImageDownloadSpec("data:image/png;base64,", "emptyb64") === null &&
            PV.buildSafeImageDownloadSpec("data:image/png;base64,iVBORw0KGgo=\n", "ctrl") === null &&
            PV.buildSafeImageDownloadSpec("", "empty") === null &&
            PV.buildSafeImageDownloadSpec(null, "null") === null,
        "11i: buildSafeImageDownloadSpec strictly rejects SVG, javascript:, http(s)://, blob:, non-base64, and malformed base64"
    );
}

const unitPassed = passed - cliPassed;
const unitFailures = failures - cliFailures;
console.log(`\nBreakdown: Export CLI ${cliPassed}/${cliPassed + cliFailures}, Wave 7 Unit ${unitPassed}/${unitPassed + unitFailures}`);
console.log(`${passed + failures} checks` + (failures ? `, ${failures} FAILURE(S)` : ", ALL PASSED"));
process.exitCode = failures ? 1 : 0;
