// Node unit & CLI integration tests for Phase 6 Wave D (Track D1):
//   1. www/js/lib/passkeys.js pure module (schema parse/serialize, unknown-field preservation,
//      malformed/version rejection, toSafePasskeySummary secret stripping, filterPasskeys
//      zero-secret search, non-mutating deletePasskeyById, idempotent mergePasskeyStores)
//   2. Service Worker precache check (enotesmgr-shell-v28+ includes ./js/lib/passkeys.js)
//   3. Export CLI -m on -x verbatim mirror of Config/passkeys.json
//   4. Export CLI -m rotate with Config/passkeys.json (one-shot + crash/resume) re-encrypts
//      under NEW file_password with FileType="passkeys" and records passkeys:true in rotation.json
//   5. Export CLI -m export -> -m import with Config/passkeys.json (merge preserving target
//      entries, idempotent re-import with 0 duplicates, target without passkeys.json, and
//      passkeys-only transfer folder)
//   6. Zero-byte regression guard: vaults WITHOUT Config/passkeys.json rotate & transfer cleanly
//      with zero passkeys.json / passkeys.enotesmgr-passkeys files created
//
// Usage: node tests/phase6-waveD.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const CLI_PATH = path.join(ROOT, "www", "enotesmgr-export-cli.js");
const FAKE_FETCH = path.join(ROOT, "tests", "cli", "fakefetch.cjs");

globalThis.__CRYPTO_WASM_BYTES__ = fs
    .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
    .toString("base64");

const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
await C.cryptoReady;

const P = await import(pathToFileURL(path.join(ROOT, "www/js/lib/passkeys.js")).href);

let passed = 0;
let failures = 0;
function ok(cond, msg) {
    if (cond) {
        passed++;
        console.log("  PASS " + msg);
    } else {
        failures++;
        console.log("  FAIL " + msg);
    }
}
function deepEq(a, b) {
    try {
        assert.deepStrictEqual(a, b);
        return true;
    } catch {
        return false;
    }
}
const tryDec = (cipher, pwd) => {
    try {
        return C.decryptData(cipher, pwd);
    } catch {
        return null;
    }
};

const SECRET_PKCS8_1 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSECRET_PKCS8_WAVE_D_KEY_1";
const SECRET_PKCS8_2 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSECRET_PKCS8_WAVE_D_KEY_2";
const SECRET_PKCS8_B = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSECRET_PKCS8_WAVE_D_KEY_B";

const SAMPLE_ENTRY_1 = {
    credentialId: "cred-alpha-001",
    rpId: "github.com",
    rpName: "GitHub",
    userId: "dXNlci1hbGljZS0wMQ",
    userName: "alice@example.com",
    userDisplayName: "Alice Dev",
    privateKeyPkcs8: SECRET_PKCS8_1,
    publicKeySpki: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE_PUBLIC_KEY_1",
    algorithm: -7,
    signCount: 5,
    createdAt: "2027-01-01T10:00:00Z",
    lastUsedAt: "2027-01-02T12:00:00Z",
    transports: ["internal", "hybrid"],
    futureFlag: "keep-me",
};

const SAMPLE_ENTRY_2 = {
    credentialId: "cred-beta-002",
    rpId: "bank.example.org",
    rpName: "Example Bank",
    userId: "dXNlci1ib2ItMDI",
    userName: "bob.smith@bank.example.org",
    userDisplayName: "Bob Smith",
    privateKeyPkcs8: SECRET_PKCS8_2,
    publicKeySpki: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE_PUBLIC_KEY_2",
    algorithm: -7,
    signCount: 0,
    createdAt: "2027-01-02T09:00:00Z",
    lastUsedAt: "2027-01-02T09:00:00Z",
    transports: ["internal"],
};

// ============================================================================
// 1. Pure Module Tests: www/js/lib/passkeys.js
// ============================================================================
console.log("1. www/js/lib/passkeys.js pure schema, security & immutability tests");
{
    ok(P.PASSKEYS_FILE_NAME === "passkeys.json", "PASSKEYS_FILE_NAME === 'passkeys.json'");
    ok(P.PASSKEYS_SCHEMA_VERSION === 1, "PASSKEYS_SCHEMA_VERSION === 1");

    const empty1 = P.createEmptyPasskeysStore();
    const empty2 = P.createEmptyPasskeysStore();
    ok(
        deepEq(empty1, { version: 1, passkeys: [] }) && empty1 !== empty2 && empty1.passkeys !== empty2.passkeys,
        "createEmptyPasskeysStore returns fresh canonical { version: 1, passkeys: [] }"
    );

    // Parse & serialize round-trip preserving top-level and per-entry extra fields
    const rawStore = {
        version: 1,
        passkeys: [
            SAMPLE_ENTRY_1,
            { credentialId: "", rpId: "missing-cred.example" }, // invalid: empty credentialId -> filtered
            { credentialId: "no-rpid-cred", rpId: "   " }, // invalid: blank rpId -> filtered
            null, // invalid -> filtered
            "not-an-object", // invalid -> filtered
            SAMPLE_ENTRY_2,
        ],
        syncCursor: "cursor-v1-keep",
        extraMeta: { source: "android14" },
    };
    const parsed = P.parsePasskeysJson("\uFEFF" + JSON.stringify(rawStore));
    ok(
        parsed.version === 1 &&
            parsed.passkeys.length === 2 &&
            parsed.syncCursor === "cursor-v1-keep" &&
            deepEq(parsed.extraMeta, { source: "android14" }) &&
            parsed.passkeys[0].futureFlag === "keep-me" &&
            parsed.passkeys[0].privateKeyPkcs8 === SECRET_PKCS8_1,
        "parsePasskeysJson handles BOM, filters invalid entries, and preserves top-level & per-entry extra fields"
    );

    const serialized = P.serializePasskeysJson(parsed);
    const reparsed = P.parsePasskeysJson(serialized);
    ok(deepEq(reparsed, parsed), "serializePasskeysJson -> parsePasskeysJson round-trips losslessly");

    // Malformed / unsupported version rejection
    const badInputs = [
        ["empty string", ""],
        ["whitespace", "   "],
        ["non-string", 123],
        ["malformed JSON", "{broken"],
        ["top-level array", "[]"],
        ["missing version", JSON.stringify({ passkeys: [] })],
        ["unsupported version 2", JSON.stringify({ version: 2, passkeys: [] })],
        ["string version '1'", JSON.stringify({ version: "1", passkeys: [] })],
        ["missing passkeys array", JSON.stringify({ version: 1 })],
        ["non-array passkeys", JSON.stringify({ version: 1, passkeys: {} })],
    ];
    for (const [label, input] of badInputs) {
        let threw = false;
        try {
            P.parsePasskeysJson(input);
        } catch (err) {
            threw = err instanceof Error && err.message.length > 0;
        }
        ok(threw, `parsePasskeysJson throws clear Error on ${label}`);
    }

    // toSafePasskeySummary strips privateKeyPkcs8, publicKeySpki, userId, and unknown fields
    const summary = P.toSafePasskeySummary(SAMPLE_ENTRY_1);
    const summaryJson = JSON.stringify(summary);
    ok(
        summary !== null &&
            !("privateKeyPkcs8" in summary) &&
            !("publicKeySpki" in summary) &&
            !("userId" in summary) &&
            !("futureFlag" in summary) &&
            !summaryJson.includes(SECRET_PKCS8_1) &&
            !summaryJson.includes("PUBLIC_KEY_1") &&
            summary.credentialId === "cred-alpha-001" &&
            summary.rpId === "github.com" &&
            summary.rpName === "GitHub" &&
            summary.userName === "alice@example.com" &&
            summary.userDisplayName === "Alice Dev" &&
            summary.algorithm === -7 &&
            summary.signCount === 5 &&
            summary.createdAt === "2027-01-01T10:00:00Z" &&
            summary.lastUsedAt === "2027-01-02T12:00:00Z" &&
            deepEq(summary.transports, ["internal", "hybrid"]),
        "toSafePasskeySummary retains ONLY the 10 safe UI fields and strips privateKeyPkcs8 & publicKeySpki"
    );
    summary.transports.push("usb");
    ok(SAMPLE_ENTRY_1.transports.length === 2, "toSafePasskeySummary clones transports array safely");
    ok(P.toSafePasskeySummary(null) === null, "toSafePasskeySummary returns null for non-object");

    // filterPasskeys: case-insensitive match across rpId/rpName/userName/userDisplayName ONLY
    const allEntries = [SAMPLE_ENTRY_1, SAMPLE_ENTRY_2];
    ok(P.filterPasskeys(allEntries, "").length === 2, "filterPasskeys empty query returns all entries");
    ok(
        P.filterPasskeys(allEntries, "GITHUB").length === 1 && P.filterPasskeys(allEntries, "GITHUB")[0].credentialId === "cred-alpha-001",
        "filterPasskeys matches rpId / rpName case-insensitively"
    );
    ok(
        P.filterPasskeys(allEntries, "bob smith").length === 1 && P.filterPasskeys(allEntries, "bob smith")[0].credentialId === "cred-beta-002",
        "filterPasskeys matches userDisplayName case-insensitively"
    );
    ok(
        P.filterPasskeys(allEntries, "alice@example").length === 1,
        "filterPasskeys matches userName case-insensitively"
    );
    ok(
        P.filterPasskeys(allEntries, "SECRET_PKCS8_WAVE_D").length === 0 &&
            P.filterPasskeys(allEntries, "PUBLIC_KEY_1").length === 0 &&
            P.filterPasskeys(allEntries, "cred-alpha-001").length === 0,
        "filterPasskeys NEVER matches privateKeyPkcs8, publicKeySpki, or credentialId"
    );

    // deletePasskeyById: non-mutating removal preserving extra fields and surviving secrets
    const beforeSnapshot = JSON.stringify(parsed);
    const delHit = P.deletePasskeyById(parsed, "cred-alpha-001");
    ok(
        JSON.stringify(parsed) === beforeSnapshot &&
            delHit.removed === true &&
            delHit.store.passkeys.length === 1 &&
            delHit.store.passkeys[0].credentialId === "cred-beta-002" &&
            delHit.store.passkeys[0].privateKeyPkcs8 === SECRET_PKCS8_2 &&
            delHit.store.syncCursor === "cursor-v1-keep",
        "deletePasskeyById removes target without mutating input and preserves extra fields & surviving secrets"
    );
    const delMiss = P.deletePasskeyById(parsed, "non-existent-id");
    ok(
        delMiss.removed === false && delMiss.store.passkeys.length === 2,
        "deletePasskeyById returns removed: false for missing credentialId"
    );

    // mergePasskeyStores: keeps existing on collision, appends new, non-mutating, idempotent
    const existingStore = {
        version: 1,
        passkeys: [
            { ...SAMPLE_ENTRY_1, signCount: 42, rpName: "GitHub Existing" },
        ],
        targetExtra: "keep-target",
    };
    const incomingStore = {
        version: 1,
        passkeys: [
            { ...SAMPLE_ENTRY_1, signCount: 5, rpName: "GitHub Incoming" },
            SAMPLE_ENTRY_2,
            SAMPLE_ENTRY_2, // duplicate within incoming
        ],
        incomingExtra: "from-incoming",
    };
    const existingSnap = JSON.stringify(existingStore);
    const incomingSnap = JSON.stringify(incomingStore);
    const m1 = P.mergePasskeyStores(existingStore, incomingStore);
    ok(
        JSON.stringify(existingStore) === existingSnap &&
            JSON.stringify(incomingStore) === incomingSnap &&
            m1.added === 1 &&
            m1.skipped === 2 &&
            m1.store.passkeys.length === 2 &&
            m1.store.passkeys[0].signCount === 42 &&
            m1.store.passkeys[0].rpName === "GitHub Existing" &&
            m1.store.passkeys[1].credentialId === "cred-beta-002" &&
            m1.store.targetExtra === "keep-target",
        "mergePasskeyStores keeps existing entry on collision, appends unique incoming entries, and does not mutate inputs"
    );
    const m2 = P.mergePasskeyStores(m1.store, incomingStore);
    ok(
        m2.added === 0 && m2.skipped === 3 && deepEq(m2.store, m1.store),
        "mergePasskeyStores is 100% idempotent when re-applied"
    );
}

// ============================================================================
// 2. Service Worker precache check
// ============================================================================
console.log("\n2. Service Worker cache version & precache check");
{
    const swSrc = fs.readFileSync(path.join(ROOT, "www/sw.js"), "utf8");
    const m = /CACHE_NAME\s*=\s*"enotesmgr-shell-v(\d+)"/.exec(swSrc);
    const ver = m ? Number(m[1]) : 0;
    ok(
        ver >= 28 && swSrc.includes('"./js/lib/passkeys.js"'),
        `www/sw.js is at enotesmgr-shell-v${ver} (>= v28) and precaches ./js/lib/passkeys.js`
    );
}

// ============================================================================
// Helpers for Real CLI Integration Tests (fake Drive via fakefetch.cjs)
// ============================================================================
const FOLDER = "application/vnd.google-apps.folder";
const meta = (created, modified, type, how = "app") => ({
    DateTimeCreated: created,
    DateTimeModified: modified,
    CreationMethod: how,
    FileType: type,
});

function buildVaultTree(prefix, { master, fp, notes = [], settings = null, passkeys = null }) {
    const t = [];
    let n = 0;
    const add = (name, parent, content, isFolder, ap) => {
        const id = `${prefix}${++n}`;
        t.push({
            id,
            name,
            parents: [parent],
            mimeType: isFolder ? FOLDER : "text/plain",
            content: content || "",
            ...(ap ? { appProperties: ap } : {}),
        });
        return id;
    };
    const mgr = add("eNotes Manager", "appDataFolder", "", true);
    const cfg = add("Config", mgr, "", true);
    const ent = add("Entries", mgr, "", true);
    const rec = add("Recovery", mgr, "", true);
    add(
        "config.json",
        cfg,
        C.encryptVerified(JSON.stringify({ file_password: fp }), master),
        false,
        meta("2027-01-01T00:00", "2027-01-01T00:00", "config")
    );
    if (settings) {
        add(
            "settings.json",
            cfg,
            C.encryptVerified(JSON.stringify(settings), fp),
            false,
            meta("2027-01-01T00:00", "2027-01-01T00:00", "settings")
        );
    }
    if (passkeys) {
        add(
            "passkeys.json",
            cfg,
            C.encryptVerified(P.serializePasskeysJson(passkeys), fp),
            false,
            meta("2027-01-01T00:00", "2027-01-02T12:00", "passkeys")
        );
    }
    add(
        "recovery-1",
        rec,
        C.encryptVerified(JSON.stringify({ file_password: fp }), "1234567812345678"),
        false,
        meta("2027-01-01T00:00", "2027-01-01T00:00", "recovery")
    );
    for (const [name, content] of notes) {
        add(
            name,
            ent,
            C.encryptVerified(content, fp),
            false,
            meta("2027-01-01T08:00", "2027-01-02T08:00", "richtext", "new")
        );
    }
    return { tree: t, mgr, cfg, ent, rec };
}

function runCli(args, { cwd, input = "", driveFile, extraEnv = {} }) {
    const res = spawnSync(process.execPath, ["-r", FAKE_FETCH, CLI_PATH, ...args], {
        cwd,
        input,
        encoding: "utf8",
        timeout: 2 * 60 * 1000,
        env: {
            ...process.env,
            FAKE_DRIVE: driveFile,
            ...extraEnv,
        },
    });
    return {
        status: res.status,
        out: (res.stdout || "") + (res.stderr || ""),
    };
}

// ============================================================================
// 3. CLI -m on -x: Mirrors Config/passkeys.json Verbatim
// ============================================================================
console.log("\n3. CLI -m on -x mirrors Config/passkeys.json verbatim");
{
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-waveD-mirror-"));
    try {
        const MASTER = "MirrorMaster!2027";
        const FP = "11111111-aaaa-4bbb-8ccc-111111111111";
        const pkStore = { version: 1, passkeys: [SAMPLE_ENTRY_1, SAMPLE_ENTRY_2] };
        const v = buildVaultTree("m", {
            master: MASTER,
            fp: FP,
            notes: [["welcome", "<div>Hello Wave D</div>"]],
            settings: { session_timeout_seconds: 300, app_theme: "Light" },
            passkeys: pkStore,
        });
        const driveFile = path.join(tmpDir, "drive.json");
        fs.writeFileSync(driveFile, JSON.stringify(v.tree));

        const runDir = path.join(tmpDir, "run");
        fs.mkdirSync(runDir);
        const r = runCli(["-m", "on", "-x", "-t", "GOODTOKEN"], {
            cwd: runDir,
            driveFile,
            extraEnv: { FAKE_EMAIL: "mirror@example.com" },
        });
        const mirrorDirs = fs.readdirSync(runDir).filter((d) => d.startsWith("eNotes Manager_"));
        const mirroredPkPath = mirrorDirs.length
            ? path.join(runDir, mirrorDirs[0], "Config", "passkeys.json")
            : "";
        const origDrivePk = v.tree.find((f) => f.name === "passkeys.json");
        const mirroredCipher = mirroredPkPath && fs.existsSync(mirroredPkPath)
            ? fs.readFileSync(mirroredPkPath, "utf8")
            : "";
        const decrypted = mirroredCipher ? tryDec(mirroredCipher, FP) : null;

        ok(
            r.status === 0 &&
                mirroredCipher === origDrivePk.content &&
                decrypted !== null &&
                deepEq(P.parsePasskeysJson(decrypted), pkStore) &&
                !r.out.includes(SECRET_PKCS8_1) &&
                !r.out.includes(SECRET_PKCS8_2),
            "-m on -x mirrored Config/passkeys.json byte-for-byte verbatim with zero secret output"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 4. CLI -m rotate with Config/passkeys.json (One-Shot + Crash/Resume)
// ============================================================================
console.log("\n4. CLI -m rotate with Config/passkeys.json (one-shot & crash/resume)");
{
    const EMAIL = "rotate-passkeys@example.com";
    const OLD_MASTER = "OldRotateMaster!1";
    const NEW_MASTER = "NewRotateMaster!2";
    const OLD_FP = "22222222-aaaa-4bbb-8ccc-222222222222";
    const NEW_FP = "33333333-aaaa-4bbb-8ccc-333333333333";
    const pkStore = {
        version: 1,
        passkeys: [SAMPLE_ENTRY_1, SAMPLE_ENTRY_2],
        syncTag: "waveD-rotate-check",
    };

    // 4a. One-shot rotate
    const tmpOneShot = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-waveD-rot1-"));
    try {
        const before = buildVaultTree("r", {
            master: OLD_MASTER,
            fp: OLD_FP,
            notes: [["note-a", "<div>Rotate Note A</div>"]],
            settings: { session_timeout_seconds: 600, app_theme: "Dark" },
            passkeys: pkStore,
        });
        const setup = buildVaultTree("n", {
            master: NEW_MASTER,
            fp: NEW_FP,
            notes: [],
            settings: { session_timeout_seconds: 300, app_theme: "Light" },
            passkeys: null,
        });
        const driveFile = path.join(tmpOneShot, "drive.json");
        const setupFile = path.join(tmpOneShot, "setup.json");
        const runDir = path.join(tmpOneShot, "run");
        fs.mkdirSync(runDir);
        fs.writeFileSync(driveFile, JSON.stringify(before.tree));
        fs.writeFileSync(setupFile, JSON.stringify(setup.tree));

        const r = runCli(["-m", "rotate"], {
            cwd: runDir,
            driveFile,
            input: `GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\nNEWTOKEN\n${NEW_MASTER}\n`,
            extraEnv: { FAKE_EMAIL: EMAIL, FAKE_SETUP_TREE: setupFile },
        });

        const rotDirs = fs.readdirSync(runDir).filter((d) => d.startsWith("eNotes Manager Rotation_"));
        const rotDir = rotDirs.length ? path.join(runDir, rotDirs[0]) : "";
        const rotState = rotDir ? JSON.parse(fs.readFileSync(path.join(rotDir, "rotation.json"), "utf8")) : null;
        const pkFilePath = rotDir ? path.join(rotDir, "passkeys.enotesmgr-passkeys") : "";
        const pkFileRaw = pkFilePath && fs.existsSync(pkFilePath) ? fs.readFileSync(pkFilePath, "utf8") : "";

        ok(
            r.status === 0 &&
                r.out.includes(`Rotation finished for ${EMAIL}`) &&
                rotState?.passkeys === true &&
                rotState?.phase === "done",
            `one-shot -m rotate exited 0 and recorded passkeys: true in rotation.json` +
                (r.status === 0 ? "" : `: ${r.out.slice(-400)}`)
        );
        ok(
            pkFileRaw.startsWith("eNotesMgr passkeys v1\n") &&
                !pkFileRaw.includes(SECRET_PKCS8_1) &&
                !pkFileRaw.includes("github.com") &&
                !pkFileRaw.includes("alice@example.com") &&
                !r.out.includes(SECRET_PKCS8_1) &&
                !r.out.includes(SECRET_PKCS8_2),
            "passkeys.enotesmgr-passkeys has v1 header, zero plaintext leaks, and CLI output leaks zero private keys"
        );

        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const afterPkFile = afterTree.find((f) => f.parents.includes(setup.cfg) && f.name === "passkeys.json");
        const oldDec = afterPkFile ? tryDec(afterPkFile.content, OLD_FP) : null;
        const newDec = afterPkFile ? tryDec(afterPkFile.content, NEW_FP) : null;
        ok(
            Boolean(afterPkFile) &&
                afterPkFile.appProperties?.FileType === "passkeys" &&
                afterPkFile.appProperties?.CreationMethod === "app" &&
                oldDec === null &&
                newDec !== null &&
                deepEq(P.parsePasskeysJson(newDec), pkStore),
            "rotated Config/passkeys.json has FileType='passkeys', fails old file_password, and decrypts exact passkeys JSON under NEW file_password"
        );
    } finally {
        fs.rmSync(tmpOneShot, { recursive: true, force: true });
    }

    // 4b. Crash/resume rotate
    const tmpResume = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-waveD-rot2-"));
    try {
        const before = buildVaultTree("r", {
            master: OLD_MASTER,
            fp: OLD_FP,
            notes: [["note-resume", "<div>Resume Note</div>"]],
            settings: { session_timeout_seconds: 300, app_theme: "Light" },
            passkeys: pkStore,
        });
        const setup = buildVaultTree("n", {
            master: NEW_MASTER,
            fp: NEW_FP,
            notes: [],
            settings: { session_timeout_seconds: 300, app_theme: "Light" },
            passkeys: null,
        });
        const driveFile = path.join(tmpResume, "drive.json");
        const setupFile = path.join(tmpResume, "setup.json");
        const runDir = path.join(tmpResume, "run");
        fs.mkdirSync(runDir);
        fs.writeFileSync(driveFile, JSON.stringify(before.tree));
        fs.writeFileSync(setupFile, JSON.stringify(setup.tree));

        const r1 = runCli(["-m", "rotate"], {
            cwd: runDir,
            driveFile,
            input: `GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\n`,
            extraEnv: { FAKE_EMAIL: EMAIL, FAKE_SETUP_TREE: setupFile },
        });
        ok(r1.status === 1 && r1.out.includes("The rotation is NOT finished"), "pause after wipe stops cleanly");

        const r2 = runCli(["-m", "rotate"], {
            cwd: runDir,
            driveFile,
            input: `y\n${OLD_MASTER}\nNEWTOKEN\n${NEW_MASTER}\n`,
            extraEnv: { FAKE_EMAIL: EMAIL, FAKE_SETUP_TREE: setupFile },
        });
        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const afterPkFile = afterTree.find((f) => f.parents.includes(setup.cfg) && f.name === "passkeys.json");
        const newDec = afterPkFile ? tryDec(afterPkFile.content, NEW_FP) : null;
        ok(
            r2.status === 0 &&
                afterPkFile?.appProperties?.FileType === "passkeys" &&
                newDec !== null &&
                deepEq(P.parsePasskeysJson(newDec), pkStore),
            "resumed -m rotate loads passkeys.enotesmgr-passkeys and restores Config/passkeys.json under NEW file_password"
        );
    } finally {
        fs.rmSync(tmpResume, { recursive: true, force: true });
    }
}

// ============================================================================
// 5. CLI -m export -> -m import with Config/passkeys.json (Merge + Idempotency)
// ============================================================================
console.log("\n5. CLI -m export -> -m import with passkeys merge, idempotency & passkeys-only");
{
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-waveD-xfer-"));
    try {
        const MASTER_A = "ExportMasterA!1";
        const FP_A = "44444444-aaaa-4bbb-8ccc-444444444444";
        const MASTER_B = "ImportMasterB!2";
        const FP_B = "55555555-aaaa-4bbb-8ccc-555555555555";
        const MASTER_C = "ImportMasterC!3";
        const FP_C = "66666666-aaaa-4bbb-8ccc-666666666666";

        const sourcePasskeys = {
            version: 1,
            passkeys: [SAMPLE_ENTRY_1, SAMPLE_ENTRY_2],
        };
        const targetBExistingPasskeys = {
            version: 1,
            passkeys: [
                { ...SAMPLE_ENTRY_1, signCount: 99, rpName: "GitHub Target Keep" },
                {
                    credentialId: "cred-target-only-003",
                    rpId: "work.internal.example",
                    rpName: "Work SSO",
                    userId: "dXNlci13b3JrLTAz",
                    userName: "carol@work.internal.example",
                    userDisplayName: "Carol",
                    privateKeyPkcs8: SECRET_PKCS8_B,
                    publicKeySpki: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE_PUBLIC_KEY_B",
                    algorithm: -7,
                    signCount: 12,
                    createdAt: "2026-12-01T00:00:00Z",
                    lastUsedAt: "2027-01-01T00:00:00Z",
                    transports: ["internal"],
                },
            ],
        };

        const vaultA = buildVaultTree("a", {
            master: MASTER_A,
            fp: FP_A,
            notes: [["from-a", "<div>Note From A</div>"]],
            passkeys: sourcePasskeys,
        });
        const vaultB = buildVaultTree("b", {
            master: MASTER_B,
            fp: FP_B,
            notes: [["existing-b", "<div>Note In B</div>"]],
            passkeys: targetBExistingPasskeys,
        });
        const vaultC = buildVaultTree("c", {
            master: MASTER_C,
            fp: FP_C,
            notes: [],
            passkeys: null,
        });

        const driveA = path.join(tmpDir, "driveA.json");
        const driveB = path.join(tmpDir, "driveB.json");
        const driveC = path.join(tmpDir, "driveC.json");
        fs.writeFileSync(driveA, JSON.stringify(vaultA.tree));
        fs.writeFileSync(driveB, JSON.stringify(vaultB.tree));
        fs.writeFileSync(driveC, JSON.stringify(vaultC.tree));

        const expDir = path.join(tmpDir, "exp");
        fs.mkdirSync(expDir);
        const rExp = runCli(["-m", "export"], {
            cwd: expDir,
            driveFile: driveA,
            input: `GOODTOKEN\n${MASTER_A}\n`,
            extraEnv: { FAKE_EMAIL: "acct-a@example.com" },
        });
        const tDirs = fs.readdirSync(expDir).filter((d) => d.startsWith("eNotes Manager Transfer_"));
        const tDir = tDirs.length ? path.join(expDir, tDirs[0]) : "";
        const tFiles = tDir ? fs.readdirSync(tDir).sort() : [];
        const pkTransferRaw = tDir && fs.existsSync(path.join(tDir, "passkeys.enotesmgr-passkeys"))
            ? fs.readFileSync(path.join(tDir, "passkeys.enotesmgr-passkeys"), "utf8")
            : "";

        ok(
            rExp.status === 0 &&
                tFiles.includes("note-0001.enotes") &&
                tFiles.includes("passkeys.enotesmgr-passkeys") &&
                rExp.out.includes("2 synced passkey(s)") &&
                pkTransferRaw.startsWith("eNotesMgr passkeys v1\n") &&
                !pkTransferRaw.includes(SECRET_PKCS8_1) &&
                !pkTransferRaw.includes("github.com") &&
                !rExp.out.includes(SECRET_PKCS8_1),
            "-m export writes encrypted passkeys.enotesmgr-passkeys with zero plaintext leaks and reports synced passkeys"
        );

        // Import into Account B (which ALREADY has Config/passkeys.json) -> merge without clobbering
        const rImpB1 = runCli(["-m", "import"], {
            cwd: tmpDir,
            driveFile: driveB,
            input: `${tDir}\n${MASTER_A}\nGOODTOKEN\n${MASTER_B}\ny\n`,
            extraEnv: { FAKE_EMAIL: "acct-b@example.com" },
        });
        const afterB1 = JSON.parse(fs.readFileSync(driveB, "utf8"));
        const pkFileB1 = afterB1.find((f) => f.parents.includes(vaultB.cfg) && f.name === "passkeys.json");
        const decB1 = pkFileB1 ? tryDec(pkFileB1.content, FP_B) : null;
        const parsedB1 = decB1 ? P.parsePasskeysJson(decB1) : null;
        ok(
            rImpB1.status === 0 &&
                !rImpB1.out.includes("ignoring passkeys.enotesmgr-passkeys") &&
                pkFileB1?.appProperties?.FileType === "passkeys" &&
                tryDec(pkFileB1.content, FP_A) === null &&
                parsedB1 !== null &&
                parsedB1.passkeys.length === 3 &&
                parsedB1.passkeys.find((x) => x.credentialId === "cred-alpha-001")?.signCount === 99 &&
                parsedB1.passkeys.find((x) => x.credentialId === "cred-target-only-003")?.privateKeyPkcs8 === SECRET_PKCS8_B &&
                parsedB1.passkeys.find((x) => x.credentialId === "cred-beta-002")?.privateKeyPkcs8 === SECRET_PKCS8_2,
            "-m import merges passkeys into Account B without clobbering existing entries (3 total, encrypted with FP_B)"
        );

        // Re-run -m import into Account B -> 100% idempotent (0 duplicates, Drive unchanged)
        const snapBBeforeRerun = fs.readFileSync(driveB, "utf8");
        const rImpB2 = runCli(["-m", "import"], {
            cwd: tmpDir,
            driveFile: driveB,
            input: `${tDir}\n${MASTER_A}\nGOODTOKEN\n${MASTER_B}\ny\n`,
            extraEnv: { FAKE_EMAIL: "acct-b@example.com" },
        });
        const snapBAfterRerun = fs.readFileSync(driveB, "utf8");
        ok(
            rImpB2.status === 0 &&
                snapBAfterRerun === snapBBeforeRerun &&
                rImpB2.out.includes("0 synced passkey(s) to add, 2 already there"),
            "re-running -m import is 100% idempotent (0 duplicates, Drive byte-for-byte untouched)"
        );

        // Import passkeys-only folder into Account C (which had NO Config/passkeys.json)
        const pkOnlyDir = path.join(tmpDir, "passkeys-only");
        fs.mkdirSync(pkOnlyDir);
        fs.copyFileSync(path.join(tDir, "passkeys.enotesmgr-passkeys"), path.join(pkOnlyDir, "passkeys.enotesmgr-passkeys"));
        const rImpC = runCli(["-m", "import"], {
            cwd: tmpDir,
            driveFile: driveC,
            input: `${pkOnlyDir}\n${MASTER_A}\nGOODTOKEN\n${MASTER_C}\ny\n`,
            extraEnv: { FAKE_EMAIL: "acct-c@example.com" },
        });
        const afterC = JSON.parse(fs.readFileSync(driveC, "utf8"));
        const pkFileC = afterC.find((f) => f.parents.includes(vaultC.cfg) && f.name === "passkeys.json");
        const decC = pkFileC ? tryDec(pkFileC.content, FP_C) : null;
        ok(
            rImpC.status === 0 &&
                pkFileC?.appProperties?.FileType === "passkeys" &&
                decC !== null &&
                deepEq(P.parsePasskeysJson(decC), sourcePasskeys),
            "-m import supports passkeys-only transfer folder and creates Config/passkeys.json on target Account C"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 6. Zero-Byte Regression Guard: Vaults WITHOUT Config/passkeys.json
// ============================================================================
console.log("\n6. Zero-byte regression guard: vaults WITHOUT Config/passkeys.json");
{
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-waveD-nopk-"));
    try {
        const EMAIL = "nopk@example.com";
        const MASTER = "NoPkMaster!1";
        const NEW_MASTER = "NoPkMaster!2";
        const FP1 = "77777777-aaaa-4bbb-8ccc-777777777777";
        const FP2 = "88888888-aaaa-4bbb-8ccc-888888888888";

        const v1 = buildVaultTree("x", {
            master: MASTER,
            fp: FP1,
            notes: [["plain", "<div>No passkeys vault</div>"]],
            settings: { session_timeout_seconds: 300, app_theme: "Light" },
            passkeys: null,
        });
        const setup = buildVaultTree("y", {
            master: NEW_MASTER,
            fp: FP2,
            notes: [],
            settings: { session_timeout_seconds: 300, app_theme: "Light" },
            passkeys: null,
        });

        // 6a. Rotate without passkeys.json
        const rotDrive = path.join(tmpDir, "rotDrive.json");
        const setupFile = path.join(tmpDir, "setup.json");
        const rotRun = path.join(tmpDir, "rotRun");
        fs.mkdirSync(rotRun);
        fs.writeFileSync(rotDrive, JSON.stringify(v1.tree));
        fs.writeFileSync(setupFile, JSON.stringify(setup.tree));

        const rRot = runCli(["-m", "rotate"], {
            cwd: rotRun,
            driveFile: rotDrive,
            input: `GOODTOKEN\n${MASTER}\nWIPE ${EMAIL}\nNEWTOKEN\n${NEW_MASTER}\n`,
            extraEnv: { FAKE_EMAIL: EMAIL, FAKE_SETUP_TREE: setupFile },
        });
        const rotDir = path.join(rotRun, fs.readdirSync(rotRun).find((d) => d.startsWith("eNotes Manager Rotation_")));
        const rotState = JSON.parse(fs.readFileSync(path.join(rotDir, "rotation.json"), "utf8"));
        const afterRot = JSON.parse(fs.readFileSync(rotDrive, "utf8"));
        ok(
            rRot.status === 0 &&
                !("passkeys" in rotState) &&
                !fs.existsSync(path.join(rotDir, "passkeys.enotesmgr-passkeys")) &&
                !afterRot.some((f) => f.name === "passkeys.json"),
            "-m rotate without Config/passkeys.json omits passkeys from rotation.json and creates no passkeys files"
        );

        // 6b. Export & Import without passkeys.json
        const expDrive = path.join(tmpDir, "expDrive.json");
        const impDrive = path.join(tmpDir, "impDrive.json");
        const expRun = path.join(tmpDir, "expRun");
        fs.mkdirSync(expRun);
        fs.writeFileSync(expDrive, JSON.stringify(v1.tree));
        fs.writeFileSync(impDrive, JSON.stringify(setup.tree));

        const rExp = runCli(["-m", "export"], {
            cwd: expRun,
            driveFile: expDrive,
            input: `GOODTOKEN\n${MASTER}\n`,
            extraEnv: { FAKE_EMAIL: EMAIL },
        });
        const tDir = path.join(expRun, fs.readdirSync(expRun).find((d) => d.startsWith("eNotes Manager Transfer_")));
        const rImp = runCli(["-m", "import"], {
            cwd: tmpDir,
            driveFile: impDrive,
            input: `${tDir}\n${MASTER}\nGOODTOKEN\n${NEW_MASTER}\ny\n`,
            extraEnv: { FAKE_EMAIL: "target-nopk@example.com" },
        });
        const afterImp = JSON.parse(fs.readFileSync(impDrive, "utf8"));
        ok(
            rExp.status === 0 &&
                rImp.status === 0 &&
                !fs.existsSync(path.join(tDir, "passkeys.enotesmgr-passkeys")) &&
                !afterImp.some((f) => f.name === "passkeys.json"),
            "-m export / -m import without Config/passkeys.json creates zero passkeys files on disk or Drive"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

console.log(`\nTotal: ${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
