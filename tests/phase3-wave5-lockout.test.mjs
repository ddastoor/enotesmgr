// Phase 3 Wave 5 unit tests:
// - www/js/lib/lockout.js (cooldown schedule, threshold resolution, lockout record
//   state machine, merge & Drive serialization, 160-bit Base32 Local Override Key
//   + .key file format, real WASM override verifier with zero file_password,
//   real WASM Panic/Duress password verifier & cross-purpose isolation)
// - www/js/lib/localVault.js (IndexedDB v3 -> v4 lossless upgrade with lockout_state,
//   minimal mock safety, scope isolation, lockout_state survival across forgetDevice
//   and default forgetAllDevices, explicit forgetAllDevices({ clearLockout: true }),
//   recordFailedMasterAttempt thresholds 3 / 5 / 10, acknowledgeIntrusionEvents,
//   duressCipher wrapped CRUD, overrideAuthorized persistence & preservation across
//   syncVaultFromDrive / cacheUpdatedSettings / saveTrustedConfigAndSettings / cacheUpdatedConfig)
// - CLI -m rotate (www/enotesmgr-export-cli.js): preserves Config/override.json verbatim,
//   preserves Wave 5 settings.json fields under new file_password, backs up Config/lockout.json
//   locally, and never carries stale Config/lockout.json over to the rotated Drive account
// Usage: node tests/phase3-wave5-lockout.test.mjs

import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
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

const deepEq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

if (!globalThis.__CRYPTO_WASM_BYTES__) {
    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(root, "www/js/crypto/crypto.wasm"))
        .toString("base64");
}

const C = await imp("www/js/crypto/crypto.js");
await C.cryptoReady;
const L = await imp("www/js/lib/lockout.js");
const V = await imp("www/js/lib/localVault.js");

// ============================================================================
// In-memory IndexedDB mock supporting versioned upgrades & store indexes
// ============================================================================
function createMockIndexedDB({ initialVersion = 0, prefillStores = null, suppressUpgrade = false } = {}) {
    let currentVersion = initialVersion;
    const stores = new Map();
    if (prefillStores) {
        for (const [name, def] of prefillStores.entries()) {
            stores.set(name, {
                keyPath: def.keyPath || null,
                indexes: new Map(def.indexes || []),
                data: new Map(def.data || []),
            });
        }
    }

    const fire = (req, val) =>
        queueMicrotask(() => {
            req.result = val;
            if (req.onsuccess) req.onsuccess();
        });

    const idb = {
        open(_name, version = 1) {
            const req = {};
            const db = {
                objectStoreNames: { contains: (n) => stores.has(n) },
                createObjectStore(n, opts = {}) {
                    const def = { keyPath: opts.keyPath || null, indexes: new Map(), data: new Map() };
                    stores.set(n, def);
                    return {
                        createIndex(idxName, idxKeyPath, idxOpts = {}) {
                            def.indexes.set(idxName, { keyPath: idxKeyPath, opts: idxOpts });
                        },
                    };
                },
                transaction(_names) {
                    const tx = {};
                    const storeObj = (name) => {
                        const s = stores.get(name);
                        if (!s) throw new Error(`Missing object store: ${name}`);
                        return {
                            indexNames: { contains: (idxName) => s.indexes.has(idxName) },
                            index(idxName) {
                                const idx = s.indexes.get(idxName);
                                if (!idx) throw new Error(`Missing index ${idxName} on ${name}`);
                                return {
                                    getAll(queryVal) {
                                        const matches = [];
                                        for (const val of s.data.values()) {
                                            if (val && val[idx.keyPath] === queryVal) {
                                                matches.push(structuredClone(val));
                                            }
                                        }
                                        const r = {};
                                        fire(r, matches);
                                        return r;
                                    },
                                };
                            },
                            get(k) {
                                const r = {};
                                const v = s.data.get(k);
                                fire(r, v === undefined ? undefined : structuredClone(v));
                                return r;
                            },
                            getAll() {
                                const r = {};
                                fire(
                                    r,
                                    Array.from(s.data.values()).map((v) => structuredClone(v))
                                );
                                return r;
                            },
                            put(v, k) {
                                const key = s.keyPath ? v[s.keyPath] : k;
                                s.data.set(key, structuredClone(v));
                                const r = {};
                                fire(r, key);
                                return r;
                            },
                            delete(k) {
                                s.data.delete(k);
                                const r = {};
                                fire(r, undefined);
                                return r;
                            },
                            clear() {
                                s.data.clear();
                                const r = {};
                                fire(r, undefined);
                                return r;
                            },
                            getAllKeys() {
                                const r = {};
                                fire(r, Array.from(s.data.keys()));
                                return r;
                            },
                        };
                    };
                    queueMicrotask(() => {
                        if (tx.oncomplete) tx.oncomplete();
                    });
                    return {
                        objectStore: storeObj,
                        set oncomplete(fn) {
                            tx.oncomplete = fn;
                        },
                        set onerror(fn) {
                            tx.onerror = fn;
                        },
                        set onabort(fn) {
                            tx.onabort = fn;
                        },
                    };
                },
                close() {},
            };
            queueMicrotask(() => {
                req.result = db;
                if (!suppressUpgrade && req.onupgradeneeded && version > currentVersion) {
                    const oldVersion = currentVersion;
                    currentVersion = version;
                    req.onupgradeneeded({ oldVersion, newVersion: version });
                }
                if (req.onsuccess) req.onsuccess();
            });
            return req;
        },
    };

    return { idb, stores, getVersion: () => currentVersion };
}

async function wrapWithKey(key, text) {
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);
    const ct = await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        new TextEncoder().encode(text)
    );
    return {
        wrapped: true,
        v: 1,
        iv: Buffer.from(iv).toString("base64"),
        ct: Buffer.from(new Uint8Array(ct)).toString("base64"),
    };
}

// ============================================================================
// 1. Constants, Threshold Resolution & Cooldown Schedule (lockout.js)
// ============================================================================
console.log("1. lockout.js constants, threshold resolution, cooldown schedule & formatting");
{
    ok(L.DEFAULT_MAX_FAILED_ATTEMPTS === 5, "DEFAULT_MAX_FAILED_ATTEMPTS is 5");
    ok(deepEq(L.VALID_LOCKOUT_THRESHOLDS, [3, 5, 10]), "VALID_LOCKOUT_THRESHOLDS is [3, 5, 10]");
    ok(L.MAX_INTRUSION_EVENTS === 20, "MAX_INTRUSION_EVENTS is 20");
    ok(L.LOCKOUT_FILE_NAME === "lockout.json", "LOCKOUT_FILE_NAME is lockout.json");
    ok(L.OVERRIDE_FILE_NAME === "override.json", "OVERRIDE_FILE_NAME is override.json");
    ok(
        deepEq(L.COOLDOWN_SCHEDULE_MS, [0, 0, 2000, 5000, 15000, 30000]),
        "COOLDOWN_SCHEDULE_MS matches [0, 0, 2000, 5000, 15000, 30000]"
    );

    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: 3 }) === 3, "resolveMaxFailedAttempts accepts 3");
    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: 5 }) === 5, "resolveMaxFailedAttempts accepts 5");
    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: 10 }) === 10, "resolveMaxFailedAttempts accepts 10");
    ok(L.resolveMaxFailedAttempts({ maxFailedAttempts: 3 }) === 3, "resolveMaxFailedAttempts accepts camelCase maxFailedAttempts");
    ok(L.resolveMaxFailedAttempts(null) === 5, "resolveMaxFailedAttempts defaults to 5 for null");
    ok(L.resolveMaxFailedAttempts(undefined) === 5, "resolveMaxFailedAttempts defaults to 5 for undefined");
    ok(L.resolveMaxFailedAttempts({}) === 5, "resolveMaxFailedAttempts defaults to 5 when omitted");
    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: 7 }) === 5, "resolveMaxFailedAttempts rejects unsupported integer 7");
    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: 0 }) === 5, "resolveMaxFailedAttempts rejects 0");
    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: -3 }) === 5, "resolveMaxFailedAttempts rejects negative");
    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: "3" }) === 5, "resolveMaxFailedAttempts rejects numeric string");
    ok(L.resolveMaxFailedAttempts({ max_failed_attempts: NaN }) === 5, "resolveMaxFailedAttempts rejects NaN");

    ok(L.computeCooldownMs(0) === 0, "computeCooldownMs(0) -> 0");
    ok(L.computeCooldownMs(-5) === 0, "computeCooldownMs(-5) -> 0");
    ok(L.computeCooldownMs(NaN) === 0, "computeCooldownMs(NaN) -> 0");
    ok(L.computeCooldownMs(1) === 0, "computeCooldownMs(1) -> 0");
    ok(L.computeCooldownMs(2) === 0, "computeCooldownMs(2) -> 0");
    ok(L.computeCooldownMs(3) === 2000, "computeCooldownMs(3) -> 2000");
    ok(L.computeCooldownMs(4) === 5000, "computeCooldownMs(4) -> 5000");
    ok(L.computeCooldownMs(5) === 15000, "computeCooldownMs(5) -> 15000");
    ok(L.computeCooldownMs(6) === 30000, "computeCooldownMs(6) -> 30000");
    ok(L.computeCooldownMs(10) === 30000, "computeCooldownMs(10) caps at 30000");

    const now = 1_700_000_000_000;
    ok(L.getRemainingCooldownMs(null, now) === 0, "getRemainingCooldownMs(null) -> 0");
    ok(L.getRemainingCooldownMs({ cooldownUntil: now + 4500 }, now) === 4500, "getRemainingCooldownMs returns exact remaining ms");
    ok(L.getRemainingCooldownMs({ cooldownUntil: now - 100 }, now) === 0, "getRemainingCooldownMs clamps past timestamps to 0");

    ok(L.formatCooldown(0) === "0s", "formatCooldown(0) -> 0s");
    ok(L.formatCooldown(-500) === "0s", "formatCooldown(-500) -> 0s");
    ok(L.formatCooldown(2000) === "2s", "formatCooldown(2000) -> 2s");
    ok(L.formatCooldown(1500) === "2s", "formatCooldown(1500) rounds up to 2s");
    ok(L.formatCooldown(15000) === "15s", "formatCooldown(15000) -> 15s");
    ok(L.formatCooldown(30000) === "30s", "formatCooldown(30000) -> 30s");
    ok(L.formatCooldown(60000) === "1m 00s", "formatCooldown(60000) -> 1m 00s");
    ok(L.formatCooldown(65000) === "1m 05s", "formatCooldown(65000) -> 1m 05s");
    ok(L.formatCooldown(125000) === "2m 05s", "formatCooldown(125000) -> 2m 05s");
}

// ============================================================================
// 2. Lockout Record State Machine, Merge & Drive Serialization
// ============================================================================
console.log("2. applyFailedAttempt, mergeLockoutRecords & Drive lockout.json serialization");
{
    const empty = L.createEmptyLockoutRecord();
    ok(
        deepEq(empty, {
            schemaVersion: 1,
            failedAttempts: 0,
            locked: false,
            lockedAt: null,
            cooldownUntil: 0,
            failedEvents: [],
            updatedAt: 0,
        }),
        "createEmptyLockoutRecord returns exact schema"
    );

    const t0 = Date.parse("2026-12-27T10:00:00.000Z");
    let rec = empty;
    const expectedCooldowns = [0, 0, 2000, 5000, 15000, 30000];
    let lockedAtOn5 = null;
    for (let i = 1; i <= 6; i++) {
        const ts = t0 + i * 1000;
        const prevSnapshot = JSON.stringify(rec);
        const res = L.applyFailedAttempt(rec, {
            source: i % 2 === 0 ? "offline" : "online",
            threshold: 5,
            nowMs: ts,
            deviceHint: i === 2 ? "Linux Chrome" : "",
        });
        ok(JSON.stringify(rec) === prevSnapshot, `applyFailedAttempt #${i} does not mutate input record`);
        ok(
            res.cooldownMs === expectedCooldowns[i - 1] &&
                res.record.failedAttempts === i &&
                res.thresholdReached === (i >= 5) &&
                res.record.locked === (i >= 5) &&
                res.record.updatedAt === ts,
            `applyFailedAttempt #${i}: cooldown=${res.cooldownMs}, locked=${res.record.locked}, thresholdReached=${res.thresholdReached}`
        );
        if (i === 5) lockedAtOn5 = res.record.lockedAt;
        if (i === 6) {
            ok(
                res.record.lockedAt === lockedAtOn5 && typeof lockedAtOn5 === "string",
                "subsequent failures preserve earliest lockedAt timestamp"
            );
        }
        rec = res.record;
    }
    ok(
        rec.failedEvents.length === 6 &&
            rec.failedEvents[0].source === "online" &&
            !("deviceHint" in rec.failedEvents[0]) &&
            rec.failedEvents[1].deviceHint === "Linux Chrome",
        "failedEvents records ISO timestamps, source, and optional deviceHint cleanly"
    );

    // 20-event cap in applyFailedAttempt
    let cappedRec = L.createEmptyLockoutRecord();
    for (let i = 1; i <= 25; i++) {
        cappedRec = L.applyFailedAttempt(cappedRec, {
            source: "online",
            threshold: 10,
            nowMs: t0 + i * 1000,
        }).record;
    }
    ok(
        cappedRec.failedAttempts === 25 &&
            cappedRec.failedEvents.length === L.MAX_INTRUSION_EVENTS &&
            cappedRec.failedEvents[0].at === new Date(t0 + 6000).toISOString() &&
            cappedRec.failedEvents[19].at === new Date(t0 + 25000).toISOString(),
        "applyFailedAttempt caps failedEvents to most recent 20 events"
    );

    // mergeLockoutRecords: max attempts, OR locked, earliest lockedAt, max cooldown, deduped sorted capped events
    const sharedEvent = { at: "2026-12-27T11:00:05.000Z", source: "online", deviceHint: "Phone" };
    const localRec = {
        schemaVersion: 1,
        failedAttempts: 3,
        locked: false,
        lockedAt: null,
        cooldownUntil: t0 + 50_000,
        failedEvents: [
            { at: "2026-12-27T11:00:10.000Z", source: "offline" },
            sharedEvent,
        ],
        updatedAt: t0 + 10_000,
    };
    const driveRec = {
        schemaVersion: 1,
        failedAttempts: 5,
        locked: true,
        lockedAt: "2026-12-27T11:00:02.000Z",
        cooldownUntil: t0 + 20_000,
        failedEvents: [
            sharedEvent,
            { at: "2026-12-27T11:00:01.000Z", source: "online" },
        ],
        updatedAt: t0 + 25_000,
    };
    const merged = L.mergeLockoutRecords(localRec, driveRec);
    ok(
        merged.failedAttempts === 5 &&
            merged.locked === true &&
            merged.lockedAt === "2026-12-27T11:00:02.000Z" &&
            merged.cooldownUntil === t0 + 50_000 &&
            merged.updatedAt === t0 + 25_000 &&
            merged.failedEvents.length === 3 &&
            merged.failedEvents[0].at === "2026-12-27T11:00:01.000Z" &&
            merged.failedEvents[1].at === "2026-12-27T11:00:05.000Z" &&
            merged.failedEvents[2].at === "2026-12-27T11:00:10.000Z",
        "mergeLockoutRecords takes max attempts/cooldown, OR locked, earliest lockedAt, and deduped sorted events"
    );

    // Earliest lockedAt when both sides are locked
    const mergedBothLocked = L.mergeLockoutRecords(
        { ...localRec, locked: true, lockedAt: "2026-12-27T11:05:00.000Z" },
        { ...driveRec, locked: true, lockedAt: "2026-12-27T11:02:00.000Z" }
    );
    ok(
        mergedBothLocked.lockedAt === "2026-12-27T11:02:00.000Z",
        "mergeLockoutRecords selects earliest lockedAt when both records are locked"
    );

    // Merge capping at 20 events
    const manyA = Array.from({ length: 15 }, (_, idx) => ({
        at: new Date(t0 + (idx + 1) * 1000).toISOString(),
        source: "online",
    }));
    const manyB = Array.from({ length: 15 }, (_, idx) => ({
        at: new Date(t0 + (idx + 11) * 1000).toISOString(),
        source: "offline",
    }));
    const mergedMany = L.mergeLockoutRecords(
        { ...empty, failedEvents: manyA },
        { ...empty, failedEvents: manyB }
    );
    ok(
        mergedMany.failedEvents.length === L.MAX_INTRUSION_EVENTS &&
            mergedMany.failedEvents[19].at === new Date(t0 + 25000).toISOString(),
        "mergeLockoutRecords caps merged events to 20 most recent events"
    );

    // Drive serialization & parsing
    const serialized = L.serializeDriveLockout(merged);
    const rawObj = JSON.parse(serialized);
    ok(
        rawObj.schema === "enotesmgr-lockout-v1" &&
            rawObj.failedAttempts === 5 &&
            rawObj.locked === true &&
            rawObj.lockedAt === "2026-12-27T11:00:02.000Z" &&
            rawObj.cooldownUntil === t0 + 50_000 &&
            rawObj.failedEvents.length === 3 &&
            rawObj.updatedAt === t0 + 25_000,
        "serializeDriveLockout produces clean enotesmgr-lockout-v1 JSON schema"
    );
    const parsed = L.parseDriveLockout(serialized);
    ok(deepEq(parsed, merged), "parseDriveLockout round-trips serialized Drive lockout JSON cleanly");
    const parsedBom = L.parseDriveLockout("\uFEFF" + serialized);
    ok(deepEq(parsedBom, merged), "parseDriveLockout tolerates UTF-8 BOM");
    ok(L.parseDriveLockout("") === null, "parseDriveLockout rejects empty string");
    ok(L.parseDriveLockout("not-json{") === null, "parseDriveLockout rejects malformed JSON");
    ok(L.parseDriveLockout(JSON.stringify({ schema: "wrong-v1", failedAttempts: 1, locked: false })) === null, "parseDriveLockout rejects wrong schema");
    ok(L.parseDriveLockout(JSON.stringify({ schema: "enotesmgr-lockout-v1", failedAttempts: -1, locked: false })) === null, "parseDriveLockout rejects negative failedAttempts");
    ok(L.parseDriveLockout(JSON.stringify({ schema: "enotesmgr-lockout-v1", failedAttempts: 1, locked: "yes" })) === null, "parseDriveLockout rejects non-boolean locked");
    ok(L.parseDriveLockout(JSON.stringify({ schema: "enotesmgr-lockout-v1", failedAttempts: 1, locked: false, failedEvents: "bad" })) === null, "parseDriveLockout rejects non-array failedEvents");
}

// ============================================================================
// 3. Local Override Key (160-bit Base32, .key file, Real WASM Verifier)
// ============================================================================
console.log("3. Local Override Key generation, .key file round-trip & real WASM verifier");
{
    const key1 = L.generateOverrideKey();
    const key2 = L.generateOverrideKey();
    const keyPattern = /^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}$/;
    ok(keyPattern.test(key1) && key1.length === 39, "generateOverrideKey produces 8x4 hyphenated 160-bit Base32 key");
    ok(key1 !== key2, "generateOverrideKey produces distinct CSPRNG keys");

    const norm1 = L.normalizeOverrideKey(key1);
    ok(
        /^[A-Z2-7]{32}$/.test(norm1) &&
            L.normalizeOverrideKey(key1.toLowerCase().replace(/-/g, " ")) === norm1 &&
            L.normalizeOverrideKey(norm1.toLowerCase()) === norm1,
        "normalizeOverrideKey strips spaces/hyphens and uppercases to 32-char Base32"
    );

    let invalidThrew = false;
    try {
        L.normalizeOverrideKey("0189-INVALID-KEY");
    } catch (_) {
        invalidThrew = true;
    }
    ok(invalidThrew, "normalizeOverrideKey throws on invalid Base32/length");

    const keyFileContent = L.buildOverrideKeyFileContent(key1);
    ok(
        keyFileContent.includes("# eNotesMgr Lockout Override Key") &&
            keyFileContent.includes(`KEY=${key1}`) &&
            !keyFileContent.includes("file_password") &&
            keyFileContent.split(/\s+/).every((tok) => !tok.startsWith("eNote") || tok.startsWith("eNotesMgr")),
        "buildOverrideKeyFileContent formats clean header + KEY line with zero file_password or bare product name"
    );
    ok(
        L.parseOverrideKeyFileContent(keyFileContent) === key1,
        "parseOverrideKeyFileContent round-trips buildOverrideKeyFileContent verbatim"
    );
    ok(
        L.parseOverrideKeyFileContent(`\uFEFF# comment\r\nkey = ${key1.toLowerCase()}\r\n`) === key1,
        "parseOverrideKeyFileContent handles BOM, CRLF, and case-insensitive KEY= directive"
    );
    ok(
        L.parseOverrideKeyFileContent(`# raw key only\n${norm1}\n`) === key1,
        "parseOverrideKeyFileContent accepts comment + single raw key line"
    );
    ok(L.parseOverrideKeyFileContent("# no key here\nKEY=not-valid\n") === null, "parseOverrideKeyFileContent returns null on invalid file");

    // Real WASM createOverrideVerifier + verifyOverrideKey (using lazy-loaded crypto.js!)
    const verifierCipher = await L.createOverrideVerifier(key1);
    ok(
        typeof verifierCipher === "string" &&
            verifierCipher.length > 40 &&
            !verifierCipher.includes("enotesmgr-lockout-override") &&
            !verifierCipher.includes(norm1),
        "createOverrideVerifier produces real WASM ciphertext hiding verifier payload and key"
    );

    // Inspect decrypted verifier JSON directly to prove ZERO file_password inside
    const decryptedVerifierText = C.decryptData(verifierCipher, norm1);
    const decryptedVerifierObj = JSON.parse(decryptedVerifierText);
    ok(
        decryptedVerifierObj.v === 1 &&
            decryptedVerifierObj.purpose === "enotesmgr-lockout-override" &&
            typeof decryptedVerifierObj.createdAt === "string" &&
            !("file_password" in decryptedVerifierObj) &&
            !decryptedVerifierText.includes("file_password"),
        "decrypted override verifier has purpose=enotesmgr-lockout-override and ZERO file_password"
    );

    ok(await L.verifyOverrideKey(verifierCipher, key1), "verifyOverrideKey accepts exact hyphenated key");
    ok(await L.verifyOverrideKey(verifierCipher, key1.toLowerCase().replace(/-/g, " ")), "verifyOverrideKey accepts lowercase spaced key");
    ok(await L.verifyOverrideKey(verifierCipher, norm1), "verifyOverrideKey accepts unhyphenated 32-char Base32 key");
    ok(await L.verifyOverrideKey(verifierCipher, keyFileContent), "verifyOverrideKey accepts full .key file text via fallback");
    ok(!(await L.verifyOverrideKey(verifierCipher, key2)), "verifyOverrideKey rejects wrong valid-format override key");
    ok(!(await L.verifyOverrideKey(verifierCipher, "not-a-valid-key")), "verifyOverrideKey rejects malformed candidate cleanly");
    ok(!(await L.verifyOverrideKey("corrupted-ciphertext", key1)), "verifyOverrideKey rejects corrupted ciphertext cleanly");
}

// ============================================================================
// 4. Panic / Duress Password Verifier (Real WASM & Cross-Purpose Safety)
// ============================================================================
console.log("4. Panic/Duress password verifier with real WASM & cross-purpose isolation");
{
    const masterPw = "RealMasterPassword!99";
    const duressPw = "PanicDuressCode#42";
    const duressCipher = await L.createDuressVerifier(duressPw);
    ok(
        typeof duressCipher === "string" &&
            duressCipher.length > 40 &&
            !duressCipher.includes(duressPw) &&
            !duressCipher.includes("enotesmgr-duress-wipe"),
        "createDuressVerifier produces real WASM ciphertext hiding duress password and payload"
    );

    const decryptedDuressText = C.decryptData(duressCipher, duressPw);
    const decryptedDuressObj = JSON.parse(decryptedDuressText);
    ok(
        decryptedDuressObj.v === 1 &&
            decryptedDuressObj.purpose === "enotesmgr-duress-wipe" &&
            typeof decryptedDuressObj.createdAt === "string" &&
            !("file_password" in decryptedDuressObj),
        "decrypted duress verifier has purpose=enotesmgr-duress-wipe and zero file_password"
    );

    ok(await L.verifyDuressPassword(duressCipher, duressPw), "verifyDuressPassword matches exact duress password");
    ok(!(await L.verifyDuressPassword(duressCipher, masterPw)), "verifyDuressPassword rejects Master Password");
    ok(!(await L.verifyDuressPassword(duressCipher, duressPw + " ")), "verifyDuressPassword is exact (rejects extra whitespace)");
    ok(!(await L.verifyDuressPassword(duressCipher, "")), "verifyDuressPassword rejects empty candidate");
    ok(!(await L.verifyDuressPassword("invalid-cipher", duressPw)), "verifyDuressPassword returns false on invalid ciphertext");

    let emptyDuressThrew = false;
    try {
        await L.createDuressVerifier("");
    } catch (_) {
        emptyDuressThrew = true;
    }
    ok(emptyDuressThrew, "createDuressVerifier throws on empty password");

    // Cross-purpose isolation: same secret cannot spoof the other verifier type
    const sharedSecretKey = L.generateOverrideKey();
    const sharedSecretNorm = L.normalizeOverrideKey(sharedSecretKey);
    const overrideFromShared = await L.createOverrideVerifier(sharedSecretKey);
    const duressFromShared = await L.createDuressVerifier(sharedSecretNorm);
    ok(
        !(await L.verifyDuressPassword(overrideFromShared, sharedSecretNorm)) &&
            !(await L.verifyOverrideKey(duressFromShared, sharedSecretKey)),
        "override verifier and duress verifier are strictly domain-separated by purpose"
    );
}

// ============================================================================
// 5. IndexedDB v3 -> v4 Lossless Upgrade & Minimal Mock Safety (localVault.js)
// ============================================================================
console.log("5. localVault.js IDB v3 -> v4 lossless upgrade & minimal mock safety");
{
    ok(V.DB_VERSION === 4, "DB_VERSION bumped to 4");
    ok(V.DEFAULT_MAX_FAILED_ATTEMPTS === 5, "localVault exports DEFAULT_MAX_FAILED_ATTEMPTS = 5");
    ok(V.MAX_FAILED_MASTER_ATTEMPTS === 5, "localVault exports MAX_FAILED_MASTER_ATTEMPTS = 5");
    ok(V.GLOBAL_LOCKOUT_SCOPE === "global_online", 'localVault exports GLOBAL_LOCKOUT_SCOPE = "global_online"');

    const fp = "v3-upgrade-fp-secret";
    const cfgCipher = C.encryptVerified(JSON.stringify({ file_password: fp }), "MasterPw!3");
    const setCipher = C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 14, max_failed_attempts: 3 }), fp);
    const noteCipher = C.encryptVerified("<p>Survived v3 to v4</p>", fp);
    const manCipher = C.encryptVerified(
        JSON.stringify({
            schemaVersion: 1,
            syncedAt: 1_700_000_000_000,
            totpEnabled: false,
            entries: [
                {
                    id: "n-v3",
                    name: "V3 Note",
                    appProperties: { FileType: "note" },
                    modifiedTime: "2026-06-01T00:00:00Z",
                    size: noteCipher.length,
                    md5Checksum: "md5-v3",
                    cached: true,
                    skipReason: null,
                    localKey: "lk-v3-1",
                },
            ],
        }),
        fp
    );
    const outboxOpCipher = C.encryptVerified(
        JSON.stringify({ type: "create", targetId: "off-1", name: "Offline Draft", contentHtml: "<p>Draft</p>", updatedAt: 1_700_000_000_000 }),
        fp
    );

    const wrapKey = await globalThis.crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
    const wrappedCfg = await wrapWithKey(wrapKey, cfgCipher);
    const wrappedSet = await wrapWithKey(wrapKey, setCipher);
    const wrappedMan = await wrapWithKey(wrapKey, manCipher);
    const wrappedWebAuthn = await wrapWithKey(wrapKey, JSON.stringify({ credentialIdB64: "djM=", mode: "unlock" }));
    const wrappedOutbox = await wrapWithKey(wrapKey, outboxOpCipher);

    const prefillV3 = new Map([
        [
            "device_meta",
            {
                keyPath: null,
                data: new Map([
                    [
                        "primary",
                        {
                            schemaVersion: 1,
                            accountEmail: "alice@example.com",
                            username: "alice",
                            fullName: "Alice",
                            lastSyncAt: 1_700_000_000_000,
                            ttlDays: 14,
                            maxFileMb: 25,
                            deviceEpoch: 2,
                            failedMasterAttempts: 0,
                            failedTotpAttempts: 0,
                            totpEnabledHint: false,
                            offlineOutboxEnabled: true,
                            configCipher: wrappedCfg,
                            settingsCipher: wrappedSet,
                            updatedAt: 1_700_000_000_000,
                        },
                    ],
                ]),
            },
        ],
        ["vault_manifest", { keyPath: null, data: new Map([["primary", { cipher: wrappedMan }]]) }],
        [
            "vault_entries",
            {
                keyPath: "localKey",
                data: new Map([["lk-v3-1", { localKey: "lk-v3-1", cipher: noteCipher, accountKey: "primary" }]]),
            },
        ],
        ["device_key", { keyPath: null, data: new Map([["primary", wrapKey]]) }],
        ["vault_prefs", { keyPath: null, data: new Map([["prefs", { activeAccountKey: "primary" }]]) }],
        [
            "webauthn_keys",
            {
                keyPath: null,
                data: new Map([["primary", { schemaVersion: 1, accountKey: "primary", updatedAt: 1, cipher: wrappedWebAuthn }]]),
            },
        ],
        [
            "offline_outbox",
            {
                keyPath: "opId",
                indexes: new Map([["by_account", { keyPath: "accountKey", opts: { unique: false } }]]),
                data: new Map([["op-v3", { opId: "op-v3", accountKey: "primary", seq: 1, createdAt: 1, cipher: wrappedOutbox }]]),
            },
        ],
    ]);

    const mockV3 = createMockIndexedDB({ initialVersion: 3, prefillStores: prefillV3 });
    globalThis.indexedDB = mockV3.idb;
    try {
        const meta = await V.getTrustedDeviceMeta("primary");
        const manifest = await V.readDecryptedManifest(fp, "primary");
        const entryCipher = await V.readCachedEntryCipher("lk-v3-1", "primary");
        const webAuthn = await V.loadWebAuthnKeyRecord("primary");
        const outboxOps = await V.listOfflineOutboxOps(fp, "primary");
        const lockout = await V.getLockoutState("primary");

        ok(mockV3.getVersion() === 4, "IDB version upgraded cleanly from 3 to 4");
        ok(mockV3.stores.has("lockout_state"), "v3 -> v4 upgrade creates lockout_state object store");
        ok(
            meta?.accountEmail === "alice@example.com" &&
                meta?.configCipher === cfgCipher &&
                meta?.settingsCipher === setCipher &&
                meta?.maxFailedAttempts === 5 &&
                meta?.duressCipher === null &&
                meta?.overrideAuthorized === false,
            "v3 device_meta preserved losslessly with safe defaults for Wave 5 fields"
        );
        ok(
            manifest?.entries.length === 1 &&
                manifest.entries[0].name === "V3 Note" &&
                entryCipher === noteCipher &&
                webAuthn?.credentialIdB64 === "djM=" &&
                outboxOps.length === 1 &&
                outboxOps[0].op.name === "Offline Draft",
            "v3 vault_manifest, vault_entries, device_key, webauthn_keys, and offline_outbox preserved 100% losslessly"
        );
        ok(lockout.failedAttempts === 0 && lockout.locked === false, "fresh lockout_state returns empty lockout record");
    } finally {
        delete globalThis.indexedDB;
    }

    // Minimal v2 mock WITHOUT lockout_state / vault_prefs (suppressUpgrade: true)
    const minimalMock = createMockIndexedDB({
        initialVersion: 2,
        prefillStores: new Map([
            ["device_meta", { keyPath: null, data: new Map() }],
            ["vault_manifest", { keyPath: null, data: new Map() }],
            ["vault_entries", { keyPath: "localKey", data: new Map() }],
            ["device_key", { keyPath: null, data: new Map() }],
        ]),
        suppressUpgrade: true,
    });
    globalThis.indexedDB = minimalMock.idb;
    try {
        const ls = await V.getLockoutState("primary");
        const saved = await V.saveLockoutState({ failedAttempts: 2 }, "primary");
        const cleared = await V.clearLockoutState("primary");
        const recFail = await V.recordLockoutFailure(V.GLOBAL_LOCKOUT_SCOPE, { nowMs: 1000 });
        const ack = await V.acknowledgeIntrusionEvents("primary");
        const duressLoaded = await V.loadDuressCipher("primary");
        const duressDeleted = await V.deleteDuressCipher("primary");
        const authRes = await V.isOverrideAuthorized("primary");
        await V.setOverrideAuthorized(true, "primary");
        await V.forgetDevice("primary");
        await V.forgetAllDevices({ clearLockout: true });
        ok(
            ls.failedAttempts === 0 &&
                saved.failedAttempts === 2 &&
                cleared === false &&
                recFail.record.failedAttempts === 1 &&
                ack.failedEvents.length === 0 &&
                duressLoaded === null &&
                duressDeleted === true &&
                authRes === false,
            "all Wave 5 lockout/duress/override APIs degrade gracefully without crashing on minimal Node IDB mocks"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 6. lockout_state CRUD, forgetDevice Survival & Thresholds 3 / 5 / 10
// ============================================================================
console.log("6. lockout_state CRUD, forgetDevice survival & thresholds 3, 5 (default), and 10");
{
    const mock = createMockIndexedDB();
    globalThis.indexedDB = mock.idb;
    try {
        const fp = "wave5-vault-fp";
        const cfgCipher = C.encryptVerified(JSON.stringify({ file_password: fp }), "Master!5");
        const noteCipher = C.encryptVerified("<p>Secret</p>", fp);
        const tBase = Date.parse("2026-12-27T12:00:00.000Z");

        // Scope isolation between GLOBAL_LOCKOUT_SCOPE and account scopes
        const g1 = await V.recordLockoutFailure(V.GLOBAL_LOCKOUT_SCOPE, {
            source: "online",
            threshold: 5,
            nowMs: tBase,
            deviceHint: "Desktop",
        });
        const g2 = await V.recordLockoutFailure(V.GLOBAL_LOCKOUT_SCOPE, {
            source: "online",
            threshold: 5,
            nowMs: tBase + 1000,
        });
        const g3 = await V.recordLockoutFailure(V.GLOBAL_LOCKOUT_SCOPE, {
            source: "online",
            threshold: 5,
            nowMs: tBase + 2000,
        });
        const primaryBefore = await V.getLockoutState("primary");
        ok(
            g1.scopeKey === "global_online" &&
                g3.record.failedAttempts === 3 &&
                g3.cooldownMs === 2000 &&
                g3.record.failedEvents.length === 3 &&
                primaryBefore.failedAttempts === 0,
            "recordLockoutFailure tracks GLOBAL_LOCKOUT_SCOPE independently from account scopes"
        );

        // acknowledgeIntrusionEvents clears failedEvents while keeping attempts & cooldown
        const acked = await V.acknowledgeIntrusionEvents(V.GLOBAL_LOCKOUT_SCOPE);
        const afterAck = await V.getLockoutState(V.GLOBAL_LOCKOUT_SCOPE);
        ok(
            acked.failedEvents.length === 0 &&
                afterAck.failedEvents.length === 0 &&
                afterAck.failedAttempts === 3 &&
                afterAck.cooldownUntil === tBase + 4000,
            "acknowledgeIntrusionEvents clears failedEvents while preserving failedAttempts and cooldownUntil"
        );

        // saveLockoutState & clearLockoutState round-trip
        await V.saveLockoutState({ ...afterAck, locked: true, lockedAt: new Date(tBase + 2000).toISOString() }, V.GLOBAL_LOCKOUT_SCOPE);
        ok((await V.getLockoutState(V.GLOBAL_LOCKOUT_SCOPE)).locked === true, "saveLockoutState persists lockout record");
        await V.clearLockoutState(V.GLOBAL_LOCKOUT_SCOPE);
        ok(
            (await V.getLockoutState(V.GLOBAL_LOCKOUT_SCOPE)).failedAttempts === 0 &&
                !mock.stores.get("lockout_state").data.has(V.GLOBAL_LOCKOUT_SCOPE),
            "clearLockoutState removes lockout_state record"
        );

        // Sync account with default threshold (5) + WebAuthn + outbox + duress + overrideAuthorized
        const duressCipher = await L.createDuressVerifier("DuressSecret#1");
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), fp),
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "alice@example.com",
            username: "alice",
            fullName: "Alice",
            entriesList: [{ id: "n1", name: "Note 1", modifiedTime: "2026-12-27T00:00:00Z", size: noteCipher.length }],
            downloadFn: async () => noteCipher,
        });
        await V.saveWebAuthnKeyRecord({ credentialIdB64: "Y2lk", mode: "unlock" }, "primary");
        await V.enqueueOfflineOutboxOp({ type: "create", targetId: "tmp-1", name: "Pending", contentHtml: "<p>P</p>" }, fp, "primary");
        await V.saveDuressCipher(duressCipher, "primary");
        await V.setOverrideAuthorized(true, "primary");

        // Record 2 failures then verify resetFailedAttempts resets counter but preserves failedEvents
        await V.recordFailedMasterAttempt("primary", { nowMs: tBase + 10_000 });
        await V.recordFailedMasterAttempt("primary", { nowMs: tBase + 11_000 });
        await V.resetFailedAttempts("primary");
        const stateAfterReset = await V.getLockoutState("primary");
        ok(
            (await V.getTrustedDeviceMeta("primary")).failedMasterAttempts === 0 &&
                stateAfterReset.failedAttempts === 0 &&
                stateAfterReset.locked === false &&
                stateAfterReset.failedEvents.length === 2,
            "resetFailedAttempts resets counters while preserving failedEvents for intrusion banner"
        );
        await V.acknowledgeIntrusionEvents("primary");

        // Test default threshold = 5 auto-wipe AND lockout_state survival
        const expectedCooldowns5 = [0, 0, 2000, 5000, 15000];
        let wipeResult5 = null;
        for (let i = 1; i <= 5; i++) {
            const res = await V.recordFailedMasterAttempt("primary", { nowMs: tBase + 20_000 + i * 1000 });
            ok(
                res.attempts === i &&
                    res.threshold === 5 &&
                    res.cooldownMs === expectedCooldowns5[i - 1] &&
                    res.wiped === (i === 5) &&
                    res.lockoutRecord.locked === (i === 5),
                `default threshold 5: attempt ${i}/5 (wiped=${res.wiped}, cooldown=${res.cooldownMs}ms)`
            );
            if (i === 5) wipeResult5 = res;
        }
        const survivingLockout5 = await V.getLockoutState("primary");
        ok(
            (await V.getTrustedDeviceMeta("primary")) === null &&
                mock.stores.get("vault_manifest").data.size === 0 &&
                mock.stores.get("vault_entries").data.size === 0 &&
                mock.stores.get("device_key").data.size === 0 &&
                mock.stores.get("webauthn_keys").data.size === 0 &&
                mock.stores.get("offline_outbox").data.size === 0 &&
                (await V.loadDuressCipher("primary")) === null,
            "threshold 5 auto-wipe shreds meta, manifest, entries, device_key, webauthn_keys, offline_outbox, and duressCipher"
        );
        ok(
            survivingLockout5.locked === true &&
                survivingLockout5.failedAttempts === 5 &&
                survivingLockout5.lockedAt !== null &&
                survivingLockout5.cooldownUntil === wipeResult5.lockoutRecord.cooldownUntil &&
                survivingLockout5.failedEvents.length === 5 &&
                (await V.isOverrideAuthorized("primary")) === true,
            "lockout_state AND overrideAuthorized survive threshold-5 wipe / forgetDevice!"
        );

        // Test threshold = 3 via settingsJson.max_failed_attempts = 3
        await V.clearLockoutState("primary");
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: C.encryptVerified(JSON.stringify({ max_failed_attempts: 3 }), fp),
            settingsJson: { max_failed_attempts: 3 },
            accountEmail: "alice@example.com",
            username: "alice",
            fullName: "Alice",
            entriesList: [],
            downloadFn: async () => noteCipher,
        });
        ok((await V.getTrustedDeviceMeta("primary")).maxFailedAttempts === 3, "syncVaultFromDrive mirrors max_failed_attempts=3");
        let wipedAt3 = false;
        for (let i = 1; i <= 3; i++) {
            const res = await V.recordFailedMasterAttempt("primary", { nowMs: tBase + 50_000 + i * 1000 });
            if (i < 3) ok(!res.wiped && res.threshold === 3, `threshold 3: attempt ${i}/3 not wiped`);
            else wipedAt3 = res.wiped && res.threshold === 3 && res.cooldownMs === 2000;
        }
        const survivingLockout3 = await V.getLockoutState("primary");
        ok(
            wipedAt3 &&
                (await V.getTrustedDeviceMeta("primary")) === null &&
                survivingLockout3.locked === true &&
                survivingLockout3.failedAttempts === 3,
            "threshold 3 wipes on 3rd attempt and preserves lockout_state"
        );

        // Test threshold = 10 via settingsJson.max_failed_attempts = 10
        await V.clearLockoutState("primary");
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: C.encryptVerified(JSON.stringify({ max_failed_attempts: 10 }), fp),
            settingsJson: { max_failed_attempts: 10 },
            accountEmail: "alice@example.com",
            username: "alice",
            fullName: "Alice",
            entriesList: [],
            downloadFn: async () => noteCipher,
        });
        ok((await V.getTrustedDeviceMeta("primary")).maxFailedAttempts === 10, "syncVaultFromDrive mirrors max_failed_attempts=10");
        let wipedAt10 = false;
        let prematureWipe = false;
        for (let i = 1; i <= 10; i++) {
            const res = await V.recordFailedMasterAttempt("primary", { nowMs: tBase + 100_000 + i * 1000 });
            if (i < 10 && res.wiped) prematureWipe = true;
            if (i === 10) wipedAt10 = res.wiped && res.threshold === 10 && res.cooldownMs === 30000;
        }
        const survivingLockout10 = await V.getLockoutState("primary");
        ok(
            !prematureWipe &&
                wipedAt10 &&
                (await V.getTrustedDeviceMeta("primary")) === null &&
                survivingLockout10.locked === true &&
                survivingLockout10.failedAttempts === 10 &&
                survivingLockout10.failedEvents.length === 10,
            "threshold 10 wipes on 10th attempt (30s cooldown) and preserves lockout_state"
        );

        // Explicit forgetDevice preserves lockout_state, default forgetAllDevices preserves lockout_state,
        // and forgetAllDevices({ clearLockout: true }) clears lockout_state
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: null,
            settingsJson: {},
            accountEmail: "alice@example.com",
            username: "alice",
            fullName: "Alice",
            entriesList: [{ id: "n2", name: "Note 2", modifiedTime: "2026-12-27T00:00:00Z", size: noteCipher.length }],
            downloadFn: async () => noteCipher,
        });
        await V.saveLockoutState(
            { failedAttempts: 4, locked: false, lockedAt: null, cooldownUntil: tBase + 200_000, failedEvents: [{ at: new Date(tBase).toISOString(), source: "offline" }], updatedAt: tBase },
            "primary"
        );
        await V.forgetDevice("primary");
        ok(
            (await V.getTrustedDeviceMeta("primary")) === null &&
                (await V.getLockoutState("primary")).failedAttempts === 4 &&
                (await V.getLockoutState("primary")).failedEvents.length === 1,
            "explicit forgetDevice(accountKey) preserves lockout_state[accountKey]"
        );

        await V.forgetAllDevices();
        ok(
            (await V.getLockoutState("primary")).failedAttempts === 4 &&
                mock.stores.get("lockout_state").data.size === 1,
            "forgetAllDevices() preserves lockout_state by default (clearLockout = false)"
        );

        await V.forgetAllDevices({ clearLockout: true });
        ok(
            mock.stores.get("lockout_state").data.size === 0 &&
                (await V.getLockoutState("primary")).failedAttempts === 0,
            "forgetAllDevices({ clearLockout: true }) wipes lockout_state for explicit Wipe All App Data"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 7. Duress Cipher & Override Authorization Preservation Across Operations
// ============================================================================
console.log("7. duressCipher (AES-GCM wrapped) & overrideAuthorized preservation across vault ops");
{
    const mock = createMockIndexedDB();
    globalThis.indexedDB = mock.idb;
    try {
        const fp = "duress-preserve-fp";
        const cfgCipher = C.encryptVerified(JSON.stringify({ file_password: fp }), "Master!7");
        const setCipher1 = C.encryptVerified(JSON.stringify({ max_failed_attempts: 3 }), fp);
        const setCipher2 = C.encryptVerified(JSON.stringify({ max_failed_attempts: 10 }), fp);
        const duressCipher = await L.createDuressVerifier("SilentPanic!99");

        // Pre-sync save/load/delete works even before device_meta exists
        ok((await V.loadDuressCipher("primary")) === null, "loadDuressCipher returns null initially");
        ok((await V.isOverrideAuthorized("primary")) === false, "isOverrideAuthorized returns false initially");
        await V.saveDuressCipher(duressCipher, "primary");
        await V.setOverrideAuthorized(true, "primary");
        ok((await V.loadDuressCipher("primary")) === duressCipher, "saveDuressCipher/loadDuressCipher works pre-sync");
        ok((await V.isOverrideAuthorized("primary")) === true, "setOverrideAuthorized/isOverrideAuthorized works pre-sync");

        // syncVaultFromDrive migrates pre-sync duressCipher & overrideAuthorized onto device_meta
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: setCipher1,
            settingsJson: { max_failed_attempts: 3 },
            accountEmail: "alice@example.com",
            username: "alice",
            fullName: "Alice",
            entriesList: [],
            downloadFn: async () => "",
        });
        const rawMetaStored = mock.stores.get("device_meta").data.get("primary");
        ok(
            rawMetaStored?.duressCipher?.wrapped === true &&
                rawMetaStored.duressCipher !== duressCipher,
            "duressCipher is wrapped at rest with non-extractable AES-GCM device_key"
        );
        const metaAfterSync1 = await V.getTrustedDeviceMeta("primary");
        ok(
            metaAfterSync1.maxFailedAttempts === 3 &&
                metaAfterSync1.duressCipher === duressCipher &&
                metaAfterSync1.overrideAuthorized === true &&
                (await L.verifyDuressPassword(await V.loadDuressCipher("primary"), "SilentPanic!99")),
            "syncVaultFromDrive migrates and preserves duressCipher, overrideAuthorized, and maxFailedAttempts"
        );

        // Subsequent syncVaultFromDrive preserves duressCipher & overrideAuthorized
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: setCipher1,
            settingsJson: { max_failed_attempts: 3 },
            accountEmail: "alice@example.com",
            username: "alice",
            fullName: "Alice",
            entriesList: [],
            downloadFn: async () => "",
        });
        const metaAfterSync2 = await V.getTrustedDeviceMeta("primary");
        ok(
            metaAfterSync2.duressCipher === duressCipher &&
                metaAfterSync2.overrideAuthorized === true &&
                metaAfterSync2.maxFailedAttempts === 3,
            "repeated syncVaultFromDrive preserves duressCipher & overrideAuthorized"
        );

        // cacheUpdatedSettings updates maxFailedAttempts and preserves duressCipher & overrideAuthorized
        await V.cacheUpdatedSettings({
            accountKey: "primary",
            filePassword: fp,
            settingsCipher: setCipher2,
            settingsJson: { max_failed_attempts: 10 },
        });
        const metaAfterSettings = await V.getTrustedDeviceMeta("primary");
        ok(
            metaAfterSettings.maxFailedAttempts === 10 &&
                metaAfterSettings.duressCipher === duressCipher &&
                metaAfterSettings.overrideAuthorized === true,
            "cacheUpdatedSettings updates maxFailedAttempts to 10 and preserves duressCipher & overrideAuthorized"
        );

        // saveTrustedConfigAndSettings preserves duressCipher & overrideAuthorized and updates maxFailedAttempts
        await V.saveTrustedConfigAndSettings({
            accountKey: "primary",
            accountEmail: "alice@example.com",
            username: "alice",
            fullName: "Alice",
            configCipher: cfgCipher,
            settingsCipher: setCipher1,
            settingsJson: { max_failed_attempts: 3 },
        });
        const metaAfterSave = await V.getTrustedDeviceMeta("primary");
        ok(
            metaAfterSave.maxFailedAttempts === 3 &&
                metaAfterSave.duressCipher === duressCipher &&
                metaAfterSave.overrideAuthorized === true,
            "saveTrustedConfigAndSettings mirrors maxFailedAttempts and preserves duressCipher & overrideAuthorized"
        );

        // cacheUpdatedConfig preserves duressCipher & overrideAuthorized
        await V.cacheUpdatedConfig({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfgCipher,
            settingsCipher: setCipher2,
            settingsJson: { max_failed_attempts: 5 },
        });
        const metaAfterCfg = await V.getTrustedDeviceMeta("primary");
        ok(
            metaAfterCfg.maxFailedAttempts === 5 &&
                metaAfterCfg.duressCipher === duressCipher &&
                metaAfterCfg.overrideAuthorized === true,
            "cacheUpdatedConfig mirrors maxFailedAttempts and preserves duressCipher & overrideAuthorized"
        );

        // deleteDuressCipher & setOverrideAuthorized(false)
        await V.deleteDuressCipher("primary");
        await V.setOverrideAuthorized(false, "primary");
        ok(
            (await V.loadDuressCipher("primary")) === null &&
                (await V.getTrustedDeviceMeta("primary")).duressCipher === null &&
                (await V.isOverrideAuthorized("primary")) === false &&
                (await V.getTrustedDeviceMeta("primary")).overrideAuthorized === false,
            "deleteDuressCipher and setOverrideAuthorized(false) clear stored state cleanly"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 8. CLI -m rotate: preserves Config/override.json verbatim & drops stale Config/lockout.json
// ============================================================================
console.log("\n=== 8. CLI -m rotate: Config/override.json & Config/lockout.json ===");
{
    const tryDec = (cipher, pwd) => {
        try {
            return C.decryptData(cipher, pwd);
        } catch {
            return null;
        }
    };

    const FOLDER = "application/vnd.google-apps.folder";
    const EMAIL = "lockout-rotate@example.com";
    const OLD_MASTER = "OldMaster123";
    const NEW_MASTER = "NewMaster456";
    const OLD_FP = "33333333-aaaa-4ccc-8ddd-333333333333";
    const NEW_FP = "44444444-bbbb-4ccc-8ddd-444444444444";

    const overrideKey = L.generateOverrideKey();
    const overrideCipher = await L.createOverrideVerifier(overrideKey);
    const staleLockoutJson = L.serializeDriveLockout({
        schemaVersion: 1,
        failedAttempts: 5,
        locked: true,
        lockedAt: "2026-12-27T12:00:00.000Z",
        cooldownUntil: Date.now() + 30_000,
        failedEvents: [
            { at: "2026-12-27T11:58:00.000Z", source: "online" },
            { at: "2026-12-27T11:59:00.000Z", source: "online" },
        ],
        updatedAt: Date.now(),
    });
    const origSettings = {
        session_timeout_seconds: 600,
        app_theme: "Dark",
        max_failed_attempts: 3,
        require_override_on_new_device: true,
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
        {
            id: "a5",
            name: "config.json",
            parents: ["a2"],
            mimeType: "text/plain",
            content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER),
            appProperties: meta("config"),
        },
        {
            id: "a6",
            name: "settings.json",
            parents: ["a2"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify(origSettings), OLD_FP),
            appProperties: meta("settings"),
        },
        {
            id: "a7",
            name: "recovery-a1",
            parents: ["a4"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"),
            appProperties: meta("recovery"),
        },
        {
            id: "a8",
            name: "lockout-note",
            parents: ["a3"],
            mimeType: "text/plain",
            content: C.encryptData("<div>Protected by Wave 5 Lockout</div>", OLD_FP),
            appProperties: meta("richtext"),
        },
        {
            id: "a9",
            name: "override.json",
            parents: ["a2"],
            mimeType: "text/plain",
            content: overrideCipher,
            appProperties: meta("override"),
        },
        {
            id: "a10",
            name: "lockout.json",
            parents: ["a2"],
            mimeType: "text/plain",
            content: staleLockoutJson,
            appProperties: meta("lockout"),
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
            appProperties: meta("config"),
        },
        {
            id: "n6",
            name: "settings.json",
            parents: ["n2"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP),
            appProperties: meta("settings"),
        },
        {
            id: "n7",
            name: "recovery-n1",
            parents: ["n4"],
            mimeType: "text/plain",
            content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"),
            appProperties: meta("recovery"),
        },
    ];

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-lockout-rotate-"));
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
            [overrideKey, OLD_FP, NEW_FP, OLD_MASTER, NEW_MASTER].every((s) => !out.includes(s)),
            "-m rotate output did not leak Override Key or passwords"
        );

        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const rotatedOverride = afterTree.find((f) => f.parents.includes("n2") && f.name === "override.json");
        const rotatedLockout = afterTree.find((f) => f.parents.includes("n2") && f.name === "lockout.json");
        ok(
            Boolean(rotatedOverride) && rotatedOverride.content === overrideCipher,
            "rotated Drive Config/ contains override.json byte-for-byte verbatim"
        );
        ok(
            rotatedOverride ? await L.verifyOverrideKey(rotatedOverride.content, overrideKey) : false,
            "preserved Config/override.json verifies cleanly with original Local Override Key after rotation"
        );
        ok(
            rotatedLockout === undefined,
            "stale Config/lockout.json is NOT carried over to the rotated Drive Config/ folder"
        );

        const rotatedSettingsFile = afterTree.find((f) => f.id === "n6" && f.name === "settings.json");
        const decSettingsRaw = rotatedSettingsFile ? tryDec(rotatedSettingsFile.content, NEW_FP) : null;
        const rotatedSettings = decSettingsRaw ? JSON.parse(decSettingsRaw) : null;
        ok(
            rotatedSettingsFile &&
                tryDec(rotatedSettingsFile.content, OLD_FP) === null &&
                rotatedSettings !== null &&
                rotatedSettings.max_failed_attempts === 3 &&
                rotatedSettings.require_override_on_new_device === true &&
                rotatedSettings.device_epoch === 1 &&
                deepEq(rotatedSettings, { ...origSettings, device_epoch: 1 }),
            "rotated settings.json re-encrypted under new file_password, preserved max_failed_attempts & require_override_on_new_device, and bumped device_epoch +1"
        );

        const rotatedNote = afterTree.find((f) => f.parents.includes("n3") && f.name === "lockout-note");
        ok(
            Boolean(rotatedNote) &&
                tryDec(rotatedNote.content, OLD_FP) === null &&
                tryDec(rotatedNote.content, NEW_FP) === "<div>Protected by Wave 5 Lockout</div>",
            "vault note re-encrypted cleanly under new file_password alongside override.json"
        );

        // Verify local backup folder retained both Config/override.json and Config/lockout.json
        const rotateDirs = fs.readdirSync(runDir).filter((d) => fs.statSync(path.join(runDir, d)).isDirectory());
        const backupCfgDir = rotateDirs.length ? path.join(runDir, rotateDirs[0], "backup", "Config") : "";
        const backupFiles = backupCfgDir && fs.existsSync(backupCfgDir) ? fs.readdirSync(backupCfgDir) : [];
        ok(
            backupFiles.includes("override.json") && backupFiles.includes("lockout.json"),
            `local rotation backup retained both Config/override.json and Config/lockout.json (${backupFiles.join(", ")})`
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 9. CLI -m rotate (one-shot): Drive-ID metadata remapping & device_epoch +1
// ============================================================================
console.log("\n=== 9. CLI -m rotate (one-shot): Drive-ID metadata remapping & device_epoch +1 ===");
{
    const SN = await imp("www/js/lib/sensitiveNote.js");
    const tryDec = (cipher, pwd) => {
        try {
            return C.decryptData(cipher, pwd);
        } catch {
            return null;
        }
    };

    const FOLDER = "application/vnd.google-apps.folder";
    const EMAIL = "remap-oneshot@example.com";
    const OLD_MASTER = "OldMaster123";
    const NEW_MASTER = "NewMaster456";
    const OLD_FP = "55555555-aaaa-4ccc-8ddd-555555555555";
    const NEW_FP = "66666666-bbbb-4ccc-8ddd-666666666666";
    const SENS_PW = "SensNotePass99";

    const overrideKey = L.generateOverrideKey();
    const overrideCipher = await L.createOverrideVerifier(overrideKey);
    const staleLockoutJson = L.serializeDriveLockout({
        schemaVersion: 1,
        failedAttempts: 3,
        locked: true,
        lockedAt: "2026-12-27T12:00:00.000Z",
        cooldownUntil: Date.now() + 60_000,
        failedEvents: [{ at: "2026-12-27T11:59:00.000Z", source: "online" }],
        updatedAt: Date.now(),
    });

    const meta = (created, modified, type, sensitive = false) => ({
        DateTimeCreated: created,
        DateTimeModified: modified,
        CreationMethod: type === "richtext" ? "new" : "app",
        FileType: type,
        ...(sensitive ? { Sensitive: "yes" } : {}),
    });

    const passportBody = "<div>Passport details</div>";
    const dup1Body = "<div>First duplicate body</div>";
    const dup2Body = "<div>Second duplicate body</div>";
    const secretInner = "<div>Sensitive PIN 4242</div>";
    const secretEnvelope = SN.wrapSensitive(C.encryptVerified(secretInner, SENS_PW));
    const trash1Body = "<div>Trashed draft one</div>";
    const trash2Body = "<div>Trashed draft two</div>";
    const trashSensInner = "<div>Trashed secret 7777</div>";
    const trashSensEnvelope = SN.wrapSensitive(C.encryptVerified(trashSensInner, SENS_PW));

    const origTotp = {
        enabled: true,
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        digits: 6,
        period: 30,
    };

    const origSettings = {
        session_timeout_seconds: 900,
        app_theme: "Dark",
        note_font_size: "Large",
        sidebar_collapsed: true,
        strip_gallery_exif: true,
        trash_days: 90,
        shoulder_surfing_default: true,
        offline_ttl_days: 14,
        offline_max_file_mb: 25,
        offline_edit_outbox: true,
        max_failed_attempts: 3,
        require_override_on_new_device: true,
        device_epoch: 4,
        totp: origTotp,
        pinned_ids: ["a11", "a10", "stale-deleted-pin", "a11"],
        note_tags: {
            a10: ["travel", "id"],
            a11: ["dup-one"],
            a12: ["dup-two"],
            "stale-tag-id": ["orphan"],
        },
        note_expiries: {
            a10: [{ date: "2028-05-01", label: "Passport renewal" }],
            a12: [{ date: "2027-09-15", label: "Second dup renewal" }],
            a13: [{ date: "2027-12-31", label: "Secret expiry" }],
            "stale-exp-id": [{ date: "2029-01-01", label: "Orphan" }],
        },
        trashed_notes: {
            t1: { name: "old-draft", deletedAt: "2026-12-10T08:00:00.000Z", meta: { folder: "work" }, sensitive: false },
            t2: { name: "old-draft", deletedAt: "2026-12-15T09:30:00.000Z", meta: { folder: "personal" }, sensitive: false },
            t3: { name: "old-secret", deletedAt: "2026-12-20T12:45:00.000Z", sensitive: true },
            "stale-trash-id": { name: "ghost", deletedAt: "2026-11-01T00:00:00.000Z", sensitive: false },
        },
    };

    const beforeTree = [
        { id: "a1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "a2", name: "Config", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a3", name: "Entries", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a4", name: "Recovery", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a5", name: "Trash", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a6", name: "config.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER), appProperties: meta("2025-01-01T00:00", "2025-01-01T00:00", "config") },
        { id: "a7", name: "settings.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify(origSettings), OLD_FP), appProperties: meta("2025-01-01T00:00", "2026-12-20T12:45", "settings") },
        { id: "a8", name: "override.json", parents: ["a2"], mimeType: "text/plain", content: overrideCipher, appProperties: meta("2025-01-01T00:00", "2025-01-02T00:00", "override") },
        { id: "a9", name: "lockout.json", parents: ["a2"], mimeType: "text/plain", content: staleLockoutJson, appProperties: meta("2026-12-27T12:00", "2026-12-27T12:00", "lockout") },
        { id: "r1", name: "recovery-a1", parents: ["a4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"), appProperties: meta("2025-01-01T00:00", "2025-01-01T00:00", "recovery") },
        { id: "a10", name: "passport", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(passportBody, OLD_FP), appProperties: meta("2025-02-01T10:00", "2026-01-01T10:00", "richtext") },
        { id: "a11", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup1Body, OLD_FP), appProperties: meta("2025-02-02T10:00", "2026-01-02T10:00", "richtext") },
        { id: "a12", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup2Body, OLD_FP), appProperties: meta("2025-02-03T10:00", "2026-01-03T10:00", "richtext") },
        { id: "a13", name: "secret-pin", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(secretEnvelope, OLD_FP), appProperties: meta("2025-02-04T10:00", "2026-01-04T10:00", "richtext", true) },
        { id: "t1", name: "old-draft", parents: ["a5"], mimeType: "text/plain", content: C.encryptData(trash1Body, OLD_FP), appProperties: meta("2025-03-01T10:00", "2026-12-10T08:00", "richtext") },
        { id: "t2", name: "old-draft", parents: ["a5"], mimeType: "text/plain", content: C.encryptData(trash2Body, OLD_FP), appProperties: meta("2025-03-02T10:00", "2026-12-15T09:30", "richtext") },
        { id: "t3", name: "old-secret", parents: ["a5"], mimeType: "text/plain", content: C.encryptData(trashSensEnvelope, OLD_FP), appProperties: meta("2025-03-03T10:00", "2026-12-20T12:45", "richtext", true) },
    ];

    const setupTree = [
        { id: "n1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "n2", name: "Config", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n3", name: "Entries", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n4", name: "Recovery", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n5", name: "config.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: NEW_FP }), NEW_MASTER), appProperties: meta("2026-12-28T05:00", "2026-12-28T05:00", "config") },
        { id: "n6", name: "settings.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP), appProperties: meta("2026-12-28T05:00", "2026-12-28T05:00", "settings") },
        { id: "n7", name: "recovery-n1", parents: ["n4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"), appProperties: meta("2026-12-28T05:00", "2026-12-28T05:00", "recovery") },
    ];

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-remap-oneshot-"));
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
            `one-shot -m rotate with full ID-keyed metadata exited 0` + (res.status === 0 ? "" : `: ${out.slice(-500)}`)
        );
        ok(
            [origTotp.secret, overrideKey, OLD_FP, NEW_FP, OLD_MASTER, NEW_MASTER].every((s) => !out.includes(s)),
            "one-shot -m rotate output leaked zero secrets"
        );

        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const newEntries = afterTree.filter((f) => f.parents && f.parents.includes("n3"));
        const newTrashFolder = afterTree.find((f) => f.name === "Trash" && f.mimeType === FOLDER && f.parents && f.parents.includes("n1"));
        const newTrashed = newTrashFolder ? afterTree.filter((f) => f.parents && f.parents.includes(newTrashFolder.id)) : [];

        const findByPlain = (list, plain) => list.find((f) => tryDec(f.content, NEW_FP) === plain);
        const newPassport = findByPlain(newEntries, passportBody);
        const newDup1 = findByPlain(newEntries, dup1Body);
        const newDup2 = findByPlain(newEntries, dup2Body);
        const newSecret = findByPlain(newEntries, secretEnvelope);
        const newT1 = findByPlain(newTrashed, trash1Body);
        const newT2 = findByPlain(newTrashed, trash2Body);
        const newT3 = findByPlain(newTrashed, trashSensEnvelope);

        ok(
            Boolean(newPassport && newDup1 && newDup2 && newSecret && newT1 && newT2 && newT3),
            "all 4 active notes (including duplicate-named notes) and 3 trashed notes restored under NEW file_password"
        );

        const oldIds = new Set(["a10", "a11", "a12", "a13", "t1", "t2", "t3", "stale-deleted-pin", "stale-tag-id", "stale-exp-id", "stale-trash-id"]);
        const newIds = [newPassport?.id, newDup1?.id, newDup2?.id, newSecret?.id, newT1?.id, newT2?.id, newT3?.id];
        ok(
            newIds.every((id) => Boolean(id) && !oldIds.has(id)) && new Set(newIds).size === 7,
            "all restored Drive IDs are fresh, unique, and disjoint from pre-rotation Drive IDs"
        );

        const rotatedSettingsFile = afterTree.find((f) => f.id === "n6" && f.name === "settings.json");
        const rotatedSettings = rotatedSettingsFile ? JSON.parse(tryDec(rotatedSettingsFile.content, NEW_FP) || "null") : null;
        ok(rotatedSettings !== null, "rotated settings.json decrypts cleanly under NEW file_password");

        // Verify pinned_ids remapped in exact order, deduplicated, stale dropped, duplicate name disambiguated
        ok(
            deepEq(rotatedSettings?.pinned_ids, [newDup1.id, newPassport.id]),
            `pinned_ids remapped 1-to-1 preserving order, deduplicated, and dropped stale IDs (${JSON.stringify(rotatedSettings?.pinned_ids)})`
        );

        // Verify note_tags remapped with zero stale old IDs
        ok(
            deepEq(rotatedSettings?.note_tags, {
                [newPassport.id]: ["travel", "id"],
                [newDup1.id]: ["dup-one"],
                [newDup2.id]: ["dup-two"],
            }),
            "note_tags remapped every active note (including duplicate names) to new Drive IDs with zero stale keys"
        );

        // Verify note_expiries remapped with zero stale old IDs
        ok(
            deepEq(rotatedSettings?.note_expiries, {
                [newPassport.id]: [{ date: "2028-05-01", label: "Passport renewal" }],
                [newDup2.id]: [{ date: "2027-09-15", label: "Second dup renewal" }],
                [newSecret.id]: [{ date: "2027-12-31", label: "Secret expiry" }],
            }),
            "note_expiries remapped every active/sensitive/duplicate note to new Drive IDs with zero stale keys"
        );

        // Verify trashed_notes remapped via trashIdMap preserving deletedAt, name, meta, sensitive verbatim
        ok(
            deepEq(rotatedSettings?.trashed_notes, {
                [newT1.id]: { name: "old-draft", deletedAt: "2026-12-10T08:00:00.000Z", meta: { folder: "work" }, sensitive: false },
                [newT2.id]: { name: "old-draft", deletedAt: "2026-12-15T09:30:00.000Z", meta: { folder: "personal" }, sensitive: false },
                [newT3.id]: { name: "old-secret", deletedAt: "2026-12-20T12:45:00.000Z", sensitive: true },
            }),
            "trashed_notes remapped via trashIdMap preserving exact deletedAt, name, meta, sensitive verbatim (even across duplicate trashed names) with zero stale keys"
        );

        // Verify zero stale old IDs appear anywhere in remapped fields
        const allRemappedKeys = [
            ...(rotatedSettings?.pinned_ids || []),
            ...Object.keys(rotatedSettings?.note_tags || {}),
            ...Object.keys(rotatedSettings?.note_expiries || {}),
            ...Object.keys(rotatedSettings?.trashed_notes || {}),
        ];
        ok(
            allRemappedKeys.every((id) => !oldIds.has(id)),
            "zero stale pre-rotation Drive IDs remain in pinned_ids, note_tags, note_expiries, or trashed_notes"
        );

        // Verify device_epoch incremented by exactly +1 (4 -> 5) and persisted in rotation.json
        const rotDirs = fs.readdirSync(runDir).filter((d) => d.startsWith("eNotes Manager Rotation_"));
        const rotState = rotDirs.length ? JSON.parse(fs.readFileSync(path.join(runDir, rotDirs[0], "rotation.json"), "utf8")) : null;
        ok(
            rotatedSettings?.device_epoch === 5 && rotState?.targetDeviceEpoch === 5,
            `device_epoch bumped by exactly +1 (4 -> ${rotatedSettings?.device_epoch}) and persisted targetDeviceEpoch=${rotState?.targetDeviceEpoch} in rotation.json`
        );

        // Verify all other settings fields and override.json / lockout.json preserved cleanly
        ok(
            deepEq(rotatedSettings?.totp, origTotp) &&
                rotatedSettings?.app_theme === "Dark" &&
                rotatedSettings?.session_timeout_seconds === 900 &&
                rotatedSettings?.note_font_size === "Large" &&
                rotatedSettings?.sidebar_collapsed === true &&
                rotatedSettings?.strip_gallery_exif === true &&
                rotatedSettings?.trash_days === 90 &&
                rotatedSettings?.shoulder_surfing_default === true &&
                rotatedSettings?.offline_ttl_days === 14 &&
                rotatedSettings?.offline_max_file_mb === 25 &&
                rotatedSettings?.offline_edit_outbox === true &&
                rotatedSettings?.max_failed_attempts === 3 &&
                rotatedSettings?.require_override_on_new_device === true,
            "all non-ID settings fields (totp, theme, timeout, font size, sidebar, EXIF, trash_days, shoulder surfing, offline settings, lockout settings) preserved verbatim"
        );

        const rotatedOverride = afterTree.find((f) => f.parents.includes("n2") && f.name === "override.json");
        const rotatedLockout = afterTree.find((f) => f.parents.includes("n2") && f.name === "lockout.json");
        ok(
            Boolean(rotatedOverride) &&
                rotatedOverride.content === overrideCipher &&
                (await L.verifyOverrideKey(rotatedOverride.content, overrideKey)) &&
                rotatedLockout === undefined,
            "override.json preserved verbatim and verifies with Override Key while stale lockout.json was dropped"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// ============================================================================
// 10. CLI -m rotate (paused & multi-resume): idempotent device_epoch (+1, never +2)
//     & lossless Drive-ID metadata remapping across crash/resume
// ============================================================================
console.log("\n=== 10. CLI -m rotate (paused & multi-resume): idempotent device_epoch & ID remapping ===");
{
    const tryDec = (cipher, pwd) => {
        try {
            return C.decryptData(cipher, pwd);
        } catch {
            return null;
        }
    };

    const FOLDER = "application/vnd.google-apps.folder";
    const EMAIL = "remap-resume@example.com";
    const OLD_MASTER = "OldMaster123";
    const NEW_MASTER = "NewMaster456";
    const OLD_FP = "77777777-aaaa-4ccc-8ddd-777777777777";
    const NEW_FP = "88888888-bbbb-4ccc-8ddd-888888888888";

    const overrideKey = L.generateOverrideKey();
    const overrideCipher = await L.createOverrideVerifier(overrideKey);
    const meta = (created, modified, type) => ({
        DateTimeCreated: created,
        DateTimeModified: modified,
        CreationMethod: type === "richtext" ? "new" : "app",
        FileType: type,
    });

    const passportBody = "<div>Resumed passport body</div>";
    const dup1Body = "<div>Resumed dup alpha</div>";
    const dup2Body = "<div>Resumed dup beta</div>";
    const trashBody1 = "<div>Resumed trashed alpha</div>";
    const trashBody2 = "<div>Resumed trashed beta</div>";

    const origTotp = {
        enabled: true,
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        digits: 6,
        period: 30,
    };

    const origSettings = {
        session_timeout_seconds: 1200,
        app_theme: "Dark",
        trash_days: 60,
        device_epoch: 7,
        max_failed_attempts: 10,
        require_override_on_new_device: true,
        totp: origTotp,
        pinned_ids: ["a10", "a12", "stale-id"],
        note_tags: {
            a10: ["critical"],
            a11: ["alpha-tag"],
            a12: ["beta-tag"],
        },
        note_expiries: {
            a10: [{ date: "2028-01-01", label: "ID Card" }],
            a11: [{ date: "2027-07-07", label: "Alpha expiry" }],
        },
        trashed_notes: {
            t1: { name: "trash-note", deletedAt: "2026-12-01T01:02:03.000Z", meta: { origin: "desktop" }, sensitive: false },
            t2: { name: "trash-note", deletedAt: "2026-12-05T04:05:06.000Z", meta: { origin: "mobile" }, sensitive: false },
        },
    };

    const beforeTree = [
        { id: "a1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "a2", name: "Config", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a3", name: "Entries", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a4", name: "Recovery", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a5", name: "Trash", parents: ["a1"], mimeType: FOLDER, content: "" },
        { id: "a6", name: "config.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: OLD_FP }), OLD_MASTER), appProperties: meta("2025-01-01T00:00", "2025-01-01T00:00", "config") },
        { id: "a7", name: "settings.json", parents: ["a2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify(origSettings), OLD_FP), appProperties: meta("2025-01-01T00:00", "2026-12-05T04:05", "settings") },
        { id: "a8", name: "override.json", parents: ["a2"], mimeType: "text/plain", content: overrideCipher, appProperties: meta("2025-01-01T00:00", "2025-01-02T00:00", "override") },
        { id: "r1", name: "recovery-a1", parents: ["a4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: OLD_FP }), "1234567812345671"), appProperties: meta("2025-01-01T00:00", "2025-01-01T00:00", "recovery") },
        { id: "a10", name: "passport", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(passportBody, OLD_FP), appProperties: meta("2025-02-01T10:00", "2026-01-01T10:00", "richtext") },
        { id: "a11", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup1Body, OLD_FP), appProperties: meta("2025-02-02T10:00", "2026-01-02T10:00", "richtext") },
        { id: "a12", name: "dup", parents: ["a3"], mimeType: "text/plain", content: C.encryptData(dup2Body, OLD_FP), appProperties: meta("2025-02-03T10:00", "2026-01-03T10:00", "richtext") },
        { id: "t1", name: "trash-note", parents: ["a5"], mimeType: "text/plain", content: C.encryptData(trashBody1, OLD_FP), appProperties: meta("2025-03-01T10:00", "2026-12-01T01:02", "richtext") },
        { id: "t2", name: "trash-note", parents: ["a5"], mimeType: "text/plain", content: C.encryptData(trashBody2, OLD_FP), appProperties: meta("2025-03-02T10:00", "2026-12-05T04:05", "richtext") },
    ];

    const setupTree = [
        { id: "n1", name: "eNotes Manager", parents: ["appDataFolder"], mimeType: FOLDER, content: "" },
        { id: "n2", name: "Config", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n3", name: "Entries", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n4", name: "Recovery", parents: ["n1"], mimeType: FOLDER, content: "" },
        { id: "n5", name: "config.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptVerified(JSON.stringify({ file_password: NEW_FP }), NEW_MASTER), appProperties: meta("2026-12-28T05:00", "2026-12-28T05:00", "config") },
        { id: "n6", name: "settings.json", parents: ["n2"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), NEW_FP), appProperties: meta("2026-12-28T05:00", "2026-12-28T05:00", "settings") },
        { id: "n7", name: "recovery-n1", parents: ["n4"], mimeType: "text/plain", content: C.encryptData(JSON.stringify({ file_password: NEW_FP }), "8765432187654321"), appProperties: meta("2026-12-28T05:00", "2026-12-28T05:00", "recovery") },
    ];

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-remap-resume-"));
    try {
        const driveFile = path.join(tmpDir, "drive.json");
        const setupFile = path.join(tmpDir, "setup.json");
        const runDir = path.join(tmpDir, "run");
        fs.mkdirSync(runDir);
        fs.writeFileSync(driveFile, JSON.stringify(beforeTree));
        fs.writeFileSync(setupFile, JSON.stringify(setupTree));

        const cliPath = path.join(root, "www", "enotesmgr-export-cli.js");
        const fakeFetch = path.join(root, "tests", "cli", "fakefetch.cjs");
        const runCli = (input, extraEnv = {}) => {
            const res = spawnSync(process.execPath, ["-r", fakeFetch, cliPath, "-m", "rotate"], {
                cwd: runDir,
                input,
                encoding: "utf8",
                timeout: 2 * 60 * 1000,
                env: {
                    ...process.env,
                    FAKE_DRIVE: driveFile,
                    FAKE_EMAIL: EMAIL,
                    FAKE_SETUP_TREE: setupFile,
                    ...extraEnv,
                },
            });
            return { status: res.status, out: (res.stdout || "") + (res.stderr || "") };
        };

        // Run 1: Wipe Drive then pause (no new export token yet)
        const r1 = runCli(`GOODTOKEN\n${OLD_MASTER}\nWIPE ${EMAIL}\n`);
        const rotDirs = fs.readdirSync(runDir).filter((d) => d.startsWith("eNotes Manager Rotation_"));
        const rotStatePath = rotDirs.length ? path.join(runDir, rotDirs[0], "rotation.json") : "";
        const st1 = rotStatePath ? JSON.parse(fs.readFileSync(rotStatePath, "utf8")) : null;
        ok(
            r1.status === 1 &&
                r1.out.includes("Deleted.") &&
                r1.out.includes("The rotation is NOT finished") &&
                st1?.phase === "wiped" &&
                st1?.targetDeviceEpoch === 8,
            "Run 1 paused cleanly after wipe with phase='wiped' and persisted targetDeviceEpoch=8 (7 + 1)"
        );

        // Run 2: Resume, upload duplicate notes, inject failure on 'passport'
        const r2 = runCli(`y\n${OLD_MASTER}\nNEWTOKEN\n${NEW_MASTER}\n`, { FAKE_FAIL_CREATE: "passport" });
        const st2 = JSON.parse(fs.readFileSync(rotStatePath, "utf8"));
        ok(
            r2.status === 1 &&
                r2.out.includes("1 note(s) could not be put back: passport") &&
                st2.phase === "wiped" &&
                st2.targetDeviceEpoch === 8,
            "Run 2 uploaded partial Entries/, failed on 'passport', kept phase='wiped' and targetDeviceEpoch=8"
        );

        // Run 3: Resume, finish Entries/ & Trash/, inject failure on settings.json update
        const r3 = runCli(`y\n${OLD_MASTER}\nNEWTOKEN\n${NEW_MASTER}\n`, { FAKE_FAIL_UPDATE: "1" });
        const st3 = JSON.parse(fs.readFileSync(rotStatePath, "utf8"));
        ok(
            r3.status === 1 &&
                r3.out.includes("1 note(s) to add, 2 already there") &&
                r3.out.includes("the settings could not be saved") &&
                st3.phase === "wiped" &&
                st3.targetDeviceEpoch === 8,
            "Run 3 matched 2 already-uploaded notes, uploaded remaining Entries/ & Trash/, failed on settings.json, kept targetDeviceEpoch=8"
        );

        // Run 4: Final resume — all notes & trash already present, writes remapped settings.json + override.json
        const r4 = runCli(`y\n${OLD_MASTER}\nNEWTOKEN\n${NEW_MASTER}\n`);
        const st4 = JSON.parse(fs.readFileSync(rotStatePath, "utf8"));
        ok(
            r4.status === 0 &&
                r4.out.includes(`Rotation finished for ${EMAIL}`) &&
                st4.phase === "done" &&
                st4.targetDeviceEpoch === 8,
            `Run 4 completed resumed rotation cleanly with phase='done' and targetDeviceEpoch=8` +
                (r4.status === 0 ? "" : `: ${r4.out.slice(-500)}`)
        );

        const afterTree = JSON.parse(fs.readFileSync(driveFile, "utf8"));
        const newEntries = afterTree.filter((f) => f.parents && f.parents.includes("n3"));
        const newTrashFolder = afterTree.find((f) => f.name === "Trash" && f.mimeType === FOLDER && f.parents && f.parents.includes("n1"));
        const newTrashed = newTrashFolder ? afterTree.filter((f) => f.parents && f.parents.includes(newTrashFolder.id)) : [];

        const findByPlain = (list, plain) => list.find((f) => tryDec(f.content, NEW_FP) === plain);
        const newPassport = findByPlain(newEntries, passportBody);
        const newDup1 = findByPlain(newEntries, dup1Body);
        const newDup2 = findByPlain(newEntries, dup2Body);
        const newT1 = findByPlain(newTrashed, trashBody1);
        const newT2 = findByPlain(newTrashed, trashBody2);

        ok(
            newEntries.length === 3 &&
                newTrashed.length === 2 &&
                Boolean(newPassport && newDup1 && newDup2 && newT1 && newT2),
            "multi-resume restored exact 3 active notes and 2 trashed notes with zero duplicates created"
        );

        const rotatedSettingsFile = afterTree.find((f) => f.id === "n6" && f.name === "settings.json");
        const rotatedSettings = rotatedSettingsFile ? JSON.parse(tryDec(rotatedSettingsFile.content, NEW_FP) || "null") : null;
        ok(
            rotatedSettings !== null && rotatedSettings.device_epoch === 8,
            `resumed rotation bumped device_epoch by EXACTLY +1 (7 -> ${rotatedSettings?.device_epoch}, never double-incremented across 3 resumes)`
        );
        ok(
            deepEq(rotatedSettings?.pinned_ids, [newPassport.id, newDup2.id]) &&
                deepEq(rotatedSettings?.note_tags, {
                    [newPassport.id]: ["critical"],
                    [newDup1.id]: ["alpha-tag"],
                    [newDup2.id]: ["beta-tag"],
                }) &&
                deepEq(rotatedSettings?.note_expiries, {
                    [newPassport.id]: [{ date: "2028-01-01", label: "ID Card" }],
                    [newDup1.id]: [{ date: "2027-07-07", label: "Alpha expiry" }],
                }) &&
                deepEq(rotatedSettings?.trashed_notes, {
                    [newT1.id]: { name: "trash-note", deletedAt: "2026-12-01T01:02:03.000Z", meta: { origin: "desktop" }, sensitive: false },
                    [newT2.id]: { name: "trash-note", deletedAt: "2026-12-05T04:05:06.000Z", meta: { origin: "mobile" }, sensitive: false },
                }),
            "resumed rotation accurately remapped pinned_ids, note_tags, note_expiries, and trashed_notes (preserving deletedAt & meta) even when notes were matched from prior attempts"
        );

        const rotatedOverride = afterTree.find((f) => f.parents.includes("n2") && f.name === "override.json");
        ok(
            deepEq(rotatedSettings?.totp, origTotp) &&
                rotatedSettings?.app_theme === "Dark" &&
                rotatedSettings?.session_timeout_seconds === 1200 &&
                rotatedSettings?.trash_days === 60 &&
                rotatedSettings?.max_failed_attempts === 10 &&
                rotatedSettings?.require_override_on_new_device === true &&
                Boolean(rotatedOverride) &&
                rotatedOverride.content === overrideCipher &&
                (await L.verifyOverrideKey(rotatedOverride.content, overrideKey)),
            "resumed rotation preserved totp, override.json, and all other settings verbatim"
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

console.log(`\nTotal: ${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
