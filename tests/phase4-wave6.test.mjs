// Phase 4 Wave 6 unit tests:
// - IndexedDB v4 -> v5 lossless upgrade preserving all 8 prior stores & adding edit_drafts
//   with by_account index + minimal Node IDB mock safety (no edit_drafts store / no index)
// - #23 Encrypted Crash-Recovery Edit Drafts (saveEditDraft, loadEditDraft, deleteEditDraft,
//   clearEditDrafts, listEditDraftNoteIds): double encryption (filePassword + non-extractable
//   AES-256-GCM device_key), zero plaintext in IndexedDB, hard Sensitive Note refusal,
//   corrupted cipher/JSON/key/mismatch auto-delete recovery without throwing, multi-account
//   isolation, and mandatory purges on forgetDevice / forgetAllDevices / brute-force wipe /
//   account switch / key rotation (saveTrustedConfigAndSettings & syncVaultFromDrive)
// - #22 Selective Offline Caching (DEFAULT_OFFLINE_CACHE_SCOPE, VALID_OFFLINE_CACHE_SCOPES,
//   resolveOfflineCacheScope, isNoteInOfflineScope, device_meta.offlineCacheScope mirroring,
//   syncVaultFromDrive transitions all -> pinned -> selected -> empty selected with streaming
//   openCursor() eviction and ZERO getAll() calls on vault_entries, and cacheUpsertedNote
//   evicting out-of-scope edits with explicit or cached encrypted settings)
// - Wave 6 Note Tools (www/js/lib/noteTools.js): detectPreviousPasswordLabel,
//   extractNoteHeadingsFromHtml & extractNoteHeadingsFromElement, buildDuplicateNoteName,
//   extractSelectedHtmlFragment, VALID_NOTE_SORT_ORDERS / DEFAULT_NOTE_SORT_ORDER /
//   resolveNoteSortOrder / sortVaultEntries, and buildLoginRelaySequence
// Usage: node tests/phase4-wave6.test.mjs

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

const deepEq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

if (!globalThis.__CRYPTO_WASM_BYTES__) {
    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(root, "www/js/crypto/crypto.wasm"))
        .toString("base64");
}

const C = await imp("www/js/crypto/crypto.js");
await C.cryptoReady;
const V = await imp("www/js/lib/localVault.js");
const NT = await imp("www/js/lib/noteTools.js");
const D = await imp("www/js/drive.js");
const S = await imp("www/js/state.js");

// ============================================================================
// In-memory IndexedDB mock with versioned upgrades, indexes, and strict
// streaming openCursor() enforcement on vault_entries (throws on getAll()).
// ============================================================================
function createMockIndexedDB({
    initialVersion = 0,
    prefillStores = null,
    suppressUpgrade = false,
    forbidEntriesGetAll = true,
    disableIndexes = false,
    onVaultEntryPut = null,
} = {}) {
    let currentVersion = initialVersion;
    let entriesGetAllCalls = 0;
    let entriesCursorCalls = 0;
    let entriesWriteTxCalls = 0;
    let openCalls = 0;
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
            openCalls++;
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
                transaction(names, mode = "readonly") {
                    const nameList = Array.isArray(names) ? names : [names];
                    if (mode === "readwrite" && nameList.includes("vault_entries")) {
                        entriesWriteTxCalls++;
                    }
                    const tx = { aborted: false };
                    const storeObj = (name) => {
                        const s = stores.get(name);
                        if (!s) throw new Error(`Missing object store: ${name}`);
                        const obj = {
                            get(k) {
                                const r = {};
                                const v = s.data.get(k);
                                fire(r, v === undefined ? undefined : structuredClone(v));
                                return r;
                            },
                            getAll() {
                                if (name === "vault_entries") {
                                    entriesGetAllCalls++;
                                    if (forbidEntriesGetAll) {
                                        throw new Error(
                                            "getAll() must not be called on vault_entries when openCursor exists"
                                        );
                                    }
                                }
                                const r = {};
                                fire(
                                    r,
                                    Array.from(s.data.values()).map((v) => structuredClone(v))
                                );
                                return r;
                            },
                            openCursor() {
                                if (name === "vault_entries") entriesCursorCalls++;
                                const items = Array.from(s.data.entries()).map(([k, v]) => [
                                    k,
                                    structuredClone(v),
                                ]);
                                let idx = 0;
                                const r = {};
                                const emit = () => {
                                    queueMicrotask(() => {
                                        if (idx >= items.length) {
                                            r.result = null;
                                            if (r.onsuccess) r.onsuccess();
                                            return;
                                        }
                                        const [k, v] = items[idx++];
                                        r.result = {
                                            key: k,
                                            value: v,
                                            continue() {
                                                emit();
                                            },
                                            delete() {
                                                s.data.delete(k);
                                            },
                                        };
                                        if (r.onsuccess) r.onsuccess();
                                    });
                                };
                                emit();
                                return r;
                            },
                            put(v, k) {
                                if (name === "vault_entries" && typeof onVaultEntryPut === "function") {
                                    onVaultEntryPut(v, k);
                                }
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
                        if (!disableIndexes) {
                            obj.indexNames = { contains: (idxName) => s.indexes.has(idxName) };
                            obj.index = (idxName) => {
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
                            };
                        }
                        return obj;
                    };
                    queueMicrotask(() => {
                        if (tx.aborted) {
                            if (tx.onabort) tx.onabort();
                        } else if (tx.oncomplete) {
                            tx.oncomplete();
                        }
                    });
                    return {
                        objectStore: storeObj,
                        abort() {
                            tx.aborted = true;
                        },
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

    return {
        idb,
        stores,
        getVersion: () => currentVersion,
        getEntriesGetAllCalls: () => entriesGetAllCalls,
        getEntriesCursorCalls: () => entriesCursorCalls,
        getEntriesWriteTxCalls: () => entriesWriteTxCalls,
        getOpenCalls: () => openCalls,
        resetCounters: () => {
            entriesGetAllCalls = 0;
            entriesCursorCalls = 0;
            entriesWriteTxCalls = 0;
            openCalls = 0;
        },
    };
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

const origIndexedDB = globalThis.indexedDB;
const FILE_PWD_A = "Wave6-FilePwd-AccountA-!9876";
const FILE_PWD_B = "Wave6-FilePwd-AccountB-#5432";
const FILE_PWD_ROTATED = "Wave6-FilePwd-Rotated-$1111";

try {
    // ========================================================================
    // 1. IndexedDB v4 -> v5 Lossless Upgrade & Minimal Mock Safety
    // ========================================================================
    console.log("1. IndexedDB v4 -> v5 lossless upgrade & minimal mock safety");
    {
        ok(V.DB_VERSION === 5, "DB_VERSION is bumped to 5");

        const deviceKey = await globalThis.crypto.subtle.generateKey(
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
        const v4Manifest = {
            schemaVersion: 1,
            syncedAt: 1_700_000_000_000,
            totpEnabled: false,
            entries: [
                {
                    id: "v4-note-1",
                    name: "V4 Note",
                    appProperties: { FileType: "note" },
                    modifiedTime: "2026-12-01T00:00:00Z",
                    size: 128,
                    md5Checksum: "md5-v4-1",
                    cached: true,
                    skipReason: null,
                    localKey: "lk-v4-1",
                },
            ],
        };
        const v4ManifestCipher = await wrapWithKey(
            deviceKey,
            C.encryptVerified(JSON.stringify(v4Manifest), FILE_PWD_A)
        );
        const v4ConfigCipher = await wrapWithKey(deviceKey, "v4-config-cipher");
        const v4SettingsCipher = await wrapWithKey(
            deviceKey,
            C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 14 }), FILE_PWD_A)
        );
        const v4WebAuthnCipher = await wrapWithKey(
            deviceKey,
            JSON.stringify({ credentialId: "cred-v4" })
        );
        const v4OutboxCipher = await wrapWithKey(
            deviceKey,
            C.encryptVerified(
                JSON.stringify({ type: "update", targetId: "v4-note-1", name: "V4 Note" }),
                FILE_PWD_A
            )
        );

        const prefill = new Map([
            [
                "device_meta",
                {
                    keyPath: null,
                    data: new Map([
                        [
                            "primary",
                            {
                                schemaVersion: 1,
                                accountEmail: "v4@enotesmgr.test",
                                username: "v4user",
                                fullName: "V4 User",
                                lastSyncAt: 1_700_000_000_000,
                                ttlDays: 14,
                                maxFileMb: 25,
                                deviceEpoch: 2,
                                maxFailedAttempts: 5,
                                failedMasterAttempts: 0,
                                failedTotpAttempts: 0,
                                totpEnabledHint: false,
                                offlineOutboxEnabled: true,
                                configCipher: v4ConfigCipher,
                                settingsCipher: v4SettingsCipher,
                                updatedAt: 1_700_000_000_000,
                            },
                        ],
                    ]),
                },
            ],
            [
                "vault_manifest",
                { keyPath: null, data: new Map([["primary", { cipher: v4ManifestCipher }]]) },
            ],
            [
                "vault_entries",
                {
                    keyPath: "localKey",
                    data: new Map([
                        [
                            "lk-v4-1",
                            {
                                localKey: "lk-v4-1",
                                cipher: C.encryptVerified("<p>V4 body</p>", FILE_PWD_A),
                                accountKey: "primary",
                                byteLength: 64,
                            },
                        ],
                    ]),
                },
            ],
            ["device_key", { keyPath: null, data: new Map([["primary", deviceKey]]) }],
            ["vault_prefs", { keyPath: null, data: new Map([["prefs", { activeAccountKey: "primary" }]]) }],
            [
                "webauthn_keys",
                {
                    keyPath: null,
                    data: new Map([
                        [
                            "primary",
                            {
                                schemaVersion: 1,
                                accountKey: "primary",
                                updatedAt: 1_700_000_000_000,
                                cipher: v4WebAuthnCipher,
                            },
                        ],
                    ]),
                },
            ],
            [
                "offline_outbox",
                {
                    keyPath: "opId",
                    indexes: new Map([["by_account", { keyPath: "accountKey", opts: { unique: false } }]]),
                    data: new Map([
                        [
                            "op-v4-1",
                            {
                                opId: "op-v4-1",
                                accountKey: "primary",
                                seq: 1,
                                createdAt: 1_700_000_000_000,
                                cipher: v4OutboxCipher,
                            },
                        ],
                    ]),
                },
            ],
            [
                "lockout_state",
                {
                    keyPath: null,
                    data: new Map([
                        [
                            "primary",
                            {
                                schemaVersion: 1,
                                failedAttempts: 2,
                                locked: false,
                                lockedAt: null,
                                cooldownUntil: 0,
                                failedEvents: [],
                                updatedAt: 1_700_000_000_000,
                            },
                        ],
                    ]),
                },
            ],
        ]);

        const mock = createMockIndexedDB({ initialVersion: 4, prefillStores: prefill });
        globalThis.indexedDB = mock.idb;

        const meta = await V.getTrustedDeviceMeta("primary");
        ok(mock.getVersion() === 5, "IndexedDB upgraded cleanly from v4 to v5");
        ok(mock.stores.has("edit_drafts"), "v5 upgrade creates edit_drafts object store");
        const draftsStoreDef = mock.stores.get("edit_drafts");
        ok(draftsStoreDef.keyPath === "draftKey", "edit_drafts uses keyPath 'draftKey'");
        ok(
            draftsStoreDef.indexes.has("by_account") &&
                draftsStoreDef.indexes.get("by_account").keyPath === "accountKey" &&
                draftsStoreDef.indexes.get("by_account").opts.unique === false,
            "edit_drafts defines non-unique 'by_account' index on 'accountKey'"
        );

        // Verify ALL 8 prior stores were preserved losslessly
        for (const storeName of [
            "device_meta",
            "vault_manifest",
            "vault_entries",
            "device_key",
            "vault_prefs",
            "webauthn_keys",
            "offline_outbox",
            "lockout_state",
        ]) {
            ok(mock.stores.has(storeName), `v4 -> v5 preserves prior store '${storeName}'`);
        }
        ok(meta && meta.accountEmail === "v4@enotesmgr.test", "v4 device_meta preserved and readable");
        ok(meta.configCipher === "v4-config-cipher", "v4 device_meta configCipher unwrapped via preserved device_key");
        ok(meta.offlineCacheScope === "all", "v4 device_meta defaults offlineCacheScope to 'all'");
        const decManifest = await V.readDecryptedManifest(FILE_PWD_A, "primary");
        ok(
            decManifest && decManifest.entries.length === 1 && decManifest.entries[0].id === "v4-note-1",
            "v4 vault_manifest preserved and decrypts cleanly"
        );
        const entryCipher = await V.readCachedEntryCipher("lk-v4-1", "primary");
        ok(
            entryCipher && C.decryptData(entryCipher, FILE_PWD_A) === "<p>V4 body</p>",
            "v4 vault_entries preserved and decrypts cleanly"
        );
        ok((await V.getActiveAccountKey()) === "primary", "v4 vault_prefs preserved");
        const wa = await V.loadWebAuthnKeyRecord("primary");
        ok(wa && wa.credentialId === "cred-v4", "v4 webauthn_keys preserved");
        const outbox = await V.listOfflineOutboxOps(FILE_PWD_A, "primary");
        ok(outbox.length === 1 && outbox[0].opId === "op-v4-1", "v4 offline_outbox preserved");
        const lockout = await V.getLockoutState("primary");
        ok(lockout.failedAttempts === 2, "v4 lockout_state preserved");

        // Minimal Node IDB mock without edit_drafts store (suppressUpgrade: true)
        const minPrefill = new Map([
            ["device_meta", { keyPath: null, data: new Map() }],
            ["vault_manifest", { keyPath: null, data: new Map() }],
            ["vault_entries", { keyPath: "localKey", data: new Map() }],
        ]);
        const minMock = createMockIndexedDB({
            initialVersion: 4,
            prefillStores: minPrefill,
            suppressUpgrade: true,
        });
        globalThis.indexedDB = minMock.idb;

        const minSave = await V.saveEditDraft(
            { noteId: "n-min", noteName: "Min", contentHtml: "<p>x</p>", baseHash: "h" },
            FILE_PWD_A,
            "primary"
        );
        ok(
            minSave && minSave.saved === false && minSave.reason === "store_unavailable",
            "saveEditDraft safely returns store_unavailable on minimal IDB mock lacking edit_drafts"
        );
        ok(
            (await V.loadEditDraft("n-min", FILE_PWD_A, "primary")) === null,
            "loadEditDraft safely returns null on minimal IDB mock lacking edit_drafts"
        );
        ok(
            (await V.deleteEditDraft("n-min", "primary")) === false,
            "deleteEditDraft safely returns false on minimal IDB mock lacking edit_drafts"
        );
        ok(
            (await V.clearEditDrafts("primary")) === 0,
            "clearEditDrafts safely returns 0 on minimal IDB mock lacking edit_drafts"
        );
        ok(
            deepEq(await V.listEditDraftNoteIds("primary"), []),
            "listEditDraftNoteIds safely returns [] on minimal IDB mock lacking edit_drafts"
        );
        await V.forgetDevice("primary");
        await V.forgetAllDevices();
        ok(true, "forgetDevice and forgetAllDevices stay 100% safe when edit_drafts store is absent");
    }

    // ========================================================================
    // 2. #23 Encrypted Edit Drafts CRUD, Zero-Plaintext, Sensitive Guard & Recovery
    // ========================================================================
    console.log("2. #23 Encrypted edit drafts: round-trip, zero-plaintext, sensitive guard & corruption recovery");
    {
        const mock = createMockIndexedDB();
        globalThis.indexedDB = mock.idb;

        const secretTitle = "Quarterly Board Strategy 2026";
        const secretBody = "<p>Confidential acquisition target: Project Helios $99M</p>";
        const secretHash = "sha256-deadbeef1234567890";

        // 2a. Hard Sensitive Note refusal BEFORE any DB access
        mock.resetCounters();
        const sensRes = await V.saveEditDraft(
            {
                noteId: "sens-note-1",
                noteName: "Sensitive Passwords",
                contentHtml: "<p>Root key 0000-9999</p>",
                baseHash: "h-sens",
                isSensitive: true,
            },
            FILE_PWD_A,
            "primary"
        );
        ok(
            sensRes && sensRes.saved === false && sensRes.reason === "sensitive_excluded",
            "saveEditDraft hard-refuses Sensitive Note with { saved: false, reason: 'sensitive_excluded' }"
        );
        ok(mock.getOpenCalls() === 0, "Sensitive Note refusal performs ZERO IndexedDB open calls");
        ok(!mock.stores.has("edit_drafts"), "Sensitive Note refusal writes ZERO records to edit_drafts");

        const sensTruthy = await V.saveEditDraft(
            { noteId: "sens-note-2", noteName: "S2", contentHtml: "<p>x</p>", isSensitive: 1 },
            FILE_PWD_A,
            "primary"
        );
        ok(
            sensTruthy && sensTruthy.saved === false && sensTruthy.reason === "sensitive_excluded",
            "saveEditDraft refuses truthy isSensitive flag as well"
        );

        // 2b. Validation edge cases
        const invalidIdRes = await V.saveEditDraft(
            { noteId: "   ", noteName: "Bad", contentHtml: "<p>x</p>" },
            FILE_PWD_A,
            "primary"
        );
        ok(
            invalidIdRes && invalidIdRes.saved === false && invalidIdRes.reason === "invalid_note_id",
            "saveEditDraft rejects blank noteId gracefully"
        );
        let missingPwdThrew = false;
        try {
            await V.saveEditDraft({ noteId: "n-nopwd", noteName: "X", contentHtml: "<p>x</p>" }, "", "primary");
        } catch (_) {
            missingPwdThrew = true;
        }
        ok(missingPwdThrew, "saveEditDraft throws when filePassword is missing/empty");

        // 2c. Round-trip save + load + zero-plaintext verification
        const saved = await V.saveEditDraft(
            {
                noteId: "note-101",
                noteName: secretTitle,
                contentHtml: secretBody,
                baseHash: secretHash,
                isSensitive: false,
            },
            FILE_PWD_A,
            "primary"
        );
        ok(saved && saved.saved === true, "saveEditDraft returns saved: true for standard note");
        ok(saved.draftKey === "primary:note-101", "draftKey follows '<accountKey>:<noteId>' format");
        ok(saved.accountKey === "primary" && saved.noteId === "note-101", "saveEditDraft returns accountKey & noteId");

        const rawDraftsMap = mock.stores.get("edit_drafts").data;
        ok(rawDraftsMap.size === 1, "edit_drafts contains exactly 1 record");
        const rawRec = rawDraftsMap.get("primary:note-101");
        ok(
            rawRec &&
                rawRec.cipher &&
                typeof rawRec.cipher === "object" &&
                rawRec.cipher.wrapped === true &&
                typeof rawRec.cipher.iv === "string" &&
                typeof rawRec.cipher.ct === "string",
            "raw edit_drafts record is outer-wrapped with AES-256-GCM device_key"
        );
        const rawDeviceKey = mock.stores.get("device_key").data.get("primary");
        ok(
            rawDeviceKey && rawDeviceKey.extractable === false,
            "device_key[primary] wrapping edit_drafts is non-extractable"
        );

        const rawDump = JSON.stringify(Array.from(rawDraftsMap.entries()));
        ok(!rawDump.includes(secretTitle), "raw edit_drafts contains ZERO plaintext noteName");
        ok(!rawDump.includes("Project Helios"), "raw edit_drafts contains ZERO plaintext contentHtml");
        ok(!rawDump.includes(secretHash), "raw edit_drafts contains ZERO plaintext baseHash");
        ok(!rawDump.includes(FILE_PWD_A), "raw edit_drafts contains ZERO filePassword");

        // Verify double encryption: even unwrapping AES-GCM leaves WASM ciphertext with zero plaintext
        const unwrappedLayer1 = new TextDecoder().decode(
            await globalThis.crypto.subtle.decrypt(
                { name: "AES-GCM", iv: Buffer.from(rawRec.cipher.iv, "base64") },
                rawDeviceKey,
                Buffer.from(rawRec.cipher.ct, "base64")
            )
        );
        ok(
            typeof unwrappedLayer1 === "string" &&
                !unwrappedLayer1.includes(secretTitle) &&
                !unwrappedLayer1.includes("Project Helios"),
            "inner edit_drafts payload remains WASM-encrypted with filePassword after device_key unwrap"
        );

        const loaded = await V.loadEditDraft("note-101", FILE_PWD_A, "primary");
        ok(loaded !== null, "loadEditDraft returns decrypted draft");
        ok(loaded.schemaVersion === 1, "loaded draft has schemaVersion 1");
        ok(loaded.noteId === "note-101", "loaded draft preserves noteId");
        ok(loaded.noteName === secretTitle, "loaded draft preserves noteName");
        ok(loaded.contentHtml === secretBody, "loaded draft preserves contentHtml");
        ok(loaded.baseHash === secretHash, "loaded draft preserves baseHash");
        ok(typeof loaded.savedAt === "number" && loaded.savedAt > 0, "loaded draft preserves savedAt");

        // Overwrite existing draft updates in-place
        await V.saveEditDraft(
            {
                noteId: "note-101",
                noteName: "Updated Title",
                contentHtml: "<p>Updated Draft Content</p>",
                baseHash: "sha256-updated",
            },
            FILE_PWD_A,
            "primary"
        );
        const reloaded = await V.loadEditDraft("note-101", FILE_PWD_A, "primary");
        ok(
            reloaded &&
                reloaded.noteName === "Updated Title" &&
                reloaded.contentHtml === "<p>Updated Draft Content</p>" &&
                reloaded.baseHash === "sha256-updated" &&
                rawDraftsMap.size === 1,
            "saving edit draft for existing noteId overwrites in-place"
        );

        // Absent draft returns null
        ok((await V.loadEditDraft("does-not-exist", FILE_PWD_A, "primary")) === null, "loadEditDraft returns null when absent");
        ok((await V.loadEditDraft("note-101", "", "primary")) === null, "loadEditDraft returns null without deleting on empty password");
        ok(rawDraftsMap.has("primary:note-101"), "empty filePassword check did NOT delete valid draft");

        // 2d. Corrupted cipher / wrong password / bad JSON / missing key / mismatch recovery
        // Case A: Tampered AES-GCM ciphertext
        const origRaw = structuredClone(rawDraftsMap.get("primary:note-101"));
        const tamperedBytes = Buffer.from(origRaw.cipher.ct, "base64");
        tamperedBytes[0] ^= 0xff;
        rawDraftsMap.set("primary:note-101", {
            ...origRaw,
            cipher: { ...origRaw.cipher, ct: tamperedBytes.toString("base64") },
        });
        const corrA = await V.loadEditDraft("note-101", FILE_PWD_A, "primary");
        ok(corrA === null, "loadEditDraft returns null on tampered AES-GCM cipher (never throws)");
        ok(!rawDraftsMap.has("primary:note-101"), "loadEditDraft deletes tampered AES-GCM draft cleanly");

        // Case B: Wrong filePassword
        await V.saveEditDraft(
            { noteId: "note-wrongpwd", noteName: "WP", contentHtml: "<p>wp</p>", baseHash: "h" },
            FILE_PWD_A,
            "primary"
        );
        const corrB = await V.loadEditDraft("note-wrongpwd", "totally-wrong-password", "primary");
        ok(corrB === null, "loadEditDraft returns null when filePassword cannot decrypt inner cipher");
        ok(!rawDraftsMap.has("primary:note-wrongpwd"), "loadEditDraft deletes undecryptable draft cleanly");

        // Case C: Bad JSON inside validly encrypted + wrapped blob
        const badJsonInner = C.encryptVerified("{not-valid-json!!!", FILE_PWD_A);
        rawDraftsMap.set("primary:note-badjson", {
            draftKey: "primary:note-badjson",
            accountKey: "primary",
            noteId: "note-badjson",
            updatedAt: Date.now(),
            cipher: await wrapWithKey(rawDeviceKey, badJsonInner),
        });
        const corrC = await V.loadEditDraft("note-badjson", FILE_PWD_A, "primary");
        ok(corrC === null, "loadEditDraft returns null on corrupted JSON payload");
        ok(!rawDraftsMap.has("primary:note-badjson"), "loadEditDraft deletes corrupted-JSON draft cleanly");

        // Case D: Non-object JSON payload (array)
        const arrayInner = C.encryptVerified("[1,2,3]", FILE_PWD_A);
        rawDraftsMap.set("primary:note-arrjson", {
            draftKey: "primary:note-arrjson",
            accountKey: "primary",
            noteId: "note-arrjson",
            updatedAt: Date.now(),
            cipher: await wrapWithKey(rawDeviceKey, arrayInner),
        });
        const corrD = await V.loadEditDraft("note-arrjson", FILE_PWD_A, "primary");
        ok(corrD === null && !rawDraftsMap.has("primary:note-arrjson"), "loadEditDraft deletes non-object JSON draft");

        // Case E: Missing cipher field
        rawDraftsMap.set("primary:note-nullcipher", {
            draftKey: "primary:note-nullcipher",
            accountKey: "primary",
            noteId: "note-nullcipher",
            updatedAt: Date.now(),
            cipher: null,
        });
        const corrE = await V.loadEditDraft("note-nullcipher", FILE_PWD_A, "primary");
        ok(corrE === null && !rawDraftsMap.has("primary:note-nullcipher"), "loadEditDraft deletes null-cipher draft");

        // Case F: Inner noteId mismatch (tampered record swap)
        const swappedInner = C.encryptVerified(
            JSON.stringify({ schemaVersion: 1, noteId: "other-note", noteName: "Swap", contentHtml: "<p>s</p>" }),
            FILE_PWD_A
        );
        rawDraftsMap.set("primary:note-swapped", {
            draftKey: "primary:note-swapped",
            accountKey: "primary",
            noteId: "note-swapped",
            updatedAt: Date.now(),
            cipher: await wrapWithKey(rawDeviceKey, swappedInner),
        });
        const corrF = await V.loadEditDraft("note-swapped", FILE_PWD_A, "primary");
        ok(corrF === null && !rawDraftsMap.has("primary:note-swapped"), "loadEditDraft deletes noteId-mismatched draft");

        // Case G: Missing device_key
        await V.saveEditDraft(
            { noteId: "note-nokey", noteName: "NK", contentHtml: "<p>nk</p>", baseHash: "h" },
            FILE_PWD_A,
            "primary"
        );
        mock.stores.get("device_key").data.delete("primary");
        const corrG = await V.loadEditDraft("note-nokey", FILE_PWD_A, "primary");
        ok(corrG === null && !rawDraftsMap.has("primary:note-nokey"), "loadEditDraft deletes draft cleanly when device_key is missing");

        // 2e. deleteEditDraft, listEditDraftNoteIds, clearEditDrafts + cursor fallback without index
        const noIdxMock = createMockIndexedDB({ disableIndexes: true });
        globalThis.indexedDB = noIdxMock.idb;
        await V.saveEditDraft({ noteId: "d1", noteName: "D1", contentHtml: "<p>1</p>" }, FILE_PWD_A, "primary");
        await V.saveEditDraft({ noteId: "d2", noteName: "D2", contentHtml: "<p>2</p>" }, FILE_PWD_A, "primary");
        await V.saveEditDraft({ noteId: "d3", noteName: "D3", contentHtml: "<p>3</p>" }, FILE_PWD_A, "primary");
        const listedNoIdx = await V.listEditDraftNoteIds("primary");
        ok(
            listedNoIdx.length === 3 &&
                listedNoIdx.includes("d1") &&
                listedNoIdx.includes("d2") &&
                listedNoIdx.includes("d3"),
            "listEditDraftNoteIds works via cursor fallback when by_account index is unavailable"
        );
        const delOk = await V.deleteEditDraft("d2", "primary");
        ok(delOk === true && (await V.loadEditDraft("d2", FILE_PWD_A, "primary")) === null, "deleteEditDraft removes targeted draft");
        const remainingIds = await V.listEditDraftNoteIds("primary");
        ok(
            remainingIds.length === 2 && !remainingIds.includes("d2"),
            "listEditDraftNoteIds reflects deleted draft"
        );
        const clearedCount = await V.clearEditDrafts("primary");
        ok(clearedCount === 2, "clearEditDrafts returns count of cleared drafts");
        ok(deepEq(await V.listEditDraftNoteIds("primary"), []), "clearEditDrafts empties account drafts");
    }

    // ========================================================================
    // 3. Multi-Account Draft Isolation & Mandatory Purges
    // ========================================================================
    console.log("3. Multi-account draft isolation & mandatory purges (forgetDevice, forgetAllDevices, key rotation, lockout wipe)");
    {
        const mock = createMockIndexedDB();
        globalThis.indexedDB = mock.idb;

        const ACCT_A = "primary";
        const ACCT_B = "acct:second-user";

        const setupVault = async (acctKey, email, pwd, noteId, configTag) => {
            await V.syncVaultFromDrive({
                filePassword: pwd,
                configCipher: configTag,
                settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), pwd),
                settingsJson: { offline_cache_ttl_days: 30, max_failed_attempts: 3 },
                accountEmail: email,
                username: email.split("@")[0],
                fullName: email,
                entriesList: [
                    {
                        id: noteId,
                        name: `Note ${noteId}`,
                        appProperties: { FileType: "note" },
                        modifiedTime: "2026-12-20T00:00:00Z",
                        size: 50,
                        md5Checksum: `md5-${noteId}`,
                    },
                ],
                downloadFn: async () => C.encryptVerified(`<p>Body ${noteId}</p>`, pwd),
                accountKey: acctKey,
            });
        };

        await setupVault(ACCT_A, "alice@enotesmgr.test", FILE_PWD_A, "shared-id", "cfg-A-1");
        await setupVault(ACCT_B, "bob@enotesmgr.test", FILE_PWD_B, "shared-id", "cfg-B-1");

        // Same noteId under two accounts
        await V.saveEditDraft(
            { noteId: "shared-id", noteName: "Alice Draft", contentHtml: "<p>Alice</p>", baseHash: "hA" },
            FILE_PWD_A,
            ACCT_A
        );
        await V.saveEditDraft(
            { noteId: "a-only", noteName: "Alice Only", contentHtml: "<p>A2</p>", baseHash: "hA2" },
            FILE_PWD_A,
            ACCT_A
        );
        await V.saveEditDraft(
            { noteId: "shared-id", noteName: "Bob Draft", contentHtml: "<p>Bob</p>", baseHash: "hB" },
            FILE_PWD_B,
            ACCT_B
        );

        const loadA = await V.loadEditDraft("shared-id", FILE_PWD_A, ACCT_A);
        const loadB = await V.loadEditDraft("shared-id", FILE_PWD_B, ACCT_B);
        ok(
            loadA && loadA.noteName === "Alice Draft" && loadB && loadB.noteName === "Bob Draft",
            "identical noteId across Account A and Account B stay isolated"
        );
        ok(
            (await V.listEditDraftNoteIds(ACCT_A)).length === 2 &&
                deepEq(await V.listEditDraftNoteIds(ACCT_B), ["shared-id"]),
            "listEditDraftNoteIds returns strictly per-account note IDs"
        );

        // clearEditDrafts(B) leaves A untouched
        ok((await V.clearEditDrafts(ACCT_B)) === 1, "clearEditDrafts(B) clears Account B's draft");
        ok((await V.listEditDraftNoteIds(ACCT_A)).length === 2, "clearEditDrafts(B) leaves Account A drafts intact");
        ok(
            (await V.loadEditDraft("shared-id", FILE_PWD_A, ACCT_A))?.noteName === "Alice Draft",
            "Account A draft still decrypts after clearEditDrafts(B)"
        );

        // Re-create B draft and test forgetDevice(B)
        await V.saveEditDraft(
            { noteId: "b-draft", noteName: "Bob 2", contentHtml: "<p>B2</p>", baseHash: "hB2" },
            FILE_PWD_B,
            ACCT_B
        );
        await V.forgetDevice(ACCT_B);
        ok(
            deepEq(await V.listEditDraftNoteIds(ACCT_B), []),
            "forgetDevice(B) purges Account B edit_drafts via purgeAccountStores"
        );
        ok(
            (await V.listEditDraftNoteIds(ACCT_A)).length === 2 &&
                (await V.loadEditDraft("shared-id", FILE_PWD_A, ACCT_A))?.noteName === "Alice Draft",
            "forgetDevice(B) leaves Account A edit_drafts untouched"
        );

        // Key rotation via saveTrustedConfigAndSettings purges ONLY rotated account's drafts
        await setupVault(ACCT_B, "bob@enotesmgr.test", FILE_PWD_B, "b-note", "cfg-B-1");
        await V.saveEditDraft(
            { noteId: "b-keep", noteName: "Bob Keep", contentHtml: "<p>Keep</p>" },
            FILE_PWD_B,
            ACCT_B
        );
        // Non-rotating Master Password change (same filePassword, new configCipher) MUST preserve drafts
        const noRotRes = await V.saveTrustedConfigAndSettings({
            accountEmail: "alice@enotesmgr.test",
            filePassword: FILE_PWD_A,
            configCipher: "cfg-A-master-pwd-changed",
            settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_A),
            settingsJson: { offline_cache_ttl_days: 30 },
            accountKey: ACCT_A,
        });
        ok(noRotRes.keyRotated === false, "Master Password change without filePassword rotation sets keyRotated: false");
        ok((await V.listEditDraftNoteIds(ACCT_A)).length === 2, "Non-rotating config save preserves edit_drafts");

        // Actual filePassword rotation in saveTrustedConfigAndSettings
        const rotRes = await V.saveTrustedConfigAndSettings({
            accountEmail: "alice@enotesmgr.test",
            filePassword: FILE_PWD_ROTATED,
            configCipher: "cfg-A-rotated",
            settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_ROTATED),
            settingsJson: { offline_cache_ttl_days: 30 },
            accountKey: ACCT_A,
        });
        ok(rotRes.keyRotated === true, "saveTrustedConfigAndSettings detects file_password rotation");
        ok(
            deepEq(await V.listEditDraftNoteIds(ACCT_A), []),
            "saveTrustedConfigAndSettings purges edit_drafts on keyRotated === true"
        );
        ok(
            deepEq(await V.listEditDraftNoteIds(ACCT_B), ["b-keep"]),
            "saveTrustedConfigAndSettings key rotation on A preserves Account B's edit_drafts"
        );

        // Key rotation via syncVaultFromDrive purges ONLY rotated account's drafts
        await setupVault(ACCT_A, "alice@enotesmgr.test", FILE_PWD_A, "a-note", "cfg-A-pre-sync-rot");
        await V.saveEditDraft(
            { noteId: "a-sync-rot", noteName: "Stale Draft", contentHtml: "<p>Old key</p>" },
            FILE_PWD_A,
            ACCT_A
        );
        const syncRotRes = await V.syncVaultFromDrive({
            filePassword: FILE_PWD_ROTATED,
            configCipher: "cfg-A-post-sync-rot",
            settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_ROTATED),
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "alice@enotesmgr.test",
            entriesList: [
                {
                    id: "a-note",
                    name: "A Note",
                    modifiedTime: "2026-12-21T00:00:00Z",
                    size: 40,
                    md5Checksum: "md5-rot",
                },
            ],
            downloadFn: async () => C.encryptVerified("<p>Rotated</p>", FILE_PWD_ROTATED),
            accountKey: ACCT_A,
        });
        ok(syncRotRes.keyRotated === true, "syncVaultFromDrive detects file_password rotation");
        ok(
            deepEq(await V.listEditDraftNoteIds(ACCT_A), []),
            "syncVaultFromDrive purges edit_drafts on keyRotated === true"
        );
        ok(
            deepEq(await V.listEditDraftNoteIds(ACCT_B), ["b-keep"]),
            "syncVaultFromDrive key rotation on A preserves Account B's edit_drafts"
        );

        // Brute-force wipe (recordFailedMasterAttempt reaching threshold) purges edit_drafts
        await V.saveEditDraft(
            { noteId: "a-bf", noteName: "BF Draft", contentHtml: "<p>Wipe me</p>" },
            FILE_PWD_ROTATED,
            ACCT_A
        );
        let bfRes;
        for (let i = 0; i < 3; i++) {
            bfRes = await V.recordFailedMasterAttempt(ACCT_A, { threshold: 3 });
        }
        ok(bfRes.wiped === true, "recordFailedMasterAttempt triggers wipe at threshold");
        ok(
            deepEq(await V.listEditDraftNoteIds(ACCT_A), []),
            "brute-force wipe purges Account A edit_drafts"
        );
        ok(
            deepEq(await V.listEditDraftNoteIds(ACCT_B), ["b-keep"]),
            "brute-force wipe on A leaves Account B edit_drafts intact"
        );

        // forgetAllDevices clears ALL edit_drafts (while preserving lockout_state by default)
        await V.saveEditDraft(
            { noteId: "a-final", noteName: "A Final", contentHtml: "<p>A</p>" },
            FILE_PWD_ROTATED,
            ACCT_A
        );
        ok(mock.stores.get("edit_drafts").data.size === 2, "2 drafts across accounts before forgetAllDevices");
        await V.forgetAllDevices();
        ok(
            mock.stores.get("edit_drafts").data.size === 0,
            "forgetAllDevices() clears edit_drafts store completely"
        );
        ok(
            (await V.getLockoutState(ACCT_A)).locked === true,
            "forgetAllDevices() preserves lockout_state while clearing edit_drafts"
        );
    }

    // ========================================================================
    // 4. #22 Selective Offline Caching: Helpers, Scope Resolution & device_meta
    // ========================================================================
    console.log("4. #22 Selective offline caching: constants, resolveOfflineCacheScope & isNoteInOfflineScope");
    {
        ok(V.DEFAULT_OFFLINE_CACHE_SCOPE === "all", "DEFAULT_OFFLINE_CACHE_SCOPE is 'all'");
        ok(
            deepEq(V.VALID_OFFLINE_CACHE_SCOPES, ["all", "pinned", "selected"]),
            "VALID_OFFLINE_CACHE_SCOPES is ['all', 'pinned', 'selected']"
        );
        ok(Object.isFrozen(V.VALID_OFFLINE_CACHE_SCOPES), "VALID_OFFLINE_CACHE_SCOPES is frozen");

        ok(V.resolveOfflineCacheScope({ offline_cache_scope: "all" }) === "all", "resolveOfflineCacheScope accepts 'all'");
        ok(V.resolveOfflineCacheScope({ offline_cache_scope: "pinned" }) === "pinned", "resolveOfflineCacheScope accepts 'pinned'");
        ok(V.resolveOfflineCacheScope({ offline_cache_scope: "selected" }) === "selected", "resolveOfflineCacheScope accepts 'selected'");
        ok(V.resolveOfflineCacheScope({ offlineCacheScope: "pinned" }) === "pinned", "resolveOfflineCacheScope accepts camelCase offlineCacheScope");
        ok(V.resolveOfflineCacheScope(null) === "all", "resolveOfflineCacheScope defaults to 'all' for null");
        ok(V.resolveOfflineCacheScope(undefined) === "all", "resolveOfflineCacheScope defaults to 'all' for undefined");
        ok(V.resolveOfflineCacheScope({}) === "all", "resolveOfflineCacheScope defaults to 'all' when omitted");
        ok(V.resolveOfflineCacheScope({ offline_cache_scope: "none" }) === "all", "resolveOfflineCacheScope falls back to 'all' for unknown string");
        ok(V.resolveOfflineCacheScope({ offline_cache_scope: "PINNED" }) === "all", "resolveOfflineCacheScope rejects wrong-case string");
        ok(V.resolveOfflineCacheScope({ offline_cache_scope: 123 }) === "all", "resolveOfflineCacheScope rejects non-string");

        // isNoteInOfflineScope
        ok(V.isNoteInOfflineScope("n1", null) === true, "isNoteInOfflineScope returns true when settingsJson is null (all)");
        ok(V.isNoteInOfflineScope("n1", { offline_cache_scope: "all" }) === true, "isNoteInOfflineScope('all') returns true for any note");

        const pinnedSettings = {
            offline_cache_scope: "pinned",
            pinned_ids: ["n1", "n3"],
            offline_selected_ids: ["n2"],
        };
        ok(V.isNoteInOfflineScope("n1", pinnedSettings) === true, "isNoteInOfflineScope('pinned') includes pinned note");
        ok(V.isNoteInOfflineScope("n2", pinnedSettings) === false, "isNoteInOfflineScope('pinned') excludes non-pinned note (even if in offline_selected_ids)");
        ok(V.isNoteInOfflineScope("n1", { offline_cache_scope: "pinned" }) === false, "isNoteInOfflineScope('pinned') returns false when pinned_ids is missing");
        ok(V.isNoteInOfflineScope("n1", { offline_cache_scope: "pinned", pinned_ids: "n1" }) === false, "isNoteInOfflineScope('pinned') returns false when pinned_ids is not an array");
        ok(V.isNoteInOfflineScope("", { offline_cache_scope: "pinned", pinned_ids: [""] }) === false, "isNoteInOfflineScope('pinned') rejects empty noteId");

        const selectedSettings = {
            offline_cache_scope: "selected",
            pinned_ids: ["n1"],
            offline_selected_ids: ["n2", "n4"],
        };
        ok(V.isNoteInOfflineScope("n2", selectedSettings) === true, "isNoteInOfflineScope('selected') includes selected note");
        ok(V.isNoteInOfflineScope("n1", selectedSettings) === false, "isNoteInOfflineScope('selected') excludes non-selected note (even if pinned)");
        ok(V.isNoteInOfflineScope("n2", { offline_cache_scope: "selected", offline_selected_ids: [] }) === false, "isNoteInOfflineScope('selected') returns false for empty offline_selected_ids");
        ok(V.isNoteInOfflineScope("n2", { offline_cache_scope: "selected" }) === false, "isNoteInOfflineScope('selected') returns false when offline_selected_ids is missing");
        ok(V.isNoteInOfflineScope(null, selectedSettings) === false, "isNoteInOfflineScope('selected') rejects null noteId");
    }

    // ========================================================================
    // 5. #22 syncVaultFromDrive Scope Transitions & Streaming-Cursor Eviction
    // ========================================================================
    console.log("5. #22 syncVaultFromDrive: all -> pinned -> selected -> empty selected + streaming openCursor() GC");
    {
        const mock = createMockIndexedDB({ forbidEntriesGetAll: true });
        globalThis.indexedDB = mock.idb;

        const ACCT_A = "primary";
        const ACCT_B = "acct:other";
        const notes = [
            {
                id: "n1",
                name: "Pinned Alpha",
                appProperties: { FileType: "note" },
                modifiedTime: "2026-12-25T10:00:00Z",
                size: 100,
                md5Checksum: "md5-n1",
            },
            {
                id: "n2",
                name: "Selected Beta",
                appProperties: { FileType: "note" },
                modifiedTime: "2026-12-25T10:01:00Z",
                size: 120,
                md5Checksum: "md5-n2",
            },
            {
                id: "n3",
                name: "Regular Gamma",
                appProperties: { FileType: "note" },
                modifiedTime: "2026-12-25T10:02:00Z",
                size: 140,
                md5Checksum: "md5-n3",
            },
            {
                id: "n4",
                name: "Oversized Delta",
                appProperties: { FileType: "note" },
                modifiedTime: "2026-12-25T10:03:00Z",
                size: 50 * 1024 * 1024, // 50 MB > 25 MB limit
                md5Checksum: "md5-n4",
            },
        ];

        // Seed Account B first to verify multi-account isolation during eviction
        await V.syncVaultFromDrive({
            filePassword: FILE_PWD_B,
            configCipher: "cfg-B",
            settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_scope: "all" }), FILE_PWD_B),
            settingsJson: { offline_cache_scope: "all" },
            accountEmail: "other@enotesmgr.test",
            entriesList: [
                {
                    id: "b1",
                    name: "Other Account Note",
                    modifiedTime: "2026-12-25T09:00:00Z",
                    size: 60,
                    md5Checksum: "md5-b1",
                },
            ],
            downloadFn: async () => C.encryptVerified("<p>Account B blob</p>", FILE_PWD_B),
            accountKey: ACCT_B,
        });
        const acctBKey = (await V.readDecryptedManifest(FILE_PWD_B, ACCT_B)).entries[0].localKey;

        // Step 1: Sync Account A with scope = "all"
        let downloadedIds = [];
        const downloadFn = async (id) => {
            downloadedIds.push(id);
            return C.encryptVerified(`<p>Content of ${id}</p>`, FILE_PWD_A);
        };
        const settingsAll = {
            offline_cache_scope: "all",
            offline_max_file_mb: 25,
            pinned_ids: ["n1"],
            offline_selected_ids: ["n2"],
        };
        const resAll = await V.syncVaultFromDrive({
            filePassword: FILE_PWD_A,
            configCipher: "cfg-A",
            settingsCipher: C.encryptVerified(JSON.stringify(settingsAll), FILE_PWD_A),
            settingsJson: settingsAll,
            accountEmail: "alice@enotesmgr.test",
            entriesList: notes,
            downloadFn,
            accountKey: ACCT_A,
        });

        ok(
            resAll.syncedCount === 3 &&
                resAll.downloadedCount === 3 &&
                resAll.skippedLargeCount === 1 &&
                resAll.skippedScopeCount === 0,
            "scope='all': caches 3 normal notes, skips 1 oversized note, skippedScopeCount === 0"
        );
        ok(deepEq(downloadedIds, ["n1", "n2", "n3"]), "scope='all': downloads n1, n2, n3 (not oversized n4)");
        ok(
            resAll.manifest.entries.find((e) => e.id === "n4").skipReason === "too_large",
            "scope='all': oversized n4 recorded with skipReason 'too_large'"
        );
        ok((await V.getTrustedDeviceMeta(ACCT_A)).offlineCacheScope === "all", "device_meta mirrors offlineCacheScope='all'");
        ok((await V.getCachedVaultStats(ACCT_A)).cachedEntryCount === 3, "vault_entries holds 3 blobs for Account A");
        ok(mock.getEntriesGetAllCalls() === 0 && mock.getEntriesCursorCalls() > 0, "scope='all' sync uses openCursor() with ZERO getAll() calls");

        // Zero-plaintext invariant on raw device_meta (no pinned_ids or offline_selected_ids leaked)
        const rawMetaDump = JSON.stringify(mock.stores.get("device_meta").data.get(ACCT_A));
        ok(
            !rawMetaDump.includes("pinned_ids") &&
                !rawMetaDump.includes("offline_selected_ids") &&
                !rawMetaDump.includes("Pinned Alpha"),
            "device_meta mirrors only offlineCacheScope enum (zero note IDs or names)"
        );

        // Step 2: Transition "all" -> "pinned" (pinned_ids: ["n1"])
        downloadedIds = [];
        const settingsPinned = {
            offline_cache_scope: "pinned",
            offline_max_file_mb: 25,
            pinned_ids: ["n1"],
            offline_selected_ids: ["n2"],
        };
        const resPinned = await V.syncVaultFromDrive({
            filePassword: FILE_PWD_A,
            configCipher: "cfg-A",
            settingsCipher: C.encryptVerified(JSON.stringify(settingsPinned), FILE_PWD_A),
            settingsJson: settingsPinned,
            accountEmail: "alice@enotesmgr.test",
            entriesList: notes,
            downloadFn,
            accountKey: ACCT_A,
        });

        ok(
            resPinned.syncedCount === 1 &&
                resPinned.downloadedCount === 0 &&
                resPinned.skippedScopeCount === 3 &&
                resPinned.skippedLargeCount === 0,
            "transition all -> pinned: reuses n1 (0 downloads), skips 3 (including n4 BEFORE size check!)"
        );
        ok(downloadedIds.length === 0, "transition all -> pinned: downloadFn never invoked");
        const pinnedById = new Map(resPinned.manifest.entries.map((e) => [e.id, e]));
        ok(
            pinnedById.get("n1").cached === true && pinnedById.get("n1").skipReason === null && pinnedById.get("n1").localKey,
            "transition all -> pinned: n1 stays cached with preserved localKey"
        );
        for (const excludedId of ["n2", "n3", "n4"]) {
            const e = pinnedById.get(excludedId);
            ok(
                e.cached === false && e.skipReason === "scope_excluded" && e.localKey === null,
                `transition all -> pinned: ${excludedId} marked cached:false, skipReason:'scope_excluded', localKey:null`
            );
        }
        const statsPinned = await V.getCachedVaultStats(ACCT_A);
        ok(
            statsPinned.cachedEntryCount === 1 && statsPinned.offlineCacheScope === "pinned",
            "transition all -> pinned: streaming GC atomically evicted n2 & n3 blobs (only 1 blob remains for Account A)"
        );
        ok(mock.stores.get("vault_entries").data.has(acctBKey), "transition all -> pinned: Account B blob untouched");
        ok(mock.getEntriesGetAllCalls() === 0, "transition all -> pinned: ZERO getAll() calls on vault_entries");

        // Step 3: Transition "pinned" -> "selected" (offline_selected_ids: ["n2"])
        downloadedIds = [];
        const settingsSelected = {
            offline_cache_scope: "selected",
            offline_max_file_mb: 25,
            pinned_ids: ["n1"],
            offline_selected_ids: ["n2"],
        };
        const resSelected = await V.syncVaultFromDrive({
            filePassword: FILE_PWD_A,
            configCipher: "cfg-A",
            settingsCipher: C.encryptVerified(JSON.stringify(settingsSelected), FILE_PWD_A),
            settingsJson: settingsSelected,
            accountEmail: "alice@enotesmgr.test",
            entriesList: notes,
            downloadFn,
            accountKey: ACCT_A,
        });

        ok(
            resSelected.syncedCount === 1 &&
                resSelected.downloadedCount === 1 &&
                resSelected.skippedScopeCount === 3 &&
                resSelected.skippedLargeCount === 0,
            "transition pinned -> selected: downloads only n2, skips n1/n3/n4"
        );
        ok(deepEq(downloadedIds, ["n2"]), "transition pinned -> selected: downloadFn called ONLY for n2");
        const selById = new Map(resSelected.manifest.entries.map((e) => [e.id, e]));
        ok(
            selById.get("n2").cached === true && selById.get("n2").localKey &&
                selById.get("n1").cached === false && selById.get("n1").skipReason === "scope_excluded",
            "transition pinned -> selected: manifest reflects n2 cached and n1 scope_excluded"
        );
        ok(
            (await V.getCachedVaultStats(ACCT_A)).cachedEntryCount === 1 &&
                (await V.getTrustedDeviceMeta(ACCT_A)).offlineCacheScope === "selected",
            "transition pinned -> selected: n1 evicted, only n2 remains, device_meta.offlineCacheScope === 'selected'"
        );
        ok(mock.getEntriesGetAllCalls() === 0, "transition pinned -> selected: ZERO getAll() calls on vault_entries");

        // Step 4: Transition "selected" -> empty "selected" (offline_selected_ids: [])
        downloadedIds = [];
        const settingsEmptySelected = {
            offline_cache_scope: "selected",
            offline_max_file_mb: 25,
            pinned_ids: ["n1"],
            offline_selected_ids: [],
        };
        const resEmpty = await V.syncVaultFromDrive({
            filePassword: FILE_PWD_A,
            configCipher: "cfg-A",
            settingsCipher: C.encryptVerified(JSON.stringify(settingsEmptySelected), FILE_PWD_A),
            settingsJson: settingsEmptySelected,
            accountEmail: "alice@enotesmgr.test",
            entriesList: notes,
            downloadFn,
            accountKey: ACCT_A,
        });

        ok(
            resEmpty.syncedCount === 0 &&
                resEmpty.downloadedCount === 0 &&
                resEmpty.skippedScopeCount === 4 &&
                resEmpty.skippedLargeCount === 0,
            "transition selected -> empty selected: 0 cached, 0 downloads, skippedScopeCount === 4"
        );
        ok(downloadedIds.length === 0, "empty selected: downloadFn never invoked");
        ok(
            resEmpty.manifest.entries.length === 4 &&
                resEmpty.manifest.entries.every((e) => e.cached === false && e.skipReason === "scope_excluded" && e.localKey === null),
            "empty selected: all 4 manifest entries remain listed with skipReason:'scope_excluded'"
        );
        ok((await V.getCachedVaultStats(ACCT_A)).cachedEntryCount === 0, "empty selected: all Account A blobs evicted from vault_entries");
        ok(mock.stores.get("vault_entries").data.has(acctBKey), "empty selected: Account B blob still untouched");
        ok(mock.getEntriesGetAllCalls() === 0, "empty selected: ZERO getAll() calls on vault_entries");

        // Step 5: cacheUpdatedSettings & saveTrustedConfigAndSettings & listTrustedAccounts mirror offlineCacheScope
        await V.cacheUpdatedSettings({
            filePassword: FILE_PWD_A,
            settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_scope: "pinned", pinned_ids: ["n1"] }), FILE_PWD_A),
            settingsJson: { offline_cache_scope: "pinned", pinned_ids: ["n1"] },
            accountKey: ACCT_A,
        });
        ok(
            (await V.getTrustedDeviceMeta(ACCT_A)).offlineCacheScope === "pinned",
            "cacheUpdatedSettings mirrors offlineCacheScope onto device_meta"
        );
        const accounts = await V.listTrustedAccounts();
        const acctASummary = accounts.find((a) => a.accountKey === ACCT_A);
        ok(
            acctASummary && acctASummary.offlineCacheScope === "pinned",
            "listTrustedAccounts exposes offlineCacheScope"
        );

        await V.saveTrustedConfigAndSettings({
            accountEmail: "alice@enotesmgr.test",
            filePassword: FILE_PWD_A,
            configCipher: "cfg-A",
            settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_scope: "all" }), FILE_PWD_A),
            settingsJson: { offline_cache_scope: "all" },
            accountKey: ACCT_A,
        });
        ok(
            (await V.getTrustedDeviceMeta(ACCT_A)).offlineCacheScope === "all",
            "saveTrustedConfigAndSettings mirrors offlineCacheScope onto device_meta"
        );
    }

    // ========================================================================
    // 6. #22 cacheUpsertedNote Scope Enforcement & Eviction
    // ========================================================================
    console.log("6. #22 cacheUpsertedNote: evicts out-of-scope edits (explicit & cached settingsCipher)");
    {
        const mock = createMockIndexedDB({ forbidEntriesGetAll: true });
        globalThis.indexedDB = mock.idb;

        const settingsAll = { offline_cache_scope: "all", pinned_ids: ["n1"], offline_selected_ids: ["n1"] };
        await V.syncVaultFromDrive({
            filePassword: FILE_PWD_A,
            configCipher: "cfg-upsert",
            settingsCipher: C.encryptVerified(JSON.stringify(settingsAll), FILE_PWD_A),
            settingsJson: settingsAll,
            accountEmail: "upsert@enotesmgr.test",
            entriesList: [
                { id: "n1", name: "Note 1", modifiedTime: "2026-12-26T00:00:00Z", size: 50, md5Checksum: "m1" },
                { id: "n2", name: "Note 2", modifiedTime: "2026-12-26T00:00:00Z", size: 50, md5Checksum: "m2" },
            ],
            downloadFn: async (id) => C.encryptVerified(`<p>Initial ${id}</p>`, FILE_PWD_A),
            accountKey: "primary",
        });

        const beforeManifest = await V.readDecryptedManifest(FILE_PWD_A, "primary");
        const n1OldKey = beforeManifest.entries.find((e) => e.id === "n1").localKey;
        const n2OldKey = beforeManifest.entries.find((e) => e.id === "n2").localKey;
        ok(
            mock.stores.get("vault_entries").data.has(n1OldKey) &&
                mock.stores.get("vault_entries").data.has(n2OldKey),
            "both n1 and n2 initially have cached blobs in vault_entries"
        );

        // 6a. Edit out-of-scope note n2 with explicit settingsJson (pinned: only n1) -> evicts oldLocalKey!
        const pinnedOnlyN1 = { offline_cache_scope: "pinned", pinned_ids: ["n1"], offline_max_file_mb: 25 };
        const upN2 = await V.cacheUpsertedNote({
            filePassword: FILE_PWD_A,
            entry: { id: "n2", name: "Note 2 Edited", size: 60 },
            cipher: C.encryptVerified("<p>Edited n2</p>", FILE_PWD_A),
            settingsJson: pinnedOnlyN1,
            accountKey: "primary",
        });
        ok(
            upN2 && upN2.cached === false && upN2.skipReason === "scope_excluded" && upN2.localKey === null,
            "cacheUpsertedNote marks out-of-scope edit as cached:false, skipReason:'scope_excluded', localKey:null"
        );
        ok(
            !mock.stores.get("vault_entries").data.has(n2OldKey),
            "cacheUpsertedNote deletes prior cached blob oldLocalKey for out-of-scope note"
        );
        ok(
            mock.stores.get("vault_entries").data.has(n1OldKey),
            "cacheUpsertedNote preserves in-scope n1 blob"
        );
        const midManifest = await V.readDecryptedManifest(FILE_PWD_A, "primary");
        const midN2 = midManifest.entries.find((e) => e.id === "n2");
        ok(
            midN2 && midN2.name === "Note 2 Edited" && midN2.cached === false && midN2.skipReason === "scope_excluded",
            "manifest retains updated metadata for scope-excluded note without blob"
        );

        // 6b. Edit in-scope note n1 with explicit settingsJson -> caches updated blob
        const upN1 = await V.cacheUpsertedNote({
            filePassword: FILE_PWD_A,
            entry: { id: "n1", name: "Note 1 Edited", size: 65 },
            cipher: C.encryptVerified("<p>Edited n1</p>", FILE_PWD_A),
            settingsJson: pinnedOnlyN1,
            accountKey: "primary",
        });
        ok(
            upN1 && upN1.cached === true && upN1.skipReason === null && upN1.localKey === n1OldKey,
            "cacheUpsertedNote caches in-scope note edit"
        );
        const n1CipherAfter = await V.readCachedEntryCipher(upN1.localKey, "primary");
        ok(
            C.decryptData(n1CipherAfter, FILE_PWD_A) === "<p>Edited n1</p>",
            "in-scope note blob updated in vault_entries"
        );

        // 6c. Scope check beats size-limit check in cacheUpsertedNote
        const upOversizedExcluded = await V.cacheUpsertedNote({
            filePassword: FILE_PWD_A,
            entry: { id: "n-big-excluded", name: "Big Excluded", size: 99 * 1024 * 1024 },
            cipher: C.encryptVerified("<p>Big</p>", FILE_PWD_A),
            settingsJson: pinnedOnlyN1,
            accountKey: "primary",
        });
        ok(
            upOversizedExcluded &&
                upOversizedExcluded.cached === false &&
                upOversizedExcluded.skipReason === "scope_excluded" &&
                upOversizedExcluded.localKey === null,
            "cacheUpsertedNote checks scope exclusion BEFORE size limit (skipReason:'scope_excluded')"
        );

        // 6d. Fallback to cached encrypted settingsCipher when settingsJson is omitted
        const cachedSelSettings = { offline_cache_scope: "selected", offline_selected_ids: ["n2"] };
        await V.cacheUpdatedSettings({
            filePassword: FILE_PWD_A,
            settingsCipher: C.encryptVerified(JSON.stringify(cachedSelSettings), FILE_PWD_A),
            settingsJson: cachedSelSettings,
            accountKey: "primary",
        });
        // Now n1 is out of scope according to cached settingsCipher (only n2 is selected)
        const upN1Fallback = await V.cacheUpsertedNote({
            filePassword: FILE_PWD_A,
            entry: { id: "n1", name: "Note 1 Now Excluded", size: 70 },
            cipher: C.encryptVerified("<p>Should be evicted</p>", FILE_PWD_A),
            accountKey: "primary",
        });
        ok(
            upN1Fallback &&
                upN1Fallback.cached === false &&
                upN1Fallback.skipReason === "scope_excluded" &&
                upN1Fallback.localKey === null &&
                !mock.stores.get("vault_entries").data.has(n1OldKey),
            "cacheUpsertedNote without settingsJson enforces cached encrypted settingsCipher scope & evicts oldLocalKey"
        );
        const upN2Fallback = await V.cacheUpsertedNote({
            filePassword: FILE_PWD_A,
            entry: { id: "n2", name: "Note 2 Now Included", size: 70 },
            cipher: C.encryptVerified("<p>Now cached</p>", FILE_PWD_A),
            accountKey: "primary",
        });
        ok(
            upN2Fallback &&
                upN2Fallback.cached === true &&
                upN2Fallback.skipReason === null &&
                Boolean(upN2Fallback.localKey) &&
                mock.stores.get("vault_entries").data.has(upN2Fallback.localKey),
            "cacheUpsertedNote without settingsJson caches newly in-scope note using cached settingsCipher"
        );
        ok(mock.getEntriesGetAllCalls() === 0, "cacheUpsertedNote suite never invokes getAll() on vault_entries");
    }

    // ========================================================================
    // 7. Unsupported Environment Guard (no indexedDB)
    // ========================================================================
    console.log("7. Graceful fallback when indexedDB is unavailable");
    {
        globalThis.indexedDB = undefined;
        const unsupSave = await V.saveEditDraft(
            { noteId: "n-unsup", noteName: "U", contentHtml: "<p>u</p>" },
            FILE_PWD_A
        );
        ok(unsupSave && unsupSave.saved === false && unsupSave.reason === "unsupported", "saveEditDraft returns unsupported when indexedDB is absent");
        ok((await V.loadEditDraft("n-unsup", FILE_PWD_A)) === null, "loadEditDraft returns null when indexedDB is absent");
        ok((await V.deleteEditDraft("n-unsup")) === false, "deleteEditDraft returns false when indexedDB is absent");
        ok((await V.clearEditDrafts()) === 0, "clearEditDrafts returns 0 when indexedDB is absent");
        ok(deepEq(await V.listEditDraftNoteIds(), []), "listEditDraftNoteIds returns [] when indexedDB is absent");
        const unsupStats = await V.getCachedVaultStats();
        ok(unsupStats.offlineCacheScope === "all", "getCachedVaultStats defaults offlineCacheScope to 'all' when indexedDB is absent");
    }
} finally {
    globalThis.indexedDB = origIndexedDB;
}

// ============================================================================
// Lightweight Node DOM / Range / Selection mock for noteTools.js DOM tests
// ============================================================================
function createMockDomEnv() {
    const VOID_TAGS = new Set(["br", "img", "hr", "input"]);
    const escapeHtmlText = (s) =>
        String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const escapeAttr = (s) => escapeHtmlText(s).replace(/"/g, "&quot;");

    class MockNode {
        constructor(nodeType) {
            this.nodeType = nodeType;
            this.parentNode = null;
            this.childNodes = [];
            this.ownerDocument = null;
        }
        remove() {
            if (!this.parentNode) return;
            const idx = this.parentNode.childNodes.indexOf(this);
            if (idx !== -1) this.parentNode.childNodes.splice(idx, 1);
            this.parentNode = null;
        }
        replaceWith(newNode) {
            if (!this.parentNode) return;
            const idx = this.parentNode.childNodes.indexOf(this);
            if (idx !== -1) {
                newNode.parentNode = this.parentNode;
                this.parentNode.childNodes.splice(idx, 1, newNode);
                this.parentNode = null;
            }
        }
    }

    class MockText extends MockNode {
        constructor(value, doc) {
            super(3);
            this.nodeValue = String(value);
            this.ownerDocument = doc;
        }
        get textContent() {
            return this.nodeValue;
        }
    }

    class MockComment extends MockNode {
        constructor(value, doc) {
            super(8);
            this.nodeValue = String(value);
            this.ownerDocument = doc;
        }
        get textContent() {
            return "";
        }
    }

    class MockFragment extends MockNode {
        constructor(doc) {
            super(11);
            this.ownerDocument = doc;
        }
        appendChild(child) {
            if (child.nodeType === 11) {
                for (const c of child.childNodes.slice()) this.appendChild(c);
                return child;
            }
            if (child.parentNode) child.remove();
            child.parentNode = this;
            this.childNodes.push(child);
            return child;
        }
    }

    class MockElement extends MockNode {
        constructor(tagName, attrs = {}, doc = null) {
            super(1);
            this.tagName = String(tagName).toUpperCase();
            this._attrs = new Map();
            this._classes = new Set();
            this.dataset = {};
            this.ownerDocument = doc;

            for (const [k, v] of Object.entries(attrs || {})) {
                if (v === undefined || v === null) continue;
                const valStr = String(v);
                this._attrs.set(k, valStr);
                if (k === "class") {
                    for (const cls of valStr.trim().split(/\s+/).filter(Boolean)) {
                        this._classes.add(cls);
                    }
                } else if (k.startsWith("data-")) {
                    const camel = k
                        .slice(5)
                        .replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
                    this.dataset[camel] = valStr;
                }
            }

            this.classList = {
                contains: (cls) => this._classes.has(cls),
            };
        }

        getAttribute(name) {
            return this._attrs.has(name) ? this._attrs.get(name) : null;
        }

        appendChild(child) {
            if (!child) return child;
            if (child.nodeType === 11) {
                for (const c of child.childNodes.slice()) {
                    this.appendChild(c);
                }
                return child;
            }
            if (child.parentNode) child.remove();
            child.parentNode = this;
            this.childNodes.push(child);
            return child;
        }

        contains(node) {
            let cur = node;
            while (cur) {
                if (cur === this) return true;
                cur = cur.parentNode;
            }
            return false;
        }

        get textContent() {
            return this.childNodes
                .map((c) => (c.nodeType === 3 ? c.nodeValue : c.nodeType === 1 ? c.textContent : ""))
                .join("");
        }

        get innerHTML() {
            const serialize = (node) => {
                if (node.nodeType === 3) return escapeHtmlText(node.nodeValue);
                if (node.nodeType !== 1) return "";
                const tag = node.tagName.toLowerCase();
                let attrOut = "";
                for (const [k, v] of node._attrs.entries()) {
                    attrOut += ` ${k}="${escapeAttr(v)}"`;
                }
                if (VOID_TAGS.has(tag)) return `<${tag}${attrOut}>`;
                return `<${tag}${attrOut}>${node.childNodes.map(serialize).join("")}</${tag}>`;
            };
            return this.childNodes.map(serialize).join("");
        }

        _matchesSingle(sel) {
            const s = sel.trim();
            if (!s) return false;
            if (s.startsWith(".")) return this._classes.has(s.slice(1));
            const attrMatch = /^\[([a-zA-Z0-9_-]+)="([^"]*)"\]$/.exec(s);
            if (attrMatch) return this.getAttribute(attrMatch[1]) === attrMatch[2];
            return this.tagName.toLowerCase() === s.toLowerCase();
        }

        _matches(selector) {
            return selector.split(",").some((part) => this._matchesSingle(part));
        }

        querySelectorAll(selector) {
            const out = [];
            const walk = (node) => {
                for (const child of node.childNodes) {
                    if (child.nodeType === 1) {
                        if (child._matches(selector)) out.push(child);
                        walk(child);
                    }
                }
            };
            walk(this);
            return out;
        }

        querySelector(selector) {
            return this.querySelectorAll(selector)[0] || null;
        }
    }

    const doc = {
        createElement: (tag, attrs = {}) => new MockElement(tag, attrs, doc),
        createTextNode: (text) => new MockText(text, doc),
        createComment: (text) => new MockComment(text, doc),
        createDocumentFragment: () => new MockFragment(doc),
    };

    const el = (tag, attrsOrChildren, ...rest) => {
        let attrs = {};
        let children = rest;
        if (
            attrsOrChildren &&
            typeof attrsOrChildren === "object" &&
            !(attrsOrChildren instanceof MockNode) &&
            !Array.isArray(attrsOrChildren)
        ) {
            attrs = attrsOrChildren;
        } else if (attrsOrChildren !== undefined) {
            children = [attrsOrChildren, ...rest];
        }
        const node = doc.createElement(tag, attrs);
        for (const child of children.flat()) {
            if (child === null || child === undefined) continue;
            node.appendChild(typeof child === "string" ? doc.createTextNode(child) : child);
        }
        return node;
    };

    const cloneTree = (node) => {
        if (node.nodeType === 3) return doc.createTextNode(node.nodeValue);
        if (node.nodeType === 8) return doc.createComment(node.nodeValue);
        if (node.nodeType === 11) {
            const frag = doc.createDocumentFragment();
            for (const c of node.childNodes) frag.appendChild(cloneTree(c));
            return frag;
        }
        const attrsObj = {};
        for (const [k, v] of node._attrs.entries()) attrsObj[k] = v;
        const copy = doc.createElement(node.tagName.toLowerCase(), attrsObj);
        for (const c of node.childNodes) copy.appendChild(cloneTree(c));
        return copy;
    };

    return { doc, el, text: doc.createTextNode, comment: doc.createComment, cloneTree };
}

// ============================================================================
// 8. noteTools.js: detectPreviousPasswordLabel
// ============================================================================
console.log("8. noteTools.js: detectPreviousPasswordLabel");
{
    ok(NT.detectPreviousPasswordLabel("Previous password") === true, 'matches "Previous password"');
    ok(
        NT.detectPreviousPasswordLabel("Previous password (2026-12-28)") === true,
        'matches "Previous password (2026-12-28)"'
    );
    ok(NT.detectPreviousPasswordLabel("Previous (2025-01-01)") === true, 'matches "Previous (2025-01-01)"');
    ok(NT.detectPreviousPasswordLabel("Previous") === true, 'matches bare "Previous"');
    ok(
        NT.detectPreviousPasswordLabel("PREVIOUS PASSWORD (2024-06-15)") === true &&
            NT.detectPreviousPasswordLabel("pReViOuS (2023-12-31)") === true,
        "matches case-insensitively"
    );
    ok(
        NT.detectPreviousPasswordLabel("  previous   password(2026-01-09)  ") === true,
        "trims whitespace and allows optional space before date paren"
    );

    // Negative & non-string rejections
    ok(NT.detectPreviousPasswordLabel("Password") === false, 'rejects "Password"');
    ok(NT.detectPreviousPasswordLabel("Master Password") === false, 'rejects "Master Password"');
    ok(NT.detectPreviousPasswordLabel("App Password") === false, 'rejects "App Password"');
    ok(NT.detectPreviousPasswordLabel("Previous username") === false, 'rejects "Previous username"');
    ok(NT.detectPreviousPasswordLabel("Previous email") === false, 'rejects "Previous email"');
    ok(NT.detectPreviousPasswordLabel("Previous password (2026)") === false, "rejects malformed year-only date");
    ok(NT.detectPreviousPasswordLabel("Previous password (2026-1-5)") === false, "rejects non-YYYY-MM-DD date");
    ok(NT.detectPreviousPasswordLabel("Previous password old") === false, "rejects trailing non-date words");
    ok(NT.detectPreviousPasswordLabel("My previous password") === false, "rejects prefixed label");
    ok(NT.detectPreviousPasswordLabel("") === false && NT.detectPreviousPasswordLabel("   ") === false, "rejects empty/whitespace strings");
    ok(
        NT.detectPreviousPasswordLabel(null) === false &&
            NT.detectPreviousPasswordLabel(undefined) === false &&
            NT.detectPreviousPasswordLabel(123) === false &&
            NT.detectPreviousPasswordLabel({}) === false &&
            NT.detectPreviousPasswordLabel(["Previous password"]) === false,
        "rejects null, undefined, numbers, objects, and arrays"
    );
}

// ============================================================================
// 9. noteTools.js: extractNoteHeadingsFromHtml & extractNoteHeadingsFromElement
// ============================================================================
console.log("9. noteTools.js: extractNoteHeadingsFromHtml & extractNoteHeadingsFromElement");
{
    // 9a. Happy-path HTML: h1-h4, standalone bold, markdown #..####, dividers === / ---
    const sampleHtml = [
        "<h1>Vault Overview &amp; Setup</h1>",
        "<h2>Primary Banking</h2>",
        "<h3>Wire Routing</h3>",
        "<h4>Branch Notes</h4>",
        "<h5>Ignored H5</h5>",
        "<h6>Ignored H6</h6>",
        "<p><b>Account Details</b></p>",
        "<div>  <strong>Security Settings</strong><br></div>",
        "<p># Markdown Top<br>## Markdown Second ##<br>### Markdown Third<br>#### Markdown Fourth<br>##### Ignored Fifth</p>",
        "<div>=== Emergency Contacts ===</div>",
        "<div>-- Backup Codes --</div>",
        "<p><b>Inline bold</b> followed by normal prose</p>",
        "<p><b>First Bold</b><b>Second Bold</b></p>",
        "<p>#NoSpaceNotHeading</p>",
        "<div>========</div>",
        "<div>--------</div>",
        "<div>=== --- ===</div>",
    ].join("\n");

    const extracted = NT.extractNoteHeadingsFromHtml(sampleHtml);
    ok(extracted.length === 12, `extracts exactly 12 valid headings across all 4 rules (got ${extracted.length})`);
    ok(
        deepEq(
            extracted.map((h) => [h.level, h.label, h.index]),
            [
                [1, "Vault Overview & Setup", 0],
                [2, "Primary Banking", 1],
                [3, "Wire Routing", 2],
                [4, "Branch Notes", 3],
                [2, "Account Details", 4],
                [2, "Security Settings", 5],
                [1, "Markdown Top", 6],
                [2, "Markdown Second", 7],
                [3, "Markdown Third", 8],
                [4, "Markdown Fourth", 9],
                [2, "Emergency Contacts", 10],
                [3, "Backup Codes", 11],
            ]
        ),
        "extractNoteHeadingsFromHtml preserves exact document order, levels, decoded entities, and sequential indices"
    );
    ok(
        extracted.every((h) => h.element === undefined),
        "extractNoteHeadingsFromHtml does not attach DOM element references"
    );

    // Standalone bold wrapping markdown or divider normalizes cleanly
    const boldFormatted = NT.extractNoteHeadingsFromHtml(
        "<p><b>### Bold Markdown Heading</b></p><div><strong>=== Bold Divider ===</strong></div>"
    );
    ok(
        deepEq(
            boldFormatted.map((h) => [h.level, h.label]),
            [
                [3, "Bold Markdown Heading"],
                [2, "Bold Divider"],
            ]
        ),
        "standalone bold wrapping markdown or divider uses parsed heading level and clean label"
    );

    // 9b. Negative & security/XSS cases
    const xssHtml = [
        "<script>alert(1)</script>",
        "<script># Fake Script Heading</script>",
        "<h1><script>alert(1)</script>Safe Title</h1>",
        '<img src="x" onerror="alert(1)">',
        '<h2><img src="x" onerror="alert(1)">Clean Section</h2>',
        "<style>h1 { color: red; }</style>",
        '<iframe src="https://evil.invalid"># Evil Frame</iframe>',
        "<svg><text># SVG Fake</text></svg>",
        "<noscript><h1>Hidden Noscript</h1></noscript>",
        "<!-- <h1>Commented Heading</h1> -->",
    ].join("");
    const xssHeadings = NT.extractNoteHeadingsFromHtml(xssHtml);
    ok(
        deepEq(
            xssHeadings.map((h) => [h.level, h.label]),
            [
                [1, "Safe Title"],
                [2, "Clean Section"],
            ]
        ),
        "drops script, img onerror, style, iframe, svg, noscript, and HTML comments cleanly"
    );
    ok(
        !JSON.stringify(xssHeadings).includes("alert(1)") &&
            !JSON.stringify(xssHeadings).includes("onerror") &&
            !JSON.stringify(xssHeadings).includes("Commented"),
        "zero XSS payloads or dropped subtree text leak into extracted headings"
    );

    // Secret masks, ||secret||, Password: lines, and UI chrome must NEVER leak or extract as headings
    const secretHtml = [
        '<p><b><span class="secret-mask">SuperSecretValue123</span></b></p>',
        '<h2><span class="secret-mask">HiddenOnlyHeading</span></h2>',
        '<h2>Visible Prefix <span class="secret-mask">SecretSuffix999</span></h2>',
        '<p><span class="secret-mask"># Secret Markdown Heading</span></p>',
        "<p><b>||InlineSecretToken||</b></p>",
        "<div><strong>PIN: ||9876||</strong></div>",
        "<p><b>Password: MyTopSecretPass!9</b></p>",
        "<div><strong>Master Password: hunter2</strong></div>",
        '<h3>Chrome Clean <button>Copy</button><span class="secret-copy-btn">Copy</span><span class="embed-del">x</span><span class="voice-memo-caption">Voice</span></h3>',
    ].join("");
    const secretHeadings = NT.extractNoteHeadingsFromHtml(secretHtml);
    const secretDump = JSON.stringify(secretHeadings);
    ok(
        deepEq(
            secretHeadings.map((h) => [h.level, h.label]),
            [
                [2, "Visible Prefix"],
                [3, "Chrome Clean"],
            ]
        ),
        "excludes .secret-mask, ||secret||, Password: lines, and strips UI chrome buttons from headings"
    );
    ok(
        !secretDump.includes("SuperSecretValue123") &&
            !secretDump.includes("HiddenOnlyHeading") &&
            !secretDump.includes("SecretSuffix999") &&
            !secretDump.includes("InlineSecretToken") &&
            !secretDump.includes("9876") &&
            !secretDump.includes("MyTopSecretPass") &&
            !secretDump.includes("hunter2"),
        "zero secret values leak anywhere into outline headings"
    );

    // 9c. Structural edge cases: nested tags, >80 chars, empty/whitespace/1-char, duplicate IDs, malformed/null inputs
    const nestedHtml = "<h2><b>Bold Inside H2</b></h2><h1>Outer <span><strong>Inner</strong></span></h1>";
    const nestedHeadings = NT.extractNoteHeadingsFromHtml(nestedHtml);
    ok(
        nestedHeadings.length === 2 &&
            nestedHeadings[0].label === "Bold Inside H2" &&
            nestedHeadings[1].label === "Outer Inner",
        "nested bold inside heading tags never produces duplicate headings"
    );

    const longTitle120 = "A".repeat(40) + " " + "B".repeat(40) + " " + "C".repeat(38);
    const longHtml = [
        `<h1>${longTitle120}</h1>`,
        `<div># ${longTitle120}</div>`,
        `<p><b>${"D".repeat(85)}</b></p>`,
        `<p><b>${"E".repeat(80)}</b></p>`,
    ].join("");
    const longHeadings = NT.extractNoteHeadingsFromHtml(longHtml);
    ok(
        longHeadings.length === 3 &&
            longHeadings[0].label.length <= 80 &&
            longHeadings[0].label.length === 80 &&
            longHeadings[1].label.length <= 80 &&
            longHeadings[2].label === "E".repeat(80),
        "headings > 80 chars truncate safely (<=80) for h1/markdown while standalone bold >80 chars is skipped"
    );

    const emptyAndShortHtml = [
        "<h1>   </h1>",
        "<h2>&nbsp;&nbsp;&nbsp;</h2>",
        "<p><b>   </b></p>",
        "<p><b>X</b></p>",
        "<p><b>AB</b></p>",
        "<div>#    </div>",
        "<p><b>Line 1<br>Line 2</b></p>",
        "<li><b>Bold inside list item</b></li>",
    ].join("");
    const emptyShortHeadings = NT.extractNoteHeadingsFromHtml(emptyAndShortHtml);
    ok(
        emptyShortHeadings.length === 1 && emptyShortHeadings[0].label === "AB",
        "skips empty, whitespace-only, 1-char standalone bold, multiline bold, and non-p/div bold"
    );

    const dupHeadings = NT.extractNoteHeadingsFromHtml(
        "<h2>Credentials</h2><h3>Credentials</h3><p><b>Credentials</b></p>"
    );
    const dupIds = new Set(dupHeadings.map((h) => h.id));
    ok(
        dupHeadings.length === 3 &&
            dupIds.size === 3 &&
            dupHeadings[0].id === "heading-0-credentials" &&
            dupHeadings[1].id === "heading-1-credentials" &&
            dupHeadings[2].id === "heading-2-credentials",
        "duplicate heading titles receive unique monotonic IDs"
    );

    // Malformed HTML & invalid inputs
    const malformed = NT.extractNoteHeadingsFromHtml("<!DOCTYPE html><h1>Unclosed Title<div><p>2 < 3 && 4 > 1");
    ok(
        malformed.length === 1 && malformed[0].label === "Unclosed Title",
        "handles DOCTYPE, unclosed tags, and stray < / > characters without throwing"
    );
    ok(
        deepEq(NT.extractNoteHeadingsFromHtml(""), []) &&
            deepEq(NT.extractNoteHeadingsFromHtml("   \n\t  "), []) &&
            deepEq(NT.extractNoteHeadingsFromHtml(null), []) &&
            deepEq(NT.extractNoteHeadingsFromHtml(undefined), []) &&
            deepEq(NT.extractNoteHeadingsFromHtml(12345), []) &&
            deepEq(NT.extractNoteHeadingsFromHtml({}), []),
        "extractNoteHeadingsFromHtml returns [] for empty, whitespace, null, undefined, and non-string inputs"
    );

    // 9d. Mock DOM tree tests for extractNoteHeadingsFromElement
    const dom = createMockDomEnv();
    const h1Node = dom.el("h1", "Vault Overview & Setup");
    const nestedHeadingNode = dom.el("h2", "Outer ", dom.el("h3", "NestedH3"), " ", dom.el("b", "Bold"));
    const boldPNode = dom.el("p", dom.el("b", "Standalone Bold"));
    const boldDivNode = dom.el("div", "  ", dom.el("strong", "Div Strong"), dom.el("br"));
    const mdDivNode = dom.el("div", "# Live Markdown\n--- Dash Divider ---");
    const runtimeHeadingNode = dom.el(
        "h3",
        "Server ",
        dom.el("span", { "data-smart-runtime": "1", "data-raw": "https://vault.example" }, "Rendered Link")
    );
    const secretMaskBoldNode = dom.el("p", dom.el("b", dom.el("span", { class: "secret-mask" }, "DoNotLeak")));
    const secretPipeBoldNode = dom.el("p", dom.el("b", "||DoNotLeakPipe||"));
    const pwdBoldNode = dom.el("p", dom.el("b", "Password: SecretValue!"));
    const scriptNode = dom.el("script", "alert(1)");
    const imgNode = dom.el("img", { src: "x", onerror: "alert(1)" });
    const h2WithSecret = dom.el(
        "h2",
        "Clean ",
        dom.el("span", { class: "secret-mask" }, "TopSecretDOM"),
        dom.el("button", "Copy")
    );
    const shortBoldNode = dom.el("p", dom.el("b", "Z"));

    const editorRoot = dom.el(
        "div",
        { id: "editor" },
        dom.comment("ignored comment"),
        h1Node,
        nestedHeadingNode,
        boldPNode,
        boldDivNode,
        mdDivNode,
        runtimeHeadingNode,
        secretMaskBoldNode,
        secretPipeBoldNode,
        pwdBoldNode,
        scriptNode,
        imgNode,
        h2WithSecret,
        shortBoldNode
    );

    const domHeadings = NT.extractNoteHeadingsFromElement(editorRoot);
    ok(domHeadings.length === 8, `extractNoteHeadingsFromElement extracts 8 valid DOM headings (got ${domHeadings.length})`);
    ok(
        deepEq(
            domHeadings.map((h) => [h.level, h.label]),
            [
                [1, "Vault Overview & Setup"],
                [2, "Outer NestedH3 Bold"],
                [2, "Standalone Bold"],
                [2, "Div Strong"],
                [1, "Live Markdown"],
                [3, "Dash Divider"],
                [3, "Server https://vault.example"],
                [2, "Clean"],
            ]
        ),
        "extractNoteHeadingsFromElement handles h1-h4, nested heading dedup, bold, markdown, dividers, runtime data-raw, and secret stripping"
    );
    ok(
        domHeadings[0].element === h1Node &&
            domHeadings[1].element === nestedHeadingNode &&
            domHeadings[2].element === boldPNode &&
            domHeadings[3].element === boldDivNode &&
            domHeadings[4].element === mdDivNode &&
            domHeadings[6].element === runtimeHeadingNode &&
            domHeadings[7].element === h2WithSecret,
        "extractNoteHeadingsFromElement attaches exact live DOM element references for scroll navigation"
    );
    const domDump = JSON.stringify(domHeadings.map(({ id, label, level, index }) => ({ id, label, level, index })));
    ok(
        !domDump.includes("DoNotLeak") &&
            !domDump.includes("TopSecretDOM") &&
            !domDump.includes("SecretValue") &&
            !domDump.includes("alert(1)"),
        "extractNoteHeadingsFromElement leaks zero secrets or script payloads"
    );

    // HTML vs DOM parity check on an identical multi-rule structure
    const parityHtml = "<h1>Alpha</h1><p><b>Beta</b></p><div>## Gamma<br>=== Delta ===</div>";
    const parityDom = dom.el(
        "div",
        dom.el("h1", "Alpha"),
        dom.el("p", dom.el("b", "Beta")),
        dom.el("div", "## Gamma", dom.el("br"), "=== Delta ===")
    );
    const stripEl = (arr) => arr.map(({ id, label, level, index }) => ({ id, label, level, index }));
    ok(
        deepEq(NT.extractNoteHeadingsFromHtml(parityHtml), stripEl(NT.extractNoteHeadingsFromElement(parityDom))),
        "extractNoteHeadingsFromHtml and extractNoteHeadingsFromElement achieve 100% output parity"
    );

    // Invalid inputs for extractNoteHeadingsFromElement
    ok(
        deepEq(NT.extractNoteHeadingsFromElement(null), []) &&
            deepEq(NT.extractNoteHeadingsFromElement(undefined), []) &&
            deepEq(NT.extractNoteHeadingsFromElement("<h1>String</h1>"), []) &&
            deepEq(NT.extractNoteHeadingsFromElement({}), []) &&
            deepEq(NT.extractNoteHeadingsFromElement(dom.text("# Just text")), []),
        "extractNoteHeadingsFromElement returns [] for null, undefined, primitives, plain objects, and non-element nodes"
    );
}

// ============================================================================
// 10. noteTools.js: buildDuplicateNoteName
// ============================================================================
console.log("10. noteTools.js: buildDuplicateNoteName");
{
    ok(NT.buildDuplicateNoteName("Bank", []) === "Bank (copy)", '"Bank" -> "Bank (copy)"');
    ok(
        NT.buildDuplicateNoteName("Bank", ["Bank", "Bank (copy)"]) === "Bank (copy 2)",
        '"Bank" with "Bank (copy)" -> "Bank (copy 2)"'
    );
    ok(
        NT.buildDuplicateNoteName("Bank", ["Bank", "Bank (copy)", "Bank (copy 2)"]) === "Bank (copy 3)",
        '"Bank" with copy & copy 2 -> "Bank (copy 3)"'
    );
    ok(
        NT.buildDuplicateNoteName("Bank", ["bank (copy)"]) === "Bank (copy 2)",
        'case-insensitive collision: "bank (copy)" -> "Bank (copy 2)"'
    );
    ok(
        NT.buildDuplicateNoteName("Bank", ["BANK (COPY)", "bAnK (cOpY 2)"]) === "Bank (copy 3)",
        "case-insensitive multi-collision advances cleanly to (copy 3)"
    );
    ok(
        NT.buildDuplicateNoteName("Bank (copy)", ["Bank", "Bank (copy)"]) === "Bank (copy 2)",
        're-copying "Bank (copy)" produces "Bank (copy 2)" instead of nested suffix'
    );
    ok(
        NT.buildDuplicateNoteName("Bank (copy 2)", ["Bank", "Bank (copy)", "Bank (copy 2)"]) === "Bank (copy 3)",
        're-copying "Bank (copy 2)" strips suffix cleanly -> "Bank (copy 3)"'
    );
    ok(
        NT.buildDuplicateNoteName("Bank (copy 2)", []) === "Bank (copy)",
        're-copying "Bank (copy 2)" into empty vault strips suffix -> "Bank (copy)"'
    );
    ok(
        NT.buildDuplicateNoteName("Bank (copy) (copy 2)", []) === "Bank (copy)",
        "strips multiple stacked legacy (copy) suffixes cleanly"
    );
    ok(
        NT.buildDuplicateNoteName("Bank", [{ name: "Bank (copy)" }, { name: "Bank (copy 2)" }]) === "Bank (copy 3)",
        "accepts entry objects with .name property"
    );
    ok(
        NT.buildDuplicateNoteName("Bank", new Set(["bank (copy)"])) === "Bank (copy 2)",
        "accepts Set iterables for existingNames"
    );
    ok(
        NT.buildDuplicateNoteName("  Bank  ", null) === "Bank (copy)",
        "trims baseName whitespace and handles null existingNames safely"
    );
    ok(
        NT.buildDuplicateNoteName("", []) === "Untitled (copy)" &&
            NT.buildDuplicateNoteName("   ", ["untitled (copy)"]) === "Untitled (copy 2)" &&
            NT.buildDuplicateNoteName(null, []) === "Untitled (copy)" &&
            NT.buildDuplicateNoteName(undefined, []) === "Untitled (copy)" &&
            NT.buildDuplicateNoteName(42, []) === "Untitled (copy)",
        'empty, whitespace, and non-string baseName fall back cleanly to "Untitled (copy)"'
    );
}

// ============================================================================
// 11. noteTools.js: extractSelectedHtmlFragment
// ============================================================================
console.log("11. noteTools.js: extractSelectedHtmlFragment");
{
    const origWindow = globalThis.window;
    const origDocument = globalThis.document;

    try {
        const dom = createMockDomEnv();
        globalThis.document = dom.doc;

        const insideText = dom.text("Important snippet");
        const insideP = dom.el("p", insideText);
        const editorEl = dom.el("div", { id: "editor" }, insideP);
        const outsideText = dom.text("Outside text");
        const outsideEl = dom.el("div", { id: "sidebar" }, outsideText);

        const makeRange = ({
            startContainer = insideText,
            endContainer = insideText,
            commonAncestorContainer = insideP,
            collapsed = false,
            nodes = [dom.el("p", "Important snippet")],
        } = {}) => {
            const range = {
                startContainer,
                endContainer,
                commonAncestorContainer,
                collapsed,
                cloneContents() {
                    const frag = dom.doc.createDocumentFragment();
                    for (const n of nodes) frag.appendChild(dom.cloneTree(n));
                    return frag;
                },
                cloneRange() {
                    return { ...range, cloned: true };
                },
            };
            return range;
        };

        let mockSelection = null;
        globalThis.window = {
            getSelection: () => mockSelection,
        };

        // 11a. Valid selection inside editorEl with sanitizeFn
        const validRange = makeRange();
        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () => validRange,
        };
        let sanitizerSaw = null;
        const validRes = NT.extractSelectedHtmlFragment(editorEl, (dirty) => {
            sanitizerSaw = dirty;
            return `<section>${dirty}</section>`;
        });
        ok(
            validRes !== null &&
                sanitizerSaw === "<p>Important snippet</p>" &&
                validRes.html === "<section><p>Important snippet</p></section>" &&
                validRes.text === "Important snippet" &&
                validRes.range !== validRange &&
                validRes.range.cloned === true,
            "valid selection inside editor returns sanitized { html, text, range } with cloned Range"
        );

        // 11b. Strips [data-smart-runtime="1"] wrappers (both with & without data-raw) and chrome elements
        const runtimeNodeWithRaw = dom.el(
            "span",
            { "data-smart-runtime": "1", "data-raw": "https://portal.example/login" },
            "Portal Link"
        );
        const runtimeNodeNoRaw = dom.el(
            "span",
            { "data-smart-runtime": "1" },
            "Fallback Raw"
        );
        const mixedNode = dom.el(
            "div",
            "Visit ",
            runtimeNodeWithRaw,
            " and ",
            runtimeNodeNoRaw,
            dom.el("button", { class: "secret-copy-btn" }, "Copy"),
            dom.el("span", { class: "embed-del" }, "Delete"),
            dom.el("span", { class: "voice-memo-caption" }, "Voice 0:12"),
            dom.el("button", "Action")
        );
        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () => makeRange({ nodes: [mixedNode] }),
        };
        const runtimeRes = NT.extractSelectedHtmlFragment(editorEl, (h) => h);
        ok(
            runtimeRes !== null &&
                runtimeRes.html === "<div>Visit https://portal.example/login and Fallback Raw</div>" &&
                runtimeRes.text === "Visit https://portal.example/login and Fallback Raw" &&
                !runtimeRes.html.includes("data-smart-runtime") &&
                !runtimeRes.html.includes("secret-copy-btn") &&
                !runtimeRes.html.includes("embed-del") &&
                !runtimeRes.html.includes("voice-memo-caption") &&
                !runtimeRes.html.includes("<button"),
            'strips [data-smart-runtime="1"] wrappers back to raw text and removes ephemeral chrome before sanitizing'
        );

        // 11c. Media-only selection (<img>) without text succeeds
        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () =>
                makeRange({ nodes: [dom.el("img", { src: "data:image/png;base64,iVBORw0KGgo=" })] }),
        };
        const mediaRes = NT.extractSelectedHtmlFragment(editorEl, (h) => h);
        ok(
            mediaRes !== null && mediaRes.text === "" && mediaRes.html.includes("<img "),
            "allows media-only selection (<img>) even when textContent is empty"
        );

        // 11d. Works when sanitizeFn is omitted
        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () => makeRange({ nodes: [dom.el("p", "Unsanitized pass-through")] }),
        };
        const noSanRes = NT.extractSelectedHtmlFragment(editorEl);
        ok(
            noSanRes !== null && noSanRes.html === "<p>Unsanitized pass-through</p>",
            "extractSelectedHtmlFragment works cleanly when sanitizeFn is omitted"
        );

        // 11e. Refuses collapsed selections, empty selections, null selection
        mockSelection = null;
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses null selection");

        mockSelection = { rangeCount: 0, isCollapsed: false, getRangeAt: () => validRange };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses selection with rangeCount === 0");

        mockSelection = { rangeCount: 1, isCollapsed: true, getRangeAt: () => validRange };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses collapsed selection (sel.isCollapsed)");

        mockSelection = { rangeCount: 1, isCollapsed: false, getRangeAt: () => makeRange({ collapsed: true }) };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses collapsed range (range.collapsed)");

        // 11f. Refuses selections outside editorEl (fully outside or partially bleeding outside)
        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () =>
                makeRange({
                    startContainer: outsideText,
                    endContainer: outsideText,
                    commonAncestorContainer: outsideEl,
                }),
        };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses selection completely outside editorEl");

        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () =>
                makeRange({
                    startContainer: outsideText,
                    endContainer: insideText,
                    commonAncestorContainer: editorEl,
                }),
        };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses selection whose startContainer is outside editorEl");

        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () =>
                makeRange({
                    startContainer: insideText,
                    endContainer: outsideText,
                    commonAncestorContainer: editorEl,
                }),
        };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses selection whose endContainer is outside editorEl");

        // 11g. Refuses whitespace-only, NBSP-only, or chrome-only selections
        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () => makeRange({ nodes: [dom.el("p", "   \n\t\u00a0  ")] }),
        };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses whitespace & NBSP-only selection");

        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () => makeRange({ nodes: [dom.el("button", { class: "secret-copy-btn" }, "Copy")] }),
        };
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses selection containing only stripped UI chrome");

        // 11h. Refuses when sanitizeFn yields empty string, whitespace, non-string, or empty tags
        mockSelection = {
            rangeCount: 1,
            isCollapsed: false,
            getRangeAt: () => makeRange({ nodes: [dom.el("p", "Only dangerous script")] }),
        };
        ok(NT.extractSelectedHtmlFragment(editorEl, () => "") === null, "refuses when sanitizeFn returns empty string");
        ok(NT.extractSelectedHtmlFragment(editorEl, () => "   \n ") === null, "refuses when sanitizeFn returns whitespace");
        ok(NT.extractSelectedHtmlFragment(editorEl, () => null) === null, "refuses when sanitizeFn returns non-string");
        ok(
            NT.extractSelectedHtmlFragment(editorEl, () => "<div><span></span><br></div>") === null,
            "refuses when sanitizeFn strips content down to empty tags"
        );

        // 11i. Refuses missing editorEl or missing window
        ok(NT.extractSelectedHtmlFragment(null, (h) => h) === null, "refuses null editorEl");
        ok(NT.extractSelectedHtmlFragment({}, (h) => h) === null, "refuses editorEl without .contains()");
        globalThis.window = undefined;
        ok(NT.extractSelectedHtmlFragment(editorEl, (h) => h) === null, "refuses cleanly when window is undefined");
    } finally {
        globalThis.window = origWindow;
        globalThis.document = origDocument;
    }
}

// ============================================================================
// 12. noteTools.js: resolveNoteSortOrder & sortVaultEntries
// ============================================================================
console.log("12. noteTools.js: resolveNoteSortOrder & sortVaultEntries");
{
    ok(NT.DEFAULT_NOTE_SORT_ORDER === "alpha", 'DEFAULT_NOTE_SORT_ORDER is "alpha"');
    ok(
        deepEq(NT.VALID_NOTE_SORT_ORDERS, ["alpha", "modified", "recent"]) &&
            Object.isFrozen(NT.VALID_NOTE_SORT_ORDERS),
        'VALID_NOTE_SORT_ORDERS is frozen ["alpha", "modified", "recent"]'
    );

    ok(NT.resolveNoteSortOrder({ note_sort_order: "alpha" }) === "alpha", 'resolveNoteSortOrder accepts "alpha"');
    ok(NT.resolveNoteSortOrder({ note_sort_order: "modified" }) === "modified", 'resolveNoteSortOrder accepts "modified"');
    ok(NT.resolveNoteSortOrder({ note_sort_order: "recent" }) === "recent", 'resolveNoteSortOrder accepts "recent"');
    ok(
        NT.resolveNoteSortOrder({ note_sort_order: "  MODIFIED  " }) === "modified",
        "resolveNoteSortOrder trims and lowercases valid values"
    );
    ok(
        NT.resolveNoteSortOrder({ note_sort: "recent" }) === "recent" &&
            NT.resolveNoteSortOrder({ sort_order: "modified" }) === "modified" &&
            NT.resolveNoteSortOrder({ note_sort_order: "alpha", note_sort: "recent" }) === "alpha",
        "resolveNoteSortOrder supports legacy fallback keys with note_sort_order precedence"
    );
    ok(
        NT.resolveNoteSortOrder(null) === "alpha" &&
            NT.resolveNoteSortOrder(undefined) === "alpha" &&
            NT.resolveNoteSortOrder({}) === "alpha" &&
            NT.resolveNoteSortOrder({ note_sort_order: "newest" }) === "alpha" &&
            NT.resolveNoteSortOrder({ note_sort_order: "" }) === "alpha" &&
            NT.resolveNoteSortOrder({ note_sort_order: 123 }) === "alpha" &&
            NT.resolveNoteSortOrder("modified") === "alpha",
        'resolveNoteSortOrder falls back safely to "alpha" on unknown or invalid inputs'
    );

    const entries = [
        { id: "n-charlie", name: "Charlie", modifiedTime: "2026-12-20T10:00:00Z" },
        { id: "n-alpha", name: "alpha", meta: { DateTimeModified: "2026-12-28T09:00:00Z" } },
        { id: "n-beta", name: "Beta", appProperties: { DateTimeModified: "2026-12-25T12:00:00Z" } },
        { id: "n-nodate-z", name: "Zebra NoDate" },
        { id: "n-nodate-a", name: "Aardvark NoDate", modifiedTime: "not-a-date" },
        { id: "n-created", name: "Created Fallback", meta: { DateTimeCreated: "2026-12-22T00:00:00Z" } },
    ];
    const snapshotIds = entries.map((e) => e.id);

    // Alpha order (no pins)
    const sortedAlpha = NT.sortVaultEntries(entries, { order: "alpha" });
    ok(sortedAlpha !== entries, "sortVaultEntries returns a brand-new array");
    ok(deepEq(entries.map((e) => e.id), snapshotIds), "sortVaultEntries does NOT mutate the original array");
    ok(
        deepEq(
            sortedAlpha.map((e) => e.id),
            ["n-nodate-a", "n-alpha", "n-beta", "n-charlie", "n-created", "n-nodate-z"]
        ),
        'order="alpha" sorts case-insensitively'
    );

    // Modified order (newest first, missing/invalid dates last with alpha tie-break)
    const sortedMod = NT.sortVaultEntries(entries, { order: "modified" });
    ok(
        deepEq(
            sortedMod.map((e) => e.id),
            ["n-alpha", "n-beta", "n-created", "n-charlie", "n-nodate-a", "n-nodate-z"]
        ),
        'order="modified" sorts newest first across meta/appProperties/modifiedTime/DateTimeCreated and puts missing dates last'
    );

    // Recent order (recentIds first in order, ignoring dupes/invalid, then modified desc)
    const sortedRecent = NT.sortVaultEntries(entries, {
        order: "recent",
        recentIds: ["n-charlie", null, "n-nodate-z", "n-charlie", ""],
    });
    ok(
        deepEq(
            sortedRecent.map((e) => e.id),
            ["n-charlie", "n-nodate-z", "n-alpha", "n-beta", "n-created", "n-nodate-a"]
        ),
        'order="recent" ranks recentIds first (deduped) and falls back to modified desc for unvisited notes'
    );

    // Pinned entries ALWAYS stay above unpinned in alpha, modified, AND recent
    const pinnedAlpha = NT.sortVaultEntries(entries, {
        order: "alpha",
        pinnedIds: ["n-nodate-z", "n-charlie"],
    });
    ok(
        deepEq(
            pinnedAlpha.slice(0, 2).map((e) => e.id),
            ["n-charlie", "n-nodate-z"]
        ) && pinnedAlpha.length === entries.length,
        'pinned entries always sort above unpinned in order="alpha" (sorted alphabetically within pinned group)'
    );

    const pinnedMod = NT.sortVaultEntries(entries, {
        order: "modified",
        pinnedIds: new Set(["n-nodate-z", "n-charlie"]),
    });
    ok(
        deepEq(
            pinnedMod.slice(0, 2).map((e) => e.id),
            ["n-charlie", "n-nodate-z"]
        ) && pinnedMod[2].id === "n-alpha",
        'pinned entries (Set) always sort above unpinned in order="modified"'
    );

    const pinnedRecent = NT.sortVaultEntries(entries, {
        order: "recent",
        pinnedIds: ["n-nodate-z", "n-beta"],
        recentIds: ["n-alpha", "n-nodate-z", "n-beta"],
    });
    ok(
        deepEq(
            pinnedRecent.slice(0, 3).map((e) => e.id),
            ["n-nodate-z", "n-beta", "n-alpha"]
        ),
        'pinned entries always sort above unpinned even when an unpinned note is more recent in order="recent"'
    );

    // Unknown order fallback, duplicate titles, missing names, non-array files
    const sortedUnknown = NT.sortVaultEntries(entries, { order: "bogus" });
    ok(
        deepEq(sortedUnknown.map((e) => e.id), sortedAlpha.map((e) => e.id)),
        'unknown sort order falls back safely to "alpha"'
    );
    const dupTitles = [
        { id: "d1", name: "Same", modifiedTime: "2026-01-01T00:00:00Z" },
        { id: "d2", name: "Same", modifiedTime: "2026-01-02T00:00:00Z" },
        { id: "d3" },
    ];
    const sortedDups = NT.sortVaultEntries(dupTitles, { order: "modified" });
    ok(
        deepEq(sortedDups.map((e) => e.id), ["d2", "d1", "d3"]),
        "handles duplicate titles and entries with missing name/date cleanly"
    );
    ok(
        deepEq(NT.sortVaultEntries(null), []) &&
            deepEq(NT.sortVaultEntries(undefined), []) &&
            deepEq(NT.sortVaultEntries("not-an-array"), []),
        "sortVaultEntries returns [] for non-array input"
    );
}

// ============================================================================
// 13. noteTools.js: buildLoginRelaySequence
// ============================================================================
console.log("13. noteTools.js: buildLoginRelaySequence");
{
    // 13a. Full 3-step Username -> Password -> TOTP while skipping Previous password, non-password secrets & URLs
    const fullRows = [
        { index: 0, label: "Website", value: "https://bank.example.com/login", isSecret: false },
        { index: 1, label: "Previous password (2026-12-28)", value: "OldPwd!2025", isSecret: true },
        { index: 2, label: "Previous password", value: "AncientPwd!2024", isSecret: true },
        { index: 3, label: "Previous (2025-01-01)", value: "LegacyPwd!2023", isSecret: true },
        { index: 4, label: "Recovery Code", value: "REC-9988-7766", isSecret: true },
        { index: 5, label: "Card PIN", value: "4321", isSecret: true },
        { index: 6, label: "Credit Card", value: "4111 1111 1111 1111", isSecret: true },
        { index: 7, label: "Login URL", value: "https://auth.example.com", isSecret: false },
        { index: 8, label: "Username", value: "alice@enotesmgr.test", isSecret: false },
        { index: 9, label: "Password", value: "ActiveStrong!2026", isSecret: true },
        {
            index: 10,
            label: "2FA",
            value: "otpauth://totp/Acme:alice@enotesmgr.test?secret=JBSWY3DPEHPK3PXP&issuer=Acme",
            isTotp: true,
        },
    ];

    const fullRelay = NT.buildLoginRelaySequence(fullRows);
    ok(
        deepEq(fullRelay.steps, [
            { role: "username", rowIndex: 8, label: "Username" },
            { role: "password", rowIndex: 9, label: "Password" },
            { role: "totp", rowIndex: 10, label: "2FA" },
        ]),
        "3-step relay picks Username -> Password -> TOTP while skipping URLs, Previous password (*), Recovery Code, Card PIN, and Credit Card"
    );
    ok(
        deepEq(fullRelay.getNextAfter(8), { role: "password", rowIndex: 9, label: "Password" }),
        "getNextAfter(userIdx) advances to Password step"
    );
    ok(
        deepEq(fullRelay.getNextAfter(9), { role: "totp", rowIndex: 10, label: "2FA" }),
        "getNextAfter(passIdx) advances to TOTP step"
    );
    ok(fullRelay.getNextAfter(10) === null, "getNextAfter(totpIdx) returns null at end of relay");
    ok(
        fullRelay.getNextAfter(0) === null &&
            fullRelay.getNextAfter(1) === null &&
            fullRelay.getNextAfter(99) === null &&
            fullRelay.getNextAfter("8") === null &&
            fullRelay.getNextAfter(NaN) === null &&
            fullRelay.getNextAfter(8.5) === null &&
            fullRelay.getNextAfter(null) === null,
        "getNextAfter returns null for non-step indices and invalid arguments"
    );

    // 13b. Placeholder bullets skipped; URL value under Username label skipped; secret fallback skips non-password labels
    const edgeRows = [
        { index: 0, label: "Account Name", value: "https://not-a-username.example", isSecret: false },
        { index: 1, label: "Email", value: "bob@enotesmgr.test", isSecret: false },
        { index: 2, label: "Password", value: "••••••", isSecret: true },
        { index: 3, label: "Backup Code", value: "BCK-1122-3344", isSecret: true },
        { index: 4, label: "Passport", value: "P12345678", isSecret: true },
        { index: 5, label: "CVV", value: "999", isSecret: true },
        { index: 6, label: "App Password", value: "RealAppPass!99", isSecret: true },
    ];
    const edgeRelay = NT.buildLoginRelaySequence(edgeRows);
    ok(
        deepEq(edgeRelay.steps, [
            { role: "username", rowIndex: 1, label: "Email" },
            { role: "password", rowIndex: 6, label: "App Password" },
        ]),
        "skips URL-valued username, placeholder bullet passwords, Backup Code, Passport, and CVV"
    );

    // 13c. main.js extractQuickCopyLines() shape + auto-detected TOTP via parseTotpLine (no explicit isTotp flag)
    const quickCopyRows = [
        { kind: "kv", label: "Login ID", value: "dev_ops", fullText: "Login ID: dev_ops", valueMasked: false, hasSecret: false },
        { kind: "kv", label: "Master Password", value: "S3cur3#Relay", fullText: "Master Password: S3cur3#Relay", valueMasked: true, hasSecret: true },
        {
            kind: "line",
            label: "",
            value: "otpauth://totp/Cloud:dev_ops?secret=JBSWY3DPEHPK3PXP&issuer=Cloud",
            fullText: "otpauth://totp/Cloud:dev_ops?secret=JBSWY3DPEHPK3PXP&issuer=Cloud",
            valueMasked: false,
            hasSecret: false,
        },
    ];
    const qcRelay = NT.buildLoginRelaySequence(quickCopyRows);
    ok(
        qcRelay.steps.length === 3 &&
            qcRelay.steps[0].rowIndex === 0 &&
            qcRelay.steps[1].rowIndex === 1 &&
            qcRelay.steps[2].rowIndex === 2 &&
            qcRelay.steps[2].role === "totp" &&
            qcRelay.steps[2].label.includes("Cloud"),
        "supports extractQuickCopyLines() shape and auto-detects raw otpauth:// TOTP row with issuer label"
    );

    // 13d. 2-step Username -> Password (no TOTP)
    const twoStepUserPass = NT.buildLoginRelaySequence([
        { index: 0, label: "User ID", value: "u1001", isSecret: false },
        { index: 1, label: "Passphrase", value: "correct-horse-battery", isSecret: true },
    ]);
    ok(
        deepEq(twoStepUserPass.steps, [
            { role: "username", rowIndex: 0, label: "User ID" },
            { role: "password", rowIndex: 1, label: "Passphrase" },
        ]) &&
            twoStepUserPass.getNextAfter(0)?.rowIndex === 1 &&
            twoStepUserPass.getNextAfter(1) === null,
        "2-step Username -> Password relay works cleanly without TOTP"
    );

    // 13e. 2-step Password -> TOTP (no Username)
    const twoStepPassTotp = NT.buildLoginRelaySequence([
        { index: 0, label: "Website", value: "https://admin.example", isSecret: false },
        { index: 1, label: "Password", value: "RootPass!42", isSecret: true },
        { index: 2, label: "", raw: "2FA: JBSWY3DPEHPK3PXP", isSecret: false },
    ]);
    ok(
        twoStepPassTotp.steps.length === 2 &&
            twoStepPassTotp.steps[0].role === "password" &&
            twoStepPassTotp.steps[0].rowIndex === 1 &&
            twoStepPassTotp.steps[1].role === "totp" &&
            twoStepPassTotp.steps[1].rowIndex === 2 &&
            twoStepPassTotp.getNextAfter(1)?.rowIndex === 2 &&
            twoStepPassTotp.getNextAfter(2) === null,
        "2-step Password -> TOTP relay works cleanly without Username"
    );

    // 13f. Unlabeled secret fallback (picks secret when no explicit password label exists, still skips excluded labels)
    const fallbackSecretRelay = NT.buildLoginRelaySequence([
        { index: 0, label: "Username", value: "carol", isSecret: false },
        { index: 1, label: "Previous password (2026-01-01)", value: "OldSecret", isSecret: true },
        { index: 2, label: "Recovery Code", value: "REC-0000", isSecret: true },
        { index: 3, label: "", value: "InlineSecretValue", isSecret: true },
    ]);
    ok(
        deepEq(fallbackSecretRelay.steps, [
            { role: "username", rowIndex: 0, label: "Username" },
            { role: "password", rowIndex: 3, label: "Password" },
        ]),
        "unlabeled secret row serves as password fallback while still skipping Previous password and Recovery Code"
    );

    // 13g. Graceful empty / invalid inputs
    const noComboRelay = NT.buildLoginRelaySequence([
        { index: 0, label: "Website", value: "https://example.com" },
        { index: 1, label: "Previous password (2026-12-28)", value: "OldPwd!1", isSecret: true },
        { index: 2, label: "Recovery Code", value: "AAAA-BBBB", isSecret: true },
        { index: 3, label: "Credit Card", value: "4111-1111-1111-1111", isSecret: true },
        { index: 4, label: "Notes", value: "Just a plain note line", isSecret: false },
    ]);
    ok(
        deepEq(noComboRelay.steps, []) && noComboRelay.getNextAfter(0) === null,
        "returns empty steps and null getNextAfter when no login combo rows exist"
    );
    for (const badInput of [[], null, undefined, "invalid", 42, [null, 123, {}]]) {
        const res = NT.buildLoginRelaySequence(badInput);
        ok(
            Array.isArray(res.steps) && res.steps.length === 0 && res.getNextAfter(0) === null,
            `buildLoginRelaySequence handles invalid/empty input ${JSON.stringify(badInput)} gracefully`
        );
    }
}

// ============================================================================
// 14. Parallel Sync Pool, RAM Cap, Adaptive 429, Batched IDB & Drive Timeouts
// ============================================================================
console.log("14. Parallel sync pool, size-aware RAM cap, adaptive 429, batched IDB, rollback & drive.js timeouts");
{
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const syncOrigIndexedDB = globalThis.indexedDB;
    try {
        // 14a. Parallel speedup, bounded concurrency (<= 6), exact dispatch/manifest order, monotonic onProgress
        {
            const mock = createMockIndexedDB({ forbidEntriesGetAll: true });
            globalThis.indexedDB = mock.idb;

            const noteCount = 18;
            const ciphers = new Map();
            const entries = [];
            for (let i = 1; i <= noteCount; i++) {
                const id = `n${i}`;
                const c = C.encryptVerified(`<p>Parallel note ${i}</p>`, FILE_PWD_A);
                ciphers.set(id, c);
                entries.push({
                    id,
                    name: `Note ${i}`,
                    modifiedTime: `2026-12-28T00:${String(i).padStart(2, "0")}:00Z`,
                    size: c.length,
                    md5Checksum: `md5-${id}`,
                });
            }

            let active = 0;
            let peakConcurrency = 0;
            const dispatchedIds = [];
            const progressDone = [];
            let downloadStartMs = 0;
            let downloadEndMs = 0;

            const res = await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: FILE_PWD_A,
                configCipher: "cfg-par-1",
                settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_A),
                settingsJson: { offline_cache_ttl_days: 30 },
                accountEmail: "par@enotesmgr.test",
                entriesList: entries,
                downloadFn: async (id) => {
                    if (downloadStartMs === 0) downloadStartMs = Date.now();
                    dispatchedIds.push(id);
                    active++;
                    if (active > peakConcurrency) peakConcurrency = active;
                    await sleep(40);
                    active--;
                    downloadEndMs = Date.now();
                    return ciphers.get(id);
                },
                onProgress: ({ done, total }) => {
                    if (total === noteCount) progressDone.push(done);
                },
            });
            const downloadElapsedMs = downloadEndMs - downloadStartMs;
            const expectedIds = Array.from({ length: noteCount }, (_, i) => `n${i + 1}`);
            const expectedDone = Array.from({ length: noteCount }, (_, i) => i + 1);

            ok(
                peakConcurrency >= 4 && peakConcurrency <= V.SYNC_MAX_CONCURRENCY,
                `18-note parallel sync ran bounded concurrency (peak=${peakConcurrency}, cap=${V.SYNC_MAX_CONCURRENCY})`
            );
            ok(
                downloadElapsedMs < 350,
                `18 notes @ 40ms latency downloaded in ${downloadElapsedMs}ms (~${(720 / Math.max(1, downloadElapsedMs)).toFixed(1)}x faster than 720ms serial floor)`
            );
            ok(
                deepEq(dispatchedIds, expectedIds),
                "parallel sync dispatches downloads in strict original index order (n1..n18)"
            );
            ok(
                deepEq(res.manifest.entries.map((e) => e.id), expectedIds),
                "parallel sync preserves exact original manifest entry order (n1..n18)"
            );
            ok(
                deepEq(progressDone, expectedDone),
                "onProgress fires strictly monotonically 1..18"
            );
            ok(
                res.syncedCount === noteCount &&
                    res.downloadedCount === noteCount &&
                    res.partialFailures === 0 &&
                    mock.getOpenCalls() === 1 &&
                    mock.getEntriesGetAllCalls() === 0 &&
                    mock.getEntriesCursorCalls() >= 1 &&
                    mock.getEntriesWriteTxCalls() <= 6,
                `18-note sync reused 1 IDB connection (opens=${mock.getOpenCalls()}), batched vault_entries writes (txs=${mock.getEntriesWriteTxCalls()}), 0 getAll()`
            );
        }

        // 14b. Size-aware RAM budget, medium cap (<= 2), large (> 4 MiB) exclusivity & zero deadlock on 18 MiB > 14 MiB cap
        {
            const mock = createMockIndexedDB({ forbidEntriesGetAll: true });
            globalThis.indexedDB = mock.idb;

            const KB = 1024;
            const MB = 1024 * 1024;
            const mixedSpecs = [
                { id: "s1", size: 100 * KB },
                { id: "s2", size: 100 * KB },
                { id: "s3", size: 100 * KB },
                { id: "m1", size: 2 * MB },
                { id: "m2", size: 2 * MB },
                { id: "m3", size: 2 * MB },
                { id: "l1", size: 6 * MB },
                { id: "h1", size: 18 * MB }, // > SYNC_MAX_INFLIGHT_BYTES (14 MiB) — must NEVER deadlock!
                { id: "s4", size: 100 * KB },
                { id: "s5", size: 100 * KB },
                { id: "s6", size: 100 * KB },
            ];
            const sizeById = new Map(mixedSpecs.map((s) => [s.id, s.size]));
            const tinyCipher = C.encryptVerified("<p>Size-tier test blob</p>", FILE_PWD_A);

            let activeTotal = 0;
            let activeMed = 0;
            let activeLarge = 0;
            let peakMed = 0;
            let peakLarge = 0;
            let largeRanExclusively = true;
            let activeDeclaredBytes = 0;
            let peakMultiItemBytes = 0;

            const res = await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: FILE_PWD_A,
                configCipher: "cfg-sizes",
                settingsCipher: C.encryptVerified(JSON.stringify({ offline_max_file_mb: 25 }), FILE_PWD_A),
                settingsJson: { offline_max_file_mb: 25 },
                accountEmail: "sizes@enotesmgr.test",
                entriesList: mixedSpecs.map((s) => ({
                    id: s.id,
                    name: s.id,
                    size: s.size,
                    modifiedTime: "2026-12-28T01:00:00Z",
                    md5Checksum: `md5-${s.id}`,
                })),
                downloadFn: async (id) => {
                    const sz = sizeById.get(id);
                    const isLarge = sz > V.SYNC_LARGE_BYTES;
                    const isMed = !isLarge && sz > V.SYNC_MEDIUM_BYTES;
                    activeTotal++;
                    activeDeclaredBytes += sz;
                    if (isLarge) {
                        activeLarge++;
                        if (activeLarge > peakLarge) peakLarge = activeLarge;
                        if (activeTotal !== 1) largeRanExclusively = false;
                    } else if (isMed) {
                        activeMed++;
                        if (activeMed > peakMed) peakMed = activeMed;
                    }
                    if (activeTotal > 1 && activeDeclaredBytes > peakMultiItemBytes) {
                        peakMultiItemBytes = activeDeclaredBytes;
                    }
                    await sleep(25);
                    if (isLarge && activeTotal !== 1) largeRanExclusively = false;
                    activeTotal--;
                    activeDeclaredBytes -= sz;
                    if (isLarge) activeLarge--;
                    else if (isMed) activeMed--;
                    return tinyCipher;
                },
            });

            ok(
                res.syncedCount === mixedSpecs.length &&
                    res.downloadedCount === mixedSpecs.length &&
                    res.partialFailures === 0,
                "mixed small/medium/6MB/18MB sync completed cleanly without deadlocking on 18MB > 14MB budget"
            );
            ok(
                peakLarge === 1 && largeRanExclusively === true,
                `large (> 4 MiB) downloads ran strictly exclusively 1 at a time (peakLarge=${peakLarge}, exclusive=${largeRanExclusively})`
            );
            ok(
                peakMed <= V.SYNC_MEDIUM_CONCURRENCY && peakMultiItemBytes <= V.SYNC_MAX_INFLIGHT_BYTES,
                `medium concurrency <= ${V.SYNC_MEDIUM_CONCURRENCY} (peakMed=${peakMed}) and multi-item in-flight bytes <= 14 MiB (peak=${Math.round(peakMultiItemBytes / 1024)} KB)`
            );
        }

        // 14c. Adaptive HTTP 429 + Retry-After concurrency step-down & recovery
        {
            const mock = createMockIndexedDB({ forbidEntriesGetAll: true });
            globalThis.indexedDB = mock.idb;

            const totalNotes = 18;
            const cipher = C.encryptVerified("<p>Rate-limit test</p>", FILE_PWD_A);
            let threw429At = 0;
            let firstPost429DispatchAt = 0;
            let active = 0;
            let post429DispatchIdx = 0;
            let peakDuringThrottle = 0;
            let peakAfterRecovery = 0;

            const res = await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: FILE_PWD_A,
                configCipher: "cfg-429",
                settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_A),
                settingsJson: { offline_cache_ttl_days: 30 },
                accountEmail: "rl@enotesmgr.test",
                entriesList: Array.from({ length: totalNotes }, (_, i) => ({
                    id: `rl-${i + 1}`,
                    name: `RL ${i + 1}`,
                    size: 1024,
                    modifiedTime: "2026-12-28T02:00:00Z",
                    md5Checksum: `md5-rl-${i + 1}`,
                })),
                downloadFn: async (id) => {
                    active++;
                    if (threw429At > 0) {
                        if (firstPost429DispatchAt === 0) firstPost429DispatchAt = Date.now();
                        post429DispatchIdx++;
                        if (post429DispatchIdx <= 5) {
                            if (active > peakDuringThrottle) peakDuringThrottle = active;
                        } else if (post429DispatchIdx >= 9) {
                            if (active > peakAfterRecovery) peakAfterRecovery = active;
                        }
                    }
                    await sleep(30);
                    if (id === "rl-4" && threw429At === 0) {
                        active--;
                        threw429At = Date.now();
                        const err = new Error("Drive API error 429: rate limit");
                        err.status = 429;
                        err.retryAfterMs = 120;
                        throw err;
                    }
                    active--;
                    return cipher;
                },
            });

            const cooldownObservedMs = firstPost429DispatchAt - threw429At;
            ok(
                res.syncedCount === totalNotes &&
                    res.downloadedCount === totalNotes &&
                    res.partialFailures === 0,
                "adaptive 429 pool recovered and cached all 18/18 notes"
            );
            ok(
                cooldownObservedMs >= 90 && peakDuringThrottle <= 3 && peakAfterRecovery >= 4,
                `HTTP 429 stepped concurrency down (throttlePeak=${peakDuringThrottle} <= 3, cooldown=${cooldownObservedMs}ms) and ramped back up (recoveryPeak=${peakAfterRecovery} >= 4)`
            );
        }

        // 14d. Batched IDB transactions (15 small notes -> <= 5 vault_entries readwrite txs + openCursor >= 2)
        {
            const mock = createMockIndexedDB({ forbidEntriesGetAll: true });
            globalThis.indexedDB = mock.idb;
            const cipher = C.encryptVerified("<p>Batched note</p>", FILE_PWD_A);

            await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: FILE_PWD_A,
                configCipher: "cfg-batch",
                settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_A),
                settingsJson: { offline_cache_ttl_days: 30 },
                accountEmail: "batch@enotesmgr.test",
                entriesList: Array.from({ length: 15 }, (_, i) => ({
                    id: `b-${i + 1}`,
                    name: `Batch ${i + 1}`,
                    size: 512,
                    modifiedTime: "2026-12-28T03:00:00Z",
                    md5Checksum: `md5-b-${i + 1}`,
                })),
                downloadFn: async () => {
                    await sleep(5);
                    return cipher;
                },
            });
            const stats = await V.getCachedVaultStats("primary");
            ok(
                stats.cachedEntryCount === 15 &&
                    mock.getEntriesWriteTxCalls() <= 5 &&
                    mock.getEntriesGetAllCalls() === 0 &&
                    mock.getEntriesCursorCalls() >= 2,
                `15 small notes used only ${mock.getEntriesWriteTxCalls()} vault_entries readwrite txs (<= 5), 0 getAll(), ${mock.getEntriesCursorCalls()} openCursor() calls`
            );
        }

        // 14e. Mid-pool fatal QuotaExceededError with other workers active -> 0 late orphans after rollback!
        {
            let failPut = false;
            let putCalls = 0;
            const mock = createMockIndexedDB({
                forbidEntriesGetAll: true,
                onVaultEntryPut: () => {
                    if (!failPut) return;
                    putCalls++;
                    if (putCalls === 3) {
                        const err = new Error("Storage quota exceeded");
                        err.name = "QuotaExceededError";
                        throw err;
                    }
                },
            });
            globalThis.indexedDB = mock.idb;
            const baseCipher = C.encryptVerified("<p>Base survivor</p>", FILE_PWD_A);

            await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: FILE_PWD_A,
                configCipher: "cfg-quota",
                settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_A),
                settingsJson: { offline_cache_ttl_days: 30 },
                accountEmail: "quota@enotesmgr.test",
                entriesList: [
                    { id: "base-1", name: "Base 1", size: 128, modifiedTime: "2026-12-28T04:00:00Z", md5Checksum: "md5-base1" },
                ],
                downloadFn: async () => baseCipher,
            });
            const keysBefore = Array.from(mock.stores.get("vault_entries").data.keys());

            failPut = true;
            let quotaErr = null;
            try {
                await V.syncVaultFromDrive({
                    accountKey: "primary",
                    filePassword: FILE_PWD_A,
                    configCipher: "cfg-quota",
                    settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_A),
                    settingsJson: { offline_cache_ttl_days: 30 },
                    accountEmail: "quota@enotesmgr.test",
                    batchSize: 5,
                    entriesList: [
                        { id: "base-1", name: "Base 1", size: 128, modifiedTime: "2026-12-28T04:00:00Z", md5Checksum: "md5-base1" },
                        ...Array.from({ length: 10 }, (_, i) => ({
                            id: `q-${i + 1}`,
                            name: `Quota ${i + 1}`,
                            size: 512,
                            modifiedTime: "2026-12-28T04:05:00Z",
                            md5Checksum: `md5-q-${i + 1}`,
                        })),
                    ],
                    downloadFn: async (id) => {
                        const num = Number(id.split("-")[1]) || 1;
                        await sleep(num * 10);
                        return C.encryptVerified(`<p>Payload ${id}</p>`, FILE_PWD_A);
                    },
                });
            } catch (err) {
                quotaErr = err;
            }
            // Wait beyond all staggered worker delays to confirm ZERO late writes occur after rollback!
            await sleep(120);
            const keysAfter = Array.from(mock.stores.get("vault_entries").data.keys());
            const manifestAfter = await V.readDecryptedManifest(FILE_PWD_A, "primary");

            ok(
                Boolean(quotaErr) &&
                    quotaErr.name === "QuotaExceededError" &&
                    quotaErr.syncStep === "storeEntry" &&
                    putCalls === 3 &&
                    deepEq(keysAfter, keysBefore) &&
                    manifestAfter &&
                    manifestAfter.entries.length === 1 &&
                    manifestAfter.entries[0].id === "base-1",
                `mid-pool QuotaExceededError stopped at put #${putCalls}, drained active workers, rolled back to 0 orphans, and preserved prior manifest`
            );
        }

        // 14f. Out-of-order parallel partial failures deterministically report lowest index (item #2 before #5)
        {
            const mock = createMockIndexedDB({ forbidEntriesGetAll: true });
            globalThis.indexedDB = mock.idb;
            const okCipher = C.encryptVerified("<p>OK</p>", FILE_PWD_A);

            const res = await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: FILE_PWD_A,
                configCipher: "cfg-ooo",
                settingsCipher: C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), FILE_PWD_A),
                settingsJson: { offline_cache_ttl_days: 30 },
                accountEmail: "ooo@enotesmgr.test",
                entriesList: Array.from({ length: 6 }, (_, i) => ({
                    id: `f${i + 1}`,
                    name: `FailTest ${i + 1}`,
                    size: 2048,
                    modifiedTime: "2026-12-28T05:00:00Z",
                    md5Checksum: `md5-f${i + 1}`,
                })),
                downloadFn: async (id) => {
                    if (id === "f5") {
                        await sleep(10); // fails FIRST chronologically!
                        const err = new TypeError("Failed to fetch");
                        err.syncPhase = "fetch";
                        throw err;
                    }
                    if (id === "f2") {
                        await sleep(75); // fails LATER chronologically, but lower index (#2)!
                        const err = new TypeError("network error");
                        err.syncPhase = "body";
                        throw err;
                    }
                    await sleep(20);
                    return okCipher;
                },
            });

            ok(
                res.syncedCount === 4 &&
                    res.partialFailures === 2 &&
                    deepEq(res.manifest.entries.map((e) => e.id), ["f1", "f2", "f3", "f4", "f5", "f6"]) &&
                    typeof res.lastFailureReason === "string" &&
                    res.lastFailureReason.includes("item 2/6") &&
                    res.lastFailureReason.includes("phase: body"),
                `out-of-order parallel partial failures deterministically sorted by index (reported: "${res.lastFailureReason}")`
            );
        }

        // 14g. drive.js AbortController TTFB & body-read timeouts, Retry-After preservation & caller abort
        {
            ok(
                D.DRIVE_HEADER_TIMEOUT_MS === 20_000 &&
                    D.DRIVE_BODY_TIMEOUT_MS === 45_000 &&
                    D.computeDriveBodyTimeoutMs(null) === 45_000 &&
                    D.computeDriveBodyTimeoutMs(10 * 1024 * 1024) === 95_000 &&
                    D.computeDriveBodyTimeoutMs(50 * 1024 * 1024) === 120_000,
                "drive.js timeout constants and size-scaled computeDriveBodyTimeoutMs match bounds (45s..120s)"
            );
            const nowMs = Date.now();
            const httpDate2s = new Date(nowMs + 2500).toUTCString();
            ok(
                D.parseRetryAfterMs(new Headers({ "Retry-After": "1" })) === 1000 &&
                    D.parseRetryAfterMs(new Headers({ "Retry-After": "0" })) === 250 &&
                    D.parseRetryAfterMs(new Headers({ "Retry-After": "999" })) === 15_000 &&
                    D.parseRetryAfterMs(new Headers({ "Retry-After": httpDate2s }), nowMs) >= 1500 &&
                    D.parseRetryAfterMs(new Headers({ "Retry-After": httpDate2s }), nowMs) <= 3500 &&
                    D.parseRetryAfterMs(new Headers()) === null,
                "parseRetryAfterMs parses integer seconds & HTTP-date and clamps cleanly to 250ms..15000ms"
            );

            const origFetch = globalThis.fetch;
            const prevToken = S.state.accessToken;
            S.state.accessToken = "test-timeout-token";
            D.resetDriveRateLimitGate();

            try {
                // (i) Hung fetch() recovers cleanly on attempt #2
                let hdrAttempts = 0;
                let hdrSignalAborted = false;
                globalThis.fetch = (_url, opts) => {
                    hdrAttempts++;
                    if (hdrAttempts === 1) {
                        return new Promise((_resolve, reject) => {
                            opts.signal.addEventListener("abort", () => {
                                hdrSignalAborted = true;
                                const e = new Error("aborted");
                                e.name = "AbortError";
                                reject(e);
                            });
                        });
                    }
                    return Promise.resolve({ ok: true, status: 200, headers: new Headers(), text: async () => "HDR_RECOVERED" });
                };
                const hdrTxt = await D.downloadText("hang-hdr-ok", { headerTimeoutMs: 60, bodyTimeoutMs: 500 });
                ok(
                    hdrTxt === "HDR_RECOVERED" && hdrAttempts === 2 && hdrSignalAborted === true,
                    "drive.js aborts hung fetch() after headerTimeoutMs and recovers cleanly on attempt #2"
                );

                // (ii) Hung fetch() on all 4 attempts throws AbortError (isTimeout: true, syncPhase: 'fetch')
                let allHangAttempts = 0;
                let allHangAborts = 0;
                globalThis.fetch = (_url, opts) => {
                    allHangAttempts++;
                    return new Promise((_resolve, reject) => {
                        opts.signal.addEventListener("abort", () => {
                            allHangAborts++;
                            const e = new Error("aborted");
                            e.name = "AbortError";
                            reject(e);
                        });
                    });
                };
                let allHangErr = null;
                try {
                    await D.downloadText("hang-hdr-fail", { headerTimeoutMs: 40, bodyTimeoutMs: 500 });
                } catch (e) {
                    allHangErr = e;
                }
                ok(
                    allHangAttempts === 4 &&
                        allHangAborts === 4 &&
                        Boolean(allHangErr) &&
                        allHangErr.name === "AbortError" &&
                        allHangErr.isTimeout === true &&
                        allHangErr.syncPhase === "fetch",
                    `drive.js retries hung fetch() 3x (4 total attempts) and throws timeout AbortError (phase=${allHangErr?.syncPhase})`
                );

                // (iii) Hung res.text() body stream aborts controller and recovers on attempt #2
                let bodyAttempts = 0;
                let bodySignalAborted = false;
                globalThis.fetch = (_url, opts) => {
                    bodyAttempts++;
                    if (bodyAttempts === 1) {
                        opts.signal.addEventListener("abort", () => {
                            bodySignalAborted = true;
                        });
                        return Promise.resolve({
                            ok: true,
                            status: 200,
                            headers: new Headers(),
                            body: { cancel: async () => {} },
                            text: () => new Promise(() => {}), // hangs forever!
                        });
                    }
                    return Promise.resolve({ ok: true, status: 200, headers: new Headers(), text: async () => "BODY_RECOVERED" });
                };
                const bodyTxt = await D.downloadText("hang-body-ok", { headerTimeoutMs: 500, bodyTimeoutMs: 60 });
                ok(
                    bodyTxt === "BODY_RECOVERED" && bodyAttempts === 2 && bodySignalAborted === true,
                    "drive.js aborts frozen res.text() body promise after bodyTimeoutMs and recovers on attempt #2"
                );

                // (iv) Caller AbortSignal aborts cleanly without retrying
                let callerAbortAttempts = 0;
                const callerAc = new AbortController();
                globalThis.fetch = (_url, opts) => {
                    callerAbortAttempts++;
                    return new Promise((_resolve, reject) => {
                        opts.signal.addEventListener("abort", () => {
                            const e = new Error("caller aborted");
                            e.name = "AbortError";
                            reject(e);
                        });
                    });
                };
                setTimeout(() => callerAc.abort(), 25);
                let callerAbortErr = null;
                try {
                    await D.downloadText("caller-cancel", { headerTimeoutMs: 5000, signal: callerAc.signal });
                } catch (e) {
                    callerAbortErr = e;
                }
                ok(
                    callerAbortAttempts === 1 && Boolean(callerAbortErr) && callerAbortErr.name === "AbortError",
                    "caller-initiated AbortSignal cancels immediately without transient retries"
                );

                // (v) HTTP 429 Retry-After: 1 preserved on thrown error & honored on GET retry + onRateLimit callback
                D.resetDriveRateLimitGate();
                globalThis.fetch = async () => ({
                    ok: false,
                    status: 429,
                    headers: new Headers({ "Retry-After": "1" }),
                    text: async () => "Rate Limit Exceeded",
                });
                let post429Err = null;
                try {
                    await D.createFolder("RateLimitTest", "root");
                } catch (e) {
                    post429Err = e;
                }
                ok(
                    Boolean(post429Err) && post429Err.status === 429 && post429Err.retryAfterMs === 1000,
                    `HTTP 429 preserves parsed Retry-After: 1 as err.retryAfterMs=${post429Err?.retryAfterMs}`
                );

                D.resetDriveRateLimitGate();
                let rlGetAttempts = 0;
                const rateLimitEvents = [];
                globalThis.fetch = async () => {
                    rlGetAttempts++;
                    if (rlGetAttempts === 1) {
                        return {
                            ok: false,
                            status: 429,
                            headers: new Headers({ "Retry-After": "1" }),
                            text: async () => "Too Many Requests",
                        };
                    }
                    return { ok: true, status: 200, headers: new Headers(), text: async () => "RL_GET_OK" };
                };
                const rlStart = Date.now();
                const rlTxt = await D.downloadText("rl-retry-after", {
                    onRateLimit: (ev) => rateLimitEvents.push(ev),
                });
                const rlElapsed = Date.now() - rlStart;
                ok(
                    rlTxt === "RL_GET_OK" &&
                        rlGetAttempts === 2 &&
                        rlElapsed >= 900 &&
                        rateLimitEvents.length === 1 &&
                        rateLimitEvents[0].status === 429 &&
                        rateLimitEvents[0].retryAfterMs === 1000,
                    `downloadText honors Retry-After: 1 (${rlElapsed}ms), invokes onRateLimit, and recovers on attempt #2`
                );
            } finally {
                D.resetDriveRateLimitGate();
                S.state.accessToken = prevToken;
                globalThis.fetch = origFetch;
            }
        }
    } finally {
        globalThis.indexedDB = syncOrigIndexedDB;
    }
}

console.log(`\nPhase 4 Wave 6 results: ${passed} passed, ${failures} failed`);
if (failures > 0) {
    process.exit(1);
}
