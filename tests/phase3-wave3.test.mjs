// Phase 3 Wave 3 pure library unit tests:
// - www/js/lib/localVault.js (IDB v2 -> v3 lossless upgrade, #20 Multi-Account / Multi-Vault
//   isolation & per-account GC, #7 WebAuthn PRF key record CRUD, Bonus B Encrypted Offline Edit Outbox)
// - www/js/lib/webauthn.js (#7 HKDF-SHA256 key derivation, AES-GCM-256 wrap/unwrap,
//   1-step & 2-step Samsung Pass / CTAP2 enrollment, silent-empty PRF_UNSUPPORTED abort,
//   "unlock" and "2fa" modes)
// - www/js/lib/vaultBackup.js (#6 Encrypted backup payload builder, parser, zero-plaintext guard,
//   Master Password verification with real WASM crypto, merge/overwrite restore planner)
// - www/js/lib/csvImport.js (#6 RFC 4180 CSV parser, Chrome/Bitwarden/1Password/KeePass/Generic
//   dialect detection, duplicate title disambiguation, XSS-safe note HTML & secret masking)
// Usage: node tests/phase3-wave3.test.mjs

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
const W = await imp("www/js/lib/webauthn.js");
const SN = await imp("www/js/lib/sensitiveNote.js");
const B = await imp("www/js/lib/vaultBackup.js");
const CSV = await imp("www/js/lib/csvImport.js");
const SNM = await imp("www/js/lib/smartNote.js");
const LP = await imp("www/js/lib/loginParser.js");

// ============================================================================
// In-memory IndexedDB v3 mock supporting versioned upgrades & store indexes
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
                transaction(names) {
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
// 1. IDB v2 -> v3 Lossless Upgrade & Minimal Mock Safety
// ============================================================================
console.log("1. IDB v2 -> v3 lossless upgrade & legacy compatibility");
{
    ok(V.DB_VERSION === 5, "DB_VERSION bumped to 5");
    ok(V.DEFAULT_ACCOUNT_KEY === "primary", 'DEFAULT_ACCOUNT_KEY is "primary"');

    const fpA = "alice-v2-file-password";
    const cfgA = C.encryptVerified(JSON.stringify({ file_password: fpA }), "AliceMaster1");
    const setA = C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 14, totp_enabled: false }), fpA);
    const noteV2Cipher = C.encryptVerified("<div>Legacy v2 note body</div>", fpA);
    const legacyKey = await globalThis.crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
    const v2LocalKey = "legacy-v2-local-key-0001";
    const v2ManifestPlain = JSON.stringify({
        schemaVersion: 1,
        syncedAt: 1_700_000_000_000,
        totpEnabled: false,
        entries: [
            {
                id: "note-v2-1",
                name: "legacy-note",
                appProperties: { FileType: "note" },
                modifiedTime: "2026-01-01T00:00:00Z",
                size: noteV2Cipher.length,
                md5Checksum: "md5-v2-1",
                cached: true,
                skipReason: null,
                localKey: v2LocalKey,
            },
        ],
    });
    const v2ManifestCipher = C.encryptVerified(v2ManifestPlain, fpA);

    const prefillV2 = new Map([
        [
            "device_key",
            {
                keyPath: null,
                data: new Map([["primary", legacyKey]]),
            },
        ],
        [
            "device_meta",
            {
                keyPath: null,
                data: new Map([
                    [
                        "primary",
                        {
                            schemaVersion: 1,
                            accountEmail: "Alice@Example.com",
                            username: "Alice",
                            fullName: "Alice Example",
                            lastSyncAt: 1_700_000_000_000,
                            ttlDays: 14,
                            maxFileMb: 25,
                            deviceEpoch: 2,
                            failedMasterAttempts: 0,
                            failedTotpAttempts: 0,
                            totpEnabledHint: false,
                            configCipher: await wrapWithKey(legacyKey, cfgA),
                            settingsCipher: await wrapWithKey(legacyKey, setA),
                            updatedAt: 1_700_000_000_000,
                        },
                    ],
                ]),
            },
        ],
        [
            "vault_manifest",
            {
                keyPath: null,
                data: new Map([["primary", { cipher: await wrapWithKey(legacyKey, v2ManifestCipher) }]]),
            },
        ],
        [
            "vault_entries",
            {
                keyPath: "localKey",
                // Deliberately untagged v2 entry (no accountKey field)
                data: new Map([[v2LocalKey, { localKey: v2LocalKey, cipher: noteV2Cipher }]]),
            },
        ],
    ]);

    const mockV2Upgrade = createMockIndexedDB({ initialVersion: 2, prefillStores: prefillV2 });
    globalThis.indexedDB = mockV2Upgrade.idb;
    try {
        const activeKey = await V.getActiveAccountKey();
        ok(activeKey === "primary", 'v2 -> v5 upgrade defaults activeAccountKey to "primary"');
        ok(mockV2Upgrade.getVersion() === 5, "IDB upgraded from version 2 to version 5");
        ok(
            mockV2Upgrade.stores.has("vault_prefs") &&
                mockV2Upgrade.stores.has("webauthn_keys") &&
                mockV2Upgrade.stores.has("offline_outbox"),
            "v2 -> v3 upgrade creates vault_prefs, webauthn_keys, and offline_outbox stores"
        );
        ok(
            mockV2Upgrade.stores.get("offline_outbox").indexes.has("by_account"),
            "offline_outbox defines by_account index on accountKey"
        );

        const meta = await V.getTrustedDeviceMeta();
        ok(
            meta &&
                meta.accountKey === "primary" &&
                meta.accountEmail === "Alice@Example.com" &&
                meta.configCipher === cfgA &&
                meta.settingsCipher === setA &&
                meta.deviceEpoch === 2 &&
                meta.offlineOutboxEnabled === false,
            'v2 -> v3 upgrade preserves "primary" device_meta and unwraps ciphers cleanly'
        );
        const man = await V.readDecryptedManifest(fpA);
        ok(
            man && man.entries.length === 1 && man.entries[0].id === "note-v2-1",
            'v2 -> v3 upgrade preserves "primary" encrypted vault_manifest'
        );
        ok(
            (await V.readCachedEntryCipher(v2LocalKey)) === noteV2Cipher &&
                (await V.readCachedEntryCipher(v2LocalKey, "primary")) === noteV2Cipher &&
                (await V.readCachedEntryCipher(v2LocalKey, "acct:someone-else")) === null,
            'untagged v2 vault_entries record is owned by "primary" and hidden from other accounts'
        );

        const accts = await V.listTrustedAccounts();
        ok(
            accts.length === 1 &&
                accts[0].accountKey === "primary" &&
                accts[0].accountEmail === "Alice@Example.com" &&
                accts[0].hasWebAuthn === false &&
                accts[0].pendingOutboxCount === 0 &&
                accts[0].offlineOutboxEnabled === false,
            'listTrustedAccounts() includes preserved "primary" account after v2 -> v3 upgrade'
        );

        // Incremental sync on "primary" reuses untagged v2 entry with 0 downloads
        let dlCount = 0;
        const incSync = await V.syncVaultFromDrive({
            filePassword: fpA,
            configCipher: cfgA,
            settingsCipher: setA,
            settingsJson: { offline_cache_ttl_days: 14, device_epoch: 2, offline_edit_outbox: true },
            accountEmail: "Alice@Example.com",
            username: "Alice",
            fullName: "Alice Example",
            entriesList: [
                {
                    id: "note-v2-1",
                    name: "legacy-note",
                    appProperties: { FileType: "note" },
                    modifiedTime: "2026-01-01T00:00:00Z",
                    size: noteV2Cipher.length,
                    md5Checksum: "md5-v2-1",
                },
            ],
            downloadFn: async () => {
                dlCount++;
                return noteV2Cipher;
            },
        });
        ok(
            incSync.syncedCount === 1 && incSync.removedCount === 0 && dlCount === 0,
            "incremental sync on upgraded v2 primary vault reuses untagged v2 entry with 0 downloads"
        );
        ok(
            (await V.getTrustedDeviceMeta("primary")).offlineOutboxEnabled === true,
            "syncVaultFromDrive mirrors offline_edit_outbox into device_meta.offlineOutboxEnabled"
        );
    } finally {
        delete globalThis.indexedDB;
    }

    // Minimal v2 mock WITHOUT the 3 new stores (suppressUpgrade: true, like legacy Node mocks)
    const mockLegacyOnly = createMockIndexedDB({
        initialVersion: 2,
        prefillStores: new Map([
            ["device_meta", { keyPath: null, data: new Map() }],
            ["vault_manifest", { keyPath: null, data: new Map() }],
            ["vault_entries", { keyPath: "localKey", data: new Map() }],
            ["device_key", { keyPath: null, data: new Map() }],
        ]),
        suppressUpgrade: true,
    });
    globalThis.indexedDB = mockLegacyOnly.idb;
    try {
        ok((await V.getActiveAccountKey()) === "primary", "minimal mock without vault_prefs defaults to primary");
        ok(deepEq(await V.listTrustedAccounts(), []), "minimal mock without new stores returns [] from listTrustedAccounts");
        ok((await V.hasWebAuthnKeyRecord()) === false, "minimal mock without webauthn_keys returns false from hasWebAuthnKeyRecord");
        ok((await V.loadWebAuthnKeyRecord()) === null, "minimal mock without webauthn_keys returns null from loadWebAuthnKeyRecord");
        ok((await V.deleteWebAuthnKeyRecord()) === false, "minimal mock without webauthn_keys returns false from deleteWebAuthnKeyRecord");
        ok((await V.countOfflineOutboxOps()) === 0, "minimal mock without offline_outbox returns 0 from countOfflineOutboxOps");
        ok(deepEq(await V.listOfflineOutboxOps("pw"), []), "minimal mock without offline_outbox returns [] from listOfflineOutboxOps");
        ok((await V.clearOfflineOutbox()) === 0, "minimal mock without offline_outbox returns 0 from clearOfflineOutbox");
        await V.forgetDevice();
        ok(true, "forgetDevice() succeeds cleanly on minimal v2 mock without new stores");
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 2. #20 Multi-Account / Multi-Vault Isolation & Per-Account GC
// ============================================================================
console.log("2. #20 Multi-account isolation, independent device_key, GC & forgetDevice");
{
    const mock = createMockIndexedDB();
    globalThis.indexedDB = mock.idb;
    try {
        const fpA = "alice-file-pw-secret";
        const cfgA = C.encryptVerified(JSON.stringify({ file_password: fpA }), "AliceMaster123");
        const setA = C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30, offline_edit_outbox: true, device_epoch: 3 }), fpA);
        const a1Cipher = C.encryptVerified("<div>Alice secret 1</div>", fpA);
        const a2Cipher = C.encryptVerified("<div>Alice secret 2</div>", fpA);

        const fpB = "bob-file-pw-secret";
        const cfgB = C.encryptVerified(JSON.stringify({ file_password: fpB }), "BobMaster456");
        const setB = C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 7, offline_edit_outbox: false, device_epoch: 1 }), fpB);
        const b1Cipher = C.encryptVerified("<div>Bob secret 1</div>", fpB);
        const b2Cipher = C.encryptVerified("<div>Bob secret 2</div>", fpB);

        const acctA = await V.resolveAccountKeyForEmail("Alice@Example.com");
        ok(acctA === "primary", 'first account resolves to "primary"');

        await V.syncVaultFromDrive({
            accountKey: acctA,
            filePassword: fpA,
            configCipher: cfgA,
            settingsCipher: setA,
            settingsJson: { offline_cache_ttl_days: 30, offline_edit_outbox: true, device_epoch: 3 },
            accountEmail: "Alice@Example.com",
            username: "Alice",
            fullName: "Alice A",
            entriesList: [
                { id: "a1", name: "alice-one", modifiedTime: "2026-02-01T00:00:00Z", md5Checksum: "ma1" },
                { id: "a2", name: "alice-two", modifiedTime: "2026-02-01T00:00:00Z", md5Checksum: "ma2" },
            ],
            downloadFn: async (id) => (id === "a1" ? a1Cipher : a2Cipher),
        });

        ok(
            (await V.resolveAccountKeyForEmail("alice@example.com")) === "primary",
            'resolveAccountKeyForEmail matches existing "primary" email case-insensitively'
        );

        const acctB = await V.resolveAccountKeyForEmail("Bob@Work.com");
        ok(
            typeof acctB === "string" && acctB.startsWith("acct:") && acctB.length > 10 && acctB !== acctA,
            `second account generates opaque acct:<uuid> key (${acctB})`
        );

        await V.syncVaultFromDrive({
            accountKey: acctB,
            filePassword: fpB,
            configCipher: cfgB,
            settingsCipher: setB,
            settingsJson: { offline_cache_ttl_days: 7, offline_edit_outbox: false, device_epoch: 1 },
            accountEmail: "Bob@Work.com",
            username: "Bob",
            fullName: "Bob B",
            entriesList: [
                { id: "b1", name: "bob-one", modifiedTime: "2026-02-02T00:00:00Z", md5Checksum: "mb1" },
                { id: "b2", name: "bob-two", modifiedTime: "2026-02-02T00:00:00Z", md5Checksum: "mb2" },
            ],
            downloadFn: async (id) => (id === "b1" ? b1Cipher : b2Cipher),
        });

        ok(
            (await V.resolveAccountKeyForEmail("bob@work.com")) === acctB,
            "resolveAccountKeyForEmail returns existing acct:<uuid> for Bob"
        );

        // Verify independent per-account non-extractable device_key
        const keyA = mock.stores.get("device_key").data.get(acctA);
        const keyB = mock.stores.get("device_key").data.get(acctB);
        ok(
            Boolean(keyA) && Boolean(keyB) && keyA !== keyB && keyA.extractable === false && keyB.extractable === false,
            "Account A and Account B each have distinct non-extractable AES-256-GCM device_key entries"
        );

        // Cross-decrypt check: keyB MUST fail to decrypt Account A's wrapped configCipher
        const rawMetaA = mock.stores.get("device_meta").data.get(acctA);
        let crossDecryptFailed = false;
        try {
            await globalThis.crypto.subtle.decrypt(
                { name: "AES-GCM", iv: Buffer.from(rawMetaA.configCipher.iv, "base64") },
                keyB,
                Buffer.from(rawMetaA.configCipher.ct, "base64")
            );
        } catch (_) {
            crossDecryptFailed = true;
        }
        ok(crossDecryptFailed, "Account B device_key cannot decrypt Account A wrapped blobs");

        // Verify vault_entries tagging and total count (2 Alice + 2 Bob = 4)
        ok(mock.stores.get("vault_entries").data.size === 4, "vault_entries stores all 4 entries across both accounts");
        const allEntryRecs = Array.from(mock.stores.get("vault_entries").data.values());
        ok(
            allEntryRecs.filter((r) => r.accountKey === acctA).length === 2 &&
                allEntryRecs.filter((r) => r.accountKey === acctB).length === 2,
            "all vault_entries records are tagged with their owning accountKey"
        );

        // Also inject an untagged v2 entry (belongs to "primary") to verify Bob's sync NEVER touches it
        mock.stores.get("vault_entries").data.set("untagged-primary-v2", {
            localKey: "untagged-primary-v2",
            cipher: a1Cipher,
        });

        // CRITICAL Multi-Account GC Test: Account B removes b2 -> MUST NOT delete any of Account A's entries!
        const bSync2 = await V.syncVaultFromDrive({
            accountKey: acctB,
            filePassword: fpB,
            configCipher: cfgB,
            settingsCipher: setB,
            settingsJson: { offline_cache_ttl_days: 7, offline_edit_outbox: false, device_epoch: 1 },
            accountEmail: "Bob@Work.com",
            username: "Bob",
            fullName: "Bob B",
            entriesList: [
                { id: "b1", name: "bob-one", modifiedTime: "2026-02-02T00:00:00Z", md5Checksum: "mb1" },
            ],
            downloadFn: async () => {
                throw new Error("should not download unchanged b1");
            },
        });
        ok(
            bSync2.syncedCount === 1 && bSync2.removedCount === 1,
            "Account B incremental sync reuses b1 (0 downloads) and removes b2"
        );
        const manAStill = await V.readDecryptedManifest(fpA, acctA);
        const a1StillCipher = await V.readCachedEntryCipher(manAStill.entries.find((e) => e.id === "a1").localKey, acctA);
        const a2StillCipher = await V.readCachedEntryCipher(manAStill.entries.find((e) => e.id === "a2").localKey, acctA);
        ok(
            a1StillCipher === a1Cipher &&
                a2StillCipher === a2Cipher &&
                mock.stores.get("vault_entries").data.has("untagged-primary-v2"),
            "Account B sync GC NEVER deletes Account A entries (tagged or untagged v2)"
        );
        ok(
            (await V.getCachedVaultStats(acctB)).cachedEntryCount === 1 &&
                (await V.getCachedVaultStats(acctA)).cachedEntryCount === 3,
            "getCachedVaultStats counts only entries owned by the requested accountKey"
        );

        // Account A sync GC deletes its stale untagged entry + a2, NEVER touches Bob's b1!
        const aSync2 = await V.syncVaultFromDrive({
            accountKey: acctA,
            filePassword: fpA,
            configCipher: cfgA,
            settingsCipher: setA,
            settingsJson: { offline_cache_ttl_days: 30, offline_edit_outbox: true, device_epoch: 3 },
            accountEmail: "Alice@Example.com",
            username: "Alice",
            fullName: "Alice A",
            entriesList: [
                { id: "a1", name: "alice-one", modifiedTime: "2026-02-01T00:00:00Z", md5Checksum: "ma1" },
            ],
            downloadFn: async () => {
                throw new Error("should not download unchanged a1");
            },
        });
        const manBStill = await V.readDecryptedManifest(fpB, acctB);
        const b1StillCipher = await V.readCachedEntryCipher(manBStill.entries[0].localKey, acctB);
        ok(
            aSync2.syncedCount === 1 &&
                aSync2.removedCount === 1 &&
                !mock.stores.get("vault_entries").data.has("untagged-primary-v2") &&
                b1StillCipher === b1Cipher &&
                mock.stores.get("vault_entries").data.size === 2,
            "Account A sync GC cleans stale primary entries (including untagged v2) while preserving Account B entries"
        );

        // Active account switching & listTrustedAccounts ordering
        await V.setActiveAccountKey(acctB);
        ok((await V.getActiveAccountKey()) === acctB, "setActiveAccountKey switches active account to Bob");
        ok(
            (await V.getTrustedDeviceMeta()).accountEmail === "Bob@Work.com",
            "default getTrustedDeviceMeta() reads active account (Bob)"
        );
        const listed = await V.listTrustedAccounts();
        ok(
            listed.length === 2 &&
                listed[0].accountKey === acctB &&
                listed[0].offlineOutboxEnabled === false &&
                listed[1].accountKey === acctA &&
                listed[1].offlineOutboxEnabled === true,
            "listTrustedAccounts() sorts active account first and reports per-account offlineOutboxEnabled"
        );

        // Trusted checks, hasTrustedVault, deviceEpoch revocation, and cacheUpdatedSettings
        ok(
            (await V.isDeviceTrustedFor("alice@example.com")) &&
                (await V.isDeviceTrustedFor("bob@work.com")) &&
                !(await V.isDeviceTrustedFor("alice@example.com", acctB)),
            "isDeviceTrustedFor finds any trusted account by email and respects explicit accountKey"
        );
        ok(
            (await V.hasTrustedVault(acctA)) &&
                (await V.hasTrustedVault(acctB)) &&
                !(await V.hasTrustedVault("acct:nonexistent")),
            "hasTrustedVault accurately reports trusted status per account"
        );
        ok(
            (await V.isDeviceEpochRevoked(3, acctA)) === false &&
                (await V.isDeviceEpochRevoked(4, acctA)) === true &&
                (await V.isDeviceEpochRevoked({ device_epoch: 2 }, acctB)) === true,
            "isDeviceEpochRevoked checks remote epoch against per-account local deviceEpoch"
        );

        await V.cacheUpdatedSettings({
            accountKey: acctB,
            filePassword: fpB,
            settingsJson: { offline_cache_ttl_days: 10, offline_edit_outbox: true, device_epoch: 2 },
        });
        ok(
            (await V.getTrustedDeviceMeta(acctB)).offlineOutboxEnabled === true &&
                (await V.getTrustedDeviceMeta(acctB)).deviceEpoch === 2 &&
                (await V.getTrustedDeviceMeta(acctA)).deviceEpoch === 3,
            "cacheUpdatedSettings updates offlineOutboxEnabled & deviceEpoch for Bob without touching Alice"
        );

        // Per-account failed attempts & resetFailedAttempts isolation
        await V.recordFailedMasterAttempt(acctB);
        await V.recordFailedTotpAttempt(acctB);
        ok(
            (await V.getTrustedDeviceMeta(acctB)).failedMasterAttempts === 1 &&
                (await V.getTrustedDeviceMeta(acctB)).failedTotpAttempts === 1 &&
                (await V.getTrustedDeviceMeta(acctA)).failedMasterAttempts === 0 &&
                (await V.getTrustedDeviceMeta(acctA)).failedTotpAttempts === 0,
            "failed attempt counters are isolated per account"
        );
        await V.resetFailedAttempts(acctB);
        ok(
            (await V.getTrustedDeviceMeta(acctB)).failedMasterAttempts === 0 &&
                (await V.getTrustedDeviceMeta(acctB)).failedTotpAttempts === 0,
            "resetFailedAttempts resets both master and TOTP counters for target account"
        );

        // Save WebAuthn keys & outbox ops for BOTH accounts before testing forgetDevice(acctB)
        await V.saveWebAuthnKeyRecord({ credentialIdB64: "YWxpY2U=", mode: "unlock", wrappedPayload: { v: 1, iv: "a", ct: "b" } }, acctA);
        await V.saveWebAuthnKeyRecord({ credentialIdB64: "Ym9i", mode: "2fa", wrappedPayload: { v: 1, iv: "c", ct: "d" } }, acctB);
        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "tmp-a", name: "Alice Offline", contentHtml: "<p>A</p>", updatedAt: Date.now() },
            fpA,
            acctA
        );
        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "tmp-b", name: "Bob Offline", contentHtml: "<p>B</p>", updatedAt: Date.now() },
            fpB,
            acctB
        );

        // Default 5 failed master attempts on Bob auto-wipes ONLY Bob, preserving Alice
        let bobWiped5 = false;
        for (let i = 1; i <= 5; i++) {
            const res = await V.recordFailedMasterAttempt(acctB);
            if (i < 5 && res.wiped) bobWiped5 = false;
            if (i === 5) bobWiped5 = res.wiped && res.threshold === 5;
        }
        ok(
            bobWiped5 &&
                (await V.getTrustedDeviceMeta(acctB)) === null &&
                (await V.getTrustedDeviceMeta(acctA))?.accountEmail === "Alice@Example.com" &&
                (await V.getActiveAccountKey()) === "primary",
            "5 failed master attempts (default) on Account B auto-wipes ONLY Account B and preserves Account A"
        );

        // Explicit threshold: 10 wipes Bob at 10 (not 5), still preserving Alice
        await V.clearLockoutState(acctB);
        await V.syncVaultFromDrive({
            accountKey: acctB,
            filePassword: fpB,
            configCipher: cfgB,
            settingsCipher: setB,
            settingsJson: { offline_cache_ttl_days: 7, offline_edit_outbox: false, device_epoch: 1, max_failed_attempts: 10 },
            accountEmail: "Bob@Work.com",
            username: "Bob",
            fullName: "Bob B",
            entriesList: [
                { id: "b1", name: "bob-one", modifiedTime: "2026-02-02T00:00:00Z", md5Checksum: "mb1" },
            ],
            downloadFn: async () => b1Cipher,
        });
        let bobWiped10 = false;
        let prematureBobWipe = false;
        for (let i = 1; i <= 10; i++) {
            const res = await V.recordFailedMasterAttempt(acctB, { threshold: 10 });
            if (i < 10 && res.wiped) prematureBobWipe = true;
            if (i === 10) bobWiped10 = res.wiped && res.threshold === 10;
        }
        ok(
            !prematureBobWipe &&
                bobWiped10 &&
                (await V.getTrustedDeviceMeta(acctB)) === null &&
                (await V.getTrustedDeviceMeta(acctA))?.accountEmail === "Alice@Example.com",
            "explicit threshold=10 on Account B auto-wipes ONLY at attempt 10 and preserves Account A"
        );
        await V.clearLockoutState(acctB);

        // Re-sync Bob with WebAuthn + outbox, then verify explicit forgetDevice(acctB)
        await V.syncVaultFromDrive({
            accountKey: acctB,
            filePassword: fpB,
            configCipher: cfgB,
            settingsCipher: setB,
            settingsJson: { offline_cache_ttl_days: 7, offline_edit_outbox: false, device_epoch: 1 },
            accountEmail: "Bob@Work.com",
            username: "Bob",
            fullName: "Bob B",
            entriesList: [
                { id: "b1", name: "bob-one", modifiedTime: "2026-02-02T00:00:00Z", md5Checksum: "mb1" },
            ],
            downloadFn: async () => b1Cipher,
        });
        await V.setActiveAccountKey(acctB);
        await V.saveWebAuthnKeyRecord({ credentialIdB64: "Ym9i", mode: "2fa", wrappedPayload: { v: 1, iv: "c", ct: "d" } }, acctB);
        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "tmp-b", name: "Bob Offline", contentHtml: "<p>B</p>", updatedAt: Date.now() },
            fpB,
            acctB
        );

        // forgetDevice(acctB) removes ONLY Bob and restores activeAccountKey to "primary"
        await V.forgetDevice(acctB);
        ok(
            (await V.getTrustedDeviceMeta(acctB)) === null &&
                (await V.hasWebAuthnKeyRecord(acctB)) === false &&
                (await V.countOfflineOutboxOps(acctB)) === 0 &&
                !mock.stores.get("device_key").data.has(acctB) &&
                !mock.stores.get("vault_manifest").data.has(acctB),
            "forgetDevice(acctB) wipes Bob's meta, manifest, device_key, webauthn_keys, and outbox"
        );
        ok(
            (await V.getActiveAccountKey()) === "primary",
            'forgetting the active non-primary account switches activeAccountKey back to "primary"'
        );
        const manAAfterBobForget = await V.readDecryptedManifest(fpA, acctA);
        const a1Entry = manAAfterBobForget.entries.find((e) => e.id === "a1");
        ok(
            (await V.getTrustedDeviceMeta(acctA))?.accountEmail === "Alice@Example.com" &&
                (await V.hasWebAuthnKeyRecord(acctA)) === true &&
                (await V.countOfflineOutboxOps(acctA)) === 1 &&
                (await V.readCachedEntryCipher(a1Entry.localKey, acctA)) === a1Cipher,
            "forgetDevice(acctB) keeps Account A meta, manifest, entries, device_key, WebAuthn, and outbox 100% intact"
        );

        // forgetAllDevices wipes everything across all stores
        await V.forgetAllDevices();
        ok(
            mock.stores.get("device_meta").data.size === 0 &&
                mock.stores.get("vault_manifest").data.size === 0 &&
                mock.stores.get("vault_entries").data.size === 0 &&
                mock.stores.get("device_key").data.size === 0 &&
                mock.stores.get("vault_prefs").data.size === 0 &&
                mock.stores.get("webauthn_keys").data.size === 0 &&
                mock.stores.get("offline_outbox").data.size === 0,
            "forgetAllDevices() clears every IndexedDB store cleanly"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 3. #7 WebAuthn PRF (webauthn.js + localVault.js webauthn_keys CRUD)
// ============================================================================
console.log("3. #7 WebAuthn PRF HKDF-SHA256, 1-step & 2-step enrollment, unlock vs 2fa modes");
{
    ok(W.WEBAUTHN_HKDF_INFO === "enotesmgr-webauthn-prf-v1", "WEBAUTHN_HKDF_INFO constant matches spec");
    ok(W.isWebAuthnSupported() === false, "isWebAuthnSupported() returns false in Node without window.PublicKeyCredential");

    // Temporarily stub browser WebAuthn globals to verify isWebAuthnSupported()
    const origWin = globalThis.window;
    const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    try {
        globalThis.window = { PublicKeyCredential: function PublicKeyCredential() {} };
        Object.defineProperty(globalThis, "navigator", {
            configurable: true,
            value: { credentials: { create: async () => {}, get: async () => {} } },
        });
        ok(W.isWebAuthnSupported() === true, "isWebAuthnSupported() returns true when browser WebAuthn globals exist");
    } finally {
        if (origWin === undefined) delete globalThis.window;
        else globalThis.window = origWin;
        if (origNavDesc) Object.defineProperty(globalThis, "navigator", origNavDesc);
        else delete globalThis.navigator;
    }

    // HKDF-SHA256 derivePrfAesKey & wrap/unwrap round-trip
    const prfA = new Uint8Array(32);
    const prfB = new Uint8Array(32);
    const saltA = new Uint8Array(32);
    const saltB = new Uint8Array(32);
    globalThis.crypto.getRandomValues(prfA);
    globalThis.crypto.getRandomValues(prfB);
    globalThis.crypto.getRandomValues(saltA);
    globalThis.crypto.getRandomValues(saltB);

    const derivedKey = await W.derivePrfAesKey(prfA, saltA);
    let exportFailed = false;
    try {
        await globalThis.crypto.subtle.exportKey("raw", derivedKey);
    } catch (_) {
        exportFailed = true;
    }
    ok(
        derivedKey.algorithm?.name === "AES-GCM" &&
            derivedKey.algorithm?.length === 256 &&
            derivedKey.extractable === false &&
            exportFailed,
        "derivePrfAesKey derives an unextractable AES-GCM-256 key"
    );

    const secret = "file-password-🚀-s3cr3t-UTF8!";
    const wrapped1 = await W.wrapSecretWithPrfKey(secret, prfA, saltA);
    const wrapped2 = await W.wrapSecretWithPrfKey(secret, prfA, saltA);
    ok(
        wrapped1.v === 1 &&
            typeof wrapped1.iv === "string" &&
            typeof wrapped1.ct === "string" &&
            Buffer.from(wrapped1.iv, "base64").byteLength === 12 &&
            wrapped1.iv !== wrapped2.iv &&
            wrapped1.ct !== wrapped2.ct,
        "wrapSecretWithPrfKey produces { v: 1, iv, ct } with fresh 96-bit IVs"
    );
    ok(
        (await W.unwrapSecretWithPrfKey(wrapped1, prfA, saltA)) === secret,
        "unwrapSecretWithPrfKey round-trips UTF-8 secret cleanly"
    );

    // Wrong PRF bytes, wrong HKDF salt, and tampered ciphertext must all fail
    let wrongPrfThrew = false;
    try {
        await W.unwrapSecretWithPrfKey(wrapped1, prfB, saltA);
    } catch (_) {
        wrongPrfThrew = true;
    }
    ok(wrongPrfThrew, "unwrapSecretWithPrfKey rejects wrong PRF key bytes");

    let wrongSaltThrew = false;
    try {
        await W.unwrapSecretWithPrfKey(wrapped1, prfA, saltB);
    } catch (_) {
        wrongSaltThrew = true;
    }
    ok(wrongSaltThrew, "unwrapSecretWithPrfKey rejects wrong HKDF salt");

    const tamperedBytes = Buffer.from(wrapped1.ct, "base64");
    tamperedBytes[0] ^= 0xff;
    let tamperedThrew = false;
    try {
        await W.unwrapSecretWithPrfKey({ ...wrapped1, ct: tamperedBytes.toString("base64") }, prfA, saltA);
    } catch (_) {
        tamperedThrew = true;
    }
    ok(tamperedThrew, "unwrapSecretWithPrfKey rejects tampered AES-GCM ciphertext");

    // 1-step enrollment ("unlock" mode)
    const credId1 = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    const prfOutput1 = new Uint8Array(32);
    globalThis.crypto.getRandomValues(prfOutput1);
    let step1CreateOpts = null;
    let step1GetCalls = 0;
    const mockApi1Step = {
        async create(opts) {
            step1CreateOpts = opts;
            return {
                rawId: credId1.buffer,
                getClientExtensionResults: () => ({
                    prf: { enabled: true, results: { first: prfOutput1.buffer } },
                }),
            };
        },
        async get(opts) {
            step1GetCalls++;
            return {
                rawId: credId1.buffer,
                getClientExtensionResults: () => ({
                    prf: { results: { first: prfOutput1 } },
                }),
            };
        },
    };

    const enrolled1 = await W.enrollWebAuthnPrf({
        email: "alice@example.com",
        userIdBytes: new Uint8Array([9, 8, 7, 6]),
        filePassword: "unlock-mode-file-password",
        mode: "unlock",
        rpId: "enotesmgr.example",
        credentialsApi: mockApi1Step,
    });
    const algs = step1CreateOpts.publicKey.pubKeyCredParams.map((p) => p.alg);
    ok(
        step1GetCalls === 0 &&
            deepEq(algs, [-8, -7, -257]) &&
            step1CreateOpts.publicKey.authenticatorSelection.residentKey === "required" &&
            step1CreateOpts.publicKey.authenticatorSelection.requireResidentKey === true &&
            step1CreateOpts.publicKey.authenticatorSelection.userVerification === "required" &&
            step1CreateOpts.publicKey.rp.name === "eNotesMgr" &&
            step1CreateOpts.publicKey.extensions.prf.eval.first.byteLength === 32,
        "1-step enrollment configures discoverable UV-required passkey with PRF eval and skips Step 2 get()"
    );
    ok(
        enrolled1.mode === "unlock" &&
            !JSON.stringify(enrolled1).includes("unlock-mode-file-password"),
        "enrolled unlock record never contains plaintext filePassword"
    );

    const asserted1 = await W.assertWebAuthnPrf(enrolled1, {
        rpId: "enotesmgr.example",
        credentialsApi: mockApi1Step,
    });
    ok(
        step1GetCalls === 1 &&
            asserted1.mode === "unlock" &&
            asserted1.filePassword === "unlock-mode-file-password",
        'assertWebAuthnPrf in "unlock" mode recovers exact filePassword'
    );

    let wrongPrfAssertThrew = false;
    try {
        await W.assertWebAuthnPrf(enrolled1, {
            rpId: "enotesmgr.example",
            credentialsApi: {
                async get() {
                    return {
                        rawId: credId1.buffer,
                        getClientExtensionResults: () => ({ prf: { results: { first: prfB } } }),
                    };
                },
            },
        });
    } catch (_) {
        wrongPrfAssertThrew = true;
    }
    ok(wrongPrfAssertThrew, "assertWebAuthnPrf rejects mismatched PRF output from authenticator");

    let emptyAssertErr = null;
    try {
        await W.assertWebAuthnPrf(enrolled1, {
            rpId: "enotesmgr.example",
            credentialsApi: {
                async get() {
                    return { rawId: credId1.buffer, getClientExtensionResults: () => ({}) };
                },
            },
        });
    } catch (err) {
        emptyAssertErr = err;
    }
    ok(
        emptyAssertErr && emptyAssertErr.code === "PRF_UNSUPPORTED",
        "assertWebAuthnPrf aborts with PRF_UNSUPPORTED when assertion returns empty extensions"
    );

    // 2-step Samsung Pass / CTAP2 fallback enrollment
    const credId2 = new Uint8Array([21, 22, 23, 24, 25, 26, 27, 28]);
    const prfOutput2 = new Uint8Array(32);
    globalThis.crypto.getRandomValues(prfOutput2);
    let step2CreateCalls = 0;
    let step2GetCalls = 0;
    let seenPrfSalt1 = null;
    let seenPrfSalt2 = null;
    let seenAllowCredId = null;
    const mockApi2Step = {
        async create(opts) {
            step2CreateCalls++;
            seenPrfSalt1 = Buffer.from(opts.publicKey.extensions.prf.eval.first).toString("base64");
            // Samsung Pass / CTAP2: create() reports prf.enabled=true but no results.first
            return {
                rawId: credId2.buffer,
                getClientExtensionResults: () => ({ prf: { enabled: true } }),
            };
        },
        async get(opts) {
            step2GetCalls++;
            seenPrfSalt2 = Buffer.from(opts.publicKey.extensions.prf.eval.first).toString("base64");
            seenAllowCredId = Buffer.from(opts.publicKey.allowCredentials[0].id).toString("base64");
            return {
                rawId: credId2.buffer,
                getClientExtensionResults: () => ({
                    prf: { results: { first: prfOutput2 } },
                }),
            };
        },
    };

    const enrolled2 = await W.enrollWebAuthnPrf({
        email: "samsung@example.com",
        userIdBytes: new Uint8Array([1, 2, 3, 4]),
        filePassword: "ctap2-fallback-password",
        mode: "unlock",
        rpId: "enotesmgr.example",
        credentialsApi: mockApi2Step,
    });
    ok(
        step2CreateCalls === 1 &&
            step2GetCalls === 1 &&
            seenPrfSalt1 === seenPrfSalt2 &&
            seenAllowCredId === Buffer.from(credId2).toString("base64"),
        "2-step fallback enrollment triggers immediate get() with same prfSalt and cred.rawId"
    );
    const asserted2 = await W.assertWebAuthnPrf(enrolled2, {
        rpId: "enotesmgr.example",
        credentialsApi: mockApi2Step,
    });
    ok(
        asserted2.mode === "unlock" && asserted2.filePassword === "ctap2-fallback-password",
        "2-step fallback enrolled passkey unlocks filePassword cleanly"
    );

    // Silent-empty provider ({}) MUST abort cleanly with PRF_UNSUPPORTED
    const mockApiSilentEmpty = {
        async create() {
            return { rawId: credId1.buffer, getClientExtensionResults: () => ({}) };
        },
        async get() {
            return { rawId: credId1.buffer, getClientExtensionResults: () => ({}) };
        },
    };
    let silentErr = null;
    try {
        await W.enrollWebAuthnPrf({
            email: "noprf@example.com",
            filePassword: "pw",
            mode: "unlock",
            rpId: "enotesmgr.example",
            credentialsApi: mockApiSilentEmpty,
        });
    } catch (err) {
        silentErr = err;
    }
    ok(
        silentErr &&
            silentErr.code === "PRF_UNSUPPORTED" &&
            /Master Password/.test(silentErr.message) &&
            /FIDO2/.test(silentErr.message),
        "silent-empty passkey provider ({}) aborts with code PRF_UNSUPPORTED and actionable guidance"
    );

    // "2fa" mode: NEVER stores filePassword and verifies assertion cleanly
    const enrolled2fa = await W.enrollWebAuthnPrf({
        email: "twofa@example.com",
        filePassword: "MUST-NEVER-BE-STORED-IN-2FA-MODE",
        mode: "2fa",
        rpId: "enotesmgr.example",
        credentialsApi: mockApi1Step,
    });
    const rawUnwrapped2fa = await W.unwrapSecretWithPrfKey(
        enrolled2fa.wrappedPayload,
        prfOutput1,
        Buffer.from(enrolled2fa.hkdfSaltB64, "base64")
    );
    ok(
        enrolled2fa.mode === "2fa" &&
            rawUnwrapped2fa === "enotesmgr-webauthn-2fa-ok:twofa@example.com" &&
            !rawUnwrapped2fa.includes("MUST-NEVER-BE-STORED") &&
            !JSON.stringify(enrolled2fa).includes("MUST-NEVER-BE-STORED"),
        '2FA mode wraps verification sentinel and NEVER stores filePassword'
    );
    const asserted2fa = await W.assertWebAuthnPrf(enrolled2fa, {
        rpId: "enotesmgr.example",
        expectedEmail: "twofa@example.com",
        credentialsApi: mockApi1Step,
    });
    ok(
        asserted2fa.mode === "2fa" &&
            asserted2fa.verified === true &&
            asserted2fa.filePassword === undefined,
        'assertWebAuthnPrf in "2fa" mode returns { mode: "2fa", verified: true } without filePassword'
    );

    let wrongEmail2faThrew = false;
    try {
        await W.assertWebAuthnPrf(enrolled2fa, {
            rpId: "enotesmgr.example",
            expectedEmail: "attacker@example.com",
            credentialsApi: mockApi1Step,
        });
    } catch (err) {
        wrongEmail2faThrew = err.code === "VERIFICATION_FAILED";
    }
    ok(wrongEmail2faThrew, "2FA assertion rejects mismatched expectedEmail with VERIFICATION_FAILED");

    // localVault.js WebAuthn record CRUD double-wraps at rest with device_key
    const mockWaDb = createMockIndexedDB();
    globalThis.indexedDB = mockWaDb.idb;
    try {
        await V.saveWebAuthnKeyRecord(enrolled1, "primary");
        const rawWa = mockWaDb.stores.get("webauthn_keys").data.get("primary");
        const rawWaJson = JSON.stringify(rawWa);
        ok(
            rawWa &&
                rawWa.cipher?.wrapped === true &&
                !rawWaJson.includes(enrolled1.credentialIdB64) &&
                !rawWaJson.includes(enrolled1.prfSaltB64) &&
                !rawWaJson.includes(enrolled1.wrappedPayload.ct),
            "saveWebAuthnKeyRecord double-wraps entire record with device_key at rest"
        );
        const loadedWa = await V.loadWebAuthnKeyRecord("primary");
        ok(
            (await V.hasWebAuthnKeyRecord("primary")) === true && deepEq(loadedWa, enrolled1),
            "loadWebAuthnKeyRecord unwraps and returns identical WebAuthn record"
        );
        await V.saveWebAuthnKeyRecord(enrolled2fa, "acct:second");
        await V.deleteWebAuthnKeyRecord("primary");
        ok(
            (await V.hasWebAuthnKeyRecord("primary")) === false &&
                (await V.loadWebAuthnKeyRecord("primary")) === null &&
                (await V.hasWebAuthnKeyRecord("acct:second")) === true,
            "deleteWebAuthnKeyRecord deletes only the target account's WebAuthn key"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 4. Bonus B: Encrypted Offline Edit Outbox
// ============================================================================
console.log("4. Bonus B Encrypted Offline Edit Outbox CRUD, zero-plaintext, cache & isolation");
{
    const mock = createMockIndexedDB();
    globalThis.indexedDB = mock.idb;
    try {
        const fpA = "outbox-alice-fp";
        const cfgA = C.encryptVerified(JSON.stringify({ file_password: fpA }), "MasterA1");
        const setA = C.encryptVerified(JSON.stringify({ offline_edit_outbox: true }), fpA);
        const origNoteCipher = C.encryptVerified("<div>Original banking note</div>", fpA);

        const fpB = "outbox-bob-fp";
        const cfgB = C.encryptVerified(JSON.stringify({ file_password: fpB }), "MasterB2");
        const setB = C.encryptVerified(JSON.stringify({ offline_edit_outbox: true }), fpB);

        const acctA = await V.resolveAccountKeyForEmail("alice@outbox.test");
        await V.syncVaultFromDrive({
            accountKey: acctA,
            filePassword: fpA,
            configCipher: cfgA,
            settingsCipher: setA,
            settingsJson: { offline_edit_outbox: true },
            accountEmail: "alice@outbox.test",
            username: "alice",
            fullName: "Alice Outbox",
            entriesList: [
                { id: "note-1", name: "banking", modifiedTime: "2026-03-01T00:00:00Z", md5Checksum: "m-orig" },
            ],
            downloadFn: async () => origNoteCipher,
        });

        const acctB = await V.resolveAccountKeyForEmail("bob@outbox.test");
        await V.syncVaultFromDrive({
            accountKey: acctB,
            filePassword: fpB,
            configCipher: cfgB,
            settingsCipher: setB,
            settingsJson: { offline_edit_outbox: true },
            accountEmail: "bob@outbox.test",
            username: "bob",
            fullName: "Bob Outbox",
            entriesList: [],
            downloadFn: async () => "",
        });

        // Enqueue 3 rapid back-to-back ops for Account A (create, update, sensitive update)
        const sealedSecret = SN.wrapSensitive(C.encryptVerified("<div>Top secret vault PIN 4242</div>", "NotePass99"));
        const op1 = await V.enqueueOfflineOutboxOp(
            {
                type: "create",
                targetId: "temp-note-100",
                tempId: "temp-note-100",
                name: "Offline Travel Plan",
                contentHtml: "<div>Flight JL005 confirmation XYZ987</div>",
                isSensitive: false,
                updatedAt: 1_710_000_000_001,
            },
            fpA,
            acctA
        );
        const op2 = await V.enqueueOfflineOutboxOp(
            {
                type: "update",
                targetId: "note-1",
                name: "banking",
                contentHtml: "<div>Updated banking routing 021000021</div>",
                isSensitive: false,
                baseModifiedTime: "2026-03-01T00:00:00Z",
                baseMd5Checksum: "m-orig",
                baseContentHash: "sha256:abc123",
                updatedAt: 1_710_000_000_002,
            },
            fpA,
            acctA
        );
        const op3 = await V.enqueueOfflineOutboxOp(
            {
                type: "create",
                targetId: "temp-sens-200",
                tempId: "temp-sens-200",
                name: "Sensitive Seed Phrase",
                sealedContent: sealedSecret,
                isSensitive: true,
                updatedAt: 1_710_000_000_003,
            },
            fpA,
            acctA
        );

        // Zero plaintext verification in raw IndexedDB offline_outbox store
        const rawOutboxJson = JSON.stringify(Array.from(mock.stores.get("offline_outbox").data.values()));
        ok(
            !rawOutboxJson.includes("Offline Travel Plan") &&
                !rawOutboxJson.includes("JL005") &&
                !rawOutboxJson.includes("021000021") &&
                !rawOutboxJson.includes("Sensitive Seed Phrase") &&
                !rawOutboxJson.includes("temp-note-100") &&
                !rawOutboxJson.includes("note-1") &&
                !rawOutboxJson.includes("sha256:abc123") &&
                !rawOutboxJson.includes(SN.SENSITIVE_PREFIX),
            "raw IndexedDB offline_outbox store contains ZERO plaintext names, IDs, content, or hashes"
        );
        const allRawOutbox = Array.from(mock.stores.get("offline_outbox").data.values());
        ok(
            allRawOutbox.length === 3 && allRawOutbox.every((r) => r.cipher?.wrapped === true),
            "every offline_outbox record is wrapped with device_key AES-GCM at rest"
        );

        // Count without filePassword
        ok(
            (await V.countOfflineOutboxOps(acctA)) === 3 && (await V.countOfflineOutboxOps(acctB)) === 0,
            "countOfflineOutboxOps counts per-account queued ops without requiring filePassword"
        );

        // Decrypt ops in strictly ascending seq order
        const opsA = await V.listOfflineOutboxOps(fpA, acctA);
        ok(
            opsA.length === 3 &&
                opsA[0].opId === op1.opId &&
                opsA[1].opId === op2.opId &&
                opsA[2].opId === op3.opId &&
                opsA[0].seq < opsA[1].seq &&
                opsA[1].seq < opsA[2].seq &&
                opsA[0].op.type === "create" &&
                opsA[0].op.name === "Offline Travel Plan" &&
                opsA[1].op.type === "update" &&
                opsA[1].op.baseMd5Checksum === "m-orig" &&
                opsA[1].op.baseContentHash === "sha256:abc123" &&
                opsA[2].op.isSensitive === true &&
                opsA[2].op.sealedContent === sealedSecret,
            "listOfflineOutboxOps decrypts and returns queued ops in strictly ascending seq order"
        );

        // Wrong filePassword must fail to decrypt outbox ops
        let wrongFpOutboxThrew = false;
        try {
            await V.listOfflineOutboxOps("wrong-file-password", acctA);
        } catch (_) {
            wrongFpOutboxThrew = true;
        }
        ok(wrongFpOutboxThrew, "listOfflineOutboxOps rejects wrong filePassword");

        // Immediate local offline cache update: reopening notes offline shows saved edits!
        const manA = await V.readDecryptedManifest(fpA, acctA);
        const createdEntry = manA.entries.find((e) => e.id === "temp-note-100");
        const updatedEntry = manA.entries.find((e) => e.id === "note-1");
        const sensEntry = manA.entries.find((e) => e.id === "temp-sens-200");
        const createdPlain = C.decryptData(await V.readCachedEntryCipher(createdEntry.localKey, acctA), fpA);
        const updatedPlain = C.decryptData(await V.readCachedEntryCipher(updatedEntry.localKey, acctA), fpA);
        const sensLayer1 = C.decryptData(await V.readCachedEntryCipher(sensEntry.localKey, acctA), fpA);
        ok(
            createdPlain === "<div>Flight JL005 confirmation XYZ987</div>" &&
                updatedPlain === "<div>Updated banking routing 021000021</div>" &&
                SN.isSensitiveContent(sensLayer1) &&
                C.decryptData(SN.unwrapSensitive(sensLayer1), "NotePass99") === "<div>Top secret vault PIN 4242</div>",
            "enqueueOfflineOutboxOp immediately updates vault_manifest & vault_entries (preserving sensitive double-encryption)"
        );

        // Remove single op
        await V.removeOfflineOutboxOp(op1.opId);
        ok(
            (await V.countOfflineOutboxOps(acctA)) === 2 &&
                (await V.listOfflineOutboxOps(fpA, acctA)).map((x) => x.opId).join(",") === `${op2.opId},${op3.opId}`,
            "removeOfflineOutboxOp removes only the targeted opId"
        );

        // Enqueue for Account B & verify listTrustedAccounts + clearOfflineOutbox + forgetDevice isolation
        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "bob-tmp-1", name: "Bob Draft", contentHtml: "<p>Bob1</p>" },
            fpB,
            acctB
        );
        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "bob-tmp-2", name: "Bob Draft 2", contentHtml: "<p>Bob2</p>" },
            fpB,
            acctB
        );
        const summary = await V.listTrustedAccounts();
        const rowA = summary.find((a) => a.accountKey === acctA);
        const rowB = summary.find((a) => a.accountKey === acctB);
        ok(
            rowA.pendingOutboxCount === 2 && rowB.pendingOutboxCount === 2,
            "listTrustedAccounts reports exact per-account pendingOutboxCount"
        );

        const clearedB = await V.clearOfflineOutbox(acctB);
        ok(
            clearedB === 2 &&
                (await V.countOfflineOutboxOps(acctB)) === 0 &&
                (await V.countOfflineOutboxOps(acctA)) === 2,
            "clearOfflineOutbox clears only the target account's queued ops"
        );

        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "bob-tmp-3", name: "Bob Draft 3", contentHtml: "<p>Bob3</p>" },
            fpB,
            acctB
        );
        await V.forgetDevice(acctB);
        ok(
            (await V.countOfflineOutboxOps(acctB)) === 0 &&
                (await V.countOfflineOutboxOps(acctA)) === 2 &&
                (await V.listOfflineOutboxOps(fpA, acctA)).length === 2,
            "forgetDevice(acctB) purges only Account B's outbox while Account A's outbox stays intact"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 5. www/js/lib/vaultBackup.js (#6 Full Encrypted Backup & Restore)
// ============================================================================
console.log("\n5. vaultBackup.js — encrypted backup build, parse, zero-plaintext guard, verification & restore planning");
{
    ok(B.BACKUP_SCHEMA_VERSION === "enotesmgr-backup-v1", "BACKUP_SCHEMA_VERSION is 'enotesmgr-backup-v1'");

    // Dated filename helper
    const fname = B.buildBackupFilename(new Date("2026-12-27T13:05:00.000Z"));
    ok(fname === "enotesmgr-backup-2026-12-27.enotesmgr-backup.json", `buildBackupFilename produces dated filename (${fname})`);
    const fnameFallback = B.buildBackupFilename("not-a-valid-date");
    ok(/^enotesmgr-backup-\d{4}-\d{2}-\d{2}\.enotesmgr-backup\.json$/.test(fnameFallback), "buildBackupFilename falls back cleanly on invalid date");

    // Real WASM-encrypted vault blobs
    const backupMaster = "BackupMaster#2026";
    const backupFp = "33333333-4444-5555-6666-777777777777";
    const configCipher = C.encryptData(JSON.stringify({ file_password: backupFp, auth_version: 2 }), backupMaster);
    const settingsCipher = C.encryptData(JSON.stringify({ theme: "Dark", timeout: 300 }), backupFp);
    const noteAlphaSecret = "UNIQUE_ALPHA_SECRET_49102";
    const noteBetaSecret = "UNIQUE_BETA_SECRET_88219";
    const trashGammaSecret = "UNIQUE_TRASH_SECRET_77331";
    const alphaCipher = C.encryptData(`<p>${noteAlphaSecret}</p>`, backupFp);
    const betaCipher = C.encryptData(SN.wrapSensitive(C.encryptData(`<p>${noteBetaSecret}</p>`, "SensPass!1")), backupFp);
    const gammaCipher = C.encryptData(`<p>${trashGammaSecret}</p>`, backupFp);

    const payloadJson = B.buildEncryptedBackupPayload({
        accountEmailHint: "  alice@example.com  ",
        configCipher,
        settingsCipher,
        entries: [
            {
                name: "Alpha Note",
                cipher: alphaCipher,
                appProperties: { FileType: "Text", __proto__: "ignored", Custom: "ok" },
                modifiedTime: "2026-12-26T10:00:00.000Z",
                plaintextLeakAttempt: "MUST_BE_STRIPPED",
            },
            {
                name: "Beta Sensitive",
                cipher: betaCipher,
                appProperties: { FileType: "Text", Sensitive: "true" },
                modifiedTime: "2026-12-26T11:00:00.000Z",
            },
        ],
        trash: [
            {
                name: "Old Trash Note",
                cipher: gammaCipher,
                appProperties: { FileType: "Text" },
            },
        ],
        exportedAt: new Date("2026-12-27T12:00:00.000Z"),
    });

    ok(
        !payloadJson.includes(backupMaster) &&
            !payloadJson.includes(backupFp) &&
            !payloadJson.includes(noteAlphaSecret) &&
            !payloadJson.includes(noteBetaSecret) &&
            !payloadJson.includes(trashGammaSecret) &&
            !payloadJson.includes("MUST_BE_STRIPPED"),
        "buildEncryptedBackupPayload serializes ZERO plaintext, Master Password, file_password, or extra unallowlisted fields"
    );

    // Parse with UTF-8 BOM & verify round-trip fields
    const parsed = B.parseEncryptedBackupPayload("\uFEFF" + payloadJson);
    ok(
        parsed.schema === B.BACKUP_SCHEMA_VERSION &&
            parsed.exportedAt === "2026-12-27T12:00:00.000Z" &&
            parsed.accountEmailHint === "alice@example.com" &&
            parsed.counts.entries === 2 &&
            parsed.counts.trash === 1 &&
            parsed.config.cipher === configCipher &&
            parsed.settings && parsed.settings.cipher === settingsCipher &&
            parsed.entries[0].appProperties.FileType === "Text" &&
            parsed.entries[0].appProperties.Custom === "ok" &&
            !Object.prototype.hasOwnProperty.call(parsed.entries[0].appProperties, "__proto__") &&
            parsed.trash[0].name === "Old Trash Note",
        "parseEncryptedBackupPayload strips UTF-8 BOM and round-trips schema, config, settings, entries, and trash"
    );

    // Zero-plaintext guard rejects JSON, HTML, sensitive envelope prefix, or file_password marker
    const rejects = (fn) => {
        try {
            fn();
            return false;
        } catch {
            return true;
        }
    };
    ok(
        rejects(() => B.buildEncryptedBackupPayload({ configCipher: '{"file_password":"abc"}' })),
        "buildEncryptedBackupPayload rejects JSON plaintext in configCipher"
    );
    ok(
        rejects(() => B.buildEncryptedBackupPayload({ configCipher, entries: [{ name: "Bad", cipher: "<p>hello</p>" }] })),
        "buildEncryptedBackupPayload rejects HTML plaintext in entry cipher"
    );
    ok(
        rejects(() => B.buildEncryptedBackupPayload({ configCipher, entries: [{ name: "Bad", cipher: "<<eNotesMgr-sensitive-v1>>abc" }] })),
        "buildEncryptedBackupPayload rejects sensitive envelope prefix without outer encryption"
    );
    ok(
        rejects(() => B.buildEncryptedBackupPayload({ configCipher, settingsCipher: '{"theme":"Dark"}' })),
        "buildEncryptedBackupPayload rejects JSON plaintext in settingsCipher"
    );

    // Parser validation rejections
    ok(rejects(() => B.parseEncryptedBackupPayload("")), "parseEncryptedBackupPayload rejects empty string");
    ok(rejects(() => B.parseEncryptedBackupPayload("{broken json")), "parseEncryptedBackupPayload rejects malformed JSON");
    ok(
        rejects(() => B.parseEncryptedBackupPayload(JSON.stringify({ schema: "unknown-v99", config: { cipher: configCipher }, entries: [], trash: [] }))),
        "parseEncryptedBackupPayload rejects unsupported schema version"
    );
    const countTampered = JSON.parse(payloadJson);
    countTampered.counts.entries = 99;
    ok(
        rejects(() => B.parseEncryptedBackupPayload(JSON.stringify(countTampered))),
        "parseEncryptedBackupPayload rejects truncated/count-mismatched backup"
    );
    const plainTampered = JSON.parse(payloadJson);
    plainTampered.entries[0].cipher = "<script>alert(1)</script>";
    ok(
        rejects(() => B.parseEncryptedBackupPayload(JSON.stringify(plainTampered))),
        "parseEncryptedBackupPayload rejects plaintext-contaminated entry cipher"
    );

    // Master Password verification with real WASM decryptData
    const verified = await B.verifyBackupMasterPassword(parsed, backupMaster, { decryptFn: C.decryptData });
    ok(
        verified.filePassword === backupFp && verified.configJson.auth_version === 2,
        "verifyBackupMasterPassword decrypts backup config.json with real WASM crypto and returns filePassword"
    );
    let wrongPwErr = null;
    try {
        await B.verifyBackupMasterPassword(parsed, "WrongPassword!", { decryptFn: C.decryptData });
    } catch (e) {
        wrongPwErr = e;
    }
    ok(
        wrongPwErr !== null && /incorrect master password/i.test(wrongPwErr.message),
        "verifyBackupMasterPassword rejects wrong Master Password with clear error"
    );

    // Restore planning: merge vs overwrite + duplicate names inside backup
    const dupBackup = {
        entries: [
            { name: "Alpha Note", cipher: alphaCipher, modifiedTime: "2026-01-01T00:00:00Z" },
            { name: "Alpha Note", cipher: betaCipher, modifiedTime: "2026-02-01T00:00:00Z" },
            { name: "New One", cipher: gammaCipher },
            { name: "New One", cipher: alphaCipher },
        ],
    };
    const mergePlan = B.planBackupRestore({
        parsedBackup: dupBackup,
        existingEntryNames: [{ name: "Alpha Note" }],
        mode: "merge",
    });
    ok(
        mergePlan.toCreate.length === 1 &&
            mergePlan.toCreate[0].name === "New One" &&
            mergePlan.toCreate[0].cipher === gammaCipher &&
            mergePlan.toOverwrite.length === 0 &&
            mergePlan.skipped.length === 3,
        "planBackupRestore(mode='merge') creates only missing entries and skips existing + in-backup duplicates"
    );
    const overwritePlan = B.planBackupRestore({
        parsedBackup: dupBackup,
        existingEntryNames: ["Alpha Note"],
        mode: "overwrite",
    });
    ok(
        overwritePlan.toOverwrite.length === 1 &&
            overwritePlan.toOverwrite[0].name === "Alpha Note" &&
            overwritePlan.toOverwrite[0].cipher === betaCipher &&
            overwritePlan.toCreate.length === 1 &&
            overwritePlan.toCreate[0].name === "New One" &&
            overwritePlan.toCreate[0].cipher === alphaCipher &&
            overwritePlan.skipped.length === 2,
        "planBackupRestore(mode='overwrite') overwrites matching names and prefers latest duplicate inside backup"
    );
    ok(
        rejects(() => B.planBackupRestore({ parsedBackup: dupBackup, mode: "wipe" })),
        "planBackupRestore rejects unsupported restore mode"
    );
}

// ============================================================================
// 6. www/js/lib/csvImport.js (#6 Local Password Manager CSV Importer)
// ============================================================================
console.log("\n6. csvImport.js — RFC 4180 parsing, dialect detection, disambiguation & XSS-safe HTML");
{
    // RFC 4180 parser: BOM, CRLF, embedded commas/newlines, escaped "" quotes, blank lines
    const trickyCsv =
        '\uFEFFname,url,username,password,note\r\n' +
        '"Bank, Inc.",https://bank.example,"alice@example.com","p""w,1","Line 1\r\nLine 2"\r\n' +
        '\r\n';
    const rfc = CSV.parseCsvRfc4180(trickyCsv);
    ok(
        deepEq(rfc.headers, ["name", "url", "username", "password", "note"]) &&
            rfc.rows.length === 1 &&
            rfc.rows[0][0] === "Bank, Inc." &&
            rfc.rows[0][3] === 'p"w,1' &&
            rfc.rows[0][4] === "Line 1\nLine 2",
        "parseCsvRfc4180 handles UTF-8 BOM, CRLF, quoted commas, escaped quotes, embedded newlines, and trailing blank lines"
    );

    let unterminatedErr = null;
    try {
        CSV.parseCsvRfc4180('name,password\n"unterminated,secret');
    } catch (e) {
        unterminatedErr = e;
    }
    ok(unterminatedErr !== null && /unterminated/i.test(unterminatedErr.message), "parseCsvRfc4180 throws clear error on unterminated quote");

    // Dialect detection across all supported exports + unrecognized
    ok(CSV.detectCsvDialect(["name", "url", "username", "password", "note"]) === "chrome", "detectCsvDialect identifies Chrome/Chromium CSV");
    ok(CSV.detectCsvDialect(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"]) === "bitwarden", "detectCsvDialect identifies Bitwarden CSV");
    ok(CSV.detectCsvDialect(["Title", "Website", "Username", "Password", "OTPAuth", "Notes"]) === "1password", "detectCsvDialect identifies 1Password CSV");
    ok(CSV.detectCsvDialect(["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP"]) === "keepass", "detectCsvDialect identifies KeePassXC CSV");
    ok(CSV.detectCsvDialect(["Service", "Email", "Pass"]) === "generic", "detectCsvDialect falls back to generic for standard columns");
    ok(CSV.detectCsvDialect(["foo", "bar", "baz"]) === null, "detectCsvDialect returns null for unrecognized CSV");

    // Full Bitwarden CSV parsing: login + secure note + unsupported card skipped + duplicate disambiguation + URL fallback title
    const bitwardenCsv = [
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
        "Work,0,login,GitHub,Primary dev account,,0,https://github.com,alice@work.example,GhPass!1,otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        "Personal,0,login,GitHub,,,0,https://github.com,alice@home.example,GhPass!2,",
        "Personal,0,login,GitHub,,,0,https://github.com,alice@home.example,GhPass!3,",
        'Personal,0,note,Wi-Fi Recovery,"SSID: HomeNet\nPIN: 4455",,0,,,,',
        "Wallet,0,card,Visa Card,Should skip card,,0,,,,",
        "Web,0,login,,Fallback title from host,,0,https://www.portal.example.org/login,user1,Pass99!,",
    ].join("\n");
    const bwParsed = CSV.parsePasswordManagerCsv(bitwardenCsv);
    ok(
        bwParsed.dialect === "bitwarden" &&
            bwParsed.entries.length === 5 &&
            bwParsed.skippedCount === 1 &&
            bwParsed.entries[0].title === "GitHub (alice@work.example)" &&
            bwParsed.entries[1].title === "GitHub (alice@home.example)" &&
            bwParsed.entries[2].title === "GitHub (alice@home.example) (2)" &&
            bwParsed.entries[3].title === "Wi-Fi Recovery" &&
            bwParsed.entries[3].notes === "SSID: HomeNet\nPIN: 4455" &&
            bwParsed.entries[4].title === "portal.example.org" &&
            bwParsed.entries[0].totp.startsWith("otpauth://totp/GitHub:alice"),
        "parsePasswordManagerCsv parses Bitwarden logins + notes, skips card rows, disambiguates duplicates, and derives fallback title from URL"
    );

    // Chrome, 1Password, KeePass quick parse checks
    const chromeRes = CSV.parsePasswordManagerCsv("name,url,username,password,note\nAcme,https://acme.example,bob,S3cr3t!,Billing");
    const opRes = CSV.parsePasswordManagerCsv("Title,Website,Username,Password,OTPAuth,Notes\nCloud,https://cloud.example,bob,OpPass,JBSWY3DPEHPK3PXP,Prod");
    const kpRes = CSV.parsePasswordManagerCsv("Group,Title,Username,Password,URL,Notes,TOTP\nRoot/Dev,SSH,root,KpPass,https://ssh.example,Box,JBSWY3DPEHPK3PXP");
    ok(
        chromeRes.dialect === "chrome" && chromeRes.entries[0].notes === "Billing" &&
            opRes.dialect === "1password" && opRes.entries[0].totp === "JBSWY3DPEHPK3PXP" &&
            kpRes.dialect === "keepass" && kpRes.entries[0].folder === "Root/Dev",
        "parsePasswordManagerCsv supports Chrome, 1Password, and KeePassXC exports cleanly"
    );

    // XSS escaping + WYSIWYG <span class="secret-mask"> masking (zero raw || syntax)
    const xssEntry = {
        title: '<script>alert("t")</script>',
        folder: 'Work & "Ops"',
        url: 'https://evil.example/?a=1&b="><img src=x onerror=alert(1)>',
        username: "<b>alice</b>",
        password: "Normal<Pass>&1",
        totp: "JBSWY3DPEHPK3PXP",
        notes: "Line 1 <svg onload=alert(1)>\nLine 2",
    };
    const xssHtml = CSV.formatEntryAsNoteHtml(xssEntry);
    ok(
        !xssHtml.includes("<script>") &&
            !xssHtml.includes("<img") &&
            !xssHtml.includes("<svg") &&
            !xssHtml.includes("||") &&
            xssHtml.includes("&lt;script&gt;alert(&quot;t&quot;)&lt;/script&gt;") &&
            xssHtml.includes('<div>Password: <span class="secret-mask">Normal&lt;Pass&gt;&amp;1</span></div>') &&
            xssHtml.includes("<div>TOTP: JBSWY3DPEHPK3PXP</div>") &&
            xssHtml.includes("<div>Notes: Line 1 &lt;svg onload=alert(1)&gt;</div>") &&
            xssHtml.includes("<div>Line 2</div>"),
        "formatEntryAsNoteHtml strictly escapes HTML/XSS payloads and wraps normal passwords in <span class=\"secret-mask\"> with ZERO raw ||"
    );

    const pipeHtml = CSV.formatEntryAsNoteHtml({
        title: "Pipe & Multiline Pass",
        password: "abc|def<1>\r\nline2\nline3",
    });
    ok(
        pipeHtml.includes('<div>Password: <span class="secret-mask">abc|def&lt;1&gt;<br>line2<br>line3</span></div>') &&
            !pipeHtml.includes("||"),
        "formatEntryAsNoteHtml wraps pipe-containing and multiline passwords in <span class=\"secret-mask\"> with <br> and ZERO raw ||"
    );

    const combinedHtml = CSV.formatCombinedEntriesAsNoteHtml(
        [
            { title: "One", url: "https://one.example.com", username: "u1", password: "p1" },
            { title: "Two", url: "https://two.example.com", username: "u2", password: "p2" },
        ],
        "Imported <Test>"
    );
    ok(
        combinedHtml.startsWith("<h2>Imported &lt;Test&gt;</h2>") &&
            combinedHtml.includes("\n<hr>\n") &&
            combinedHtml.includes("<h3>One</h3>") &&
            combinedHtml.includes("<h3>Two</h3>") &&
            combinedHtml.includes('<div>Password: <span class="secret-mask">p1</span></div>') &&
            combinedHtml.includes('<div>Password: <span class="secret-mask">p2</span></div>') &&
            !combinedHtml.includes("||"),
        "formatCombinedEntriesAsNoteHtml escapes title, joins formatted entries with <hr>, and emits <span class=\"secret-mask\"> with ZERO raw ||"
    );

    // Cross-integration: CSV-imported notes integrate cleanly with Password Rotation & Login Parser
    const csvSingleNote = CSV.formatEntryAsNoteHtml({
        title: "Bank Portal",
        url: "https://portal.examplebank.com/login",
        username: "alice@examplebank.com",
        password: "CsvOldPass!42",
        totp: "JBSWY3DPEHPK3PXP",
        notes: "Primary checking account",
    });
    const rotatedCsv = SNM.rotatePasswordInHtml(csvSingleNote, "CsvNewPass!99", { dateStr: "2026-12-30" });
    const parsedSingle = LP.extractAllLoginsFromHtml(csvSingleNote, "Bank Portal");
    const parsedCombined = LP.extractAllLoginsFromHtml(combinedHtml, "Imported Passwords");
    ok(
        rotatedCsv.updated === true &&
            rotatedCsv.oldPassword === "CsvOldPass!42" &&
            rotatedCsv.archivedOld === true &&
            rotatedCsv.html.includes('<div>Password: <span class="secret-mask">CsvNewPass!99</span></div>') &&
            rotatedCsv.html.includes('<div><strong>Previous password (2026-12-30):</strong> <span class="secret-mask">CsvOldPass!42</span></div>') &&
            !rotatedCsv.html.includes("||") &&
            parsedSingle.logins.length === 1 &&
            parsedSingle.logins[0].username === "alice@examplebank.com" &&
            parsedSingle.logins[0].password === "CsvOldPass!42" &&
            parsedSingle.logins[0].domain === "examplebank.com" &&
            parsedCombined.logins.length === 2 &&
            parsedCombined.logins[0].password === "p1" &&
            parsedCombined.logins[1].password === "p2",
        "CSV-imported single & combined notes integrate cleanly with rotatePasswordInHtml and loginParser (zero raw ||)"
    );
}

// ============================================================================
// 7. file_password Key Rotation Auto-Purge (WebAuthn passkeys & offline outbox)
// ============================================================================
console.log("\n7. file_password key rotation auto-purge on syncVaultFromDrive & saveTrustedConfigAndSettings");
{
    const mock = createMockIndexedDB();
    globalThis.indexedDB = mock.idb;
    try {
        const fpA1 = "alice-fp-v1-secret";
        const fpA2 = "alice-fp-v2-rotated";
        const fpA3 = "alice-fp-v3-rotated";
        const cfgA1 = C.encryptVerified(JSON.stringify({ file_password: fpA1 }), "AliceMaster1!");
        const setA1 = C.encryptVerified(JSON.stringify({ offline_edit_outbox: true, device_epoch: 1 }), fpA1);
        const a1NoteV1 = C.encryptVerified("<div>Alice note under v1 key</div>", fpA1);

        const fpB = "bob-fp-isolated-secret";
        const cfgB = C.encryptVerified(JSON.stringify({ file_password: fpB }), "BobMaster2!");
        const setB = C.encryptVerified(JSON.stringify({ offline_edit_outbox: true, device_epoch: 1 }), fpB);
        const b1Note = C.encryptVerified("<div>Bob isolated note</div>", fpB);

        const acctA = await V.resolveAccountKeyForEmail("alice@rotate.test");
        const initSyncA = await V.syncVaultFromDrive({
            accountKey: acctA,
            filePassword: fpA1,
            configCipher: cfgA1,
            settingsCipher: setA1,
            settingsJson: { offline_edit_outbox: true, device_epoch: 1 },
            accountEmail: "alice@rotate.test",
            username: "alice",
            fullName: "Alice Rotate",
            entriesList: [
                { id: "a-note-1", name: "secrets", modifiedTime: "2026-04-01T00:00:00Z", md5Checksum: "m-a1" },
            ],
            downloadFn: async () => a1NoteV1,
        });
        ok(initSyncA.keyRotated === false, "initial syncVaultFromDrive without prior manifest reports keyRotated: false");

        const acctB = await V.resolveAccountKeyForEmail("bob@rotate.test");
        const initSyncB = await V.syncVaultFromDrive({
            accountKey: acctB,
            filePassword: fpB,
            configCipher: cfgB,
            settingsCipher: setB,
            settingsJson: { offline_edit_outbox: true, device_epoch: 1 },
            accountEmail: "bob@rotate.test",
            username: "bob",
            fullName: "Bob Isolated",
            entriesList: [
                { id: "b-note-1", name: "bob-secrets", modifiedTime: "2026-04-01T00:00:00Z", md5Checksum: "m-b1" },
            ],
            downloadFn: async () => b1Note,
        });
        ok(initSyncB.keyRotated === false, "initial syncVaultFromDrive for second account reports keyRotated: false");

        const waRecA1 = {
            credentialIdB64: "YWxpY2UtdjE=",
            mode: "unlock",
            wrappedPayload: { v: 1, iv: "aXYx", ct: "Y3Qx" },
        };
        const waRecB = {
            credentialIdB64: "Ym9iLWlzb2xhdGVk",
            mode: "unlock",
            wrappedPayload: { v: 1, iv: "aXZi", ct: "Y3Ri" },
        };
        await V.saveWebAuthnKeyRecord(waRecA1, acctA);
        await V.saveWebAuthnKeyRecord(waRecB, acctB);

        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "tmp-a-1", name: "Alice Draft", contentHtml: "<p>Draft A1</p>" },
            fpA1,
            acctA
        );
        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "tmp-b-1", name: "Bob Draft", contentHtml: "<p>Draft B</p>" },
            fpB,
            acctB
        );

        // Normal sync with SAME filePassword must preserve WebAuthn key & offline outbox (keyRotated: false)
        let normalSyncDownloads = 0;
        const normalSyncA = await V.syncVaultFromDrive({
            accountKey: acctA,
            filePassword: fpA1,
            configCipher: cfgA1,
            settingsCipher: setA1,
            settingsJson: { offline_edit_outbox: true, device_epoch: 1 },
            accountEmail: "alice@rotate.test",
            username: "alice",
            fullName: "Alice Rotate",
            entriesList: [
                { id: "a-note-1", name: "secrets", modifiedTime: "2026-04-01T00:00:00Z", md5Checksum: "m-a1" },
            ],
            downloadFn: async () => {
                normalSyncDownloads++;
                return a1NoteV1;
            },
        });
        ok(
            normalSyncA.keyRotated === false &&
                normalSyncDownloads === 0 &&
                (await V.hasWebAuthnKeyRecord(acctA)) === true &&
                deepEq(await V.loadWebAuthnKeyRecord(acctA), waRecA1) &&
                (await V.countOfflineOutboxOps(acctA)) === 1 &&
                (await V.listOfflineOutboxOps(fpA1, acctA))[0].op.name === "Alice Draft",
            "normal syncVaultFromDrive with same filePassword preserves WebAuthn key and offline outbox (keyRotated: false)"
        );

        // Normal Master Password change via saveTrustedConfigAndSettings (new configCipher, SAME filePassword)
        // must NOT wipe WebAuthn key or offline outbox
        const cfgANewMaster = C.encryptVerified(JSON.stringify({ file_password: fpA1 }), "AliceMasterChanged2!");
        const saveNormalRes = await V.saveTrustedConfigAndSettings({
            accountKey: acctA,
            accountEmail: "alice@rotate.test",
            filePassword: fpA1,
            configCipher: cfgANewMaster,
            settingsCipher: setA1,
        });
        ok(
            saveNormalRes.keyRotated === false &&
                (await V.hasWebAuthnKeyRecord(acctA)) === true &&
                (await V.countOfflineOutboxOps(acctA)) === 1,
            "saveTrustedConfigAndSettings with changed Master Password but same filePassword preserves WebAuthn and outbox"
        );

        // Record old localKey for a-note-1 before rotation so we verify old ciphertext is purged
        const prevManA = await V.readDecryptedManifest(fpA1, acctA);
        const oldLocalKeyA = prevManA.entries.find((e) => e.id === "a-note-1").localKey;

        // Rotated file_password sync WITHOUT device_epoch bump (mimicking older CLI -m rotate)
        const cfgA2 = C.encryptVerified(JSON.stringify({ file_password: fpA2 }), "AliceMasterChanged2!");
        const setA2 = C.encryptVerified(JSON.stringify({ offline_edit_outbox: true, device_epoch: 1 }), fpA2);
        const a1NoteV2 = C.encryptVerified("<div>Alice note re-encrypted under v2 key</div>", fpA2);
        let rotDownloads = 0;
        const rotSyncA = await V.syncVaultFromDrive({
            accountKey: acctA,
            filePassword: fpA2,
            configCipher: cfgA2,
            settingsCipher: setA2,
            settingsJson: { offline_edit_outbox: true, device_epoch: 1 },
            accountEmail: "alice@rotate.test",
            username: "alice",
            fullName: "Alice Rotate",
            entriesList: [
                // Keep identical modifiedTime & md5Checksum to prove rotated sync refuses stale cache reuse
                { id: "a-note-1", name: "secrets", modifiedTime: "2026-04-01T00:00:00Z", md5Checksum: "m-a1" },
            ],
            downloadFn: async () => {
                rotDownloads++;
                return a1NoteV2;
            },
        });
        const newManA = await V.readDecryptedManifest(fpA2, acctA);
        const newEntryA = newManA.entries.find((e) => e.id === "a-note-1");
        const decryptedNewNoteA = C.decryptData(await V.readCachedEntryCipher(newEntryA.localKey, acctA), fpA2);
        ok(
            rotSyncA.keyRotated === true &&
                rotDownloads === 1 &&
                (await V.hasWebAuthnKeyRecord(acctA)) === false &&
                (await V.loadWebAuthnKeyRecord(acctA)) === null &&
                (await V.countOfflineOutboxOps(acctA)) === 0 &&
                !mock.stores.get("vault_entries").data.has(oldLocalKeyA) &&
                decryptedNewNoteA === "<div>Alice note re-encrypted under v2 key</div>",
            "syncVaultFromDrive with rotated filePassword purges stale WebAuthn key, offline outbox, and old entries and returns keyRotated: true"
        );

        // Multi-account isolation: Bob's WebAuthn key, outbox, manifest & entries MUST remain 100% untouched
        const manB = await V.readDecryptedManifest(fpB, acctB);
        const bobNotePlain = C.decryptData(await V.readCachedEntryCipher(manB.entries[0].localKey, acctB), fpB);
        const bobOutbox = await V.listOfflineOutboxOps(fpB, acctB);
        ok(
            (await V.hasWebAuthnKeyRecord(acctB)) === true &&
                deepEq(await V.loadWebAuthnKeyRecord(acctB), waRecB) &&
                (await V.countOfflineOutboxOps(acctB)) === 1 &&
                bobOutbox.length === 1 &&
                bobOutbox[0].op.name === "Bob Draft" &&
                bobNotePlain === "<div>Bob isolated note</div>",
            "key-rotation auto-purge for Account A leaves Account B WebAuthn key, outbox, and cached vault 100% untouched"
        );

        // saveTrustedConfigAndSettings with rotated filePassword (old manifest undecryptable) also purges
        // Account A's stale WebAuthn key & outbox while keeping Account B untouched
        await V.saveWebAuthnKeyRecord(
            { credentialIdB64: "YWxpY2UtdjI=", mode: "unlock", wrappedPayload: { v: 1, iv: "aXYy", ct: "Y3Qy" } },
            acctA
        );
        await V.enqueueOfflineOutboxOp(
            { type: "create", targetId: "tmp-a-2", name: "Alice Draft V2", contentHtml: "<p>Draft A2</p>" },
            fpA2,
            acctA
        );
        const cfgA3 = C.encryptVerified(JSON.stringify({ file_password: fpA3 }), "AliceMasterChanged2!");
        const setA3 = C.encryptVerified(JSON.stringify({ offline_edit_outbox: true, device_epoch: 1 }), fpA3);
        const saveRotRes = await V.saveTrustedConfigAndSettings({
            accountKey: acctA,
            accountEmail: "alice@rotate.test",
            filePassword: fpA3,
            configCipher: cfgA3,
            settingsCipher: setA3,
        });
        ok(
            saveRotRes.keyRotated === true &&
                (await V.hasWebAuthnKeyRecord(acctA)) === false &&
                (await V.countOfflineOutboxOps(acctA)) === 0 &&
                (await V.hasWebAuthnKeyRecord(acctB)) === true &&
                (await V.countOfflineOutboxOps(acctB)) === 1,
            "saveTrustedConfigAndSettings with rotated filePassword purges only Account A WebAuthn key and outbox"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

// ============================================================================
// 8. Sync Resilience: fastUtf8ByteLength, formatSafeSyncError, Cursor GC & Rollback
// ============================================================================
console.log("8. Sync resilience: fastUtf8ByteLength, formatSafeSyncError, streaming cursor, key healing & orphan rollback");
{
    // 8a. Zero-copy fastUtf8ByteLength matches TextEncoder / Buffer.byteLength exactly
    const sampleAscii = "QWERTYUIOPasdfghjkl1234567890+/=".repeat(1000);
    const sampleUtf8 = "Hello café 日本語 🔐🚀 — naïve";
    ok(V.fastUtf8ByteLength("") === 0 && V.fastUtf8ByteLength(null) === 0, "fastUtf8ByteLength handles empty and non-string inputs");
    ok(
        V.fastUtf8ByteLength(sampleAscii) === sampleAscii.length &&
            V.fastUtf8ByteLength(sampleAscii) === Buffer.byteLength(sampleAscii, "utf8"),
        "fastUtf8ByteLength returns exact ASCII length without allocation"
    );
    ok(
        V.fastUtf8ByteLength(sampleUtf8) === Buffer.byteLength(sampleUtf8, "utf8"),
        "fastUtf8ByteLength matches UTF-8 byte length for multi-byte & emoji strings"
    );

    // 8b. formatSafeSyncError: helpful safe diagnostics with ZERO secret leakage
    const secrets = [
        "SuperSecretMasterPw!",
        "secret-note-title",
        "alice@private.example",
        "eyJhbGciOiFakeToken",
        "raw-drive-error-body-xyz",
    ];
    const assertZeroSecrets = (formatted, label) => {
        const leaked = secrets.filter((s) => formatted.includes(s));
        ok(
            leaked.length === 0,
            `${label} leaks zero secrets (${formatted})` + (leaked.length ? " LEAKED: " + leaked.join(",") : "")
        );
    };

    const quotaErr = Object.assign(new Error(`Quota exceeded for ${secrets[1]} ${secrets[2]}`), {
        name: "QuotaExceededError",
        syncStep: "storeEntry",
    });
    const quotaMsg = V.formatSafeSyncError(quotaErr);
    ok(quotaMsg.includes("quota") && quotaMsg.includes("step: storeEntry"), `QuotaExceededError formatted safely: ${quotaMsg}`);
    assertZeroSecrets(quotaMsg, "QuotaExceededError");

    const http503Err = Object.assign(new Error(`Drive API error 503: ${secrets[4]} ${secrets[3]}`), {
        status: 503,
        syncStep: "download",
    });
    const http503Msg = V.formatSafeSyncError(http503Err);
    ok(http503Msg.includes("HTTP 503") && http503Msg.includes("step: download"), `HTTP 503 formatted safely: ${http503Msg}`);
    assertZeroSecrets(http503Msg, "HTTP 503");

    const http403Err = Object.assign(new Error(`Drive API error 403: ${secrets[1]}`), {
        status: 403,
        syncStep: "download",
    });
    const http403Msg = V.formatSafeSyncError(http403Err);
    ok(http403Msg.includes("HTTP 403") && http403Msg.includes("step: download"), `HTTP 403 formatted safely: ${http403Msg}`);
    assertZeroSecrets(http403Msg, "HTTP 403");

    const http429Err = Object.assign(new Error(`Drive API error 429: ${secrets[4]}`), {
        status: 429,
        syncStep: "listEntries",
    });
    const http429Msg = V.formatSafeSyncError(http429Err);
    ok(http429Msg.includes("HTTP 429") && http429Msg.includes("step: listEntries"), `HTTP 429 formatted safely: ${http429Msg}`);
    assertZeroSecrets(http429Msg, "HTTP 429");

    const netErr = Object.assign(new TypeError(`Failed to fetch https://googleapis.com/${secrets[1]}?token=${secrets[3]}`), {
        syncStep: "download",
        syncPhase: "fetch",
        syncItemIndex: 2,
        syncItemTotal: 5,
        syncSizeBytes: 2_500_000,
    });
    const netMsg = V.formatSafeSyncError(netErr);
    ok(
        netMsg.includes("network connection interrupted") &&
            netMsg.includes("failed-to-fetch") &&
            netMsg.includes("step: download") &&
            netMsg.includes("phase: fetch") &&
            netMsg.includes("item 2/5") &&
            netMsg.includes("~2.4 MB") &&
            netMsg.includes("online"),
        `network TypeError formatted with safe phase/item/size/online context: ${netMsg}`
    );
    assertZeroSecrets(netMsg, "network TypeError");

    const bodyDropErr = Object.assign(new TypeError(`network error while reading ${secrets[1]}`), {
        syncStep: "download",
        syncPhase: "body",
        syncItemIndex: 3,
        syncItemTotal: 4,
        syncSizeBytes: 8192,
    });
    const bodyDropMsg = V.formatSafeSyncError(bodyDropErr);
    ok(
        bodyDropMsg.includes("network connection interrupted") &&
            bodyDropMsg.includes("step: download") &&
            bodyDropMsg.includes("phase: body") &&
            bodyDropMsg.includes("item 3/4") &&
            bodyDropMsg.includes("~8 KB") &&
            bodyDropMsg.includes("online"),
        `mid-body stream TypeError formatted with phase: body context: ${bodyDropMsg}`
    );
    assertZeroSecrets(bodyDropMsg, "body drop TypeError");

    // Verify navigator.onLine === false reports "offline" tag
    const prevNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    try {
        Object.defineProperty(globalThis, "navigator", {
            configurable: true,
            value: { onLine: false },
        });
        const offlineNetMsg = V.formatSafeSyncError(bodyDropErr);
        ok(
            offlineNetMsg.includes("offline") && !offlineNetMsg.includes("online"),
            `formatSafeSyncError reports offline tag when navigator.onLine === false: ${offlineNetMsg}`
        );
    } finally {
        if (prevNavDesc) Object.defineProperty(globalThis, "navigator", prevNavDesc);
        else delete globalThis.navigator;
    }

    // JS programming TypeError in step: download MUST NOT be disguised as "network connection interrupted"!
    const jsBugErr = Object.assign(
        new TypeError(`Cannot read properties of undefined (reading '${secrets[1]}')`),
        {
            syncStep: "download",
            syncItemIndex: 1,
            syncItemTotal: 3,
        }
    );
    const jsBugMsg = V.formatSafeSyncError(jsBugErr);
    ok(
        jsBugMsg.includes("unexpected error (TypeError") &&
            jsBugMsg.includes("step: download") &&
            jsBugMsg.includes("item 1/3") &&
            !jsBugMsg.includes("network connection interrupted"),
        `JS programming TypeError is NOT disguised as network interruption: ${jsBugMsg}`
    );
    assertZeroSecrets(jsBugMsg, "JS programming TypeError");

    const blockedErr = Object.assign(new Error(`Blocked ${secrets[0]}`), {
        name: "BlockedError",
        syncStep: "openDb",
    });
    const blockedMsg = V.formatSafeSyncError(blockedErr);
    ok(blockedMsg.includes("blocked") && blockedMsg.includes("step: openDb"), `BlockedError formatted safely: ${blockedMsg}`);
    assertZeroSecrets(blockedMsg, "BlockedError");

    const encErr = Object.assign(new Error("ENCRYPT_VERIFY_FAILED"), { syncStep: "encryptManifest" });
    const encMsg = V.formatSafeSyncError(encErr);
    ok(encMsg.includes("encryption") && encMsg.includes("step: encryptManifest"), `ENCRYPT_VERIFY_FAILED formatted safely: ${encMsg}`);

    const hostileErr = {
        name: secrets[0],
        message: secrets.join(" "),
        syncStep: "evil-" + secrets[1],
        syncPhase: "evil-" + secrets[2],
        syncItemIndex: secrets[3],
        syncSizeBytes: secrets[4],
    };
    const hostileMsg = V.formatSafeSyncError(hostileErr);
    ok(hostileMsg === "Error, step: unknown", `hostile/arbitrary error name & step sanitized to allow-list (${hostileMsg})`);
    assertZeroSecrets(hostileMsg, "hostile error");

    // 8c. Streaming openCursor() on vault_entries (throws if getAll() is ever invoked!) + orphan rollback + Google Apps filter + corrupted device_key healing
    function createCursorOnlyEntriesMock() {
        const stores = new Map();
        let entriesGetAllCalls = 0;
        let entriesCursorCalls = 0;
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
                    transaction() {
                        const tx = {};
                        const storeObj = (name) => {
                            const s = stores.get(name);
                            if (!s) throw new Error(`Missing object store: ${name}`);
                            return {
                                indexNames: { contains: (idxName) => s.indexes.has(idxName) },
                                index(idxName) {
                                    const idx = s.indexes.get(idxName);
                                    return {
                                        getAll(queryVal) {
                                            const matches = [];
                                            for (const val of s.data.values()) {
                                                if (val && val[idx.keyPath] === queryVal) matches.push(structuredClone(val));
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
                                    if (name === "vault_entries") {
                                        entriesGetAllCalls++;
                                        throw new Error("getAll() must not be called on vault_entries when openCursor exists");
                                    }
                                    const r = {};
                                    fire(r, Array.from(s.data.values()).map((v) => structuredClone(v)));
                                    return r;
                                },
                                openCursor() {
                                    if (name === "vault_entries") entriesCursorCalls++;
                                    const items = Array.from(s.data.entries()).map(([k, v]) => [k, structuredClone(v)]);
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
                            set oncomplete(fn) { tx.oncomplete = fn; },
                            set onerror(fn) { tx.onerror = fn; },
                            set onabort(fn) { tx.onabort = fn; },
                        };
                    },
                    close() {},
                };
                queueMicrotask(() => {
                    req.result = db;
                    if (req.onupgradeneeded && stores.size === 0) {
                        req.onupgradeneeded({ oldVersion: 0, newVersion: version });
                    }
                    if (req.onsuccess) req.onsuccess();
                });
                return req;
            },
        };
        return {
            idb,
            stores,
            getEntriesGetAllCalls: () => entriesGetAllCalls,
            getEntriesCursorCalls: () => entriesCursorCalls,
        };
    }

    const cursorMock = createCursorOnlyEntriesMock();
    globalThis.indexedDB = cursorMock.idb;
    try {
        const fp = "cursor-resilience-fp";
        const cfg = C.encryptVerified(JSON.stringify({ file_password: fp }), "CursorMaster1!");
        const set = C.encryptVerified(JSON.stringify({ offline_cache_ttl_days: 30 }), fp);
        const c1 = C.encryptVerified("<div>Note One</div>", fp);
        const c2 = C.encryptVerified("<div>Note Two Partial</div>", fp);
        const c3 = C.encryptVerified("<div>Note Three Checkpoint</div>", fp);

        // Google-Apps folder & doc in entriesList are skipped cleanly without calling downloadFn
        const downloadedIds = [];
        const s1 = await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfg,
            settingsCipher: set,
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "cursor@test.example",
            username: "cursor",
            fullName: "Cursor Test",
            entriesList: [
                { id: "folder-1", name: "Subdir", mimeType: "application/vnd.google-apps.folder" },
                { id: "doc-1", name: "GoogleDoc", mimeType: "application/vnd.google-apps.document" },
                { id: "n1", name: "note-1", mimeType: "text/plain", modifiedTime: "2026-05-01T00:00:00Z", md5Checksum: "m1" },
            ],
            downloadFn: async (id) => {
                downloadedIds.push(id);
                if (id !== "n1") throw new Error("unexpected download for " + id);
                return c1;
            },
        });
        const storedEntriesAfterS1 = Array.from(cursorMock.stores.get("vault_entries").data.values());
        const stats1 = await V.getCachedVaultStats("primary");
        ok(
            s1.syncedCount === 1 &&
                s1.partialFailures === 0 &&
                deepEq(downloadedIds, ["n1"]) &&
                storedEntriesAfterS1.length === 1 &&
                storedEntriesAfterS1[0].byteLength === c1.length &&
                stats1.cachedEntryCount === 1 &&
                stats1.totalBytes === c1.length &&
                cursorMock.getEntriesGetAllCalls() === 0 &&
                cursorMock.getEntriesCursorCalls() >= 2,
            "streaming openCursor() sync + getCachedVaultStats skips Google-Apps items, persists byteLength, and NEVER calls getAll() on vault_entries"
        );

        // Fatal mid-sync download failure (HTTP 403) rolls back newly written partial entries (zero orphans leaked!)
        const keysBeforeFail = Array.from(cursorMock.stores.get("vault_entries").data.keys());
        let caughtErr = null;
        try {
            await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: fp,
                configCipher: cfg,
                settingsCipher: set,
                settingsJson: { offline_cache_ttl_days: 30 },
                accountEmail: "cursor@test.example",
                username: "cursor",
                fullName: "Cursor Test",
                entriesList: [
                    { id: "n1", name: "note-1", mimeType: "text/plain", modifiedTime: "2026-05-01T00:00:00Z", md5Checksum: "m1" },
                    { id: "n2", name: "note-2", mimeType: "text/plain", modifiedTime: "2026-05-02T00:00:00Z", md5Checksum: "m2" },
                    { id: "n3", name: "note-3-fail", mimeType: "text/plain", modifiedTime: "2026-05-03T00:00:00Z", md5Checksum: "m3", size: 4096 },
                ],
                downloadFn: async (id) => {
                    if (id === "n2") return c2;
                    const err = new Error("Drive API error 403: forbidden");
                    err.status = 403;
                    throw err;
                },
            });
        } catch (err) {
            caughtErr = err;
        }
        const keysAfterFail = Array.from(cursorMock.stores.get("vault_entries").data.keys());
        const manifestAfterFail = await V.readDecryptedManifest(fp, "primary");
        ok(
            Boolean(caughtErr) &&
                caughtErr.status === 403 &&
                caughtErr.syncStep === "download" &&
                caughtErr.syncItemIndex === 3 &&
                caughtErr.syncItemTotal === 3 &&
                caughtErr.syncSizeBytes === 4096 &&
                deepEq(keysAfterFail, keysBeforeFail) &&
                manifestAfterFail &&
                manifestAfterFail.entries.length === 1 &&
                manifestAfterFail.entries[0].id === "n1",
            "fatal mid-sync download failure (HTTP 403) tags syncStep/item/size, rolls back partial n2 blob (0 orphans), and preserves prior manifest"
        );

        // Zero-progress download failure (all attempted downloads fail with 503) rolls back & throws tagged error!
        let zeroProgressErr = null;
        try {
            await V.syncVaultFromDrive({
                accountKey: "primary",
                filePassword: fp,
                configCipher: cfg,
                settingsCipher: set,
                settingsJson: { offline_cache_ttl_days: 30 },
                accountEmail: "cursor@test.example",
                username: "cursor",
                fullName: "Cursor Test",
                entriesList: [
                    { id: "n1", name: "note-1", mimeType: "text/plain", modifiedTime: "2026-05-01T00:00:00Z", md5Checksum: "m1" },
                    { id: "n3", name: "note-3-fail", mimeType: "text/plain", modifiedTime: "2026-05-03T00:00:00Z", md5Checksum: "m3", size: 2048 },
                ],
                downloadFn: async () => {
                    const err = new Error("Drive API error 503: upstream unavailable");
                    err.status = 503;
                    throw err;
                },
            });
        } catch (err) {
            zeroProgressErr = err;
        }
        const keysAfterZero = Array.from(cursorMock.stores.get("vault_entries").data.keys());
        const manifestAfterZero = await V.readDecryptedManifest(fp, "primary");
        ok(
            Boolean(zeroProgressErr) &&
                zeroProgressErr.status === 503 &&
                zeroProgressErr.syncStep === "download" &&
                zeroProgressErr.syncItemIndex === 2 &&
                zeroProgressErr.syncItemTotal === 2 &&
                deepEq(keysAfterZero, keysBeforeFail) &&
                manifestAfterZero &&
                manifestAfterZero.entries.length === 1 &&
                manifestAfterZero.entries[0].id === "n1",
            "zero-progress download failure (all attempted downloads fail) rolls back cleanly and throws tagged error"
        );

        // Partial-success checkpointing: 3 notes where note #2 fails persistently ->
        // notes #1 & #3 ARE committed & readable offline, note #2 marked skipReason='download_failed',
        // and re-running sync downloads ONLY note #2 (0 re-downloads of #1 & #3)!
        const partialEntriesList = [
            { id: "p1", name: "partial-1", mimeType: "text/plain", modifiedTime: "2026-05-10T00:00:00Z", md5Checksum: "mp1", size: c1.length },
            { id: "p2", name: "partial-2-fail", mimeType: "text/plain", modifiedTime: "2026-05-11T00:00:00Z", md5Checksum: "mp2", size: 12288 },
            { id: "p3", name: "partial-3", mimeType: "text/plain", modifiedTime: "2026-05-12T00:00:00Z", md5Checksum: "mp3", size: c3.length },
        ];
        const partialDl1 = [];
        const partialRes1 = await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfg,
            settingsCipher: set,
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "cursor@test.example",
            username: "cursor",
            fullName: "Cursor Test",
            entriesList: partialEntriesList,
            downloadFn: async (id) => {
                partialDl1.push(id);
                if (id === "p1") return c1;
                if (id === "p3") return c3;
                const err = new TypeError("Failed to fetch");
                err.syncPhase = "fetch";
                throw err;
            },
        });
        const partialMan1 = await V.readDecryptedManifest(fp, "primary");
        const p1Entry = partialMan1.entries.find((e) => e.id === "p1");
        const p2Entry = partialMan1.entries.find((e) => e.id === "p2");
        const p3Entry = partialMan1.entries.find((e) => e.id === "p3");
        const p1Plain = C.decryptData(await V.readCachedEntryCipher(p1Entry.localKey, "primary"), fp);
        const p3Plain = C.decryptData(await V.readCachedEntryCipher(p3Entry.localKey, "primary"), fp);
        ok(
            partialRes1.partialFailures === 1 &&
                partialRes1.syncedCount === 2 &&
                partialRes1.downloadedCount === 2 &&
                typeof partialRes1.lastFailureReason === "string" &&
                partialRes1.lastFailureReason.includes("network connection interrupted") &&
                partialRes1.lastFailureReason.includes("phase: fetch") &&
                partialRes1.lastFailureReason.includes("item 2/3") &&
                partialRes1.lastFailureReason.includes("~12 KB") &&
                p1Entry.cached === true &&
                p3Entry.cached === true &&
                p2Entry.cached === false &&
                p2Entry.skipReason === "download_failed" &&
                p2Entry.localKey === null &&
                p1Plain === "<div>Note One</div>" &&
                p3Plain === "<div>Note Three Checkpoint</div>",
            "partial-success checkpointing commits notes #1 & #3 offline, marks note #2 skipReason='download_failed', and reports safe failure reason"
        );

        // Retry sync: MUST download ONLY note #2 (0 re-downloads of #1 & #3)!
        const partialDl2 = [];
        const partialRes2 = await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfg,
            settingsCipher: set,
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "cursor@test.example",
            username: "cursor",
            fullName: "Cursor Test",
            entriesList: partialEntriesList,
            downloadFn: async (id) => {
                partialDl2.push(id);
                if (id === "p2") return c2;
                throw new Error("should not re-download already checkpointed note " + id);
            },
        });
        const partialMan2 = await V.readDecryptedManifest(fp, "primary");
        const p2EntryNow = partialMan2.entries.find((e) => e.id === "p2");
        const p2PlainNow = C.decryptData(await V.readCachedEntryCipher(p2EntryNow.localKey, "primary"), fp);
        ok(
            partialRes2.partialFailures === 0 &&
                partialRes2.syncedCount === 3 &&
                partialRes2.downloadedCount === 1 &&
                deepEq(partialDl2, ["p2"]) &&
                p2EntryNow.cached === true &&
                p2EntryNow.skipReason === null &&
                p2PlainNow === "<div>Note Two Partial</div>",
            "incremental retry after partial checkpoint downloads ONLY missing note #2 with 0 re-downloads of #1 & #3"
        );

        // Restore n1 manifest for the precomputed existingManifest check below
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfg,
            settingsCipher: set,
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "cursor@test.example",
            username: "cursor",
            fullName: "Cursor Test",
            entriesList: [
                { id: "n1", name: "note-1", mimeType: "text/plain", modifiedTime: "2026-05-01T00:00:00Z", md5Checksum: "m1" },
            ],
            downloadFn: async () => c1,
        });
        const manifestForPrecomputed = await V.readDecryptedManifest(fp, "primary");

        // Precomputed existingManifest option skips redundant manifest probe and reuses n1 with 0 downloads
        let precomputedDl = 0;
        const sPre = await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfg,
            settingsCipher: set,
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "cursor@test.example",
            username: "cursor",
            fullName: "Cursor Test",
            existingManifest: manifestForPrecomputed,
            precomputedKeyRotated: false,
            entriesList: [
                { id: "n1", name: "note-1", mimeType: "text/plain", modifiedTime: "2026-05-01T00:00:00Z", md5Checksum: "m1" },
            ],
            downloadFn: async () => {
                precomputedDl++;
                return c1;
            },
        });
        ok(
            sPre.syncedCount === 1 && precomputedDl === 0,
            "syncVaultFromDrive honors precomputed existingManifest and reuses unchanged entry with 0 downloads"
        );

        // Corrupted device_key[acctKey] is detected and cleanly regenerated during sync
        cursorMock.stores.get("device_key").data.set("primary", { corrupted: true });
        await V.syncVaultFromDrive({
            accountKey: "primary",
            filePassword: fp,
            configCipher: cfg,
            settingsCipher: set,
            settingsJson: { offline_cache_ttl_days: 30 },
            accountEmail: "cursor@test.example",
            username: "cursor",
            fullName: "Cursor Test",
            entriesList: [
                { id: "n1", name: "note-1", mimeType: "text/plain", modifiedTime: "2026-05-01T00:00:00Z", md5Checksum: "m1" },
            ],
            downloadFn: async () => c1,
        });
        const healedKey = cursorMock.stores.get("device_key").data.get("primary");
        const healedMeta = await V.getTrustedDeviceMeta("primary");
        ok(
            healedKey &&
                healedKey.type === "secret" &&
                healedKey.algorithm?.name === "AES-GCM" &&
                Array.isArray(healedKey.usages) &&
                healedKey.usages.includes("encrypt") &&
                healedKey.usages.includes("decrypt") &&
                healedMeta &&
                healedMeta.configCipher === cfg,
            "corrupted device_key record is detected and cleanly regenerated as valid AES-GCM CryptoKey"
        );

        // forgetDevice() uses streaming cursor (zero getAll() calls on vault_entries)
        await V.forgetDevice("primary");
        ok(
            cursorMock.stores.get("vault_entries").data.size === 0 && cursorMock.getEntriesGetAllCalls() === 0,
            "forgetDevice() purges vault_entries via streaming cursor with zero getAll() calls"
        );
    } finally {
        delete globalThis.indexedDB;
    }
}

console.log(`\nSummary: ${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
