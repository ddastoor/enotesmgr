// Real-World Stress, Fault-Injection, Negative-Path & Narrow-Mobile UI Sweep (Playwright):
// Zero JS IndexedDB mocks — every scenario runs in real Chromium IndexedDB & WebCrypto!
//
// 1. Large Multi-Attachment Vault (~18-20 MB across 5 photo/binary notes) + Real Legacy v2 -> v4
//    Upgrade on Mobile Viewport (390x844), with a permanent IDBObjectStore.prototype.getAll guard
//    throwing on ANY getAll() against "vault_entries" across boot, online unlock, sync,
//    Settings Vault Stats, offline unlock, and Forget Device.
// 2. Real Multi-Tab onversionchange & onblocked Resilience:
//    - Cooperative multi-tab v2 -> v4 upgrade (Page A closes on versionchange, Page B upgrades cleanly)
//    - Stubborn blocking tab ignoring versionchange -> Page B surfaces BlockedError / "Close other open tabs"
//      without hanging indefinitely, then recovers immediately once Page A closes.
// 3. Real Mobile Network & Storage Fault-Injection Matrix:
//    - Transient HTTP 429 (userRateLimitExceeded) + transient page.route network abort (Failed to fetch)
//      during syncVaultFromDrive -> silent retry recovery with zero "Offline sync incomplete" alert.
//    - Simulated QuotaExceededError on IDBObjectStore.prototype.put mid-sync (3rd note) -> partial blobs
//      rolled back (0 orphan entries), user stays signed in online, zero-secret alert shows
//      "storage is full" / "QuotaExceededError".
//    - Corrupted device_key["primary"] ({ broken: true }) self-healing (including with Duress set) ->
//      detects invalid key, regenerates valid non-extractable AES-256-GCM CryptoKey, completes sync
//      and offline unlock cleanly.
//    - Corrupted / unparseable vault_manifest & device_meta recovery -> zero crashes/hangs, graceful
//      fallback to login, clean online re-sync repair.
// 4. Narrow-Mobile (360x700) Full Wave 1-5 Modal & Page Sweep:
//    - Zero horizontal overflow (scrollWidth <= innerWidth), zero pageerrors, zero CSP violations,
//      and visible interactive controls across Read-Only, Edit, Quick-Copy + QR Transfer, Note Info +
//      Dead Drop, Menu Drawer + Trash + Emergency Recovery Sheet + Switch Vault + Shoulder-Surfing Pill,
//      Settings (all sections + Override Key modal), and Privacy-Safe Lockout Screen (#mp-lockout-card).
// 5. Wave 1-5 Negative / Error / Bug-Path Matrix:
//    - Malformed/truncated .enotesmgr-backup.json & wrong Master Password on Backup Restore (#6)
//    - Malformed/non-password CSV & XSS-injected CSV cells (<img src=x onerror=...>) (#6)
//    - WebAuthn NotAllowedError cancellation & silent-empty {} PRF provider (#7)
//    - Camera scan corrupted/non-image file (#8) & Voice Memo NotAllowedError mic denied (#10)
//    - HIBP HTTP 500 & network abort failure (#13)
//    - Offline Outbox Drive failure mid-flush preserving queued op in IDB offline_outbox (Bonus B)
//    - Expired/bogus #share=nonexistent handoff (#1)
//    - Duress Password matching Master Password rejected + Lockout Screen invalid 32-char Override Key,
//      malformed .key file, and invalid Recovery Code staying locked & incrementing cooldown (Wave 5).
//
// Usage: node real-world-stress.test.cjs [baseUrl]   (normally via ../run-all.mjs)

const path = require("path");
const crypto = require("crypto");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "StressMaster2026!";
const DEFAULT_EMAIL = "stress@enotesmgr.test";

(async () => {
    let ownedServer = null;
    if (!process.argv[2]) {
        const { startServer } = await import(pathToFileURL(path.join(ROOT, "tests/lib/serve.mjs")).href);
        ownedServer = await startServer({ root: ROOT, dir: path.join(ROOT, "www") });
        process.argv[2] = ownedServer.url;
    }

    const {
        chromium, fs, BASE, drive, children, folderByName, driveRoute, gisRoute,
        ok, finish, modal, clickModal, login, unlockInput, onMain, logout,
    } = require("./lib/harness.cjs");

    const cleanup = () => {
        drive.offline = false;
        drive.gisOffline = false;
        drive.userEmail = "tester@gmail.com";
        drive.displayName = "Test User";
        global.slowDownloads = null;
        global.failConfigWrite = false;
        global.failUploads = false;
        if (ownedServer && ownedServer.proc) {
            try { ownedServer.proc.kill(); } catch (_) {}
            ownedServer = null;
        }
    };

    try {
        globalThis.__CRYPTO_WASM_BYTES__ = fs
            .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
            .toString("base64");
        const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
        await C.cryptoReady;

        const browser = await chromium.launch();
        const allPageErrors = [];
        const allCspViolations = [];

        const attachTrackers = (page, tag) => {
            page.on("pageerror", (e) => {
                const msg = `[${tag}] ${e.message}`;
                console.log("  [pageerror]", msg);
                allPageErrors.push(msg);
            });
            page.on("console", (msg) => {
                if (/Content Security Policy/i.test(msg.text())) {
                    const txt = `[${tag}] ${msg.text()}`;
                    console.log("  [csp]", txt);
                    allCspViolations.push(txt);
                }
            });
        };

        const createRoutedContext = async (opts = {}) => {
            const ctx = await browser.newContext({ acceptDownloads: true, ...opts });
            await ctx.route("https://accounts.google.com/gsi/client", gisRoute);
            await ctx.route("https://fonts.googleapis.com/**", (r) => r.fulfill({ contentType: "text/css", body: "" }));
            await ctx.route("https://www.googleapis.com/**", driveRoute);
            return ctx;
        };

        const waitStatusGone = (page, timeout = 30000) =>
            page.waitForFunction(() => {
                const s = document.querySelector(".status-overlay");
                return !s || s.style.display === "none";
            }, null, { timeout });

        const configChildByName = (name) => {
            const cfgFolder = folderByName("Config");
            if (!cfgFolder) return undefined;
            return children(cfgFolder.id).find((f) => f.name === name);
        };

        const snapshotDrive = () =>
            [...drive.values()]
                .map((f) => ({
                    id: f.id,
                    name: f.name,
                    mimeType: f.mimeType,
                    parents: [...(f.parents || [])],
                    appProperties: f.appProperties || null,
                    content: f.content,
                }))
                .sort((a, b) => a.id.localeCompare(b.id));

        const addDriveEntry = (entriesFolderId, { id, name, content, appProperties }) => {
            const rec = {
                id,
                name,
                mimeType: "text/plain",
                parents: [entriesFolderId],
                appProperties: appProperties || { FileType: "richtext", CreationMethod: "new" },
                content,
                modifiedTime: new Date().toISOString(),
                size: String(Buffer.byteLength(content, "utf8")),
                md5Checksum: crypto.createHash("md5").update(content, "utf8").digest("hex"),
                revisions: [],
            };
            rec.revisions.push({
                id: "rev-1",
                modifiedTime: rec.modifiedTime,
                size: rec.size,
                content,
            });
            drive.set(id, rec);
            return rec;
        };

        const dumpVaultIdbMeta = (page) =>
            page.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault");
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            const version = db.version;
                            const stores = [...db.objectStoreNames].sort();
                            if (stores.length === 0) {
                                db.close();
                                resolve({
                                    version,
                                    stores,
                                    entryKeys: [],
                                    entryBytes: 0,
                                    metaKeys: [],
                                    outboxCount: 0,
                                    webauthnKeys: [],
                                    deviceKeyInfo: null,
                                });
                                return;
                            }
                            const tx = db.transaction(stores, "readonly");
                            const entryKeys = [];
                            let entryBytes = 0;
                            const metaKeys = [];
                            let outboxCount = 0;
                            const webauthnKeys = [];
                            let deviceKeyInfo = null;
                            if (stores.includes("vault_entries")) {
                                const cur = tx.objectStore("vault_entries").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        entryKeys.push(c.key);
                                        const v = c.value;
                                        if (v && typeof v.byteLength === "number") entryBytes += v.byteLength;
                                        else if (v && typeof v.cipher === "string") entryBytes += v.cipher.length;
                                        c.continue();
                                    }
                                };
                            }
                            if (stores.includes("device_meta")) {
                                const cur = tx.objectStore("device_meta").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        metaKeys.push(c.key);
                                        c.continue();
                                    }
                                };
                            }
                            if (stores.includes("offline_outbox")) {
                                const cur = tx.objectStore("offline_outbox").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        outboxCount++;
                                        c.continue();
                                    }
                                };
                            }
                            if (stores.includes("webauthn_keys")) {
                                const cur = tx.objectStore("webauthn_keys").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        webauthnKeys.push(c.key);
                                        c.continue();
                                    }
                                };
                            }
                            if (stores.includes("device_key")) {
                                const g = tx.objectStore("device_key").get("primary");
                                g.onsuccess = () => {
                                    const k = g.result;
                                    deviceKeyInfo = k
                                        ? {
                                              isCryptoKey: typeof CryptoKey !== "undefined" && k instanceof CryptoKey,
                                              type: k.type || null,
                                              extractable: k.extractable,
                                              algName: k.algorithm?.name || null,
                                              usages: Array.isArray(k.usages) ? [...k.usages] : null,
                                              broken: Boolean(k.broken),
                                          }
                                        : null;
                                };
                            }
                            tx.oncomplete = () => {
                                db.close();
                                resolve({
                                    version,
                                    stores,
                                    entryKeys: entryKeys.sort(),
                                    entryBytes,
                                    metaKeys,
                                    outboxCount,
                                    webauthnKeys,
                                    deviceKeyInfo,
                                });
                            };
                            tx.onerror = () => {
                                db.close();
                                reject(tx.error);
                            };
                        };
                    })
            );

        // Seed a real Chromium enotesmgr-vault database at version=2 (ONLY the 4 legacy stores,
        // untagged vault_entries with no accountKey and no byteLength).
        const seedLegacyV2Vault = async (page, { email, configCipher, settingsCipher, manifestCipher, entries }) => {
            await page.evaluate(async (seed) => {
                await new Promise((resolve, reject) => {
                    const del = indexedDB.deleteDatabase("enotesmgr-vault");
                    del.onsuccess = () => resolve();
                    del.onerror = () => reject(del.error);
                    del.onblocked = () => reject(new Error("deleteDatabase blocked while seeding v2"));
                });
                const db = await new Promise((resolve, reject) => {
                    const req = indexedDB.open("enotesmgr-vault", 2);
                    req.onupgradeneeded = () => {
                        const d = req.result;
                        d.createObjectStore("device_meta");
                        d.createObjectStore("vault_manifest");
                        d.createObjectStore("vault_entries", { keyPath: "localKey" });
                        d.createObjectStore("device_key");
                    };
                    req.onsuccess = () => resolve(req.result);
                    req.onerror = () => reject(req.error);
                });
                try {
                    const key = await crypto.subtle.generateKey(
                        { name: "AES-GCM", length: 256 },
                        false,
                        ["encrypt", "decrypt"]
                    );
                    const toB64 = (bytes) => {
                        let bin = "";
                        const chunk = 0x4000;
                        for (let i = 0; i < bytes.length; i += chunk) {
                            bin += String.fromCharCode(...bytes.subarray(i, Math.min(i + chunk, bytes.length)));
                        }
                        return btoa(bin);
                    };
                    const wrap = async (text) => {
                        const iv = crypto.getRandomValues(new Uint8Array(12));
                        const ct = await crypto.subtle.encrypt(
                            { name: "AES-GCM", iv },
                            key,
                            new TextEncoder().encode(text)
                        );
                        return { wrapped: true, v: 1, iv: toB64(iv), ct: toB64(new Uint8Array(ct)) };
                    };
                    const wrappedCfg = await wrap(seed.configCipher);
                    const wrappedSet = seed.settingsCipher ? await wrap(seed.settingsCipher) : null;
                    const wrappedMan = await wrap(seed.manifestCipher);

                    await new Promise((resolve, reject) => {
                        const tx = db.transaction(["device_key", "device_meta", "vault_manifest"], "readwrite");
                        tx.objectStore("device_key").put(key, "primary");
                        tx.objectStore("device_meta").put({
                            schemaVersion: 1,
                            accountEmail: seed.email,
                            username: "Stress User",
                            fullName: "Stress User",
                            lastSyncAt: Date.now() - 60_000,
                            ttlDays: 30,
                            maxFileMb: 25,
                            deviceEpoch: 0,
                            failedMasterAttempts: 0,
                            failedTotpAttempts: 0,
                            totpEnabledHint: false,
                            configCipher: wrappedCfg,
                            settingsCipher: wrappedSet,
                            updatedAt: Date.now() - 60_000,
                        }, "primary");
                        tx.objectStore("vault_manifest").put({ cipher: wrappedMan }, "primary");
                        tx.oncomplete = () => resolve();
                        tx.onerror = () => reject(tx.error);
                        tx.onabort = () => reject(tx.error);
                    });

                    // Write untagged legacy v2 entries one transaction at a time (no accountKey, no byteLength).
                    for (const entry of seed.entries) {
                        await new Promise((resolve, reject) => {
                            const tx = db.transaction("vault_entries", "readwrite");
                            tx.objectStore("vault_entries").put({ localKey: entry.localKey, cipher: entry.cipher });
                            tx.oncomplete = () => resolve();
                            tx.onerror = () => reject(tx.error);
                            tx.onabort = () => reject(tx.error);
                        });
                    }
                } finally {
                    db.close();
                }
            }, { email, configCipher, settingsCipher, manifestCipher, entries });
        };

        const setupFreshAccount = async (page, email = DEFAULT_EMAIL) => {
            drive.clear();
            drive.offline = false;
            drive.gisOffline = false;
            drive.userEmail = email;
            drive.displayName = "Stress User";

            await login(page);
            await page.fill("#su-pwd", MASTER_PW);
            await page.fill("#su-pwd2", MASTER_PW);
            const [codesDl] = await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
            const codesPath = await codesDl.path();
            const codes = fs.readFileSync(codesPath, "utf8").match(/\d{16}/g) || [];
            await clickModal(page, "Recovery codes downloaded", "I've saved them");
            await onMain(page);
            await waitStatusGone(page);

            const cfgFile = configChildByName("config.json");
            const setFile = configChildByName("settings.json");
            const entriesFolder = folderByName("Entries");
            const fp = JSON.parse(C.decryptData(cfgFile.content, MASTER_PW)).file_password;
            return { fp, cfgFile, setFile, entriesFolder, codes };
        };

        // =====================================================================
        // 1. Large Multi-Attachment Vault (~18-20 MB across 5 photo/binary notes)
        //    + Real Legacy v2 -> v4 Upgrade on Mobile Viewport (390x844)
        // =====================================================================
        console.log("1. Large ~18-20 MB multi-attachment vault + legacy v2 -> v4 upgrade on mobile (390x844)");
        {
            const ctx1 = await createRoutedContext({
                viewport: { width: 390, height: 844 },
                hasTouch: true,
                isMobile: true,
            });
            // Install permanent getAll() tripwire on vault_entries across ALL reloads & lifecycle phases!
            await ctx1.addInitScript(() => {
                window.__vaultEntriesGetAllViolations = 0;
                window.__vaultEntriesGetAllStacks = [];
                const origGetAll = IDBObjectStore.prototype.getAll;
                IDBObjectStore.prototype.getAll = function (...args) {
                    if (this && this.name === "vault_entries") {
                        window.__vaultEntriesGetAllViolations++;
                        window.__vaultEntriesGetAllStacks.push(new Error("getAll(vault_entries)").stack || "");
                        throw new DOMException("FORBIDDEN: getAll() must NEVER be called on vault_entries", "DataError");
                    }
                    return origGetAll.apply(this, args);
                };
            });

            const page1 = await ctx1.newPage();
            attachTrackers(page1, "s1-large-v2");
            await page1.goto(BASE);

            const { fp, cfgFile, setFile, entriesFolder } = await setupFreshAccount(page1, DEFAULT_EMAIL);
            await logout(page1);

            // Build 5 large photo/binary notes totaling ~18.7 MB of base64 ciphertext (~3.75 MB each)
            // using the real JPEG fixture padded after EOI so Chromium decodes every image cleanly!
            const realJpg = fs.readFileSync(path.join(ROOT, "tests/fixtures/media/photo.jpg"));
            const padSize = 2_200_000; // ~2.21 MB binary -> ~2.95 MB data URL -> ~3.75 MB base64 ciphertext
            const padBuf = Buffer.alloc(padSize, 0x41);
            const largeJpgBuf = Buffer.concat([realJpg, padBuf]);
            const largeJpgDataUrl = `data:image/jpeg;base64,${largeJpgBuf.toString("base64")}`;

            const bigNotes = [];
            let totalDriveCipherBytes = 0;
            for (let i = 1; i <= 5; i++) {
                const isRichPhoto = i <= 3;
                const name = isRichPhoto ? `mobile-photo-note-${i}` : `camera-upload-${i}.jpg`;
                const plaintext = isRichPhoto
                    ? `<div>Large Photo Note #${i} Marker-V2-${i}</div><img src="${largeJpgDataUrl}" alt="photo-${i}" />`
                    : largeJpgDataUrl;
                const cipher = C.encryptVerified(plaintext, fp);
                totalDriveCipherBytes += cipher.length;
                const id = `large-photo-id-${i}`;
                const appProperties = isRichPhoto
                    ? { FileType: "richtext", CreationMethod: "new" }
                    : { FileType: "image", CreationMethod: "upload" };
                const driveRec = addDriveEntry(entriesFolder.id, { id, name, content: cipher, appProperties });
                bigNotes.push({
                    id,
                    name,
                    localKey: `v2-large-local-${i}`,
                    cipher,
                    driveRec,
                    isRichPhoto,
                });
            }

            // Make note #5 differ on Drive vs legacy v2 cache so sync exercises BOTH:
            // (a) reusing 4 large untagged v2 entries via cursor, AND
            // (b) downloading & writing a fresh ~3.75 MB blob with byteLength, AND
            // (c) GC'ing an extra stale ~1 MB untagged v2 entry!
            const staleV2Cipher = C.encryptVerified("<div>Stale V2 blob</div>" + "X".repeat(700_000), fp);
            const oldNote5Cipher = C.encryptVerified("<div>Outdated V2 photo 5</div>" + "Y".repeat(2_800_000), fp);
            const v2ManifestObj = {
                schemaVersion: 1,
                syncedAt: Date.now() - 60_000,
                totpEnabled: false,
                entries: [
                    ...bigNotes.slice(0, 4).map((n) => ({
                        id: n.id,
                        name: n.name,
                        appProperties: n.driveRec.appProperties,
                        modifiedTime: n.driveRec.modifiedTime,
                        size: Number(n.driveRec.size),
                        md5Checksum: n.driveRec.md5Checksum,
                        cached: true,
                        skipReason: null,
                        localKey: n.localKey,
                    })),
                    {
                        id: bigNotes[4].id,
                        name: bigNotes[4].name,
                        appProperties: bigNotes[4].driveRec.appProperties,
                        modifiedTime: "2025-01-01T00:00:00.000Z",
                        size: oldNote5Cipher.length,
                        md5Checksum: "outdated-md5-forces-redownload",
                        cached: true,
                        skipReason: null,
                        localKey: bigNotes[4].localKey,
                    },
                    {
                        id: "deleted-on-drive-v2",
                        name: "deleted-on-drive-v2",
                        appProperties: { FileType: "richtext", CreationMethod: "new" },
                        modifiedTime: "2025-01-01T00:00:00.000Z",
                        size: staleV2Cipher.length,
                        md5Checksum: "stale-md5",
                        cached: true,
                        skipReason: null,
                        localKey: "v2-stale-local-gc",
                    },
                ],
            };
            const v2ManifestCipher = C.encryptVerified(JSON.stringify(v2ManifestObj), fp);

            const v2SeedEntries = [
                ...bigNotes.slice(0, 4).map((n) => ({ localKey: n.localKey, cipher: n.cipher })),
                { localKey: bigNotes[4].localKey, cipher: oldNote5Cipher },
                { localKey: "v2-stale-local-gc", cipher: staleV2Cipher },
            ];
            const totalSeedMb = v2SeedEntries.reduce((s, e) => s + e.cipher.length, 0) / (1024 * 1024);
            const totalDriveMb = totalDriveCipherBytes / (1024 * 1024);
            ok(
                totalSeedMb >= 18.0 && totalDriveMb >= 18.0 && totalDriveMb <= 21.0,
                `seeded real legacy v2 vault with 5 photo/binary notes (${totalSeedMb.toFixed(2)} MB in v2 IDB, ${totalDriveMb.toFixed(2)} MB on Drive)`
            );

            await seedLegacyV2Vault(page1, {
                email: DEFAULT_EMAIL,
                configCipher: cfgFile.content,
                settingsCipher: setFile.content,
                manifestCipher: v2ManifestCipher,
                entries: v2SeedEntries,
            });

            // Reload online -> real Chromium upgrades v2 -> v4 on boot with getAll() guard active!
            await page1.reload();
            await page1.waitForSelector("#mp-offline-badge", { timeout: 20000 });

            // Switch to online sign-in, unlock with trust checked, and run full sync over the ~18.7 MB vault
            await page1.click("#mp-google-signin");
            await page1.waitForSelector("#login-btn");
            await login(page1);
            await page1.waitForFunction(() => document.getElementById("mp-trust-device")?.checked === true);
            await unlockInput(page1, MASTER_PW);
            await onMain(page1);
            await waitStatusGone(page1, 45000);

            const sawIncomplete1 = (await modal(page1, "Offline sync incomplete").count()) > 0;
            const dbInfoAfterSync = await dumpVaultIdbMeta(page1);
            const getAllAfterSync = await page1.evaluate(() => window.__vaultEntriesGetAllViolations || 0);
            ok(
                !sawIncomplete1 &&
                    dbInfoAfterSync.version === 5 &&
                    dbInfoAfterSync.stores.length === 9 &&
                    dbInfoAfterSync.stores.includes("edit_drafts") &&
                    dbInfoAfterSync.entryKeys.length === 5 &&
                    !dbInfoAfterSync.entryKeys.includes("v2-stale-local-gc") &&
                    !dbInfoAfterSync.entryKeys.includes(bigNotes[4].localKey) &&
                    getAllAfterSync === 0,
                `v2 -> v5 upgrade & ~${totalDriveMb.toFixed(1)} MB sync succeeded cleanly (v=${dbInfoAfterSync.version}, 9 stores, 5 entries, stale v2 GC'd, 0 incomplete alerts, 0 getAll calls)`
            );

            // Open Settings and verify cached vault stats render accurate MB size with ZERO getAll() calls!
            await page1.click("#btn-settings");
            await page1.waitForFunction(() => {
                const txt = document.getElementById("hygiene-offline")?.textContent || "";
                return txt.includes("5 cached notes") && txt.includes("MB");
            }, null, { timeout: 25000 });
            const hygieneText = await page1.textContent("#hygiene-offline");
            const mbMatch = /(\d+(?:\.\d+)?)\s*MB/.exec(hygieneText || "");
            const reportedMb = mbMatch ? Number(mbMatch[1]) : 0;
            const getAllAfterStats = await page1.evaluate(() => window.__vaultEntriesGetAllViolations || 0);
            ok(
                Math.abs(reportedMb - totalDriveMb) < 0.35 && getAllAfterStats === 0,
                `Settings Vault Stats reports accurate size "${hygieneText.trim()}" (expected ~${totalDriveMb.toFixed(2)} MB, 0 getAll calls)`
            );

            // Reload 100% offline, unlock, and open large notes cleanly!
            drive.offline = true;
            drive.gisOffline = true;
            await page1.reload();
            await page1.waitForSelector("#mp-offline-badge", { timeout: 20000 });
            await unlockInput(page1, MASTER_PW);
            await onMain(page1);
            await waitStatusGone(page1);

            await page1.selectOption("#file-select", "mobile-photo-note-1");
            await waitStatusGone(page1);
            await page1.waitForFunction(() => {
                const img = document.querySelector("#editor img");
                return Boolean(img && img.complete && img.naturalWidth > 0);
            }, null, { timeout: 10000 });
            const note1Text = await page1.textContent("#editor");

            await page1.selectOption("#file-select", "camera-upload-5.jpg");
            await waitStatusGone(page1);
            await page1.waitForFunction(() => {
                const img = document.querySelector("#media-viewer img");
                return Boolean(img && img.complete && img.naturalWidth > 0);
            }, null, { timeout: 10000 });

            const getAllAfterOffline = await page1.evaluate(() => window.__vaultEntriesGetAllViolations || 0);
            ok(
                note1Text.includes("Large Photo Note #1 Marker-V2-1") && getAllAfterOffline === 0,
                "offline unlock opens both untagged legacy v2 photo note & newly synced ~3.8 MB photo upload cleanly (0 getAll calls)"
            );

            // Forget this device via Menu Drawer -> verify streaming cursor purge with 0 getAll() calls!
            await page1.click("#btn-more");
            await page1.locator(".drawer-item", { hasText: "Forget this device" }).click();
            await clickModal(page1, "Forget this device", "OK");
            await page1.waitForSelector("#login-btn", { timeout: 20000 });
            const dbInfoAfterForget = await dumpVaultIdbMeta(page1);
            const getAllAfterForget = await page1.evaluate(() => window.__vaultEntriesGetAllViolations || 0);
            ok(
                dbInfoAfterForget.entryKeys.length === 0 &&
                    dbInfoAfterForget.metaKeys.length === 0 &&
                    getAllAfterForget === 0,
                "Forget Device purged all ~18.7 MB vault_entries cleanly with ZERO getAll() calls across entire lifecycle"
            );

            await ctx1.close();
            drive.offline = false;
            drive.gisOffline = false;
        }

        // =====================================================================
        // 2. Real Multi-Tab onversionchange & onblocked Resilience
        // =====================================================================
        console.log("2. Real multi-tab onversionchange & onblocked resilience");
        {
            // 2a. Cooperative multi-tab upgrade: Page A holds active v2 connection with onversionchange -> close()
            const ctx2a = await createRoutedContext({ viewport: { width: 390, height: 844 } });
            const pageA = await ctx2a.newPage();
            attachTrackers(pageA, "s2a-tabA");
            await pageA.goto(BASE);

            const { fp, cfgFile, setFile, entriesFolder } = await setupFreshAccount(pageA, "tabs@enotesmgr.test");
            const tabNoteCipher = C.encryptVerified("<div>Multi-tab cooperative note 777</div>", fp);
            const tabNote = addDriveEntry(entriesFolder.id, {
                id: "tab-coop-note-1",
                name: "tab-coop-note",
                content: tabNoteCipher,
            });
            const v2ManCipher = C.encryptVerified(
                JSON.stringify({
                    schemaVersion: 1,
                    syncedAt: Date.now() - 30_000,
                    totpEnabled: false,
                    entries: [
                        {
                            id: tabNote.id,
                            name: tabNote.name,
                            appProperties: tabNote.appProperties,
                            modifiedTime: tabNote.modifiedTime,
                            size: Number(tabNote.size),
                            md5Checksum: tabNote.md5Checksum,
                            cached: true,
                            skipReason: null,
                            localKey: "v2-coop-local-1",
                        },
                    ],
                }),
                fp
            );
            await logout(pageA);
            await seedLegacyV2Vault(pageA, {
                email: "tabs@enotesmgr.test",
                configCipher: cfgFile.content,
                settingsCipher: setFile.content,
                manifestCipher: v2ManCipher,
                entries: [{ localKey: "v2-coop-local-1", cipher: tabNoteCipher }],
            });

            // Hold an active v2 IDB connection on Page A with a cooperative onversionchange listener
            await pageA.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault", 2);
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            window.__coopDb = db;
                            window.__versionChangeFired = false;
                            db.onversionchange = () => {
                                window.__versionChangeFired = true;
                                db.close();
                            };
                            resolve();
                        };
                    })
            );

            // Open Page B loading the v4 app -> must trigger versionchange on Page A and upgrade without hanging!
            const pageB = await ctx2a.newPage();
            attachTrackers(pageB, "s2a-tabB");
            await pageB.goto(BASE);
            await pageB.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            const versionChangeFiredA = await pageA.evaluate(() => Boolean(window.__versionChangeFired));
            await unlockInput(pageB, MASTER_PW);
            await onMain(pageB);
            await waitStatusGone(pageB);
            await pageB.selectOption("#file-select", "tab-coop-note");
            await waitStatusGone(pageB);
            const coopBody = await pageB.textContent("#editor");
            const coopDbInfo = await dumpVaultIdbMeta(pageB);
            ok(
                versionChangeFiredA &&
                    coopDbInfo.version === 5 &&
                    coopBody.includes("Multi-tab cooperative note 777"),
                "cooperative multi-tab upgrade: Page A received onversionchange & closed, Page B upgraded v2 -> v5 and unlocked cleanly"
            );
            await ctx2a.close();

            // 2b. Stubborn blocking tab (ignores onversionchange) -> BlockedError recovery without hanging!
            const ctx2b = await createRoutedContext({ viewport: { width: 390, height: 844 } });
            const blockerPage = await ctx2b.newPage();
            attachTrackers(blockerPage, "s2b-blocker");
            // Load a same-origin static asset so the v4 app bootstrap does not race seeding v2
            await blockerPage.goto(new URL("manifest.json", BASE).href);
            await seedLegacyV2Vault(blockerPage, {
                email: "tabs@enotesmgr.test",
                configCipher: cfgFile.content,
                settingsCipher: setFile.content,
                manifestCipher: v2ManCipher,
                entries: [{ localKey: "v2-coop-local-1", cipher: tabNoteCipher }],
            });

            // Open a stubborn v2 connection on blockerPage that INTENTIONALLY ignores versionchange!
            await blockerPage.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault", 2);
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            window.__stubbornDb = db;
                            window.__stubbornVersionChanges = 0;
                            db.onversionchange = () => {
                                window.__stubbornVersionChanges++;
                                // Deliberately do NOT call db.close() to simulate a frozen/legacy tab!
                            };
                            resolve();
                        };
                    })
            );

            // Open Page B while blockerPage holds v2 open:
            // Boot must NOT hang indefinitely (falls back to #login-btn after BlockedError timeout).
            const victimPage = await ctx2b.newPage();
            attachTrackers(victimPage, "s2b-victim");
            const bootStart = Date.now();
            await victimPage.goto(BASE);
            let bootResolved = false;
            try {
                await victimPage.waitForSelector("#login-btn", { timeout: 10000 });
                bootResolved = true;
            } catch (_) {
                bootResolved = false;
            }
            const bootElapsed = Date.now() - bootStart;
            ok(
                bootResolved && bootElapsed < 10000,
                `stubborn blocking tab: Page B boot did not hang indefinitely (resolved=${bootResolved}, ${bootElapsed}ms)`
            );

            if (bootResolved) {
                // Now sign in online on Page B with trust checked and attempt sync while blockerPage STILL ignores versionchange!
                await login(victimPage);
                await victimPage.check("#mp-trust-device");
                const syncStart = Date.now();
                await unlockInput(victimPage, MASTER_PW);
                const blockedModal = modal(victimPage, "Offline sync incomplete");
                let sawBlockedModal = false;
                let blockedAlertText = "";
                try {
                    await blockedModal.waitFor({ timeout: 12000 });
                    sawBlockedModal = true;
                    blockedAlertText = await blockedModal.textContent();
                    await clickModal(victimPage, "Offline sync incomplete", "OK");
                    await onMain(victimPage);
                    await waitStatusGone(victimPage);
                } catch (_) {
                    sawBlockedModal = false;
                }
                const syncBlockedElapsed = Date.now() - syncStart;

                const stubbornVcCount = await blockerPage.evaluate(() => window.__stubbornVersionChanges || 0);
                const leakedBlocked = [MASTER_PW, fp, "tabs@enotesmgr.test", "tab-coop-note"].filter((s) =>
                    blockedAlertText.includes(s)
                );
                ok(
                    sawBlockedModal &&
                        syncBlockedElapsed < 12000 &&
                        stubbornVcCount >= 1 &&
                        /BlockedError/i.test(blockedAlertText) &&
                        /close other open tabs/i.test(blockedAlertText) &&
                        leakedBlocked.length === 0,
                    `stubborn blocking tab surfaced clean safe BlockedError diagnostic in ${syncBlockedElapsed}ms ("${blockedAlertText.trim()}") with zero secret leaks`
                );

                // Close the stubborn blocking tab -> retry sync in Settings must succeed immediately!
                await blockerPage.close();
                if (sawBlockedModal) {
                    await victimPage.click("#btn-settings");
                    await victimPage.waitForFunction(() => {
                        const btn = document.getElementById("btn-trust-sync");
                        return btn && !btn.disabled;
                    }, null, { timeout: 15000 });
                    const retryStart = Date.now();
                    await victimPage.click("#btn-trust-sync");
                    await victimPage.waitForFunction(() => {
                        const txt = document.getElementById("hygiene-offline")?.textContent || "";
                        return txt.includes("1 cached note");
                    }, null, { timeout: 15000 });
                    const retryElapsed = Date.now() - retryStart;
                    const recoveredDb = await dumpVaultIdbMeta(victimPage);
                    ok(
                        recoveredDb.version === 5 && recoveredDb.entryKeys.length === 1 && retryElapsed < 10000,
                        `closing blocking tab unblocked retry immediately (${retryElapsed}ms, upgraded to v5, 1 cached note)`
                    );
                }
            }

            await ctx2b.close();
        }

        // =====================================================================
        // 3. Real Mobile Network & Storage Fault-Injection Matrix
        // =====================================================================
        console.log("3. Real mobile network & storage fault-injection matrix");
        {
            const ctx3 = await createRoutedContext({
                viewport: { width: 390, height: 844 },
                hasTouch: true,
                isMobile: true,
            });
            const page3 = await ctx3.newPage();
            attachTrackers(page3, "s3-faults");
            await page3.goto(BASE);

            const { fp, entriesFolder } = await setupFreshAccount(page3, "faults@enotesmgr.test");
            const note429 = addDriveEntry(entriesFolder.id, {
                id: "fault-429-id",
                name: "rate-limited-note",
                content: C.encryptVerified("<div>Recovered from HTTP 429 userRateLimitExceeded!</div>", fp),
            });
            const noteAbort = addDriveEntry(entriesFolder.id, {
                id: "fault-abort-id",
                name: "network-abort-note",
                content: C.encryptVerified("<div>Recovered from Failed to fetch network abort!</div>", fp),
            });
            await logout(page3);

            // 3a. Transient HTTP 429 (userRateLimitExceeded) + transient page.route abort (Failed to fetch)
            let hits429 = 0;
            let hitsAbort = 0;
            const faultRouteHandler = async (route) => {
                const url = route.request().url();
                if (url.includes(`/files/${note429.id}?alt=media`) && hits429 === 0) {
                    hits429++;
                    return route.fulfill({
                        status: 429,
                        contentType: "application/json",
                        body: JSON.stringify({
                            error: {
                                code: 429,
                                message: "Rate Limit Exceeded",
                                errors: [
                                    {
                                        domain: "usageLimits",
                                        reason: "userRateLimitExceeded",
                                        message: "User Rate Limit Exceeded",
                                    },
                                ],
                            },
                        }),
                    });
                }
                if (url.includes(`/files/${noteAbort.id}?alt=media`) && hitsAbort === 0) {
                    hitsAbort++;
                    return route.abort("failed");
                }
                return route.fallback();
            };
            await page3.route("https://www.googleapis.com/**", faultRouteHandler);

            await login(page3);
            await page3.check("#mp-trust-device");
            await unlockInput(page3, MASTER_PW);
            await onMain(page3);
            await waitStatusGone(page3);
            await page3.unroute("https://www.googleapis.com/**", faultRouteHandler);

            const sawIncomplete3a = (await modal(page3, "Offline sync incomplete").count()) > 0;
            const dbAfter3a = await dumpVaultIdbMeta(page3);
            ok(
                hits429 === 1 &&
                    hitsAbort === 1 &&
                    !sawIncomplete3a &&
                    dbAfter3a.entryKeys.length === 2,
                `transient HTTP 429 (${hits429}) + network abort (${hitsAbort}) recovered silently with 0 incomplete alerts & 2 cached notes`
            );

            // 3b. Simulated QuotaExceededError on IDBObjectStore.prototype.put mid-sync (3rd new note)
            const keysBeforeQuota = dbAfter3a.entryKeys.slice();
            const secretQuotaTitle = "quota-secret-title-DO-NOT-LEAK";
            const secretQuotaCipher = C.encryptVerified("<div>QuotaSecretPayload999</div>", fp);
            addDriveEntry(entriesFolder.id, {
                id: "quota-new-1",
                name: "quota-partial-1",
                content: C.encryptVerified("<div>Partial blob 1 must roll back</div>", fp),
            });
            addDriveEntry(entriesFolder.id, {
                id: "quota-new-2",
                name: "quota-partial-2",
                content: C.encryptVerified("<div>Partial blob 2 must roll back</div>", fp),
            });
            addDriveEntry(entriesFolder.id, {
                id: "quota-new-3",
                name: secretQuotaTitle,
                content: secretQuotaCipher,
            });

            await page3.click("#btn-logout");
            await page3.waitForSelector("#mp-google-signin");
            await page3.click("#mp-google-signin");
            await page3.waitForSelector("#login-btn");
            await login(page3);
            await page3.waitForFunction(() => document.getElementById("mp-trust-device")?.checked === true);

            // Patch IDBObjectStore.prototype.put to fail on the 3rd vault_entries write with QuotaExceededError
            await page3.evaluate((leakTitle) => {
                window.__origIdbPut = IDBObjectStore.prototype.put;
                window.__vaultEntriesPutCount = 0;
                IDBObjectStore.prototype.put = function (...args) {
                    if (this && this.name === "vault_entries") {
                        window.__vaultEntriesPutCount++;
                        if (window.__vaultEntriesPutCount === 3) {
                            throw new DOMException(
                                `The quota has been exceeded while writing ${leakTitle}`,
                                "QuotaExceededError"
                            );
                        }
                    }
                    return window.__origIdbPut.apply(this, args);
                };
            }, secretQuotaTitle);

            await unlockInput(page3, MASTER_PW);
            const quotaModal = modal(page3, "Offline sync incomplete");
            await quotaModal.waitFor({ timeout: 20000 });
            const quotaAlertText = await quotaModal.textContent();
            await clickModal(page3, "Offline sync incomplete", "OK");
            await onMain(page3);
            await waitStatusGone(page3);

            await page3.evaluate(() => {
                if (window.__origIdbPut) {
                    IDBObjectStore.prototype.put = window.__origIdbPut;
                    delete window.__origIdbPut;
                }
            });

            const putCount = await page3.evaluate(() => window.__vaultEntriesPutCount || 0);
            const dbAfterQuota = await dumpVaultIdbMeta(page3);
            const staysOnlineAfterQuota = await page3.evaluate(() => {
                const bar = document.getElementById("offline-bar");
                return (
                    Boolean(document.getElementById("file-select")) &&
                    !document.getElementById("tb-upload")?.disabled &&
                    Boolean(bar && bar.hidden)
                );
            });
            const forbiddenQuotaSecrets = [
                MASTER_PW,
                fp,
                "faults@enotesmgr.test",
                secretQuotaTitle,
                "quota-partial-1",
                "quota-partial-2",
                "QuotaSecretPayload999",
                secretQuotaCipher.slice(0, 32),
            ];
            const leakedQuota = forbiddenQuotaSecrets.filter((s) => quotaAlertText.includes(s));
            ok(
                putCount === 3 &&
                    JSON.stringify(dbAfterQuota.entryKeys) === JSON.stringify(keysBeforeQuota) &&
                    staysOnlineAfterQuota,
                `QuotaExceededError on 3rd note rolled back partial blobs (0 orphans; entries=${dbAfterQuota.entryKeys.length}) and kept user signed in online`
            );
            ok(
                /storage is full/i.test(quotaAlertText) &&
                    /QuotaExceededError/.test(quotaAlertText) &&
                    quotaAlertText.includes("step: storeEntry") &&
                    leakedQuota.length === 0,
                `QuotaExceededError alert displays safe "storage is full" / "QuotaExceededError" diagnostic ("${quotaAlertText.trim()}") with zero secret leaks` +
                    (leakedQuota.length ? " LEAKED: " + leakedQuota.join(",") : "")
            );

            // 3c. Corrupted device_key["primary"] ({ broken: true }) self-healing (even with Duress set!)
            await page3.click("#btn-settings");
            await page3.waitForFunction(() => {
                const btn = document.getElementById("btn-duress-set");
                return btn && !btn.disabled;
            }, null, { timeout: 15000 });
            await page3.click("#btn-duress-set");
            // Step 1: verify Master Password
            const duressVerifyModal = modal(page3, "Set Panic / Duress Password");
            await duressVerifyModal.waitFor();
            await duressVerifyModal.locator("input").fill(MASTER_PW);
            await duressVerifyModal.locator(".modal-actions button", { hasText: "Continue" }).click();
            // Step 2: choose Panic / Duress password (with confirm)
            const duressChooseModal = modal(page3, "Choose a Panic / Duress password");
            await duressChooseModal.waitFor();
            const duressInputs = duressChooseModal.locator("input");
            await duressInputs.nth(0).fill("PanicTemp2026!");
            await duressInputs.nth(1).fill("PanicTemp2026!");
            await duressChooseModal.locator(".modal-actions button", { hasText: "Save Panic Password" }).click();
            await waitStatusGone(page3);
            await page3.click("#set-cancel");
            await onMain(page3);
            await waitStatusGone(page3);

            // Corrupt device_key["primary"] in real Chromium IndexedDB with plain object { broken: true }
            await page3.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault");
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            const tx = db.transaction("device_key", "readwrite");
                            tx.objectStore("device_key").put({ broken: true }, "primary");
                            tx.oncomplete = () => {
                                db.close();
                                resolve();
                            };
                            tx.onerror = () => {
                                db.close();
                                reject(tx.error);
                            };
                        };
                    })
            );
            const corruptedInfo = await dumpVaultIdbMeta(page3);
            ok(
                corruptedInfo.deviceKeyInfo && corruptedInfo.deviceKeyInfo.broken === true,
                "overwrote real Chromium device_key['primary'] with corrupted object { broken: true }"
            );

            // Reload -> app must recover gracefully to login, then online trusted sync must regenerate valid
            // non-extractable AES-256-GCM CryptoKey and complete sync cleanly!
            await page3.reload();
            await page3.waitForSelector("#login-btn", { timeout: 15000 });
            await login(page3);
            await page3.check("#mp-trust-device");
            await unlockInput(page3, MASTER_PW);
            await onMain(page3);
            await waitStatusGone(page3);

            const sawIncomplete3c = (await modal(page3, "Offline sync incomplete").count()) > 0;
            const healedCheck = await page3.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault");
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            const tx = db.transaction("device_key", "readonly");
                            const g = tx.objectStore("device_key").get("primary");
                            g.onsuccess = async () => {
                                const k = g.result;
                                db.close();
                                let exportRejected = false;
                                if (k instanceof CryptoKey) {
                                    try {
                                        await crypto.subtle.exportKey("raw", k);
                                    } catch (_) {
                                        exportRejected = true;
                                    }
                                }
                                resolve({
                                    isCryptoKey: k instanceof CryptoKey,
                                    type: k?.type || null,
                                    extractable: k?.extractable,
                                    algName: k?.algorithm?.name || null,
                                    algLength: k?.algorithm?.length || null,
                                    usages: Array.isArray(k?.usages) ? [...k.usages] : [],
                                    exportRejected,
                                });
                            };
                            g.onerror = () => {
                                db.close();
                                reject(g.error);
                            };
                        };
                    })
            );
            const dbAfterHeal = await dumpVaultIdbMeta(page3);
            ok(
                !sawIncomplete3c &&
                    healedCheck.isCryptoKey &&
                    healedCheck.type === "secret" &&
                    healedCheck.extractable === false &&
                    healedCheck.algName === "AES-GCM" &&
                    healedCheck.algLength === 256 &&
                    healedCheck.usages.includes("encrypt") &&
                    healedCheck.usages.includes("decrypt") &&
                    healedCheck.exportRejected &&
                    dbAfterHeal.entryKeys.length === 5,
                "corrupted device_key self-healed to non-extractable AES-256-GCM CryptoKey and synced all 5 notes cleanly"
            );

            // Verify healed vault ACTUALLY unlocks offline cleanly (catches stale undecryptable wrapped duressCipher!)
            drive.offline = true;
            drive.gisOffline = true;
            await page3.reload();
            let offlineUnlockAfterHeal = false;
            try {
                await page3.waitForSelector("#mp-offline-badge", { timeout: 10000 });
                await unlockInput(page3, MASTER_PW);
                await onMain(page3);
                await waitStatusGone(page3);
                await page3.selectOption("#file-select", "rate-limited-note");
                await waitStatusGone(page3);
                offlineUnlockAfterHeal = (await page3.textContent("#editor")).includes("Recovered from HTTP 429");
            } catch (e) {
                console.log("  [diag] offline unlock after device_key heal failed:", e.message);
                offlineUnlockAfterHeal = false;
            }
            ok(
                offlineUnlockAfterHeal,
                "healed vault (previously having Duress set) unlocks offline and decrypts notes cleanly after device_key regeneration"
            );

            // 3d. Corrupted / unparseable vault_manifest & device_meta recovery
            drive.offline = false;
            drive.gisOffline = false;
            await page3.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault");
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            const tx = db.transaction(["device_meta", "vault_manifest"], "readwrite");
                            tx.objectStore("device_meta").put(
                                {
                                    schemaVersion: 1,
                                    accountEmail: "faults@enotesmgr.test",
                                    configCipher: { wrapped: true, v: 1, iv: "not-valid-b64!!!", ct: "corrupt!!!" },
                                    settingsCipher: { wrapped: true, v: 1, iv: "bad", ct: "corrupt" },
                                    lastSyncAt: Date.now(),
                                },
                                "primary"
                            );
                            tx.objectStore("vault_manifest").put(
                                { cipher: { wrapped: true, v: 1, iv: "corrupt-iv", ct: "corrupt-ct" } },
                                "primary"
                            );
                            tx.oncomplete = () => {
                                db.close();
                                resolve();
                            };
                            tx.onerror = () => {
                                db.close();
                                reject(tx.error);
                            };
                        };
                    })
            );
            await page3.reload();
            await page3.waitForSelector("#login-btn", { timeout: 15000 });
            await login(page3);
            await page3.check("#mp-trust-device");
            await unlockInput(page3, MASTER_PW);
            await onMain(page3);
            await waitStatusGone(page3);
            const sawIncomplete3d = (await modal(page3, "Offline sync incomplete").count()) > 0;
            drive.offline = true;
            drive.gisOffline = true;
            await page3.reload();
            await page3.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(page3, MASTER_PW);
            await onMain(page3);
            await waitStatusGone(page3);
            ok(
                !sawIncomplete3d && (await page3.locator("#file-select option").count()) >= 5,
                "corrupted/unparseable vault_manifest & device_meta fell back cleanly to login and repaired on online trusted sync"
            );

            await ctx3.close();
            drive.offline = false;
            drive.gisOffline = false;

            // 3e. Real-Chromium mid-body stream drop: Response.prototype.text() rejects TWICE with
            //     TypeError("network error") on a note body download and succeeds on the 3rd attempt ->
            //     downloadText() retries body reads transparently with ZERO "Offline sync incomplete" alert!
            const ctx3e = await createRoutedContext({
                viewport: { width: 390, height: 844 },
                hasTouch: true,
                isMobile: true,
            });
            const page3e = await ctx3e.newPage();
            attachTrackers(page3e, "s3e-body-drop");
            await page3e.goto(BASE);

            const { fp: fp3e, entriesFolder: entries3e } = await setupFreshAccount(page3e, "bodydrop@enotesmgr.test");
            const bodyDropNote = addDriveEntry(entries3e.id, {
                id: "body-drop-stream-id",
                name: "body-drop-note",
                content: C.encryptVerified("<div>Recovered transparently after 2 mid-body stream drops!</div>", fp3e),
            });
            const bodyDropOkNote = addDriveEntry(entries3e.id, {
                id: "body-drop-companion-id",
                name: "companion-note",
                content: C.encryptVerified("<div>Companion note stays clean</div>", fp3e),
            });
            await logout(page3e);

            let bodyDropFetchHits = 0;
            const bodyDropCounterRoute = async (route) => {
                if (route.request().url().includes(`/files/${bodyDropNote.id}?alt=media`)) {
                    bodyDropFetchHits++;
                }
                return route.fallback();
            };
            await page3e.route("https://www.googleapis.com/**", bodyDropCounterRoute);

            await login(page3e);
            await page3e.check("#mp-trust-device");

            // Patch Response.prototype.text() to simulate mid-body mobile TCP/QUIC drop twice on bodyDropNote!
            await page3e.evaluate((targetId) => {
                window.__origRespText = Response.prototype.text;
                window.__bodyDropRejects = 0;
                Response.prototype.text = function () {
                    if (
                        typeof this.url === "string" &&
                        this.url.includes(`/files/${encodeURIComponent(targetId)}?alt=media`) &&
                        window.__bodyDropRejects < 2
                    ) {
                        window.__bodyDropRejects++;
                        return Promise.reject(new TypeError("network error"));
                    }
                    return window.__origRespText.call(this);
                };
            }, bodyDropNote.id);

            await unlockInput(page3e, MASTER_PW);
            await onMain(page3e);
            await waitStatusGone(page3e, 30000);
            await page3e.unroute("https://www.googleapis.com/**", bodyDropCounterRoute);

            const bodyDropRejects = await page3e.evaluate(() => {
                if (window.__origRespText) {
                    Response.prototype.text = window.__origRespText;
                    delete window.__origRespText;
                }
                return window.__bodyDropRejects || 0;
            });
            const sawIncomplete3e = (await modal(page3e, "Offline sync incomplete").count()) > 0;
            const sawPartial3e = (await modal(page3e, "Offline sync partially complete").count()) > 0;

            // Verify offline unlock reads the recovered note cleanly!
            drive.offline = true;
            drive.gisOffline = true;
            await page3e.reload();
            await page3e.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(page3e, MASTER_PW);
            await onMain(page3e);
            await waitStatusGone(page3e);
            await page3e.selectOption("#file-select", bodyDropNote.name);
            await waitStatusGone(page3e);
            const recoveredBodyText = await page3e.textContent("#editor");
            await page3e.selectOption("#file-select", bodyDropOkNote.name);
            await waitStatusGone(page3e);
            const companionBodyText = await page3e.textContent("#editor");
            ok(
                bodyDropRejects === 2 &&
                    bodyDropFetchHits === 3 &&
                    !sawIncomplete3e &&
                    !sawPartial3e &&
                    recoveredBodyText.includes("Recovered transparently after 2 mid-body stream drops!") &&
                    companionBodyText.includes("Companion note stays clean"),
                `mid-body stream drop (Response.prototype.text rejected ${bodyDropRejects}x -> ${bodyDropFetchHits} GET attempts) recovered transparently with 0 incomplete alerts and readable offline notes`
            );
            await ctx3e.close();
            drive.offline = false;
            drive.gisOffline = false;

            // 3f. Real-Chromium Partial-Sync Checkpointing (1 of 4 notes persistently fails with Failed to fetch):
            //     - Other 3 notes ARE committed & readable offline
            //     - "Offline sync partially complete" modal shows phase: fetch, item 2/4, size bucket, zero secrets
            //     - Uncached failed note shows "could not be downloaded during the last offline sync" offline
            //     - Clicking Sync Now in Settings online downloads ONLY that 1 missing note!
            const ctx3f = await createRoutedContext({
                viewport: { width: 390, height: 844 },
                hasTouch: true,
                isMobile: true,
            });
            const page3f = await ctx3f.newPage();
            attachTrackers(page3f, "s3f-partial");
            await page3f.goto(BASE);

            const { fp: fp3f, entriesFolder: entries3f } = await setupFreshAccount(page3f, "partial@enotesmgr.test");
            const secretPartialName = "secret-partial-fail-DO-NOT-LEAK";
            const secretPartialPlain = "<div>PartialSecretPayload777 " + "Z".repeat(12_000) + "</div>";
            const secretPartialCipher = C.encryptVerified(secretPartialPlain, fp3f);
            const pNote1 = addDriveEntry(entries3f.id, {
                id: "partial-ok-1-id",
                name: "partial-ok-1",
                content: C.encryptVerified("<div>Checkpoint Note One Readable Offline</div>", fp3f),
            });
            const pNote2Fail = addDriveEntry(entries3f.id, {
                id: "partial-fail-2-id",
                name: secretPartialName,
                content: secretPartialCipher,
            });
            const pNote3 = addDriveEntry(entries3f.id, {
                id: "partial-ok-3-id",
                name: "partial-ok-3",
                content: C.encryptVerified("<div>Checkpoint Note Three Readable Offline</div>", fp3f),
            });
            const pNote4 = addDriveEntry(entries3f.id, {
                id: "partial-ok-4-id",
                name: "partial-ok-4",
                content: C.encryptVerified("<div>Checkpoint Note Four Readable Offline</div>", fp3f),
            });
            await logout(page3f);

            const dlCounts3f = new Map();
            let blockFailNote = true;
            const partialRoute3f = async (route) => {
                const url = route.request().url();
                const m = /\/files\/([^/?]+)\?alt=media/.exec(url);
                if (m) {
                    const fid = decodeURIComponent(m[1]);
                    dlCounts3f.set(fid, (dlCounts3f.get(fid) || 0) + 1);
                    if (blockFailNote && fid === pNote2Fail.id) {
                        return route.abort("failed");
                    }
                }
                return route.fallback();
            };
            await ctx3f.route("https://www.googleapis.com/**", partialRoute3f);

            await login(page3f);
            await page3f.check("#mp-trust-device");
            await unlockInput(page3f, MASTER_PW);

            const partialModal = modal(page3f, "Offline sync partially complete");
            await partialModal.waitFor({ timeout: 25000 });
            const partialAlertText = await partialModal.textContent();
            await clickModal(page3f, "Offline sync partially complete", "OK");
            await onMain(page3f);
            await waitStatusGone(page3f);

            const forbiddenPartialSecrets = [
                MASTER_PW,
                fp3f,
                "partial@enotesmgr.test",
                secretPartialName,
                "partial-ok-1",
                "PartialSecretPayload777",
                secretPartialCipher.slice(0, 32),
            ];
            const leakedPartial = forbiddenPartialSecrets.filter((s) => partialAlertText.includes(s));
            const failNoteAttempts = dlCounts3f.get(pNote2Fail.id) || 0;
            const dbAfterPartial = await dumpVaultIdbMeta(page3f);
            ok(
                failNoteAttempts === 4 &&
                    dbAfterPartial.entryKeys.length === 3 &&
                    partialAlertText.includes("3/4") &&
                    partialAlertText.includes("1 note") &&
                    partialAlertText.includes("network connection interrupted") &&
                    partialAlertText.includes("failed-to-fetch") &&
                    partialAlertText.includes("step: download") &&
                    partialAlertText.includes("phase: fetch") &&
                    partialAlertText.includes("item 2/4") &&
                    /~\d+(?:\.\d+)?\s*(?:KB|MB)/.test(partialAlertText) &&
                    partialAlertText.includes("online") &&
                    leakedPartial.length === 0,
                `partial-sync checkpoint committed 3/4 notes after ${failNoteAttempts} attempts and showed safe modal ("${partialAlertText.trim()}") with zero secret leaks` +
                    (leakedPartial.length ? " LEAKED: " + leakedPartial.join(",") : "")
            );

            // Open a second tab in ctx3f 100% offline -> verify all 3 committed notes decrypt cleanly
            // AND the 1 failed note displays the dedicated "could not be downloaded during the last offline sync" notice!
            drive.offline = true;
            drive.gisOffline = true;
            const page3fOffline = await ctx3f.newPage();
            attachTrackers(page3fOffline, "s3f-offline");
            await page3fOffline.goto(BASE);
            await page3fOffline.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(page3fOffline, MASTER_PW);
            await onMain(page3fOffline);
            await waitStatusGone(page3fOffline);

            await page3fOffline.selectOption("#file-select", pNote1.name);
            await waitStatusGone(page3fOffline);
            const p1OfflineText = await page3fOffline.textContent("#editor");

            await page3fOffline.selectOption("#file-select", pNote3.name);
            await waitStatusGone(page3fOffline);
            const p3OfflineText = await page3fOffline.textContent("#editor");

            await page3fOffline.selectOption("#file-select", pNote4.name);
            await waitStatusGone(page3fOffline);
            const p4OfflineText = await page3fOffline.textContent("#editor");

            await page3fOffline.selectOption("#file-select", secretPartialName);
            await waitStatusGone(page3fOffline);
            const failedNoticeText = await page3fOffline.textContent("#media-viewer");
            await page3fOffline.close();

            ok(
                p1OfflineText.includes("Checkpoint Note One Readable Offline") &&
                    p3OfflineText.includes("Checkpoint Note Three Readable Offline") &&
                    p4OfflineText.includes("Checkpoint Note Four Readable Offline") &&
                    (failedNoticeText || "").includes("could not be downloaded during the last offline sync") &&
                    !(failedNoticeText || "").includes("offline cache limit"),
                `offline mode reads all 3 checkpointed notes cleanly and shows download_failed viewer notice ("${(failedNoticeText || "").trim()}")`
            );

            // Go back online, unblock failing note, reset download counters, and click Sync Now in Settings ->
            // MUST download ONLY the 1 missing note (0 re-downloads of the 3 already-cached notes)!
            drive.offline = false;
            drive.gisOffline = false;
            blockFailNote = false;
            dlCounts3f.clear();

            await page3f.click("#btn-settings");
            await page3f.waitForFunction(() => {
                const btn = document.getElementById("btn-trust-sync");
                return btn && !btn.disabled;
            }, null, { timeout: 15000 });
            await page3f.click("#btn-trust-sync");
            await page3f.waitForFunction(() => {
                const txt = document.getElementById("hygiene-offline")?.textContent || "";
                return txt.includes("4 cached notes");
            }, null, { timeout: 20000 });
            await waitStatusGone(page3f);

            const retryDownloads = {
                ok1: dlCounts3f.get(pNote1.id) || 0,
                fail2: dlCounts3f.get(pNote2Fail.id) || 0,
                ok3: dlCounts3f.get(pNote3.id) || 0,
                ok4: dlCounts3f.get(pNote4.id) || 0,
            };
            const dbAfterRetry3f = await dumpVaultIdbMeta(page3f);

            // Confirm the previously missing note is now readable offline!
            drive.offline = true;
            drive.gisOffline = true;
            await page3f.reload();
            await page3f.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(page3f, MASTER_PW);
            await onMain(page3f);
            await waitStatusGone(page3f);
            await page3f.selectOption("#file-select", secretPartialName);
            await waitStatusGone(page3f);
            const p2NowOfflineText = await page3f.textContent("#editor");

            ok(
                retryDownloads.fail2 === 1 &&
                    retryDownloads.ok1 === 0 &&
                    retryDownloads.ok3 === 0 &&
                    retryDownloads.ok4 === 0 &&
                    dbAfterRetry3f.entryKeys.length === 4 &&
                    p2NowOfflineText.includes("PartialSecretPayload777"),
                `Sync Now in Settings downloaded ONLY the 1 missing note (counts=${JSON.stringify(retryDownloads)}) and all 4 notes are now readable offline`
            );

            await ctx3f.close();
            drive.offline = false;
            drive.gisOffline = false;

            // 3g. Real-Chromium Parallel Sync, 429 Retry-After Recovery, Hung-Socket Timeout & Parallel Partial Failures:
            //     - 12 notes with 90ms mock Drive latency -> peakConcurrent >= 3 && <= 6, zero vault_entries.getAll()
            //     - Transient HTTP 429 with Retry-After: 1 header on note #4 -> recovers cleanly
            //     - Live hung-socket AbortController timeout via downloadText(id, { headerTimeoutMs: 120 }) -> aborts & recovers
            //     - Out-of-order parallel partial failures (item #9 fails fast, item #3 fails slower) -> modal reports item 3/12!
            const ctx3g = await createRoutedContext({
                viewport: { width: 390, height: 844 },
                hasTouch: true,
                isMobile: true,
            });
            await ctx3g.addInitScript(() => {
                const origGetAll = IDBObjectStore.prototype.getAll;
                window.__parallelSyncEntriesGetAll = 0;
                IDBObjectStore.prototype.getAll = function (...args) {
                    if (this && this.name === "vault_entries") {
                        window.__parallelSyncEntriesGetAll++;
                        throw new Error("getAll() is forbidden on vault_entries during parallel sync");
                    }
                    return origGetAll.apply(this, args);
                };
            });
            const page3g = await ctx3g.newPage();
            attachTrackers(page3g, "s3g-parallel-sync");
            await page3g.goto(BASE);

            const { fp: fp3g, entriesFolder: entries3g } = await setupFreshAccount(page3g, "parallel@enotesmgr.test");
            const parNotes = [];
            for (let i = 1; i <= 12; i++) {
                const num = String(i).padStart(2, "0");
                parNotes.push(
                    addDriveEntry(entries3g.id, {
                        id: `par-note-${num}`,
                        name: `Parallel-Note-${num}`,
                        content: C.encryptVerified(`<div>Parallel Stress Content #${num}</div>`, fp3g),
                    })
                );
            }
            await logout(page3g);

            let curConcurrent3g = 0;
            let peakConcurrent3g = 0;
            let hits429RetryAfter = 0;
            let hangSocketHits = 0;
            const pendingTimers3g = [];
            let partialMode3g = false;

            const parallelRoute3g = async (route) => {
                const url = route.request().url();
                if (url.includes("/files/hang-socket-3g?alt=media")) {
                    hangSocketHits++;
                    if (hangSocketHits === 1) {
                        // Hold socket open far past 120ms headerTimeoutMs so real Chromium AbortController cancels it.
                        await new Promise((resolve) => {
                            const t = setTimeout(resolve, 2500);
                            pendingTimers3g.push(t);
                        });
                        return route.abort("timedout").catch(() => {});
                    }
                    return route.fulfill({ status: 200, contentType: "text/plain", body: "HUNG_SOCKET_RECOVERED_3G" });
                }

                const m = /\/files\/(par-note-\d+)\?alt=media/.exec(url);
                if (m) {
                    const fid = m[1];
                    if (partialMode3g) {
                        if (fid === "par-note-09") {
                            return route.abort("failed");
                        }
                        if (fid === "par-note-03") {
                            await new Promise((r) => setTimeout(r, 80));
                            return route.abort("failed");
                        }
                    }
                    if (!partialMode3g && fid === "par-note-04" && hits429RetryAfter === 0) {
                        hits429RetryAfter++;
                        return route.fulfill({
                            status: 429,
                            headers: { "Retry-After": "1" },
                            contentType: "application/json",
                            body: JSON.stringify({ error: { code: 429, message: "Rate Limit Exceeded" } }),
                        });
                    }
                    curConcurrent3g++;
                    if (curConcurrent3g > peakConcurrent3g) peakConcurrent3g = curConcurrent3g;
                    try {
                        await new Promise((r) => setTimeout(r, 90));
                    } finally {
                        curConcurrent3g--;
                    }
                }
                return route.fallback();
            };
            await ctx3g.route("https://www.googleapis.com/**", parallelRoute3g);

            try {
                await login(page3g);
                await page3g.check("#mp-trust-device");
                const parSyncStart = Date.now();
                await unlockInput(page3g, MASTER_PW);
                await onMain(page3g);
                await waitStatusGone(page3g, 30000);
                const parSyncElapsed = Date.now() - parSyncStart;

                const sawIncomplete3g = (await modal(page3g, "Offline sync incomplete").count()) > 0;
                const sawPartial3g = (await modal(page3g, "Offline sync partially complete").count()) > 0;
                const getAllCount3g = await page3g.evaluate(() => window.__parallelSyncEntriesGetAll || 0);
                const dbAfter3g = await dumpVaultIdbMeta(page3g);

                ok(
                    peakConcurrent3g >= 3 &&
                        peakConcurrent3g <= 6 &&
                        hits429RetryAfter === 1 &&
                        !sawIncomplete3g &&
                        !sawPartial3g &&
                        dbAfter3g.entryKeys.length === 12 &&
                        getAllCount3g === 0,
                    `real-Chromium 12-note parallel sync hit peakConcurrent=${peakConcurrent3g} (3..6), recovered HTTP 429 Retry-After: 1, cached 12/12 in ${parSyncElapsed}ms with 0 vault_entries.getAll()`
                );

                // Verify live Chromium AbortController cancels a genuinely hung socket & recovers on retry #2
                const hangRecovery = await page3g.evaluate(async () => {
                    const d = await import("./js/drive.js");
                    const t0 = Date.now();
                    const text = await d.downloadText("hang-socket-3g", {
                        headerTimeoutMs: 120,
                        bodyTimeoutMs: 500,
                    });
                    return { text, elapsedMs: Date.now() - t0 };
                });
                ok(
                    hangRecovery.text === "HUNG_SOCKET_RECOVERED_3G" &&
                        hangSocketHits === 2 &&
                        hangRecovery.elapsedMs < 2200,
                    `real-Chromium hung-socket AbortController aborted after 120ms and recovered on attempt #2 (${hangRecovery.elapsedMs}ms)`
                );

                // Trigger out-of-order parallel partial failure on fresh Sync Now after forgetting device:
                // item #9 fails immediately while item #3 fails 80ms later -> modal MUST deterministically report item 3/12!
                await page3g.click("#btn-settings");
                await page3g.waitForFunction(() => {
                    const b = document.getElementById("btn-forget-device");
                    return b && !b.hidden && !b.disabled;
                }, null, { timeout: 15000 });
                await page3g.click("#btn-forget-device");
                await clickModal(page3g, "Forget this device", "OK");
                await waitStatusGone(page3g);

                partialMode3g = true;
                await page3g.click("#btn-trust-sync");
                const parPartialModal = modal(page3g, "Offline sync partially complete");
                await parPartialModal.waitFor({ timeout: 25000 });
                const parPartialText = await parPartialModal.textContent();
                await clickModal(page3g, "Offline sync partially complete", "OK");
                await waitStatusGone(page3g);
                const dbAfterParPartial = await dumpVaultIdbMeta(page3g);
                const getAllAfterParPartial = await page3g.evaluate(() => window.__parallelSyncEntriesGetAll || 0);

                ok(
                    dbAfterParPartial.entryKeys.length === 10 &&
                        parPartialText.includes("10/12") &&
                        parPartialText.includes("2 notes") &&
                        parPartialText.includes("item 3/12") &&
                        getAllAfterParPartial === 0,
                    `real-Chromium parallel partial failure committed 10/12 notes and deterministically reported item 3/12 ("${parPartialText.trim()}") with 0 getAll()`
                );
            } finally {
                for (const t of pendingTimers3g) clearTimeout(t);
                await ctx3g.close();
                drive.offline = false;
                drive.gisOffline = false;
            }
        }

        // =====================================================================
        // 4. Narrow-Mobile (360x700) Full Wave 1-5 Modal & Page Sweep
        // =====================================================================
        console.log("4. Narrow-mobile (360x700) full Wave 1-5 modal & page sweep");
        {
            const ctx4 = await createRoutedContext({
                viewport: { width: 360, height: 700 },
                hasTouch: true,
                isMobile: true,
            });
            await ctx4.addInitScript(() => {
                const origNow = Date.now.bind(Date);
                const getOffset = () => {
                    try {
                        const n = Number(window.localStorage.getItem("__stress_clock_offset") || "0");
                        return Number.isFinite(n) ? n : 0;
                    } catch (_) {
                        return 0;
                    }
                };
                Date.now = () => origNow() + getOffset();
            });

            const page4 = await ctx4.newPage();
            attachTrackers(page4, "s4-narrow-360");
            await page4.goto(BASE);

            const { fp, entriesFolder } = await setupFreshAccount(page4, "narrow360@enotesmgr.test");

            addDriveEntry(entriesFolder.id, {
                id: "narrow-target-id",
                name: "Target-Wiki-Note",
                content: C.encryptVerified("<div>Target note referenced by backlink.<br>Expires: 2027-08-15</div>", fp),
            });
            addDriveEntry(entriesFolder.id, {
                id: "narrow-main-id",
                name: "Mobile-Sweep-Note",
                content: C.encryptVerified(
                    [
                        "<div>Site: https://portal.example.com/very-long-login-endpoint/session?redirect=narrow-mobile</div>",
                        "<div>Username: narrow.mobile.account@example.com</div>",
                        "<div>Password: <span class=\"secret-mask\" data-secret=\"1\">MyStr0ng!Pass2026</span></div>",
                        "<div>Card: 4111111111111111</div>",
                        "<div>TOTP: JBSWY3DPEHPK3PXP</div>",
                        "<div>Expires: 2027-06-15</div>",
                        "<div>See [[Target-Wiki-Note]] for details.</div>",
                    ].join(""),
                    fp
                ),
            });
            addDriveEntry(entriesFolder.id, {
                id: "narrow-trash-me-id",
                name: "Trashed-Mobile-Note",
                content: C.encryptVerified("<div>Note moved to 30-day encrypted Trash</div>", fp),
            });

            await logout(page4);
            await login(page4);
            await page4.check("#mp-trust-device");
            await unlockInput(page4, MASTER_PW);
            await onMain(page4);
            await waitStatusGone(page4);

            // Move Trashed-Mobile-Note to Trash so #trash-modal displays real items & buttons
            await page4.selectOption("#file-select", "Trashed-Mobile-Note");
            await waitStatusGone(page4);
            await page4.click("#btn-edit-toggle");
            await page4.click("#tb-delete");
            await clickModal(page4, "Move to Trash", "OK");
            await page4.waitForFunction(
                () => ![...document.querySelectorAll("#file-select option")].some((o) => o.value === "Trashed-Mobile-Note"),
                null,
                { timeout: 15000 }
            );
            await waitStatusGone(page4);

            const checkNarrowLayout = async (label, visibleSelectors = [], { checkModalCard = false } = {}) => {
                const report = await page4.evaluate(
                    ({ selectors, checkCard }) => {
                        const vw = window.innerWidth;
                        const sw = document.documentElement.scrollWidth;
                        let widest = null;
                        if (sw > vw) {
                            let maxRight = vw;
                            for (const el of document.querySelectorAll("*")) {
                                const r = el.getBoundingClientRect();
                                if (r.width > 0 && r.height > 0 && r.right > maxRight + 0.5) {
                                    maxRight = r.right;
                                    widest = `${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}${el.className && typeof el.className === "string" ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".") : ""} (right=${Math.round(r.right)}, w=${Math.round(r.width)})`;
                                }
                            }
                        }
                        let modalBoundsOk = true;
                        let modalInfo = "";
                        if (checkCard) {
                            const cards = [...document.querySelectorAll("#overlay-root .modal-card")];
                            const card = cards[cards.length - 1];
                            if (!card) {
                                modalBoundsOk = false;
                                modalInfo = "missing .modal-card";
                            } else {
                                const r = card.getBoundingClientRect();
                                const bodyEl = card.querySelector(".modal-body");
                                const bodyOverflow = bodyEl && bodyEl.scrollWidth > bodyEl.clientWidth + 2;
                                if (
                                    r.left < -1 ||
                                    r.right > vw + 1 ||
                                    r.width > vw + 1 ||
                                    card.scrollWidth > card.clientWidth + 2 ||
                                    bodyOverflow
                                ) {
                                    modalBoundsOk = false;
                                    modalInfo = `modal-card left=${Math.round(r.left)} right=${Math.round(r.right)} w=${Math.round(r.width)} vw=${vw} cardScrollW=${card.scrollWidth} cardClientW=${card.clientWidth}` +
                                        (bodyOverflow ? ` bodyScrollW=${bodyEl.scrollWidth} bodyClientW=${bodyEl.clientWidth}` : "");
                                }
                            }
                        }
                        const missingOrClipped = [];
                        for (const sel of selectors) {
                            const el = document.querySelector(sel);
                            if (!el) {
                                missingOrClipped.push(`${sel}:not-found`);
                                continue;
                            }
                            const style = getComputedStyle(el);
                            const r = el.getBoundingClientRect();
                            if (style.display === "none" || style.visibility === "hidden" || el.hidden || r.width === 0 || r.height === 0) {
                                missingOrClipped.push(`${sel}:hidden`);
                            } else if (r.right > vw + 2) {
                                missingOrClipped.push(`${sel}:right=${Math.round(r.right)}>${vw}`);
                            }
                        }
                        return { vw, sw, widest, modalBoundsOk, modalInfo, missingOrClipped };
                    },
                    { selectors: visibleSelectors, checkCard: checkModalCard }
                );
                const passed =
                    report.sw <= report.vw &&
                    report.modalBoundsOk &&
                    report.missingOrClipped.length === 0;
                const detail = passed
                    ? `scrollWidth=${report.sw} <= ${report.vw}`
                    : `scrollWidth=${report.sw} vw=${report.vw}` +
                      (report.widest ? ` widest=${report.widest}` : "") +
                      (report.modalInfo ? ` ${report.modalInfo}` : "") +
                      (report.missingOrClipped.length ? ` controls=[${report.missingOrClipped.join(", ")}]` : "");
                ok(passed, `360x700 sweep [${label}]: ${detail}`);
            };

            // 4a. Main Page Read-Only Mode
            await page4.selectOption("#file-select", "Mobile-Sweep-Note");
            await waitStatusGone(page4);
            await checkNarrowLayout("Main Read-Only", [
                "#btn-sync-offline",
                "#file-select",
                "#btn-edit-toggle",
                "#btn-copy-lines",
                "#btn-note-info",
                "#editor",
            ]);

            // 4b. Main Page Edit Mode
            await page4.click("#btn-edit-toggle");
            await page4.waitForSelector("#editor-format-controls:not([hidden])");
            await checkNarrowLayout("Main Edit Mode", ["#btn-edit-toggle", "#editor-format-controls", "#editor"]);
            const editMetrics = await page4.evaluate(() => {
                const bar = document.getElementById("editor-format-controls");
                const ed = document.getElementById("editor");
                const barRect = bar.getBoundingClientRect();
                const edRect = ed.getBoundingClientRect();
                const barStyle = getComputedStyle(bar);
                return {
                    barHeight: Math.round(barRect.height),
                    barOverflowX: barStyle.overflowX,
                    barScrollable: bar.scrollWidth > bar.clientWidth,
                    editorHeight: Math.round(edRect.height),
                };
            });
            ok(
                editMetrics.barHeight <= 56 &&
                    (editMetrics.barOverflowX === "auto" || editMetrics.barOverflowX === "scroll") &&
                    editMetrics.barScrollable &&
                    editMetrics.editorHeight >= 150,
                `360x700 Edit Mode has single-row scrollable format bar (h=${editMetrics.barHeight}px, overflowX=${editMetrics.barOverflowX}) & spacious #editor (h=${editMetrics.editorHeight}px)`
            );
            await page4.click("#btn-edit-toggle");
            await page4.waitForSelector("#editor-format-controls", { state: "hidden" });

            // 4c. Quick-Copy Mode (Login Combo, Card formatting, QR Transfer modal)
            await page4.click("#btn-copy-lines");
            await page4.waitForSelector("#quick-copy-view:not([hidden])");
            const qcCardFormatted = await page4.evaluate(() =>
                (document.getElementById("quick-copy-view")?.textContent || "").includes("4111 1111 1111 1111")
            );
            ok(qcCardFormatted, "360x700 Quick-Copy formats 16-digit card in 4-digit groups");
            await checkNarrowLayout("Quick-Copy Mode", ["#quick-copy-view", "#btn-copy-open-site", ".quick-copy-qr-btn"]);

            await page4.locator(".quick-copy-qr-btn").first().click();
            await page4.waitForSelector("#qr-transfer-modal svg");
            await checkNarrowLayout("QR Transfer Modal", ["#qr-transfer-modal", "#qr-transfer-modal svg"], {
                checkModalCard: true,
            });
            await clickModal(page4, "QR", "Close");
            await page4.click("#btn-copy-lines");

            // 4d. Note Info Modal (Tags, Pin, Expiries, Backlinks, Dead Drop button) + Dead Drop Modal
            await page4.selectOption("#file-select", "Target-Wiki-Note");
            await waitStatusGone(page4);
            await page4.click("#btn-note-info");
            await page4.waitForSelector(".note-info-body");
            await page4.click("#btn-info-pin");
            await page4.fill("#info-tag-input", "narrow-tag");
            await page4.click("#btn-info-add-tag");
            await page4.waitForSelector(".tag-chip");
            await page4.fill("#info-expiry-date", "2027-09-01");
            await page4.fill("#info-expiry-label", "Passport Renewal");
            await page4.click("#btn-info-add-expiry");
            await page4.waitForSelector(".expiry-row");
            await page4.waitForSelector(".backlink-item", { timeout: 10000 });
            await checkNarrowLayout(
                "Note Info Modal",
                [
                    ".note-info-body",
                    "#btn-info-pin",
                    "#btn-dead-drop",
                    ".tag-chip",
                    "#info-tag-input",
                    ".expiry-row",
                    ".backlink-item",
                ],
                { checkModalCard: true }
            );

            await page4.click("#btn-dead-drop");
            await page4.waitForSelector("#dead-drop-modal");
            await checkNarrowLayout(
                "Dead Drop Modal",
                ["#dead-drop-modal", "#dd-passphrase", "#dd-passphrase-confirm"],
                { checkModalCard: true }
            );
            await clickModal(page4, "Share Encrypted Copy", "Cancel");

            // 4e. Menu Drawer -> Trash, Emergency Recovery Sheet, Switch Vault, Shoulder-Surfing Pill
            await page4.click("#btn-more");
            await page4.waitForSelector(".drawer");
            await checkNarrowLayout("Menu Drawer", [".drawer", "#menu-trash", "#menu-recovery-sheet", "#menu-switch-vault"]);
            await page4.click("#menu-trash");
            await page4.waitForSelector("#trash-modal");
            await checkNarrowLayout("Trash Modal", ["#trash-modal"], { checkModalCard: true });
            await clickModal(page4, "Trash", "Close");

            await page4.click("#btn-more");
            await page4.click("#menu-recovery-sheet");
            await page4.waitForSelector("#recovery-sheet-modal");
            await checkNarrowLayout(
                "Emergency Recovery Sheet Modal",
                ["#recovery-sheet-modal", "#rs-inc-email", "#rs-inc-recovery"],
                { checkModalCard: true }
            );
            await clickModal(page4, "Emergency Paper Recovery Sheet", "Close");

            await page4.click("#btn-more");
            await page4.click("#menu-switch-vault");
            await page4.waitForSelector("#vault-switcher-modal");
            await checkNarrowLayout("Switch Vault Modal", ["#vault-switcher-modal", ".vault-switcher-row"], {
                checkModalCard: true,
            });
            await clickModal(page4, "Switch Vault", "Close");

            await page4.click("#btn-more");
            await page4.click("#menu-shoulder-surfing");
            await page4.waitForSelector("#shoulder-surfing-pill:not([hidden])");
            await checkNarrowLayout("Shoulder-Surfing Pill Active", ["#shoulder-surfing-pill"]);
            await page4.click("#shoulder-surfing-pill");

            // 4f. Settings Page (all sections + Override Key modal)
            await page4.click("#btn-settings");
            await page4.waitForFunction(() => {
                const saveBtn = document.getElementById("set-save");
                const ovBtn = document.getElementById("btn-override-generate");
                return saveBtn && !saveBtn.disabled && ovBtn && !ovBtn.disabled;
            }, null, { timeout: 15000 });
            await checkNarrowLayout("Settings Page (All Sections)", [
                "#set-max-failed-attempts",
                "#set-override-key-box",
                "#btn-override-generate",
                "#set-duress-box",
                "#set-webauthn-section",
                "#unlock-method-group",
                "#unlock-opt-master",
                "#unlock-opt-biometrics",
                "#unlock-opt-both",
                "#set-backup-import-section",
                "#set-companion-section",
                "#bookmarklet-link",
                "#btn-copy-bookmarklet",
                "#set-hygiene-section",
                "#set-save",
            ]);

            await page4.click("#btn-override-generate");
            const mpPrompt = modal(page4, "Generate Local Override Key");
            await mpPrompt.waitFor();
            await mpPrompt.locator("input").fill(MASTER_PW);
            await mpPrompt.locator(".modal-actions button", { hasText: "Continue" }).click();
            await page4.waitForSelector("#override-key-modal", { timeout: 15000 });
            await checkNarrowLayout(
                "Override Key Modal",
                ["#override-key-modal", "#override-key-display", "#btn-override-copy-key", "#btn-override-download-key"],
                { checkModalCard: true }
            );
            await clickModal(page4, "Local Override Key", "Done");

            // Set Lockout Threshold to 3 so we can trigger the Privacy-Safe Lockout Screen cleanly!
            await page4.selectOption("#set-max-failed-attempts", "3");
            await page4.click("#set-save");
            await onMain(page4);
            await waitStatusGone(page4);

            // 4g. Privacy-Safe Lockout Screen (#mp-lockout-card) after 3 online failed attempts
            await page4.click("#btn-logout");
            await page4.waitForSelector("#mp-google-signin");
            await page4.click("#mp-google-signin");
            await page4.waitForSelector("#login-btn");
            await login(page4);
            await page4.waitForSelector("#mp-input");

            for (let attempt = 1; attempt <= 3; attempt++) {
                await page4.fill("#mp-input", `WrongNarrowPw${attempt}!`);
                await page4.click("#mp-unlock");
                if (attempt < 3) {
                    await page4.waitForFunction(
                        () => (document.getElementById("mp-error")?.textContent || "").includes("Decryption failed"),
                        null,
                        { timeout: 10000 }
                    );
                    await page4.evaluate(() => {
                        const cur = Number(window.localStorage.getItem("__stress_clock_offset") || "0") || 0;
                        window.localStorage.setItem("__stress_clock_offset", String(cur + 35_000));
                    });
                    await page4.waitForFunction(
                        () => {
                            const btn = document.getElementById("mp-unlock");
                            return !document.getElementById("mp-cooldown-banner") && btn && !btn.disabled;
                        },
                        null,
                        { timeout: 5000 }
                    );
                }
            }

            await page4.waitForSelector("#mp-lockout-card", { timeout: 15000 });
            const lockoutText = await page4.textContent("#mp-lockout-card");
            ok(
                !lockoutText.includes("narrow360@enotesmgr.test") && !lockoutText.includes("Stress User"),
                "360x700 Privacy-Safe Lockout Screen hides account email & username"
            );
            await checkNarrowLayout("Privacy-Safe Lockout Screen", [
                "#mp-lockout-card",
                "#mp-lockout-override-input",
                "#btn-lockout-override-submit",
                "#mp-lockout-cancel",
            ]);

            await ctx4.close();
        }

        // =====================================================================
        // 5. Wave 1-5 Negative / Error / Bug-Path Matrix
        // =====================================================================
        console.log("5. Wave 1-5 negative / error / bug-path matrix");
        {
            const ctx5 = await createRoutedContext({
                viewport: { width: 390, height: 844 },
                hasTouch: true,
                isMobile: true,
            });
            await ctx5.addInitScript(() => {
                const origNow = Date.now.bind(Date);
                const getOffset = () => {
                    try {
                        const n = Number(window.localStorage.getItem("__neg_clock_offset") || "0");
                        return Number.isFinite(n) ? n : 0;
                    } catch (_) {
                        return 0;
                    }
                };
                Date.now = () => origNow() + getOffset();
            });

            const page5 = await ctx5.newPage();
            attachTrackers(page5, "s5-negative");
            await page5.goto(BASE);

            const { fp, entriesFolder } = await setupFreshAccount(page5, "negative@enotesmgr.test");
            addDriveEntry(entriesFolder.id, {
                id: "neg-base-note-1",
                name: "Baseline-Note",
                content: C.encryptVerified(
                    "<div>Site: https://bank.example.test</div><div>Password: password123</div>",
                    fp
                ),
            });

            // Re-login with trust checked so offline outbox, WebAuthn, Duress, and Backup/CSV are active
            await logout(page5);
            await login(page5);
            await page5.check("#mp-trust-device");
            await unlockInput(page5, MASTER_PW);
            await onMain(page5);
            await waitStatusGone(page5);

            // 5a. Malformed/truncated .enotesmgr-backup.json & wrong Master Password on Backup Restore (#6)
            await page5.click("#btn-settings");
            await page5.waitForFunction(() => {
                const b = document.getElementById("btn-backup-restore");
                return b && !b.disabled;
            }, null, { timeout: 15000 });

            const driveBeforeBadBackup = JSON.stringify(snapshotDrive());
            await page5.setInputFiles("#backup-restore-input", {
                name: "broken.enotesmgr-backup.json",
                mimeType: "application/json",
                buffer: Buffer.from('{"schemaVersion": 1, "entries": [TRUNCATED', "utf8"),
            });
            const invalidBackupModal = modal(page5, "Invalid Backup File");
            await invalidBackupModal.waitFor({ timeout: 10000 });
            await clickModal(page5, "Invalid Backup File", "OK");

            // Export a valid encrypted backup, then attempt restore with WRONG Master Password
            const [backupDl] = await Promise.all([
                page5.waitForEvent("download"),
                page5.click("#btn-backup-export"),
            ]);
            const backupPath = await backupDl.path();
            const backupBytes = fs.readFileSync(backupPath);
            await waitStatusGone(page5);

            await page5.setInputFiles("#backup-restore-input", {
                name: "valid.enotesmgr-backup.json",
                mimeType: "application/json",
                buffer: backupBytes,
            });
            const restorePwModal = modal(page5, "Restore Encrypted Backup");
            await restorePwModal.waitFor({ timeout: 10000 });
            await restorePwModal.locator("input").fill("TotallyWrongBackupPw99!");
            await restorePwModal.locator(".modal-actions button", { hasText: "Verify Backup" }).click();
            const wrongPwAlert = modal(page5, "Restore Encrypted Backup");
            await wrongPwAlert.waitFor({ timeout: 15000 });
            const wrongPwText = await wrongPwAlert.textContent();
            await clickModal(page5, "Restore Encrypted Backup", "OK");
            const driveAfterBadBackup = JSON.stringify(snapshotDrive());
            ok(
                driveBeforeBadBackup === driveAfterBadBackup && /incorrect|decrypt|password|invalid/i.test(wrongPwText),
                `Backup Restore rejected truncated JSON & wrong Master Password cleanly ("${wrongPwText.trim()}") with zero Drive corruption`
            );

            // 5b. Malformed/non-password CSV & XSS-injected CSV cells (<img src=x onerror=...>) (#6)
            const driveBeforeBadCsv = JSON.stringify(snapshotDrive());
            await page5.setInputFiles("#csv-import-input", {
                name: "not-passwords.csv",
                mimeType: "text/csv",
                buffer: Buffer.from("columnA,columnB\nhello,world\nfoo,bar\n", "utf8"),
            });
            const badCsvModal = modal(page5, "CSV Import");
            await badCsvModal.waitFor({ timeout: 10000 });
            await clickModal(page5, "CSV Import", "OK");
            ok(
                JSON.stringify(snapshotDrive()) === driveBeforeBadCsv,
                "non-password CSV cleanly rejected without modifying Drive"
            );

            // Now feed an XSS-injected CSV -> verify zero script execution in preview modal, Read-Only, & Quick-Copy!
            const xssCsv = [
                "name,url,username,password",
                '"XSS-CSV-Test <img src=x onerror=window.__csvXss=1>","https://evil.test/?q=<script>window.__csvXss=2</script>","<b>u</b><svg onload=window.__csvXss=3>","P@ss<img src=x onerror=window.__csvXss=4>"',
            ].join("\n");
            await page5.setInputFiles("#csv-import-input", {
                name: "xss-passwords.csv",
                mimeType: "text/csv",
                buffer: Buffer.from(xssCsv, "utf8"),
            });
            await page5.waitForSelector("#csv-import-modal", { timeout: 10000 });
            const xssInModal = await page5.evaluate(() => window.__csvXss || 0);
            await clickModal(page5, "Import Passwords from CSV", "Import Selected");
            await modal(page5, "CSV Import Complete").waitFor({ timeout: 15000 });
            await clickModal(page5, "CSV Import Complete", "OK");

            // 5c. WebAuthn NotAllowedError cancellation + silent-empty {} PRF provider (#7)
            await page5.evaluate(() => {
                window.__origCreds = navigator.credentials;
                Object.defineProperty(navigator, "credentials", {
                    configurable: true,
                    value: {
                        create: async () => {
                            throw new DOMException("User cancelled biometric prompt", "NotAllowedError");
                        },
                        get: async () => {
                            throw new DOMException("User cancelled biometric prompt", "NotAllowedError");
                        },
                    },
                });
            });
            await page5.click("#unlock-opt-biometrics");
            const waMp1 = modal(page5, "Enable Biometrics Only");
            await waMp1.waitFor();
            await waMp1.locator("input").fill(MASTER_PW);
            await waMp1.locator(".modal-actions button", { hasText: "Continue" }).click();
            const waCancelModal = modal(page5, "Passkey Setup Cancelled");
            await waCancelModal.waitFor({ timeout: 15000 });
            const waCancelText = await waCancelModal.textContent();
            await clickModal(page5, "Passkey Setup Cancelled", "OK");

            // Silent-empty {} PRF provider
            await page5.evaluate(() => {
                Object.defineProperty(navigator, "credentials", {
                    configurable: true,
                    value: {
                        create: async () => ({
                            rawId: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]).buffer,
                            getClientExtensionResults: () => ({}),
                        }),
                        get: async () => ({
                            rawId: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]).buffer,
                            getClientExtensionResults: () => ({}),
                        }),
                    },
                });
            });
            await page5.click("#unlock-opt-biometrics");
            const waMp2 = modal(page5, "Enable Biometrics Only");
            await waMp2.waitFor();
            await waMp2.locator("input").fill(MASTER_PW);
            await waMp2.locator(".modal-actions button", { hasText: "Continue" }).click();
            const waPrfModal = modal(page5, "Passkey PRF Not Supported");
            await waPrfModal.waitFor({ timeout: 15000 });
            const waPrfText = await waPrfModal.textContent();
            await clickModal(page5, "Passkey PRF Not Supported", "OK");
            const dbAfterWaNeg = await dumpVaultIdbMeta(page5);
            ok(
                /Master Password/i.test(waCancelText) &&
                    /Master Password/i.test(waPrfText) &&
                    dbAfterWaNeg.webauthnKeys.length === 0,
                "WebAuthn NotAllowedError & silent-empty {} PRF provider show clean non-blaming Master Password fallbacks (0 passkeys stored)"
            );

            // 5e. HIBP HTTP 500 & network abort failure (#13)
            let hibpMode = "500";
            const hibpRoute = async (route) => {
                if (hibpMode === "500") return route.fulfill({ status: 500, body: "upstream error" });
                return route.abort("failed");
            };
            await page5.route("https://api.pwnedpasswords.com/**", hibpRoute);

            await page5.click("#btn-audit-hibp");
            await clickModal(page5, "Check Breaches (HIBP)", "OK");
            await modal(page5, "Breach Check Failed").waitFor({ timeout: 15000 });
            await clickModal(page5, "Breach Check Failed", "OK");

            hibpMode = "abort";
            await page5.click("#btn-audit-hibp");
            await clickModal(page5, "Check Breaches (HIBP)", "OK");
            await modal(page5, "Breach Check Failed").waitFor({ timeout: 15000 });
            await clickModal(page5, "Breach Check Failed", "OK");
            await page5.unroute("https://api.pwnedpasswords.com/**", hibpRoute);
            const hibpBtnReenabled = !(await page5.isDisabled("#btn-audit-hibp"));
            ok(hibpBtnReenabled, "HIBP HTTP 500 & network abort show clean Breach Check Failed alert and keep Settings usable");

            // 5h (part 1). Duress Password matching Master Password rejected cleanly!
            await page5.click("#btn-duress-set");
            const dVer = modal(page5, "Set Panic / Duress Password");
            await dVer.waitFor();
            await dVer.locator("input").fill(MASTER_PW);
            await dVer.locator(".modal-actions button", { hasText: "Continue" }).click();
            const dChoose = modal(page5, "Choose a Panic / Duress password");
            await dChoose.waitFor();
            await dChoose.locator("input").nth(0).fill(MASTER_PW);
            await dChoose.locator("input").nth(1).fill(MASTER_PW);
            await dChoose.locator(".modal-actions button", { hasText: "Save Panic Password" }).click();
            const duressMatchErr = await dChoose.locator(".inline-error").textContent();
            await dChoose.locator(".modal-actions button", { hasText: "Cancel" }).click();
            ok(
                /differ from your Master Password/i.test(duressMatchErr || ""),
                `Duress password matching Master Password rejected cleanly ("${(duressMatchErr || "").trim()}")`
            );

            // Configure Override Key + Lockout Threshold=3 + Offline Outbox=true for remaining negative checks
            await page5.click("#btn-override-generate");
            const ovPrompt = modal(page5, "Generate Local Override Key");
            await ovPrompt.waitFor();
            await ovPrompt.locator("input").fill(MASTER_PW);
            await ovPrompt.locator(".modal-actions button", { hasText: "Continue" }).click();
            await page5.waitForSelector("#override-key-modal", { timeout: 15000 });
            await clickModal(page5, "Local Override Key", "Done");

            await page5.selectOption("#set-max-failed-attempts", "3");
            await page5.check("#set-offline-outbox");
            await page5.click("#set-save");
            await onMain(page5);
            await waitStatusGone(page5);

            // Verify XSS-injected CSV note renders safely in Read-Only AND Quick-Copy with zero script execution!
            const xssNoteOption = await page5.evaluate(() => {
                const opts = [...document.querySelectorAll("#file-select option")];
                const match = opts.find((o) => o.value.startsWith("XSS-CSV-Test"));
                return match ? match.value : null;
            });
            if (xssNoteOption) {
                await page5.selectOption("#file-select", xssNoteOption);
                await waitStatusGone(page5);
                await page5.click("#btn-copy-lines");
                await page5.waitForSelector("#quick-copy-view:not([hidden])");
                await page5.click("#btn-copy-lines");
            }
            const xssAfterRender = await page5.evaluate(() => window.__csvXss || 0);
            const escapedInEditor = await page5.evaluate(() => {
                const ed = document.getElementById("editor");
                return Boolean(ed && ed.querySelectorAll("img[src='x'], script, svg[onload]").length === 0);
            });
            ok(
                Boolean(xssNoteOption) && xssInModal === 0 && xssAfterRender === 0 && escapedInEditor,
                "XSS-injected CSV cells escaped safely across preview modal, Read-Only view, and Quick-Copy (0 script execution)"
            );

            // 5d. Camera scan corrupted/non-image file (#8) & Voice Memo NotAllowedError mic denied (#10)
            await page5.selectOption("#file-select", "Baseline-Note");
            await waitStatusGone(page5);
            await page5.click("#btn-edit-toggle");
            await page5.waitForSelector("#editor-format-controls:not([hidden])");

            await page5.setInputFiles("#scan-photo-input", {
                name: "corrupt-not-an-image.jpg",
                mimeType: "image/jpeg",
                buffer: Buffer.from("THIS IS NOT A VALID IMAGE BINARY PAYLOAD 12345", "utf8"),
            });
            await modal(page5, "Photo scan failed").waitFor({ timeout: 10000 });
            await clickModal(page5, "Photo scan failed", "OK");
            const brokenImgsInEditor = await page5.locator("#editor img").count();
            ok(brokenImgsInEditor === 0, "camera scan corrupted/non-image file showed Photo scan failed and inserted 0 broken images");

            // Voice Memo NotAllowedError mic permission denied
            await page5.evaluate(() => {
                if (typeof window.MediaRecorder === "undefined") {
                    window.MediaRecorder = class FakeMR {
                        static isTypeSupported() { return true; }
                    };
                }
                Object.defineProperty(navigator, "mediaDevices", {
                    configurable: true,
                    value: {
                        getUserMedia: async () => {
                            throw new DOMException("Microphone permission denied", "NotAllowedError");
                        },
                    },
                });
            });
            await page5.click("#btn-record-voice");
            await page5.waitForSelector("#voice-memo-modal");
            await page5.click("#btn-voice-action");
            await page5.waitForFunction(
                () => (document.getElementById("voice-memo-error")?.textContent || "").trim().length > 0,
                null,
                { timeout: 10000 }
            );
            const voiceErrText = await page5.textContent("#voice-memo-error");
            const voiceBtnUnstuck = !(await page5.isDisabled("#btn-voice-action"));
            await page5.click("#btn-voice-cancel");
            const voiceModalClosed = (await page5.locator("#voice-memo-modal").count()) === 0;
            ok(
                /denied|permission|microphone/i.test(voiceErrText || "") && voiceBtnUnstuck && voiceModalClosed,
                `Voice Memo NotAllowedError surfaced clean error ("${(voiceErrText || "").trim()}"), unstuck action button, and closed cleanly`
            );
            await page5.click("#btn-edit-toggle"); // back to Read-Only

            // 5g. Expired/bogus #share=nonexistent handoff (#1)
            await page5.evaluate(() => {
                window.location.hash = "#share=nonexistent-expired-share-id-999";
            });
            const shareUnavailModal = modal(page5, "Shared Item Unavailable");
            await shareUnavailModal.waitFor({ timeout: 10000 });
            const hashScrubbed = await page5.evaluate(() => window.location.hash === "");
            await clickModal(page5, "Shared Item Unavailable", "OK");
            ok(hashScrubbed, "expired/bogus #share=nonexistent scrubbed hash & showed graceful Shared Item Unavailable notice");

            // 5f. Offline Outbox Drive failure mid-flush (Bonus B) -> queued op stays preserved in IDB!
            drive.offline = true;
            drive.gisOffline = true;
            await page5.reload();
            await page5.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(page5, MASTER_PW);
            await onMain(page5);
            await waitStatusGone(page5);

            await page5.selectOption("#file-select", "Baseline-Note");
            await waitStatusGone(page5);
            await page5.click("#btn-edit-toggle");
            await page5.click("#editor");
            await page5.keyboard.type(" OFFLINE_OUTBOX_PRESERVED_789");
            await page5.click("#tb-save");
            await waitStatusGone(page5);
            const outboxBeforeFail = (await dumpVaultIdbMeta(page5)).outboxCount;

            // Come online, inject Drive PATCH failure during outbox flush!
            drive.offline = false;
            drive.gisOffline = false;
            global.failConfigWrite = true;
            try {
                await page5.click("#btn-sync-offline");
                const syncFailedModal = modal(page5, "Sync failed");
                await syncFailedModal.waitFor({ timeout: 15000 });
                await clickModal(page5, "Sync failed", "OK");
            } finally {
                global.failConfigWrite = false;
            }
            const outboxAfterFail = (await dumpVaultIdbMeta(page5)).outboxCount;
            const stillOfflineAfterFlushFail = await page5.evaluate(
                () =>
                    document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync") === true &&
                    document.getElementById("tb-upload")?.disabled === true
            );
            ok(
                outboxBeforeFail === 1 && outboxAfterFail === 1 && stillOfflineAfterFlushFail,
                `Offline Outbox Drive failure mid-flush preserved queued op in IDB (before=${outboxBeforeFail}, after=${outboxAfterFail}, stayed offline)`
            );

            // Retry Connect & Sync cleanly -> queued edit flushes to Drive!
            await page5.click("#btn-sync-offline");
            await page5.waitForFunction(
                () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
                null,
                { timeout: 20000 }
            );
            await waitStatusGone(page5);
            const outboxAfterRetry = (await dumpVaultIdbMeta(page5)).outboxCount;
            const driveBaselineDecrypted = C.decryptData(drive.get("neg-base-note-1").content, fp);
            ok(
                outboxAfterRetry === 0 && driveBaselineDecrypted.includes("OFFLINE_OUTBOX_PRESERVED_789"),
                "Offline Outbox retry flushed preserved edit cleanly to Drive (0 pending ops remaining)"
            );

            // 5h (part 2). Lockout Screen invalid Override Key, malformed .key file, & invalid Recovery Code
            await page5.click("#btn-logout");
            await page5.waitForSelector("#mp-google-signin");
            await page5.click("#mp-google-signin");
            await page5.waitForSelector("#login-btn");
            await login(page5);
            await page5.waitForSelector("#mp-input");

            const advanceNegClock = async (deltaMs = 35_000) => {
                await page5.evaluate((d) => {
                    const cur = Number(window.localStorage.getItem("__neg_clock_offset") || "0") || 0;
                    window.localStorage.setItem("__neg_clock_offset", String(cur + d));
                }, deltaMs);
                await page5.waitForFunction(() => {
                    const unlockBtn = document.getElementById("mp-unlock");
                    const lockoutBtn = document.getElementById("btn-lockout-override-submit");
                    const btn = unlockBtn || lockoutBtn;
                    return !document.getElementById("mp-cooldown-banner") && (!btn || !btn.disabled);
                }, null, { timeout: 6000 });
            };

            for (let attempt = 1; attempt <= 3; attempt++) {
                await page5.fill("#mp-input", `WrongNegPw${attempt}!`);
                await page5.click("#mp-unlock");
                if (attempt < 3) {
                    await page5.waitForFunction(
                        () => (document.getElementById("mp-error")?.textContent || "").includes("Decryption failed"),
                        null,
                        { timeout: 10000 }
                    );
                    await advanceNegClock();
                }
            }
            await page5.waitForSelector("#mp-lockout-card", { timeout: 15000 });
            await advanceNegClock();

            // Invalid 32-char Override Key
            await page5.fill("#mp-lockout-override-input", "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH");
            await page5.click("#btn-lockout-override-submit");
            await page5.waitForFunction(
                () => (document.getElementById("mp-lockout-error")?.textContent || "").includes("Invalid Local Override Key"),
                null,
                { timeout: 15000 }
            );
            const cooldownAfterBadOverride = (await page5.locator("#mp-cooldown-banner").count()) > 0;
            const lockedAfterBadOverride = (await page5.locator("#mp-lockout-card").count()) > 0;
            await advanceNegClock();

            // Malformed .key file upload (wait for new #mp-cooldown-banner too so we never read stale error text from step above before file.text() resolves)
            await page5.setInputFiles("#mp-lockout-keyfile-input", {
                name: "malformed.key",
                mimeType: "text/plain",
                buffer: Buffer.from("totally-malformed-override-key-garbage!!!\n", "utf8"),
            });
            await page5.waitForFunction(
                () =>
                    Boolean(document.getElementById("mp-cooldown-banner")) &&
                    (document.getElementById("mp-lockout-error")?.textContent || "").trim().length > 0,
                null,
                { timeout: 15000 }
            );
            const malformedKeyErr = await page5.textContent("#mp-lockout-error");
            const lockedAfterBadKeyFile = (await page5.locator("#mp-lockout-card").count()) > 0;
            await advanceNegClock();

            // Invalid 16-digit Recovery Code
            await page5.fill("#mp-lockout-override-input", "9999999999999999");
            await page5.click("#btn-lockout-override-submit");
            await page5.waitForFunction(
                () =>
                    Boolean(document.getElementById("mp-cooldown-banner")) &&
                    (document.getElementById("mp-lockout-error")?.textContent || "").includes("Invalid recovery code"),
                null,
                { timeout: 15000 }
            );
            const cooldownAfterBadRec = (await page5.locator("#mp-cooldown-banner").count()) > 0;
            const lockedAfterBadRec = (await page5.locator("#mp-lockout-card").count()) > 0;

            ok(
                cooldownAfterBadOverride &&
                    lockedAfterBadOverride &&
                    /invalid|override/i.test(malformedKeyErr || "") &&
                    lockedAfterBadKeyFile &&
                    cooldownAfterBadRec &&
                    lockedAfterBadRec,
                "Lockout Screen rejected invalid 32-char Override Key, malformed .key file, and invalid Recovery Code while staying locked & incrementing cooldown"
            );

            await ctx5.close();
        }

        // =====================================================================
        // 6. Global CSP & Runtime Error Audit
        // =====================================================================
        console.log("6. Global CSP & runtime error audit");
        ok(
            allCspViolations.length === 0,
            "zero CSP violations across all stress, negative-path & narrow-mobile scenarios" +
                (allCspViolations.length ? ": " + allCspViolations[0] : "")
        );
        ok(
            allPageErrors.length === 0,
            "zero pageerrors across all stress, negative-path & narrow-mobile scenarios" +
                (allPageErrors.length ? ": " + allPageErrors[0] : "")
        );

        await browser.close();
        finish();
    } finally {
        cleanup();
    }
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
