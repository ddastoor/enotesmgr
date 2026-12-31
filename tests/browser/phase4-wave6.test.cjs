// Phase 4 Wave 6 end-to-end Playwright suite (Round 2 Convenience & Power Features #21-#28):
// Every feature is tested in real Chromium IndexedDB v5 across BOTH happy paths AND
// negative/error/fault-injection paths with zero console/page/CSP errors:
//
// 1. #21 Sticky Connect & Sync Bar in Settings (360x700 mobile + 1280x800 desktop):
//    sticky visibility while scrolled to bottom, OAuth cancel/wrong-email/sync-error recovery,
//    scroll preservation, control re-enablement, and queued Offline Outbox flush.
// 2. #22 Selective Offline Caching (all / pinned / selected):
//    permanent IDBObjectStore.prototype.getAll() tripwire on vault_entries (0 calls),
//    scope switch eviction, scope_excluded ("Online only", never "MB limit"), 0-selected edge case,
//    filter & checkboxes, incremental pin/unpin cache sync, delete pruning of offline_selected_ids.
// 3. #23 Encrypted Unsaved Draft Recovery (IDB v5 edit_drafts):
//    zero-plaintext IDB audit, crash/reload recovery, background auto-lock survival,
//    hard Sensitive Note 0-record guard, Save/Discard/Lock/Logout(Q)/Delete wipes,
//    corrupted ciphertext auto-delete recovery without crash.
// 4. #24 2-Step Mobile Login Relay (360x700 mobile):
//    Username -> active Password (skipping Previous password) -> live 6-digit 2FA,
//    Shoulder-Surfing zero-leak silent copy, dismiss button, non-login note guard.
// 5. #25 In-Note Jump-to-Section TOC:
//    hidden for 0/1 heading, .secret-mask & ||secret|| excluded, XSS-safe textContent rendering,
//    scroll jump + popover close, zero injected TOC attributes persisted to saved HTML.
// 6. #26 Duplicate Note & Split Selection:
//    Duplicate collision naming ((copy), (copy 2)), offline read-only guard;
//    Split Selection collapsed-selection guard, Sensitive mismatch validation,
//    formatted HTML extraction & source removal + dirty marking.
// 7. #27 Note Sort & Bulk Actions (1280x800 desktop):
//    sidebar/search sort sync (alpha/modified/recent), Pinned-on-top invariant, settings.json
//    persistence/omission, Bulk Pin/Tag/Trash (Cancel vs Confirm + Drive Trash & metadata pruning),
//    offline read-only guard.
// 8. #28 PC Quick-Copy Keyboard Shortcuts (1280x800 desktop):
//    C toggle, 1-9 copy + .qc-kbd-hint + #sr-announcer, closed-mode 1 guard,
//    suppression in input/select/Edit/Search/? Help, ? Help C & 1-9 rows, Q -> Log out parity.
// 9. Integrity audit: 0 pageerrors, 0 CSP violations, 0 vault_entries.getAll calls,
//    CORE_FORMAT_CODE & noteExport.js untouched, zero bare product-name typos.
//
// Usage: node phase4-wave6.test.cjs [baseUrl]   (normally via ../run-all.mjs)

const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Wave6Master!2026";
const SENS_PW = "SensWave6!9999";
const DEFAULT_EMAIL = "tester@gmail.com";
const PRE_FEATURE_COMMIT = "0c53ab1";
const CORE_FORMAT_CODE = [
    "www/js/crypto/crypto.wasm",
    "www/js/lib/meta.js",
    "www/js/lib/driveConfig.js",
    "www/js/lib/fileType.js",
    "www/js/flow.js",
    "www/js/recovery.js",
    "www/js/recoveryReminder.js",
    "www/js/pages/resetMasterPassword.js",
    "www/js/pages/recoveryCodes.js",
];

(async () => {
    let ownedServer = null;
    if (!process.argv[2]) {
        const { startServer } = await import(pathToFileURL(path.join(ROOT, "tests/lib/serve.mjs")).href);
        ownedServer = await startServer({ root: ROOT, dir: path.join(ROOT, "www") });
        process.argv[2] = ownedServer.url;
    }

    const {
        chromium, fs, BASE, drive, children, folderByName, driveRoute, gisRoute,
        ok, finish, modal, clickModal, login, unlockInput, onMain, logout, openSearch,
    } = require("./lib/harness.cjs");

    const cleanup = () => {
        drive.offline = false;
        drive.gisOffline = false;
        drive.userEmail = DEFAULT_EMAIL;
        drive.displayName = "Test User";
        drive.failSettingsDownload = false;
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
        const TOTP = await import(pathToFileURL(path.join(ROOT, "www/js/lib/totp.js")).href);

        const browser = await chromium.launch();
        const allPageErrors = [];
        const allCspViolations = [];
        let totalGetAllViolations = 0;

        // Optional per-request failure injection hook layered cleanly on top of driveRoute.
        let failEntriesList500 = false;
        const wrappedDriveRoute = async (route) => {
            if (failEntriesList500 && !drive.offline) {
                const req = route.request();
                const url = new URL(req.url());
                const entriesFolder = folderByName("Entries");
                if (
                    req.method() === "GET" &&
                    url.pathname === "/drive/v3/files" &&
                    entriesFolder &&
                    (url.searchParams.get("q") || "").includes(`'${entriesFolder.id}' in parents`)
                ) {
                    return route.fulfill({
                        status: 500,
                        contentType: "application/json",
                        body: JSON.stringify({ error: { code: 500, message: "injected sync list failure" } }),
                    });
                }
            }
            return driveRoute(route);
        };

        const createRoutedContext = async (opts = {}) => {
            const ctx = await browser.newContext({ acceptDownloads: true, ...opts });
            await ctx.route("https://accounts.google.com/gsi/client", gisRoute);
            await ctx.route("https://fonts.googleapis.com/**", (r) =>
                r.fulfill({ contentType: "text/css", body: "" })
            );
            await ctx.route("https://www.googleapis.com/**", wrappedDriveRoute);
            // Install permanent getAll() tripwire on vault_entries across ALL reloads & contexts!
            await ctx.addInitScript(() => {
                window.__vaultEntriesGetAllViolations = 0;
                window.__vaultEntriesGetAllStacks = [];
                const origGetAll = IDBObjectStore.prototype.getAll;
                IDBObjectStore.prototype.getAll = function (...args) {
                    if (this && this.name === "vault_entries") {
                        window.__vaultEntriesGetAllViolations++;
                        window.__vaultEntriesGetAllStacks.push(new Error("getAll(vault_entries)").stack || "");
                        throw new DOMException(
                            "FORBIDDEN: getAll() must NEVER be called on vault_entries",
                            "DataError"
                        );
                    }
                    return origGetAll.apply(this, args);
                };
            });
            // Install clipboard spy across all navigations & reloads.
            await ctx.addInitScript(() => {
                if (window.__clipSpyInstalled) return;
                window.__clipSpyInstalled = true;
                window.__clipWrites = [];
                window.__clipValue = "";
                const stub = {
                    async writeText(val) {
                        const s = val == null ? "" : String(val);
                        window.__clipWrites.push(s);
                        window.__clipValue = s;
                    },
                    async readText() {
                        return window.__clipValue;
                    },
                };
                try {
                    Object.defineProperty(navigator, "clipboard", { configurable: true, get: () => stub });
                } catch (_) {
                    if (navigator.clipboard) {
                        navigator.clipboard.writeText = stub.writeText;
                        navigator.clipboard.readText = stub.readText;
                    }
                }
            });
            return ctx;
        };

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

        const waitStatusGone = (p, timeout = 25000) =>
            p.waitForFunction(() => {
                const s = document.querySelector(".status-overlay");
                return !s || s.style.display === "none";
            }, null, { timeout });

        const configChildByName = (name) => {
            const cfgFolder = folderByName("Config");
            if (!cfgFolder) return undefined;
            return children(cfgFolder.id).find((f) => f.name === name);
        };

        const entryChildByName = (name) => {
            const ef = folderByName("Entries");
            if (!ef) return undefined;
            return children(ef.id).find((f) => f.name === name);
        };

        const trashChildByName = (name) => {
            const tf = folderByName("Trash");
            if (!tf) return undefined;
            return children(tf.id).find((f) => f.name === name);
        };

        const readDecryptedSettings = (fp) => {
            const sf = configChildByName("settings.json");
            return sf ? JSON.parse(C.decryptData(sf.content, fp)) : null;
        };

        const addDriveTextNote = (fp, { name, html, dateTimeModified = "2026-06-01T12:00", id = null }) => {
            const ef = folderByName("Entries");
            const noteId = id || ("f_w6_" + crypto.randomBytes(5).toString("hex"));
            const cipher = C.encryptData(html, fp);
            const iso = dateTimeModified.length === 16 ? `${dateTimeModified}:00.000Z` : dateTimeModified;
            const rec = {
                id: noteId,
                name,
                mimeType: "text/plain",
                parents: [ef.id],
                appProperties: {
                    FileType: "richtext",
                    CreationMethod: "new",
                    DateTimeCreated: dateTimeModified.slice(0, 16),
                    DateTimeModified: dateTimeModified.slice(0, 16),
                },
                content: cipher,
                modifiedTime: iso,
                size: String(Buffer.byteLength(cipher, "utf8")),
                md5Checksum: crypto.createHash("md5").update(cipher, "utf8").digest("hex"),
                revisions: [],
            };
            rec.revisions.push({ id: "rev-1", modifiedTime: iso, size: rec.size, content: cipher });
            drive.set(noteId, rec);
            return rec;
        };

        // Read IndexedDB stores strictly via openCursor() on vault_entries (never getAll()!).
        const dumpIdbState = (p) =>
            p.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault");
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            const version = db.version;
                            const storeNames = [...db.objectStoreNames].sort();
                            if (storeNames.length === 0) {
                                db.close();
                                resolve({
                                    version,
                                    stores: [],
                                    vaultEntries: [],
                                    editDrafts: [],
                                    outboxCount: 0,
                                    deviceMeta: [],
                                });
                                return;
                            }
                            const tx = db.transaction(storeNames, "readonly");
                            const out = {
                                version,
                                stores: storeNames,
                                vaultEntries: [],
                                editDrafts: [],
                                outboxCount: 0,
                                deviceMeta: [],
                            };
                            if (storeNames.includes("vault_entries")) {
                                const cur = tx.objectStore("vault_entries").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        out.vaultEntries.push({
                                            key: c.key,
                                            accountKey: c.value?.accountKey || null,
                                            byteLength: c.value?.byteLength ?? (c.value?.cipher || "").length,
                                        });
                                        c.continue();
                                    }
                                };
                            }
                            if (storeNames.includes("edit_drafts")) {
                                const cur = tx.objectStore("edit_drafts").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        out.editDrafts.push({ key: c.key, value: c.value });
                                        c.continue();
                                    }
                                };
                            }
                            if (storeNames.includes("offline_outbox")) {
                                const cur = tx.objectStore("offline_outbox").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        out.outboxCount++;
                                        c.continue();
                                    }
                                };
                            }
                            if (storeNames.includes("device_meta")) {
                                const cur = tx.objectStore("device_meta").openCursor();
                                cur.onsuccess = () => {
                                    const c = cur.result;
                                    if (c) {
                                        out.deviceMeta.push({ key: c.key, value: c.value });
                                        c.continue();
                                    }
                                };
                            }
                            tx.oncomplete = () => {
                                db.close();
                                resolve(out);
                            };
                            tx.onerror = () => {
                                db.close();
                                reject(tx.error);
                            };
                        };
                    })
            );

        const recordGetAllViolations = async (p) => {
            const n = await p.evaluate(() => window.__vaultEntriesGetAllViolations || 0);
            totalGetAllViolations += n;
            return n;
        };

        const setVisibility = (p, vs) =>
            p.evaluate((v) => {
                Object.defineProperty(document, "visibilityState", {
                    configurable: true,
                    get: () => v,
                });
                document.dispatchEvent(new Event("visibilitychange"));
            }, vs);

        const restoreVisibility = (p) =>
            p.evaluate(() => {
                try { delete document.visibilityState; } catch (_) {}
                document.dispatchEvent(new Event("visibilitychange"));
            });

        const getClip = (p) =>
            p.evaluate(() => ({
                value: window.__clipValue || "",
                writes: (window.__clipWrites || []).slice(),
            }));

        const clearClip = (p) =>
            p.evaluate(() => {
                window.__clipValue = "";
                window.__clipWrites = [];
            });

        const openSettingsAndWait = async (p, { offline = false } = {}) => {
            await p.click("#btn-settings");
            await p.waitForSelector(".settings-scroll");
            await waitStatusGone(p);
            if (!offline) {
                await p.waitForFunction(() => !document.getElementById("set-save").disabled, null, { timeout: 15000 });
            } else {
                await p.waitForSelector("#set-offline-notice:not([hidden])");
            }
        };

        const createRichNoteUi = async (p, name, textOrHtml, { isHtml = false } = {}) => {
            await p.click("#tb-new");
            await modal(p, "Enter a name").locator("input").fill(name);
            await clickModal(p, "Enter a name", "OK");
            await waitStatusGone(p);
            await p.waitForFunction(() => document.getElementById("editor").contentEditable === "true");
            if (isHtml) {
                await p.evaluate((h) => {
                    const ed = document.getElementById("editor");
                    ed.innerHTML = h;
                    ed.dispatchEvent(new Event("input", { bubbles: true }));
                }, textOrHtml);
            } else {
                await p.click("#editor");
                await p.keyboard.type(textOrHtml);
            }
            await p.click("#tb-save");
            await waitStatusGone(p);
        };

        const openNote = async (p, name) => {
            await p.selectOption("#file-select", name);
            await waitStatusGone(p);
        };

        const switchToReadOnly = async (p) => {
            const isEdit = await p.evaluate(() => document.getElementById("editor")?.contentEditable === "true");
            if (isEdit) {
                await p.click("#btn-edit-toggle");
                await p.waitForFunction(() => document.getElementById("editor")?.contentEditable === "false");
            }
        };

        const unlockOfflineOrOnline = async (p, { goOffline = false } = {}) => {
            if (goOffline) {
                drive.offline = true;
                drive.gisOffline = true;
            } else {
                drive.offline = false;
                drive.gisOffline = false;
            }
            const hasMp = (await p.locator("#mp-input").count()) > 0;
            if (!hasMp) {
                await login(p);
            } else if (!goOffline && (await p.locator("#mp-offline-badge").count()) > 0) {
                await p.click("#mp-google-signin");
                await p.waitForSelector("#login-btn");
                await login(p);
            }
            await unlockInput(p, MASTER_PW);
            await onMain(p);
            await waitStatusGone(p);
        };

        // =====================================================================
        // 0. Setup desktop account & seed initial notes
        // =====================================================================
        console.log("0. Account setup & baseline notes");
        const deskCtx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
        const page = await deskCtx.newPage();
        attachTrackers(page, "desktop");
        await page.goto(BASE);
        await page.waitForSelector("#login-btn");

        await login(page);
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        await page.check("#setup-trust-device");
        const [codesDl] = await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        await codesDl.path();
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);
        await waitStatusGone(page);

        const fp = JSON.parse(C.decryptData(configChildByName("config.json").content, MASTER_PW)).file_password;
        const freshSettings = readDecryptedSettings(fp);
        ok(
            freshSettings &&
                !("offline_cache_scope" in freshSettings) &&
                !("offline_selected_ids" in freshSettings) &&
                !("note_sort_order" in freshSettings),
            "fresh settings.json omits Wave 6 defaults (offline_cache_scope, offline_selected_ids, note_sort_order)"
        );

        await createRichNoteUi(page, "Alpha Note", "Alpha original body text");
        await createRichNoteUi(page, "Beta Note", "Beta original body text");
        await createRichNoteUi(page, "Gamma Note", "Gamma original body text");

        // Create a Sensitive Note for #23 hard security negative test
        await page.click("#tb-new-sensitive");
        await modal(page, "new sensitive note").locator("input").fill("Sensitive Draft Guard");
        await clickModal(page, "new sensitive note", "OK");
        const sensPwdModal = modal(page, "Choose an extra password");
        await sensPwdModal.waitFor();
        await sensPwdModal.locator("input[type=password]").nth(0).fill(SENS_PW);
        await sensPwdModal.locator("input[type=password]").nth(1).fill(SENS_PW);
        await clickModal(page, "Choose an extra password", "Create");
        await waitStatusGone(page);
        await page.click("#editor");
        await page.keyboard.type("Sensitive baseline text");
        await page.click("#tb-save");
        await waitStatusGone(page);

        // Create Login Vault Note (with Previous password BEFORE active Password + TOTP)
        const loginNoteHtml = [
            "<div>Username: alice@example.com</div>",
            "<div>Previous password (2026-01-01): ||OldArchived#11||</div>",
            "<div>Password: ||ActivePass#99||</div>",
            "<div>otpauth://totp/Test:alice?secret=JBSWY3DPEHPK3PXP&amp;issuer=Test</div>",
        ].join("");
        await createRichNoteUi(page, "Login Vault Note", loginNoteHtml, { isHtml: true });
        await switchToReadOnly(page);

        // Enable Offline Outbox so #21 can verify Outbox flush from Settings reconnect
        await openSettingsAndWait(page);
        await page.check("#set-offline-outbox");
        await page.click("#set-save");
        await onMain(page);
        await waitStatusGone(page);

        // =====================================================================
        // 1. #21 Sticky Connect & Sync Bar in Settings (Mobile 360x700 + Desktop)
        // =====================================================================
        console.log("1. #21 Sticky Connect & Sync Bar in Settings (360x700 mobile + Desktop)");
        {
            const mobCtx = await createRoutedContext({
                viewport: { width: 360, height: 700 },
                hasTouch: true,
                isMobile: true,
            });
            const mob = await mobCtx.newPage();
            attachTrackers(mob, "mobile-21");
            await mob.goto(BASE);
            await login(mob);
            await mob.check("#mp-trust-device");
            await unlockInput(mob, MASTER_PW);
            await onMain(mob);
            await waitStatusGone(mob);

            // Log out to Trusted Unlock and go 100% offline
            await mob.click("#btn-logout");
            await mob.waitForSelector("#mp-offline-badge");
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(mob, MASTER_PW);
            await onMain(mob);
            await waitStatusGone(mob);

            // Queue an Offline Outbox edit on Alpha Note to prove Settings Connect & Sync flushes it!
            await openNote(mob, "Alpha Note");
            await mob.click("#btn-edit-toggle");
            await mob.waitForFunction(() => document.getElementById("editor").contentEditable === "true");
            await mob.evaluate(() => {
                const ed = document.getElementById("editor");
                ed.innerHTML = "Alpha queued offline edit via Settings #21";
                ed.dispatchEvent(new Event("input", { bubbles: true }));
            });
            await mob.click("#tb-save");
            await waitStatusGone(mob);
            const idbQueued = await dumpIdbState(mob);
            ok(idbQueued.outboxCount === 1, "#21 setup: queued 1 offline edit in IDB offline_outbox");

            // Open Settings offline and scroll .settings-scroll all the way to bottom
            await openSettingsAndWait(mob, { offline: true });
            const stickyBefore = await mob.evaluate(() => {
                const sc = document.querySelector(".settings-scroll");
                sc.scrollTop = sc.scrollHeight;
                const bar = document.getElementById("set-offline-notice");
                const btn = document.getElementById("btn-set-connect-sync");
                const barRect = bar.getBoundingClientRect();
                const btnRect = btn.getBoundingClientRect();
                const scRect = sc.getBoundingClientRect();
                return {
                    scrollTop: sc.scrollTop,
                    maxScroll: sc.scrollHeight - sc.clientHeight,
                    barPos: getComputedStyle(bar).position,
                    barHidden: bar.hidden,
                    barTop: barRect.top,
                    barBottom: barRect.bottom,
                    btnTop: btnRect.top,
                    btnBottom: btnRect.bottom,
                    btnHeight: btnRect.height,
                    scTop: scRect.top,
                    overflowX: document.documentElement.scrollWidth > window.innerWidth,
                };
            });
            ok(
                stickyBefore.scrollTop > 200 &&
                    stickyBefore.barPos === "sticky" &&
                    stickyBefore.barHidden === false &&
                    stickyBefore.barTop >= 0 &&
                    stickyBefore.btnTop >= 0 &&
                    stickyBefore.btnBottom <= 700 &&
                    stickyBefore.btnHeight > 0 &&
                    !stickyBefore.overflowX,
                `#21 mobile (360x700): #set-offline-notice & #btn-set-connect-sync stay sticky & visible at scrollTop=${Math.round(stickyBefore.scrollTop)} with 0 horizontal overflow`
            );

            // Negative 1a: OAuth cancelled/rejected
            drive.offline = false;
            drive.gisOffline = false;
            await mob.evaluate(() => { window.__gisFailNext = "popup_closed"; });
            await mob.click("#btn-set-connect-sync");
            await clickModal(mob, "Sign-in failed", "OK");
            const afterCancel = await mob.evaluate(() => ({
                hidden: document.getElementById("set-offline-notice").hidden,
                btnDisabled: document.getElementById("btn-set-connect-sync").disabled,
                btnText: document.getElementById("btn-set-connect-sync").textContent.trim(),
                scrollTop: document.querySelector(".settings-scroll").scrollTop,
                saveDisabled: document.getElementById("set-save").disabled,
            }));
            ok(
                !afterCancel.hidden &&
                    !afterCancel.btnDisabled &&
                    afterCancel.btnText === "Connect & Sync Google" &&
                    Math.abs(afterCancel.scrollTop - stickyBefore.scrollTop) <= 4 &&
                    afterCancel.saveDisabled,
                "#21 negative: OAuth cancel re-enables button, keeps offline state & preserves scrollTop"
            );

            // Negative 1b: Wrong Google account email
            drive.userEmail = "wrong-account@gmail.com";
            await mob.click("#btn-set-connect-sync");
            await clickModal(mob, "Account mismatch", "OK");
            drive.userEmail = DEFAULT_EMAIL;
            const afterMismatch = await mob.evaluate(() => ({
                hidden: document.getElementById("set-offline-notice").hidden,
                btnDisabled: document.getElementById("btn-set-connect-sync").disabled,
                scrollTop: document.querySelector(".settings-scroll").scrollTop,
            }));
            ok(
                !afterMismatch.hidden &&
                    !afterMismatch.btnDisabled &&
                    Math.abs(afterMismatch.scrollTop - stickyBefore.scrollTop) <= 4,
                "#21 negative: wrong Google account email shows Account mismatch alert, stays offline & preserves scrollTop"
            );

            // Negative 1c: Network/sync error during reconnect (Drive 500 on outbox flush/sync)
            global.failConfigWrite = true;
            try {
                await mob.click("#btn-set-connect-sync");
                const syncErrModal = modal(mob, "Sync failed");
                await syncErrModal.waitFor({ timeout: 20000 });
                const syncErrText = (await syncErrModal.textContent()) || "";
                await clickModal(mob, "Sync failed", "OK");
                const afterSyncErr = await mob.evaluate(() => ({
                    hidden: document.getElementById("set-offline-notice").hidden,
                    btnDisabled: document.getElementById("btn-set-connect-sync").disabled,
                    scrollTop: document.querySelector(".settings-scroll").scrollTop,
                }));
                const outboxStillQueued = (await dumpIdbState(mob)).outboxCount;
                ok(
                    !syncErrText.includes(MASTER_PW) &&
                        !syncErrText.includes(fp) &&
                        !afterSyncErr.hidden &&
                        !afterSyncErr.btnDisabled &&
                        outboxStillQueued === 1 &&
                        Math.abs(afterSyncErr.scrollTop - stickyBefore.scrollTop) <= 4,
                    "#21 negative: sync error shows zero-secret Sync failed notice, preserves queued Outbox op, stays offline & button recovers cleanly"
                );
            } finally {
                global.failConfigWrite = false;
            }

            // Happy 1d: 1-tap Connect & Sync reconnects cleanly, preserves scroll, re-enables controls, flushes outbox!
            await mob.click("#btn-set-connect-sync");
            await mob.waitForFunction(
                () =>
                    document.getElementById("set-offline-notice").hidden === true &&
                    !document.getElementById("set-save").disabled &&
                    !document.getElementById("set-offline-scope").disabled &&
                    !document.getElementById("btn-totp-enable").disabled,
                null,
                { timeout: 20000 }
            );
            await waitStatusGone(mob);
            const afterReconnect = await mob.evaluate(() => ({
                noticeHidden: document.getElementById("set-offline-notice").hidden,
                scrollTop: document.querySelector(".settings-scroll").scrollTop,
                totpEnabled: !document.getElementById("btn-totp-enable").disabled,
                saveEnabled: !document.getElementById("set-save").disabled,
                scopeEnabled: !document.getElementById("set-offline-scope").disabled,
            }));
            const idbAfterReconnect = await dumpIdbState(mob);
            const alphaRemotePlain = C.decryptData(entryChildByName("Alpha Note").content, fp);
            ok(
                afterReconnect.noticeHidden &&
                    afterReconnect.scrollTop > 150 &&
                    afterReconnect.totpEnabled &&
                    afterReconnect.saveEnabled &&
                    afterReconnect.scopeEnabled &&
                    idbAfterReconnect.outboxCount === 0 &&
                    alphaRemotePlain.includes("Alpha queued offline edit via Settings #21"),
                `#21 happy: 1-tap Settings Connect & Sync hid notice, preserved scrollTop=${Math.round(afterReconnect.scrollTop)}, re-enabled online controls & flushed queued Outbox edit`
            );

            await recordGetAllViolations(mob);
            await mobCtx.close();
        }

        // Also verify sticky Connect & Sync bar on Desktop (1280x800)
        {
            await page.click("#btn-logout");
            await page.waitForSelector("#mp-offline-badge");
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatusGone(page);

            await openSettingsAndWait(page, { offline: true });
            const deskSticky = await page.evaluate(() => {
                const sc = document.querySelector(".settings-scroll");
                sc.scrollTop = sc.scrollHeight;
                const bar = document.getElementById("set-offline-notice");
                const btn = document.getElementById("btn-set-connect-sync");
                const r = btn.getBoundingClientRect();
                return {
                    scrollTop: sc.scrollTop,
                    pos: getComputedStyle(bar).position,
                    visible: !bar.hidden && r.top >= 0 && r.bottom <= 800 && r.height > 0,
                };
            });
            ok(
                deskSticky.scrollTop > 200 && deskSticky.pos === "sticky" && deskSticky.visible,
                `#21 desktop (1280x800): sticky Connect & Sync bar remains visible at bottom scrollTop=${Math.round(deskSticky.scrollTop)}`
            );
            drive.offline = false;
            drive.gisOffline = false;
            await page.click("#btn-set-connect-sync");
            await page.waitForFunction(
                () => document.getElementById("set-offline-notice").hidden && !document.getElementById("set-save").disabled,
                null,
                { timeout: 20000 }
            );
            await waitStatusGone(page);
            await page.click("#set-cancel");
            await onMain(page);
            await waitStatusGone(page);
        }

        // =====================================================================
        // 2. #22 Selective Offline Caching (all / pinned / selected)
        // =====================================================================
        console.log("2. #22 Selective Offline Caching (all / pinned / selected + 0 getAll tripwire)");
        {
            // Pin Alpha Note via Note Info
            await openNote(page, "Alpha Note");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-info-pin");
            await page.click("#btn-info-pin");
            await page.waitForFunction(() => document.getElementById("btn-info-pin").textContent.includes("Unpin"));
            await clickModal(page, "Note Info", "Close");

            const alphaId = entryChildByName("Alpha Note").id;
            const betaId = entryChildByName("Beta Note").id;
            const gammaId = entryChildByName("Gamma Note").id;

            // Switch scope all -> pinned and save -> verify auto-resync evicts unpinned notes with 0 getAll()
            await openSettingsAndWait(page);
            await page.selectOption("#set-offline-scope", "pinned");
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);

            const idbPinned = await dumpIdbState(page);
            const setPinned = readDecryptedSettings(fp);
            const getAllPinned = await page.evaluate(() => window.__vaultEntriesGetAllViolations || 0);
            ok(
                setPinned.offline_cache_scope === "pinned" &&
                    !("offline_selected_ids" in setPinned) &&
                    idbPinned.vaultEntries.length === 1 &&
                    getAllPinned === 0,
                `#22 pinned scope: auto-resync evicted unpinned blobs (cached=${idbPinned.vaultEntries.length}, getAll=${getAllPinned})`
            );

            // Switch offline -> verify pinned Alpha Note opens cleanly, unpinned Beta Note shows scope_excluded (NEVER "MB limit")
            await page.click("#btn-logout");
            await page.waitForSelector("#mp-offline-badge");
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatusGone(page);

            await openNote(page, "Alpha Note");
            const alphaOfflineText = (await page.textContent("#editor")) || "";
            await openNote(page, "Beta Note");
            const betaViewerText = (await page.textContent("#media-viewer")) || "";
            ok(
                alphaOfflineText.includes("Alpha queued offline edit") &&
                    betaViewerText.includes("Online only") &&
                    betaViewerText.includes("Selective Offline Caching") &&
                    !betaViewerText.includes("MB limit") &&
                    !betaViewerText.includes("offline cache limit"),
                "#22 pinned offline: pinned note renders cleanly; unpinned note shows scope_excluded Online only message (never MB limit)"
            );

            // Reconnect online via main offline bar
            drive.offline = false;
            drive.gisOffline = false;
            await page.click("#btn-sync-offline");
            await waitStatusGone(page);
            await page.waitForFunction(
                () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
                null,
                { timeout: 20000 }
            );

            // Pin/Unpin incremental cache update while in "pinned" mode
            await openNote(page, "Beta Note");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-info-pin");
            await page.click("#btn-info-pin");
            await page.waitForFunction(() => document.getElementById("btn-info-pin").textContent.includes("Unpin"));
            await clickModal(page, "Note Info", "Close");
            const idbAfterPinBeta = await dumpIdbState(page);

            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-info-pin");
            await page.click("#btn-info-pin");
            await page.waitForFunction(() => document.getElementById("btn-info-pin").textContent.includes("Pin Note"));
            await clickModal(page, "Note Info", "Close");
            const idbAfterUnpinBeta = await dumpIdbState(page);
            ok(
                idbAfterPinBeta.vaultEntries.length === 2 && idbAfterUnpinBeta.vaultEntries.length === 1,
                `#22 pinned incremental sync: pinning Beta cached it (${idbAfterPinBeta.vaultEntries.length}), unpinning evicted it (${idbAfterUnpinBeta.vaultEntries.length})`
            );

            // Negative/Edge: Save "selected" scope with 0 selected notes
            await openSettingsAndWait(page);
            await page.selectOption("#set-offline-scope", "selected");
            await page.waitForSelector("#set-offline-selected-box:not([hidden])");
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);

            const setSelectedZero = readDecryptedSettings(fp);
            const idbSelectedZero = await dumpIdbState(page);
            ok(
                setSelectedZero.offline_cache_scope === "selected" &&
                    !("offline_selected_ids" in setSelectedZero) &&
                    idbSelectedZero.vaultEntries.length === 0,
                "#22 negative edge: saving 'selected' with 0 notes omits offline_selected_ids and caches 0 blobs cleanly"
            );

            await page.click("#btn-logout");
            await page.waitForSelector("#mp-offline-badge");
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatusGone(page);
            await openNote(page, "Alpha Note");
            const zeroSelMsg = (await page.textContent("#media-viewer")) || "";
            ok(
                zeroSelMsg.includes("Online only") && !zeroSelMsg.includes("MB limit"),
                "#22 negative edge offline: 0-selected vault shows scope_excluded cleanly with zero crash"
            );

            drive.offline = false;
            drive.gisOffline = false;
            await page.click("#btn-sync-offline");
            await waitStatusGone(page);
            await page.waitForFunction(
                () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
                null,
                { timeout: 20000 }
            );

            // Happy: Switch to "selected", filter for "Gamma", check 1 note -> save -> verify only Gamma cached
            await openSettingsAndWait(page);
            await page.waitForSelector("#set-offline-selected-box:not([hidden])");
            await page.fill("#set-offline-selected-filter", "Gamma");
            await page.waitForFunction(
                () => document.querySelectorAll("#set-offline-selected-list .offline-selected-cb").length === 1
            );
            await page.check(`#set-offline-selected-list input[data-note-id="${gammaId}"]`);
            const selCountText = (await page.textContent("#set-offline-selected-count")).trim();
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);

            const setSelectedOne = readDecryptedSettings(fp);
            const idbSelectedOne = await dumpIdbState(page);
            ok(
                selCountText === "1 selected" &&
                    Array.isArray(setSelectedOne.offline_selected_ids) &&
                    setSelectedOne.offline_selected_ids.length === 1 &&
                    setSelectedOne.offline_selected_ids[0] === gammaId &&
                    idbSelectedOne.vaultEntries.length === 1,
                "#22 selected scope: filter & checkbox picked 1 note (Gamma Note) and synced exactly 1 blob"
            );

            // Verify offline: Gamma opens cleanly, Alpha shows scope_excluded
            await page.click("#btn-logout");
            await page.waitForSelector("#mp-offline-badge");
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatusGone(page);
            await openNote(page, "Gamma Note");
            const gammaOff = (await page.textContent("#editor")) || "";
            await openNote(page, "Alpha Note");
            const alphaOffExcl = (await page.textContent("#media-viewer")) || "";
            ok(
                gammaOff.includes("Gamma original body text") && alphaOffExcl.includes("Online only"),
                "#22 selected offline: Gamma Note cached & readable; unselected Alpha Note shows Online only"
            );

            // Reconnect online & test deleting a selected note prunes its ID from offline_selected_ids
            drive.offline = false;
            drive.gisOffline = false;
            await page.click("#btn-sync-offline");
            await waitStatusGone(page);
            await page.waitForFunction(
                () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
                null,
                { timeout: 20000 }
            );

            await createRichNoteUi(page, "Selective Delete Me", "Delete pruning test");
            const selDelId = entryChildByName("Selective Delete Me").id;
            await openSettingsAndWait(page);
            await page.fill("#set-offline-selected-filter", "Selective Delete");
            await page.check(`#set-offline-selected-list input[data-note-id="${selDelId}"]`);
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);
            ok(
                (readDecryptedSettings(fp).offline_selected_ids || []).includes(selDelId),
                "#22 delete-prune setup: Selective Delete Me recorded in offline_selected_ids"
            );

            await openNote(page, "Selective Delete Me");
            await page.click("#btn-edit-toggle");
            await page.click("#tb-delete");
            await clickModal(page, "Move", "OK");
            await waitStatusGone(page);
            const afterDelSelected = readDecryptedSettings(fp).offline_selected_ids || [];
            ok(
                !afterDelSelected.includes(selDelId) && afterDelSelected.includes(gammaId),
                "#22 delete-prune: deleting a note pruned its ID from offline_selected_ids while keeping Gamma Note"
            );

            // Restore scope to "all" & unpin Alpha Note for clean state
            await openSettingsAndWait(page);
            await page.selectOption("#set-offline-scope", "all");
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);
            const setBackAll = readDecryptedSettings(fp);
            const getAllAfter22 = await page.evaluate(() => window.__vaultEntriesGetAllViolations || 0);
            ok(
                !("offline_cache_scope" in setBackAll) &&
                    !("offline_selected_ids" in setBackAll) &&
                    getAllAfter22 === 0,
                `#22 restore all: default scope omitted from settings.json & 0 vault_entries.getAll() calls`
            );
            // Unpin Alpha Note
            await openNote(page, "Alpha Note");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-info-pin");
            await page.click("#btn-info-pin");
            await page.waitForFunction(() => document.getElementById("btn-info-pin").textContent.includes("Pin Note"));
            await clickModal(page, "Note Info", "Close");
            void alphaId;
            void betaId;
        }

        // =====================================================================
        // 3. #23 Encrypted Unsaved Draft Recovery (IDB v5 edit_drafts)
        // =====================================================================
        console.log("3. #23 Encrypted Unsaved Draft Recovery (IDB v5 edit_drafts)");
        {
            const betaId = entryChildByName("Beta Note").id;
            const DRAFT_SECRET = "UNIQUE_CRASH_DRAFT_7741";

            // 3a. Happy crash/reload recovery + zero-plaintext raw IDB audit
            await openNote(page, "Beta Note");
            await page.click("#btn-edit-toggle");
            await page.waitForFunction(() => document.getElementById("editor").contentEditable === "true");
            await page.click("#editor");
            await page.keyboard.type(" " + DRAFT_SECRET);

            // Trigger immediate draft flush via visibilitychange hidden
            await setVisibility(page, "hidden");
            await page.waitForFunction(
                () =>
                    new Promise((res) => {
                        const r = indexedDB.open("enotesmgr-vault");
                        r.onsuccess = () => {
                            const db = r.result;
                            const tx = db.transaction("edit_drafts", "readonly");
                            const c = tx.objectStore("edit_drafts").count();
                            c.onsuccess = () => { db.close(); res(c.result >= 1); };
                            c.onerror = () => { db.close(); res(false); };
                        };
                        r.onerror = () => res(false);
                    }),
                null,
                { timeout: 10000 }
            );
            await restoreVisibility(page);

            const idbDraftRaw = await dumpIdbState(page);
            const rawDraftJson = JSON.stringify(idbDraftRaw.editDrafts);
            ok(
                idbDraftRaw.version === 5 &&
                    idbDraftRaw.editDrafts.length === 1 &&
                    idbDraftRaw.editDrafts[0].value?.cipher?.wrapped === true &&
                    !rawDraftJson.includes(DRAFT_SECRET) &&
                    !rawDraftJson.includes("Beta original") &&
                    !rawDraftJson.includes("Beta Note") &&
                    !rawDraftJson.includes(MASTER_PW) &&
                    !rawDraftJson.includes(fp),
                "#23 zero-plaintext IDB audit: edit_drafts holds 1 AES-GCM wrapped record with ZERO draft text, note title, or secrets"
            );

            // Simulate sudden crash/reload (accepting beforeunload dialog)
            const onDialog = (d) => d.accept().catch(() => {});
            page.on("dialog", onDialog);
            await page.reload();
            page.off("dialog", onDialog);
            await page.waitForSelector("#mp-input, #login-btn");
            await unlockOfflineOrOnline(page, { goOffline: false });

            await openNote(page, "Beta Note");
            await page.waitForSelector("#draft-recovery-banner:not([hidden])", { timeout: 10000 });
            const bannerTxt = (await page.textContent("#draft-recovery-text")).trim();
            ok(
                bannerTxt.includes("Recovered unsaved draft"),
                `#23 crash/reload: #draft-recovery-banner appeared (${bannerTxt})`
            );

            await page.click("#btn-draft-restore");
            await page.waitForFunction(
                () =>
                    document.getElementById("draft-recovery-banner").hidden === true &&
                    document.getElementById("editor").contentEditable === "true"
            );
            const restoredText = (await page.textContent("#editor")) || "";
            const saveEnabledAfterRestore = !(await page.isDisabled("#tb-save"));
            ok(
                restoredText.includes(DRAFT_SECRET) && saveEnabledAfterRestore,
                "#23 restore: entered Edit mode with exact draft text and dirty Save state enabled"
            );

            // Mandatory wipe on Save
            await page.click("#tb-save");
            await waitStatusGone(page);
            const idbAfterSave = await dumpIdbState(page);
            await openNote(page, "Alpha Note");
            await openNote(page, "Beta Note");
            const bannerAfterSaveHidden = await page.evaluate(
                () => document.getElementById("draft-recovery-banner").hidden
            );
            ok(
                idbAfterSave.editDrafts.length === 0 && bannerAfterSaveHidden,
                "#23 wipe on Save: edit_drafts cleared (0 records) and reopening shows no recovery banner"
            );

            // 3b. Happy Background Auto-Lock survival (background_lock_seconds = 0)
            await openSettingsAndWait(page);
            await page.selectOption("#set-bg-lock", "0");
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);

            const AUTOLOCK_SECRET = "AUTOLOCK_DRAFT_8852";
            await openNote(page, "Beta Note");
            await page.click("#btn-edit-toggle");
            await page.click("#editor");
            await page.keyboard.type(" " + AUTOLOCK_SECRET);

            // Backgrounding with bg_lock=0 flushes draft BEFORE wiping RAM keys & locking!
            await setVisibility(page, "hidden");
            await page.waitForSelector("#mp-input, #login-btn", { timeout: 15000 });
            await setVisibility(page, "visible");
            await restoreVisibility(page);

            const idbAfterAutoLock = await dumpIdbState(page);
            ok(
                idbAfterAutoLock.editDrafts.length === 1 &&
                    !JSON.stringify(idbAfterAutoLock.editDrafts).includes(AUTOLOCK_SECRET),
                "#23 auto-lock: background auto-lock flushed encrypted draft before wiping RAM keys"
            );

            await unlockOfflineOrOnline(page, { goOffline: false });
            await openNote(page, "Beta Note");
            await page.waitForSelector("#draft-recovery-banner:not([hidden])", { timeout: 10000 });
            await page.click("#btn-draft-restore");
            const autoLockRestored = (await page.textContent("#editor")) || "";
            ok(
                autoLockRestored.includes(AUTOLOCK_SECRET),
                "#23 auto-lock restore: exact unsaved edits recovered cleanly after auto-lock"
            );

            // Mandatory wipe on Discard (exit edit mode -> Discard)
            await page.click("#btn-edit-toggle");
            await clickModal(page, "Unsaved changes", "Discard");
            await page.waitForFunction(() => document.getElementById("editor").contentEditable === "false");
            await page.waitForTimeout(150);
            const idbAfterDiscard = await dumpIdbState(page);
            ok(
                idbAfterDiscard.editDrafts.length === 0,
                "#23 wipe on Discard: edit_drafts immediately cleared to 0 records"
            );

            // Restore bg-lock back to normal ("")
            await openSettingsAndWait(page);
            await page.selectOption("#set-bg-lock", "");
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);

            // 3c. Hard Security Negative Path: Sensitive Note NEVER writes to edit_drafts
            await page.selectOption("#file-select", "Sensitive Draft Guard");
            const unlockSensModal = modal(page, "is a sensitive note");
            await unlockSensModal.waitFor();
            await unlockSensModal.locator("input[type=password]").fill(SENS_PW);
            await clickModal(page, "is a sensitive note", "Unlock");
            await waitStatusGone(page);

            await page.click("#btn-edit-toggle");
            await page.waitForFunction(() => document.getElementById("editor").contentEditable === "true");
            await page.click("#editor");
            await page.keyboard.type(" NEVER_DRAFT_SENSITIVE_9911");
            await setVisibility(page, "hidden");
            await page.evaluate(() => window.dispatchEvent(new Event("pagehide")));
            await page.waitForTimeout(1700); // wait past debounce too
            await restoreVisibility(page);

            const idbSensDrafts = await dumpIdbState(page);
            ok(
                idbSensDrafts.editDrafts.length === 0,
                "#23 hard security negative: Sensitive Note wrote 0 records to edit_drafts across visibilitychange, pagehide & debounce"
            );
            // Discard sensitive edits cleanly
            await page.click("#btn-edit-toggle");
            await clickModal(page, "Unsaved changes", "Discard");
            await page.waitForFunction(() => document.getElementById("editor").contentEditable === "false");

            // 3d. Mandatory wipe on Banner Discard, Explicit Lock (#btn-lock), Logout (Q), and Delete/Trash
            // Helper to stage a flushed draft on Beta Note
            const stageBetaDraft = async (marker) => {
                await openNote(page, "Beta Note");
                await page.click("#btn-edit-toggle");
                await page.click("#editor");
                await page.keyboard.type(" " + marker);
                await setVisibility(page, "hidden");
                await page.waitForFunction(
                    () =>
                        new Promise((res) => {
                            const r = indexedDB.open("enotesmgr-vault");
                            r.onsuccess = () => {
                                const db = r.result;
                                const c = db.transaction("edit_drafts", "readonly").objectStore("edit_drafts").count();
                                c.onsuccess = () => { db.close(); res(c.result >= 1); };
                                c.onerror = () => { db.close(); res(false); };
                            };
                            r.onerror = () => res(false);
                        }),
                    null,
                    { timeout: 10000 }
                );
                await restoreVisibility(page);
            };

            // Banner Discard (#btn-draft-discard)
            await stageBetaDraft("BANNER_DISCARD_0");
            page.on("dialog", onDialog);
            await page.reload();
            page.off("dialog", onDialog);
            await page.waitForSelector("#mp-input, #login-btn");
            await unlockOfflineOrOnline(page, { goOffline: false });
            await openNote(page, "Beta Note");
            await page.waitForSelector("#draft-recovery-banner:not([hidden])", { timeout: 10000 });
            await page.click("#btn-draft-discard");
            await page.waitForFunction(() => document.getElementById("draft-recovery-banner").hidden === true);
            await waitStatusGone(page);
            const idbAfterBannerDiscard = await dumpIdbState(page);
            ok(
                idbAfterBannerDiscard.editDrafts.length === 0,
                "#23 wipe on banner Discard (#btn-draft-discard): 0 drafts in IDB & banner hidden"
            );

            // Explicit Lock (#btn-lock)
            await stageBetaDraft("LOCK_WIPE_1");
            await page.click("#btn-lock");
            await clickModal(page, "Unsaved changes", "Discard");
            await page.waitForSelector("#mp-input, #login-btn");
            const idbAfterLock = await dumpIdbState(page);
            await unlockOfflineOrOnline(page, { goOffline: false });
            await openNote(page, "Beta Note");
            const bannerAfterLock = await page.evaluate(() => document.getElementById("draft-recovery-banner").hidden);
            ok(
                idbAfterLock.editDrafts.length === 0 && bannerAfterLock,
                "#23 wipe on explicit Lock (#btn-lock): 0 drafts in IDB & no recovery banner"
            );

            // Explicit Logout via Q shortcut (even with an un-opened draft sitting in IDB from a prior crash!)
            await stageBetaDraft("LOGOUT_Q_WIPE_2");
            page.on("dialog", onDialog);
            await page.reload();
            page.off("dialog", onDialog);
            await page.waitForSelector("#mp-input, #login-btn");
            await unlockOfflineOrOnline(page, { goOffline: false });
            // Draft sits in IDB; do NOT open Beta Note; press Q to log out
            await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
            await page.keyboard.press("q");
            await page.waitForSelector("#mp-input, #login-btn");
            const idbAfterLogoutQ = await dumpIdbState(page);
            await unlockOfflineOrOnline(page, { goOffline: false });
            await openNote(page, "Beta Note");
            const bannerAfterLogoutQ = await page.evaluate(() => document.getElementById("draft-recovery-banner").hidden);
            ok(
                idbAfterLogoutQ.editDrafts.length === 0 && bannerAfterLogoutQ,
                "#23 wipe on explicit Logout (Q): purged un-opened edit_drafts & reopening shows no banner"
            );

            // Delete / Move to Trash wipes draft
            await createRichNoteUi(page, "Draft Delete Note", "Will be trashed");
            await switchToReadOnly(page);
            await page.click("#btn-edit-toggle");
            await page.click("#editor");
            await page.keyboard.type(" TRASH_DRAFT_WIPE");
            await setVisibility(page, "hidden");
            await page.waitForFunction(
                () =>
                    new Promise((res) => {
                        const r = indexedDB.open("enotesmgr-vault");
                        r.onsuccess = () => {
                            const db = r.result;
                            const c = db.transaction("edit_drafts", "readonly").objectStore("edit_drafts").count();
                            c.onsuccess = () => { db.close(); res(c.result >= 1); };
                            c.onerror = () => { db.close(); res(false); };
                        };
                        r.onerror = () => res(false);
                    }),
                null,
                { timeout: 10000 }
            );
            await restoreVisibility(page);
            await page.click("#tb-delete");
            await clickModal(page, "Move", "OK");
            await waitStatusGone(page);
            const idbAfterDelete = await dumpIdbState(page);
            ok(
                idbAfterDelete.editDrafts.length === 0,
                "#23 wipe on Delete/Move to Trash: edit_drafts immediately cleared to 0 records"
            );

            // 3e. Fault-Injection: corrupted ciphertext record in IDB edit_drafts -> auto-deleted, zero crash
            const activeAcctKey = (await dumpIdbState(page)).deviceMeta[0]?.key || "primary";
            await page.evaluate(
                ({ acctKey, noteId }) =>
                    new Promise((resolve, reject) => {
                        const r = indexedDB.open("enotesmgr-vault");
                        r.onerror = () => reject(r.error);
                        r.onsuccess = () => {
                            const db = r.result;
                            const tx = db.transaction("edit_drafts", "readwrite");
                            tx.objectStore("edit_drafts").put({
                                draftKey: `${acctKey}:${noteId}`,
                                accountKey: acctKey,
                                noteId,
                                updatedAt: Date.now(),
                                cipher: { wrapped: true, v: 1, iv: "AAAAAAAAAAAAAAAA", ct: "CORRUPTED_CIPHER_BLOB!!" },
                            });
                            tx.oncomplete = () => { db.close(); resolve(); };
                            tx.onerror = () => { db.close(); reject(tx.error); };
                        };
                    }),
                { acctKey: activeAcctKey, noteId: betaId }
            );
            await openNote(page, "Alpha Note");
            await openNote(page, "Beta Note");
            // checkAndShowDraftRecovery runs asynchronously right after withStatus("Loading...") completes.
            await page.waitForFunction(
                () =>
                    new Promise((res) => {
                        const r = indexedDB.open("enotesmgr-vault");
                        r.onsuccess = () => {
                            const db = r.result;
                            const c = db.transaction("edit_drafts", "readonly").objectStore("edit_drafts").count();
                            c.onsuccess = () => { db.close(); res(c.result === 0); };
                            c.onerror = () => { db.close(); res(false); };
                        };
                        r.onerror = () => res(false);
                    }),
                null,
                { timeout: 10000 }
            ).catch(() => {});
            const idbAfterCorrupt = await dumpIdbState(page);
            const betaAfterCorrupt = (await page.textContent("#editor")) || "";
            const bannerAfterCorruptHidden = await page.evaluate(
                () => document.getElementById("draft-recovery-banner").hidden
            );
            ok(
                idbAfterCorrupt.editDrafts.length === 0 &&
                    bannerAfterCorruptHidden &&
                    betaAfterCorrupt.includes(DRAFT_SECRET),
                `#23 fault-injection: corrupted ciphertext record in edit_drafts auto-deleted with 0 crash and clean saved note render (drafts=${idbAfterCorrupt.editDrafts.length}, bannerHidden=${bannerAfterCorruptHidden})`
            );
        }

        // =====================================================================
        // 4. #24 2-Step Mobile Login Relay (360x700 mobile viewport)
        // =====================================================================
        console.log("4. #24 2-Step Mobile Login Relay (360x700 mobile viewport)");
        {
            const mobCtx = await createRoutedContext({
                viewport: { width: 360, height: 700 },
                hasTouch: true,
                isMobile: true,
            });
            const mob = await mobCtx.newPage();
            attachTrackers(mob, "mobile-24");
            await mob.goto(BASE);
            await login(mob);
            await unlockInput(mob, MASTER_PW);
            await onMain(mob);
            await waitStatusGone(mob);

            await openNote(mob, "Login Vault Note");
            await mob.click("#btn-copy-lines");
            await mob.waitForSelector("#quick-copy-view:not([hidden])");

            const relayInitiallyHidden = await mob.evaluate(() => document.getElementById("qc-login-relay").hidden);
            ok(relayInitiallyHidden, "#24: #qc-login-relay starts hidden before copying Username");

            // Copy Username (row 0) -> relay appears with "Next: Copy Password"
            await clearClip(mob);
            await mob.locator('#quick-copy-view .quick-copy-row[data-row-index="0"] .quick-copy-btn').click();
            await mob.waitForSelector("#qc-login-relay:not([hidden])");
            const clipUser = (await getClip(mob)).value;
            const nextText1 = (await mob.textContent("#btn-qc-relay-next")).trim();
            ok(
                clipUser === "alice@example.com" && nextText1 === "Next: Copy Password",
                `#24 step 1: copied Username & #qc-login-relay showed "${nextText1}"`
            );

            // Click #btn-qc-relay-next -> copies ActivePass#99 (NOT OldArchived#11!) & advances to 2FA
            await mob.click("#btn-qc-relay-next");
            const clipPass = (await getClip(mob)).value;
            const nextText2 = (await mob.textContent("#btn-qc-relay-next")).trim();
            ok(
                clipPass === "ActivePass#99" &&
                    clipPass !== "OldArchived#11" &&
                    nextText2 === "Next: Copy 2FA Code",
                `#24 step 2: copied active Password (skipped Previous password) & advanced to "${nextText2}"`
            );

            // Click #btn-qc-relay-next again -> copies valid 6-digit TOTP & hides #qc-login-relay
            await mob.click("#btn-qc-relay-next");
            await mob.waitForFunction(() => document.getElementById("qc-login-relay").hidden === true);
            const clipTotp = (await getClip(mob)).value;
            const validTotp = await TOTP.verifyTotp("JBSWY3DPEHPK3PXP", clipTotp);
            ok(
                /^\d{6}$/.test(clipTotp) && validTotp,
                `#24 step 3: copied live 6-digit TOTP (${clipTotp}) verified by RFC 6238 & hid #qc-login-relay`
            );

            // Negative: Dismiss button hides relay cleanly
            await mob.locator('#quick-copy-view .quick-copy-row[data-row-index="0"] .quick-copy-btn').click();
            await mob.waitForSelector("#qc-login-relay:not([hidden])");
            await mob.click("#btn-qc-relay-dismiss");
            const dismissedHidden = await mob.evaluate(() => document.getElementById("qc-login-relay").hidden);
            ok(dismissedHidden, "#24 negative: #btn-qc-relay-dismiss hides relay cleanly");

            // Shoulder-Surfing Mode: silent copy succeeds & ZERO plaintext in #qc-login-relay or toast
            await mob.click("#btn-copy-lines"); // close Quick-Copy
            await mob.click("#btn-more");
            await mob.waitForSelector(".drawer");
            await mob.locator(".drawer-list li", { hasText: "Shoulder-Surfing Mode" }).click();
            await mob.waitForSelector("#shoulder-surfing-pill:not([hidden])");

            await mob.click("#btn-copy-lines");
            await mob.waitForSelector("#quick-copy-view:not([hidden])");
            await clearClip(mob);
            await mob.locator('#quick-copy-view .quick-copy-row[data-row-index="0"] .quick-copy-btn').click();
            await mob.waitForSelector("#qc-login-relay:not([hidden])");
            await mob.click("#btn-qc-relay-next"); // copy password silently
            const ssPassClip = (await getClip(mob)).value;
            const ssDomAfterPass = await mob.evaluate(() => ({
                relay: document.getElementById("qc-login-relay")?.textContent || "",
                toast: document.querySelector(".clipboard-toast, #clipboard-toast, .status-overlay")?.textContent || "",
                body: document.getElementById("quick-copy-view")?.textContent || "",
            }));
            await mob.click("#btn-qc-relay-next"); // copy 2FA silently
            const ssTotpClip = (await getClip(mob)).value;
            const ssDomAfterTotp = await mob.evaluate(() => ({
                relay: document.getElementById("qc-login-relay")?.textContent || "",
                toast: document.querySelector(".clipboard-toast, #clipboard-toast, .status-overlay")?.textContent || "",
                body: document.getElementById("quick-copy-view")?.textContent || "",
            }));
            ok(
                ssPassClip === "ActivePass#99" &&
                    !ssDomAfterPass.relay.includes("ActivePass#99") &&
                    !ssDomAfterPass.toast.includes("ActivePass#99") &&
                    !ssDomAfterPass.body.includes("ActivePass#99") &&
                    /^\d{6}$/.test(ssTotpClip) &&
                    !ssDomAfterTotp.relay.includes(ssTotpClip) &&
                    !ssDomAfterTotp.toast.includes(ssTotpClip) &&
                    !ssDomAfterTotp.body.includes(ssTotpClip),
                "#24 Shoulder-Surfing Mode: silent Login Relay copied Password & 2FA with ZERO plaintext in relay bar, rows, or toast"
            );
            await mob.click("#shoulder-surfing-pill");
            await mob.click("#btn-copy-lines"); // close Quick-Copy

            // Negative: note without login fields never shows #qc-login-relay
            await openNote(mob, "Alpha Note");
            await mob.click("#btn-copy-lines");
            await mob.waitForSelector("#quick-copy-view:not([hidden])");
            await mob.locator('#quick-copy-view .quick-copy-row[data-row-index="0"] .quick-copy-btn').click();
            const nonLoginHidden = await mob.evaluate(() => document.getElementById("qc-login-relay").hidden);
            ok(nonLoginHidden, "#24 negative: note without login fields never displays #qc-login-relay");

            await recordGetAllViolations(mob);
            await mobCtx.close();
        }

        // =====================================================================
        // 5. #25 In-Note Jump-to-Section TOC (📑)
        // =====================================================================
        console.log("5. #25 In-Note Jump-to-Section TOC");
        {
            // Negative 5a: 0 headings and 1 heading -> #btn-note-toc stays hidden
            await createRichNoteUi(page, "TOC Zero", "Just plain paragraph text with zero headings.");
            await switchToReadOnly(page);
            const tocHidden0 = await page.evaluate(() => document.getElementById("btn-note-toc").hidden);

            await createRichNoteUi(page, "TOC Single", "<h1>Only One Heading</h1><p>Short body.</p>", { isHtml: true });
            await switchToReadOnly(page);
            const tocHidden1 = await page.evaluate(() => document.getElementById("btn-note-toc").hidden);
            ok(tocHidden0 && tocHidden1, "#25 negative: #btn-note-toc stays hidden for 0 headings and 1 heading");

            // Negative 5b: .secret-mask and ||secret|| never appear in TOC
            const secretTocHtml = [
                "<h1>Public Section One</h1>",
                '<div class="secret-mask"># HiddenSecretHeading</div>',
                "<div><b>Password: ||mysecret123||</b></div>",
                "<div>## Public Section Two</div>",
            ].join("");
            await createRichNoteUi(page, "TOC Secrets", secretTocHtml, { isHtml: true });
            await switchToReadOnly(page);
            await page.click("#btn-note-toc");
            await page.waitForFunction(() => {
                const p = document.getElementById("note-toc-popover");
                return p && (p.matches(":popover-open") || p.classList.contains("is-open"));
            });
            const secretTocItems = await page.$$eval("#note-toc-popover .note-toc-item", (els) =>
                els.map((el) => el.textContent.trim())
            );
            await page.keyboard.press("Escape");
            ok(
                secretTocItems.length === 2 &&
                    secretTocItems[0] === "Public Section One" &&
                    secretTocItems[1] === "Public Section Two" &&
                    !secretTocItems.join(" ").includes("HiddenSecretHeading") &&
                    !secretTocItems.join(" ").includes("mysecret123"),
                `#25 negative: .secret-mask and ||secret|| excluded from TOC (${JSON.stringify(secretTocItems)})`
            );

            // Happy 5c: h1, h2, standalone bold, ## Markdown, XSS attempt -> safe textContent, scroll jump, 0 injected attrs
            await page.evaluate(() => {
                window.__tocXssFired = false;
                window.__origAlert = window.alert;
                window.alert = () => { window.__tocXssFired = true; };
            });
            const filler = Array.from({ length: 24 }, (_, i) => `<p>Spacer paragraph line ${i + 1}</p>`).join("");
            const richTocHtml = [
                "<h1>Main Overview</h1>",
                "<h2>Safe &lt;img src=x onerror=alert(1)&gt; Heading</h2>",
                "<div><b>Standalone Bold Heading</b></div>",
                "<div>## Markdown Heading</div>",
                filler,
                "<h2>Bottom Target Section</h2>",
                "<p>Final line at bottom.</p>",
            ].join("");
            await createRichNoteUi(page, "TOC Rich", richTocHtml, { isHtml: true });
            await switchToReadOnly(page);

            const tocVisible = await page.evaluate(() => !document.getElementById("btn-note-toc").hidden);
            await page.click("#btn-note-toc");
            await page.waitForFunction(() => {
                const p = document.getElementById("note-toc-popover");
                return p && (p.matches(":popover-open") || p.classList.contains("is-open"));
            });
            const tocDetails = await page.evaluate(() => {
                const pop = document.getElementById("note-toc-popover");
                return {
                    labels: [...pop.querySelectorAll(".note-toc-item")].map((el) => el.textContent.trim()),
                    imgCount: pop.querySelectorAll("img, script").length,
                    xssFired: Boolean(window.__tocXssFired),
                };
            });
            ok(
                tocVisible &&
                    tocDetails.labels.length === 5 &&
                    tocDetails.labels[0] === "Main Overview" &&
                    tocDetails.labels[1].includes("<img src=x onerror=alert(1)>") &&
                    tocDetails.labels[2] === "Standalone Bold Heading" &&
                    tocDetails.labels[3] === "Markdown Heading" &&
                    tocDetails.labels[4] === "Bottom Target Section" &&
                    tocDetails.imgCount === 0 &&
                    !tocDetails.xssFired,
                `#25 happy: TOC rendered all 5 headings safely via textContent with 0 XSS (${tocDetails.labels.length} items)`
            );

            // Reset editor scroll to top, click Bottom Target Section -> popover closes & scrolls into view
            await page.evaluate(() => { document.getElementById("editor").scrollTop = 0; });
            await page.locator("#note-toc-popover .note-toc-item", { hasText: "Bottom Target Section" }).click();
            await page.waitForFunction(() => {
                const p = document.getElementById("note-toc-popover");
                return p && !p.matches(":popover-open") && !p.classList.contains("is-open");
            });
            await page.waitForTimeout(350); // allow smooth scroll to settle
            const scrollAfterJump = await page.evaluate(() => {
                const ed = document.getElementById("editor");
                const target = [...ed.querySelectorAll("h2")].find((h) => h.textContent.includes("Bottom Target Section"));
                const edRect = ed.getBoundingClientRect();
                const tRect = target.getBoundingClientRect();
                return {
                    scrollTop: ed.scrollTop,
                    inView: tRect.top >= edRect.top - 40 && tRect.bottom <= Math.max(edRect.bottom, window.innerHeight) + 80,
                };
            });

            // Enter Edit, append a small word & save -> assert ZERO injected TOC attributes in saved HTML
            await page.click("#btn-edit-toggle");
            await page.click("#editor");
            await page.keyboard.type(" ok");
            await page.click("#tb-save");
            await waitStatusGone(page);
            const savedTocHtml = C.decryptData(entryChildByName("TOC Rich").content, fp);
            const xssAfterJump = await page.evaluate(() => {
                const fired = Boolean(window.__tocXssFired);
                if (window.__origAlert) window.alert = window.__origAlert;
                return fired;
            });
            ok(
                (scrollAfterJump.scrollTop > 0 || scrollAfterJump.inView) &&
                    !savedTocHtml.includes("data-toc-focus") &&
                    !savedTocHtml.includes("tabindex=") &&
                    !xssAfterJump,
                `#25 jump & clean HTML: scrolled target into view (scrollTop=${Math.round(scrollAfterJump.scrollTop)}), closed popover, and saved HTML has 0 injected TOC attributes`
            );
            await switchToReadOnly(page);
        }

        // =====================================================================
        // 6. #26 Duplicate Note & Split Selection
        // =====================================================================
        console.log("6. #26 Duplicate Note & Split Selection");
        {
            // 6a. Duplicate Note + collision handling ((copy), (copy 2))
            await openNote(page, "Gamma Note");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-duplicate-note");
            await page.click("#btn-duplicate-note");
            await page.waitForFunction(() => document.getElementById("file-select").value === "Gamma Note (copy)");
            await waitStatusGone(page);
            const copy1Html = C.decryptData(entryChildByName("Gamma Note (copy)").content, fp);

            // Duplicate again from "Gamma Note (copy)" -> should strip "(copy)" and produce "Gamma Note (copy 2)"
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-duplicate-note");
            await page.click("#btn-duplicate-note");
            await page.waitForFunction(() => document.getElementById("file-select").value === "Gamma Note (copy 2)");
            await waitStatusGone(page);
            const copy2Exists = Boolean(entryChildByName("Gamma Note (copy 2)"));
            ok(
                copy1Html.includes("Gamma original body text") && copy2Exists,
                '#26 Duplicate Note: created & opened "Gamma Note (copy)" with matching content and "Gamma Note (copy 2)" on collision'
            );

            // Offline read-only guard for Duplicate Note
            await openSettingsAndWait(page);
            await page.uncheck("#set-offline-outbox");
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);
            // Sync fresh offline cache then go offline
            await openSettingsAndWait(page);
            await page.click("#btn-trust-sync");
            await waitStatusGone(page);
            await page.click("#set-cancel");
            await onMain(page);
            await waitStatusGone(page);

            await page.click("#btn-logout");
            await page.waitForSelector("#mp-offline-badge");
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatusGone(page);

            const countBeforeOfflineDup = await page.$$eval("#file-select option", (os) => os.length);
            await openNote(page, "Gamma Note");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-duplicate-note");
            const dupAriaDisabled = await page.getAttribute("#btn-duplicate-note", "aria-disabled");
            await page.click("#btn-duplicate-note", { force: true });
            await clickModal(page, "Offline mode", "OK");
            await clickModal(page, "Note Info", "Close");
            const countAfterOfflineDup = await page.$$eval("#file-select option", (os) => os.length);
            ok(
                dupAriaDisabled === "true" && countBeforeOfflineDup === countAfterOfflineDup,
                "#26 negative: Duplicate Note marked aria-disabled and refused gracefully in offline read-only mode with 0 mutations"
            );

            // Reconnect online
            drive.offline = false;
            drive.gisOffline = false;
            await page.click("#btn-sync-offline");
            await waitStatusGone(page);
            await page.waitForFunction(
                () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
                null,
                { timeout: 20000 }
            );

            // 6b. Split Selection (negative collapsed, negative sensitive mismatch, happy formatted split)
            const splitSrcHtml =
                "<p>Top Kept Line</p><p id=\"split-target\"><b>Bold Split Piece</b> and <i>Italic Piece</i></p><p>Bottom Kept Line</p>";
            await createRichNoteUi(page, "Split Source", splitSrcHtml, { isHtml: true });

            // Negative: collapsed selection -> alert, no #split-note-modal
            await page.evaluate(() => {
                const ed = document.getElementById("editor");
                const r = document.createRange();
                r.setStart(ed.firstChild, 0);
                r.collapse(true);
                const sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(r);
            });
            await page.click("#btn-split-selection");
            await modal(page, "No selection").waitFor();
            const splitModalCountOnCollapsed = await page.locator("#split-note-modal").count();
            await clickModal(page, "No selection", "OK");
            ok(
                splitModalCountOnCollapsed === 0,
                "#26 negative: collapsed selection shows No selection alert and does not open #split-note-modal"
            );

            // Select the middle formatted paragraph
            await page.evaluate(() => {
                const ed = document.getElementById("editor");
                const target = ed.querySelector("p:nth-of-type(2)");
                const r = document.createRange();
                r.selectNodeContents(target);
                const sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(r);
            });
            await page.click("#btn-split-selection");
            await page.waitForSelector("#split-note-modal");

            // Negative: Save as Sensitive Note with mismatched passwords -> #split-note-error, no note created
            await page.fill("#split-note-name", "Split Mismatch Note");
            await page.check("#split-note-sensitive");
            await page.waitForSelector("#split-note-pwd-box:not([hidden])");
            await page.fill("#split-note-pwd", "StrongPass123");
            await page.fill("#split-note-pwd-confirm", "MismatchPass456");
            await clickModal(page, "Split Selection Into New Note", "Create Note");
            const splitErrText = (await page.textContent("#split-note-error")).trim();
            ok(
                splitErrText.includes("Passwords do not match") && !entryChildByName("Split Mismatch Note"),
                `#26 negative: mismatched Sensitive passwords showed #split-note-error ("${splitErrText}") without creating note`
            );

            // Happy: uncheck Sensitive, set name, keep #split-note-remove checked -> Create Note
            await page.uncheck("#split-note-sensitive");
            await page.fill("#split-note-name", "Split Extracted Note");
            const removeChecked = await page.isChecked("#split-note-remove");
            await clickModal(page, "Split Selection Into New Note", "Create Note");
            await waitStatusGone(page);
            await page.waitForFunction(() => !document.getElementById("split-note-modal"));

            const splitChild = entryChildByName("Split Extracted Note");
            const splitExtractedHtml = splitChild ? C.decryptData(splitChild.content, fp) : "";
            const sourceAfterSplitText = (await page.textContent("#editor")) || "";
            // Save source note to verify it was marked dirty and persists removal!
            await page.click("#tb-save");
            await waitStatusGone(page);
            const savedSourceAfterSplit = C.decryptData(entryChildByName("Split Source").content, fp);
            ok(
                removeChecked &&
                    splitExtractedHtml.includes("<b>Bold Split Piece</b>") &&
                    splitExtractedHtml.includes("<i>Italic Piece</i>") &&
                    !sourceAfterSplitText.includes("Bold Split Piece") &&
                    sourceAfterSplitText.includes("Top Kept Line") &&
                    sourceAfterSplitText.includes("Bottom Kept Line") &&
                    !savedSourceAfterSplit.includes("Bold Split Piece"),
                "#26 happy: Split Selection created sanitized formatted note, removed selection from source, and marked source dirty"
            );
            await switchToReadOnly(page);
        }

        // =====================================================================
        // 7. #27 Note Sort & Bulk Actions (Desktop 1280x800)
        // =====================================================================
        console.log("7. #27 Note Sort & Bulk Actions (Desktop 1280x800)");
        {
            const reloadMainEntries = async () => {
                await openSettingsAndWait(page);
                await page.click("#set-cancel");
                await onMain(page);
                await waitStatusGone(page);
            };

            // Seed 4 dedicated notes with deterministic DateTimeModified stamps
            // (Zeta is NEWEST and Aardvark is OLDEST so Modified strictly reverses Alpha!)
            const pinnedRec = addDriveTextNote(fp, {
                name: "Sort Pinned Top",
                html: "<p>Pinned note</p>",
                dateTimeModified: "2025-01-01T08:00",
            });
            const zetaRec = addDriveTextNote(fp, {
                name: "Sort Zeta Old",
                html: "<p>Newest note</p>",
                dateTimeModified: "2026-12-28T23:59",
            });
            const midRec = addDriveTextNote(fp, {
                name: "Sort Mid Medium",
                html: "<p>Middle note</p>",
                dateTimeModified: "2026-06-15T12:00",
            });
            const aardRec = addDriveTextNote(fp, {
                name: "Sort Aardvark New",
                html: "<p>Oldest note</p>",
                dateTimeModified: "2025-02-01T09:00",
            });
            const bulkA = addDriveTextNote(fp, { name: "Bulk Target A", html: "<p>Bulk A</p>" });
            const bulkB = addDriveTextNote(fp, { name: "Bulk Target B", html: "<p>Bulk B</p>" });

            // Reload main page entries list so main.js fetches our stamped Drive entries
            await reloadMainEntries();

            // Pin "Sort Pinned Top"
            await openNote(page, "Sort Pinned Top");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-info-pin");
            await page.click("#btn-info-pin");
            await page.waitForFunction(() => document.getElementById("btn-info-pin").textContent.includes("Unpin"));
            await clickModal(page, "Note Info", "Close");

            const getSidebarOrder = () =>
                page.$$eval("#sidebar-list .sidebar-item", (els) => els.map((el) => el.dataset.noteName));

            // 7a. Alpha mode (default) -> Pinned on top, Aardvark < Mid < Zeta, note_sort_order omitted
            const alphaOrder = await getSidebarOrder();
            const setAlpha = readDecryptedSettings(fp);
            ok(
                (await page.inputValue("#sidebar-sort-select")) === "alpha" &&
                    alphaOrder[0] === "Sort Pinned Top" &&
                    alphaOrder.indexOf("Sort Aardvark New") < alphaOrder.indexOf("Sort Mid Medium") &&
                    alphaOrder.indexOf("Sort Mid Medium") < alphaOrder.indexOf("Sort Zeta Old") &&
                    !("note_sort_order" in setAlpha),
                "#27 sort alpha: Pinned on top, alphabetical order, and note_sort_order omitted from settings.json"
            );

            // 7b. Modified mode -> Pinned stays on top, Zeta (2026-12) before Mid (2026-06) before Aardvark (2025-02)
            await page.selectOption("#sidebar-sort-select", "modified");
            await page.waitForTimeout(250);
            const modOrder = await getSidebarOrder();
            const setMod = readDecryptedSettings(fp);
            ok(
                modOrder[0] === "Sort Pinned Top" &&
                    modOrder.indexOf("Sort Zeta Old") < modOrder.indexOf("Sort Mid Medium") &&
                    modOrder.indexOf("Sort Mid Medium") < modOrder.indexOf("Sort Aardvark New") &&
                    setMod.note_sort_order === "modified",
                "#27 sort modified: Pinned stays on top, newest-first reverses Alpha cleanly, persisted to settings.json"
            );

            // Search sort select sync + switch to "recent" from inside Search dialog
            await openSearch(page);
            const searchSortVal = await page.inputValue("#search-sort-select");
            await page.selectOption("#search-sort-select", "recent");
            await page.waitForTimeout(250);
            await page.click(".search-cancel");
            await page.waitForFunction(() => !document.querySelector(".search-modal"));

            // Open Aardvark New, then Mid Medium -> Recent order must place Mid Medium before Aardvark New (Pinned still top!)
            await openNote(page, "Sort Aardvark New");
            await openNote(page, "Sort Mid Medium");
            const recentOrder = await getSidebarOrder();
            const setRecent = readDecryptedSettings(fp);
            ok(
                searchSortVal === "modified" &&
                    (await page.inputValue("#sidebar-sort-select")) === "recent" &&
                    recentOrder[0] === "Sort Pinned Top" &&
                    recentOrder.indexOf("Sort Mid Medium") < recentOrder.indexOf("Sort Aardvark New") &&
                    setRecent.note_sort_order === "recent",
                "#27 sort recent & Search sync: #search-sort-select synced with #sidebar-sort-select, Pinned stays on top & Recent order works"
            );

            // Reset sort back to "alpha" -> omitted from settings.json
            await page.selectOption("#sidebar-sort-select", "alpha");
            await page.waitForTimeout(250);
            ok(
                !("note_sort_order" in readDecryptedSettings(fp)),
                "#27 sort alpha reset: note_sort_order omitted from settings.json again"
            );

            // 7c. Bulk Actions in Sidebar (Pin -> Tag -> Trash Cancel -> Trash Confirm + pruning)
            // Record both in offline_selected_ids too so we prove Bulk Trash prunes offline_selected_ids!
            await openSettingsAndWait(page);
            await page.selectOption("#set-offline-scope", "selected");
            await page.waitForSelector("#set-offline-selected-box:not([hidden])");
            await page.check(`#set-offline-selected-list input[data-note-id="${bulkA.id}"]`);
            await page.check(`#set-offline-selected-list input[data-note-id="${bulkB.id}"]`);
            await page.check(`#set-offline-selected-list input[data-note-id="${pinnedRec.id}"]`);
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);

            await page.click("#btn-sidebar-bulk");
            await page.waitForSelector("#sidebar-bulk-bar:not([hidden])");
            await page.locator(`#sidebar-list .sidebar-item[data-note-id="${bulkA.id}"] .bulk-select-cb`).check();
            await page.locator(`#sidebar-list .sidebar-item[data-note-id="${bulkB.id}"] .bulk-select-cb`).check();
            const bulkCountTxt = (await page.textContent("#sidebar-bulk-bar .bulk-count")).trim();
            ok(bulkCountTxt === "2 selected", "#27 sidebar bulk: checked 2 notes (2 selected)");

            // Bulk Pin
            await page.click("#sidebar-bulk-bar #btn-bulk-pin");
            await waitStatusGone(page);
            await page.waitForFunction(
                () => document.querySelector("#sidebar-bulk-bar #btn-bulk-pin").textContent.trim() === "Unpin"
            );
            const setAfterBulkPin = readDecryptedSettings(fp);
            ok(
                (setAfterBulkPin.pinned_ids || []).includes(bulkA.id) &&
                    (setAfterBulkPin.pinned_ids || []).includes(bulkB.id),
                "#27 Bulk Pin: pinned both selected notes in settings.json and toggled button to Unpin"
            );

            // Bulk Tag
            await page.click("#sidebar-bulk-bar #btn-bulk-tag");
            const tagPrompt = modal(page, "Bulk Tag");
            await tagPrompt.waitFor();
            await tagPrompt.locator("input").fill("wave6tag");
            await clickModal(page, "Bulk Tag", "OK");
            await waitStatusGone(page);
            const setAfterBulkTag = readDecryptedSettings(fp);
            ok(
                (setAfterBulkTag.note_tags?.[bulkA.id] || []).includes("wave6tag") &&
                    (setAfterBulkTag.note_tags?.[bulkB.id] || []).includes("wave6tag"),
                '#27 Bulk Tag: applied "wave6tag" to both selected notes in settings.json'
            );

            // Bulk Move to Trash: FIRST cancel confirmation -> 0 notes trashed!
            await page.click("#sidebar-bulk-bar #btn-bulk-trash");
            await clickModal(page, "Move 2 notes to Trash", "Cancel");
            await page.waitForTimeout(200);
            ok(
                Boolean(entryChildByName("Bulk Target A")) &&
                    Boolean(entryChildByName("Bulk Target B")) &&
                    !trashChildByName("Bulk Target A"),
                "#27 negative: cancelling Bulk Move to Trash leaves both notes untouched in Entries/"
            );

            // Bulk Move to Trash: NOW confirm -> both moved to Trash & pruned from pinned_ids/note_tags/offline_selected_ids!
            await page.click("#sidebar-bulk-bar #btn-bulk-trash");
            await clickModal(page, "Move 2 notes to Trash", "OK");
            await waitStatusGone(page);
            await page.waitForFunction(() => document.getElementById("sidebar-bulk-bar").hidden === true);

            const setAfterBulkTrash = readDecryptedSettings(fp);
            ok(
                !entryChildByName("Bulk Target A") &&
                    !entryChildByName("Bulk Target B") &&
                    Boolean(trashChildByName("Bulk Target A")) &&
                    Boolean(trashChildByName("Bulk Target B")) &&
                    !(setAfterBulkTrash.pinned_ids || []).includes(bulkA.id) &&
                    !(setAfterBulkTrash.pinned_ids || []).includes(bulkB.id) &&
                    !(bulkA.id in (setAfterBulkTrash.note_tags || {})) &&
                    !(bulkB.id in (setAfterBulkTrash.note_tags || {})) &&
                    !(setAfterBulkTrash.offline_selected_ids || []).includes(bulkA.id) &&
                    !(setAfterBulkTrash.offline_selected_ids || []).includes(bulkB.id) &&
                    (setAfterBulkTrash.offline_selected_ids || []).includes(pinnedRec.id),
                "#27 Bulk Move to Trash: moved both notes to Drive Trash/ and pruned pinned_ids, note_tags & offline_selected_ids"
            );

            // Search Dialog Bulk (#btn-search-bulk)
            await openSearch(page);
            await page.click("#btn-search-bulk");
            await page.waitForSelector("#search-bulk-bar:not([hidden])");
            await page.locator('.search-item[data-name="Sort Mid Medium"] .bulk-select-cb').check();
            await page.locator('.search-item[data-name="Sort Zeta Old"] .bulk-select-cb').check();
            await page.click("#search-bulk-bar #btn-bulk-pin");
            await waitStatusGone(page);
            const setAfterSearchBulk = readDecryptedSettings(fp);
            await page.click(".search-cancel");
            await page.waitForFunction(() => !document.querySelector(".search-modal"));
            ok(
                (setAfterSearchBulk.pinned_ids || []).includes(midRec.id) &&
                    (setAfterSearchBulk.pinned_ids || []).includes(zetaRec.id),
                "#27 Search bulk (#btn-search-bulk): pinned 2 notes cleanly from Search dialog"
            );

            // Negative: Bulk actions in offline read-only mode blocked cleanly with zero mutations
            await openSettingsAndWait(page);
            await page.selectOption("#set-offline-scope", "all");
            await page.click("#set-save");
            await onMain(page);
            await waitStatusGone(page);

            await page.click("#btn-logout");
            await page.waitForSelector("#mp-offline-badge");
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatusGone(page);

            const settingsBeforeOfflineBulk = JSON.stringify(readDecryptedSettings(fp));
            await page.click("#btn-sidebar-bulk");
            await page.waitForSelector("#sidebar-bulk-bar:not([hidden])");
            await page.locator("#sidebar-list .bulk-select-cb").first().check();
            await page.click("#sidebar-bulk-bar #btn-bulk-pin");
            await clickModal(page, "Offline mode", "OK");
            await page.click("#sidebar-bulk-bar #btn-bulk-cancel");
            ok(
                JSON.stringify(readDecryptedSettings(fp)) === settingsBeforeOfflineBulk,
                "#27 negative: bulk action blocked cleanly in offline read-only mode with 0 mutations"
            );

            // Reconnect online for #28
            drive.offline = false;
            drive.gisOffline = false;
            await page.click("#btn-sync-offline");
            await waitStatusGone(page);
            await page.waitForFunction(
                () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
                null,
                { timeout: 20000 }
            );
            void aardRec;
        }

        // =====================================================================
        // 8. #28 PC Quick-Copy Keyboard Shortcuts (Desktop 1280x800)
        // =====================================================================
        console.log("8. #28 PC Quick-Copy Keyboard Shortcuts (Desktop 1280x800)");
        {
            await openNote(page, "Login Vault Note");
            await switchToReadOnly(page);
            await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });

            // Negative 8a: pressing '1' when Quick-Copy is closed does NOT copy
            await clearClip(page);
            await page.keyboard.press("1");
            await page.waitForTimeout(100);
            ok(
                (await getClip(page)).writes.length === 0,
                "#28 negative: pressing '1' while Quick-Copy is closed performs 0 clipboard writes"
            );

            // Happy 8b: C opens Quick-Copy (with desktop .qc-kbd-hint visible), 1 & 2 copy + update #sr-announcer, C closes
            await page.keyboard.press("c");
            await page.waitForSelector("#quick-copy-view:not([hidden])");
            const kbdHints = await page.$$eval("#quick-copy-view .qc-kbd-hint", (els) =>
                els.map((el) => ({
                    text: el.textContent.trim(),
                    visible: getComputedStyle(el).display !== "none",
                }))
            );
            ok(
                kbdHints.length >= 3 && kbdHints[0].text === "1" && kbdHints.every((h) => h.visible),
                `#28 desktop hints: 'C' opened Quick-Copy with ${kbdHints.length} visible <kbd class="qc-kbd-hint"> badges`
            );

            await clearClip(page);
            await page.keyboard.press("1");
            await page.waitForFunction(() => (document.getElementById("sr-announcer")?.textContent || "").includes("Username copied"));
            const clip1 = (await getClip(page)).value;
            const sr1 = (await page.textContent("#sr-announcer")).trim();

            await page.keyboard.press("2");
            await page.waitForFunction(() => (document.getElementById("sr-announcer")?.textContent || "").includes("Previous password"));
            const clip2 = (await getClip(page)).value;
            const sr2 = (await page.textContent("#sr-announcer")).trim();

            await page.keyboard.press("c");
            const qcClosed = await page.evaluate(() => document.getElementById("quick-copy-view").hidden);
            ok(
                clip1 === "alice@example.com" &&
                    sr1.includes("Username copied") &&
                    clip2 === "OldArchived#11" &&
                    sr2.includes("Previous password") &&
                    qcClosed,
                `#28 happy: '1' & '2' copied rows 1 & 2, updated #sr-announcer ("${sr1}" / "${sr2}"), and 'C' closed Quick-Copy`
            );

            // Negative / Suppression 8c: <input>, <select>, Edit #editor, Search modal, ? Help modal
            await clearClip(page);
            await page.focus("#sidebar-search");
            await page.keyboard.type("c1");
            const afterInputType = await page.evaluate(() => ({
                val: document.getElementById("sidebar-search").value,
                qcHidden: document.getElementById("quick-copy-view").hidden,
            }));
            await page.fill("#sidebar-search", "");
            await page.evaluate(() => document.getElementById("sidebar-search").blur());
            ok(
                afterInputType.val === "c1" && afterInputType.qcHidden && (await getClip(page)).writes.length === 0,
                "#28 suppression: typing 'c' & '1' inside <input> is suppressed cleanly"
            );

            await page.focus("#sidebar-sort-select");
            await page.keyboard.press("c");
            const qcHiddenInSelect = await page.evaluate(() => document.getElementById("quick-copy-view").hidden);
            await page.evaluate(() => document.getElementById("sidebar-sort-select").blur());
            ok(qcHiddenInSelect, "#28 suppression: pressing 'c' while focused on <select> is suppressed cleanly");

            await page.click("#btn-edit-toggle");
            await page.waitForFunction(() => document.getElementById("editor").contentEditable === "true");
            await page.click("#editor");
            await page.keyboard.type("c1");
            const qcHiddenInEdit = await page.evaluate(() => document.getElementById("quick-copy-view").hidden);
            await page.click("#btn-edit-toggle");
            await clickModal(page, "Unsaved changes", "Discard");
            await page.waitForFunction(() => document.getElementById("editor").contentEditable === "false");
            ok(qcHiddenInEdit, "#28 suppression: typing 'c' & '1' in Edit mode #editor is suppressed cleanly");

            await openSearch(page);
            await page.keyboard.press("c");
            const qcHiddenInSearch = await page.evaluate(() => document.getElementById("quick-copy-view").hidden);
            await page.click(".search-cancel");
            await page.waitForFunction(() => !document.querySelector(".search-modal"));
            ok(qcHiddenInSearch, "#28 suppression: pressing 'c' while Search modal is open is suppressed cleanly");

            // '?' Help lists C, 1-9, and Q -> Log out, and suppresses 'c' while open
            await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
            await page.keyboard.press("?");
            await modal(page, "Keyboard shortcuts").waitFor();
            const helpRows = await page.$$eval(".shortcuts-list > div", (ds) => ds.map((d) => d.textContent.trim()));
            await page.keyboard.press("c");
            const qcHiddenInHelp = await page.evaluate(() => document.getElementById("quick-copy-view").hidden);
            await clickModal(page, "Keyboard shortcuts", "Close");
            ok(
                qcHiddenInHelp &&
                    helpRows.some((r) => r.startsWith("C") && r.includes("Quick-Copy")) &&
                    helpRows.some((r) => r.startsWith("1–9") && r.includes("Quick-Copy")) &&
                    helpRows.some((r) => r === "QLog out"),
                "#28 '?' Help: lists C, 1–9, and Q -> Log out, and suppresses 'c' while Help modal is open"
            );

            // Regression check: Q in Read-Only mode STILL logs out!
            await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
            await page.keyboard.press("q");
            await page.waitForSelector("#mp-input, #login-btn", { timeout: 10000 });
            ok(
                (await page.locator("#file-select").count()) === 0,
                "#28 parity: pressing 'Q' in Read-Only mode STILL logs out cleanly"
            );
        }

        await recordGetAllViolations(page);
        await deskCtx.close();
        await browser.close();

        // =====================================================================
        // 9. Zero Errors, Zero CSP Violations, Locked Files & Branding Audit
        // =====================================================================
        console.log("9. Zero pageerrors, zero CSP violations, locked files & branding audit");
        ok(
            allPageErrors.length === 0,
            "zero unhandled pageerrors across all desktop & mobile contexts" +
                (allPageErrors.length ? ": " + allPageErrors.join(" | ") : "")
        );
        ok(
            allCspViolations.length === 0,
            "zero CSP violations across all desktop & mobile contexts" +
                (allCspViolations.length ? ": " + allCspViolations.join(" | ") : "")
        );
        ok(
            totalGetAllViolations === 0,
            `zero IDBObjectStore.prototype.getAll() calls on vault_entries across entire suite (got ${totalGetAllViolations})`
        );

        const coreDiff = spawnSync(
            "git",
            ["-C", ROOT, "diff", "--name-only", PRE_FEATURE_COMMIT, "--", ...CORE_FORMAT_CODE],
            { encoding: "utf8" }
        );
        ok(
            coreDiff.status === 0 && coreDiff.stdout.trim() === "",
            "all 9 locked CORE_FORMAT_CODE files remain byte-for-byte unchanged from main" +
                (coreDiff.stdout.trim() ? `: changed ${coreDiff.stdout.trim()}` : "")
        );

        const exportDiff = spawnSync(
            "git",
            ["-C", ROOT, "diff", "--name-only", "HEAD", "--", "www/js/lib/noteExport.js"],
            { encoding: "utf8" }
        );
        ok(
            exportDiff.status === 0 && exportDiff.stdout.trim() === "",
            "www/js/lib/noteExport.js remains untouched"
        );

        const wave6Files = [
            "www/js/lib/reconnect.js",
            "www/js/lib/noteTools.js",
            "www/js/pages/main.js",
            "www/js/pages/settings.js",
            "www/js/lib/searchDialog.js",
            "www/js/lib/localVault.js",
            "www/js/app.js",
            "www/css/styles.css",
            "www/sw.js",
            "tests/phase4-wave6.test.mjs",
            "tests/browser/phase4-wave6.test.cjs",
        ];
        const bareBrandHits = [];
        const bareBrandRe = new RegExp("\\b" + "e" + "Notes\\b(?!Mgr| Manager)", "g");
        for (const rel of wave6Files) {
            const full = path.join(ROOT, rel);
            if (!fs.existsSync(full)) continue;
            const txt = fs.readFileSync(full, "utf8");
            const matches = txt.match(bareBrandRe);
            if (matches && matches.length > 0) {
                bareBrandHits.push(`${rel} (${matches.length})`);
            }
        }
        ok(
            bareBrandHits.length === 0,
            "zero bare product-name typos (must be eNotesMgr or eNotes Manager) across all Wave 6 files" +
                (bareBrandHits.length ? ": " + bareBrandHits.join(", ") : "")
        );
    } finally {
        cleanup();
    }

    finish();
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
