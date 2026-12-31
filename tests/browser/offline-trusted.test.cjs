// Trusted-device offline read-only vault, zero-plaintext IndexedDB audit,
// Connect & Sync Google (hint, fallback, mismatch, GIS offline-retry & cancel),
// remote key rotation detection, auto-expiry TTL & Never(0), brute-force 10-attempt
// auto-wipe, Forget this device (Menu/Settings/Unlock), Wipe all App Data (with
// leading/trailing spaces in master password), PWA manifest & Service Worker.
// Usage: node offline-trusted.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, fs, drive, folderByName, driveLog, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, logout,
} = require("./lib/harness.cjs");
const path = require("path");
const crypto = require("crypto");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";
const SENS_PW = "SensPass9";
const SPACED_PW = "  SpacedPass9  ";
const DEFAULT_EMAIL = "tester@gmail.com";

async function dumpVaultIdb(page) {
    return page.evaluate(async () => {
        const openReq = indexedDB.open("enotesmgr-vault");
        const db = await new Promise((resolve, reject) => {
            openReq.onsuccess = () => resolve(openReq.result);
            openReq.onerror = () => reject(openReq.error);
        });
        try {
            const readStore = (name) => new Promise((resolve, reject) => {
                if (!db.objectStoreNames.contains(name)) return resolve([]);
                const tx = db.transaction(name, "readonly");
                const store = tx.objectStore(name);
                const out = [];
                const curReq = store.openCursor();
                curReq.onsuccess = () => {
                    const cur = curReq.result;
                    if (cur) { out.push({ key: cur.key, value: cur.value }); cur.continue(); }
                    else resolve(out);
                };
                curReq.onerror = () => reject(curReq.error);
            });
            const countStore = (name) => new Promise((resolve, reject) => {
                if (!db.objectStoreNames.contains(name)) return resolve(0);
                const tx = db.transaction(name, "readonly");
                const req = tx.objectStore(name).count();
                req.onsuccess = () => resolve(req.result);
                req.onerror = () => reject(req.error);
            });
            return {
                device_meta: await readStore("device_meta"),
                vault_manifest: await readStore("vault_manifest"),
                vault_entries: await readStore("vault_entries"),
                device_key_count: await countStore("device_key"),
            };
        } finally {
            db.close();
        }
    });
}

async function setDeviceLastSyncAt(page, ts) {
    await page.evaluate(async (newTs) => {
        const db = await new Promise((resolve, reject) => {
            const req = indexedDB.open("enotesmgr-vault");
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
        try {
            await new Promise((resolve, reject) => {
                const tx = db.transaction("device_meta", "readwrite");
                const store = tx.objectStore("device_meta");
                const g = store.get("primary");
                g.onsuccess = () => {
                    const rec = g.result;
                    if (rec) {
                        rec.lastSyncAt = newTs;
                        store.put(rec, "primary");
                    }
                };
                tx.oncomplete = () => resolve();
                tx.onerror = () => reject(tx.error);
                tx.onabort = () => reject(tx.error);
            });
        } finally {
            db.close();
        }
    }, ts);
}

const isVaultEmpty = (d) =>
    d.device_meta.length === 0 && d.vault_manifest.length === 0 && d.vault_entries.length === 0 && d.device_key_count === 0;

(async () => {
    globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm")).toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;

    const fileByName = (name) => [...drive.values()].find((f) => f.name === name);
    const browser = await chromium.launch();
    const pageErrors = [];
    const page = await newPage(browser);
    page.on("pageerror", (e) => pageErrors.push(e.message));

    const status = () =>
        page.waitForFunction(() => {
            const s = document.querySelector(".status-overlay");
            return !s || s.style.display === "none";
        });

    console.log("1. PWA manifest, icons & Service Worker registration");
    {
        const pwa = await page.evaluate(async () => {
            const r = await fetch("./manifest.json");
            const json = r.ok ? await r.json() : null;
            const iconStatuses = [];
            if (json && Array.isArray(json.icons)) {
                for (const ic of json.icons) {
                    const ir = await fetch(ic.src);
                    iconStatuses.push({ src: ic.src, status: ir.status });
                }
            }
            let sw = null;
            if ("serviceWorker" in navigator) {
                try {
                    const reg = await Promise.race([
                        navigator.serviceWorker.ready,
                        new Promise((_, rej) => setTimeout(() => rej(new Error("sw timeout")), 15000)),
                    ]);
                    sw = { active: Boolean(reg && reg.active), scriptURL: reg && reg.active ? reg.active.scriptURL : "" };
                } catch (e) {
                    sw = { active: false, error: e.message };
                }
            }
            return { manifestStatus: r.status, json, iconStatuses, sw };
        });
        ok(
            pwa.manifestStatus === 200 && pwa.json && pwa.json.name === "eNotesMgr" && pwa.json.display === "standalone",
            "./manifest.json fetches 200 with valid PWA JSON"
        );
        ok(
            pwa.iconStatuses.length >= 3 && pwa.iconStatuses.every((x) => x.status === 200),
            "all manifest icons fetch 200 (" + pwa.iconStatuses.map((x) => x.src).join(", ") + ")"
        );
        ok(
            Boolean(pwa.sw && pwa.sw.active && pwa.sw.scriptURL.endsWith("/sw.js")),
            "Service Worker ./sw.js registers and activates cleanly" + (pwa.sw && pwa.sw.error ? " (" + pwa.sw.error + ")" : "")
        );
    }

    console.log("2. Default untrusted flow (checkboxes unchecked, zero IndexedDB records)");
    await login(page);
    ok((await page.isChecked("#setup-trust-device")) === false, "Setup #setup-trust-device checkbox is unchecked by default");
    await page.fill("#su-pwd", MASTER_PW);
    await page.fill("#su-pwd2", MASTER_PW);
    await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await status();

    const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
    ok(isVaultEmpty(await dumpVaultIdb(page)), "untrusted setup leaves zero records in IndexedDB enotesmgr-vault");

    // Seed 4 notes: normal rich-text, sensitive rich-text, small real PNG, and a ~2.3+ MB binary upload.
    await page.click("#tb-new");
    await modal(page, "Enter a name for the new note").locator("input").fill("journal");
    await clickModal(page, "Enter a name for the new note", "OK");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "journal");
    await status();
    await page.keyboard.type("Secret journal entry 9911");
    await page.click("#tb-save");
    await status();

    await page.click("#tb-new-sensitive");
    await modal(page, "new sensitive note").locator("input").fill("vault-secrets");
    await clickModal(page, "new sensitive note", "OK");
    const pwM = modal(page, "Choose an extra password");
    await pwM.waitFor();
    await pwM.locator("input[type=password]").nth(0).fill(SENS_PW);
    await pwM.locator("input[type=password]").nth(1).fill(SENS_PW);
    await clickModal(page, "Choose an extra password", "Create");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "vault-secrets");
    await status();
    await page.keyboard.type("Nuclear launch code 7744");
    await page.click("#tb-save");
    await status();

    await page.setInputFiles("#hidden-upload", {
        name: "pic.png",
        mimeType: M.MEDIA["picture.png"].mime,
        buffer: M.MEDIA["picture.png"].bytes,
    });
    await page.waitForFunction(() => document.querySelector("#file-select").value === "pic.png");
    await status();

    // ~2.3+ MB encrypted file: 1.3 MiB raw -> ~1.73 MiB data URL -> ~2.31 MiB encrypted ciphertext
    // (> 2 MiB configurable cap, < 25 MiB default cap).
    const hugeBuf = Buffer.alloc(Math.floor(1.3 * 1024 * 1024), 0x5a);
    await page.setInputFiles("#hidden-upload", {
        name: "huge-backup.bin",
        mimeType: "application/octet-stream",
        buffer: hugeBuf,
    });
    await page.waitForFunction(() => document.querySelector("#file-select").value === "huge-backup.bin");
    await status();

    await logout(page);
    await login(page);
    ok((await page.isChecked("#mp-trust-device")) === false, "Master Password #mp-trust-device checkbox is unchecked by default");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    ok(isVaultEmpty(await dumpVaultIdb(page)), "untrusted login creates zero device_meta records in IndexedDB");
    await logout(page);

    console.log("3. Trusting device syncs existing notes + zero plaintext leakage audit");
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    {
        const dump = await dumpVaultIdb(page);
        ok(
            dump.device_meta.length === 1 &&
            dump.device_meta[0].key === "primary" &&
            dump.device_meta[0].value.accountEmail === DEFAULT_EMAIL &&
            dump.device_meta[0].value.configCipher?.wrapped === true &&
            dump.vault_manifest.length === 1 &&
            dump.vault_manifest[0].value.cipher?.wrapped === true &&
            dump.device_key_count === 1 &&
            dump.vault_entries.length === 4,
            `trusted sync populated device_meta (1), vault_manifest (1), device_key (1), vault_entries (all 4 cached under 25 MB default limit; got ${dump.vault_entries.length})`
        );
        ok(
            dump.vault_entries.every((e) => /^[0-9a-f-]{36}$/i.test(String(e.key))),
            "vault_entries keys are opaque random UUIDs (never note names or Drive IDs)"
        );
        const serialized = JSON.stringify(dump);
        const pngB64Slice = M.MEDIA["picture.png"].b64.slice(40, 72);
        const forbidden = [
            "journal", "vault-secrets", "pic.png", "huge-backup.bin",
            "Secret journal entry", "entry 9911", "Nuclear launch code", "code 7744",
            SENS_PW, MASTER_PW,
            "DateTimeCreated", "CreationMethod", "FileType", "richtext", "Sensitive",
            "fake-token",
            pngB64Slice,
        ];
        const leaked = forbidden.filter((s) => serialized.includes(s));
        ok(
            leaked.length === 0,
            "zero plaintext leakage across ALL IndexedDB stores (no titles, bodies, appProperties, tokens, or image bytes)" +
            (leaked.length ? " LEAKED: " + leaked.join(", ") : "")
        );
    }

    console.log("4. 100% offline reload -> Trusted Unlock -> Cached Read-Only mode");
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    ok(
        (await page.locator("#login-btn").count()) === 0 &&
        (await page.textContent("#mp-offline-badge")).includes("Offline-ready") &&
        (await page.textContent("#mp-account-email")).trim() === DEFAULT_EMAIL,
        "offline reload skips Google Login and shows Trusted Master Password screen (#mp-offline-badge + #mp-account-email)"
    );
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    {
        const offlineUi = await page.evaluate(() => ({
            barHidden: document.getElementById("offline-bar").hidden === true,
            pillHidden: document.getElementById("sync-status-pill").hidden === true,
            hasOfflineClass: document.getElementById("btn-sync-offline").classList.contains("is-offline-sync"),
            hasOfflineDot: document.getElementById("btn-sync-offline").classList.contains("is-offline-dot"),
            newDis: document.getElementById("tb-new").disabled,
            uploadDis: document.getElementById("tb-upload").disabled,
            newSensDis: document.getElementById("tb-new-sensitive").disabled,
            upSensDis: document.getElementById("tb-upload-sensitive").disabled,
            saveDis: document.getElementById("tb-save").disabled,
            renameDis: document.getElementById("tb-rename").disabled,
            deleteDis: document.getElementById("tb-delete").disabled,
        }));
        ok(
            offlineUi.barHidden &&
            offlineUi.pillHidden &&
            offlineUi.hasOfflineClass &&
            offlineUi.hasOfflineDot &&
            offlineUi.newDis && offlineUi.uploadDis && offlineUi.newSensDis && offlineUi.upSensDis &&
            offlineUi.saveDis && offlineUi.renameDis && offlineUi.deleteDis,
            "offline unlock enters clutter-free Cached Read-Only mode (#offline-bar hidden, #btn-sync-offline.is-offline-dot active, write toolbar buttons disabled)"
        );
    }

    // Read cached rich-text note
    await page.selectOption("#file-select", "journal");
    await status();
    ok((await page.textContent("#editor")).includes("Secret journal entry 9911"), "offline: cached rich-text note opens and decrypts");

    // Tapping #btn-edit-toggle offers Connect & Sync prompt
    await page.click("#btn-edit-toggle");
    await modal(page, "Offline / cached mode is read-only").waitFor();
    ok(true, "offline: tapping #btn-edit-toggle prompts to Connect & Sync with Google Drive");
    await clickModal(page, "Offline / cached mode is read-only", "Cancel");

    // Read cached sensitive note (must prompt per-note password!)
    await page.selectOption("#file-select", "vault-secrets");
    const sensModal = modal(page, "is a sensitive note");
    await sensModal.waitFor();
    await sensModal.locator("input[type=password]").fill(SENS_PW);
    await clickModal(page, "is a sensitive note", "Unlock");
    await status();
    ok((await page.textContent("#editor")).includes("Nuclear launch code 7744"), "offline: cached sensitive note prompts per-note password and decrypts");

    // Read cached small image
    await page.selectOption("#file-select", "pic.png");
    await status();
    await page.waitForSelector("#media-viewer img");
    {
        const look = await M.look(page);
        ok(M.looksOf(look) === M.expectedLook("picture.png"), "offline: cached image renders accurately (" + M.looksOf(look) + ")");
    }

    // ~2.3+ MB file IS cached offline under the default 25 MB limit and downloads byte-for-byte
    await page.selectOption("#file-select", "huge-backup.bin");
    await status();
    {
        const hugeMsg = await page.textContent("#media-viewer .viewer-message");
        const dlDisabled = await page.isDisabled("#tb-download");
        let dlMatch = false;
        if (!dlDisabled) {
            const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#tb-download")]);
            dlMatch = Buffer.compare(fs.readFileSync(await dl.path()), hugeBuf) === 0;
        }
        ok(
            !hugeMsg.includes("offline cache limit") && !dlDisabled && dlMatch,
            "offline: ~2.3 MB file IS cached under default 25 MB limit and downloads byte-for-byte"
        );
    }

    console.log("5. GIS offline-retry recovery, wrong email rejection, cancel safety & Connect & Sync Google");
    // 5a. Attempt Connect & Sync while STILL offline (fails GIS script load cleanly)
    await page.click("#btn-sync-offline");
    await clickModal(page, "Google sign-in was cancelled or failed", "OK");
    ok(
        await page.evaluate(() => document.getElementById("btn-sync-offline").classList.contains("is-offline-sync") && document.getElementById("tb-upload").disabled),
        "Connect & Sync while GIS offline fails gracefully without hanging"
    );

    // 5b. Go online WITHOUT reloading (proves google.js clears gisReadyPromise on script error!)
    drive.offline = false;
    drive.gisOffline = false;
    drive.userEmail = "other@gmail.com";
    await page.click("#btn-sync-offline");
    await clickModal(page, "does not match the offline vault account", "OK");
    {
        const d = await dumpVaultIdb(page);
        ok(
            (await page.evaluate(() => document.getElementById("btn-sync-offline").classList.contains("is-offline-sync") && document.getElementById("tb-upload").disabled)) &&
            d.device_meta.length === 1 &&
            d.device_meta[0].value.accountEmail === DEFAULT_EMAIL &&
            d.vault_entries.length === 4,
            "GIS recovered after offline failure without reload; wrong Google email rejected cleanly without corrupting local vault"
        );
    }

    // 5c. Second-login cancel (__gisFailNext = "popup_closed") does not hang
    drive.userEmail = DEFAULT_EMAIL;
    await page.evaluate(() => { window.__gisFailNext = "popup_closed"; });
    await page.click("#btn-sync-offline");
    await modal(page, "Google sign-in was cancelled or failed").waitFor({ timeout: 5000 });
    await clickModal(page, "Google sign-in was cancelled or failed", "OK");
    ok(
        await page.evaluate(() => document.getElementById("btn-sync-offline").classList.contains("is-offline-sync") && document.getElementById("tb-upload").disabled),
        "second-login popup_closed cancel settles cleanly without hanging"
    );

    // 5d. Matching account with hint + __gisFailPromptNone fallback to select_account + remote edit pull
    await page.selectOption("#file-select", "journal");
    await status();
    const journalFile = fileByName("journal");
    journalFile.content = C.encryptData("<div>Secret journal entry 9911 REMOTE_EDIT</div>", FP);
    journalFile.modifiedTime = new Date(Date.now() + 60_000).toISOString();
    journalFile.size = String(Buffer.byteLength(journalFile.content, "utf8"));
    journalFile.md5Checksum = crypto.createHash("md5").update(journalFile.content).digest("hex");

    await page.evaluate(() => {
        window.__gisCalls = [];
        window.__gisFailPromptNone = true;
    });
    await page.click("#btn-sync-offline");
    await page.waitForFunction(
        () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
        null,
        { timeout: 15000 }
    );
    await status();
    await page.evaluate(() => { window.__gisFailPromptNone = false; });

    const gisCalls = await page.evaluate(() => window.__gisCalls || []);
    ok(
        gisCalls.length >= 2 &&
        gisCalls[0].hint === DEFAULT_EMAIL &&
        gisCalls.some((c) => c.prompt === "select_account" && c.hint === DEFAULT_EMAIL),
        "Connect & Sync passes hint='" + DEFAULT_EMAIL + "' and falls back to select_account on __gisFailPromptNone (" + JSON.stringify(gisCalls) + ")"
    );
    ok(
        !(await page.isDisabled("#tb-new")) &&
        (await page.textContent("#editor")).includes("REMOTE_EDIT"),
        "Connect & Sync upgraded to Online Read/Write and pulled remote Drive edit"
    );

    // 5e. Write-through cache of a new edit
    await page.click("#btn-edit-toggle");
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.type(" WRITE_THROUGH_77");
    await page.click("#tb-save");
    await status();

    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.selectOption("#file-select", "journal");
    await status();
    ok((await page.textContent("#editor")).includes("WRITE_THROUGH_77"), "write-through cache saved online edit directly into offline IndexedDB vault");

    // 5f. Configurable Offline File Size Limit (Settings #set-offline-max-mb: auto-resync on Save,
    // Sync Now compatibility, Connect & Sync viewer refresh, limitMb===0 uncached message, No limit (0))
    drive.offline = false;
    drive.gisOffline = false;
    await page.click("#btn-sync-offline");
    await page.waitForFunction(
        () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
        null,
        { timeout: 15000 }
    );
    await status();

    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-offline-max-mb").disabled);
    ok((await page.inputValue("#set-offline-max-mb")) === "25", "Settings Offline File Size Limit defaults to 25 MB");
    await page.selectOption("#set-offline-max-mb", "2");
    await page.click("#set-save");
    await onMain(page);
    await status();
    ok(
        (await dumpVaultIdb(page)).vault_entries.length === 3,
        "saving Offline File Size Limit 2 MB auto-resynced trusted device and evicted ~2.3 MB file (3 entries cached)"
    );

    // Sync Now remains compatible after Save auto-resync
    await page.click("#btn-settings");
    await page.waitForFunction(() => {
        const b = document.getElementById("btn-trust-sync");
        const t = document.getElementById("hygiene-offline")?.textContent || "";
        return b && !b.disabled && t.includes("3 cached notes") && t.includes("2 MB limit");
    }, null, { timeout: 15000 });
    await page.click("#btn-trust-sync");
    await page.waitForFunction(() => {
        const b = document.getElementById("btn-trust-sync");
        const t = document.getElementById("hygiene-offline")?.textContent || "";
        return b && !b.disabled && t.includes("3 cached notes") && t.includes("2 MB limit");
    }, null, { timeout: 15000 });
    await status();
    ok((await dumpVaultIdb(page)).vault_entries.length === 3, "clicking Sync Now after Save auto-resync remains compatible (3 entries cached, 2 MB limit)");

    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.selectOption("#file-select", "huge-backup.bin");
    await status();
    {
        const beforeMsg = await page.textContent("#media-viewer .viewer-message");
        const beforeDlDisabled = await page.isDisabled("#tb-download");
        ok(
            beforeMsg.includes("exceeds the 2 MB offline cache limit") && beforeDlDisabled,
            "offline before Connect & Sync: ~2.3 MB file shows 'exceeds the 2 MB offline cache limit' and disables Download"
        );
    }

    // Connect & Sync while huge-backup.bin is open replaces the stale offline limit notice with the online download notice
    drive.offline = false;
    drive.gisOffline = false;
    await page.click("#btn-sync-offline");
    await page.waitForFunction(() => {
        const up = document.getElementById("tb-upload");
        const msg = document.querySelector("#media-viewer .viewer-message")?.textContent || "";
        const dl = document.getElementById("tb-download");
        return Boolean(up && !up.disabled && msg.includes("Download this note to view") && dl && !dl.disabled);
    }, null, { timeout: 15000 });
    await status();
    {
        const afterMsg = await page.textContent("#media-viewer .viewer-message");
        const afterDlDisabled = await page.isDisabled("#tb-download");
        ok(
            !afterMsg.includes("offline cache limit") &&
            afterMsg.includes("Download this note to view") &&
            !afterDlDisabled,
            "online after Connect & Sync: stale offline cache limit message replaced with 'Download this note to view' and Download enabled"
        );
    }

    // limitMb === 0 with an uncached entry (cached: false) shows 'not cached offline yet' and NEVER '0 MB offline cache limit'
    try {
        global.slowDownloads = { "huge-backup.bin": ["fail", "fail", "fail", "fail"] };
        await page.click("#btn-settings");
        await page.waitForFunction(() => !document.getElementById("set-offline-max-mb").disabled);
        await page.selectOption("#set-offline-max-mb", "0");
        await page.click("#set-save");
        await onMain(page);
        await status();
    } finally {
        global.slowDownloads = null;
    }
    {
        const d = await dumpVaultIdb(page);
        ok(
            d.device_meta[0]?.value?.maxFileMb === 0 && d.vault_entries.length === 3,
            "failed auto-resync on No limit (0) fell back cleanly to cacheUpdatedSettings (maxFileMb=0, huge-backup.bin still uncached)"
        );
    }
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.selectOption("#file-select", "huge-backup.bin");
    await status();
    {
        const zeroMsg = await page.textContent("#media-viewer .viewer-message");
        const zeroDlDisabled = await page.isDisabled("#tb-download");
        ok(
            zeroMsg.includes("not cached offline yet") &&
            !zeroMsg.includes("0 MB offline cache limit") &&
            !zeroMsg.includes("offline cache limit") &&
            zeroDlDisabled,
            "offline with limitMb===0 and uncached entry shows 'not cached offline yet' (never '0 MB offline cache limit') and disables Download"
        );
    }

    // Connect & Sync online, then verify raising limit (2 MB -> No limit (0)) auto-resyncs on Save + Sync Now compatibility
    drive.offline = false;
    drive.gisOffline = false;
    await page.click("#btn-sync-offline");
    await page.waitForFunction(() => {
        const up = document.getElementById("tb-upload");
        const msg = document.querySelector("#media-viewer .viewer-message")?.textContent || "";
        const dl = document.getElementById("tb-download");
        return Boolean(up && !up.disabled && msg.includes("Download this note to view") && dl && !dl.disabled);
    }, null, { timeout: 15000 });
    await status();

    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-offline-max-mb").disabled);
    await page.selectOption("#set-offline-max-mb", "2");
    await page.click("#set-save");
    await onMain(page);
    await status();

    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-offline-max-mb").disabled);
    await page.selectOption("#set-offline-max-mb", "0");
    await page.click("#set-save");
    await onMain(page);
    await status();
    ok(
        (await dumpVaultIdb(page)).vault_entries.length === 4,
        "saving Offline File Size Limit No limit (0) auto-resynced and cached ~2.3 MB file again without clicking Sync Now (4 entries)"
    );

    await page.click("#btn-settings");
    await page.waitForFunction(() => {
        const b = document.getElementById("btn-trust-sync");
        const t = document.getElementById("hygiene-offline")?.textContent || "";
        return b && !b.disabled && t.includes("4 cached notes") && t.includes("No limit");
    }, null, { timeout: 15000 });
    await page.click("#btn-trust-sync");
    await page.waitForFunction(() => {
        const b = document.getElementById("btn-trust-sync");
        const t = document.getElementById("hygiene-offline")?.textContent || "";
        return b && !b.disabled && t.includes("4 cached notes") && t.includes("No limit");
    }, null, { timeout: 15000 });
    await status();
    ok((await dumpVaultIdb(page)).vault_entries.length === 4, "setting Offline File Size Limit to No limit (0) + Sync Now keeps ~2.3 MB file cached (4 entries)");

    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.selectOption("#file-select", "huge-backup.bin");
    await status();
    {
        const hugeMsg = await page.textContent("#media-viewer .viewer-message");
        const dlDisabled = await page.isDisabled("#tb-download");
        let dlMatch = false;
        if (!dlDisabled) {
            const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#tb-download")]);
            dlMatch = Buffer.compare(fs.readFileSync(await dl.path()), hugeBuf) === 0;
        }
        ok(
            !hugeMsg.includes("offline cache limit") && !dlDisabled && dlMatch,
            "offline: with No limit (0), ~2.3 MB file is cached again and downloads byte-for-byte"
        );
    }

    console.log("6. Remote key rotation detection");
    drive.offline = false;
    drive.gisOffline = false;
    const settingsFile = fileByName("settings.json");
    const origSettingsContent = settingsFile.content;
    settingsFile.content = C.encryptData(JSON.stringify({ session_timeout_seconds: 300, app_theme: "Light" }), "rotated-new-file-password");
    await page.click("#btn-sync-offline");
    await modal(page, "vault encryption key changed").waitFor({ timeout: 15000 });
    await clickModal(page, "vault encryption key changed", "OK");
    await page.waitForSelector("#login-btn");
    ok(isVaultEmpty(await dumpVaultIdb(page)), "remote key rotation detected on Connect & Sync: wiped IndexedDB cache and forced re-login");
    settingsFile.content = origSettingsContent;

    console.log("7. Auto-expiry TTL (30 days default expiry + Never(0) does not expire)");
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await setDeviceLastSyncAt(page, Date.now() - 31 * 24 * 60 * 60 * 1000);
    await page.reload();
    await page.waitForSelector("#login-btn");
    const expNotice = (await page.locator("#login-notice").count()) ? await page.textContent("#login-notice") : "";
    ok(
        expNotice.includes("expired after 30 days") && isVaultEmpty(await dumpVaultIdb(page)),
        "lastSyncAt > 30 days auto-purges IndexedDB and routes to Login with expiry notice"
    );

    // Change TTL to Never (0) in Settings and verify old lastSyncAt does NOT expire
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-offline-ttl").disabled);
    await page.selectOption("#set-offline-ttl", "0");
    await page.click("#set-save");
    await onMain(page);
    await status();
    await setDeviceLastSyncAt(page, Date.now() - 400 * 24 * 60 * 60 * 1000);
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    ok((await page.locator("#login-btn").count()) === 0, "TTL = Never (0): 400-day-old lastSyncAt does NOT expire");
    drive.offline = false;
    drive.gisOffline = false;

    console.log("8. Brute-force configurable auto-wipe on trusted local unlock (default 5 & configured 10)");
    // Install a shiftable clock helper on the page so progressive cooldowns settle deterministically without sleeps.
    const installClockShift = async () => {
        await page.evaluate(() => {
            if (!window.__origDateNow) {
                window.__origDateNow = Date.now.bind(Date);
                window.__clockShiftMs = 0;
                Date.now = () => window.__origDateNow() + (window.__clockShiftMs || 0);
            }
        });
    };
    const advanceClockPastCooldown = async (ms = 35_000) => {
        await page.evaluate((delta) => {
            window.__clockShiftMs = (window.__clockShiftMs || 0) + delta;
        }, ms);
        await page.waitForFunction(() => {
            const btn = document.getElementById("mp-unlock");
            const banner = document.getElementById("mp-cooldown-banner");
            return Boolean(btn && !btn.disabled && !banner);
        }, null, { timeout: 5000 });
    };

    // 8a. Default threshold (5 attempts)
    await installClockShift();
    let warnings5Ok = true;
    for (let attempt = 1; attempt <= 5; attempt++) {
        await page.fill("#mp-input", "WrongPass5_" + attempt);
        await page.click("#mp-unlock");
        if (attempt < 5) {
            await page.waitForFunction(() => document.getElementById("mp-error").textContent.includes("Wrong"));
            const errText = (await page.textContent("#mp-error")).trim();
            const rem = 5 - attempt;
            if (rem <= 3) {
                const expectedWord = rem === 1 ? "1 attempt remaining" : `${rem} attempts remaining`;
                if (!errText.includes(expectedWord)) warnings5Ok = false;
            }
            if (attempt >= 3) {
                await page.waitForSelector("#mp-cooldown-banner");
                await advanceClockPastCooldown(35_000);
            }
        } else {
            await modal(page, "Offline vault cleared").waitFor();
            await clickModal(page, "Offline vault cleared", "OK");
            await page.waitForSelector("#login-btn");
        }
    }
    const wipeNotice5 = (await page.locator("#login-notice").count()) ? await page.textContent("#login-notice") : "";
    ok(warnings5Ok, "default threshold 5: brute-force attempts 2-4 displayed remaining-attempts warnings");
    ok(
        wipeNotice5.includes("5 failed unlock attempts") && isVaultEmpty(await dumpVaultIdb(page)),
        "default threshold 5: brute-force attempt 5 wiped IndexedDB and routed to Login"
    );

    // 8b. Configure threshold = 10 in Settings and verify wipe occurs at 10 (not 5)
    await page.reload(); // fresh clock
    await page.waitForSelector("#login-btn");
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    if (await page.locator("#btn-intrusion-dismiss").count()) {
        await page.click("#btn-intrusion-dismiss");
        await page.waitForFunction(() => !document.getElementById("intrusion-alert-banner"));
    }
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-max-failed-attempts").disabled);
    await page.selectOption("#set-max-failed-attempts", "10");
    await page.click("#set-save");
    await onMain(page);
    await status();
    await page.click("#btn-logout");
    await page.waitForSelector("#mp-offline-badge");

    await installClockShift();
    let warnings10Ok = true;
    for (let attempt = 1; attempt <= 10; attempt++) {
        await page.fill("#mp-input", "WrongPass10_" + attempt);
        await page.click("#mp-unlock");
        if (attempt < 10) {
            await page.waitForFunction(() => document.getElementById("mp-error").textContent.includes("Wrong"));
            const errText = (await page.textContent("#mp-error")).trim();
            const rem = 10 - attempt;
            if (rem <= 3) {
                const expectedWord = rem === 1 ? "1 attempt remaining" : `${rem} attempts remaining`;
                if (!errText.includes(expectedWord)) warnings10Ok = false;
            }
            if (attempt >= 3) {
                await page.waitForSelector("#mp-cooldown-banner");
                await advanceClockPastCooldown(35_000);
            }
        } else {
            await modal(page, "Offline vault cleared").waitFor();
            await clickModal(page, "Offline vault cleared", "OK");
            await page.waitForSelector("#login-btn");
        }
    }
    const wipeNotice10 = (await page.locator("#login-notice").count()) ? await page.textContent("#login-notice") : "";
    ok(warnings10Ok, "configured threshold 10: brute-force attempts 7-9 displayed remaining-attempts warnings");
    ok(
        wipeNotice10.includes("10 failed unlock attempts") && isVaultEmpty(await dumpVaultIdb(page)),
        "configured threshold 10: brute-force attempt 10 wiped IndexedDB and routed to Login"
    );
    await page.reload();
    await page.waitForSelector("#login-btn");

    console.log("9. Forget this device (Trusted Unlock, Settings, Menu) & Wipe all App Data");
    // 9a. Forget from Trusted Unlock
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.click("#btn-logout");
    await page.waitForSelector("#mp-forget-device");
    await page.click("#mp-forget-device");
    await clickModal(page, "Forget this device", "OK");
    await page.waitForSelector("#login-btn");
    ok(isVaultEmpty(await dumpVaultIdb(page)), "Forget this device from Trusted Unlock cleared IndexedDB");

    // 9b. Forget from Settings
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.click("#btn-settings");
    await page.waitForFunction(() => {
        const b = document.getElementById("btn-forget-device");
        return b && !b.hidden && !b.disabled;
    });
    await page.click("#btn-forget-device");
    await clickModal(page, "Forget this device", "OK");
    await status();
    ok(isVaultEmpty(await dumpVaultIdb(page)), "Forget this device from Settings cleared IndexedDB");

    // Re-trust from Settings ("Trust this device & Sync") then Forget from Menu
    await page.click("#btn-trust-sync");
    await status();
    await page.waitForFunction(() => !document.getElementById("btn-forget-device").hidden);
    await page.click("#set-cancel");
    await onMain(page);
    await status();

    // 9c. Forget from Menu
    await page.click("#btn-more");
    await page.waitForSelector('[data-action="forget-device"]');
    await page.click('[data-action="forget-device"]');
    await clickModal(page, "Forget this device", "OK");
    await status();
    ok(isVaultEmpty(await dumpVaultIdb(page)), "Forget this device from Menu cleared IndexedDB");
    await logout(page);

    // 9d. Wipe all App Data with a Master Password having leading & trailing spaces
    drive.clear();
    await login(page);
    await page.fill("#su-pwd", SPACED_PW);
    await page.fill("#su-pwd2", SPACED_PW);
    await page.check("#setup-trust-device");
    await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await status();
    ok((await dumpVaultIdb(page)).device_meta.length === 1, "Setup with #setup-trust-device checked trusted device for spaced-password account");

    await page.click("#btn-more");
    await page.click('[data-action="wipe-data"]');
    await clickModal(page, "Wipe all App Data", "OK");
    const wipePwdModal = modal(page, "Enter your master password to confirm");
    await wipePwdModal.waitFor();
    await wipePwdModal.locator("input[type=password]").fill(SPACED_PW);
    await clickModal(page, "Enter your master password to confirm", "OK");
    await clickModal(page, "App data wiped", "OK");
    await page.waitForSelector("#login-btn");
    ok(drive.size === 0 && isVaultEmpty(await dumpVaultIdb(page)), "Wipe all App Data preserved leading/trailing spaces in master password and cleared Drive + IndexedDB");

    console.log("10. Real Chromium IDB v2 -> v4 upgrade, streaming cursor GC, 503 retry, Google-Apps skip & orphan rollback");
    {
        // Seed a fresh account online (untrusted initially) with 2 notes in Drive.
        drive.clear();
        await login(page);
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);
        await status();

        await page.click("#tb-new");
        await modal(page, "Enter a name for the new note").locator("input").fill("v2-kept");
        await clickModal(page, "Enter a name for the new note", "OK");
        await page.waitForFunction(() => document.querySelector("#file-select").value === "v2-kept");
        await status();
        await page.keyboard.type("V2 preserved body 1234");
        await page.click("#tb-save");
        await status();

        await page.click("#tb-new");
        await modal(page, "Enter a name for the new note").locator("input").fill("v2-new");
        await clickModal(page, "Enter a name for the new note", "OK");
        await page.waitForFunction(() => document.querySelector("#file-select").value === "v2-new");
        await status();
        await page.keyboard.type("V2 newly synced body 5678");
        await page.click("#tb-save");
        await status();

        await logout(page);

        const cfgFile = fileByName("config.json");
        const setFile = fileByName("settings.json");
        const keptFile = fileByName("v2-kept");
        const entriesFolder = folderByName("Entries");
        const FP2 = JSON.parse(C.decryptData(cfgFile.content, MASTER_PW)).file_password;

        const v2KeptLocalKey = "11111111-2222-4333-8444-555555555555";
        const v2StaleLocalKey = "99999999-8888-4777-8666-555555555555";
        const v2ManifestPlain = JSON.stringify({
            schemaVersion: 1,
            syncedAt: Date.now() - 60_000,
            totpEnabled: false,
            entries: [
                {
                    id: keptFile.id,
                    name: keptFile.name,
                    appProperties: keptFile.appProperties || null,
                    modifiedTime: keptFile.modifiedTime,
                    size: Number(keptFile.size),
                    md5Checksum: keptFile.md5Checksum,
                    cached: true,
                    skipReason: null,
                    localKey: v2KeptLocalKey,
                },
                {
                    id: "deleted-remote-v2-note",
                    name: "v2-deleted-note",
                    appProperties: null,
                    modifiedTime: "2026-01-01T00:00:00.000Z",
                    size: 64,
                    md5Checksum: "deadbeef",
                    cached: true,
                    skipReason: null,
                    localKey: v2StaleLocalKey,
                },
            ],
        });
        const v2ManifestCipher = C.encryptVerified(v2ManifestPlain, FP2);
        const v2StaleCipher = C.encryptVerified("<div>Stale deleted v2 entry</div>", FP2);

        // 10a. Build a genuine Chromium IndexedDB database at version=2 with ONLY the 4 Phase 1/2 stores
        // and untagged legacy vault_entries (no accountKey, no byteLength).
        await page.evaluate(async (seed) => {
            await new Promise((resolve, reject) => {
                const del = indexedDB.deleteDatabase("enotesmgr-vault");
                del.onsuccess = () => resolve();
                del.onerror = () => reject(del.error);
                del.onblocked = () => reject(new Error("deleteDatabase blocked"));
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
                    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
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
                const wrappedSet = await wrap(seed.settingsCipher);
                const wrappedMan = await wrap(seed.manifestCipher);

                await new Promise((resolve, reject) => {
                    const tx = db.transaction(["device_key", "device_meta", "vault_manifest", "vault_entries"], "readwrite");
                    tx.objectStore("device_key").put(key, "primary");
                    tx.objectStore("device_meta").put({
                        schemaVersion: 1,
                        accountEmail: seed.email,
                        username: "Test User",
                        fullName: "Test User",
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
                    // Deliberately untagged v2 entries (no accountKey, no byteLength).
                    tx.objectStore("vault_entries").put({ localKey: seed.keptLocalKey, cipher: seed.keptCipher });
                    tx.objectStore("vault_entries").put({ localKey: seed.staleLocalKey, cipher: seed.staleCipher });
                    tx.oncomplete = () => resolve();
                    tx.onerror = () => reject(tx.error);
                    tx.onabort = () => reject(tx.error);
                });
            } finally {
                db.close();
            }
        }, {
            email: DEFAULT_EMAIL,
            configCipher: cfgFile.content,
            settingsCipher: setFile.content,
            manifestCipher: v2ManifestCipher,
            keptLocalKey: v2KeptLocalKey,
            keptCipher: keptFile.content,
            staleLocalKey: v2StaleLocalKey,
            staleCipher: v2StaleCipher,
        });

        // Reload app offline -> real Chromium upgrades enotesmgr-vault from v2 to v5 losslessly!
        drive.offline = true;
        drive.gisOffline = true;
        await page.reload();
        await page.waitForSelector("#mp-offline-badge");

        const upgradeInfo = await page.evaluate(async () => {
            const db = await new Promise((resolve, reject) => {
                const req = indexedDB.open("enotesmgr-vault");
                req.onsuccess = () => resolve(req.result);
                req.onerror = () => reject(req.error);
            });
            try {
                return { version: db.version, stores: Array.from(db.objectStoreNames).sort() };
            } finally {
                db.close();
            }
        });
        ok(
            upgradeInfo.version === 5 &&
            upgradeInfo.stores.length === 9 &&
            ["device_key", "device_meta", "edit_drafts", "lockout_state", "offline_outbox", "vault_entries", "vault_manifest", "vault_prefs", "webauthn_keys"]
                .every((s) => upgradeInfo.stores.includes(s)),
            `real Chromium upgraded IndexedDB v2 -> v5 losslessly with all 9 stores (v=${upgradeInfo.version})`
        );

        // Unlock upgraded v2 vault offline & verify untagged v2 entry decrypts cleanly
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();
        await page.selectOption("#file-select", "v2-kept");
        await status();
        ok(
            (await page.textContent("#editor")).includes("V2 preserved body 1234"),
            "v2 -> v5 upgraded vault unlocks offline and decrypts untagged v2 entry cleanly"
        );

        // Guard IDBObjectStore.prototype.getAll on vault_entries so ANY regression throws immediately!
        await page.evaluate(() => {
            window.__vaultEntriesGetAllCalls = 0;
            const origGetAll = IDBObjectStore.prototype.getAll;
            IDBObjectStore.prototype.getAll = function (...args) {
                if (this && this.name === "vault_entries") {
                    window.__vaultEntriesGetAllCalls++;
                    throw new DOMException("store.getAll must never be called on vault_entries", "DataError");
                }
                return origGetAll.apply(this, args);
            };
        });

        // Connect & Sync online on the upgraded v2->v4 vault:
        // must reuse v2-kept, download v2-new (with byteLength), and GC stale untagged v2 entry via streaming cursor!
        drive.offline = false;
        drive.gisOffline = false;
        await page.click("#btn-sync-offline");
        await page.waitForFunction(
            () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
            null,
            { timeout: 15000 }
        );
        await status();

        // Also open Settings to exercise getCachedVaultStats() via streaming cursor
        await page.click("#btn-settings");
        await page.waitForFunction(() => {
            const t = document.getElementById("hygiene-offline")?.textContent || "";
            return t.includes("2 cached notes");
        }, null, { timeout: 15000 });
        await page.click("#set-cancel");
        await onMain(page);
        await status();

        {
            const getAllCalls = await page.evaluate(() => window.__vaultEntriesGetAllCalls || 0);
            const dump = await dumpVaultIdb(page);
            const entryKeys = dump.vault_entries.map((e) => e.key);
            const newEntryRec = dump.vault_entries.find((e) => e.key !== v2KeptLocalKey);
            ok(
                getAllCalls === 0 &&
                dump.vault_entries.length === 2 &&
                entryKeys.includes(v2KeptLocalKey) &&
                !entryKeys.includes(v2StaleLocalKey) &&
                typeof newEntryRec?.value?.byteLength === "number" &&
                newEntryRec.value.byteLength > 0,
                "v2 -> v4 sync + Settings stats used streaming cursor GC (0 getAll() calls on vault_entries, stale v2 entry removed, byteLength persisted)"
            );
        }

        // 10b. Transient HTTP 503 retry + stray Google-Apps folder/doc skip during online login sync
        const strayFolderId = "stray-entries-folder-1";
        const strayDocId = "stray-entries-doc-1";
        const retryNoteId = "retry-note-503-id";
        const retryNoteContent = C.encryptVerified("<div>Recovered cleanly after 503 retry!</div>", FP2);
        drive.set(strayFolderId, {
            id: strayFolderId,
            name: "AccidentalSubfolder",
            mimeType: "application/vnd.google-apps.folder",
            parents: [entriesFolder.id],
            content: "",
            modifiedTime: new Date().toISOString(),
        });
        drive.set(strayDocId, {
            id: strayDocId,
            name: "AccidentalGoogleDoc",
            mimeType: "application/vnd.google-apps.document",
            parents: [entriesFolder.id],
            content: "",
            modifiedTime: new Date().toISOString(),
        });
        drive.set(retryNoteId, {
            id: retryNoteId,
            name: "retry-note",
            mimeType: "text/plain",
            parents: [entriesFolder.id],
            appProperties: { FileType: "richtext", CreationMethod: "new" },
            content: retryNoteContent,
            modifiedTime: new Date().toISOString(),
            size: String(Buffer.byteLength(retryNoteContent, "utf8")),
            md5Checksum: crypto.createHash("md5").update(retryNoteContent).digest("hex"),
        });

        await page.click("#btn-logout");
        await page.waitForSelector("#mp-google-signin");
        await page.click("#mp-google-signin");
        await page.waitForSelector("#login-btn");

        const logBeforeRetry = driveLog.length;
        try {
            global.slowDownloads = { "retry-note": ["fail:503"] };
            await login(page);
            await page.waitForFunction(() => document.getElementById("mp-trust-device")?.checked === true);
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await status();
        } finally {
            global.slowDownloads = null;
        }

        const retryLogs = driveLog.slice(logBeforeRetry);
        const retryDownloadHits = retryLogs.filter((l) => l.includes(`/files/${retryNoteId}?alt=media`)).length;
        const attemptedStrayDownloads = retryLogs.filter(
            (l) => l.includes(`/files/${strayFolderId}?alt=media`) || l.includes(`/files/${strayDocId}?alt=media`)
        ).length;
        const sawIncompleteModal = (await modal(page, "Offline sync incomplete").count()) > 0;
        const dumpAfterRetry = await dumpVaultIdb(page);
        ok(
            !sawIncompleteModal &&
            retryDownloadHits === 2 &&
            attemptedStrayDownloads === 0 &&
            dumpAfterRetry.vault_entries.length === 3,
            `transient HTTP 503 auto-retried (${retryDownloadHits} attempts) and stray Google-Apps folder/doc skipped cleanly (0 incomplete alerts, 3 cached entries)`
        );

        // Verify retry-note is readable offline
        drive.offline = true;
        drive.gisOffline = true;
        await page.reload();
        await page.waitForSelector("#mp-offline-badge");
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();
        await page.selectOption("#file-select", "retry-note");
        await status();
        ok(
            (await page.textContent("#editor")).includes("Recovered cleanly after 503 retry!"),
            "offline unlock reads note synced via automatic 503 retry"
        );

        // Clean up stray Google-Apps items before 10c
        drive.delete(strayFolderId);
        drive.delete(strayDocId);

        // 10c. Fatal mid-sync failure (HTTP 403) rolls back newly written partial blobs (0 orphans)
        // AND zero-progress persistent HTTP 503 failure fails loudly after 3 retries with zero-secret safe diagnostics.
        drive.offline = false;
        drive.gisOffline = false;
        const keysBeforeAbort = (await dumpVaultIdb(page)).vault_entries.map((e) => e.key).sort();

        const partialOkId = "partial-ok-note-id";
        const partialOkContent = C.encryptVerified("<div>Partial note that must roll back</div>", FP2);
        const failingNoteName = "secret-failing-note-DO-NOT-LEAK";
        const failingNoteId = "persistent-503-note-id";
        const failingNoteContent = C.encryptVerified("<div>TopSecretBody999</div>", FP2);
        drive.set(partialOkId, {
            id: partialOkId,
            name: "partial-ok-note",
            mimeType: "text/plain",
            parents: [entriesFolder.id],
            appProperties: { FileType: "richtext", CreationMethod: "new" },
            content: partialOkContent,
            modifiedTime: new Date().toISOString(),
            size: String(Buffer.byteLength(partialOkContent, "utf8")),
            md5Checksum: crypto.createHash("md5").update(partialOkContent).digest("hex"),
        });
        drive.set(failingNoteId, {
            id: failingNoteId,
            name: failingNoteName,
            mimeType: "text/plain",
            parents: [entriesFolder.id],
            appProperties: { FileType: "richtext", CreationMethod: "new" },
            content: failingNoteContent,
            modifiedTime: new Date().toISOString(),
            size: String(Buffer.byteLength(failingNoteContent, "utf8")),
            md5Checksum: crypto.createHash("md5").update(failingNoteContent).digest("hex"),
        });

        await page.click("#btn-logout");
        await page.waitForSelector("#mp-google-signin");
        await page.click("#mp-google-signin");
        await page.waitForSelector("#login-btn");

        let fatalAlertText = "";
        try {
            global.slowDownloads = { [failingNoteName]: ["fail:403"] };
            await login(page);
            await page.waitForFunction(() => document.getElementById("mp-trust-device")?.checked === true);
            await unlockInput(page, MASTER_PW);
            const incModal = modal(page, "Offline sync incomplete");
            await incModal.waitFor({ timeout: 20000 });
            fatalAlertText = await incModal.textContent();
            await clickModal(page, "Offline sync incomplete", "OK");
            await onMain(page);
            await status();
        } finally {
            global.slowDownloads = null;
        }

        const keysAfterAbort403 = (await dumpVaultIdb(page)).vault_entries.map((e) => e.key).sort();
        const forbiddenDiagSecrets = [
            MASTER_PW, FP2, DEFAULT_EMAIL, failingNoteName, "partial-ok-note", "TopSecretBody999", "injected failure",
        ];
        const leakedDiag403 = forbiddenDiagSecrets.filter((s) => fatalAlertText.includes(s));
        ok(
            JSON.stringify(keysAfterAbort403) === JSON.stringify(keysBeforeAbort),
            `fatal mid-sync HTTP 403 rolled back partial newly written blobs (0 orphan leaks; entries=${keysAfterAbort403.length})`
        );
        ok(
            fatalAlertText.includes("Could not finish syncing") &&
            fatalAlertText.includes("Settings") &&
            fatalAlertText.includes("HTTP 403") &&
            fatalAlertText.includes("step: download") &&
            leakedDiag403.length === 0,
            `Offline sync incomplete modal displays safe diagnostic (HTTP 403, step: download) with zero secret leakage` +
            (leakedDiag403.length ? " LEAKED: " + leakedDiag403.join(",") : "")
        );

        // Zero-progress persistent HTTP 503 (sole uncached file fails all 4 attempts -> rolls back & alerts HTTP 503)
        drive.delete(partialOkId);
        await page.click("#btn-logout");
        await page.waitForSelector("#mp-google-signin");
        await page.click("#mp-google-signin");
        await page.waitForSelector("#login-btn");

        let incompleteAlertText = "";
        try {
            global.slowDownloads = { [failingNoteName]: ["fail:503", "fail:503", "fail:503", "fail:503"] };
            await login(page);
            await page.waitForFunction(() => document.getElementById("mp-trust-device")?.checked === true);
            await unlockInput(page, MASTER_PW);
            const incModal = modal(page, "Offline sync incomplete");
            await incModal.waitFor({ timeout: 25000 });
            incompleteAlertText = await incModal.textContent();
            await clickModal(page, "Offline sync incomplete", "OK");
            await onMain(page);
            await status();
        } finally {
            global.slowDownloads = null;
        }

        const keysAfterAbort = (await dumpVaultIdb(page)).vault_entries.map((e) => e.key).sort();
        const leakedDiag = forbiddenDiagSecrets.filter((s) => incompleteAlertText.includes(s));
        ok(
            JSON.stringify(keysAfterAbort) === JSON.stringify(keysBeforeAbort),
            `zero-progress persistent HTTP 503 preserved prior vault with 0 orphan leaks (entries=${keysAfterAbort.length})`
        );
        ok(
            incompleteAlertText.includes("Could not finish syncing") &&
            incompleteAlertText.includes("Settings") &&
            incompleteAlertText.includes("HTTP 503") &&
            incompleteAlertText.includes("step: download") &&
            leakedDiag.length === 0,
            `Offline sync incomplete modal displays safe diagnostic (HTTP 503, step: download) with zero secret leakage` +
            (leakedDiag.length ? " LEAKED: " + leakedDiag.join(",") : "")
        );
    }

    console.log("11. Main-screen 1-tap #btn-sync-offline (untrusted, trusted, fault paths, offline) & strict 360x640 + 1280x800 UI geometry");
    {
        const assertMainUiGeometry = async (targetPage, label, { expectOffline = false, expectEdit = false, checkEditorScroll = false } = {}) => {
            const report = await targetPage.evaluate(({ expectOffline, expectEdit, checkEditorScroll }) => {
                const vw = window.innerWidth;
                const docScrollW = document.documentElement.scrollWidth;
                const issues = [];

                if (docScrollW > vw) {
                    issues.push(`page horizontal overflow: scrollWidth=${docScrollW} > vw=${vw}`);
                }

                // Header brand title vs header-actions non-overlap & fit
                const titleEl = document.querySelector(".app-header .brand-title");
                const actionsEl = document.querySelector(".header-actions");
                if (!titleEl || !actionsEl) {
                    issues.push("missing .brand-title or .header-actions");
                } else {
                    const tr = titleEl.getBoundingClientRect();
                    const ar = actionsEl.getBoundingClientRect();
                    if (titleEl.scrollWidth > titleEl.clientWidth + 1) {
                        issues.push(`brand-title clipped: scrollW=${titleEl.scrollWidth} > clientW=${titleEl.clientWidth}`);
                    }
                    const headerNoOverlap =
                        tr.right <= ar.left + 0.5 ||
                        tr.bottom <= ar.top + 0.5 ||
                        ar.bottom <= tr.top + 0.5;
                    if (!headerNoOverlap) {
                        issues.push(`brand-title overlaps header-actions: titleRight=${Math.round(tr.right)} actionsLeft=${Math.round(ar.left)}`);
                    }
                    if (ar.right > vw + 1) {
                        issues.push(`header-actions clipped right: ${Math.round(ar.right)} > ${vw}`);
                    }
                }

                const isVisible = (el) => {
                    if (!el || el.hidden) return false;
                    let cur = el;
                    while (cur && cur !== document.body) {
                        if (cur.hidden) return false;
                        const cs = getComputedStyle(cur);
                        if (cs.display === "none" || cs.visibility === "hidden") return false;
                        cur = cur.parentElement;
                    }
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0;
                };

                const findHorizScrollAncestor = (el) => {
                    let cur = el.parentElement;
                    while (cur && cur !== document.documentElement) {
                        const cs = getComputedStyle(cur);
                        if ((cs.overflowX === "auto" || cs.overflowX === "scroll") && cur.scrollWidth > cur.clientWidth + 1) {
                            return cur;
                        }
                        cur = cur.parentElement;
                    }
                    return null;
                };

                const describeEl = (el) =>
                    `${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}${el.dataset && el.dataset.cmd ? `[data-cmd=${el.dataset.cmd}]` : ""}`;

                // Required controls must be present and visible
                const requiredIds = [
                    "btn-sync-offline", "btn-settings", "btn-more", "btn-lock", "btn-logout",
                    "file-select", "tb-search", "tb-refresh", "tb-new", "tb-upload",
                    "tb-download", "tb-save", "tb-rename", "tb-new-sensitive", "tb-upload-sensitive",
                    "tb-delete", "btn-edit-toggle",
                ];
                if (expectOffline) {
                    const bar = document.getElementById("offline-bar");
                    if (!bar || !bar.hidden) issues.push("expected #offline-bar hidden in clutter-free offline mode");
                }
                for (const id of requiredIds) {
                    const el = document.getElementById(id);
                    if (!isVisible(el)) issues.push(`required control not visible: #${id}`);
                }
                if (expectEdit) {
                    const fmtBar = document.getElementById("editor-format-controls");
                    if (!isVisible(fmtBar)) issues.push("expected #editor-format-controls visible in Edit mode");
                }

                // Check EVERY visible control across header, toolbar, editor-toolbar, offline-bar
                const controlSelector = ".app-header button, .toolbar button, .toolbar select, .editor-toolbar button, .offline-bar button";
                const visibleControls = [...document.querySelectorAll(controlSelector)].filter(isVisible);
                const byParent = new Map();

                for (const el of visibleControls) {
                    const r = el.getBoundingClientRect();
                    const tag = describeEl(el);
                    if (r.width < 24 - 0.5 || r.height < 24 - 0.5) {
                        issues.push(`control too small (<24x24): ${tag} (${Math.round(r.width)}x${Math.round(r.height)})`);
                    }
                    const scroller = findHorizScrollAncestor(el);
                    if (scroller) {
                        const sr = scroller.getBoundingClientRect();
                        if (sr.left < -0.5 || sr.right > vw + 1) {
                            issues.push(`scroll container clipped: ${describeEl(scroller)} left=${Math.round(sr.left)} right=${Math.round(sr.right)} vw=${vw}`);
                        }
                        const contentRight = r.right - sr.left + scroller.scrollLeft;
                        if (scroller.scrollWidth + 1 < contentRight) {
                            issues.push(`control exceeds scrollWidth: ${tag} contentRight=${Math.round(contentRight)} scrollW=${scroller.scrollWidth}`);
                        }
                    } else {
                        if (r.left < -0.5 || r.right > vw + 1) {
                            issues.push(`control clipped horizontally: ${tag} left=${Math.round(r.left)} right=${Math.round(r.right)} vw=${vw}`);
                        }
                    }
                    const parent = el.parentElement;
                    if (parent) {
                        if (!byParent.has(parent)) byParent.set(parent, []);
                        byParent.get(parent).push({ el, tag, r });
                    }
                }

                // Zero overlapping siblings in any row/container
                for (const [, group] of byParent.entries()) {
                    for (let i = 0; i < group.length; i++) {
                        for (let j = i + 1; j < group.length; j++) {
                            const a = group[i], b = group[j];
                            const separated =
                                a.r.right <= b.r.left + 0.5 ||
                                b.r.right <= a.r.left + 0.5 ||
                                a.r.bottom <= b.r.top + 0.5 ||
                                b.r.bottom <= a.r.top + 0.5;
                            if (!separated) {
                                issues.push(
                                    `siblings overlap: ${a.tag} (${Math.round(a.r.left)},${Math.round(a.r.top)}-${Math.round(a.r.right)},${Math.round(a.r.bottom)}) vs ${b.tag} (${Math.round(b.r.left)},${Math.round(b.r.top)}-${Math.round(b.r.right)},${Math.round(b.r.bottom)})`
                                );
                            }
                        }
                    }
                }

                // Optional vertical + horizontal scroll verification inside #editor
                let scrollSummary = "";
                if (checkEditorScroll) {
                    const ed = document.getElementById("editor");
                    if (!ed || !isVisible(ed)) {
                        issues.push("#editor not visible for scroll check");
                    } else {
                        const prevTop = ed.scrollTop;
                        const prevLeft = ed.scrollLeft;
                        const canV = ed.scrollHeight > ed.clientHeight;
                        const canH = ed.scrollWidth > ed.clientWidth;
                        ed.scrollTop = 40;
                        ed.scrollLeft = 40;
                        const movedV = ed.scrollTop > 0;
                        const movedH = ed.scrollLeft > 0;
                        ed.scrollTop = prevTop;
                        ed.scrollLeft = prevLeft;
                        scrollSummary = ` vScroll=${canV && movedV} hScroll=${canH && movedH}`;
                        if (!canV || !movedV) {
                            issues.push(`#editor vertical scroll failed (scrollH=${ed.scrollHeight}, clientH=${ed.clientHeight})`);
                        }
                        if (!canH || !movedH) {
                            issues.push(`#editor horizontal scroll failed (scrollW=${ed.scrollWidth}, clientW=${ed.clientWidth})`);
                        }
                        if (document.documentElement.scrollWidth > vw) {
                            issues.push(`wide #editor content leaked page overflow (docScrollW=${document.documentElement.scrollWidth} > vw=${vw})`);
                        }
                    }
                }

                return {
                    vw,
                    vh: window.innerHeight,
                    checkedCount: visibleControls.length,
                    scrollSummary,
                    issues,
                };
            }, { expectOffline, expectEdit, checkEditorScroll });

            ok(
                report.issues.length === 0,
                `geometry ${report.vw}x${report.vh} [${label}]: ${report.checkedCount} visible controls >=24x24, 0 clips, 0 overlaps${report.scrollSummary}` +
                (report.issues.length ? " ISSUES: " + report.issues.join(" | ") : "")
            );
        };

        // Start a clean account on desktop (1280x800) — initially UNTRUSTED
        await page.setViewportSize({ width: 1280, height: 800 });
        drive.clear();
        drive.offline = false;
        drive.gisOffline = false;
        await page.evaluate(async () => {
            await new Promise((resolve) => {
                const req = indexedDB.deleteDatabase("enotesmgr-vault");
                req.onsuccess = () => resolve();
                req.onerror = () => resolve();
                req.onblocked = () => resolve();
            });
        });
        await page.reload();
        await page.waitForSelector("#login-btn");
        await login(page);
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);
        await status();

        const FP3 = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
        const entriesFolder3 = folderByName("Entries");

        // Seed a rich note with 2 headings + tall content + wide <pre> line to test BOTH vertical & horizontal scrolling
        const tallLines = Array.from({ length: 45 }, (_, i) => `<div>Line ${i + 1}: geometry &amp; scroll check content</div>`).join("");
        const scrollNoteHtml = `<h2>Section One</h2>${tallLines}<h2>Section Two</h2><pre class="mono-block">${"WIDE_TOKEN_".repeat(25)}</pre>`;
        const scrollNoteCipher = C.encryptVerified(scrollNoteHtml, FP3);
        drive.set("geom-scroll-note-id", {
            id: "geom-scroll-note-id",
            name: "Geometry-Scroll-Note",
            mimeType: "text/plain",
            parents: [entriesFolder3.id],
            appProperties: { FileType: "richtext", CreationMethod: "new" },
            content: scrollNoteCipher,
            modifiedTime: new Date().toISOString(),
            size: String(Buffer.byteLength(scrollNoteCipher, "utf8")),
            md5Checksum: crypto.createHash("md5").update(scrollNoteCipher).digest("hex"),
        });

        // Refresh list by logging out and back in UNTRUSTED
        await logout(page);
        await login(page);
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();
        await page.selectOption("#file-select", "Geometry-Scroll-Note");
        await status();

        // 11a. Desktop 1280x800 strict geometry (Read-Only + Edit mode)
        await assertMainUiGeometry(page, "Desktop Online Read-Only", { checkEditorScroll: true });
        await page.click("#btn-edit-toggle");
        await page.waitForSelector("#editor-format-controls:not([hidden])");
        await assertMainUiGeometry(page, "Desktop Online Edit Mode", { expectEdit: true, checkEditorScroll: true });
        await page.click("#btn-edit-toggle");
        await page.waitForSelector("#editor-format-controls", { state: "hidden" });

        // 11b. Online + Untrusted: Cancel keeps untrusted & IDB empty; Confirm trusts + syncs vault
        {
            const btnInfo = await page.evaluate(() => {
                const b = document.getElementById("btn-sync-offline");
                return {
                    ariaLabel: b?.getAttribute("aria-label"),
                    ariaBusy: b?.getAttribute("aria-busy"),
                    title: b?.title,
                    hasSvg: Boolean(b && b.querySelector("svg")),
                };
            });
            ok(
                btnInfo.ariaLabel === "Sync offline vault" &&
                btnInfo.ariaBusy === "false" &&
                btnInfo.hasSvg &&
                /trust/i.test(btnInfo.title || ""),
                `#btn-sync-offline renders inline SVG with aria-label="Sync offline vault", aria-busy="false", and untrusted title hint ("${btnInfo.title}")`
            );
        }

        await page.click("#btn-sync-offline");
        await modal(page, "Trust this device and sync your encrypted offline vault").waitFor({ timeout: 5000 });
        await clickModal(page, "Trust this device and sync your encrypted offline vault", "Cancel");
        ok(
            isVaultEmpty(await dumpVaultIdb(page)),
            "online + untrusted: cancelling #btn-sync-offline confirmation leaves IndexedDB empty and device untrusted"
        );

        await page.click("#btn-sync-offline");
        await modal(page, "Trust this device and sync your encrypted offline vault").waitFor({ timeout: 5000 });
        await clickModal(page, "Trust this device and sync your encrypted offline vault", "OK");
        await page.waitForFunction(() => {
            const b = document.getElementById("btn-sync-offline");
            return Boolean(b && !b.disabled && b.getAttribute("aria-busy") === "false" && b.classList.contains("is-trusted-sync"));
        }, null, { timeout: 15000 });
        await status();
        {
            const dump = await dumpVaultIdb(page);
            ok(
                dump.device_meta.length === 1 &&
                typeof dump.device_meta[0].value.lastSyncAt === "number" &&
                dump.vault_entries.length === 1,
                `online + untrusted: confirming #btn-sync-offline trusted device and synced 1 note into IndexedDB`
            );
        }

        // 11c. Online + Trusted: live busy/spinning state, updates lastSyncAt, pulls new remote note, preserves unsaved editor buffer!
        const oldSyncTs = Date.now() - 600_000;
        await setDeviceLastSyncAt(page, oldSyncTs);
        const remoteSyncNoteCipher = C.encryptVerified("<div>Synced via main-screen 1-tap icon 8822</div>", FP3);
        drive.set("main-sync-remote-id", {
            id: "main-sync-remote-id",
            name: "main-sync-remote-note",
            mimeType: "text/plain",
            parents: [entriesFolder3.id],
            appProperties: { FileType: "richtext", CreationMethod: "new" },
            content: remoteSyncNoteCipher,
            modifiedTime: new Date().toISOString(),
            size: String(Buffer.byteLength(remoteSyncNoteCipher, "utf8")),
            md5Checksum: crypto.createHash("md5").update(remoteSyncNoteCipher).digest("hex"),
        });

        // Open Geometry-Scroll-Note in Edit mode and type an unsaved edit to prove sync never wipes unsaved edits
        await page.click("#btn-edit-toggle");
        await page.waitForSelector("#editor-format-controls:not([hidden])");
        await page.click("#editor");
        await page.keyboard.type("UNSAVED_EDITOR_BUFFER_42 ");

        let sawBusyState = false;
        let sawCompletionToast = false;
        try {
            global.slowDownloads = { "main-sync-remote-note": [250] };
            const clickPromise = page.click("#btn-sync-offline");
            // Observe busy/disabled/aria-busy="true"/spinning state while download is in-flight
            await page.waitForFunction(() => {
                const b = document.getElementById("btn-sync-offline");
                return Boolean(b && b.disabled && b.getAttribute("aria-busy") === "true" && b.classList.contains("is-syncing"));
            }, null, { timeout: 5000 });
            sawBusyState = true;
            await clickPromise;
            // Observe completion toast text before flashStatus auto-hides
            await page.waitForFunction(() => {
                const t = document.querySelector(".status-overlay .status-text")?.textContent || "";
                return t.includes("Offline vault synced");
            }, null, { timeout: 15000 });
            sawCompletionToast = true;
            await page.waitForFunction(() => {
                const b = document.getElementById("btn-sync-offline");
                return Boolean(b && !b.disabled && b.getAttribute("aria-busy") === "false");
            }, null, { timeout: 15000 });
            await status();
        } finally {
            global.slowDownloads = null;
        }
        {
            const dump = await dumpVaultIdb(page);
            const newLastSync = dump.device_meta[0]?.value?.lastSyncAt || 0;
            const hasRemoteOpt = await page.evaluate(() =>
                [...document.querySelectorAll("#file-select option")].some((o) => o.value === "main-sync-remote-note")
            );
            const preservedUnsaved = (await page.textContent("#editor")).includes("UNSAVED_EDITOR_BUFFER_42");
            ok(
                sawBusyState &&
                sawCompletionToast &&
                newLastSync > oldSyncTs &&
                dump.vault_entries.length === 2 &&
                hasRemoteOpt &&
                preservedUnsaved,
                `online + trusted: #btn-sync-offline showed aria-busy/spinning state, updated lastSyncAt, synced new remote note (2 entries), showed completion toast, and preserved unsaved editor buffer`
            );
        }
        // Discard unsaved test edit cleanly to return to Read-Only
        await page.click("#btn-edit-toggle");
        await clickModal(page, "unsaved changes", "Discard");
        await status();

        // 11d. Online + Trusted Fault Paths: partial HTTP 503 failure & fatal HTTP 403 failure (zero secret leaks!)
        const partialGoodCipher = C.encryptVerified("<div>Partial good note 3311</div>", FP3);
        const failSecretName = "main-sync-secret-DO-NOT-LEAK";
        const failSecretCipher = C.encryptVerified("<div>SuperSecretPayload4455</div>", FP3);
        drive.set("main-sync-partial-good-id", {
            id: "main-sync-partial-good-id",
            name: "main-sync-partial-good",
            mimeType: "text/plain",
            parents: [entriesFolder3.id],
            appProperties: { FileType: "richtext", CreationMethod: "new" },
            content: partialGoodCipher,
            modifiedTime: new Date().toISOString(),
            size: String(Buffer.byteLength(partialGoodCipher, "utf8")),
            md5Checksum: crypto.createHash("md5").update(partialGoodCipher).digest("hex"),
        });
        drive.set("main-sync-fail-secret-id", {
            id: "main-sync-fail-secret-id",
            name: failSecretName,
            mimeType: "text/plain",
            parents: [entriesFolder3.id],
            appProperties: { FileType: "richtext", CreationMethod: "new" },
            content: failSecretCipher,
            modifiedTime: new Date().toISOString(),
            size: String(Buffer.byteLength(failSecretCipher, "utf8")),
            md5Checksum: crypto.createHash("md5").update(failSecretCipher).digest("hex"),
        });

        let partialSyncText = "";
        try {
            global.slowDownloads = { [failSecretName]: ["fail:503", "fail:503", "fail:503", "fail:503"] };
            await page.click("#btn-sync-offline");
            const pModal = modal(page, "Offline sync partially complete");
            await pModal.waitFor({ timeout: 25000 });
            partialSyncText = await pModal.textContent();
            await clickModal(page, "Offline sync partially complete", "OK");
            await status();
        } finally {
            global.slowDownloads = null;
        }
        {
            const dump = await dumpVaultIdb(page);
            const btnRecovered = await page.evaluate(() => {
                const b = document.getElementById("btn-sync-offline");
                return Boolean(b && !b.disabled && b.getAttribute("aria-busy") === "false");
            });
            const leaked = [MASTER_PW, FP3, DEFAULT_EMAIL, failSecretName, "SuperSecretPayload4455"].filter((s) =>
                partialSyncText.includes(s)
            );
            ok(
                dump.vault_entries.length === 3 &&
                partialSyncText.includes("3/4") &&
                partialSyncText.includes("HTTP 503") &&
                leaked.length === 0 &&
                btnRecovered,
                `#btn-sync-offline partial HTTP 503 committed 3/4 notes, displayed safe alert (0 leaks), and re-enabled button`
            );
        }

        // Fatal HTTP 403 on sole remaining uncached note -> "Offline sync failed" safe diagnostic, vault preserved
        let fatalMainSyncText = "";
        try {
            global.slowDownloads = { [failSecretName]: ["fail:403"] };
            await page.click("#btn-sync-offline");
            const fModal = modal(page, "Offline sync failed");
            await fModal.waitFor({ timeout: 15000 });
            fatalMainSyncText = await fModal.textContent();
            await clickModal(page, "Offline sync failed", "OK");
            await status();
        } finally {
            global.slowDownloads = null;
        }
        {
            const dump = await dumpVaultIdb(page);
            const btnRecovered = await page.evaluate(() => {
                const b = document.getElementById("btn-sync-offline");
                return Boolean(b && !b.disabled && b.getAttribute("aria-busy") === "false");
            });
            const leaked = [MASTER_PW, FP3, DEFAULT_EMAIL, failSecretName, "SuperSecretPayload4455"].filter((s) =>
                fatalMainSyncText.includes(s)
            );
            ok(
                dump.vault_entries.length === 3 &&
                fatalMainSyncText.includes("HTTP 403") &&
                fatalMainSyncText.includes("step: download") &&
                leaked.length === 0 &&
                btnRecovered,
                `#btn-sync-offline fatal HTTP 403 preserved 3 cached entries, displayed safe alert (0 leaks), and re-enabled button`
            );
        }
        drive.delete("main-sync-fail-secret-id");

        // 11e. Offline mode: desktop 1280x800 geometry + clicking #btn-sync-offline triggers Connect & Sync Google!
        drive.offline = true;
        drive.gisOffline = true;
        await page.reload();
        await page.waitForSelector("#mp-offline-badge");
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();

        await page.selectOption("#file-select", "main-sync-remote-note");
        await status();
        ok(
            (await page.textContent("#editor")).includes("Synced via main-screen 1-tap icon 8822"),
            "note cached via #btn-sync-offline decrypts cleanly 100% offline"
        );
        await page.selectOption("#file-select", "Geometry-Scroll-Note");
        await status();
        await assertMainUiGeometry(page, "Desktop Offline Mode", { expectOffline: true, checkEditorScroll: true });
        ok(
            await page.evaluate(() => document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync") === true),
            "offline mode applies .is-offline-sync visual indicator on #btn-sync-offline"
        );

        // Come back online, apply a remote edit on Drive, click #btn-sync-offline -> must trigger Connect & Sync Google!
        drive.offline = false;
        drive.gisOffline = false;
        const remoteUpdatedCipher = C.encryptVerified("<div>Synced via main-screen 1-tap icon 8822 OFFLINE_RECONNECT_OK</div>", FP3);
        const remNote = drive.get("main-sync-remote-id");
        remNote.content = remoteUpdatedCipher;
        remNote.modifiedTime = new Date(Date.now() + 60_000).toISOString();
        remNote.size = String(Buffer.byteLength(remoteUpdatedCipher, "utf8"));
        remNote.md5Checksum = crypto.createHash("md5").update(remoteUpdatedCipher).digest("hex");

        await page.selectOption("#file-select", "main-sync-remote-note");
        await status();
        await page.click("#btn-sync-offline");
        await page.waitForFunction(
            () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
            null,
            { timeout: 15000 }
        );
        await status();
        ok(
            !(await page.isDisabled("#tb-new")) &&
            (await page.textContent("#editor")).includes("OFFLINE_RECONNECT_OK"),
            "offline: clicking #btn-sync-offline triggered Connect & Sync Google, upgraded to online Read/Write, and pulled remote edit"
        );

        // 11f. Real Narrow Mobile 360x640 (touch + isMobile) Full Geometry + #btn-sync-offline Verification!
        const mobilePage = await newPage(browser, {
            viewport: { width: 360, height: 640 },
            isMobile: true,
            hasTouch: true,
        });
        const mobilePageErrors = [];
        mobilePage.on("pageerror", (e) => mobilePageErrors.push(e.message));
        const mobileStatus = () =>
            mobilePage.waitForFunction(() => {
                const s = document.querySelector(".status-overlay");
                return !s || s.style.display === "none";
            });

        await login(mobilePage);
        await unlockInput(mobilePage, MASTER_PW);
        await onMain(mobilePage);
        await mobileStatus();
        await mobilePage.selectOption("#file-select", "Geometry-Scroll-Note");
        await mobileStatus();

        // Mobile 360x640 Online Read-Only geometry + vertical/horizontal editor scroll
        await assertMainUiGeometry(mobilePage, "Mobile 360x640 Online Read-Only", { checkEditorScroll: true });

        // Mobile 360x640 Online Edit Mode geometry (horizontal-scrolling format bar + editor scroll)
        await mobilePage.click("#btn-edit-toggle");
        await mobilePage.waitForSelector("#editor-format-controls:not([hidden])");
        await assertMainUiGeometry(mobilePage, "Mobile 360x640 Online Edit Mode", { expectEdit: true, checkEditorScroll: true });
        await mobilePage.click("#btn-edit-toggle");
        await mobilePage.waitForSelector("#editor-format-controls", { state: "hidden" });

        // Mobile 360x640 Travel Mode pill + geometry check
        await mobilePage.click("#btn-more");
        await mobilePage.click("#menu-shoulder-surfing");
        await mobilePage.waitForSelector("#shoulder-surfing-pill:not([hidden])");
        await assertMainUiGeometry(mobilePage, "Mobile 360x640 Travel Mode Pill Active");
        await mobilePage.click("#shoulder-surfing-pill");

        // Mobile 360x640 tap #btn-sync-offline -> trust & sync -> reload offline -> geometry + reconnect via #btn-sync-offline!
        await mobilePage.click("#btn-sync-offline");
        await modal(mobilePage, "Trust this device and sync your encrypted offline vault").waitFor({ timeout: 5000 });
        await clickModal(mobilePage, "Trust this device and sync your encrypted offline vault", "OK");
        await mobilePage.waitForFunction(() => {
            const b = document.getElementById("btn-sync-offline");
            return Boolean(b && !b.disabled && b.getAttribute("aria-busy") === "false" && b.classList.contains("is-trusted-sync"));
        }, null, { timeout: 15000 });
        await mobileStatus();

        drive.offline = true;
        drive.gisOffline = true;
        await mobilePage.reload();
        await mobilePage.waitForSelector("#mp-offline-badge");
        await unlockInput(mobilePage, MASTER_PW);
        await onMain(mobilePage);
        await mobileStatus();
        await mobilePage.selectOption("#file-select", "Geometry-Scroll-Note");
        await mobileStatus();
        await assertMainUiGeometry(mobilePage, "Mobile 360x640 Offline Mode", { expectOffline: true, checkEditorScroll: true });

        // Reconnect from Mobile 360x640 by tapping #btn-sync-offline
        drive.offline = false;
        drive.gisOffline = false;
        await mobilePage.click("#btn-sync-offline");
        await mobilePage.waitForFunction(
            () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
            null,
            { timeout: 15000 }
        );
        await mobileStatus();
        ok(
            !(await mobilePage.isDisabled("#tb-new")) &&
            mobilePage.cspViolations.length === 0 &&
            mobilePageErrors.length === 0,
            "Mobile 360x640: #btn-sync-offline completed trust-sync, offline reload, and online reconnect with 0 CSP violations and 0 pageerrors" +
            (mobilePage.cspViolations.length ? " CSP:" + mobilePage.cspViolations[0] : "") +
            (mobilePageErrors.length ? " ERR:" + mobilePageErrors[0] : "")
        );
        await mobilePage.context().close();
    }

    console.log('12. Mobile Web "Download Native Android App" UI (Android, iOS, iPadOS & Desktop PC)');
    {
        const EXPECTED_APK_URL =
            "https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk";
        const EXPECTED_RELEASES_URL = "https://github.com/ddastoor/enotesmgr/releases/latest";
        const EXPECTED_APK_FILENAME = "eNotesMgr-release.apk";
        const ANDROID_MOBILE_UA =
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";
        const IPHONE_MOBILE_UA =
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";
        const IPADOS_DESKTOP_UA =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
        const DESKTOP_PC_UA =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

        const githubNetworkRequests = [];
        const androidSectionPageErrors = [];
        const androidSectionCspViolations = [];

        const waitStatus = (p) =>
            p.waitForFunction(() => {
                const s = document.querySelector(".status-overlay");
                return !s || s.style.display === "none";
            }, null, { timeout: 20000 });

        const openAndroidTestPage = async (opts, extraInitFn = null) => {
            const p = await newPage(browser, opts);
            p.on("pageerror", (e) => androidSectionPageErrors.push(e.message));
            await p.context().route("https://github.com/**", (route) => {
                githubNetworkRequests.push(route.request().url());
                return route.abort("blockedbyclient");
            });
            await p.addInitScript(() => {
                window.__androidApkClicks = [];
                const origClick = HTMLAnchorElement.prototype.click;
                HTMLAnchorElement.prototype.click = function (...args) {
                    const href = this.getAttribute("href") || this.href || "";
                    if (href.startsWith("https://github.com/")) {
                        window.__androidApkClicks.push({
                            href: this.href,
                            download: this.download,
                            rel: this.rel,
                            connected: this.isConnected,
                        });
                        return;
                    }
                    return origClick.apply(this, args);
                };
            });
            if (extraInitFn) {
                await p.addInitScript(extraInitFn);
            }
            await p.reload();
            await p.waitForSelector("#login-btn", { timeout: 15000 });
            return p;
        };

        const isExpectedApkClick = (clicks) =>
            Array.isArray(clicks) &&
            clicks.length === 1 &&
            clicks[0].href === EXPECTED_APK_URL &&
            clicks[0].download === EXPECTED_APK_FILENAME &&
            clicks[0].rel === "noopener noreferrer" &&
            clicks[0].connected === true;

        // 12A. Mobile Android (360x640, Android Chrome UA)
        drive.offline = false;
        drive.gisOffline = false;
        const androidPage = await openAndroidTestPage({
            viewport: { width: 360, height: 640 },
            userAgent: ANDROID_MOBILE_UA,
            isMobile: true,
            hasTouch: true,
        });
        try {
            // Login screen (online): visible, exact label, fits in 360px, click triggers exact APK anchor
            await androidPage.waitForSelector("#btn-login-download-android", { timeout: 10000 });
            const loginAudit = await androidPage.evaluate(() => {
                const btn = document.getElementById("btn-login-download-android");
                const rect = btn ? btn.getBoundingClientRect() : null;
                return {
                    visible: Boolean(btn && rect && rect.width > 0 && rect.height > 0),
                    text: btn ? btn.textContent.trim() : "",
                    fits360: Boolean(rect && rect.left >= 0 && rect.right <= 360),
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                };
            });
            ok(
                loginAudit.visible &&
                loginAudit.text === "Download Native Android App" &&
                loginAudit.fits360 &&
                loginAudit.noOverflow,
                `Android 360x640 Login: #btn-login-download-android visible ("${loginAudit.text}"), fits 360px with 0 horizontal overflow`
            );

            await androidPage.evaluate(() => { window.__androidApkClicks = []; });
            await androidPage.click("#btn-login-download-android");
            const loginClicks = await androidPage.evaluate(() => ({
                clicks: window.__androidApkClicks,
                leftoverAnchors: document.querySelectorAll('a[download="eNotesMgr-release.apk"]').length,
            }));
            ok(
                isExpectedApkClick(loginClicks.clicks) && loginClicks.leftoverAnchors === 0,
                "Android 360x640 Login online: clicking #btn-login-download-android triggers exact APK anchor (href/download/rel) and cleans DOM"
            );

            // Login screen while browser offline (context.setOffline(true))
            await androidPage.evaluate(() => { window.__androidApkClicks = []; });
            await androidPage.context().setOffline(true);
            await androidPage.click("#btn-login-download-android");
            const loginOffModal = modal(androidPage, "Connect to the internet");
            await loginOffModal.waitFor({ timeout: 10000 });
            const loginOffText = await loginOffModal.textContent();
            const loginOffClicks = await androidPage.evaluate(() => window.__androidApkClicks.length);
            ok(
                loginOffClicks === 0 &&
                loginOffText.includes("Offline") &&
                loginOffText.includes("Connect to the internet"),
                "Android 360x640 Login offline: blocks download and shows Offline alert modal"
            );
            await clickModal(androidPage, "Connect to the internet", "OK");
            await androidPage.context().setOffline(false);

            // Unlocked online on Mobile 360x640 (trusted so we can reload into offline mode next)
            await login(androidPage);
            await androidPage.check("#mp-trust-device");
            await unlockInput(androidPage, MASTER_PW);
            await onMain(androidPage);
            await waitStatus(androidPage);

            // Menu drawer (online)
            await androidPage.click("#btn-more");
            await androidPage.waitForSelector("#menu-download-android", { timeout: 10000 });
            const menuOnlineAudit = await androidPage.evaluate(() => {
                const sections = [...document.querySelectorAll(".drawer-section")].map((el) => el.textContent.trim());
                const btn = document.getElementById("menu-download-android");
                const rect = btn ? btn.getBoundingClientRect() : null;
                return {
                    hasAndroidSection: sections.includes("Android App"),
                    visible: Boolean(btn && rect && rect.width > 0 && rect.height > 0),
                    enabled: Boolean(btn && !btn.disabled),
                    text: btn ? btn.textContent.trim() : "",
                };
            });
            ok(
                menuOnlineAudit.hasAndroidSection &&
                menuOnlineAudit.visible &&
                menuOnlineAudit.enabled &&
                menuOnlineAudit.text === "Download Native Android App",
                'Android 360x640 Menu online: "Android App" section & enabled #menu-download-android visible'
            );

            await androidPage.evaluate(() => { window.__androidApkClicks = []; });
            await androidPage.click("#menu-download-android");
            const menuOnlineClicks = await androidPage.evaluate(() => ({
                clicks: window.__androidApkClicks,
                leftoverAnchors: document.querySelectorAll('a[download="eNotesMgr-release.apk"]').length,
            }));
            ok(
                isExpectedApkClick(menuOnlineClicks.clicks) && menuOnlineClicks.leftoverAnchors === 0,
                "Android 360x640 Menu online: clicking #menu-download-android triggers exact APK download anchor"
            );

            // Settings (online)
            await androidPage.click("#btn-settings");
            await androidPage.waitForSelector("#set-android-app-box", { timeout: 15000 });
            await waitStatus(androidPage);
            const settingsOnlineAudit = await androidPage.evaluate((expectedRelUrl) => {
                const box = document.getElementById("set-android-app-box");
                const btn = document.getElementById("btn-settings-download-android");
                const rel = document.getElementById("link-settings-android-releases");
                const steps = document.getElementById("set-android-install-steps");
                const hint = document.getElementById("set-android-offline-hint");
                const fits = (el) => {
                    if (!el) return false;
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0 && r.left >= 0 && r.right <= 360;
                };
                return {
                    boxFits: fits(box),
                    btnFits: fits(btn),
                    btnText: btn ? btn.textContent.trim() : "",
                    btnOfflineClass: Boolean(btn && btn.classList.contains("is-offline-disabled")),
                    btnDataOffline: btn ? btn.dataset.offline : undefined,
                    relFits: fits(rel),
                    relHref: rel ? rel.getAttribute("href") : "",
                    relTarget: rel ? rel.getAttribute("target") : "",
                    relRel: rel ? rel.getAttribute("rel") : "",
                    stepsFits: fits(steps),
                    stepCount: steps ? steps.querySelectorAll("li").length : 0,
                    hintHidden: Boolean(hint && hint.hidden),
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                    relMatches: Boolean(rel && rel.getAttribute("href") === expectedRelUrl),
                };
            }, EXPECTED_RELEASES_URL);
            ok(
                settingsOnlineAudit.boxFits &&
                settingsOnlineAudit.btnFits &&
                settingsOnlineAudit.btnText === "Download Native Android App" &&
                !settingsOnlineAudit.btnOfflineClass &&
                settingsOnlineAudit.btnDataOffline === undefined &&
                settingsOnlineAudit.relFits &&
                settingsOnlineAudit.relMatches &&
                settingsOnlineAudit.relTarget === "_blank" &&
                settingsOnlineAudit.relRel === "noopener noreferrer" &&
                settingsOnlineAudit.stepsFits &&
                settingsOnlineAudit.stepCount === 3 &&
                settingsOnlineAudit.hintHidden &&
                settingsOnlineAudit.noOverflow,
                "Android 360x640 Settings online: #set-android-app-box, button, releases link & 3 install steps visible, unclipped, 0 overflow, offline hint hidden"
            );

            await androidPage.evaluate(() => { window.__androidApkClicks = []; });
            await androidPage.click("#btn-settings-download-android");
            const settingsOnlineClicks = await androidPage.evaluate(() => ({
                clicks: window.__androidApkClicks,
                leftoverAnchors: document.querySelectorAll('a[download="eNotesMgr-release.apk"]').length,
            }));
            ok(
                isExpectedApkClick(settingsOnlineClicks.clicks) && settingsOnlineClicks.leftoverAnchors === 0,
                "Android 360x640 Settings online: clicking #btn-settings-download-android triggers exact APK download anchor"
            );

            // Unlocked OFFLINE on Mobile 360x640
            drive.offline = true;
            drive.gisOffline = true;
            await androidPage.reload();
            await androidPage.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(androidPage, MASTER_PW);
            await onMain(androidPage);
            await waitStatus(androidPage);

            // Menu drawer (offline)
            await androidPage.click("#btn-more");
            await androidPage.waitForSelector("#menu-download-android", { timeout: 10000 });
            const menuOfflineAudit = await androidPage.evaluate(() => {
                const btn = document.getElementById("menu-download-android");
                return {
                    present: Boolean(btn),
                    disabled: Boolean(btn && btn.disabled === true),
                };
            });
            ok(
                menuOfflineAudit.present && menuOfflineAudit.disabled,
                "Android 360x640 Menu offline: #menu-download-android is disabled"
            );
            await androidPage.click(".drawer-dismiss");

            // Settings (offline)
            await androidPage.click("#btn-settings");
            await androidPage.waitForSelector("#set-android-app-box", { timeout: 15000 });
            await waitStatus(androidPage);
            const settingsOfflineAudit = await androidPage.evaluate(() => {
                const btn = document.getElementById("btn-settings-download-android");
                const hint = document.getElementById("set-android-offline-hint");
                const hintRect = hint ? hint.getBoundingClientRect() : null;
                return {
                    hintVisible: Boolean(hint && !hint.hidden && hintRect && hintRect.width > 0 && hintRect.height > 0),
                    hasOfflineClass: Boolean(btn && btn.classList.contains("is-offline-disabled")),
                    dataOffline: btn ? btn.getAttribute("data-offline") : null,
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                };
            });
            ok(
                settingsOfflineAudit.hintVisible &&
                settingsOfflineAudit.hasOfflineClass &&
                settingsOfflineAudit.dataOffline === "true" &&
                settingsOfflineAudit.noOverflow,
                'Android 360x640 Settings offline: #set-android-offline-hint visible, button has .is-offline-disabled & data-offline="true", 0 overflow'
            );

            await androidPage.evaluate(() => { window.__androidApkClicks = []; });
            await androidPage.click("#btn-settings-download-android");
            const settingsOffModal = modal(androidPage, "Connect to the internet");
            await settingsOffModal.waitFor({ timeout: 10000 });
            const settingsOffText = await settingsOffModal.textContent();
            const settingsOffClicks = await androidPage.evaluate(() => window.__androidApkClicks.length);
            ok(
                settingsOffClicks === 0 &&
                settingsOffText.includes("Offline") &&
                settingsOffText.includes("Connect to the internet"),
                "Android 360x640 Settings offline: clicking #btn-settings-download-android shows Offline alert modal without triggering download"
            );
            await clickModal(androidPage, "Connect to the internet", "OK");
        } finally {
            drive.offline = false;
            drive.gisOffline = false;
            androidSectionCspViolations.push(...androidPage.cspViolations);
            await androidPage.context().close();
        }

        // 12B. Mobile iOS (360x640 iPhone UA) & iPadOS desktop-mode (768x1024, MacIntel + maxTouchPoints=5)
        const iosMatrix = [
            {
                label: "Mobile iOS (360x640 iPhone UA)",
                opts: {
                    viewport: { width: 360, height: 640 },
                    userAgent: IPHONE_MOBILE_UA,
                    isMobile: true,
                    hasTouch: true,
                },
                initFn: null,
                verifyEnv: null,
            },
            {
                label: "iPadOS desktop-mode (768x1024, MacIntel + maxTouchPoints=5)",
                opts: {
                    viewport: { width: 768, height: 1024 },
                    userAgent: IPADOS_DESKTOP_UA,
                    hasTouch: true,
                },
                initFn: () => {
                    Object.defineProperty(navigator, "platform", {
                        configurable: true,
                        get: () => "MacIntel",
                    });
                    Object.defineProperty(navigator, "maxTouchPoints", {
                        configurable: true,
                        get: () => 5,
                    });
                },
                verifyEnv: async (p) =>
                    p.evaluate(() => ({
                        mobileQuery: window.matchMedia("(max-width: 768px)").matches,
                        platform: navigator.platform,
                        maxTouchPoints: navigator.maxTouchPoints,
                    })),
            },
        ];

        for (const cfg of iosMatrix) {
            const p = await openAndroidTestPage(cfg.opts, cfg.initFn);
            try {
                let envOk = true;
                if (cfg.verifyEnv) {
                    const env = await cfg.verifyEnv(p);
                    envOk = env.mobileQuery === true && env.platform === "MacIntel" && env.maxTouchPoints === 5;
                }
                const loginHasBtn = (await p.locator("#btn-login-download-android").count()) > 0;
                await login(p);
                await unlockInput(p, MASTER_PW);
                await onMain(p);
                await waitStatus(p);

                await p.click("#btn-more");
                await p.waitForSelector(".drawer-list", { timeout: 10000 });
                const menuHasAndroid = await p.evaluate(() => {
                    const sections = [...document.querySelectorAll(".drawer-section")].map((el) => el.textContent.trim());
                    return Boolean(document.getElementById("menu-download-android")) || sections.includes("Android App");
                });
                await p.click(".drawer-dismiss");

                await p.click("#btn-settings");
                await p.waitForSelector("#set-companion-section", { timeout: 15000 });
                await waitStatus(p);
                const settingsHasBox = (await p.locator("#set-android-app-box, #btn-settings-download-android").count()) > 0;

                ok(
                    envOk && !loginHasBtn && !menuHasAndroid && !settingsHasBox,
                    `${cfg.label}: Android APK download is NOT rendered on Login, Menu, or Settings`
                );
            } finally {
                androidSectionCspViolations.push(...p.cspViolations);
                await p.context().close();
            }
        }

        // 12C. Desktop PC (1280x800)
        const desktopPage = await openAndroidTestPage({
            viewport: { width: 1280, height: 800 },
            userAgent: DESKTOP_PC_UA,
        });
        try {
            const loginHasBtn = (await desktopPage.locator("#btn-login-download-android").count()) > 0;
            await login(desktopPage);
            await unlockInput(desktopPage, MASTER_PW);
            await onMain(desktopPage);
            await waitStatus(desktopPage);

            await desktopPage.click("#btn-more");
            await desktopPage.waitForSelector(".drawer-list", { timeout: 10000 });
            const desktopMenuAudit = await desktopPage.evaluate(() => {
                const sections = [...document.querySelectorAll(".drawer-section")].map((el) => el.textContent.trim());
                const exp = document.querySelector('[data-action="dl-export"]');
                const expRect = exp ? exp.getBoundingClientRect() : null;
                return {
                    hasAndroid: Boolean(document.getElementById("menu-download-android")) || sections.includes("Android App"),
                    pcExportVisible: Boolean(exp && expRect && expRect.width > 0 && expRect.height > 0),
                };
            });
            await desktopPage.click(".drawer-dismiss");

            await desktopPage.click("#btn-settings");
            await desktopPage.waitForSelector("#set-companion-section", { timeout: 15000 });
            await waitStatus(desktopPage);
            const desktopSettingsAudit = await desktopPage.evaluate(() => {
                const extZip = document.getElementById("btn-download-ext-zip");
                const extRect = extZip ? extZip.getBoundingClientRect() : null;
                return {
                    hasAndroidBox: Boolean(
                        document.getElementById("set-android-app-box") ||
                        document.getElementById("btn-settings-download-android")
                    ),
                    extZipVisible: Boolean(extZip && extRect && extRect.width > 0 && extRect.height > 0),
                };
            });

            ok(
                !loginHasBtn &&
                !desktopMenuAudit.hasAndroid &&
                desktopMenuAudit.pcExportVisible &&
                !desktopSettingsAudit.hasAndroidBox &&
                desktopSettingsAudit.extZipVisible,
                "Desktop PC (1280x800): Android APK download NOT rendered on Login/Menu/Settings while PC Export Utility & Chrome Companion ZIP ARE visible"
            );
        } finally {
            androidSectionCspViolations.push(...desktopPage.cspViolations);
            await desktopPage.context().close();
        }

        ok(
            githubNetworkRequests.length === 0 &&
            androidSectionCspViolations.length === 0 &&
            androidSectionPageErrors.length === 0,
            "Android APK download matrix: zero real external GitHub requests, zero CSP violations, and zero pageerrors" +
            (githubNetworkRequests.length ? " GITHUB_REQ:" + githubNetworkRequests[0] : "") +
            (androidSectionCspViolations.length ? " CSP:" + androidSectionCspViolations[0] : "") +
            (androidSectionPageErrors.length ? " ERR:" + androidSectionPageErrors[0] : "")
        );
    }

    console.log("13. Smart Automatic Background Sync, Compact Connection Pill & Non-Destructive Edit Mode (Desktop 1280x800 & Mobile 360x640)");
    {
        const FP_AUTO = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
        const entriesFolderAuto = folderByName("Entries");
        const autoSyncPageErrors = [];
        const autoSyncCspViolations = [];

        const waitStatusFor = (p) =>
            p.waitForFunction(() => {
                const s = document.querySelector(".status-overlay");
                return !s || s.style.display === "none";
            }, null, { timeout: 20000 });

        const setPageOnline = async (p, online) => {
            await p.evaluate((isOnline) => {
                Object.defineProperty(navigator, "onLine", {
                    configurable: true,
                    get: () => isOnline,
                });
                window.dispatchEvent(new Event(isOnline ? "online" : "offline"));
            }, online);
        };

        const putRemoteDriveNote = (id, name, html, offsetMs = 0) => {
            const cipher = C.encryptVerified(html, FP_AUTO);
            const modIso = new Date(Date.now() + offsetMs).toISOString();
            drive.set(id, {
                id,
                name,
                mimeType: "text/plain",
                parents: [entriesFolderAuto.id],
                appProperties: {
                    FileType: "richtext",
                    CreationMethod: "new",
                    DateTimeCreated: modIso,
                    DateTimeModified: modIso,
                },
                content: cipher,
                modifiedTime: modIso,
                size: String(Buffer.byteLength(cipher, "utf8")),
                md5Checksum: crypto.createHash("md5").update(cipher).digest("hex"),
            });
            return drive.get(id);
        };

        const updateRemoteDriveNote = (id, html, offsetMs) => {
            const f = drive.get(id);
            const cipher = C.encryptVerified(html, FP_AUTO);
            const modIso = new Date(Date.now() + offsetMs).toISOString();
            f.content = cipher;
            f.modifiedTime = modIso;
            f.appProperties = { ...(f.appProperties || {}), DateTimeModified: modIso };
            f.size = String(Buffer.byteLength(cipher, "utf8"));
            f.md5Checksum = crypto.createHash("md5").update(cipher).digest("hex");
            return f;
        };

        // Seed a clean target note for Edit Mode conflict testing before unlocking sessions
        const conflictNoteId = "autosync-conflict-note-id";
        const conflictNoteName = "AutoSync-Conflict-Target";
        putRemoteDriveNote(conflictNoteId, conflictNoteName, "<div>Original synced conflict note body</div>", -120_000);

        const openAutoSyncContext = async (opts) => {
            const p = await newPage(browser, opts);
            p.on("pageerror", (e) => autoSyncPageErrors.push(e.message));
            await login(p);
            await p.check("#mp-trust-device");
            await unlockInput(p, MASTER_PW);
            await onMain(p);
            await waitStatusFor(p);
            return p;
        };

        drive.offline = false;
        drive.gisOffline = false;
        drive.userEmail = DEFAULT_EMAIL;

        // ---- 13A & 13B & 13C on Desktop 1280x800 ----
        const desktopSyncPage = await openAutoSyncContext({ viewport: { width: 1280, height: 800 } });
        try {
            // 13A-Desktop: Mid-session Wi-Fi drop & silent recovery (1280x800)
            const deskGisBefore = await desktopSyncPage.evaluate(() => (window.__gisCalls || []).length);

            drive.offline = true;
            await setPageOnline(desktopSyncPage, false);
            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "offline");
            }, null, { timeout: 5000 });

            const deskOfflineAudit = await desktopSyncPage.evaluate(() => {
                const pill = document.getElementById("sync-status-pill");
                const rect = pill.getBoundingClientRect();
                const cs = getComputedStyle(pill);
                return {
                    state: pill.dataset.state,
                    hasOfflineClass: pill.classList.contains("is-offline"),
                    visible: rect.width > 0 && rect.height > 0,
                    radius: parseFloat(cs.borderRadius) || 0,
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                };
            });
            ok(
                deskOfflineAudit.state === "offline" &&
                deskOfflineAudit.hasOfflineClass &&
                deskOfflineAudit.visible &&
                deskOfflineAudit.radius >= 20 &&
                deskOfflineAudit.noOverflow,
                "Desktop 1280x800 mid-session offline: compact amber #sync-status-pill[data-state='offline'] visible with pill radius and 0 overflow"
            );

            // Add a brand-new remote note directly on fake Drive while offline
            const deskRemoteName = "AutoSync-Desktop-Remote-Note";
            putRemoteDriveNote("autosync-desk-remote-id", deskRemoteName, "<div>Arrived via desktop silent auto-sync</div>", 10_000);

            drive.offline = false;
            await setPageOnline(desktopSyncPage, true);
            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "connected");
            }, null, { timeout: 10000 });

            const deskRecovered = await desktopSyncPage.evaluate((expectedName) => {
                const pill = document.getElementById("sync-status-pill");
                const text = pill ? pill.textContent.trim() : "";
                const inSelect = [...document.querySelectorAll("#file-select option")].some((o) => o.value === expectedName);
                const inSidebar = [...document.querySelectorAll("#sidebar-list .sidebar-item-name")].some((el) => el.textContent.trim() === expectedName);
                return {
                    state: pill ? pill.dataset.state : "",
                    hasConnectedClass: Boolean(pill && pill.classList.contains("is-connected")),
                    text,
                    inSelect,
                    inSidebar,
                    gisCallsCount: (window.__gisCalls || []).length,
                };
            }, deskRemoteName);
            ok(
                deskRecovered.state === "connected" &&
                deskRecovered.hasConnectedClass &&
                /(Connected|Synced)/i.test(deskRecovered.text) &&
                deskRecovered.inSelect &&
                deskRecovered.inSidebar &&
                deskRecovered.gisCallsCount === deskGisBefore,
                `Desktop 1280x800 silent recovery: green pill ("${deskRecovered.text}"), 0 new OAuth/GIS popups, remote note appeared in sidebar & #file-select automatically`
            );

            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && pill.hidden === true);
            }, null, { timeout: 8000 });
            ok(true, "Desktop 1280x800 silent recovery: #sync-status-pill auto-dismissed cleanly after ~3.5s");

            // 13B: Non-destructive Edit Mode protection & conflict resolution
            await desktopSyncPage.selectOption("#file-select", conflictNoteName);
            await waitStatusFor(desktopSyncPage);
            await desktopSyncPage.click("#btn-edit-toggle");
            await desktopSyncPage.waitForSelector("#editor-format-controls:not([hidden])", { timeout: 5000 });
            await desktopSyncPage.click("#editor");
            await desktopSyncPage.keyboard.press("End");
            await desktopSyncPage.keyboard.type(" UNSAVED_LOCAL_DRAFT_KEEP_ME");

            const conflictGisBefore = await desktopSyncPage.evaluate(() => (window.__gisCalls || []).length);
            drive.offline = true;
            await setPageOnline(desktopSyncPage, false);
            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "offline");
            }, null, { timeout: 5000 });

            // Remotely modify the open note AND add another remote note while offline
            const conflictSiblingName = "AutoSync-Conflict-Sibling-Note";
            updateRemoteDriveNote(conflictNoteId, "<div>REMOTE_DRIVE_UPDATE_V1</div>", 60_000);
            putRemoteDriveNote("autosync-conflict-sibling-id", conflictSiblingName, "<div>Added while another note was edited</div>", 65_000);

            drive.offline = false;
            await setPageOnline(desktopSyncPage, true);
            await desktopSyncPage.waitForFunction(() => {
                const banner = document.getElementById("remote-edit-conflict-banner");
                return Boolean(banner && !banner.hidden);
            }, null, { timeout: 10000 });

            const conflict1Audit = await desktopSyncPage.evaluate((siblingName) => {
                const ed = document.getElementById("editor");
                const fmt = document.getElementById("editor-format-controls");
                const banner = document.getElementById("remote-edit-conflict-banner");
                const hasSibling = [...document.querySelectorAll("#file-select option")].some((o) => o.value === siblingName);
                return {
                    editorText: ed ? ed.textContent : "",
                    contentEditable: ed ? ed.getAttribute("contenteditable") : "",
                    fmtVisible: Boolean(fmt && !fmt.hidden),
                    bannerVisible: Boolean(banner && !banner.hidden),
                    hasSibling,
                    gisCallsCount: (window.__gisCalls || []).length,
                };
            }, conflictSiblingName);
            ok(
                conflict1Audit.editorText.includes("UNSAVED_LOCAL_DRAFT_KEEP_ME") &&
                !conflict1Audit.editorText.includes("REMOTE_DRIVE_UPDATE_V1") &&
                conflict1Audit.contentEditable === "true" &&
                conflict1Audit.fmtVisible &&
                conflict1Audit.bannerVisible &&
                conflict1Audit.hasSibling &&
                conflict1Audit.gisCallsCount === conflictGisBefore,
                "Non-destructive Edit Mode: unsaved local draft preserved untouched, Edit Mode stayed active, #remote-edit-conflict-banner shown, sibling remote note synced with 0 OAuth popups"
            );

            // Click Keep Editing -> banner hides while unsaved draft remains untouched
            await desktopSyncPage.click("#btn-conflict-keep-editing");
            await desktopSyncPage.waitForFunction(() => {
                const banner = document.getElementById("remote-edit-conflict-banner");
                return Boolean(banner && banner.hidden === true);
            }, null, { timeout: 5000 });
            const afterKeepAudit = await desktopSyncPage.evaluate(() => ({
                editorText: document.getElementById("editor")?.textContent || "",
                fmtVisible: !document.getElementById("editor-format-controls")?.hidden,
                bannerHidden: document.getElementById("remote-edit-conflict-banner")?.hidden === true,
            }));
            ok(
                afterKeepAudit.bannerHidden &&
                afterKeepAudit.fmtVisible &&
                afterKeepAudit.editorText.includes("UNSAVED_LOCAL_DRAFT_KEEP_ME"),
                "Clicking #btn-conflict-keep-editing hides banner while preserving UNSAVED_LOCAL_DRAFT_KEEP_ME and Edit Mode"
            );

            // Trigger a second silent conflict recovery (V2) and click Reload Remote
            drive.offline = true;
            await setPageOnline(desktopSyncPage, false);
            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "offline");
            }, null, { timeout: 5000 });

            updateRemoteDriveNote(conflictNoteId, "<div>REMOTE_DRIVE_UPDATE_V2_RELOADED</div>", 120_000);
            drive.offline = false;
            await setPageOnline(desktopSyncPage, true);
            await desktopSyncPage.waitForFunction(() => {
                const banner = document.getElementById("remote-edit-conflict-banner");
                return Boolean(banner && !banner.hidden);
            }, null, { timeout: 10000 });

            await desktopSyncPage.click("#btn-conflict-reload-remote");
            await waitStatusFor(desktopSyncPage);
            await desktopSyncPage.waitForFunction(() => {
                const banner = document.getElementById("remote-edit-conflict-banner");
                const ed = document.getElementById("editor");
                return Boolean(banner && banner.hidden && ed && ed.textContent.includes("REMOTE_DRIVE_UPDATE_V2_RELOADED"));
            }, null, { timeout: 10000 });
            const afterReloadAudit = await desktopSyncPage.evaluate(() => ({
                editorText: document.getElementById("editor")?.textContent || "",
                bannerHidden: document.getElementById("remote-edit-conflict-banner")?.hidden === true,
                fmtHidden: document.getElementById("editor-format-controls")?.hidden === true,
            }));
            ok(
                afterReloadAudit.bannerHidden &&
                afterReloadAudit.fmtHidden &&
                afterReloadAudit.editorText.includes("REMOTE_DRIVE_UPDATE_V2_RELOADED") &&
                !afterReloadAudit.editorText.includes("UNSAVED_LOCAL_DRAFT_KEEP_ME"),
                "Clicking #btn-conflict-reload-remote hides banner, exits Edit Mode, and cleanly loads remote Drive text"
            );

            // 13C-Desktop: Settings screen seamless silent auto-sync
            await desktopSyncPage.click("#btn-settings");
            await desktopSyncPage.waitForFunction(() => {
                const el = document.getElementById("set-timeout");
                return Boolean(el && !el.disabled);
            }, null, { timeout: 15000 });
            await waitStatusFor(desktopSyncPage);

            const settingsGisBefore = await desktopSyncPage.evaluate(() => (window.__gisCalls || []).length);
            drive.offline = true;
            await setPageOnline(desktopSyncPage, false);
            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "offline");
            }, null, { timeout: 5000 });
            const deskSetOffOk = await desktopSyncPage.evaluate(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                return Boolean(
                    pill &&
                    !pill.hidden &&
                    pill.dataset.state === "offline" &&
                    pill.classList.contains("is-offline") &&
                    document.documentElement.scrollWidth <= document.documentElement.clientWidth
                );
            });
            ok(deskSetOffOk, "Desktop Settings mid-session offline: #settings-sync-status-pill shows 'offline' with 0 overflow");

            drive.offline = false;
            await setPageOnline(desktopSyncPage, true);
            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "connected");
            }, null, { timeout: 10000 });

            await desktopSyncPage.fill("#set-timeout", "360");
            const deskSetOnAudit = await desktopSyncPage.evaluate(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                const timeoutEl = document.getElementById("set-timeout");
                const themeEl = document.getElementById("set-theme");
                const saveEl = document.getElementById("set-save");
                return {
                    state: pill ? pill.dataset.state : "",
                    text: pill ? pill.textContent.trim() : "",
                    timeoutVal: timeoutEl ? timeoutEl.value : "",
                    editable: Boolean(timeoutEl && !timeoutEl.disabled && themeEl && !themeEl.disabled && saveEl && !saveEl.disabled),
                    gisCallsCount: (window.__gisCalls || []).length,
                };
            });
            ok(
                deskSetOnAudit.state === "connected" &&
                /(Connected|Synced)/i.test(deskSetOnAudit.text) &&
                deskSetOnAudit.editable &&
                deskSetOnAudit.timeoutVal === "360" &&
                deskSetOnAudit.gisCallsCount === settingsGisBefore,
                `Desktop Settings silent recovery: #settings-sync-status-pill flashed "${deskSetOnAudit.text}" with 0 OAuth popups and synced Settings remained editable`
            );

            await desktopSyncPage.waitForFunction(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                return Boolean(pill && pill.hidden === true);
            }, null, { timeout: 8000 });
            ok(true, "Desktop Settings silent recovery: #settings-sync-status-pill auto-dismissed after ~3.5s");
        } finally {
            drive.offline = false;
            drive.gisOffline = false;
            autoSyncCspViolations.push(...desktopSyncPage.cspViolations);
            await desktopSyncPage.context().close();
        }

        // ---- 13A, 13C & 13D on Mobile 360x640 ----
        const mobileSyncPage = await openAutoSyncContext({
            viewport: { width: 360, height: 640 },
            isMobile: true,
            hasTouch: true,
        });
        try {
            // 13A-Mobile: Mid-session Wi-Fi drop & silent recovery (360x640)
            const mobGisBefore = await mobileSyncPage.evaluate(() => (window.__gisCalls || []).length);

            drive.offline = true;
            await setPageOnline(mobileSyncPage, false);
            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "offline");
            }, null, { timeout: 5000 });

            const mobOfflineAudit = await mobileSyncPage.evaluate(() => {
                const pill = document.getElementById("sync-status-pill");
                const rect = pill.getBoundingClientRect();
                const cs = getComputedStyle(pill);
                return {
                    state: pill.dataset.state,
                    hasOfflineClass: pill.classList.contains("is-offline"),
                    fits360: rect.width > 0 && rect.height > 0 && rect.left >= 0 && rect.right <= 360,
                    radius: parseFloat(cs.borderRadius) || 0,
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                };
            });
            ok(
                mobOfflineAudit.state === "offline" &&
                mobOfflineAudit.hasOfflineClass &&
                mobOfflineAudit.fits360 &&
                mobOfflineAudit.radius >= 20 &&
                mobOfflineAudit.noOverflow,
                "Mobile 360x640 mid-session offline: compact amber #sync-status-pill[data-state='offline'] fits cleanly with 0 horizontal overflow"
            );

            const mobRemoteName = "AutoSync-Mobile-Remote-Note";
            putRemoteDriveNote("autosync-mob-remote-id", mobRemoteName, "<div>Arrived via mobile silent auto-sync</div>", 180_000);

            drive.offline = false;
            await setPageOnline(mobileSyncPage, true);
            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "connected");
            }, null, { timeout: 10000 });

            const mobRecovered = await mobileSyncPage.evaluate((expectedName) => {
                const pill = document.getElementById("sync-status-pill");
                const rect = pill ? pill.getBoundingClientRect() : null;
                const text = pill ? pill.textContent.trim() : "";
                const inSelect = [...document.querySelectorAll("#file-select option")].some((o) => o.value === expectedName);
                return {
                    state: pill ? pill.dataset.state : "",
                    hasConnectedClass: Boolean(pill && pill.classList.contains("is-connected")),
                    text,
                    inSelect,
                    fits360: Boolean(rect && rect.width > 0 && rect.right <= 360),
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                    gisCallsCount: (window.__gisCalls || []).length,
                };
            }, mobRemoteName);
            ok(
                mobRecovered.state === "connected" &&
                mobRecovered.hasConnectedClass &&
                /(Connected|Synced)/i.test(mobRecovered.text) &&
                mobRecovered.inSelect &&
                mobRecovered.fits360 &&
                mobRecovered.noOverflow &&
                mobRecovered.gisCallsCount === mobGisBefore,
                `Mobile 360x640 silent recovery: green pill ("${mobRecovered.text}"), 0 new OAuth/GIS popups, remote note appeared in #file-select automatically with 0 overflow`
            );

            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && pill.hidden === true);
            }, null, { timeout: 8000 });
            ok(true, "Mobile 360x640 silent recovery: #sync-status-pill auto-dismissed cleanly after ~3.5s");

            // 13C-Mobile: Settings screen seamless silent auto-sync at 360x640
            await mobileSyncPage.click("#btn-settings");
            await mobileSyncPage.waitForFunction(() => {
                const el = document.getElementById("set-timeout");
                return Boolean(el && !el.disabled);
            }, null, { timeout: 15000 });
            await waitStatusFor(mobileSyncPage);

            const mobSetGisBefore = await mobileSyncPage.evaluate(() => (window.__gisCalls || []).length);
            drive.offline = true;
            await setPageOnline(mobileSyncPage, false);
            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "offline");
            }, null, { timeout: 5000 });

            const mobSetOffOk = await mobileSyncPage.evaluate(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                const r = pill ? pill.getBoundingClientRect() : null;
                return Boolean(
                    pill &&
                    !pill.hidden &&
                    pill.dataset.state === "offline" &&
                    r && r.width > 0 && r.right <= 360 &&
                    document.documentElement.scrollWidth <= document.documentElement.clientWidth
                );
            });
            ok(mobSetOffOk, "Mobile 360x640 Settings mid-session offline: #settings-sync-status-pill shows 'offline' with 0 overflow");

            drive.offline = false;
            await setPageOnline(mobileSyncPage, true);
            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "connected");
            }, null, { timeout: 10000 });

            const mobSetOnAudit = await mobileSyncPage.evaluate(() => {
                const pill = document.getElementById("settings-sync-status-pill");
                const timeoutEl = document.getElementById("set-timeout");
                return {
                    state: pill ? pill.dataset.state : "",
                    text: pill ? pill.textContent.trim() : "",
                    editable: Boolean(timeoutEl && !timeoutEl.disabled),
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                    gisCallsCount: (window.__gisCalls || []).length,
                };
            });
            ok(
                mobSetOnAudit.state === "connected" &&
                /(Connected|Synced)/i.test(mobSetOnAudit.text) &&
                mobSetOnAudit.editable &&
                mobSetOnAudit.noOverflow &&
                mobSetOnAudit.gisCallsCount === mobSetGisBefore,
                `Mobile 360x640 Settings silent recovery: #settings-sync-status-pill flashed "${mobSetOnAudit.text}" with 0 OAuth popups, controls editable, 0 overflow`
            );
            await mobileSyncPage.click("#set-cancel");
            await onMain(mobileSyncPage);
            await waitStatusFor(mobileSyncPage);

            // 13D: Cold offline reload — clutter-free UI: #offline-bar hidden, compact amber #sync-status-pill when genuinely offline,
            // subtle amber dot on #btn-sync-offline when online-unconnected, 1-tap #btn-sync-offline -> green pill (Mobile 360x640)
            drive.offline = true;
            drive.gisOffline = true;
            await mobileSyncPage.reload();
            await mobileSyncPage.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(mobileSyncPage, MASTER_PW);
            await onMain(mobileSyncPage);
            await waitStatusFor(mobileSyncPage);

            await setPageOnline(mobileSyncPage, false);
            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && !pill.hidden && pill.dataset.state === "offline");
            }, null, { timeout: 5000 });
            const coldOfflinePillAudit = await mobileSyncPage.evaluate(() => {
                const bar = document.getElementById("offline-bar");
                const syncPill = document.getElementById("sync-status-pill");
                const btn = document.getElementById("btn-sync-offline");
                const rect = syncPill ? syncPill.getBoundingClientRect() : null;
                const cs = syncPill ? getComputedStyle(syncPill) : null;
                return {
                    barHidden: Boolean(bar && bar.hidden === true),
                    pillVisible: Boolean(syncPill && !syncPill.hidden),
                    pillState: syncPill ? syncPill.dataset.state : "",
                    pillText: syncPill ? syncPill.textContent.trim() : "",
                    radius: cs ? parseFloat(cs.borderRadius) || 0 : 0,
                    fits360: Boolean(rect && rect.width > 0 && rect.height > 0 && rect.left >= 0 && rect.right <= 360),
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                    noDotWhileNoInternet: Boolean(btn && !btn.classList.contains("is-offline-dot")),
                };
            });
            ok(
                coldOfflinePillAudit.barHidden &&
                coldOfflinePillAudit.pillVisible &&
                coldOfflinePillAudit.pillState === "offline" &&
                coldOfflinePillAudit.pillText.includes("Offline (no internet)") &&
                coldOfflinePillAudit.radius >= 20 &&
                coldOfflinePillAudit.fits360 &&
                coldOfflinePillAudit.noOverflow &&
                coldOfflinePillAudit.noDotWhileNoInternet,
                `Mobile 360x640 cold offline (no internet): #offline-bar hidden, compact amber #sync-status-pill ("${coldOfflinePillAudit.pillText}", radius=${coldOfflinePillAudit.radius}px) fits 360px with 0 overflow`
            );

            // Restore network -> #sync-status-pill hides, #offline-bar stays hidden, #btn-sync-offline shows subtle amber dot
            drive.offline = false;
            drive.gisOffline = false;
            await setPageOnline(mobileSyncPage, true);
            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                const btn = document.getElementById("btn-sync-offline");
                return Boolean(pill && pill.hidden === true && btn && btn.classList.contains("is-offline-dot"));
            }, null, { timeout: 5000 });
            ok(
                await mobileSyncPage.evaluate(() =>
                    document.getElementById("offline-bar")?.hidden === true &&
                    document.documentElement.scrollWidth <= document.documentElement.clientWidth
                ),
                "Mobile 360x640 back online while offline-cached: #offline-bar & #sync-status-pill stay hidden, #btn-sync-offline shows .is-offline-dot with 0 overflow"
            );

            // Tap 1-tap #btn-sync-offline -> upgrades to online & flashes green #sync-status-pill
            await mobileSyncPage.click("#btn-sync-offline");
            await mobileSyncPage.waitForFunction(() => {
                const up = document.getElementById("tb-upload");
                const pill = document.getElementById("sync-status-pill");
                return Boolean(
                    up && !up.disabled &&
                    pill && !pill.hidden && pill.dataset.state === "connected"
                );
            }, null, { timeout: 15000 });

            const manualUpgradeAudit = await mobileSyncPage.evaluate(() => {
                const bar = document.getElementById("offline-bar");
                const pill = document.getElementById("sync-status-pill");
                const btn = document.getElementById("btn-sync-offline");
                const newBtn = document.getElementById("tb-new");
                return {
                    barHidden: Boolean(bar && bar.hidden),
                    dotCleared: Boolean(btn && !btn.classList.contains("is-offline-dot")),
                    pillState: pill ? pill.dataset.state : "",
                    pillText: pill ? pill.textContent.trim() : "",
                    onlineWritable: Boolean(newBtn && !newBtn.disabled),
                    noOverflow: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
                };
            });
            ok(
                manualUpgradeAudit.barHidden &&
                manualUpgradeAudit.dotCleared &&
                manualUpgradeAudit.pillState === "connected" &&
                /(Connected|Synced)/i.test(manualUpgradeAudit.pillText) &&
                manualUpgradeAudit.onlineWritable &&
                manualUpgradeAudit.noOverflow,
                `Mobile 360x640 cold offline 1-tap #btn-sync-offline: upgraded to online, cleared dot, kept #offline-bar hidden, and flashed green pill ("${manualUpgradeAudit.pillText}")`
            );

            await waitStatusFor(mobileSyncPage);
            await mobileSyncPage.waitForFunction(() => {
                const pill = document.getElementById("sync-status-pill");
                return Boolean(pill && pill.hidden === true);
            }, null, { timeout: 8000 });
            ok(true, "Mobile 360x640 manual 1-tap reconnect: green #sync-status-pill auto-dismissed after ~3.5s");

            // 13E: Automatic Cold-Startup Single-Shot GIS Connect + Quiet Popup-Blocked/Cancelled Fallback
            const startupRemoteName = "AutoConnect-Cold-Startup-Note";
            putRemoteDriveNote("autoconnect-cold-startup-id", startupRemoteName, "<div>Synced automatically on cold startup</div>", 240_000);
            await mobileSyncPage.reload();
            await mobileSyncPage.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            // Verify GIS script preloaded silently on Unlock screen
            await mobileSyncPage.waitForFunction(() => Boolean(window.google?.accounts?.oauth2), null, { timeout: 10000 });
            await mobileSyncPage.evaluate(() => { window.__gisCalls = []; });
            await unlockInput(mobileSyncPage, MASTER_PW);
            await onMain(mobileSyncPage);
            await mobileSyncPage.waitForFunction(() => {
                const up = document.getElementById("tb-upload");
                const pill = document.getElementById("sync-status-pill");
                return Boolean(up && !up.disabled && pill && !pill.hidden && pill.dataset.state === "connected");
            }, null, { timeout: 15000 });

            const coldAutoAudit = await mobileSyncPage.evaluate((expectedName) => {
                const bar = document.getElementById("offline-bar");
                const pill = document.getElementById("sync-status-pill");
                const btn = document.getElementById("btn-sync-offline");
                const inSelect = [...document.querySelectorAll("#file-select option")].some((o) => o.value === expectedName);
                return {
                    gisCalls: window.__gisCalls || [],
                    barHidden: Boolean(bar && bar.hidden === true),
                    dotCleared: Boolean(btn && !btn.classList.contains("is-offline-dot")),
                    pillState: pill ? pill.dataset.state : "",
                    pillText: pill ? pill.textContent.trim() : "",
                    inSelect,
                    modalCount: document.querySelectorAll(".modal-card").length,
                };
            }, startupRemoteName);
            ok(
                coldAutoAudit.gisCalls.length === 1 &&
                coldAutoAudit.gisCalls[0].prompt === "" &&
                coldAutoAudit.gisCalls[0].hint === DEFAULT_EMAIL &&
                coldAutoAudit.barHidden &&
                coldAutoAudit.dotCleared &&
                coldAutoAudit.pillState === "connected" &&
                coldAutoAudit.inSelect &&
                coldAutoAudit.modalCount === 0,
                `Cold startup online auto-connect: preloaded GIS, ran single-shot prompt="" with hint, pulled remote note, kept #offline-bar hidden, flashed green pill ("${coldAutoAudit.pillText}") with 0 modals`
            );

            // Cold startup with popup blocked (popup_failed_to_open) -> ZERO alert modals, subtle amber dot, 1-click #btn-sync-offline recovers!
            await mobileSyncPage.reload();
            await mobileSyncPage.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await mobileSyncPage.waitForFunction(() => Boolean(window.google?.accounts?.oauth2), null, { timeout: 10000 });
            await mobileSyncPage.evaluate(() => {
                window.__gisCalls = [];
                window.__gisFailNext = "popup_failed_to_open";
            });
            await unlockInput(mobileSyncPage, MASTER_PW);
            await onMain(mobileSyncPage);
            await mobileSyncPage.waitForFunction(() => {
                const btn = document.getElementById("btn-sync-offline");
                return Boolean(btn && !btn.disabled && btn.classList.contains("is-offline-dot"));
            }, null, { timeout: 10000 });
            const blockedStartupAudit = await mobileSyncPage.evaluate(() => ({
                gisCalls: window.__gisCalls || [],
                modalCount: document.querySelectorAll(".modal-card").length,
                barHidden: document.getElementById("offline-bar")?.hidden === true,
                pillHidden: document.getElementById("sync-status-pill")?.hidden === true,
                hasDot: document.getElementById("btn-sync-offline")?.classList.contains("is-offline-dot") === true,
                uploadDisabled: document.getElementById("tb-upload")?.disabled === true,
            }));
            ok(
                blockedStartupAudit.gisCalls.length === 1 &&
                blockedStartupAudit.gisCalls[0].prompt === "" &&
                blockedStartupAudit.modalCount === 0 &&
                blockedStartupAudit.barHidden &&
                blockedStartupAudit.pillHidden &&
                blockedStartupAudit.hasDot &&
                blockedStartupAudit.uploadDisabled,
                "Cold startup popup_failed_to_open: 0 alert modals, 0 select_account fallback, #offline-bar & #sync-status-pill hidden, #btn-sync-offline.is-offline-dot active"
            );

            // Clicking #btn-sync-offline after blocked startup runs full interactive reconnect + green pill
            await mobileSyncPage.click("#btn-sync-offline");
            await mobileSyncPage.waitForFunction(() => {
                const up = document.getElementById("tb-upload");
                const pill = document.getElementById("sync-status-pill");
                return Boolean(up && !up.disabled && pill && !pill.hidden && pill.dataset.state === "connected");
            }, null, { timeout: 15000 });
            await waitStatusFor(mobileSyncPage);
            ok(
                await mobileSyncPage.evaluate(() => !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-dot")),
                "Clicking #btn-sync-offline after blocked cold startup runs interactive reconnect, upgrades to online, and flashes green pill"
            );

            // 13F: Soft Lock (#btn-lock) reconnects 100% silently with 0 GIS calls; Full Logout (#btn-logout) clears RAM token!
            await mobileSyncPage.evaluate(() => { window.__gisCalls = []; });
            await mobileSyncPage.click("#btn-lock");
            await mobileSyncPage.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await unlockInput(mobileSyncPage, MASTER_PW);
            await onMain(mobileSyncPage);
            await mobileSyncPage.waitForFunction(() => {
                const up = document.getElementById("tb-upload");
                const pill = document.getElementById("sync-status-pill");
                return Boolean(up && !up.disabled && pill && !pill.hidden && pill.dataset.state === "connected");
            }, null, { timeout: 15000 });
            const softLockAudit = await mobileSyncPage.evaluate(() => ({
                gisCalls: window.__gisCalls || [],
                barHidden: document.getElementById("offline-bar")?.hidden === true,
                dotCleared: !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-dot"),
                onlineWritable: !document.getElementById("tb-upload")?.disabled,
            }));
            ok(
                softLockAudit.gisCalls.length === 0 &&
                softLockAudit.barHidden &&
                softLockAudit.dotCleared &&
                softLockAudit.onlineWritable,
                "Soft Lock (#btn-lock) + re-unlock on same tab reconnected 100% silently with ZERO GIS calls"
            );

            // Full Logout (#btn-logout) MUST clear the RAM token (falls through to single-shot GIS -> quiet fallback on popup_closed)
            await mobileSyncPage.click("#btn-logout");
            await mobileSyncPage.waitForSelector("#mp-offline-badge", { timeout: 15000 });
            await mobileSyncPage.evaluate(() => {
                window.__gisCalls = [];
                window.__gisFailNext = "popup_closed";
            });
            await unlockInput(mobileSyncPage, MASTER_PW);
            await onMain(mobileSyncPage);
            await mobileSyncPage.waitForFunction(() => {
                const btn = document.getElementById("btn-sync-offline");
                return Boolean(btn && !btn.disabled && btn.classList.contains("is-offline-dot"));
            }, null, { timeout: 10000 });
            const fullLogoutAudit = await mobileSyncPage.evaluate(() => ({
                gisCalls: window.__gisCalls || [],
                modalCount: document.querySelectorAll(".modal-card").length,
                barHidden: document.getElementById("offline-bar")?.hidden === true,
                pillHidden: document.getElementById("sync-status-pill")?.hidden === true,
                hasDot: document.getElementById("btn-sync-offline")?.classList.contains("is-offline-dot") === true,
                uploadDisabled: document.getElementById("tb-upload")?.disabled === true,
            }));
            ok(
                fullLogoutAudit.gisCalls.length === 1 &&
                fullLogoutAudit.gisCalls[0].prompt === "" &&
                fullLogoutAudit.modalCount === 0 &&
                fullLogoutAudit.barHidden &&
                fullLogoutAudit.pillHidden &&
                fullLogoutAudit.hasDot &&
                fullLogoutAudit.uploadDisabled,
                "Full Logout (#btn-logout) cleared Soft-Lock RAM token (triggered single-shot GIS, quiet fallback on popup_closed with 0 modals & amber dot)"
            );
        } finally {
            drive.offline = false;
            drive.gisOffline = false;
            autoSyncCspViolations.push(...mobileSyncPage.cspViolations);
            await mobileSyncPage.context().close();
        }

        ok(
            autoSyncCspViolations.length === 0 && autoSyncPageErrors.length === 0,
            "Smart Auto-Sync & Connection Pill matrix: zero CSP violations and zero pageerrors" +
            (autoSyncCspViolations.length ? " CSP:" + autoSyncCspViolations[0] : "") +
            (autoSyncPageErrors.length ? " ERR:" + autoSyncPageErrors[0] : "")
        );
    }

    console.log("14. CSP & runtime errors");
    ok(page.cspViolations.length === 0, "zero CSP violations" + (page.cspViolations.length ? ": " + page.cspViolations[0] : ""));
    ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors[0] : ""));

    await browser.close();
    finish();
})().catch((e) => {
    global.slowDownloads = null;
    drive.offline = false;
    drive.gisOffline = false;
    drive.userEmail = DEFAULT_EMAIL;
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
