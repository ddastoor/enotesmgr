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
            barVisible: !document.getElementById("offline-bar").hidden,
            barText: document.getElementById("offline-sync-status").textContent,
            newDis: document.getElementById("tb-new").disabled,
            uploadDis: document.getElementById("tb-upload").disabled,
            newSensDis: document.getElementById("tb-new-sensitive").disabled,
            upSensDis: document.getElementById("tb-upload-sensitive").disabled,
            saveDis: document.getElementById("tb-save").disabled,
            renameDis: document.getElementById("tb-rename").disabled,
            deleteDis: document.getElementById("tb-delete").disabled,
        }));
        ok(
            offlineUi.barVisible &&
            (offlineUi.barText.includes("Offline") || offlineUi.barText.includes("Back online")) &&
            offlineUi.barText.includes("Last synced") &&
            offlineUi.newDis && offlineUi.uploadDis && offlineUi.newSensDis && offlineUi.upSensDis &&
            offlineUi.saveDis && offlineUi.renameDis && offlineUi.deleteDis,
            "offline unlock enters Cached Read-Only mode (#offline-bar visible, write toolbar buttons disabled)"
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
    await page.click("#btn-connect-sync");
    await clickModal(page, "Google sign-in was cancelled or failed", "OK");
    ok(await page.isVisible("#offline-bar"), "Connect & Sync while GIS offline fails gracefully without hanging");

    // 5b. Go online WITHOUT reloading (proves google.js clears gisReadyPromise on script error!)
    drive.offline = false;
    drive.gisOffline = false;
    drive.userEmail = "other@gmail.com";
    await page.click("#btn-connect-sync");
    await clickModal(page, "does not match the offline vault account", "OK");
    {
        const d = await dumpVaultIdb(page);
        ok(
            (await page.isVisible("#offline-bar")) &&
            d.device_meta.length === 1 &&
            d.device_meta[0].value.accountEmail === DEFAULT_EMAIL &&
            d.vault_entries.length === 4,
            "GIS recovered after offline failure without reload; wrong Google email rejected cleanly without corrupting local vault"
        );
    }

    // 5c. Second-login cancel (__gisFailNext = "popup_closed") does not hang
    drive.userEmail = DEFAULT_EMAIL;
    await page.evaluate(() => { window.__gisFailNext = "popup_closed"; });
    await page.click("#btn-connect-sync");
    await modal(page, "Google sign-in was cancelled or failed").waitFor({ timeout: 5000 });
    await clickModal(page, "Google sign-in was cancelled or failed", "OK");
    ok(await page.isVisible("#offline-bar"), "second-login popup_closed cancel settles cleanly without hanging");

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
    await page.click("#btn-connect-sync");
    await page.waitForFunction(() => document.getElementById("offline-bar").hidden, null, { timeout: 15000 });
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
    await page.click("#btn-connect-sync");
    await page.waitForFunction(() => document.getElementById("offline-bar").hidden, null, { timeout: 15000 });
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
    await page.click("#btn-connect-sync");
    await page.waitForFunction(() => {
        const bar = document.getElementById("offline-bar");
        const msg = document.querySelector("#media-viewer .viewer-message")?.textContent || "";
        const dl = document.getElementById("tb-download");
        return Boolean(bar && bar.hidden && msg.includes("Download this note to view") && dl && !dl.disabled);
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
    await page.click("#btn-connect-sync");
    await page.waitForFunction(() => {
        const bar = document.getElementById("offline-bar");
        const msg = document.querySelector("#media-viewer .viewer-message")?.textContent || "";
        const dl = document.getElementById("tb-download");
        return Boolean(bar && bar.hidden && msg.includes("Download this note to view") && dl && !dl.disabled);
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
    await page.click("#btn-connect-sync");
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
        await page.click("#btn-connect-sync");
        await page.waitForFunction(() => document.getElementById("offline-bar").hidden, null, { timeout: 15000 });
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

    console.log("11. CSP & runtime errors");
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
