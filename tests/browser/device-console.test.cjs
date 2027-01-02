// Real-Chromium E2E & adversarial security tests for the PC-Only Trusted Devices Admin Console
// and Per-Device Revocation Kill-Switch:
//   1. Zero-byte fresh settings.json parity (untrusted setup creates no trusted_devices/admin_device_ids)
//      + Service Worker enotesmgr-shell-v28 precaching Wave A, Wave B, Wave D & core lib modules
//   2. PC Admin setup, automatic per-device registration, Master Password guard & Rename
//   3. Multi-device registration (Admin PC + Mobile Phone + Work Laptop) with real separate IDB vaults
//   4. 1-Click Single-Device Revoke (Lost Phone ONLY) without bumping device_epoch:
//      - Lost-Phone Checklist links (device-activity, connections, android/find)
//      - Phone Connect & Sync wipes IDB + override_auth + drafts and forces logout
//      - Work Laptop Connect & Sync succeeds cleanly without wiping
//   5. Adversarial Mobile (360x700) & Chrome "Desktop site" spoofing defense (zero device names in DOM)
//   6. Escape Hatch native <dialog id="admin-escape-modal"> (negative + 16-digit Recovery Code +
//      32-char Local Override Key + .key file upload + Admin promotion/demotion + RAM-only reset)
//   7. Revoke All Other Devices (device_epoch bump, Keep keeps PC active & preserves PC passkey,
//      Work Laptop wiped on reconnect) + masterPassword.js online revokedRemotely override re-gate
//   8. Offline read-only guard (PC & Mobile) + online Forget Device cleanup
//   9. Zero pageerrors, zero CSP violations, zero unexpected external requests
//
// Usage: node device-console.test.cjs <baseUrl>   (normally via ../run-all.mjs)

const {
    chromium,
    fs,
    drive,
    driveLog,
    folderByName,
    ok,
    finish,
    newPage,
    modal,
    clickModal,
    login,
    unlockInput,
    onMain,
    logout,
    recoveryFiles,
    readDownload,
} = require("./lib/harness.cjs");
const path = require("path");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "AdminConsole123!";
const MOBILE_UA =
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";
const DESKTOP_UA =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

const fileByName = (name) => [...drive.values()].find((f) => f.name === name);

async function waitStatusDone(page) {
    await page.waitForFunction(() => {
        const s = document.querySelector(".status-overlay");
        return !s || s.style.display === "none";
    }, null, { timeout: 20000 });
}

async function openSettingsReady(page) {
    await page.click("#btn-settings");
    await page.waitForSelector("#set-device-console", { timeout: 15000 });
    await waitStatusDone(page);
    await page.waitForFunction(() => {
        const body = document.getElementById("set-device-console-body");
        const locked = document.getElementById("set-device-console-locked");
        return Boolean((body && !body.hidden) || (locked && !locked.hidden));
    }, null, { timeout: 15000 });
}

async function dumpIdb(page) {
    return page.evaluate(async () => {
        const db = await new Promise((resolve, reject) => {
            const req = indexedDB.open("enotesmgr-vault");
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
        try {
            const stores = Array.from(db.objectStoreNames).sort();
            const readEntries = (storeName) => {
                if (!db.objectStoreNames.contains(storeName)) return Promise.resolve([]);
                return new Promise((resolve, reject) => {
                    const tx = db.transaction(storeName, "readonly");
                    const st = tx.objectStore(storeName);
                    const keysReq = st.getAllKeys();
                    keysReq.onsuccess = async () => {
                        const keys = keysReq.result || [];
                        const rows = [];
                        for (const k of keys) {
                            const val = await new Promise((res, rej) => {
                                const g = st.get(k);
                                g.onsuccess = () => res(g.result);
                                g.onerror = () => rej(g.error);
                            });
                            rows.push({ key: k, value: val });
                        }
                        resolve(rows);
                    };
                    keysReq.onerror = () => reject(keysReq.error);
                });
            };
            const countStore = (storeName) => {
                if (!db.objectStoreNames.contains(storeName)) return Promise.resolve(0);
                return new Promise((resolve, reject) => {
                    const tx = db.transaction(storeName, "readonly");
                    const req = tx.objectStore(storeName).count();
                    req.onsuccess = () => resolve(req.result);
                    req.onerror = () => reject(req.error);
                });
            };
            return {
                stores,
                device_meta: await readEntries("device_meta"),
                vault_manifest: await readEntries("vault_manifest"),
                vault_entries_count: await countStore("vault_entries"),
                device_key_count: await countStore("device_key"),
                webauthn_keys: await readEntries("webauthn_keys"),
                edit_drafts: await readEntries("edit_drafts"),
                vault_prefs: await readEntries("vault_prefs"),
            };
        } finally {
            db.close();
        }
    });
}

async function seedOverrideAuthPref(page, acctKey, email) {
    await page.evaluate(async ({ key, mail }) => {
        const db = await new Promise((resolve, reject) => {
            const req = indexedDB.open("enotesmgr-vault");
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
        try {
            await new Promise((resolve, reject) => {
                const tx = db.transaction("vault_prefs", "readwrite");
                const st = tx.objectStore("vault_prefs");
                st.put({ authorized: true, updatedAt: Date.now() }, `override_auth:${key}`);
                st.put({ authorized: true, updatedAt: Date.now() }, `override_auth:email:${mail.toLowerCase()}`);
                tx.oncomplete = () => resolve();
                tx.onerror = () => reject(tx.error);
                tx.onabort = () => reject(tx.error);
            });
        } finally {
            db.close();
        }
    }, { key: acctKey, mail: email });
}

async function installWebAuthnMock(page) {
    await page.addInitScript(() => {
        const prfBytes = new Uint8Array(32);
        for (let i = 0; i < 32; i++) prfBytes[i] = (i * 11 + 7) & 0xff;
        const credId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]).buffer;
        window.PublicKeyCredential = function PublicKeyCredential() {};
        Object.defineProperty(navigator, "credentials", {
            configurable: true,
            value: {
                async create() {
                    return {
                        id: "mock-cred-id",
                        rawId: credId,
                        type: "public-key",
                        getClientExtensionResults() {
                            return { prf: { enabled: true, results: { first: prfBytes.buffer.slice(0) } } };
                        },
                    };
                },
                async get() {
                    return {
                        id: "mock-cred-id",
                        rawId: credId,
                        type: "public-key",
                        getClientExtensionResults() {
                            return { prf: { results: { first: prfBytes.buffer.slice(0) } } };
                        },
                    };
                },
            },
        });
    });
}

(async () => {
    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
        .toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;

    const browser = await chromium.launch();
    const allErrors = [];
    const unexpectedExternalRequests = [];
    const cspViolations = [];

    const openTrackedPage = async (opts = {}) => {
        const p = await newPage(browser, opts);
        p.on("pageerror", (e) => allErrors.push(e.message));
        p.on("console", (msg) => {
            if (/Content Security Policy/i.test(msg.text())) cspViolations.push(msg.text());
        });
        await p.context().route("**/*", (route) => {
            const url = route.request().url();
            if (
                url.startsWith("http://localhost:") ||
                url.startsWith("http://127.0.0.1:") ||
                url.startsWith("https://accounts.google.com/gsi/client") ||
                url.startsWith("https://www.googleapis.com/") ||
                url.startsWith("https://fonts.googleapis.com/") ||
                url.startsWith("data:") ||
                url.startsWith("blob:")
            ) {
                return route.fallback();
            }
            unexpectedExternalRequests.push(url);
            return route.abort("blockedbyclient");
        });
        return p;
    };

    const readDriveSettings = (fp) => {
        const sf = fileByName("settings.json");
        return JSON.parse(C.decryptData(sf.content, fp));
    };

    // -----------------------------------------------------------------------
    // 1. Setup brand-new account on Admin PC + SW v22 precache + zero-byte parity
    // -----------------------------------------------------------------------
    console.log("1. PC setup, zero-byte parity, SW v22 precache & Admin Console initial state");
    const pcPage = await openTrackedPage({
        viewport: { width: 1280, height: 800 },
        userAgent: DESKTOP_UA,
    });
    await installWebAuthnMock(pcPage);
    await pcPage.reload();

    // Verify SW registers & caches Wave A + Wave B + Wave D + core lib modules in enotesmgr-shell-v28
    const swInfo = await pcPage.evaluate(async () => {
        if (!("serviceWorker" in navigator)) return { ok: false };
        const reg = await Promise.race([
            navigator.serviceWorker.ready,
            new Promise((_, rej) => setTimeout(() => rej(new Error("sw timeout")), 15000)),
        ]);
        const cacheNames = await caches.keys();
        const v28 = cacheNames.find((n) => n === "enotesmgr-shell-v28");
        let hasDeviceConsole = false;
        let hasAndroidDownload = false;
        let hasCsvImport = false;
        let hasTemplates = false;
        let hasAutoSync = false;
        let hasNoteSensitivity = false;
        let hasAuthHub = false;
        let hasNoteFilters = false;
        let hasHomeDashboard = false;
        let hasStorageAnalyzer = false;
        let hasEmergencyBinder = false;
        let hasEmailAlias = false;
        let hasPhishingGuard = false;
        let hasLocalFolderBackup = false;
        let hasPasskeys = false;
        if (v28) {
            const cache = await caches.open(v28);
            const keys = await cache.keys();
            hasDeviceConsole = keys.some((r) => r.url.endsWith("/js/lib/deviceConsole.js"));
            hasAndroidDownload = keys.some((r) => r.url.endsWith("/js/lib/androidDownload.js"));
            hasCsvImport = keys.some((r) => r.url.endsWith("/js/lib/csvImport.js"));
            hasTemplates = keys.some((r) => r.url.endsWith("/js/lib/templates.js"));
            hasAutoSync = keys.some((r) => r.url.endsWith("/js/lib/autoSync.js"));
            hasNoteSensitivity = keys.some((r) => r.url.endsWith("/js/lib/noteSensitivity.js"));
            hasAuthHub = keys.some((r) => r.url.endsWith("/js/lib/authenticatorHub.js"));
            hasNoteFilters = keys.some((r) => r.url.endsWith("/js/lib/noteFilters.js"));
            hasHomeDashboard = keys.some((r) => r.url.endsWith("/js/lib/homeDashboard.js"));
            hasStorageAnalyzer = keys.some((r) => r.url.endsWith("/js/lib/storageAnalyzer.js"));
            hasEmergencyBinder = keys.some((r) => r.url.endsWith("/js/lib/emergencyBinder.js"));
            hasEmailAlias = keys.some((r) => r.url.endsWith("/js/lib/emailAlias.js"));
            hasPhishingGuard = keys.some((r) => r.url.endsWith("/js/lib/phishingGuard.js"));
            hasLocalFolderBackup = keys.some((r) => r.url.endsWith("/js/lib/localFolderBackup.js"));
            hasPasskeys = keys.some((r) => r.url.endsWith("/js/lib/passkeys.js"));
        }
        return {
            active: Boolean(reg && reg.active),
            cacheNames,
            hasDeviceConsole,
            hasAndroidDownload,
            hasCsvImport,
            hasTemplates,
            hasAutoSync,
            hasNoteSensitivity,
            hasAuthHub,
            hasNoteFilters,
            hasHomeDashboard,
            hasStorageAnalyzer,
            hasEmergencyBinder,
            hasEmailAlias,
            hasPhishingGuard,
            hasLocalFolderBackup,
            hasPasskeys,
        };
    });
    ok(
        swInfo.active &&
            swInfo.hasDeviceConsole &&
            swInfo.hasAndroidDownload &&
            swInfo.hasCsvImport &&
            swInfo.hasTemplates &&
            swInfo.hasAutoSync &&
            swInfo.hasNoteSensitivity &&
            swInfo.hasAuthHub &&
            swInfo.hasNoteFilters &&
            swInfo.hasHomeDashboard &&
            swInfo.hasStorageAnalyzer &&
            swInfo.hasEmergencyBinder &&
            swInfo.hasEmailAlias &&
            swInfo.hasPhishingGuard &&
            swInfo.hasLocalFolderBackup &&
            swInfo.hasPasskeys,
        `Service Worker active with enotesmgr-shell-v28 precaching core, Wave A, Wave B & Wave D libs (caches: ${(swInfo.cacheNames || []).join(", ")})`
    );

    await login(pcPage);
    await pcPage.fill("#su-pwd", MASTER_PW);
    await pcPage.fill("#su-pwd2", MASTER_PW);
    const [recDl] = await Promise.all([
        pcPage.waitForEvent("download"),
        pcPage.click("#su-finish"),
    ]);
    const recoveryCodes = await readDownload(recDl);
    await clickModal(pcPage, "Recovery codes downloaded", "I've saved them");
    await onMain(pcPage);
    await waitStatusDone(pcPage);

    const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
    {
        const initialSettings = readDriveSettings(FP);
        ok(
            !("trusted_devices" in initialSettings) && !("admin_device_ids" in initialSettings),
            "fresh untrusted setup omits trusted_devices and admin_device_ids from settings.json (0-byte parity)"
        );
    }

    // Create a real note so offline caches carry encrypted data
    await pcPage.click("#tb-new");
    await modal(pcPage, "Enter a name for the new note").locator("input").fill("Vault Plan");
    await clickModal(pcPage, "Enter a name for the new note", "OK");
    await pcPage.waitForFunction(() => document.querySelector("#file-select").value === "Vault Plan");
    await waitStatusDone(pcPage);
    await pcPage.keyboard.type("Confidential family vault checklist 8821");
    await pcPage.click("#tb-save");
    await waitStatusDone(pcPage);

    // -----------------------------------------------------------------------
    // 2. Trust PC, designate PC as Admin (Cancel + Wrong PW + Valid PW), Rename PC
    // -----------------------------------------------------------------------
    console.log("2. Trust PC browser, auto-register, designate Admin PC & Rename");
    await openSettingsReady(pcPage);
    ok(
        (await pcPage.locator("#set-device-console-body").isVisible()) &&
            (await pcPage.locator("#set-device-console-locked").isHidden()) &&
            (await pcPage.locator("#set-admin-status-badge").textContent()).includes("PC Console Ready") &&
            (await pcPage.locator("#set-trusted-devices-list").textContent()).includes("No trusted offline devices"),
        "unconfigured desktop PC opens Admin Console with ready badge and empty device list"
    );

    // Trust PC from Settings -> auto-registers PC in encrypted Drive settings.json.trusted_devices
    await pcPage.click("#btn-trust-sync");
    await waitStatusDone(pcPage);
    await pcPage.waitForFunction(
        () => document.querySelectorAll("#set-trusted-devices-list .device-console-row").length === 1,
        null,
        { timeout: 15000 }
    );

    const pcIdb = await dumpIdb(pcPage);
    const pcDeviceId = pcIdb.device_meta[0]?.value?.deviceId || "";
    const pcBrowserId =
        pcIdb.vault_prefs.find((p) => p.key === "browser_device_id")?.value?.value || "";
    {
        const s = readDriveSettings(FP);
        const reg = s.trusted_devices && s.trusted_devices[pcDeviceId];
        ok(
            pcDeviceId.startsWith("dev-") &&
                pcBrowserId.startsWith("brw-") &&
                Boolean(reg) &&
                reg.browserDeviceId === pcBrowserId &&
                reg.isMobile === false &&
                reg.revokedAt === null,
            `PC auto-registered in Drive settings.json.trusted_devices (${pcDeviceId} -> "${reg?.label}")`
        );
    }

    // Lock Admin Console to this PC: test Cancel first
    await pcPage.click("#btn-set-admin-console");
    await clickModal(pcPage, "Lock Admin Console to this PC", "Cancel");
    ok(
        !("admin_device_ids" in readDriveSettings(FP)),
        "cancelling Lock Admin Console leaves admin_device_ids unset"
    );

    // Test wrong Master Password rejection
    await pcPage.click("#btn-set-admin-console");
    await clickModal(pcPage, "Lock Admin Console to this PC", "OK");
    {
        const pwdM = modal(pcPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill("WrongPass999");
        await clickModal(pcPage, "Enter your master password to continue", "Continue");
        await clickModal(pcPage, "Incorrect master password", "OK");
    }
    ok(
        !("admin_device_ids" in readDriveSettings(FP)),
        "wrong Master Password rejected when designating Admin PC"
    );

    // Designate PC with valid Master Password
    await pcPage.click("#btn-set-admin-console");
    await clickModal(pcPage, "Lock Admin Console to this PC", "OK");
    {
        const pwdM = modal(pcPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(pcPage, "Enter your master password to continue", "Continue");
    }
    await waitStatusDone(pcPage);
    await pcPage.waitForFunction(
        () => (document.getElementById("set-admin-status-badge")?.textContent || "").includes("Admin Console active"),
        null,
        { timeout: 15000 }
    );
    {
        const s = readDriveSettings(FP);
        ok(
            Array.isArray(s.admin_device_ids) &&
                s.admin_device_ids.length === 1 &&
                s.admin_device_ids[0] === pcBrowserId &&
                (await pcPage.locator("#btn-set-admin-console").isHidden()) &&
                (await pcPage.locator("#btn-remove-admin-console").isVisible()),
            "valid Master Password locks Admin Console to PC's browserDeviceId and updates UI controls"
        );
    }

    // Rename PC via .btn-rename-device: reject blank, then accept "Home Desktop PC"
    await pcPage.locator(`.device-console-row[data-device-id="${pcDeviceId}"] .btn-rename-device`).click();
    {
        const renameM = modal(pcPage, "Rename Device");
        await renameM.waitFor();
        await renameM.locator("input").fill("   ");
        await clickModal(pcPage, "Rename Device", "OK");
        const errTxt = (await renameM.locator(".inline-error").textContent()).trim();
        ok(errTxt.length > 0, `blank device rename rejected inline ("${errTxt}")`);
        await renameM.locator("input").fill("Home Desktop PC");
        await clickModal(pcPage, "Rename Device", "OK");
    }
    await waitStatusDone(pcPage);
    await pcPage.waitForFunction(
        (id) =>
            document
                .querySelector(`.device-console-row[data-device-id="${id}"] .device-console-name`)
                ?.textContent.trim() === "Home Desktop PC",
        pcDeviceId,
        { timeout: 15000 }
    );
    ok(
        readDriveSettings(FP).trusted_devices[pcDeviceId].label === "Home Desktop PC",
        'renamed PC persisted as "Home Desktop PC" in Drive settings.json'
    );

    // Also generate a real Local Override Key on Admin PC so we can test BOTH Override Key & .key file later
    await pcPage.click("#btn-override-generate");
    {
        const pwdM = modal(pcPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(pcPage, "Enter your master password to continue", "Continue");
    }
    await pcPage.waitForSelector("#override-key-display", { timeout: 15000 });
    const overrideKeyRaw = (await pcPage.locator("#override-key-display").textContent()).trim();
    const [keyFileDl] = await Promise.all([
        pcPage.waitForEvent("download"),
        pcPage.click("#btn-override-download-key"),
    ]);
    const overrideKeyFilePath = await keyFileDl.path();
    const overrideKeyFileText = fs.readFileSync(overrideKeyFilePath, "utf8");
    await clickModal(pcPage, "Local Override Key", "Done");
    await waitStatusDone(pcPage);
    ok(
        overrideKeyRaw.replace(/-/g, "").length === 32 && overrideKeyFileText.includes("KEY="),
        "generated real Local Override Key and .key file for Escape Hatch and revocation tests"
    );

    // -----------------------------------------------------------------------
    // 3. Register real Mobile Phone & real Work Laptop contexts
    // -----------------------------------------------------------------------
    console.log("3. Real Multi-Device registration: Mobile Phone + Work Laptop");
    const phonePage = await openTrackedPage({
        viewport: { width: 360, height: 700 },
        userAgent: MOBILE_UA,
        hasTouch: true,
        isMobile: true,
    });
    await login(phonePage);
    await phonePage.check("#mp-trust-device");
    await unlockInput(phonePage, MASTER_PW);
    await onMain(phonePage);
    await waitStatusDone(phonePage);

    const phoneIdb0 = await dumpIdb(phonePage);
    const phoneDeviceId = phoneIdb0.device_meta[0]?.value?.deviceId || "";
    const phoneBrowserId =
        phoneIdb0.vault_prefs.find((p) => p.key === "browser_device_id")?.value?.value || "";
    // Seed override_auth pref on Phone to prove revocation wipes override_auth too!
    await seedOverrideAuthPref(phonePage, "primary", drive.userEmail);

    const laptopPage = await openTrackedPage({
        viewport: { width: 1280, height: 800 },
        userAgent: DESKTOP_UA,
    });
    await login(laptopPage);
    await laptopPage.check("#mp-trust-device");
    await unlockInput(laptopPage, MASTER_PW);
    await onMain(laptopPage);
    await waitStatusDone(laptopPage);

    const laptopIdb0 = await dumpIdb(laptopPage);
    const laptopDeviceId = laptopIdb0.device_meta[0]?.value?.deviceId || "";
    {
        const s = readDriveSettings(FP);
        ok(
            phoneDeviceId.startsWith("dev-") &&
                laptopDeviceId.startsWith("dev-") &&
                phoneDeviceId !== pcDeviceId &&
                laptopDeviceId !== pcDeviceId &&
                phoneDeviceId !== laptopDeviceId &&
                Boolean(s.trusted_devices[phoneDeviceId]) &&
                s.trusted_devices[phoneDeviceId].isMobile === true &&
                Boolean(s.trusted_devices[laptopDeviceId]) &&
                s.trusted_devices[laptopDeviceId].isMobile === false,
            `all 3 devices registered with unique dev-* IDs in Drive settings.json (PC=${pcDeviceId}, Phone=${phoneDeviceId}, Laptop=${laptopDeviceId})`
        );
    }

    // Reload Settings on Admin PC and rename Phone & Work Laptop to distinct test names
    await pcPage.click("#set-cancel");
    await onMain(pcPage);
    await openSettingsReady(pcPage);
    ok(
        (await pcPage.locator("#set-trusted-devices-list .device-console-row").count()) === 3,
        "Admin PC console lists all 3 registered devices"
    );

    const renameDevice = async (devId, newName) => {
        await pcPage.locator(`.device-console-row[data-device-id="${devId}"] .btn-rename-device`).click();
        const m = modal(pcPage, "Rename Device");
        await m.waitFor();
        await m.locator("input").fill(newName);
        await clickModal(pcPage, "Rename Device", "OK");
        await waitStatusDone(pcPage);
        await pcPage.waitForFunction(
            ({ id, name }) =>
                document
                    .querySelector(`.device-console-row[data-device-id="${id}"] .device-console-name`)
                    ?.textContent.trim() === name,
            { id: devId, name: newName },
            { timeout: 15000 }
        );
    };
    await renameDevice(phoneDeviceId, "Pixel 8 · Android");
    await renameDevice(laptopDeviceId, "Work Laptop · Chrome");

    // Verify PC's own row has NO Revoke Device button (self-revocation blocked in UI & engine)
    ok(
        (await pcPage
            .locator(`.device-console-row[data-device-id="${pcDeviceId}"] .btn-revoke-single-device`)
            .count()) === 0,
        "Admin PC's own row does not render a Revoke Device button"
    );

    // Put BOTH Phone and Work Laptop into unlocked offline mode (plus seed an encrypted draft on Phone)
    drive.offline = true;
    drive.gisOffline = true;
    await phonePage.reload();
    await phonePage.waitForSelector("#mp-offline-badge");
    await unlockInput(phonePage, MASTER_PW);
    await onMain(phonePage);
    await waitStatusDone(phonePage);

    await laptopPage.reload();
    await laptopPage.waitForSelector("#mp-offline-badge");
    await unlockInput(laptopPage, MASTER_PW);
    await onMain(laptopPage);
    await waitStatusDone(laptopPage);

    // Re-enable Drive for Admin PC revocation
    drive.offline = false;
    drive.gisOffline = false;

    // -----------------------------------------------------------------------
    // 4. 1-Click Single-Device Revoke (Lost Phone ONLY!)
    // -----------------------------------------------------------------------
    console.log("4. 1-Click Single-Device Revoke (Lost Phone ONLY) without bumping device_epoch");
    // Negative: wrong Master Password rejected
    await pcPage
        .locator(`.device-console-row[data-device-id="${phoneDeviceId}"] .btn-revoke-single-device`)
        .click();
    await clickModal(pcPage, "Revoke Device", "OK");
    {
        const pwdM = modal(pcPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill("BadMaster99");
        await clickModal(pcPage, "Enter your master password to continue", "Continue");
        await clickModal(pcPage, "Incorrect master password", "OK");
    }
    ok(
        readDriveSettings(FP).trusted_devices[phoneDeviceId].revokedAt === null,
        "wrong Master Password did not revoke Pixel 8 · Android"
    );

    // Valid Master Password -> revokes ONLY Pixel 8 · Android
    await pcPage
        .locator(`.device-console-row[data-device-id="${phoneDeviceId}"] .btn-revoke-single-device`)
        .click();
    await clickModal(pcPage, "Revoke Device", "OK");
    {
        const pwdM = modal(pcPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(pcPage, "Enter your master password to continue", "Continue");
    }
    await waitStatusDone(pcPage);

    // Verify Lost-Phone Checklist modal has all 3 Google emergency links
    {
        const checklistModal = modal(pcPage, "Lost-Phone Checklist");
        await checklistModal.waitFor({ timeout: 15000 });
        const hrefs = await checklistModal
            .locator("a")
            .evaluateAll((as) => as.map((a) => ({ href: a.getAttribute("href"), rel: a.getAttribute("rel"), target: a.getAttribute("target") })));
        const hasDeviceAct = hrefs.some((x) => x.href === "https://myaccount.google.com/device-activity" && x.target === "_blank" && x.rel.includes("noopener"));
        const hasConns = hrefs.some((x) => x.href === "https://myaccount.google.com/connections" && x.target === "_blank" && x.rel.includes("noopener"));
        const hasFind = hrefs.some((x) => x.href === "https://www.google.com/android/find" && x.target === "_blank" && x.rel.includes("noopener"));
        ok(
            hasDeviceAct && hasConns && hasFind,
            "Lost-Phone Checklist modal shows all 3 hardened Google emergency links (device-activity, connections, android/find)"
        );
        await clickModal(pcPage, "Lost-Phone Checklist", "Done");
    }

    // Verify Drive settings.json: epoch UNCHANGED, ONLY phone revoked
    {
        const s = readDriveSettings(FP);
        ok(
            (s.device_epoch || 0) === 0 &&
                typeof s.trusted_devices[phoneDeviceId].revokedAt === "number" &&
                s.trusted_devices[phoneDeviceId].revokedAt > 0 &&
                s.trusted_devices[pcDeviceId].revokedAt === null &&
                s.trusted_devices[laptopDeviceId].revokedAt === null,
            "single-device revoke set revokedAt ONLY on Pixel 8 without incrementing device_epoch (PC & Work Laptop untouched)"
        );
    }

    // Phone clicks Connect & Sync Google -> detects per-device revocation, wipes entire IDB + override_auth, forces logout!
    await phonePage.click("#btn-sync-offline");
    await modal(phonePage, "This device was revoked from another session").waitFor({ timeout: 15000 });
    const revAlertText = await modal(phonePage, "This device was revoked from another session").textContent();
    ok(
        revAlertText.includes("revoked") && revAlertText.includes("Offline data on this device has been cleared."),
        "revoked phone displayed expected revocation alert"
    );
    await clickModal(phonePage, "This device was revoked from another session", "OK");
    await phonePage.waitForSelector("#login-btn", { timeout: 15000 });
    {
        const wiped = await dumpIdb(phonePage);
        const hasOverridePref = wiped.vault_prefs.some((p) => String(p.key).startsWith("override_auth:"));
        const keptBrowserId = wiped.vault_prefs.some(
            (p) => p.key === "browser_device_id" && p.value?.value === phoneBrowserId
        );
        ok(
            wiped.device_meta.length === 0 &&
                wiped.vault_manifest.length === 0 &&
                wiped.vault_entries_count === 0 &&
                wiped.device_key_count === 0 &&
                wiped.edit_drafts.length === 0 &&
                !hasOverridePref &&
                keptBrowserId,
            "revoked phone wiped IDB vault + override_auth prefs cleanly while preserving stable browser_device_id"
        );
    }

    // Work Laptop clicks Connect & Sync Google -> reconnects & syncs 100% cleanly without wiping!
    await laptopPage.click("#btn-sync-offline");
    await laptopPage.waitForFunction(
        () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
        null,
        { timeout: 15000 }
    );
    await waitStatusDone(laptopPage);
    {
        const laptopIdbAfter = await dumpIdb(laptopPage);
        ok(
            (await laptopPage.locator("#file-select").isVisible()) &&
                laptopIdbAfter.device_meta.length === 1 &&
                laptopIdbAfter.device_meta[0].value.deviceId === laptopDeviceId &&
                laptopIdbAfter.vault_entries_count >= 1,
            "Work Laptop reconnected and synced 100% cleanly without wiping after Lost Phone single-device revoke"
        );
    }

    // -----------------------------------------------------------------------
    // 5. Adversarial Mobile (360x700) & Chrome "Desktop Site" Spoofing Defense
    // -----------------------------------------------------------------------
    console.log('5. Adversarial Mobile (360x700) & Chrome "Desktop Site" spoofing defense');
    await login(phonePage);
    await unlockInput(phonePage, MASTER_PW);
    await onMain(phonePage);
    await waitStatusDone(phonePage);
    await openSettingsReady(phonePage);
    {
        const audit = await phonePage.evaluate(() => {
            const locked = document.getElementById("set-device-console-locked");
            const body = document.getElementById("set-device-console-body");
            const list = document.getElementById("set-trusted-devices-list");
            const revokeBtn = document.getElementById("btn-revoke-devices");
            const setAdminBtn = document.getElementById("btn-set-admin-console");
            const fullHtml = document.body.innerHTML;
            return {
                lockedVisible: Boolean(locked && !locked.hidden),
                bodyHidden: Boolean(body && body.hidden),
                listEmpty: Boolean(list && list.children.length === 0),
                revokeHidden: Boolean(revokeBtn && revokeBtn.hidden),
                setAdminHidden: Boolean(setAdminBtn && setAdminBtn.hidden),
                leaksAnyName:
                    fullHtml.includes("Home Desktop PC") ||
                    fullHtml.includes("Work Laptop") ||
                    fullHtml.includes("Pixel 8"),
                overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
            };
        });
        ok(
            audit.lockedVisible &&
                audit.bodyHidden &&
                audit.listEmpty &&
                audit.revokeHidden &&
                audit.setAdminHidden &&
                !audit.leaksAnyName &&
                !audit.overflow,
            `mobile (360x700) strictly locked out with ZERO device names in DOM and ZERO horizontal overflow (${JSON.stringify(audit)})`
        );
    }

    // Desktop-Site Spoofing Attack: brand-new non-admin Desktop Chrome context (1280x800, Desktop UA)
    const spoofDesktopPage = await openTrackedPage({
        viewport: { width: 1280, height: 800 },
        userAgent: DESKTOP_UA,
    });
    await login(spoofDesktopPage);
    await unlockInput(spoofDesktopPage, MASTER_PW);
    await onMain(spoofDesktopPage);
    await waitStatusDone(spoofDesktopPage);
    await openSettingsReady(spoofDesktopPage);
    {
        const spoofAudit = await spoofDesktopPage.evaluate(() => {
            const locked = document.getElementById("set-device-console-locked");
            const body = document.getElementById("set-device-console-body");
            const list = document.getElementById("set-trusted-devices-list");
            const revokeBtn = document.getElementById("btn-revoke-devices");
            const setAdminBtn = document.getElementById("btn-set-admin-console");
            const fullHtml = document.body.innerHTML;
            return {
                lockedVisible: Boolean(locked && !locked.hidden),
                bodyHidden: Boolean(body && body.hidden),
                listEmpty: Boolean(list && list.children.length === 0),
                revokeHidden: Boolean(revokeBtn && revokeBtn.hidden),
                setAdminHidden: Boolean(setAdminBtn && setAdminBtn.hidden),
                leaksAnyName:
                    fullHtml.includes("Home Desktop PC") ||
                    fullHtml.includes("Work Laptop") ||
                    fullHtml.includes("Pixel 8"),
            };
        });
        ok(
            spoofAudit.lockedVisible &&
                spoofAudit.bodyHidden &&
                spoofAudit.listEmpty &&
                spoofAudit.revokeHidden &&
                spoofAudit.setAdminHidden &&
                !spoofAudit.leaksAnyName,
            `Chrome "Desktop site" spoofing (1280x800 Desktop UA, non-admin browserDeviceId) STILL BLOCKED with ZERO device names in DOM`
        );
    }

    // -----------------------------------------------------------------------
    // 6. Escape Hatch (Negative/Adversarial + 16-digit Recovery Code + 32-char & .key Override Key)
    // -----------------------------------------------------------------------
    console.log("6. Escape Hatch native <dialog>: negative paths, Recovery Code, Override Key & .key file");
    await spoofDesktopPage.click("#btn-admin-escape-hatch");
    await spoofDesktopPage.waitForSelector("#admin-escape-modal[open]", { timeout: 10000 });

    // Negative 1: Wrong Master Password + Valid Recovery Code -> rejected!
    await spoofDesktopPage.fill("#admin-esc-master", "WrongMaster999!");
    await spoofDesktopPage.fill("#admin-esc-recovery", recoveryCodes[0]);
    await spoofDesktopPage.click("#btn-admin-esc-submit");
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() => !document.getElementById("admin-esc-error")?.hidden);
    ok(
        (await spoofDesktopPage.locator("#admin-esc-error").textContent()).includes("Incorrect Master Password") &&
            (await spoofDesktopPage.locator("#set-device-console-locked").isVisible()),
        "Escape Hatch rejected wrong Master Password + valid Recovery Code and stayed locked"
    );

    // Negative 2: Right Master Password + wrong 16-digit Recovery Code -> rejected!
    await spoofDesktopPage.fill("#admin-esc-master", MASTER_PW);
    await spoofDesktopPage.fill("#admin-esc-recovery", "0000000000000000");
    await spoofDesktopPage.click("#btn-admin-esc-submit");
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() =>
        (document.getElementById("admin-esc-error")?.textContent || "").includes("Invalid Recovery Code")
    );
    ok(
        await spoofDesktopPage.locator("#set-device-console-locked").isVisible(),
        "Escape Hatch rejected right Master Password + wrong Recovery Code and stayed locked"
    );

    // Negative 3: Right Master Password + malformed Override Key -> rejected!
    await spoofDesktopPage.fill("#admin-esc-recovery", "");
    await spoofDesktopPage.fill("#admin-esc-override", "BAD-KEY-1234");
    await spoofDesktopPage.click("#btn-admin-esc-submit");
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() =>
        (document.getElementById("admin-esc-error")?.textContent || "").includes("Invalid Local Override Key")
    );
    ok(
        await spoofDesktopPage.locator("#set-device-console-locked").isVisible(),
        "Escape Hatch rejected right Master Password + malformed Override Key and stayed locked"
    );

    // Happy 1: Right Master Password + valid 16-digit Recovery Code -> unlocks Escape Hatch!
    await spoofDesktopPage.fill("#admin-esc-override", "");
    await spoofDesktopPage.fill("#admin-esc-recovery", recoveryCodes[0]);
    await spoofDesktopPage.click("#btn-admin-esc-submit");
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() => !document.getElementById("set-device-console-body")?.hidden);
    ok(
        (await spoofDesktopPage.locator("#admin-escape-modal").count()) === 0 &&
            (await spoofDesktopPage.locator("#set-admin-status-badge").textContent()).includes("Escape Hatch unlocked") &&
            (await spoofDesktopPage.locator("#set-trusted-devices-list .device-console-row").count()) === 3 &&
            recoveryFiles().length === 10,
        "Escape Hatch unlocked with 16-digit Recovery Code (non-destructive: all 10 codes preserved) and revealed devices"
    );

    // Promote this new PC to permanent Admin via #btn-set-admin-console, then remove it via #btn-remove-admin-console
    await spoofDesktopPage.click("#btn-set-admin-console");
    await clickModal(spoofDesktopPage, "Add this PC as Admin", "OK");
    {
        const pwdM = modal(spoofDesktopPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(spoofDesktopPage, "Enter your master password to continue", "Continue");
    }
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() =>
        (document.getElementById("set-admin-status-badge")?.textContent || "").includes("Admin Console active")
    );
    ok(
        readDriveSettings(FP).admin_device_ids.length === 2,
        "Escape Hatch allowed promoting new PC to permanent Admin (admin_device_ids.length === 2)"
    );

    // Remove new PC as Admin -> drops back to locked state immediately
    await spoofDesktopPage.click("#btn-remove-admin-console");
    await clickModal(spoofDesktopPage, "Remove this PC as Admin", "OK");
    {
        const pwdM = modal(spoofDesktopPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(spoofDesktopPage, "Enter your master password to continue", "Continue");
    }
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() => !document.getElementById("set-device-console-locked")?.hidden);
    ok(
        readDriveSettings(FP).admin_device_ids.length === 1 &&
            (await spoofDesktopPage.locator("#set-device-console-body").isHidden()),
        "removing new PC as Admin re-locks console immediately"
    );

    // Happy 2: Valid 32-char Local Override Key unlocks Escape Hatch + resets on leaving Settings (RAM-only!)
    await spoofDesktopPage.click("#btn-admin-escape-hatch");
    await spoofDesktopPage.waitForSelector("#admin-escape-modal[open]");
    await spoofDesktopPage.fill("#admin-esc-master", MASTER_PW);
    await spoofDesktopPage.fill("#admin-esc-override", overrideKeyRaw);
    await spoofDesktopPage.click("#btn-admin-esc-submit");
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() => !document.getElementById("set-device-console-body")?.hidden);
    ok(
        (await spoofDesktopPage.locator("#set-admin-status-badge").textContent()).includes("Escape Hatch unlocked"),
        "Escape Hatch unlocked cleanly with 32-char Local Override Key"
    );

    // Leave Settings and return -> RAM-only escape hatch MUST reset to locked!
    await spoofDesktopPage.click("#set-cancel");
    await onMain(spoofDesktopPage);
    await openSettingsReady(spoofDesktopPage);
    ok(
        (await spoofDesktopPage.locator("#set-device-console-locked").isVisible()) &&
            (await spoofDesktopPage.locator("#set-device-console-body").isHidden()),
        "Escape Hatch flag is strictly RAM-only and resets to locked on Settings teardown/re-entry"
    );

    // Happy 3: .key file upload unlocks Escape Hatch!
    await spoofDesktopPage.click("#btn-admin-escape-hatch");
    await spoofDesktopPage.waitForSelector("#admin-escape-modal[open]");
    await spoofDesktopPage.fill("#admin-esc-master", MASTER_PW);
    await spoofDesktopPage.setInputFiles("#admin-esc-override-file", {
        name: "enotesmgr-override.key",
        mimeType: "text/plain",
        buffer: Buffer.from(overrideKeyFileText, "utf8"),
    });
    await spoofDesktopPage.click("#btn-admin-esc-submit");
    await waitStatusDone(spoofDesktopPage);
    await spoofDesktopPage.waitForFunction(() => !document.getElementById("set-device-console-body")?.hidden);
    ok(
        (await spoofDesktopPage.locator("#set-admin-status-badge").textContent()).includes("Escape Hatch unlocked"),
        "Escape Hatch unlocked cleanly via .key file upload (#admin-esc-override-file)"
    );
    await spoofDesktopPage.context().close();

    // -----------------------------------------------------------------------
    // 7. Revoke All Other Devices (Keep PC trusted + Passkey Preservation!) + Offline Read-Only Guard
    // -----------------------------------------------------------------------
    console.log("7. Revoke All Other Devices (preserve PC passkey on Keep) & Offline Read-Only Guard");
    // Enroll a mocked WebAuthn passkey (Biometrics Only) on Admin PC first
    await pcPage.click("#set-cancel");
    await onMain(pcPage);
    await openSettingsReady(pcPage);
    await pcPage.waitForFunction(() => !document.getElementById("unlock-opt-biometrics")?.disabled, null, { timeout: 15000 });
    await pcPage.click("#unlock-opt-biometrics");
    {
        const pwdM = modal(pcPage, "Enable Biometrics Only");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(pcPage, "Enable Biometrics Only", "Continue");
    }
    await waitStatusDone(pcPage);
    await pcPage.waitForFunction(
        () => document.getElementById("unlock-opt-biometrics")?.getAttribute("aria-checked") === "true",
        null,
        { timeout: 15000 }
    );
    ok(
        (await dumpIdb(pcPage)).webauthn_keys.length === 1,
        "enrolled WebAuthn passkey (Biometrics Only) on Admin PC before Revoke All"
    );

    // Put Work Laptop into offline mode so we can verify epoch revocation kills it on reconnect
    drive.offline = true;
    drive.gisOffline = true;
    await laptopPage.reload();
    await laptopPage.waitForSelector("#mp-offline-badge");
    await unlockInput(laptopPage, MASTER_PW);
    await onMain(laptopPage);
    await waitStatusDone(laptopPage);
    drive.offline = false;
    drive.gisOffline = false;

    // Click #btn-revoke-devices on Admin PC -> choose "Keep this device trusted"
    await pcPage.click("#btn-revoke-devices");
    await clickModal(pcPage, "Revoke all trusted devices", "OK");
    {
        const pwdM = modal(pcPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(pcPage, "Enter your master password to continue", "Continue");
    }
    await clickModal(pcPage, "Keep this browser trusted?", "Keep this device trusted");
    await waitStatusDone(pcPage);
    await clickModal(pcPage, "Trusted devices revoked", "Done");
    await waitStatusDone(pcPage);

    {
        const s = readDriveSettings(FP);
        const pcIdbAfterRevAll = await dumpIdb(pcPage);
        ok(
            s.device_epoch === 1 &&
                s.trusted_devices[pcDeviceId].revokedAt === null &&
                s.trusted_devices[pcDeviceId].epoch === 1 &&
                typeof s.trusted_devices[laptopDeviceId].revokedAt === "number" &&
                pcIdbAfterRevAll.device_meta.length === 1 &&
                pcIdbAfterRevAll.device_meta[0].value.deviceEpoch === 1 &&
                pcIdbAfterRevAll.webauthn_keys.length === 1,
            "Revoke All incremented device_epoch to 1, revoked Work Laptop, kept Admin PC active at epoch 1, AND preserved Admin PC's passkey"
        );
    }

    // Work Laptop clicks Connect & Sync -> epoch kill-switch wipes it!
    await laptopPage.click("#btn-sync-offline");
    await modal(laptopPage, "This device was revoked from another session").waitFor({ timeout: 15000 });
    await clickModal(laptopPage, "This device was revoked from another session", "OK");
    await laptopPage.waitForSelector("#login-btn", { timeout: 15000 });
    ok(
        (await dumpIdb(laptopPage)).device_meta.length === 0,
        "Work Laptop wiped and logged out after global Revoke All device_epoch bump"
    );

    // Offline read-only guard on Admin PC: unlock via preserved Biometrics Only passkey, Admin Console visible, all mutating buttons disabled
    drive.offline = true;
    drive.gisOffline = true;
    await pcPage.reload();
    await pcPage.waitForSelector("#mp-offline-badge");
    await pcPage.waitForSelector("#btn-webauthn-unlock");
    await pcPage.click("#btn-webauthn-unlock");
    await onMain(pcPage);
    await waitStatusDone(pcPage);
    await openSettingsReady(pcPage);
    {
        const offlineGuard = await pcPage.evaluate(() => ({
            bodyVisible: !document.getElementById("set-device-console-body")?.hidden,
            revokeDisabled: Boolean(document.getElementById("btn-revoke-devices")?.disabled),
            removeAdminDisabled: Boolean(document.getElementById("btn-remove-admin-console")?.disabled),
            renameDisabled: Array.from(document.querySelectorAll(".btn-rename-device")).every((b) => b.disabled),
        }));
        ok(
            offlineGuard.bodyVisible &&
                offlineGuard.revokeDisabled &&
                offlineGuard.removeAdminDisabled &&
                offlineGuard.renameDisabled,
            `offline read-only mode disables all Admin Console mutation controls cleanly (${JSON.stringify(offlineGuard)})`
        );
    }

    // -----------------------------------------------------------------------
    // 8. Online Forget Device cleanup + masterPassword.js revokedRemotely override re-gate
    // -----------------------------------------------------------------------
    console.log("8. Online Forget Device cleanup & masterPassword.js revokedRemotely override re-gate");
    drive.offline = false;
    drive.gisOffline = false;
    await pcPage.click("#btn-set-connect-sync");
    await waitStatusDone(pcPage);
    await pcPage.waitForFunction(
        () =>
            !document.getElementById("btn-revoke-devices")?.disabled &&
            !document.getElementById("set-require-override-new-device")?.disabled,
        null,
        { timeout: 15000 }
    );

    // Enable require_override_on_new_device on Admin PC & save
    await pcPage.check("#set-require-override-new-device");
    await pcPage.click("#set-save");
    await onMain(pcPage);
    await waitStatusDone(pcPage);

    // Trust Work Laptop online (entering Override Key once) -> then revoke Work Laptop on Admin PC
    await login(laptopPage);
    await laptopPage.check("#mp-trust-device");
    await unlockInput(laptopPage, MASTER_PW);
    await laptopPage.waitForSelector("#mp-new-device-override-modal", { timeout: 15000 });
    await laptopPage.fill("#mp-new-device-override-input", overrideKeyRaw);
    await clickModal(laptopPage, "New Device Authorization", "Verify & Authorize");
    await onMain(laptopPage);
    await waitStatusDone(laptopPage);

    const laptopDeviceId2 = (await dumpIdb(laptopPage)).device_meta[0]?.value?.deviceId || "";
    ok(
        laptopDeviceId2.startsWith("dev-") && laptopDeviceId2 !== laptopDeviceId,
        `re-trusted Work Laptop received brand-new deviceId (${laptopDeviceId2})`
    );

    // Admin PC revokes ONLY Work Laptop (single-device revoke)
    await openSettingsReady(pcPage);
    await pcPage
        .locator(`.device-console-row[data-device-id="${laptopDeviceId2}"] .btn-revoke-single-device`)
        .click();
    await clickModal(pcPage, "Revoke Device", "OK");
    {
        const pwdM = modal(pcPage, "Enter your master password to continue");
        await pwdM.waitFor();
        await pwdM.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(pcPage, "Enter your master password to continue", "Continue");
    }
    await waitStatusDone(pcPage);
    await clickModal(pcPage, "Lost-Phone Checklist", "Done");

    // Work Laptop logs out (stays trusted locally with stale override_auth + revoked deviceId)
    // and signs in ONLINE via masterPassword.js -> MUST re-trigger New-Device Override Key gate!
    await laptopPage.click("#btn-logout");
    await laptopPage.waitForSelector("#mp-offline-badge");
    await laptopPage.click("#mp-google-signin");
    await laptopPage.waitForSelector("#login-btn");
    await login(laptopPage);
    await laptopPage.waitForFunction(
        () => document.getElementById("mp-trust-device")?.checked === true,
        null,
        { timeout: 10000 }
    );
    await laptopPage.uncheck("#mp-trust-device");
    await unlockInput(laptopPage, MASTER_PW);
    await laptopPage.waitForSelector("#mp-new-device-override-modal", { timeout: 15000 });
    ok(
        await laptopPage.locator("#mp-new-device-override-modal").isVisible(),
        "masterPassword.js forced New-Device Override Key re-verification when revokedRemotely by per-device tombstone"
    );
    await laptopPage.fill("#mp-new-device-override-input", overrideKeyRaw);
    await clickModal(laptopPage, "New Device Authorization", "Verify & Authorize");
    await onMain(laptopPage);
    await waitStatusDone(laptopPage);
    ok(
        (await dumpIdb(laptopPage)).device_meta.length === 0,
        "masterPassword.js wiped revoked local cache when user unlocked without re-trusting"
    );

    // Online Forget Device on Admin PC removes own active entry while preserving revoked tombstones
    await pcPage.click("#btn-forget-device");
    await clickModal(pcPage, "Forget this device", "OK");
    await pcPage.waitForFunction(
        () => document.getElementById("btn-forget-device")?.hidden === true,
        null,
        { timeout: 15000 }
    );
    await waitStatusDone(pcPage);
    {
        const s = readDriveSettings(FP);
        ok(
            !(pcDeviceId in (s.trusted_devices || {})) &&
                Boolean(s.trusted_devices && s.trusted_devices[phoneDeviceId]?.revokedAt),
            "online Forget this device removed Admin PC's own active record while preserving revoked tombstones"
        );
    }

    // -----------------------------------------------------------------------
    // 9. Zero pageerrors, zero CSP violations, zero unexpected external requests
    // -----------------------------------------------------------------------
    console.log("9. Runtime hygiene assertions");
    ok(allErrors.length === 0, "zero pageerrors" + (allErrors.length ? ": " + allErrors.join(" | ") : ""));
    ok(cspViolations.length === 0, "zero CSP violations" + (cspViolations.length ? ": " + cspViolations.join(" | ") : ""));
    ok(
        unexpectedExternalRequests.length === 0,
        "zero unexpected external requests" +
            (unexpectedExternalRequests.length ? ": " + unexpectedExternalRequests.join(" | ") : "")
    );

    await phonePage.context().close();
    await laptopPage.context().close();
    await pcPage.context().close();
    await browser.close();
    finish();
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
