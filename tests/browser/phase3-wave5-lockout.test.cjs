// Phase 3 Wave 5 end-to-end Playwright suite (Brute-Force Lockout & Anti-Tamper Hardening):
// 1. Progressive cooldown (0s, 0s, 2s, 5s...) persisted in IndexedDB lockout_state across page.reload()
//    AND logout/re-login (#mp-cancel -> #login-btn)
// 2. Failed-Attempt Intrusion Alert Banner (#intrusion-alert-banner, role="alert"): exact count,
//    #btn-intrusion-details expanding #intrusion-details-list with sources & timestamps, and
//    #btn-intrusion-dismiss clearing local lockout_state failedEvents & deleting Drive Config/lockout.json
// 3. Configurable failed-attempt threshold (3 / 5 / 10, default 5 omitted from settings.json):
//    offline wipe at 3 preserves lockout_state while wiping local vault stores, and subsequent
//    online login surfaces the 3 offline intrusion alerts
// 4. Local Override Key generation (#btn-override-generate, #override-key-modal, .key download) +
//    online account-wide lockout (Config/lockout.json) -> Privacy-Safe Lockout Screen (#mp-lockout-card)
//    with ZERO account identity exposed -> non-destructive Recovery Code clear (#btn-lockout-clear-keep,
//    preserving all 10 recovery files) -> Override Key clear -> .key file upload clear
// 5. Optional require_override_on_new_device gate blocking a fresh untrusted browser context via
//    #mp-new-device-override-modal until the Override Key is supplied once, then persisting authorization
// 6. Panic / Duress Password: rejects identical-to-Master-Password, silently wipes local IDB vault +
//    WebAuthn keys + lockout_state on entry, shows neutral "Session expired" login screen, leaves
//    remote Drive notes 100% untouched, and logs ZERO intrusion alerts
// 7. Zero CSP violations, zero pageerrors, zero bare product-name typos, and CORE_FORMAT_CODE untouched
// Usage: node phase3-wave5-lockout.test.cjs [baseUrl]   (normally via ../run-all.mjs)

const path = require("path");
const os = require("os");
const { spawnSync } = require("child_process");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";
const DURESS_PW = "PanicWipe99!";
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
        chromium, fs, drive, children, folderByName,
        ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, logout, recoveryFiles, readDownload,
    } = require("./lib/harness.cjs");

    const cleanup = () => {
        drive.offline = false;
        drive.gisOffline = false;
        if (ownedServer && ownedServer.proc) {
            try { ownedServer.proc.kill(); } catch (_) {}
            ownedServer = null;
        }
    };

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-wave5-browser-"));

    try {
        globalThis.__CRYPTO_WASM_BYTES__ = fs
            .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
            .toString("base64");
        const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
        await C.cryptoReady;

        const browser = await chromium.launch();
        const pageErrors = [];
        const page = await newPage(browser);
        page.on("pageerror", (e) => pageErrors.push(e.message));

        // Deterministic Date.now clock shift persisted in localStorage across page.reload()
        // and logout() (logout clears sessionStorage only).
        await page.context().addInitScript(() => {
            const origNow = Date.now.bind(Date);
            const getOffset = () => {
                try {
                    const n = Number(window.localStorage.getItem("__wave5_clock_offset") || "0");
                    return Number.isFinite(n) ? n : 0;
                } catch (_) {
                    return 0;
                }
            };
            Date.now = () => origNow() + getOffset();
        });
        await page.reload();
        await page.waitForSelector("#login-btn");

        const shiftClock = async (targetPage, deltaMs) => {
            await targetPage.evaluate((delta) => {
                const cur = Number(window.localStorage.getItem("__wave5_clock_offset") || "0") || 0;
                window.localStorage.setItem("__wave5_clock_offset", String(cur + delta));
            }, deltaMs);
        };

        const waitCooldownDone = async (targetPage, deltaMs = 35_000) => {
            await shiftClock(targetPage, deltaMs);
            await targetPage.waitForFunction(() => {
                const b = document.getElementById("mp-cooldown-banner");
                const unlockBtn = document.getElementById("mp-unlock");
                const lockoutBtn = document.getElementById("btn-lockout-override-submit");
                const activeBtn = unlockBtn || lockoutBtn;
                return !b && (!activeBtn || !activeBtn.disabled);
            }, null, { timeout: 5000 });
        };

        const status = (p = page) =>
            p.waitForFunction(() => {
                const s = document.querySelector(".status-overlay");
                return !s || s.style.display === "none";
            }, null, { timeout: 20000 });

        const fileByName = (name) => [...drive.values()].find((f) => f.name === name);
        const configChildByName = (name) => {
            const cfgFolder = folderByName("Config");
            if (!cfgFolder) return undefined;
            return children(cfgFolder.id).find((f) => f.name === name);
        };
        const readDecryptedSettings = (fp) => {
            const sf = configChildByName("settings.json");
            return sf ? JSON.parse(C.decryptData(sf.content, fp)) : null;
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

        const dumpVaultIdb = (p = page) =>
            p.evaluate(
                () =>
                    new Promise((resolve, reject) => {
                        const req = indexedDB.open("enotesmgr-vault");
                        req.onerror = () => reject(req.error);
                        req.onsuccess = () => {
                            const db = req.result;
                            const storeNames = [...db.objectStoreNames];
                            if (storeNames.length === 0) {
                                db.close();
                                resolve({});
                                return;
                            }
                            const tx = db.transaction(storeNames, "readonly");
                            const out = {};
                            for (const name of storeNames) {
                                out[name] = [];
                                const store = tx.objectStore(name);
                                const curReq = store.openCursor();
                                curReq.onsuccess = () => {
                                    const c = curReq.result;
                                    if (c) {
                                        out[name].push({
                                            key: c.key,
                                            value:
                                                name === "device_key"
                                                    ? { type: c.value?.type, extractable: c.value?.extractable }
                                                    : c.value,
                                        });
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

        // =====================================================================
        // 0. Setup account & create a vault note
        // =====================================================================
        console.log("0. Account setup");
        await login(page);
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        const [codesDl] = await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        const codesLines = await readDownload(codesDl);
        const codes = codesLines.join("\n").match(/\d{16}/g) || [];
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);
        await status();

        const fp = JSON.parse(C.decryptData(configChildByName("config.json").content, MASTER_PW)).file_password;
        await page.click("#tb-new");
        await modal(page, "Enter a name").locator("input").fill("vault-secret");
        await clickModal(page, "Enter a name", "OK");
        await status();
        await page.keyboard.type("Top secret note content 4242");
        await page.click("#tb-save");
        await status();
        ok(codes.length === 10 && Boolean(fileByName("vault-secret")), "setup created 10 recovery codes and encrypted vault-secret note");

        // Verify clean default settings omit max_failed_attempts and require_override_on_new_device
        const initialSettings = readDecryptedSettings(fp);
        ok(
            initialSettings &&
                !("max_failed_attempts" in initialSettings) &&
                !("require_override_on_new_device" in initialSettings),
            "default settings.json omits max_failed_attempts and require_override_on_new_device"
        );

        // =====================================================================
        // 1. Progressive cooldown persists across page.reload() and logout/re-login
        // =====================================================================
        console.log("1. Progressive cooldown persistence across reload and logout/re-login");
        await logout(page);
        await login(page);
        await page.waitForSelector("#mp-input");

        // Attempt 1 -> 0s cooldown
        await page.fill("#mp-input", "WrongPass1");
        await page.click("#mp-unlock");
        await page.waitForFunction(() => document.getElementById("mp-error").textContent.includes("Decryption failed"));
        const err1 = await page.textContent("#mp-error");
        ok(
            err1.includes("Decryption failed") &&
                (await page.locator("#mp-cooldown-banner").count()) === 0 &&
                !(await page.isDisabled("#mp-unlock")),
            "attempt 1: Decryption failed error with 0s cooldown (unlock stays enabled)"
        );

        // Attempt 2 -> 0s cooldown, remaining count shown
        await page.fill("#mp-input", "WrongPass2");
        await page.click("#mp-unlock");
        await page.waitForFunction(() => document.getElementById("mp-error").textContent.includes("3 attempts remaining"));
        ok(
            (await page.locator("#mp-cooldown-banner").count()) === 0 &&
                !(await page.isDisabled("#mp-unlock")),
            "attempt 2: shows 3 attempts remaining with 0s cooldown"
        );

        // Attempt 3 -> 2s cooldown banner appears & disables unlock
        await page.fill("#mp-input", "WrongPass3");
        await page.click("#mp-unlock");
        await page.waitForSelector("#mp-cooldown-banner");
        const cdText3 = (await page.textContent("#mp-cooldown-banner")).trim();
        ok(
            /Try again in [12]s/.test(cdText3) && (await page.isDisabled("#mp-unlock")),
            `attempt 3: live 2s cooldown banner displayed and submit disabled (${cdText3})`
        );

        // Persist across full page.reload()
        await page.reload();
        await page.waitForSelector("#login-btn");
        await login(page);
        await page.waitForSelector("#mp-cooldown-banner", { timeout: 5000 });
        ok(
            (await page.isVisible("#mp-cooldown-banner")) && (await page.isDisabled("#mp-unlock")),
            "progressive cooldown persisted across full page.reload()"
        );

        // Persist across logout (#mp-cancel) & re-login (#login-btn)
        await page.click("#mp-cancel");
        await page.waitForSelector("#login-btn");
        await login(page);
        await page.waitForSelector("#mp-cooldown-banner", { timeout: 5000 });
        ok(
            (await page.isVisible("#mp-cooldown-banner")) && (await page.isDisabled("#mp-unlock")),
            "progressive cooldown persisted across logout (#mp-cancel) and re-login"
        );

        // Advance clock past 2s -> banner disappears & button re-enables
        await waitCooldownDone(page, 3_000);
        ok(
            (await page.locator("#mp-cooldown-banner").count()) === 0 && !(await page.isDisabled("#mp-unlock")),
            "cooldown auto-cleared once countdown elapsed"
        );

        // Attempt 4 -> 5s cooldown
        await page.fill("#mp-input", "WrongPass4");
        await page.click("#mp-unlock");
        await page.waitForSelector("#mp-cooldown-banner");
        const err4 = await page.textContent("#mp-error");
        const cdText4 = (await page.textContent("#mp-cooldown-banner")).trim();
        ok(
            err4.includes("1 attempt remaining") && /Try again in [45]s/.test(cdText4) && (await page.isDisabled("#mp-unlock")),
            `attempt 4: shows 1 attempt remaining and 5s cooldown (${cdText4})`
        );
        await waitCooldownDone(page, 6_000);

        // =====================================================================
        // 2. Failed-Attempt Intrusion Alert Banner on next legitimate unlock
        // =====================================================================
        console.log("2. Failed-Attempt Intrusion Alert Banner");
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();

        await page.waitForSelector("#intrusion-alert-banner");
        const bannerRole = await page.getAttribute("#intrusion-alert-banner", "role");
        const bannerText = (await page.textContent("#intrusion-alert-banner")).trim();
        ok(
            bannerRole === "alert" && bannerText.includes("4 failed unlock attempt(s)"),
            `Intrusion Alert Banner rendered with role="alert" and exact count (${bannerText.slice(0, 80)})`
        );

        await page.click("#btn-intrusion-details");
        await page.waitForSelector("#intrusion-details-list:not([hidden])");
        const detailItems = await page.$$eval("#intrusion-details-list li", (lis) => lis.map((li) => li.textContent.trim()));
        ok(
            detailItems.length === 4 && detailItems.every((t) => t.toLowerCase().includes("online") && /\d/.test(t)),
            `Details list showed all 4 online failed attempts with timestamps (sample: ${detailItems[0]})`
        );

        // Before Dismiss, Config/lockout.json stays on Drive with locked: false so events aren't lost prematurely
        const driveLockoutPreDismiss = configChildByName("lockout.json")
            ? JSON.parse(configChildByName("lockout.json").content)
            : null;
        ok(
            driveLockoutPreDismiss && driveLockoutPreDismiss.locked === false && driveLockoutPreDismiss.failedEvents.length === 4,
            "Drive Config/lockout.json cleared active lock while retaining failedEvents until user dismisses"
        );

        await page.click("#btn-intrusion-dismiss");
        await page.waitForFunction(() => !document.getElementById("intrusion-alert-banner"));
        await page.waitForFunction(() => true);
        // Allow async Drive deleteConfigAuxJson to complete
        for (let i = 0; i < 40 && configChildByName("lockout.json"); i++) {
            await page.waitForTimeout(50);
        }
        const idbAfterDismiss = await dumpVaultIdb(page);
        const allFailedEventsEmpty = (idbAfterDismiss.lockout_state || []).every(
            (r) => !Array.isArray(r.value?.failedEvents) || r.value.failedEvents.length === 0
        );
        ok(
            !configChildByName("lockout.json") && allFailedEventsEmpty,
            "Dismiss removed #intrusion-alert-banner, deleted Drive Config/lockout.json, and cleared local failedEvents"
        );

        // =====================================================================
        // 3. Configurable threshold (3 / 5 / 10, default 5) & offline wipe preserving lockout_state
        // =====================================================================
        console.log("3. Configurable threshold (3 / 5 / 10) & offline wipe preserving lockout_state");
        await page.click("#btn-settings");
        await page.waitForFunction(() => !document.getElementById("set-max-failed-attempts").disabled);
        ok((await page.inputValue("#set-max-failed-attempts")) === "5", "Settings Failed-Attempt Lockout Threshold defaults to 5");

        // Trust device first from Settings so offline cache exists
        await page.click("#btn-trust-sync");
        await status();
        await page.waitForFunction(() => !document.getElementById("btn-forget-device").hidden, null, { timeout: 15000 });

        await page.selectOption("#set-max-failed-attempts", "3");
        await page.click("#set-save");
        await onMain(page);
        await status();

        const settingsThreshold3 = readDecryptedSettings(fp);
        const idbThreshold3 = await dumpVaultIdb(page);
        ok(
            settingsThreshold3?.max_failed_attempts === 3 &&
                idbThreshold3.device_meta?.[0]?.value?.maxFailedAttempts === 3,
            "saving threshold 3 persisted max_failed_attempts: 3 in settings.json and mirrored to device_meta"
        );

        // Log out to offline unlock and go offline
        await page.click("#btn-logout");
        await page.waitForSelector("#mp-offline-badge");
        drive.offline = true;
        drive.gisOffline = true;

        for (let attempt = 1; attempt <= 3; attempt++) {
            await page.fill("#mp-input", "WrongOffline_" + attempt);
            await page.click("#mp-unlock");
            if (attempt < 3) {
                const rem = 3 - attempt;
                const expectStr = rem === 1 ? "1 attempt remaining" : `${rem} attempts remaining`;
                await page.waitForFunction(
                    (s) => document.getElementById("mp-error").textContent.includes(s),
                    expectStr
                );
            } else {
                await modal(page, "Offline vault cleared").waitFor();
                await clickModal(page, "Offline vault cleared", "OK");
                await page.waitForSelector("#login-btn");
            }
        }

        const offlineWipeNotice = (await page.textContent("#login-notice")).trim();
        const idbAfterOfflineWipe = await dumpVaultIdb(page);
        const survivedLockout = (idbAfterOfflineWipe.lockout_state || []).find(
            (r) => r.value && r.value.locked === true && r.value.failedAttempts === 3
        );
        ok(
            offlineWipeNotice.includes("Offline vault cleared after 3 failed unlock attempts") &&
                (idbAfterOfflineWipe.device_meta || []).length === 0 &&
                (idbAfterOfflineWipe.vault_manifest || []).length === 0 &&
                (idbAfterOfflineWipe.vault_entries || []).length === 0 &&
                (idbAfterOfflineWipe.device_key || []).length === 0 &&
                Boolean(survivedLockout) &&
                survivedLockout.value.failedEvents.length === 3,
            "offline wipe at configured threshold 3 cleared vault stores while preserving lockout_state (3 offline events)"
        );

        // Go back online and unlock cleanly -> Intrusion Alert Banner surfaces the 3 offline events!
        drive.offline = false;
        drive.gisOffline = false;
        await login(page);
        await page.waitForSelector("#mp-input");
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();

        await page.waitForSelector("#intrusion-alert-banner");
        const offlineAlertText = (await page.textContent("#intrusion-alert-banner")).trim();
        await page.click("#btn-intrusion-details");
        await page.waitForSelector("#intrusion-details-list:not([hidden])");
        const offlineDetailItems = await page.$$eval("#intrusion-details-list li", (lis) => lis.map((li) => li.textContent.trim()));
        ok(
            offlineAlertText.includes("3 failed unlock attempt(s)") &&
                offlineDetailItems.length === 3 &&
                offlineDetailItems.every((t) => t.toLowerCase().includes("offline")),
            "next online unlock surfaced surviving 3 offline failed attempts in Intrusion Alert Banner"
        );
        await page.click("#btn-intrusion-dismiss");
        await page.waitForFunction(() => !document.getElementById("intrusion-alert-banner"));

        // Reset threshold back to default 5 -> verify omitted from settings.json
        await page.click("#btn-settings");
        await page.waitForFunction(() => !document.getElementById("set-max-failed-attempts").disabled);
        await page.selectOption("#set-max-failed-attempts", "5");
        await page.click("#set-save");
        await onMain(page);
        await status();
        const settingsBackTo5 = readDecryptedSettings(fp);
        ok(
            settingsBackTo5 && !("max_failed_attempts" in settingsBackTo5),
            "resetting threshold to default 5 omits max_failed_attempts from settings.json"
        );

        // =====================================================================
        // 4. Local Override Key + Online Account-Wide Lockout + Privacy-Safe Screen
        // =====================================================================
        console.log("4. Local Override Key + Online Account-Wide Lockout + Privacy-Safe Lockout Screen");
        await page.click("#btn-settings");
        await page.waitForFunction(
            () =>
                !document.getElementById("btn-override-generate").disabled &&
                document.getElementById("override-key-status").textContent.includes("Not configured")
        );
        ok(
            (await page.textContent("#override-key-status")).includes("Not configured") &&
                (await page.isDisabled("#set-require-override-new-device")),
            "Override Key starts Not configured and require_override_on_new_device checkbox is disabled"
        );

        await page.click("#btn-override-generate");
        const genPwdModal = modal(page, "Enter your master password to continue");
        await genPwdModal.waitFor();
        await genPwdModal.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(page, "Enter your master password to continue", "Continue");
        await page.waitForSelector("#override-key-modal");

        const overrideKey = (await page.textContent("#override-key-display")).trim();
        const rawOverrideBase32 = overrideKey.replace(/-/g, "");
        ok(
            /^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}$/.test(overrideKey) && /^[A-Z2-7]{32}$/.test(rawOverrideBase32),
            `generated 32-char Base32 Local Override Key (${rawOverrideBase32.length} Base32 chars formatted as ${overrideKey.length} chars)`
        );

        const [keyDl] = await Promise.all([
            page.waitForEvent("download"),
            page.click("#btn-override-download-key"),
        ]);
        const keyFileName = keyDl.suggestedFilename();
        const keyFileContent = fs.readFileSync(await keyDl.path(), "utf8");
        const keyFilePath = path.join(tmpDir, "enotesmgr-override-key.key");
        fs.writeFileSync(keyFilePath, keyFileContent, "utf8");
        ok(
            keyFileName === "enotesmgr-override-key.key" &&
                keyFileContent.includes(overrideKey) &&
                !keyFileContent.includes(MASTER_PW) &&
                !keyFileContent.includes(fp) &&
                !/\beNotes\b(?!Mgr| Manager)/.test(keyFileContent),
            "downloaded .key file contains Override Key with zero master password, file_password, or bare typos"
        );

        await clickModal(page, "Local Override Key", "Done");
        await page.waitForFunction(() => document.getElementById("override-key-status").textContent.includes("Configured"));
        const driveOverrideFile = configChildByName("override.json");
        ok(
            Boolean(driveOverrideFile) &&
                !driveOverrideFile.content.includes(overrideKey) &&
                !driveOverrideFile.content.includes(fp) &&
                !(await page.isDisabled("#set-require-override-new-device")) &&
                !(await page.isHidden("#btn-override-remove")),
            "Config/override.json saved encrypted to Drive and Settings updated to Configured"
        );

        await page.click("#set-cancel");
        await onMain(page);
        await status();

        // Helper to trigger 5 wrong online attempts and reach #mp-lockout-card
        const triggerOnlineLockout = async (tag) => {
            await page.waitForSelector("#mp-input");
            for (let attempt = 1; attempt <= 5; attempt++) {
                await page.fill("#mp-input", `WrongOnline_${tag}_${attempt}`);
                await page.click("#mp-unlock");
                if (attempt < 5) {
                    await page.waitForFunction(() =>
                        document.getElementById("mp-error").textContent.includes("Decryption failed")
                    );
                    if (attempt >= 3) {
                        await page.waitForSelector("#mp-cooldown-banner");
                        await waitCooldownDone(page, 35_000);
                    }
                } else {
                    await page.waitForSelector("#mp-lockout-card", { timeout: 10000 });
                }
            }
        };

        await logout(page);
        await login(page);
        await triggerOnlineLockout("r1");

        const lockoutCardText = await page.textContent("#mp-lockout-card");
        const driveLockoutLocked = configChildByName("lockout.json")
            ? JSON.parse(configChildByName("lockout.json").content)
            : null;
        ok(
            lockoutCardText.includes("Vault Locked") &&
                !lockoutCardText.toLowerCase().includes("tester@gmail.com") &&
                !lockoutCardText.toLowerCase().includes("tester") &&
                !lockoutCardText.includes("Test User") &&
                (await page.locator("#mp-account-switcher").count()) === 0 &&
                (await page.isVisible("#btn-lockout-load-keyfile")) &&
                driveLockoutLocked?.locked === true &&
                driveLockoutLocked?.failedAttempts === 5,
            "5 wrong online attempts triggered Privacy-Safe Lockout Screen (#mp-lockout-card) with ZERO account identity exposed and Config/lockout.json locked=true"
        );

        // Advance past lockout screen cooldown (attempt 5 set 15s cooldown)
        await waitCooldownDone(page, 35_000);

        // 4a. Non-destructive Recovery Code clear ("Clear Lockout (Keep Password)")
        await page.fill("#mp-lockout-override-input", codes[0]);
        await page.click("#btn-lockout-override-submit");
        await page.waitForSelector("#btn-lockout-clear-keep", { timeout: 15000 });
        ok(
            (await page.isVisible("#btn-lockout-clear-keep")) && (await page.isVisible("#btn-lockout-reset-pwd")),
            "valid 16-digit Recovery Code on Lockout Screen offered explicit Clear Lockout (Keep Password) vs Reset Master Password"
        );
        await page.click("#btn-lockout-clear-keep");
        await page.waitForSelector("#mp-input", { timeout: 10000 });
        ok(
            recoveryFiles().length === 10 &&
                (await page.locator("#mp-lockout-card").count()) === 0,
            "Clear Lockout (Keep Password) returned to Master Password input without consuming any Recovery Code (all 10 remain)"
        );

        // 4b. Trigger online lockout again -> reject wrong Override Key -> clear with pasted 32-char Override Key
        await triggerOnlineLockout("r2");
        await waitCooldownDone(page, 35_000);

        await page.fill("#mp-lockout-override-input", "WRONGKEYWRONGKEYWRONGKEYWRONGKEY");
        await page.click("#btn-lockout-override-submit");
        await page.waitForFunction(() =>
            document.getElementById("mp-lockout-error").textContent.includes("Invalid Local Override Key")
        );
        ok(
            (await page.locator("#mp-cooldown-banner").count()) === 1,
            "wrong Override Key on Lockout Screen showed error and applied progressive cooldown"
        );
        await waitCooldownDone(page, 35_000);

        await page.fill("#mp-lockout-override-input", overrideKey);
        await page.click("#btn-lockout-override-submit");
        await page.waitForSelector("#mp-input", { timeout: 10000 });
        ok(
            (await page.locator("#mp-lockout-card").count()) === 0,
            "valid 32-char Local Override Key cleared Lockout Screen and returned to Master Password input"
        );

        // 4c. Trigger online lockout again -> clear via .key file upload (#mp-lockout-keyfile-input)
        await triggerOnlineLockout("r3");
        await waitCooldownDone(page, 35_000);

        await page.setInputFiles("#mp-lockout-keyfile-input", keyFilePath);
        await page.waitForSelector("#mp-input", { timeout: 10000 });
        ok(
            (await page.locator("#mp-lockout-card").count()) === 0,
            "uploading enotesmgr-override-key.key cleared Lockout Screen and returned to Master Password input"
        );

        // Unlock cleanly and verify Intrusion Alert Banner recorded all lockout attempts
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();
        await page.waitForSelector("#intrusion-alert-banner");
        const lockoutAlertText = (await page.textContent("#intrusion-alert-banner")).trim();
        ok(
            lockoutAlertText.includes("failed unlock attempt"),
            `Intrusion Alert Banner surfaced failed lockout attempts on legitimate unlock (${lockoutAlertText.slice(0, 70)})`
        );
        await page.click("#btn-intrusion-dismiss");
        await page.waitForFunction(() => !document.getElementById("intrusion-alert-banner"));
        for (let i = 0; i < 40 && configChildByName("lockout.json"); i++) {
            await page.waitForTimeout(50);
        }

        // =====================================================================
        // 5. Optional require_override_on_new_device gate on brand-new untrusted context
        // =====================================================================
        console.log("5. Optional require_override_on_new_device gate on untrusted browser");
        await page.click("#btn-settings");
        await page.waitForFunction(() => !document.getElementById("set-require-override-new-device").disabled);
        await page.check("#set-require-override-new-device");
        await page.click("#set-save");
        await onMain(page);
        await status();
        ok(
            readDecryptedSettings(fp)?.require_override_on_new_device === true,
            "Settings persisted require_override_on_new_device: true in settings.json"
        );

        // Fresh untrusted Playwright context (completely empty IndexedDB)
        const untrustedPage = await newPage(browser);
        untrustedPage.on("pageerror", (e) => pageErrors.push("untrusted: " + e.message));
        await login(untrustedPage);
        await unlockInput(untrustedPage, MASTER_PW);
        await untrustedPage.waitForSelector("#mp-new-device-override-modal", { timeout: 10000 });
        ok(
            (await untrustedPage.locator("#file-select").count()) === 0,
            "untrusted browser blocked by #mp-new-device-override-modal before reaching main"
        );

        // Wrong Override Key rejected
        await untrustedPage.fill("#mp-new-device-override-input", "BADKEYBADKEYBADKEYBADKEYBADKEY22");
        await clickModal(untrustedPage, "New Device Authorization", "Verify & Authorize");
        await untrustedPage.waitForFunction(() =>
            document.getElementById("mp-new-device-override-error").textContent.includes("Invalid Local Override Key")
        );
        ok(
            (await untrustedPage.locator("#file-select").count()) === 0,
            "wrong Override Key rejected inside #mp-new-device-override-modal"
        );

        // Valid Override Key authorizes this browser and enters main
        await untrustedPage.fill("#mp-new-device-override-input", overrideKey);
        await clickModal(untrustedPage, "New Device Authorization", "Verify & Authorize");
        await onMain(untrustedPage);
        await status(untrustedPage);
        ok(true, "valid Override Key authorized untrusted browser and unlocked main");

        // Re-login on same browser does NOT re-prompt for Override Key
        await logout(untrustedPage);
        await login(untrustedPage);
        await unlockInput(untrustedPage, MASTER_PW);
        await onMain(untrustedPage);
        await status(untrustedPage);
        ok(
            (await untrustedPage.locator("#mp-new-device-override-modal").count()) === 0,
            "previously authorized browser unlocked without re-prompting for Override Key"
        );
        const untrustedCsp = [...untrustedPage.cspViolations];
        await untrustedPage.context().close();

        // Turn require_override_on_new_device back off and verify omitted from settings.json
        await page.click("#btn-settings");
        await page.waitForFunction(() => !document.getElementById("set-require-override-new-device").disabled);
        await page.uncheck("#set-require-override-new-device");
        await page.click("#set-save");
        await onMain(page);
        await status();
        ok(
            !("require_override_on_new_device" in (readDecryptedSettings(fp) || {})),
            "unchecking require_override_on_new_device omits it from settings.json"
        );

        // =====================================================================
        // 6. Panic / Duress Password (Silent Local Wipe, Zero Drive Mutation, Zero Intrusion Alert)
        // =====================================================================
        console.log("6. Panic / Duress Password silent local wipe");
        await page.click("#btn-settings");
        await page.waitForFunction(() => !document.getElementById("btn-trust-sync").disabled);
        await page.click("#btn-trust-sync");
        await status();
        await page.waitForFunction(() => !document.getElementById("btn-duress-set").disabled, null, { timeout: 15000 });
        ok((await page.textContent("#duress-status")).includes("Not set"), "Panic / Duress status starts Not set on trusted device");

        await page.click("#btn-duress-set");
        const duressMasterModal = modal(page, "Enter your master password to continue");
        await duressMasterModal.waitFor();
        await duressMasterModal.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(page, "Enter your master password to continue", "Continue");

        const duressSetModal = modal(page, "Choose a Panic / Duress password");
        await duressSetModal.waitFor();
        // Reject identical-to-Master-Password
        await duressSetModal.locator("input.pwd-input").nth(0).fill(MASTER_PW);
        await duressSetModal.locator("input.pwd-input").nth(1).fill(MASTER_PW);
        await clickModal(page, "Choose a Panic / Duress password", "Save Panic Password");
        await duressSetModal.locator(".inline-error").waitFor();
        const sameErr = (await duressSetModal.locator(".inline-error").textContent()).trim();
        ok(
            sameErr.includes("Panic password must differ from your Master Password"),
            `identical-to-Master-Password rejected cleanly (${sameErr})`
        );

        // Save distinct Panic / Duress password
        await duressSetModal.locator("input.pwd-input").nth(0).fill(DURESS_PW);
        await duressSetModal.locator("input.pwd-input").nth(1).fill(DURESS_PW);
        await clickModal(page, "Choose a Panic / Duress password", "Save Panic Password");
        await page.waitForFunction(() => document.getElementById("duress-status").textContent.includes("Set on this device"));
        ok(
            !(await page.isHidden("#btn-duress-remove")),
            "Panic / Duress password saved locally and Remove button shown"
        );

        // Seed a dummy WebAuthn key record to confirm duress wipe destroys webauthn_keys too
        await page.evaluate(
            () =>
                new Promise((resolve, reject) => {
                    const req = indexedDB.open("enotesmgr-vault");
                    req.onsuccess = () => {
                        const db = req.result;
                        try {
                            const tx = db.transaction("webauthn_keys", "readwrite");
                            tx.objectStore("webauthn_keys").put({ mode: "unlock", credentialId: "dummy-cred" }, "primary");
                            tx.oncomplete = () => { db.close(); resolve(); };
                            tx.onerror = () => { db.close(); reject(tx.error); };
                        } catch (e) {
                            db.close();
                            reject(e);
                        }
                    };
                    req.onerror = () => reject(req.error);
                })
        );

        await page.click("#set-cancel");
        await onMain(page);
        await status();

        const driveSnapBeforeDuress = snapshotDrive();
        await page.click("#btn-logout");
        await page.waitForSelector("#mp-offline-badge");

        // Enter Panic / Duress password -> silent local wipe!
        await page.fill("#mp-input", DURESS_PW);
        await page.click("#mp-unlock");
        await page.waitForSelector("#login-btn", { timeout: 10000 });

        const duressNotice = (await page.textContent("#login-notice")).trim();
        const idbAfterDuress = await dumpVaultIdb(page);
        const driveSnapAfterDuress = snapshotDrive();
        const modalCountAfterDuress = await page.locator(".modal-card").count();
        ok(
            duressNotice === "Session expired. Please sign in with Google." &&
                modalCountAfterDuress === 0 &&
                (idbAfterDuress.device_meta || []).length === 0 &&
                (idbAfterDuress.vault_manifest || []).length === 0 &&
                (idbAfterDuress.vault_entries || []).length === 0 &&
                (idbAfterDuress.device_key || []).length === 0 &&
                (idbAfterDuress.webauthn_keys || []).length === 0 &&
                (idbAfterDuress.lockout_state || []).length === 0,
            "Panic / Duress password silently shredded all local vault stores, WebAuthn keys, and lockout_state with neutral Session expired screen"
        );
        ok(
            JSON.stringify(driveSnapBeforeDuress) === JSON.stringify(driveSnapAfterDuress) &&
                !configChildByName("lockout.json"),
            "Panic / Duress wipe left remote Google Drive 100% untouched (zero mutations, zero lockout.json)"
        );

        // Next legitimate online unlock -> zero Intrusion Alert Banner, vault-secret intact!
        await login(page);
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();
        await page.selectOption("#file-select", "vault-secret");
        await status();
        const noteTextAfterDuress = await page.textContent("#editor");
        ok(
            (await page.locator("#intrusion-alert-banner").count()) === 0 &&
                noteTextAfterDuress.includes("Top secret note content 4242"),
            "next legitimate online unlock after duress wipe shows ZERO Intrusion Alert Banner and vault-secret note is intact"
        );

        // =====================================================================
        // 7. CSP, pageerrors, and locked CORE_FORMAT_CODE integrity
        // =====================================================================
        console.log("7. CSP, pageerrors, and CORE_FORMAT_CODE integrity");
        const allCsp = [...page.cspViolations, ...untrustedCsp];
        ok(allCsp.length === 0, "zero CSP violations" + (allCsp.length ? ": " + allCsp[0] : ""));
        ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors[0] : ""));

        const coreDiff = spawnSync("git", ["-C", ROOT, "diff", "--name-only", PRE_FEATURE_COMMIT, "--", ...CORE_FORMAT_CODE], {
            encoding: "utf8",
        });
        ok(
            coreDiff.status === 0 && coreDiff.stdout.trim() === "",
            `${CORE_FORMAT_CODE.length} locked CORE_FORMAT_CODE files remain untouched` +
                (coreDiff.stdout.trim() ? ": " + coreDiff.stdout.trim() : "")
        );

        await browser.close();
        finish();
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
        cleanup();
    }
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
