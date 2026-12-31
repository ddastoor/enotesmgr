// Two-Factor Auth (TOTP) end-to-end browser tests:
// - Enrollment in Settings (requires Master Password, inline <svg role="img"> QR code,
//   #totp-secret-text Base32 key, rejects wrong code, saves encrypted in Drive settings.json).
// - Online unlock gate (Master Password alone cannot unlock, wrong code shows inline error,
//   valid computeTotp(secret) unlocks main).
// - Fail-closed settings.json download (HTTP 500 refuses to unlock main; cannot bypass TOTP).
// - 5-attempt TOTP lockout (online returns to Login; offline returns to Trusted Unlock).
// - Offline trusted unlock with TOTP enabled (Master Password + valid TOTP unlocks Cached Read-Only).
// - Recovery code reset with TOTP: Keep TOTP vs Disable TOTP.
// - Re-enable TOTP and Disable TOTP in Settings (requires Master Password + valid TOTP).
// Usage: node totp.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, fs, drive, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, logout, readDownload,
} = require("./lib/harness.cjs");
const path = require("path");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";

(async () => {
    const { computeTotp } = await import(pathToFileURL(path.join(ROOT, "www/js/lib/totp.js")).href);
    globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm")).toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;

    const fileByName = (name) => [...drive.values()].find((f) => f.name === name);
    const readDriveSettings = (fp) => JSON.parse(C.decryptData(fileByName("settings.json").content, fp));

    // Return a 6-digit code guaranteed NOT to match within [-60s, +60s].
    async function wrongTotpCode(secret) {
        const now = Date.now();
        const valid = new Set();
        for (const offset of [-2, -1, 0, 1, 2]) {
            valid.add(await computeTotp(secret, now + offset * 30000));
        }
        for (const c of ["000000", "111111", "222222", "333333", "444444", "999999"]) {
            if (!valid.has(c)) return c;
        }
        return "123456";
    }

    const browser = await chromium.launch();
    const pageErrors = [];
    const page = await newPage(browser);
    page.on("pageerror", (e) => pageErrors.push(e.message));

    const status = () =>
        page.waitForFunction(() => {
            const s = document.querySelector(".status-overlay");
            return !s || s.style.display === "none";
        });

    console.log("1. Setup account & create a note");
    await login(page);
    await page.fill("#su-pwd", MASTER_PW);
    await page.fill("#su-pwd2", MASTER_PW);
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    const codes = await readDownload(dl);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await status();

    const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;

    await page.click("#tb-new");
    await modal(page, "Enter a name for the new note").locator("input").fill("totp-note");
    await clickModal(page, "Enter a name for the new note", "OK");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "totp-note");
    await status();
    await page.keyboard.type("Protected by 2FA");
    await page.click("#tb-save");
    await status();

    console.log("2. Enable TOTP in Settings (master password, inline SVG QR, Base32 secret, wrong code rejected, valid code saved encrypted)");
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("btn-totp-enable").disabled);
    ok((await page.textContent("#set-totp-status")).trim() === "Status: Not enabled", "TOTP initially not enabled in Settings");

    // Wrong master password rejected
    await page.click("#btn-totp-enable");
    const mpPromptWrong = modal(page, "Enter your master password to continue");
    await mpPromptWrong.waitFor();
    await mpPromptWrong.locator("input[type=password]").fill("WrongPass1");
    await clickModal(page, "Enter your master password to continue", "Continue");
    await clickModal(page, "Incorrect master password", "OK");
    ok(true, "Enable TOTP requires valid Master Password");

    // Correct master password -> enrollment modal
    await page.click("#btn-totp-enable");
    const mpPromptOk = modal(page, "Enter your master password to continue");
    await mpPromptOk.waitFor();
    await mpPromptOk.locator("input[type=password]").fill(MASTER_PW);
    await clickModal(page, "Enter your master password to continue", "Continue");

    const enrollModal = modal(page, "Set up Two-Factor Auth (TOTP)");
    await enrollModal.waitFor();
    const qrInfo = await enrollModal.evaluate((m) => {
        const svg = m.querySelector('.totp-qr-wrap svg[role="img"]');
        const p = svg ? svg.querySelector("path") : null;
        return { hasSvg: Boolean(svg), hasPath: Boolean(p && p.getAttribute("d") && p.getAttribute("d").length > 20) };
    });
    ok(qrInfo.hasSvg && qrInfo.hasPath, 'enrollment modal renders inline <svg role="img"> QR code');

    const rawSecret = (await page.textContent("#totp-secret-text")).trim();
    const secret = rawSecret.replace(/\s+/g, "");
    ok(/^[A-Z2-7]{32}$/.test(secret), "enrollment modal displays valid 32-char Base32 secret (#totp-secret-text)");

    // Wrong 6-digit code rejected and TOTP stays disabled
    await page.fill("#totp-enroll-code", await wrongTotpCode(secret));
    await clickModal(page, "Set up Two-Factor Auth (TOTP)", "Verify & Enable");
    await page.waitForFunction(() => document.getElementById("totp-enroll-error").textContent.includes("Invalid 6-digit code"));
    ok(
        !(readDriveSettings(FP).totp && readDriveSettings(FP).totp.enabled),
        "wrong 6-digit code rejected during enrollment; TOTP remains disabled in settings.json"
    );

    // Valid code accepted and saved encrypted in Drive settings.json
    await page.fill("#totp-enroll-code", await computeTotp(secret));
    await clickModal(page, "Set up Two-Factor Auth (TOTP)", "Verify & Enable");
    await status();
    await page.waitForFunction(() => document.getElementById("set-totp-status").textContent.includes("Enabled"));
    const driveSettingsRaw = fileByName("settings.json").content;
    const driveSettingsDec = readDriveSettings(FP);
    ok(
        !driveSettingsRaw.includes(secret) &&
        driveSettingsDec.totp &&
        driveSettingsDec.totp.enabled === true &&
        driveSettingsDec.totp.secret === secret,
        "valid TOTP code enables 2FA and stores secret encrypted inside Drive settings.json (no plaintext secret)"
    );
    await page.click("#set-cancel");
    await onMain(page);
    await logout(page);

    console.log("3. Online unlock with TOTP enabled");
    await login(page);
    await unlockInput(page, MASTER_PW);
    const totpModal = modal(page, "Two-Factor Authentication");
    await totpModal.waitFor();
    ok((await page.locator("#file-select").count()) === 0, "Master Password alone does NOT unlock main when TOTP is enabled");

    await totpModal.locator(".totp-code-input").fill(await wrongTotpCode(secret));
    await clickModal(page, "Two-Factor Authentication", "Verify");
    await totpModal.locator(".inline-error").filter({ hasText: "Invalid 6-digit code" }).waitFor();
    ok((await page.locator("#file-select").count()) === 0, "wrong TOTP code shows inline error and blocks main");

    await totpModal.locator(".totp-code-input").fill(await computeTotp(secret));
    await clickModal(page, "Two-Factor Authentication", "Verify");
    await onMain(page);
    await page.selectOption("#file-select", "totp-note");
    await status();
    ok((await page.textContent("#editor")).includes("Protected by 2FA"), "valid TOTP code unlocks main and notes decrypt");
    await logout(page);

    console.log("4. Fail-closed settings.json test (HTTP 500 refuses to unlock main)");
    drive.failSettingsDownload = true;
    await login(page);
    await unlockInput(page, MASTER_PW);
    await page.waitForFunction(() =>
        document.getElementById("mp-error").textContent.includes("Could not load your encrypted settings")
    );
    ok((await page.locator("#file-select").count()) === 0, "fail-closed: HTTP 500 on settings.json refuses to unlock main (cannot bypass TOTP)");
    await page.click("#mp-cancel");
    await page.waitForSelector("#login-btn");
    drive.failSettingsDownload = false;

    console.log("5. 5-attempt TOTP lockout (online)");
    await login(page);
    await unlockInput(page, MASTER_PW);
    await totpModal.waitFor();
    let onlineCountdownOk = true;
    for (let i = 1; i <= 5; i++) {
        await totpModal.locator(".totp-code-input").fill(await wrongTotpCode(secret));
        await clickModal(page, "Two-Factor Authentication", "Verify");
        if (i < 5) {
            const rem = 5 - i;
            await totpModal.locator(".inline-error").filter({ hasText: `${rem} attempts remaining` }).waitFor();
            if ((await page.locator("#file-select").count()) !== 0) onlineCountdownOk = false;
        } else {
            await modal(page, "Too many invalid 2FA codes").waitFor();
            await clickModal(page, "Too many invalid 2FA codes", "OK");
            await page.waitForSelector("#login-btn");
        }
    }
    ok(onlineCountdownOk && (await page.locator("#file-select").count()) === 0, "5 consecutive wrong TOTP codes abort online unlock and return to Login");

    console.log("6. Offline trusted unlock with TOTP enabled (and offline 5-attempt lockout)");
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await totpModal.waitFor();
    await totpModal.locator(".totp-code-input").fill(await computeTotp(secret));
    await clickModal(page, "Two-Factor Authentication", "Verify");
    await onMain(page);
    await status();

    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await totpModal.waitFor();
    ok((await page.locator("#file-select").count()) === 0, "offline unlock with TOTP enabled requires 6-digit code before main");

    await totpModal.locator(".totp-code-input").fill(await wrongTotpCode(secret));
    await clickModal(page, "Two-Factor Authentication", "Verify");
    await totpModal.locator(".inline-error").filter({ hasText: "4 attempts remaining" }).waitFor();

    await totpModal.locator(".totp-code-input").fill(await computeTotp(secret));
    await clickModal(page, "Two-Factor Authentication", "Verify");
    await onMain(page);
    await status();
    await page.selectOption("#file-select", "totp-note");
    await status();
    const totpOfflineState = await page.evaluate(() => ({
        barHidden: document.getElementById("offline-bar")?.hidden === true,
        offlineBtn: document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync") === true,
        uploadDisabled: document.getElementById("tb-upload")?.disabled === true,
    }));
    ok(
        totpOfflineState.barHidden &&
            totpOfflineState.offlineBtn &&
            totpOfflineState.uploadDisabled &&
            (await page.textContent("#editor")).includes("Protected by 2FA"),
        "offline Master Password + valid TOTP unlocks Cached Read-Only mode"
    );

    // Offline 5-attempt TOTP lockout returns to Trusted Unlock
    await page.click("#btn-logout");
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await totpModal.waitFor();
    for (let i = 1; i <= 5; i++) {
        await totpModal.locator(".totp-code-input").fill(await wrongTotpCode(secret));
        await clickModal(page, "Two-Factor Authentication", "Verify");
        if (i < 5) {
            await totpModal.locator(".inline-error").filter({ hasText: `${5 - i} attempts remaining` }).waitFor();
        } else {
            await modal(page, "Too many invalid 2FA codes").waitFor();
            await clickModal(page, "Too many invalid 2FA codes", "OK");
            await page.waitForSelector("#mp-offline-badge");
        }
    }
    ok((await page.locator("#file-select").count()) === 0, "5 consecutive wrong TOTP codes offline abort unlock and return to Trusted Unlock");

    // Forget device and return online for recovery-code reset checks
    await page.click("#mp-forget-device");
    await clickModal(page, "Forget this device", "OK");
    await page.waitForSelector("#login-btn");
    drive.offline = false;
    drive.gisOffline = false;

    console.log("7. Recovery Code Reset with TOTP: Keep TOTP vs Disable TOTP");
    // 7a. Keep TOTP
    await login(page);
    await unlockInput(page, codes[0]);
    await page.waitForSelector("#rmp-pwd", { timeout: 30000 });
    await page.fill("#rmp-pwd", "ResetPass1");
    await page.fill("#rmp-pwd2", "ResetPass1");
    await page.click("#rmp-reset");
    await clickModal(page, "Keep TOTP enabled", "Keep TOTP");
    await clickModal(page, "exhausted", "OK");
    await page.waitForSelector("#login-btn");

    await login(page);
    await unlockInput(page, "ResetPass1");
    await totpModal.waitFor();
    ok((await page.locator("#file-select").count()) === 0, "Recovery reset + Keep TOTP: TOTP is still required on next login");
    await totpModal.locator(".totp-code-input").fill(await computeTotp(secret));
    await clickModal(page, "Two-Factor Authentication", "Verify");
    await onMain(page);
    await logout(page);

    // 7b. Disable TOTP
    await login(page);
    await unlockInput(page, codes[1]);
    await page.waitForSelector("#rmp-pwd", { timeout: 30000 });
    await page.fill("#rmp-pwd", "ResetPass2");
    await page.fill("#rmp-pwd2", "ResetPass2");
    await page.click("#rmp-reset");
    await clickModal(page, "Keep TOTP enabled", "Disable TOTP");
    await clickModal(page, "exhausted", "OK");
    await page.waitForSelector("#login-btn");

    ok(!("totp" in readDriveSettings(FP)), "Recovery reset + Disable TOTP: removed totp from Drive settings.json");
    await login(page);
    await unlockInput(page, "ResetPass2");
    await onMain(page);
    ok(true, "Recovery reset + Disable TOTP: login unlocks directly without TOTP prompt");

    console.log("8. Re-enable TOTP and Disable TOTP in Settings");
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("btn-totp-enable").disabled);
    await page.click("#btn-totp-enable");
    const mpPromptRe = modal(page, "Enter your master password to continue");
    await mpPromptRe.waitFor();
    await mpPromptRe.locator("input[type=password]").fill("ResetPass2");
    await clickModal(page, "Enter your master password to continue", "Continue");
    await enrollModal.waitFor();
    const secret2 = (await page.textContent("#totp-secret-text")).replace(/\s+/g, "");
    await page.fill("#totp-enroll-code", await computeTotp(secret2));
    await clickModal(page, "Set up Two-Factor Auth (TOTP)", "Verify & Enable");
    await status();
    await page.waitForFunction(() => !document.getElementById("btn-totp-disable").hidden);
    ok(readDriveSettings(FP).totp && readDriveSettings(FP).totp.secret === secret2, "re-enabled TOTP in Settings");

    // Disable TOTP in Settings (requires Master Password + valid TOTP code)
    await page.click("#btn-totp-disable");
    const mpPromptDis = modal(page, "Enter your master password to continue");
    await mpPromptDis.waitFor();
    await mpPromptDis.locator("input[type=password]").fill("ResetPass2");
    await clickModal(page, "Enter your master password to continue", "Continue");
    const disTotpModal = modal(page, "Disable Two-Factor Auth (TOTP)");
    await disTotpModal.waitFor();
    await disTotpModal.locator(".totp-code-input").fill(await wrongTotpCode(secret2));
    await clickModal(page, "Disable Two-Factor Auth (TOTP)", "Disable TOTP");
    await disTotpModal.locator(".inline-error").filter({ hasText: "Invalid 6-digit code" }).waitFor();
    ok(Boolean(readDriveSettings(FP).totp && readDriveSettings(FP).totp.enabled), "Disable TOTP rejects wrong 6-digit code");

    await disTotpModal.locator(".totp-code-input").fill(await computeTotp(secret2));
    await clickModal(page, "Disable Two-Factor Auth (TOTP)", "Disable TOTP");
    await status();
    await page.waitForFunction(() => document.getElementById("set-totp-status").textContent.includes("Not enabled"));
    ok(!("totp" in readDriveSettings(FP)), "Disable TOTP in Settings removed totp from Drive settings.json");
    await page.click("#set-cancel");
    await onMain(page);
    await logout(page);

    await login(page);
    await unlockInput(page, "ResetPass2");
    await onMain(page);
    ok(true, "after disabling TOTP in Settings, unlock succeeds directly without TOTP");

    console.log("9. CSP & runtime errors");
    ok(page.cspViolations.length === 0, "zero CSP violations" + (page.cspViolations.length ? ": " + page.cspViolations[0] : ""));
    ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors[0] : ""));

    await browser.close();
    finish();
})().catch((e) => {
    drive.offline = false;
    drive.gisOffline = false;
    drive.failSettingsDownload = false;
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
