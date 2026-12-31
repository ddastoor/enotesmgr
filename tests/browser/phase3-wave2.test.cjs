// Phase 3 Wave 2 browser end-to-end suite:
// - #17: 30-Day Encrypted Trash (Move to Trash, Menu badge & Trash modal 30d countdown,
//   Restore + collision "(restored)", Delete Forever, Auto-Purge >30d on reload,
//   trash_days=0 immediate permanent delete, default 30 omitted from settings.json)
// - #15: Colored Line-by-Line Diff in Drive Revisions (Preview | Diff vs Current toggle,
//   green "+" added & red "-" removed lines)
// - #4: Private Expiry Radar + Safe Calendar .ics Export (Note Info expiry add/remove/pills,
//   Expiring Soon filter chip in Desktop Sidebar & Search dialog, RFC 5545 .ics download
//   with generic title & ZERO secret values)
// - #16: Emergency Paper Recovery Sheet (Menu & Settings trigger, mocked window.print
//   inspecting #print-recovery-sheet email + recovery code + TOTP QR <svg>, immediate
//   DOM wipe on afterprint) + Shoulder-Surfing / Travel Mode (pill banner, masked inactive
//   titles in #file-select / sidebar / Search, masked Quick-Copy values & silent copy)
// - #13: Privacy-Safe Breached & Reused Password Audit (Local audit detecting weak & reused
//   while skipping locked Sensitive Notes & omitting plaintext, HIBP check via page.route
//   verifying ONLY 5-char SHA-1 prefix + Add-Padding: true & displaying exact breach count)
// - #9: Encrypted Single-Note "Dead Drop" Share (Note Info -> #dead-drop-modal -> download
//   <name>-encrypted.html -> open in brand-new offline Playwright page with setOffline(true)
//   verifying wrong passphrase fails & correct passphrase decrypts exact note with zero
//   network requests and zero CSP errors)
// Usage: node phase3-wave2.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, fs, drive, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain,
} = require("./lib/harness.cjs");
const os = require("os");
const path = require("path");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";
const SENS_PW = "SensNote99!";
const DEAD_DROP_PASS = "DeadDrop-OneTime-2026!";

function isoDaysFromNow(days) {
    const d = new Date(Date.now() + days * 86_400_000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

async function waitStatus(page) {
    await page.waitForFunction(() => {
        const el = document.querySelector(".status-overlay");
        return !el || el.style.display === "none";
    }, { timeout: 20000 });
}

async function installSpies(page) {
    const setup = () => {
        if (window.__wave2Spies) return;
        window.__wave2Spies = true;

        // Clipboard spy
        window.__clipWrites = [];
        const clipStub = {
            async writeText(val) {
                window.__clipWrites.push(val == null ? "" : String(val));
            },
            async readText() {
                return window.__clipWrites.length ? window.__clipWrites[window.__clipWrites.length - 1] : "";
            },
        };
        try {
            Object.defineProperty(navigator, "clipboard", { configurable: true, get: () => clipStub });
        } catch (_) {}

        // window.print spy capturing #print-recovery-sheet DOM synchronously during print()
        window.__printCalls = [];
        window.print = function () {
            const sheet = document.getElementById("print-recovery-sheet");
            window.__printCalls.push({
                hadSheet: Boolean(sheet),
                text: sheet ? sheet.textContent : "",
                svgCount: sheet ? sheet.querySelectorAll("svg").length : 0,
                hasEmail: sheet ? sheet.textContent.includes("@") : false,
            });
        };
    };
    await page.addInitScript(setup);
    await page.evaluate(setup);
}

async function createNote(page, name, lines) {
    await page.click("#tb-new");
    const m = modal(page, "Enter a name");
    await m.waitFor();
    await m.locator("input").fill(name);
    await clickModal(page, "Enter a name", "OK");
    await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
    await waitStatus(page);
    await page.click("#editor");
    for (let i = 0; i < lines.length; i++) {
        if (i > 0) await page.keyboard.press("Enter");
        await page.keyboard.type(lines[i]);
    }
    await page.click("#tb-save");
    await waitStatus(page);
}

async function createSensitiveNote(page, name, notePw, text) {
    await page.click("#tb-new-sensitive");
    const m = modal(page, "new sensitive note");
    await m.waitFor();
    await m.locator("input").fill(name);
    await clickModal(page, "new sensitive note", "OK");
    const pm = modal(page, "Choose an extra password");
    await pm.waitFor();
    await pm.locator("input").nth(0).fill(notePw);
    await pm.locator("input").nth(1).fill(notePw);
    await clickModal(page, "Choose an extra password", "Create");
    await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
    await waitStatus(page);
    await page.click("#editor");
    await page.keyboard.type(text);
    await page.click("#tb-save");
    await waitStatus(page);
}

async function selectNote(page, name) {
    await page.selectOption("#file-select", name);
    await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
    await waitStatus(page);
}

function getDriveFolders() {
    const entries = [...drive.values()].find((f) => f.name === "Entries");
    const trash = [...drive.values()].find((f) => f.name === "Trash");
    const config = [...drive.values()].find((f) => f.name === "Config");
    return { entries, trash, config };
}

function filesInFolder(folder) {
    if (!folder) return [];
    return [...drive.values()].filter((f) => Array.isArray(f.parents) && f.parents.includes(folder.id));
}

(async () => {
    const imp = (p) => import(pathToFileURL(path.join(ROOT, p)).href);
    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
        .toString("base64");
    const C = await imp("www/js/crypto/crypto.js");
    await C.cryptoReady;
    const TOTP = await imp("www/js/lib/totp.js");
    const BA = await imp("www/js/lib/breachAudit.js");
    const DD = await imp("www/js/lib/deadDrop.js");

    const browser = await chromium.launch();
    const cspViolations = [];
    const pageErrors = [];
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-w2-browser-"));

    try {
        const page = await newPage(browser, { viewport: { width: 1280, height: 800 } });
        page.on("pageerror", (e) => pageErrors.push(e.message));
        page.on("console", (msg) => {
            if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
                cspViolations.push(msg.text());
            }
        });
        await installSpies(page);

        // Helper to read/write decrypted settings.json directly from fake Drive
        const getFilePassword = () => {
            const cfgFile = [...drive.values()].find((f) => f.name === "config.json");
            return JSON.parse(C.decryptData(cfgFile.content, MASTER_PW)).file_password;
        };
        const readDriveSettings = () => {
            const sf = [...drive.values()].find((f) => f.name === "settings.json");
            return JSON.parse(C.decryptData(sf.content, getFilePassword()));
        };
        const writeDriveSettings = (obj) => {
            const sf = [...drive.values()].find((f) => f.name === "settings.json");
            sf.content = C.encryptVerified(JSON.stringify(obj), getFilePassword());
        };

        // 0. Fresh setup
        await login(page);
        await page.waitForSelector("#su-pwd");
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);

        // ====================================================================
        // 1. #17: 30-Day Encrypted Trash
        // ====================================================================
        console.log("1. #17: 30-Day Encrypted Trash (move, badge, 30d countdown, restore, collision, delete forever, auto-purge, trash_days=0)");
        await createNote(page, "TrashTarget", ["Keep me safe in Trash"]);
        await page.click("#tb-delete");
        const movePromptText = await modal(page, "Move").textContent();
        ok(
            movePromptText.includes("30 days"),
            "default delete confirmation offers 30-day Trash retention"
        );
        await clickModal(page, "Move", "OK");
        await waitStatus(page);

        {
            const { entries, trash } = getDriveFolders();
            const inEntries = filesInFolder(entries).some((f) => f.name === "TrashTarget");
            const inTrash = filesInFolder(trash).some((f) => f.name === "TrashTarget");
            const opts = await page.$$eval("#file-select option", (os) => os.map((o) => o.value));
            const s = readDriveSettings();
            ok(!inEntries && inTrash && !opts.includes("TrashTarget"), "delete moves TrashTarget from Entries/ to Trash/ and removes from #file-select");
            ok(s.trashed_notes && Object.values(s.trashed_notes).some((r) => r.name === "TrashTarget"), "trashed_notes metadata recorded in encrypted settings.json");
        }

        // Open Menu -> check Trash badge & Trash modal countdown
        await page.click("#btn-more");
        await page.waitForSelector("#menu-trash");
        const trashMenuBadge = await page.locator("#menu-trash .drawer-badge").textContent();
        ok(trashMenuBadge.trim() === "1", `Menu Trash badge shows count 1 (got '${trashMenuBadge.trim()}')`);
        await page.click("#menu-trash");
        await page.waitForSelector("#trash-modal");
        const trashRowText = await page.locator("#trash-modal .trash-row").first().textContent();
        ok(
            trashRowText.includes("TrashTarget") && /30d left|29d left/.test(trashRowText),
            `Trash modal lists TrashTarget with 30d countdown ('${trashRowText.trim()}')`
        );

        // Restore -> moves back to Entries/
        await page.locator("#trash-modal .trash-restore-btn").first().click();
        await page.waitForSelector("#trash-modal .trash-empty");
        await waitStatus(page);
        await clickModal(page, "Trash", "Close");

        {
            const { entries, trash } = getDriveFolders();
            const inEntries = filesInFolder(entries).some((f) => f.name === "TrashTarget");
            const inTrash = filesInFolder(trash).some((f) => f.name === "TrashTarget");
            const s = readDriveSettings();
            ok(inEntries && !inTrash && !s.trashed_notes, "Restore moves note back to Entries/ and prunes empty trashed_notes from settings.json");
        }
        await selectNote(page, "TrashTarget");
        ok((await page.textContent("#editor")).includes("Keep me safe in Trash"), "restored note decrypts with original content intact");

        // Restore name collision -> "TrashTarget (restored)"
        await page.click("#btn-edit-toggle");
        await page.click("#tb-delete");
        await clickModal(page, "Move", "OK");
        await waitStatus(page);
        await createNote(page, "TrashTarget", ["New note occupying original name"]);
        await page.click("#btn-more");
        await page.click("#menu-trash");
        await page.waitForSelector("#trash-modal .trash-restore-btn");
        await page.locator("#trash-modal .trash-restore-btn").first().click();
        await page.waitForSelector("#trash-modal .trash-empty");
        await waitStatus(page);
        await clickModal(page, "Trash", "Close");
        {
            const { entries } = getDriveFolders();
            const names = filesInFolder(entries).map((f) => f.name);
            ok(names.includes("TrashTarget") && names.includes("TrashTarget (restored)"), "Restore appends ' (restored)' on name collision");
        }

        // Delete again -> Delete Forever removes permanently from Drive
        await selectNote(page, "TrashTarget (restored)");
        await page.click("#btn-edit-toggle");
        await page.click("#tb-delete");
        await clickModal(page, "Move", "OK");
        await waitStatus(page);
        await page.click("#btn-more");
        await page.click("#menu-trash");
        await page.waitForSelector("#trash-modal .trash-delete-btn");
        await page.locator("#trash-modal .trash-delete-btn").first().click();
        await clickModal(page, "cannot be undone", "OK");
        await page.waitForSelector("#trash-modal .trash-empty");
        await waitStatus(page);
        await clickModal(page, "Trash", "Close");
        {
            const { entries, trash } = getDriveFolders();
            const gone = !filesInFolder(entries).some((f) => f.name === "TrashTarget (restored)")
                && !filesInFolder(trash).some((f) => f.name === "TrashTarget (restored)");
            ok(gone, "Delete Forever permanently removes file from Drive");
        }

        // Auto-purge on reload for expired (>30d) trashed entry
        await createNote(page, "ExpiredDraft", ["Stale draft"]);
        await page.click("#tb-delete");
        await clickModal(page, "Move", "OK");
        await waitStatus(page);
        {
            const { trash } = getDriveFolders();
            const stale = filesInFolder(trash).find((f) => f.name === "ExpiredDraft");
            const oldIso = new Date(Date.now() - 35 * 86_400_000).toISOString();
            stale.modifiedTime = oldIso;
            const s = readDriveSettings();
            if (s.trashed_notes && s.trashed_notes[stale.id]) {
                s.trashed_notes[stale.id].deletedAt = oldIso;
            }
            writeDriveSettings(s);
        }
        await page.click("#btn-logout");
        await page.waitForSelector("#login-btn");
        await page.click("#login-btn");
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await page.waitForFunction(() => true);
        // Wait briefly for non-blocking autoPurgeExpiredTrash() to finish both Drive delete and settings.json prune.
        for (let i = 0; i < 40; i++) {
            const { trash } = getDriveFolders();
            const s = readDriveSettings();
            if (!filesInFolder(trash).some((f) => f.name === "ExpiredDraft") && !s.trashed_notes) break;
            await page.waitForTimeout(100);
        }
        {
            const { trash } = getDriveFolders();
            const s = readDriveSettings();
            const purged = !filesInFolder(trash).some((f) => f.name === "ExpiredDraft");
            ok(purged && !s.trashed_notes, "auto-purge on load permanently deletes >30d expired Trash items and prunes settings.json");
        }

        // Settings trash_days = 0 -> immediate permanent delete; back to 30 -> key omitted
        await page.click("#btn-settings");
        await page.waitForSelector("#set-trash-days");
        await page.waitForFunction(() => !document.querySelector("#set-save").disabled);
        await page.selectOption("#set-trash-days", "0");
        await page.click("#set-save");
        await onMain(page);
        ok(readDriveSettings().trash_days === 0, "Settings persists trash_days = 0 when turned Off");

        await selectNote(page, "TrashTarget");
        await page.click("#btn-edit-toggle");
        await page.click("#tb-delete");
        await clickModal(page, "cannot be undone", "OK");
        await waitStatus(page);
        {
            const { entries, trash } = getDriveFolders();
            const gone = !filesInFolder(entries).some((f) => f.name === "TrashTarget")
                && !filesInFolder(trash).some((f) => f.name === "TrashTarget");
            ok(gone, "with trash_days = 0, delete immediately permanently removes note without Trash");
        }

        await page.click("#btn-settings");
        await page.waitForSelector("#set-trash-days");
        await page.waitForFunction(() => !document.querySelector("#set-save").disabled);
        await page.selectOption("#set-trash-days", "30");
        await page.click("#set-save");
        await onMain(page);
        ok(!("trash_days" in readDriveSettings()), "setting trash_days back to default 30 omits key from settings.json");

        // ====================================================================
        // 2. #15: Colored Line-by-Line Diff in Drive Revisions
        // ====================================================================
        console.log("2. #15: Colored Line-by-Line Diff in Drive Revisions");
        await createNote(page, "DiffNote", ["Line Alpha", "Line Removed", "Line Shared"]);
        await page.click("#editor");
        await page.keyboard.press("Control+a");
        await page.keyboard.press("Backspace");
        await page.keyboard.type("Line Alpha");
        await page.keyboard.press("Enter");
        await page.keyboard.type("Line Added");
        await page.keyboard.press("Enter");
        await page.keyboard.type("Line Shared");
        await page.click("#tb-save");
        await waitStatus(page);
        await page.click("#btn-edit-toggle"); // back to Read-Only

        await page.click("#btn-note-info");
        await page.waitForSelector("#btn-info-revisions");
        await page.click("#btn-info-revisions");
        await page.waitForSelector(".revision-row");
        // Revisions are newest-first; pick the earlier revision containing "Line Removed".
        const revCount = await page.locator(".revision-row").count();
        ok(revCount >= 2, `Drive revisions list shows ${revCount} versions`);
        await page.locator(".revision-row").nth(1).click();
        await page.waitForSelector("#rev-tab-diff");
        ok(await page.isVisible("#revision-preview") && !(await page.isVisible("#revision-diff")), "Revision modal opens on Preview tab");

        await page.click("#rev-tab-diff");
        await page.waitForSelector("#revision-diff:not([hidden])");
        const diffCheck = await page.evaluate(() => {
            const adds = [...document.querySelectorAll("#revision-diff .diff-line-add")].map((el) => el.textContent);
            const dels = [...document.querySelectorAll("#revision-diff .diff-line-del")].map((el) => el.textContent);
            const sames = [...document.querySelectorAll("#revision-diff .diff-line-same")].map((el) => el.textContent);
            return { adds, dels, sames };
        });
        ok(
            diffCheck.adds.some((t) => t.includes("+") && t.includes("Line Added")) &&
            diffCheck.dels.some((t) => t.includes("-") && t.includes("Line Removed")) &&
            diffCheck.sames.some((t) => t.includes("Line Alpha")) &&
            diffCheck.sames.some((t) => t.includes("Line Shared")),
            "Diff vs Current renders green '+' added lines, red '-' removed lines, and unchanged context lines"
        );
        await clickModal(page, "Version Preview", "Close");

        // ====================================================================
        // 3. #4: Private Expiry Radar + Safe Calendar .ics Export
        // ====================================================================
        console.log("3. #4: Private Expiry Radar + Safe Calendar .ics Export");
        await createNote(page, "PassportNote", [
            "Passport Number: SECRET-PASS-9999",
            "Username: traveler@example.com",
            "Password: MyUltraSecret!42",
        ]);
        await page.click("#btn-edit-toggle"); // Read-Only

        const soonDate = isoDaysFromNow(10);
        await page.click("#btn-note-info");
        await page.waitForSelector("#info-expiry-section");
        await page.fill("#info-expiry-date", soonDate);
        await page.fill("#info-expiry-label", "Passport Renewal");
        await page.click("#btn-info-add-expiry");
        await page.waitForSelector("#info-expiry-list .expiry-row");
        const expRowText = await page.locator("#info-expiry-list .expiry-row").first().textContent();
        ok(
            expRowText.includes(soonDate) && expRowText.includes("Passport Renewal") && expRowText.includes("Expiring soon"),
            "Note Info saves explicit expiry date and displays Expiring soon pill"
        );
        await clickModal(page, "Note Info & Actions", "Close");

        // Desktop sidebar Expiring Soon chip filters to expiring note
        await page.waitForSelector("#sidebar-expiry-chip");
        await page.click("#sidebar-expiry-chip");
        const sidebarAfterFilter = await page.$$eval("#sidebar-list .sidebar-item", (els) => els.map((e) => e.dataset.noteName));
        ok(
            sidebarAfterFilter.length === 1 && sidebarAfterFilter[0] === "PassportNote",
            `Desktop sidebar #sidebar-expiry-chip filters to expiring note only (got ${JSON.stringify(sidebarAfterFilter)})`
        );
        await page.click("#sidebar-expiry-chip"); // clear filter

        // Search dialog Expiring Soon chip filters cleanly
        await page.click("#tb-search");
        await page.waitForSelector("#search-expiry-chip");
        await page.click("#search-expiry-chip");
        const searchFiltered = await page.$$eval(".search-item", (els) => els.map((e) => e.dataset.name));
        ok(
            searchFiltered.length === 1 && searchFiltered[0] === "PassportNote",
            `Search dialog #search-expiry-chip filters to expiring note only (got ${JSON.stringify(searchFiltered)})`
        );
        await page.keyboard.press("Escape");

        // Safe Calendar .ics download: generic title & ZERO secrets
        await page.click("#btn-note-info");
        await page.waitForSelector(".info-expiry-ics-btn");
        await page.locator(".info-expiry-ics-btn").first().click();
        await page.waitForSelector("#ics-export-modal");
        const defaultIcsTitle = await page.inputValue("#ics-title-input");
        ok(defaultIcsTitle === "Renew PassportNote", `Calendar .ics modal defaults to generic title '${defaultIcsTitle}'`);
        await page.fill("#ics-title-input", "Renew Travel Doc");
        const [icsDl] = await Promise.all([
            page.waitForEvent("download"),
            page.click("#btn-download-ics"),
        ]);
        const icsText = fs.readFileSync(await icsDl.path(), "utf8");
        ok(
            icsDl.suggestedFilename().endsWith(".ics") &&
            icsText.includes("BEGIN:VCALENDAR") &&
            icsText.includes("BEGIN:VEVENT") &&
            icsText.includes("SUMMARY:Renew Travel Doc") &&
            icsText.includes("TRIGGER:-P7D") &&
            !icsText.includes("SECRET-PASS-9999") &&
            !icsText.includes("MyUltraSecret!42"),
            "downloaded .ics file is valid RFC 5545 with generic title and ZERO secret values"
        );

        // ====================================================================
        // 4. #16: Emergency Paper Recovery Sheet + Shoulder-Surfing Mode
        // ====================================================================
        console.log("4. #16: Emergency Paper Recovery Sheet + Shoulder-Surfing / Travel Mode");
        // Enable TOTP in Settings so Emergency Recovery Sheet also exercises TOTP QR SVG!
        await page.click("#btn-settings");
        await page.waitForSelector("#btn-totp-enable");
        await page.waitForFunction(() => !document.querySelector("#btn-totp-enable").disabled);
        await page.click("#btn-totp-enable");
        const mpMod = modal(page, "Enable Two-Factor Auth (TOTP)");
        await mpMod.waitFor();
        await mpMod.locator('input[type="password"]').fill(MASTER_PW);
        await clickModal(page, "Enable Two-Factor Auth (TOTP)", "Continue");
        await page.waitForSelector("#totp-secret-text");
        const totpSecret = (await page.textContent("#totp-secret-text")).replace(/\s+/g, "");
        const totpCode = await TOTP.computeTotp(totpSecret);
        await page.fill("#totp-enroll-code", totpCode);
        await clickModal(page, "Set up Two-Factor Auth (TOTP)", "Verify & Enable");
        await waitStatus(page);

        // Test opening Emergency Paper Recovery Sheet from Settings button
        await page.click("#btn-paper-recovery-sheet");
        await page.waitForSelector("#recovery-sheet-modal");
        ok(await page.isChecked("#rs-inc-email") && await page.isChecked("#rs-inc-totp"), "Recovery Sheet modal checks email and TOTP backup when 2FA is enabled");
        await page.check("#rs-inc-recovery");
        await page.fill("#rs-recovery-input", "1234567890123456");
        await clickModal(page, "Emergency Paper Recovery Sheet", "Print / Save PDF");

        const printSnapshot = await page.evaluate(() => ({
            calls: window.__printCalls.slice(),
            sheetStillPresentBeforeAfterPrint: Boolean(document.getElementById("print-recovery-sheet")),
        }));
        ok(
            printSnapshot.calls.length === 1 &&
            printSnapshot.calls[0].hadSheet &&
            printSnapshot.calls[0].hasEmail &&
            printSnapshot.calls[0].text.includes("1234 5678 9012 3456") &&
            printSnapshot.calls[0].svgCount === 1,
            "Print / Save PDF builds #print-recovery-sheet with email, formatted recovery code, and TOTP QR <svg>"
        );

        // Fire afterprint and assert immediate DOM wipe!
        const wipedAfterPrint = await page.evaluate(() => {
            window.dispatchEvent(new Event("afterprint"));
            return document.getElementById("print-recovery-sheet") === null;
        });
        ok(wipedAfterPrint, "afterprint listener immediately wipes #print-recovery-sheet from DOM");
        await clickModal(page, "Emergency Paper Recovery Sheet", "Close");

        // Disable TOTP cleanly and return to Main
        await page.click("#btn-totp-disable");
        const disMod = modal(page, "Disable Two-Factor Auth (TOTP)");
        await disMod.waitFor();
        await disMod.locator('input[type="password"]').fill(MASTER_PW);
        await clickModal(page, "Disable Two-Factor Auth (TOTP)", "Continue");
        const disCodeMod = modal(page, "Enter the current 6-digit code");
        await disCodeMod.waitFor();
        await disCodeMod.locator("input").fill(await TOTP.computeTotp(totpSecret));
        await clickModal(page, "Enter the current 6-digit code", "Disable TOTP");
        await waitStatus(page);
        await page.click("#set-cancel");
        await onMain(page);

        // Verify Menu -> Emergency Recovery Sheet also opens the modal cleanly
        await selectNote(page, "PassportNote");
        await page.click("#btn-more");
        await page.waitForSelector("#menu-recovery-sheet");
        await page.click("#menu-recovery-sheet");
        await page.waitForSelector("#recovery-sheet-modal");
        ok(await page.isDisabled("#rs-inc-totp"), "Menu Emergency Recovery Sheet disables TOTP option when 2FA is off");
        await clickModal(page, "Emergency Paper Recovery Sheet", "Close");

        // Toggle Shoulder-Surfing Mode via Menu
        await page.click("#btn-more");
        await page.waitForSelector("#menu-shoulder-surfing");
        await page.click("#menu-shoulder-surfing");
        await page.waitForSelector("#shoulder-surfing-pill:not([hidden])");

        const travelState = await page.evaluate(() => {
            const opts = [...document.querySelectorAll("#file-select option")].map((o) => ({ value: o.value, text: o.textContent }));
            const sideItems = [...document.querySelectorAll("#sidebar-list .sidebar-item")].map((el) => ({
                name: el.dataset.noteName,
                shown: el.querySelector(".sidebar-item-name")?.textContent,
            }));
            return {
                pillVisible: !document.getElementById("shoulder-surfing-pill").hidden,
                hasClass: document.querySelector(".main-page").classList.contains("is-shoulder-surfing"),
                opts,
                sideItems,
            };
        });
        ok(travelState.pillVisible && travelState.hasClass, "Shoulder-Surfing Mode shows #shoulder-surfing-pill and applies .is-shoulder-surfing");
        ok(
            travelState.opts.some((o) => o.value === "DiffNote" && o.text === "••••••") &&
            travelState.opts.some((o) => o.value === "PassportNote" && o.text === "PassportNote"),
            "Shoulder-Surfing Mode masks inactive titles as '••••••' in #file-select while keeping active note"
        );
        ok(
            travelState.sideItems.some((i) => i.name === "DiffNote" && i.shown === "••••••") &&
            travelState.sideItems.some((i) => i.name === "PassportNote" && i.shown === "PassportNote"),
            "Shoulder-Surfing Mode masks inactive titles as '••••••' in desktop sidebar"
        );

        // Search dialog under Shoulder-Surfing Mode masks inactive titles as "••••••"
        await page.click("#tb-search");
        await page.waitForSelector(".search-item");
        const searchMasked = await page.$$eval(".search-item", (els) =>
            els.map((e) => ({ name: e.dataset.name, text: e.textContent.trim() }))
        );
        ok(
            searchMasked.some((i) => i.name === "DiffNote" && i.text === "••••••"),
            "Shoulder-Surfing Mode masks inactive titles as '••••••' in Search dialog"
        );
        await page.keyboard.press("Escape");

        // Quick-Copy under Shoulder-Surfing Mode masks ALL values and copies silently
        await page.click("#btn-copy-lines");
        await page.waitForSelector("#quick-copy-view:not([hidden])");
        const qcMasked = await page.$$eval("#quick-copy-view .quick-copy-value", (els) => els.map((e) => e.textContent));
        ok(
            qcMasked.length >= 3 && qcMasked.every((t) => t === "••••••••"),
            `Quick-Copy masks all values as '••••••••' under Shoulder-Surfing Mode (got ${JSON.stringify(qcMasked)})`
        );
        await page.evaluate(() => { window.__clipWrites = []; });
        await page.locator("#quick-copy-view .quick-copy-btn").first().click();
        await page.waitForTimeout(150);
        const copiedUnderTravel = await page.evaluate(() => window.__clipWrites[window.__clipWrites.length - 1] || "");
        ok(copiedUnderTravel === "SECRET-PASS-9999", "Quick-Copy Copy button still copies real secret value while masked");

        // Exit Shoulder-Surfing Mode by clicking the pill
        await page.click("#shoulder-surfing-pill");
        await page.waitForFunction(() => document.getElementById("shoulder-surfing-pill").hidden);
        const afterExit = await page.evaluate(() => ({
            diffOpt: [...document.querySelectorAll("#file-select option")].find((o) => o.value === "DiffNote")?.textContent,
            qcVisible: [...document.querySelectorAll("#quick-copy-view .quick-copy-value")].map((e) => e.textContent),
        }));
        ok(
            afterExit.diffOpt === "DiffNote" && afterExit.qcVisible.includes("SECRET-PASS-9999"),
            "clicking #shoulder-surfing-pill exits Travel Mode and restores normal titles & Quick-Copy values"
        );
        await page.click("#btn-copy-lines"); // close Quick-Copy

        // ====================================================================
        // 5. #13: Privacy-Safe Breached & Reused Password Audit
        // ====================================================================
        console.log("5. #13: Privacy-Safe Breached & Reused Password Audit (Local + HIBP k-Anonymity)");
        await createNote(page, "AuditEmail", ["Password: SharedReused!99x", "PIN: 4829"]);
        await createNote(page, "AuditShop", ["Password: SharedReused!99x"]);
        await createNote(page, "AuditRouter", ["Password: password"]);
        await createSensitiveNote(page, "LockedVault", SENS_PW, "Password: 1234");
        // Switch away to DiffNote so LockedVault is locked & its password is dropped!
        await selectNote(page, "DiffNote");

        await page.click("#btn-settings");
        await page.waitForSelector("#btn-audit-passwords");
        await page.click("#btn-audit-passwords");
        await page.waitForSelector("#audit-local-summary");
        await waitStatus(page);

        const localAuditText = await page.textContent("#audit-results");
        ok(
            localAuditText.includes("Weak:") &&
            localAuditText.includes("Reused groups: 1") &&
            localAuditText.includes("AuditRouter") &&
            localAuditText.includes("AuditEmail") &&
            localAuditText.includes("AuditShop") &&
            localAuditText.includes("Skipped 1 locked sensitive note") &&
            !localAuditText.includes("LockedVault") &&
            !localAuditText.includes("SharedReused!99x") &&
            !localAuditText.includes("MyUltraSecret!42"),
            "Local Password Audit detects weak & reused passwords, skips locked Sensitive Notes, and never renders plaintext passwords"
        );

        // Mock HIBP k-Anonymity endpoint and verify strict 5-char prefix + Add-Padding header
        const pwSha1 = await BA.sha1HexUpper("password");
        const pwPrefix = pwSha1.slice(0, 5);
        const pwSuffix = pwSha1.slice(5);
        const hibpReqs = [];
        await page.route("https://api.pwnedpasswords.com/range/*", async (route) => {
            const req = route.request();
            const url = req.url();
            const headers = req.headers();
            hibpReqs.push({ url, headers });
            if (url.endsWith(`/${pwPrefix}`)) {
                await route.fulfill({
                    status: 200,
                    contentType: "text/plain",
                    body: `${pwSuffix}:42199\r\n00000000000000000000000000000000000:0\r\n`,
                });
            } else {
                await route.fulfill({
                    status: 200,
                    contentType: "text/plain",
                    body: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n",
                });
            }
        });

        await page.click("#btn-audit-hibp");
        const hibpConfirmText = await modal(page, "Check Breaches (HIBP)").textContent();
        ok(hibpConfirmText.includes("Add-Padding: true") && hibpConfirmText.includes("5 characters"), "HIBP confirmation explicitly explains k-Anonymity and Add-Padding");
        await clickModal(page, "Check Breaches (HIBP)", "OK");
        await page.waitForSelector("#audit-hibp-results");
        await waitStatus(page);

        const hibpText = await page.textContent("#audit-hibp-results");
        ok(
            hibpReqs.length >= 2 &&
            hibpReqs.every((r) => {
                const parsed = new URL(r.url);
                return (
                    /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/.test(r.url) &&
                    String(r.headers["add-padding"] || "").toLowerCase() === "true" &&
                    !parsed.pathname.includes(pwSha1) &&
                    !parsed.pathname.toLowerCase().includes("password") &&
                    parsed.search === ""
                );
            }),
            `HIBP check sent ONLY 5-char SHA-1 prefixes + Add-Padding: true (${hibpReqs.length} requests)`
        );
        ok(
            hibpText.includes("AuditRouter") && hibpText.includes("42,199"),
            "HIBP results display affected note and exact breach count (42,199)"
        );

        await page.unroute("https://api.pwnedpasswords.com/range/*");
        await page.click("#set-cancel");
        await onMain(page);

        // ====================================================================
        // 6. #9: Encrypted Single-Note "Dead Drop" Share + Offline Decrypt
        // ====================================================================
        console.log("6. #9: Encrypted Single-Note 'Dead Drop' Share (.html) + Offline Playwright Decrypt");
        await selectNote(page, "DiffNote");
        await page.click("#btn-note-info");
        await page.waitForSelector("#btn-dead-drop");
        await page.click("#btn-dead-drop");
        await page.waitForSelector("#dead-drop-modal");

        const ddWarn = await page.textContent("#dead-drop-modal");
        ok(/never use your Master Password/i.test(ddWarn), "Dead Drop modal warns never to use Master Password");

        // Validation: short passphrase rejected, mismatch rejected
        await page.fill("#dd-passphrase", "short");
        await page.fill("#dd-passphrase-confirm", "short");
        await page.click("#btn-dd-download");
        ok((await page.textContent("#dd-error")).includes("8"), "Dead Drop rejects passphrase under 8 characters");

        await page.fill("#dd-passphrase", DEAD_DROP_PASS);
        await page.fill("#dd-passphrase-confirm", "DifferentPassphrase1!");
        await page.click("#btn-dd-download");
        ok((await page.textContent("#dd-error")).includes("match"), "Dead Drop rejects mismatched confirmation");

        await page.fill("#dd-passphrase", DEAD_DROP_PASS);
        await page.fill("#dd-passphrase-confirm", DEAD_DROP_PASS);
        const [ddDownload] = await Promise.all([
            page.waitForEvent("download"),
            page.click("#btn-dd-download"),
        ]);
        await waitStatus(page);

        const ddFilename = ddDownload.suggestedFilename();
        const ddHtmlPath = path.join(tmpDir, ddFilename);
        fs.copyFileSync(await ddDownload.path(), ddHtmlPath);
        const ddHtml = fs.readFileSync(ddHtmlPath, "utf8");
        ok(
            ddFilename === "DiffNote-encrypted.html" &&
            ddHtml.includes(DD.DEAD_DROP_CSP) &&
            !ddHtml.includes("Line Added") &&
            !ddHtml.includes(MASTER_PW) &&
            !ddHtml.includes(DEAD_DROP_PASS),
            `Dead Drop downloads ${ddFilename} with strict CSP and zero plaintext/password leakage`
        );

        // Open standalone Dead Drop HTML in a brand-new OFFLINE Playwright context!
        const offCtx = await browser.newContext();
        await offCtx.setOffline(true);
        const offPage = await offCtx.newPage();
        const offNetReqs = [];
        const offCspErrors = [];
        const offPageErrors = [];
        offPage.on("request", (req) => {
            if (!req.url().startsWith("file://")) offNetReqs.push(req.url());
        });
        offPage.on("pageerror", (err) => offPageErrors.push(err.message));
        offPage.on("console", (msg) => {
            if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
                offCspErrors.push(msg.text());
            }
        });

        await offPage.goto(pathToFileURL(ddHtmlPath).href, { waitUntil: "domcontentloaded" });
        await offPage.waitForSelector("#passphrase-input");

        // Wrong passphrase must fail cleanly
        await offPage.fill("#passphrase-input", "WrongPassphrase-999!");
        await offPage.click("#decrypt-btn");
        await offPage.waitForSelector("#status-msg:not(.hidden)");
        const failMsg = await offPage.textContent("#status-msg");
        const viewerHiddenAfterFail = await offPage.locator("#viewer-view").evaluate((el) => el.classList.contains("hidden"));
        ok(
            failMsg.includes("Decryption failed") && viewerHiddenAfterFail,
            "offline Dead Drop HTML rejects wrong passphrase cleanly"
        );

        // Correct one-time passphrase decrypts exact note content offline!
        await offPage.fill("#passphrase-input", DEAD_DROP_PASS);
        await offPage.click("#decrypt-btn");
        await offPage.waitForSelector("#viewer-view:not(.hidden)");
        const decContent = await offPage.textContent("#decrypted-content");
        ok(
            decContent.includes("Line Alpha") && decContent.includes("Line Added") && decContent.includes("Line Shared"),
            "offline Dead Drop HTML decrypts exact note content with one-time passphrase"
        );
        ok(
            offNetReqs.length === 0 && offCspErrors.length === 0 && offPageErrors.length === 0,
            `offline Dead Drop made 0 network requests, 0 CSP errors, 0 page errors`
            + (offNetReqs.length || offCspErrors.length || offPageErrors.length
                ? ` (net=${offNetReqs.length}, csp=${offCspErrors.join("; ")}, err=${offPageErrors.join("; ")})`
                : "")
        );
        await offCtx.close();

        // Final integrity checks
        ok(cspViolations.length === 0, "zero CSP violations on main app" + (cspViolations.length ? ": " + cspViolations.join(" | ") : ""));
        ok(pageErrors.length === 0, "zero page errors on main app" + (pageErrors.length ? ": " + pageErrors.join(" | ") : ""));
    } finally {
        await browser.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
    finish();
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
