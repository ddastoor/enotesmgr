// Real-Chromium Playwright E2E suite for Phase 6 Wave A (Desktop 1280x800 + Mobile 390x844):
//   1. #21 Home / Landing Dashboard on startup (Pinned, Recent, Expiring Soon, Scratchpad,
//      2FA Hub card, #btn-home-dashboard return button, Shoulder-Surfing masking)
//   2. #11 Smart Filter Pills (All, Pinned, Logins, 2FA, Files, Sensitive) + search composition
//   3. #10 Live 2FA Authenticator Hub (normal note TOTP + unlocked Sensitive Note TOTP +
//      strict exclusion of locked Sensitive Note + search + 30s secure clipboard copy)
//   4. #24 Reusable Checklists (X / Y done live progress + Reset All persistence across reload)
//   5. #23 Vault Storage Analyzer & One-Tap Media Compressor (oversized embedded PNG compressed
//      in place on Drive, encrypted size strictly reduced, image still renders cleanly)
//   6. #22 Multi-Note Emergency Family Binder (.html) (tag + checkbox selection, locked Sensitive
//      exclusion, downloading .html, opening standalone .html in a brand-new OFFLINE Chromium
//      context with ALL network blocked, wrong passphrase rejection, valid passphrase unlock,
//      sidebar navigation + instant search + embedded image preserved + Lock/Clear!)
//   7. Mobile 390x844 layout & zero horizontal overflow + zero CSP violations + zero pageerrors
//
// Usage: node phase6-waveA.test.cjs <baseUrl>   (normally via ../run-all.mjs)

const {
    chromium,
    fs,
    drive,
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
} = require("./lib/harness.cjs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const zlib = require("zlib");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "WaveA-Master-2027!";
const SENS_PW = "WaveA-Sens-2027!";
const BINDER_PW = "Family-Emergency-2027!";
const TOTP_SECRET_1 = "JBSWY3DPEHPK3PXP";
const TOTP_SECRET_2 = "MFRGGZDFMZTWQ2LK";
const TOTP_SECRET_LOCKED = "ONXW2ZJAMRQXIYJAO5UXI2BAAAQGC3TE";

const fileByName = (name) => [...drive.values()].find((f) => f.name === name);

async function waitStatus(page) {
    await page.waitForFunction(() => {
        const s = document.querySelector(".status-overlay");
        return !s || s.style.display === "none";
    }, null, { timeout: 20000 });
}

// Generate a valid, noisy >350 KB PNG purely in Node (zero external deps) so
// Canvas re-compression to WebP/JPEG at 80% quality shrinks it dramatically!
function generateLargeNoisyPngDataUrl(width = 480, height = 360) {
    const crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        crcTable[n] = c >>> 0;
    }
    const crc32 = (buf) => {
        let c = 0xffffffff;
        for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
        return (c ^ 0xffffffff) >>> 0;
    };
    const chunk = (type, data) => {
        const len = Buffer.alloc(4);
        len.writeUInt32BE(data.length, 0);
        const typeBuf = Buffer.from(type, "ascii");
        const body = Buffer.concat([typeBuf, data]);
        const crc = Buffer.alloc(4);
        crc.writeUInt32BE(crc32(body), 0);
        return Buffer.concat([len, body, crc]);
    };

    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(width, 0);
    ihdr.writeUInt32BE(height, 4);
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // RGB
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;

    // Deterministic high-entropy PRNG pixels so PNG deflate stays > 450 KB while JPEG/WebP compresses cleanly
    const raw = Buffer.alloc((width * 3 + 1) * height);
    let seed = 0x12345678;
    const nextByte = () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return (seed >>> 24) & 0xff;
    };
    for (let y = 0; y < height; y++) {
        const rowOffset = y * (width * 3 + 1);
        raw[rowOffset] = 0;
        for (let x = 0; x < width; x++) {
            const p = rowOffset + 1 + x * 3;
            raw[p] = ((x * 3 + y * 5) ^ nextByte()) & 0xff;
            raw[p + 1] = ((x * 7 + y * 2) ^ nextByte()) & 0xff;
            raw[p + 2] = ((x * 11 + y * 13) ^ nextByte()) & 0xff;
        }
    }

    const idat = zlib.deflateSync(raw, { level: 1 });
    const png = Buffer.concat([
        Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
        chunk("IHDR", ihdr),
        chunk("IDAT", idat),
        chunk("IEND", Buffer.alloc(0)),
    ]);
    return `data:image/png;base64,${png.toString("base64")}`;
}

function seedDriveEntry({ id, name, folderId, cipher, meta }) {
    drive.set(id, {
        id,
        name,
        mimeType: "text/plain",
        parents: [folderId],
        appProperties: meta,
        content: cipher,
        modifiedTime: new Date().toISOString(),
        size: String(Buffer.byteLength(cipher, "utf8")),
        md5Checksum: crypto.createHash("md5").update(cipher, "utf8").digest("hex"),
        revisions: [],
    });
}

(async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "enotesmgr-waveA-"));
    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
        .toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    const Sensitive = await import(pathToFileURL(path.join(ROOT, "www/js/lib/sensitiveNote.js")).href);
    const DD = await import(pathToFileURL(path.join(ROOT, "www/js/lib/deadDrop.js")).href);
    await C.cryptoReady;

    const browser = await chromium.launch();
    const pageErrors = [];
    const cspViolations = [];

    try {
        const page = await newPage(browser, { viewport: { width: 1280, height: 800 } });
        page.on("pageerror", (e) => pageErrors.push(e.message));
        page.on("console", (msg) => {
            if (/Content Security Policy/i.test(msg.text())) cspViolations.push(msg.text());
        });

        // Capture clipboard writes safely
        await page.addInitScript(() => {
            window.__copiedValues = [];
            Object.defineProperty(navigator, "clipboard", {
                configurable: true,
                value: {
                    async writeText(val) {
                        window.__copiedValues.push(String(val));
                    },
                },
            });
        });
        await page.reload();

        console.log("1. Setup account & seed realistic Wave A vault notes");
        await login(page);
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);
        await waitStatus(page);

        // Fresh empty vault shows Home Dashboard automatically!
        ok(
            (await page.locator("#home-dashboard").isVisible()) &&
                (await page.locator("#editor-wrap").isHidden()),
            "fresh vault shows #home-dashboard automatically when no note is open"
        );

        const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
        const entriesFolder = folderByName("Entries");
        const nowStamp = "2027-01-02T10:00";

        const largePngDataUrl = generateLargeNoisyPngDataUrl(480, 360);
        const tinyPngDataUrl =
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

        const soonDate = new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10);

        const githubHtml =
            `<div>Website: https://github.com</div>` +
            `<div>Username: alice@example.com</div>` +
            `<div>Password: GitHub#Strong99</div>` +
            `<div>2FA: otpauth://totp/GitHub:alice@example.com?secret=${TOTP_SECRET_1}&issuer=GitHub</div>`;

        const checklistHtml =
            `<div><strong>Travel Packing List</strong></div>` +
            `<div class="checklist-row"><input type="checkbox" class="checklist-box" checked="">&nbsp;Passport</div>` +
            `<div class="checklist-row"><input type="checkbox" class="checklist-box" checked="">&nbsp;Charger</div>` +
            `<div class="checklist-row"><input type="checkbox" class="checklist-box">&nbsp;Headphones</div>` +
            `<div>PIN: <span class="secret-mask">7741</span></div>`;

        const photoNoteHtml =
            `<div>Insurance Card Scan</div>` +
            `<span class="media-embed" contenteditable="false"><img src="${largePngDataUrl}" alt="insurance-scan"></span>`;

        const familyContactHtml =
            `<div>Emergency Doctor: Dr. Maya Rao</div>` +
            `<div>Expires: ${soonDate}</div>` +
            `<span class="media-embed" contenteditable="false"><img src="${tinyPngDataUrl}" alt="badge"></span>`;

        const sensUnlockedHtml =
            `<div>Bank Master Vault</div>` +
            `<div>2FA: otpauth://totp/VaultBank:vault@bank.example?secret=${TOTP_SECRET_2}&issuer=VaultBank</div>`;

        const sensLockedHtml =
            `<div>Locked Secret Vault</div>` +
            `<div>2FA: otpauth://totp/HiddenBank:hidden@bank.example?secret=${TOTP_SECRET_LOCKED}&issuer=HiddenBank</div>`;

        seedDriveEntry({
            id: "wa-github",
            name: "GitHub Account",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified(githubHtml, FP),
            meta: { DateTimeCreated: nowStamp, DateTimeModified: nowStamp, CreationMethod: "new", FileType: "richtext" },
        });
        seedDriveEntry({
            id: "wa-checklist",
            name: "Travel Checklist",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified(checklistHtml, FP),
            meta: { DateTimeCreated: nowStamp, DateTimeModified: nowStamp, CreationMethod: "new", FileType: "richtext" },
        });
        seedDriveEntry({
            id: "wa-photo",
            name: "Insurance Scan",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified(photoNoteHtml, FP),
            meta: { DateTimeCreated: nowStamp, DateTimeModified: nowStamp, CreationMethod: "new", FileType: "richtext" },
        });
        seedDriveEntry({
            id: "wa-family",
            name: "Family Medical",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified(familyContactHtml, FP),
            meta: { DateTimeCreated: nowStamp, DateTimeModified: nowStamp, CreationMethod: "new", FileType: "richtext" },
        });
        seedDriveEntry({
            id: "wa-file",
            name: "Receipt.pdf",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified("data:application/pdf;base64,JVBERi0xLjQ=", FP),
            meta: { DateTimeCreated: nowStamp, DateTimeModified: nowStamp, CreationMethod: "upload", FileType: "application/pdf" },
        });
        seedDriveEntry({
            id: "wa-sens-open",
            name: "Sensitive Bank",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified(Sensitive.wrapSensitive(C.encryptVerified(sensUnlockedHtml, SENS_PW)), FP),
            meta: { DateTimeCreated: nowStamp, DateTimeModified: nowStamp, CreationMethod: "new", FileType: "richtext", Sensitive: "yes" },
        });
        seedDriveEntry({
            id: "wa-sens-locked",
            name: "Locked Sensitive",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified(Sensitive.wrapSensitive(C.encryptVerified(sensLockedHtml, SENS_PW)), FP),
            meta: { DateTimeCreated: nowStamp, DateTimeModified: nowStamp, CreationMethod: "new", FileType: "richtext", Sensitive: "yes" },
        });

        // Update Drive settings.json with pinned notes, tags, and an explicit expiry
        const settingsFile = fileByName("settings.json");
        const curSettings = JSON.parse(C.decryptData(settingsFile.content, FP));
        curSettings.pinned_ids = ["wa-github", "wa-checklist"];
        curSettings.note_tags = {
            "wa-family": ["Family", "Medical"],
            "wa-checklist": ["Travel"],
            "wa-github": ["Work"],
            "wa-sens-locked": ["Family"],
        };
        curSettings.note_expiries = {
            "wa-family": [{ date: soonDate, label: "Policy Renewal" }],
        };
        settingsFile.content = C.encryptVerified(JSON.stringify(curSettings), FP);

        // Relogin cleanly to pick up seeded vault
        await logout(page);
        await login(page);
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await waitStatus(page);

        // --------------------------------------------------------------------
        // 2. #21 Home / Landing Dashboard & Shoulder-Surfing Masking
        // --------------------------------------------------------------------
        console.log("2. #21 Home / Landing Dashboard (Pinned, Recent, Expiring Soon, Scratchpad, Home button, Shoulder-Surfing)");
        {
            const dashInfo = await page.evaluate(() => ({
                visible: !document.getElementById("home-dashboard").hidden,
                editorHidden: document.getElementById("editor-wrap").hidden,
                totalText: document.getElementById("dash-total-badge")?.textContent?.trim(),
                pinnedCount: document.querySelectorAll("#dash-pinned-section .dash-note-card").length,
                expiringCount: document.querySelectorAll("#dash-expiring-section .dash-expiry-card").length,
                hasAuthBtn: Boolean(document.getElementById("dash-btn-auth-hub")),
                hasScratchpadBtn: Boolean(document.getElementById("dash-btn-scratchpad")),
            }));
            ok(
                dashInfo.visible &&
                    dashInfo.editorHidden &&
                    dashInfo.totalText === "7 notes" &&
                    dashInfo.pinnedCount === 2 &&
                    dashInfo.expiringCount === 1 &&
                    dashInfo.hasAuthBtn &&
                    dashInfo.hasScratchpadBtn,
                `Home Dashboard renders on startup with Pinned(2), Expiring Soon(1), 2FA & Scratchpad actions (${JSON.stringify(dashInfo)})`
            );
        }

        // Toggle Shoulder-Surfing Mode via More Menu -> dashboard titles masked to ••••••!
        await page.click("#btn-more");
        await page.click("#menu-shoulder-surfing");
        {
            const maskedTexts = await page.$$eval("#dash-pinned-section .dash-note-name", (els) =>
                els.map((e) => e.textContent.trim())
            );
            ok(
                maskedTexts.length === 2 && maskedTexts.every((t) => t === "••••••"),
                `Shoulder-Surfing Mode masks Home Dashboard card titles to •••••• (${JSON.stringify(maskedTexts)})`
            );
        }
        await page.click("#shoulder-surfing-pill");

        // Clicking a Pinned card opens the note & hides Home Dashboard; #btn-home-dashboard returns!
        await page.locator('#dash-pinned-section .dash-note-card[data-note-id="wa-github"]').click();
        await waitStatus(page);
        ok(
            (await page.locator("#home-dashboard").isHidden()) &&
                (await page.locator("#editor-wrap").isVisible()) &&
                (await page.textContent("#editor")).includes("alice@example.com"),
            "clicking Pinned card opens note and hides Home Dashboard"
        );

        await page.click("#btn-home-dashboard");
        await page.waitForSelector("#home-dashboard:not([hidden])");
        {
            const recentNames = await page.$$eval("#dash-recent-section .dash-note-name", (els) =>
                els.map((e) => e.textContent.trim())
            );
            ok(
                recentNames.includes("GitHub Account") &&
                    (await page.textContent("#dash-totp-count")).includes("1 live code"),
                `#btn-home-dashboard returns to Home Dashboard showing Recently Opened (${JSON.stringify(recentNames)}) and live 2FA count`
            );
        }

        // --------------------------------------------------------------------
        // 3. #11 Smart Filter Pills + Search Composition
        // --------------------------------------------------------------------
        console.log("3. #11 Smart Filter Pills (All, Pinned, Logins, 2FA, Files, Sensitive) + Search");
        {
            const pillKeys = await page.$$eval("#sidebar-smart-filters .smart-filter-pill", (els) =>
                els.map((e) => e.dataset.smartFilter)
            );
            ok(
                JSON.stringify(pillKeys) === JSON.stringify(["all", "pinned", "logins", "totp", "files", "sensitive"]),
                `sidebar renders all 6 smart filter pills (${pillKeys.join(", ")})`
            );

            await page.click('#sidebar-smart-filters .smart-filter-pill[data-smart-filter="pinned"]');
            const pinnedList = await page.$$eval("#sidebar-list .sidebar-item", (els) =>
                els.map((e) => e.dataset.noteId)
            );
            ok(
                pinnedList.length === 2 && pinnedList.includes("wa-github") && pinnedList.includes("wa-checklist"),
                `Pinned pill shows 2 pinned notes (${pinnedList.join(", ")})`
            );

            await page.click('#sidebar-smart-filters .smart-filter-pill[data-smart-filter="files"]');
            const filesList = await page.$$eval("#sidebar-list .sidebar-item", (els) =>
                els.map((e) => e.dataset.noteId)
            );
            ok(filesList.length === 1 && filesList[0] === "wa-file", `Files pill shows only Receipt.pdf (${filesList.join(", ")})`);

            await page.click('#sidebar-smart-filters .smart-filter-pill[data-smart-filter="sensitive"]');
            const sensList = await page.$$eval("#sidebar-list .sidebar-item", (els) =>
                els.map((e) => e.dataset.noteId)
            );
            ok(
                sensList.length === 2 && sensList.includes("wa-sens-open") && sensList.includes("wa-sens-locked"),
                `Sensitive pill shows both sensitive notes (${sensList.join(", ")})`
            );

            await page.click('#sidebar-smart-filters .smart-filter-pill[data-smart-filter="logins"]');
            await page.waitForFunction(
                () => document.querySelectorAll('#sidebar-list .sidebar-item[data-note-id="wa-github"]').length === 1,
                null,
                { timeout: 10000 }
            );
            const loginsList = await page.$$eval("#sidebar-list .sidebar-item", (els) =>
                els.map((e) => e.dataset.noteId)
            );
            ok(
                loginsList.length === 1 && loginsList[0] === "wa-github",
                `Logins pill shows GitHub Account and strictly excludes locked sensitive notes (${loginsList.join(", ")})`
            );

            await page.click('#sidebar-smart-filters .smart-filter-pill[data-smart-filter="totp"]');
            const totpList = await page.$$eval("#sidebar-list .sidebar-item", (els) =>
                els.map((e) => e.dataset.noteId)
            );
            ok(
                totpList.length === 1 && totpList[0] === "wa-github",
                `2FA pill shows GitHub Account (${totpList.join(", ")})`
            );

            // Composition with sidebar search
            await page.click('#sidebar-smart-filters .smart-filter-pill[data-smart-filter="pinned"]');
            await page.fill("#sidebar-search", "Travel");
            const composed = await page.$$eval("#sidebar-list .sidebar-item", (els) =>
                els.map((e) => e.dataset.noteId)
            );
            ok(
                composed.length === 1 && composed[0] === "wa-checklist",
                `Smart Filter (Pinned) composes cleanly with sidebar search ("Travel" -> ${composed.join(", ")})`
            );
            await page.fill("#sidebar-search", "");
            await page.click('#sidebar-smart-filters .smart-filter-pill[data-smart-filter="all"]');
        }

        // --------------------------------------------------------------------
        // 4. #10 Live 2FA Authenticator Hub (Normal + Unlocked Sensitive, Locked Excluded)
        // --------------------------------------------------------------------
        console.log("4. #10 Live 2FA Authenticator Hub (normal + unlocked sensitive, locked sensitive excluded)");
        // Unlock "Sensitive Bank" so it is the active unlocked Sensitive Note
        await page.selectOption("#file-select", "Sensitive Bank");
        {
            const pwM = modal(page, "is a sensitive note");
            await pwM.waitFor();
            await pwM.locator("input[type=password]").fill(SENS_PW);
            await clickModal(page, "is a sensitive note", "Unlock");
            await waitStatus(page);
        }

        // Open 2FA Hub from More Menu
        await page.click("#btn-more");
        await page.click("#menu-auth-hub");
        await page.waitForSelector("#auth-hub-modal");
        await page.waitForFunction(
            () => {
                const codes = Array.from(document.querySelectorAll("#auth-hub-list .auth-hub-code"));
                return codes.length === 2 && codes.every((el) => /^\d{3}\s\d{3}$/.test(el.textContent.trim()));
            },
            null,
            { timeout: 10000 }
        );
        {
            const hubCards = await page.$$eval("#auth-hub-list .auth-hub-card", (cards) =>
                cards.map((c) => ({
                    noteId: c.dataset.noteId,
                    issuer: c.querySelector(".auth-hub-issuer")?.textContent?.trim(),
                    code: c.querySelector(".auth-hub-code")?.textContent?.trim(),
                    rawCode: c.querySelector(".auth-hub-code")?.dataset?.code,
                    remaining: c.querySelector(".auth-hub-remaining")?.textContent?.trim(),
                }))
            );
            const hasGithub = hubCards.some((c) => c.noteId === "wa-github" && c.issuer === "GitHub");
            const hasUnlockedSens = hubCards.some((c) => c.noteId === "wa-sens-open" && c.issuer === "VaultBank");
            const hasLockedSens = hubCards.some((c) => c.noteId === "wa-sens-locked" || c.issuer === "HiddenBank");
            ok(
                hasGithub && hasUnlockedSens && !hasLockedSens,
                `2FA Hub displays live 6-digit codes for normal (GitHub) + unlocked sensitive (VaultBank) and STRICTLY excludes locked sensitive (${JSON.stringify(hubCards)})`
            );

            // Search inside 2FA Hub
            await page.fill("#auth-hub-search", "VaultBank");
            const filteredCount = await page.locator("#auth-hub-list .auth-hub-card").count();
            ok(filteredCount === 1, `2FA Hub search filters live list to 1 matching entry (got ${filteredCount})`);

            // Click Copy button -> writes raw 6-digit code to clipboard
            await page.locator("#auth-hub-list .btn-auth-hub-copy").first().click();
            const lastCopied = await page.evaluate(() => window.__copiedValues[window.__copiedValues.length - 1] || "");
            ok(/^\d{6}$/.test(lastCopied), `2FA Hub Copy button copies 6-digit code (${lastCopied})`);
        }
        await clickModal(page, "2FA Authenticator Hub", "Close");

        // --------------------------------------------------------------------
        // 5. #24 Reusable Checklists (X/Y progress + Reset All persistence)
        // --------------------------------------------------------------------
        console.log("5. #24 Reusable Checklists (X/Y done progress + Reset All persistence across reload)");
        await page.selectOption("#file-select", "Travel Checklist");
        await waitStatus(page);
        await page.waitForSelector("#checklist-progress-bar:not([hidden])");
        ok(
            (await page.textContent("#checklist-progress-text")).trim() === "✓ 2 / 3 done",
            `checklist progress bar displays "✓ 2 / 3 done" (got "${(await page.textContent("#checklist-progress-text")).trim()}")`
        );

        // Click Reset All in Read-Only mode -> saves directly to Drive!
        await page.click("#btn-checklist-reset-all");
        await waitStatus(page);
        ok(
            (await page.textContent("#checklist-progress-text")).trim() === "✓ 0 / 3 done" &&
                (await page.locator("#btn-checklist-reset-all").isDisabled()),
            "Reset All resets checklist to ✓ 0 / 3 done and disables button when 0 checked"
        );
        {
            const persistedHtml = C.decryptData(fileByName("Travel Checklist").content, FP);
            ok(
                persistedHtml.includes("Passport") &&
                    persistedHtml.includes("Headphones") &&
                    persistedHtml.includes("7741") &&
                    !persistedHtml.includes("checked"),
                "Reset All persisted unchecked checkboxes to Drive while preserving all text & masked secrets"
            );
        }

        // Verify persistence across full page reload
        await page.reload();
        await login(page);
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await waitStatus(page);
        await page.selectOption("#file-select", "Travel Checklist");
        await waitStatus(page);
        ok(
            (await page.textContent("#checklist-progress-text")).trim() === "✓ 0 / 3 done",
            "Reset All persists across full browser reload"
        );

        // Enter Edit mode and check one item -> progress updates live to 1 / 3 done
        await page.click("#btn-edit-toggle");
        await page.locator("#editor input.checklist-box").first().check();
        ok(
            (await page.textContent("#checklist-progress-text")).trim() === "✓ 1 / 3 done",
            "checking a checkbox in Edit mode updates progress live to ✓ 1 / 3 done"
        );
        await page.click("#tb-save");
        await waitStatus(page);
        await page.click("#btn-edit-toggle");

        // --------------------------------------------------------------------
        // 6. #23 Vault Storage Analyzer & One-Tap Media Compressor
        // --------------------------------------------------------------------
        console.log("6. #23 Vault Storage Analyzer & One-Tap Media Compressor");
        const beforeDriveSize = Buffer.byteLength(fileByName("Insurance Scan").content, "utf8");
        await page.click("#btn-settings");
        await page.waitForSelector("#btn-settings-storage-analyzer");
        await waitStatus(page);
        await page.click("#btn-settings-storage-analyzer");
        await page.waitForSelector("#storage-analyzer-modal");
        await waitStatus(page);

        {
            const hasCompressible = await page.locator('#storage-compressible-list .storage-compress-row[data-note-id="wa-photo"]').count();
            const largestCount = await page.locator("#storage-largest-list .storage-row").count();
            ok(
                hasCompressible === 1 && largestCount === 7,
                `Storage Analyzer lists all 7 notes and flags "Insurance Scan" as compressible (>= 300 KB embedded image)`
            );
        }

        await page.locator('#storage-compressible-list .storage-compress-row[data-note-id="wa-photo"] .btn-compress-note').click();
        await page.waitForSelector("#storage-compress-result:not([hidden])", { timeout: 20000 });
        await waitStatus(page);

        const afterDriveSize = Buffer.byteLength(fileByName("Insurance Scan").content, "utf8");
        const resultMsg = (await page.textContent("#storage-compress-result")).trim();
        ok(
            afterDriveSize < beforeDriveSize && /saved/i.test(resultMsg),
            `One-Tap Media Compressor shrunk "Insurance Scan" on Drive (${beforeDriveSize} B -> ${afterDriveSize} B; "${resultMsg}")`
        );
        await clickModal(page, "Vault Storage & Media Compressor", "Close");

        // Return to Main & confirm compressed image still renders cleanly inside Insurance Scan!
        await page.click("#set-cancel");
        await onMain(page);
        await waitStatus(page);
        await page.selectOption("#file-select", "Insurance Scan");
        await waitStatus(page);
        const imgOk = await page.evaluate(async () => {
            const img = document.querySelector("#editor .media-embed img");
            if (!img) return false;
            if (!img.complete) {
                await new Promise((res) => {
                    img.onload = res;
                    img.onerror = res;
                });
            }
            return img.naturalWidth > 0 && img.naturalHeight > 0 && /^data:image\/(?:webp|jpeg);base64,/i.test(img.getAttribute("src") || "");
        });
        ok(imgOk, "compressed image in Insurance Scan renders cleanly with non-zero dimensions and WebP/JPEG data URL");

        // --------------------------------------------------------------------
        // 7. #22 Multi-Note Emergency Family Binder (.html) + Offline Decrypt
        // --------------------------------------------------------------------
        console.log("7. #22 Multi-Note Emergency Family Binder (.html) + Offline Chromium Verification");
        await page.click("#btn-more");
        await page.click("#menu-emergency-binder");
        await page.waitForSelector("#emergency-binder-modal");
        await waitStatus(page);

        // Verify locked Sensitive Notes are strictly absent from checkbox list!
        {
            const cbIds = await page.$$eval("#binder-note-list .binder-note-cb", (cbs) =>
                cbs.map((c) => c.dataset.noteId)
            );
            ok(
                !cbIds.includes("wa-sens-open") &&
                    !cbIds.includes("wa-sens-locked") &&
                    !cbIds.includes("wa-file") &&
                    cbIds.includes("wa-family") &&
                    cbIds.includes("wa-github"),
                `Emergency Binder excludes sensitive notes & binary uploads, listing only normal rich-text notes (${cbIds.join(", ")})`
            );
        }

        // Test Tag filter ("Family") + Clear + Select All visible + individual checkbox toggle
        await page.click("#btn-binder-clear-all");
        await page.click('#binder-tag-filters button[data-binder-tag="Family"]');
        await page.click("#btn-binder-select-all");
        await page.click('#binder-tag-filters button[data-binder-tag=""]');
        await page.locator('#binder-note-list .binder-note-cb[data-note-id="wa-checklist"]').check();

        await page.fill("#binder-title-input", "Rao Family Binder");
        await page.fill("#binder-pass-input", BINDER_PW);
        await page.fill("#binder-pass-confirm", BINDER_PW);

        const [binderDl] = await Promise.all([
            page.waitForEvent("download"),
            clickModal(page, "Emergency Family Binder", "Download Binder (.html)"),
        ]);
        await waitStatus(page);

        const binderFilename = binderDl.suggestedFilename();
        const binderPath = path.join(tmpDir, binderFilename);
        fs.copyFileSync(await binderDl.path(), binderPath);
        const binderHtml = fs.readFileSync(binderPath, "utf8");
        ok(
            binderFilename === "Rao-Family-Binder-emergency-binder.html" &&
                binderHtml.includes(DD.DEAD_DROP_CSP) &&
                !binderHtml.includes("Dr. Maya Rao") &&
                !binderHtml.includes("Passport") &&
                !binderHtml.includes(BINDER_PW) &&
                !binderHtml.includes(MASTER_PW),
            `downloaded ${binderFilename} with strict CSP and zero plaintext/passphrase leakage`
        );

        // Open standalone Emergency Binder HTML in a fresh OFFLINE Chromium context with ALL network blocked!
        const offCtx = await browser.newContext();
        await offCtx.setOffline(true);
        const offPage = await offCtx.newPage();
        const offNetReqs = [];
        const offCspErrors = [];
        const offPageErrors = [];
        await offCtx.route("**/*", (route) => {
            const u = route.request().url();
            if (u.startsWith("file://") || u.startsWith("data:") || u.startsWith("blob:")) {
                return route.continue();
            }
            offNetReqs.push(u);
            return route.abort("blockedbyclient");
        });
        offPage.on("pageerror", (err) => offPageErrors.push(err.message));
        offPage.on("console", (msg) => {
            if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
                offCspErrors.push(msg.text());
            }
        });

        await offPage.goto(pathToFileURL(binderPath).href, { waitUntil: "domcontentloaded" });
        await offPage.waitForSelector("#passphrase-input");

        // Wrong passphrase must fail cleanly
        await offPage.fill("#passphrase-input", "Wrong-Emergency-Pass!");
        await offPage.click("#decrypt-btn");
        await offPage.waitForSelector("#status-msg:not(.hidden)");
        ok(
            (await offPage.textContent("#status-msg")).includes("Decryption failed") &&
                (await offPage.locator("#viewer-view").evaluate((el) => el.classList.contains("hidden"))),
            "offline Emergency Binder rejects wrong passphrase cleanly"
        );

        // Correct passphrase unlocks sidebar + reader!
        await offPage.fill("#passphrase-input", BINDER_PW);
        await offPage.click("#decrypt-btn");
        await offPage.waitForSelector("#viewer-view:not(.hidden)");

        const navNames = await offPage.$$eval("#binder-note-list .binder-nav-item", (bs) =>
            bs.map((b) => b.textContent.trim())
        );
        ok(
            navNames.length === 2 &&
                navNames.some((t) => t.includes("Family Medical")) &&
                navNames.some((t) => t.includes("Travel Checklist")),
            `offline Emergency Binder unlocks 2 selected notes in sidebar (${JSON.stringify(navNames)})`
        );

        // Verify Family Medical content + embedded image preserved
        const famContentOk = await offPage.evaluate(() => {
            const text = document.getElementById("binder-note-content")?.textContent || "";
            const img = document.querySelector("#binder-note-content img");
            return text.includes("Dr. Maya Rao") && Boolean(img && (img.getAttribute("src") || "").startsWith("data:image/png;base64,"));
        });
        ok(famContentOk, "offline Emergency Binder renders decrypted note text AND embedded image safely");

        // Filter sidebar search to "Travel" -> switches to Travel Checklist
        await offPage.fill("#binder-search", "Travel");
        const filteredNav = await offPage.locator("#binder-note-list .binder-nav-item").count();
        const travelBody = await offPage.textContent("#binder-note-content");
        ok(
            filteredNav === 1 && travelBody.includes("Passport") && travelBody.includes("Headphones"),
            "offline Emergency Binder instant filter narrows sidebar and renders Travel Checklist"
        );

        // Lock / Clear wipes decrypted content and returns to unlock form
        await offPage.click("#lock-btn");
        ok(
            (await offPage.locator("#unlock-view").isVisible()) &&
                (await offPage.locator("#binder-note-content").textContent()) === "",
            "offline Emergency Binder Lock / Clear wipes decrypted DOM cleanly"
        );
        ok(
            offNetReqs.length === 0 && offCspErrors.length === 0 && offPageErrors.length === 0,
            `offline Emergency Binder made 0 network requests, 0 CSP errors, 0 page errors`
        );
        await offCtx.close();

        // --------------------------------------------------------------------
        // 8. Mobile 390x844 layout & overflow check
        // --------------------------------------------------------------------
        console.log("8. Mobile 390x844 Home Dashboard, Header 6-button fit, 2FA Hub & Checklist");
        const mob = await newPage(browser, {
            viewport: { width: 390, height: 844 },
            isMobile: true,
            hasTouch: true,
        });
        mob.on("pageerror", (e) => pageErrors.push("mobile: " + e.message));
        mob.on("console", (msg) => {
            if (/Content Security Policy/i.test(msg.text())) cspViolations.push("mobile: " + msg.text());
        });
        await login(mob);
        await unlockInput(mob, MASTER_PW);
        await onMain(mob);
        await waitStatus(mob);

        const mobDashAudit = await mob.evaluate(() => {
            const vw = window.innerWidth;
            const sw = document.documentElement.scrollWidth;
            const btns = Array.from(document.querySelectorAll(".header-actions button")).map((b) => {
                const r = b.getBoundingClientRect();
                return { id: b.id, w: r.width, h: r.height, left: r.left, right: r.right };
            });
            const allFit = btns.every((b) => b.w >= 24 && b.h >= 24 && b.left >= -0.5 && b.right <= vw + 1);
            return {
                vw,
                sw,
                dashVisible: !document.getElementById("home-dashboard").hidden,
                btnCount: btns.length,
                allFit,
            };
        });
        ok(
            mobDashAudit.dashVisible &&
                mobDashAudit.sw <= mobDashAudit.vw &&
                mobDashAudit.btnCount === 6 &&
                mobDashAudit.allFit,
            `Mobile 390x844 Home Dashboard + all 6 header buttons fit with zero horizontal overflow (${JSON.stringify(mobDashAudit)})`
        );

        await mob.click("#dash-btn-auth-hub");
        await mob.waitForSelector("#auth-hub-modal");
        const mobHubOverflow = await mob.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
        ok(!mobHubOverflow, "Mobile 390x844 2FA Authenticator Hub modal has zero horizontal overflow");
        await clickModal(mob, "2FA Authenticator Hub", "Close");

        await mob.context().close();

        ok(
            cspViolations.length === 0,
            "zero CSP violations across Desktop & Mobile" + (cspViolations.length ? ": " + cspViolations.join(" | ") : "")
        );
        ok(
            pageErrors.length === 0,
            "zero pageerrors across Desktop & Mobile" + (pageErrors.length ? ": " + pageErrors.join(" | ") : "")
        );
    } finally {
        await browser.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
    finish();
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
