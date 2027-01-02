// Real-Chromium Playwright E2E suite for Phase 6 Wave D — Track D1 (Web Passkeys Manager):
//   1. Fresh vault: Config/passkeys.json is NOT created; Settings -> Passkeys modal shows clean
//      empty state explaining Android 14+ passkey sync without creating Config/passkeys.json.
//   2. Pre-populated encrypted Config/passkeys.json in fake Drive (2 passkeys with sentinel
//      privateKeyPkcs8): open Settings -> Passkeys modal -> lists both passkeys with RP,
//      username, timestamps, sign count.
//   3. Live search filtering (#passkeys-search) matches RP/username and returns 0 results when
//      searching the privateKeyPkcs8 sentinel.
//   4. Zero-secret security audit: sentinel NEVER appears in document.documentElement.innerHTML,
//      localStorage, sessionStorage, IndexedDB, console logs, or RAM note search (#search-input).
//   5. Delete 1 passkey (with Cancel + Confirm Delete): persists re-encrypted Config/passkeys.json
//      to fake Drive with appProperties.FileType === "passkeys", decryptable with file_password,
//      containing only the remaining passkey with its privateKeyPkcs8 intact.
//   6. Offline mode guard: when unlocked offline, Passkeys modal shows clear offline read-only
//      banner and disables search/refresh/delete without crashing.
//   7. Mobile viewport (390x844): Passkeys modal renders cleanly with zero horizontal overflow.
//   8. Zero CSP violations, zero pageerrors.
//
// Usage: node phase6-waveD.test.cjs <baseUrl>   (normally via ../run-all.mjs)

const {
    chromium,
    fs,
    drive,
    folderByName,
    ok,
    finish,
    newPage,
    clickModal,
    login,
    unlockInput,
    onMain,
    openSearch,
} = require("./lib/harness.cjs");
const path = require("path");
const crypto = require("crypto");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "WaveD-Master-2027!";
const SECRET_SENTINEL = "SECRET_PKCS8_DO_NOT_LEAK_WAVE_D";
const SECRET_SENTINEL_1 = "SECRET_PKCS8_DO_NOT_LEAK_WAVE_D_GITHUB";
const SPKI_SENTINEL_1 = "SPKI_PUBLIC_KEY_WAVE_D_GITHUB";
const SPKI_SENTINEL_2 = "SPKI_PUBLIC_KEY_WAVE_D_BANK";

const fileByName = (name) => [...drive.values()].find((f) => f.name === name);

async function waitStatus(page) {
    await page.waitForFunction(() => {
        const s = document.querySelector(".status-overlay");
        return !s || s.style.display === "none";
    }, null, { timeout: 20000 });
}

async function openSettingsReady(page) {
    await page.click("#btn-settings");
    await page.waitForSelector("#btn-settings-passkeys", { timeout: 15000 });
    await waitStatus(page);
    await page.waitForFunction(() => {
        const btn = document.getElementById("set-save");
        const offlineBar = document.getElementById("set-offline-notice");
        return (btn && !btn.disabled) || (offlineBar && !offlineBar.hidden);
    }, null, { timeout: 15000 });
}

async function dumpAllIdbStrings(page) {
    return page.evaluate(async () => {
        if (!("indexedDB" in window)) return "";
        const dbs = typeof indexedDB.databases === "function" ? await indexedDB.databases() : [];
        const chunks = [];
        for (const info of dbs) {
            if (!info || !info.name) continue;
            await new Promise((resolve) => {
                const req = indexedDB.open(info.name);
                req.onerror = () => resolve();
                req.onsuccess = () => {
                    const db = req.result;
                    const names = Array.from(db.objectStoreNames || []);
                    if (names.length === 0) {
                        db.close();
                        resolve();
                        return;
                    }
                    let remaining = names.length;
                    for (const storeName of names) {
                        try {
                            const tx = db.transaction(storeName, "readonly");
                            const getReq = tx.objectStore(storeName).getAll();
                            getReq.onsuccess = () => {
                                try { chunks.push(JSON.stringify(getReq.result)); } catch (_) {}
                                if (--remaining === 0) { db.close(); resolve(); }
                            };
                            getReq.onerror = () => {
                                if (--remaining === 0) { db.close(); resolve(); }
                            };
                        } catch (_) {
                            if (--remaining === 0) { db.close(); resolve(); }
                        }
                    }
                };
            });
        }
        return chunks.join("\n");
    });
}

function seedDriveFile({ id, name, folderId, cipher, meta }) {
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
    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
        .toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    const P = await import(pathToFileURL(path.join(ROOT, "www/js/lib/passkeys.js")).href);
    await C.cryptoReady;

    const browser = await chromium.launch();
    const pageErrors = [];
    const cspViolations = [];
    const consoleLogs = [];

    function attachWatchers(page) {
        page.on("pageerror", (e) => pageErrors.push(e.message));
        page.on("console", (msg) => {
            const txt = msg.text();
            consoleLogs.push(txt);
            if (/Content Security Policy/i.test(txt)) cspViolations.push(txt);
        });
    }

    try {
        // -------------------------------------------------------------------
        // 1. Fresh vault: zero-byte parity + empty Passkeys modal state
        // -------------------------------------------------------------------
        console.log("1. Fresh vault zero-byte parity & Passkeys modal empty state");
        const page = await newPage(browser, { viewport: { width: 1280, height: 800 } });
        attachWatchers(page);

        await login(page);
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);
        await waitStatus(page);

        ok(
            fileByName("passkeys.json") === undefined,
            "fresh vault does NOT create Config/passkeys.json on setup"
        );

        await openSettingsReady(page);
        await page.click("#btn-settings-passkeys");
        await page.waitForSelector("#passkeys-modal", { timeout: 10000 });
        await page.waitForFunction(
            () => (document.getElementById("passkeys-list")?.textContent || "").includes("Android 14+"),
            null,
            { timeout: 10000 }
        );

        const emptyState = await page.evaluate(() => ({
            count: document.getElementById("passkeys-count")?.textContent?.trim() || "",
            listText: document.getElementById("passkeys-list")?.textContent?.trim() || "",
            offlineVisible: !document.getElementById("passkeys-offline-banner")?.hidden,
        }));
        ok(
            emptyState.count === "0 passkeys" &&
                emptyState.listText.includes("Android 14+") &&
                emptyState.listText.includes("Config/passkeys.json") &&
                !emptyState.offlineVisible &&
                fileByName("passkeys.json") === undefined,
            "Passkeys modal shows Android 14+ empty state and still does NOT create Config/passkeys.json"
        );

        await page.locator(".modal-card .modal-actions button", { hasText: "Close" }).click();
        await page.waitForFunction(() => !document.getElementById("passkeys-modal"), null, { timeout: 5000 });

        // -------------------------------------------------------------------
        // 2. Seed encrypted Config/passkeys.json + verify listing & metadata
        // -------------------------------------------------------------------
        console.log("2. Pre-populated Config/passkeys.json listing & metadata display");
        const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
        const configFolder = folderByName("Config");
        const entriesFolder = folderByName("Entries");

        const seededStore = {
            version: 1,
            passkeys: [
                {
                    credentialId: "cred-github-1",
                    rpId: "github.com",
                    rpName: "GitHub",
                    userId: "dXNlci1naXRodWItMQ",
                    userName: "alice@example.com",
                    userDisplayName: "Alice Dev",
                    privateKeyPkcs8: SECRET_SENTINEL_1,
                    publicKeySpki: SPKI_SENTINEL_1,
                    algorithm: -7,
                    signCount: 7,
                    createdAt: "2027-01-01T10:00:00Z",
                    lastUsedAt: "2027-01-02T11:30:00Z",
                    transports: ["internal", "hybrid"],
                },
                {
                    credentialId: "cred-bank-2",
                    rpId: "very-long-enterprise-login.secure-bank.example.co.uk",
                    rpName: "Secure Bank Enterprise",
                    userId: "dXNlci1iYW5rLTI",
                    userName: "alice.enterprise.longusername@secure-bank.example.co.uk",
                    userDisplayName: "Alice",
                    privateKeyPkcs8: SECRET_SENTINEL,
                    publicKeySpki: SPKI_SENTINEL_2,
                    algorithm: -7,
                    signCount: 2,
                    createdAt: "2027-01-02T08:00:00Z",
                    lastUsedAt: "2027-01-02T12:00:00Z",
                    transports: ["internal"],
                },
            ],
        };

        seedDriveFile({
            id: "wd-passkeys-1",
            name: "passkeys.json",
            folderId: configFolder.id,
            cipher: C.encryptVerified(P.serializePasskeysJson(seededStore), FP),
            meta: {
                DateTimeCreated: "2027-01-01T10:00",
                DateTimeModified: "2027-01-02T12:00",
                CreationMethod: "app",
                FileType: "passkeys",
            },
        });
        seedDriveFile({
            id: "wd-note-1",
            name: "Normal Note",
            folderId: entriesFolder.id,
            cipher: C.encryptVerified("<div>Ordinary note text for search test</div>", FP),
            meta: {
                DateTimeCreated: "2027-01-01T10:00",
                DateTimeModified: "2027-01-01T10:00",
                CreationMethod: "new",
                FileType: "richtext",
            },
        });

        await page.click("#btn-settings-passkeys");
        await page.waitForSelector(".passkey-card", { timeout: 10000 });

        const listInfo = await page.evaluate(() => ({
            count: document.getElementById("passkeys-count")?.textContent?.trim() || "",
            cards: Array.from(document.querySelectorAll(".passkey-card")).map((c) => c.textContent),
            deleteIds: Array.from(document.querySelectorAll("[data-delete-passkey]")).map((b) =>
                b.getAttribute("data-delete-passkey")
            ),
        }));
        ok(
            listInfo.count === "2 passkeys" &&
                listInfo.cards.length === 2 &&
                listInfo.cards[0].includes("GitHub") &&
                listInfo.cards[0].includes("github.com") &&
                listInfo.cards[0].includes("alice@example.com") &&
                listInfo.cards[0].includes("Alice Dev") &&
                listInfo.cards[0].includes("Sign count: 7") &&
                listInfo.cards[1].includes("Secure Bank Enterprise") &&
                listInfo.cards[1].includes("very-long-enterprise-login.secure-bank.example.co.uk") &&
                listInfo.cards[1].includes("Sign count: 2") &&
                listInfo.deleteIds.join(",") === "cred-github-1,cred-bank-2",
            "Passkeys modal renders both passkeys with RP, username, timestamps, sign count, and delete buttons"
        );

        // -------------------------------------------------------------------
        // 3. Live search filtering + zero match on privateKeyPkcs8 sentinel
        // -------------------------------------------------------------------
        console.log("3. Live search filtering & private-key search exclusion");
        await page.fill("#passkeys-search", "github");
        ok(
            (await page.locator(".passkey-card").count()) === 1 &&
                (await page.locator("#passkeys-count").textContent()).trim() === "1 of 2 passkeys",
            "search 'github' filters to 1 of 2 passkeys"
        );

        await page.fill("#passkeys-search", "alice.enterprise");
        ok(
            (await page.locator(".passkey-card").count()) === 1 &&
                (await page.locator(".passkey-card").first().textContent()).includes("Secure Bank Enterprise"),
            "search 'alice.enterprise' filters by username"
        );

        await page.fill("#passkeys-search", SECRET_SENTINEL);
        ok(
            (await page.locator(".passkey-card").count()) === 0 &&
                (await page.locator("#passkeys-count").textContent()).trim() === "0 of 2 passkeys",
            "searching privateKeyPkcs8 sentinel returns 0 results"
        );

        await page.fill("#passkeys-search", "");
        ok((await page.locator(".passkey-card").count()) === 2, "clearing search restores both passkeys");

        // -------------------------------------------------------------------
        // 4. Zero-secret security audit (DOM, storage, IDB, RAM note search)
        // -------------------------------------------------------------------
        console.log("4. Zero-secret security audit (DOM, localStorage, sessionStorage, IDB, RAM note search)");
        const domAndStorageAudit = await page.evaluate((sentinels) => {
            const html = document.documentElement.innerHTML;
            const ls = JSON.stringify(localStorage);
            const ss = JSON.stringify(sessionStorage);
            const leaks = [];
            for (const s of sentinels) {
                if (html.includes(s)) leaks.push(`DOM:${s}`);
                if (ls.includes(s)) leaks.push(`localStorage:${s}`);
                if (ss.includes(s)) leaks.push(`sessionStorage:${s}`);
            }
            return leaks;
        }, [SECRET_SENTINEL, SECRET_SENTINEL_1, SPKI_SENTINEL_1, SPKI_SENTINEL_2]);

        const idbDump = await dumpAllIdbStrings(page);
        const idbLeaks = [SECRET_SENTINEL, SECRET_SENTINEL_1, SPKI_SENTINEL_1, SPKI_SENTINEL_2].filter((s) =>
            idbDump.includes(s)
        );
        const consoleLeaks = [SECRET_SENTINEL, SECRET_SENTINEL_1].filter((s) =>
            consoleLogs.some((line) => line.includes(s))
        );
        ok(
            domAndStorageAudit.length === 0 && idbLeaks.length === 0 && consoleLeaks.length === 0,
            `zero secret leaks across DOM, localStorage, sessionStorage, IndexedDB, and console logs` +
                (domAndStorageAudit.length || idbLeaks.length || consoleLeaks.length
                    ? ` (leaks: ${JSON.stringify({ domAndStorageAudit, idbLeaks, consoleLeaks })})`
                    : "")
        );

        // Close modal, go back to main page, verify RAM full-text note search never surfaces passkeys secrets
        await page.locator(".modal-card .modal-actions button", { hasText: "Close" }).click();
        await page.click("#set-cancel");
        await onMain(page);
        await openSearch(page);
        await page.click("#btn-ram-fulltext");
        await page.fill(".search-modal .search-input", SECRET_SENTINEL);
        await page.waitForFunction(
            () => {
                const st = document.getElementById("search-fulltext-status")?.textContent || "";
                return st.includes("match") || st.includes("0 ");
            },
            null,
            { timeout: 10000 }
        );
        const searchMatches = await page.locator(".search-modal .search-item").count();
        ok(searchMatches === 0, "RAM full-text note search (#btn-ram-fulltext) returns 0 results for privateKeyPkcs8 sentinel");
        await page.keyboard.press("Escape");

        // -------------------------------------------------------------------
        // 5. Delete 1 passkey -> persists re-encrypted Config/passkeys.json
        // -------------------------------------------------------------------
        console.log("5. Delete 1 passkey with confirmation & verify Drive persistence");
        await openSettingsReady(page);
        await page.click("#btn-settings-passkeys");
        await page.waitForSelector('[data-delete-passkey="cred-github-1"]', { timeout: 10000 });

        // First click opens inline confirmation; test Cancel leaves Drive untouched
        await page.click('[data-delete-passkey="cred-github-1"]');
        await page.waitForSelector('[data-confirm-delete-passkey="cred-github-1"]', { timeout: 5000 });
        await page.click(".passkey-cancel-delete-btn");
        ok(
            (await page.locator(".passkey-card").count()) === 2,
            "Cancel on inline delete confirmation keeps both passkeys"
        );

        // Confirmed delete removes cred-github-1 and updates Drive Config/passkeys.json
        await page.click('[data-delete-passkey="cred-github-1"]');
        await page.click('[data-confirm-delete-passkey="cred-github-1"]');
        await page.waitForFunction(
            () => document.querySelectorAll(".passkey-card").length === 1,
            null,
            { timeout: 10000 }
        );

        const afterDeleteFile = fileByName("passkeys.json");
        const afterDeleteDec = afterDeleteFile ? P.parsePasskeysJson(C.decryptData(afterDeleteFile.content, FP)) : null;
        ok(
            Boolean(afterDeleteFile) &&
                afterDeleteFile.appProperties?.FileType === "passkeys" &&
                !afterDeleteFile.content.includes(SECRET_SENTINEL) &&
                !afterDeleteFile.content.includes("secure-bank") &&
                afterDeleteDec !== null &&
                afterDeleteDec.passkeys.length === 1 &&
                afterDeleteDec.passkeys[0].credentialId === "cred-bank-2" &&
                afterDeleteDec.passkeys[0].privateKeyPkcs8 === SECRET_SENTINEL &&
                afterDeleteDec.passkeys[0].publicKeySpki === SPKI_SENTINEL_2 &&
                (await page.locator("#passkeys-count").textContent()).trim() === "1 passkey",
            "confirmed delete persists re-encrypted Config/passkeys.json (FileType='passkeys') preserving surviving passkey privateKeyPkcs8 intact"
        );

        await page.locator(".modal-card .modal-actions button", { hasText: "Close" }).click();

        // -------------------------------------------------------------------
        // 6. Offline mode guard
        // -------------------------------------------------------------------
        console.log("6. Offline mode read-only guard");
        // Trust device & sync offline cache so we can unlock in genuine offline mode
        await page.click("#btn-trust-sync");
        await waitStatus(page);
        await page.waitForFunction(
            () => (document.getElementById("set-trust-status")?.textContent || "").includes("Trusted"),
            null,
            { timeout: 15000 }
        );

        drive.offline = true;
        drive.gisOffline = true;
        await page.reload();
        await page.waitForSelector("#mp-offline-badge", { timeout: 15000 });
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await waitStatus(page);

        await openSettingsReady(page);
        await page.click("#btn-settings-passkeys");
        await page.waitForSelector("#passkeys-modal", { timeout: 10000 });

        const offlineInfo = await page.evaluate(() => ({
            bannerVisible: !document.getElementById("passkeys-offline-banner")?.hidden,
            bannerText: document.getElementById("passkeys-offline-banner")?.textContent?.trim() || "",
            searchDisabled: Boolean(document.getElementById("passkeys-search")?.disabled),
            refreshDisabled: Boolean(document.getElementById("btn-passkeys-refresh")?.disabled),
            countText: document.getElementById("passkeys-count")?.textContent?.trim() || "",
            enabledDeleteBtns: Array.from(document.querySelectorAll("[data-delete-passkey]")).filter((b) => !b.disabled).length,
        }));
        ok(
            offlineInfo.bannerVisible &&
                offlineInfo.bannerText.includes("Connect to Google Drive to view or delete synced passkeys") &&
                offlineInfo.searchDisabled &&
                offlineInfo.refreshDisabled &&
                offlineInfo.countText === "Offline" &&
                offlineInfo.enabledDeleteBtns === 0,
            `offline mode shows clear read-only banner and disables search/refresh/delete (${JSON.stringify(offlineInfo)})`
        );

        await page.locator(".modal-card .modal-actions button", { hasText: "Close" }).click();
        await page.context().close();

        drive.offline = false;
        drive.gisOffline = false;

        // -------------------------------------------------------------------
        // 7. Mobile viewport (390x844): zero horizontal overflow
        // -------------------------------------------------------------------
        console.log("7. Mobile viewport (390x844) layout & zero horizontal overflow");
        const mobPage = await newPage(browser, { viewport: { width: 390, height: 844 } });
        attachWatchers(mobPage);
        await login(mobPage);
        await unlockInput(mobPage, MASTER_PW);
        await onMain(mobPage);
        await waitStatus(mobPage);

        await openSettingsReady(mobPage);
        await mobPage.click("#btn-settings-passkeys");
        await mobPage.waitForSelector(".passkey-card", { timeout: 10000 });

        const mobMetrics = await mobPage.evaluate(() => {
            const doc = document.documentElement;
            const card = document.querySelector(".modal-card");
            const modalBody = document.getElementById("passkeys-modal");
            return {
                docOverflow: doc.scrollWidth - doc.clientWidth,
                cardOverflow: card ? card.scrollWidth - card.clientWidth : -1,
                bodyOverflow: modalBody ? modalBody.scrollWidth - modalBody.clientWidth : -1,
                hasLongRp: (modalBody?.textContent || "").includes("very-long-enterprise-login.secure-bank.example.co.uk"),
                leakedSecret: doc.innerHTML.includes("SECRET_PKCS8_DO_NOT_LEAK_WAVE_D"),
            };
        });
        ok(
            mobMetrics.hasLongRp &&
                !mobMetrics.leakedSecret &&
                mobMetrics.docOverflow <= 1 &&
                mobMetrics.cardOverflow <= 1 &&
                mobMetrics.bodyOverflow <= 1,
            `mobile 390x844 Passkeys modal renders long RP/username cleanly with zero horizontal overflow (${JSON.stringify(mobMetrics)})`
        );
        await mobPage.context().close();

        // -------------------------------------------------------------------
        // 8. Global Integrity Audit
        // -------------------------------------------------------------------
        console.log("8. Global Integrity Audit");
        ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors.join(" | ") : ""));
        ok(cspViolations.length === 0, "zero CSP violations" + (cspViolations.length ? ": " + cspViolations.join(" | ") : ""));
    } finally {
        await browser.close();
    }

    finish();
})();
