// Phase 3 Wave 3 end-to-end Playwright suite:
// 1. #20 Multi-Account / Multi-Vault Switcher (isolated IDB v3 slots, #mp-account-switcher,
//    #vault-switcher-modal, zero cross-contamination, syncing one account leaves other intact, forget)
// 2. #7 WebAuthn PRF Hardware Passkey / Fingerprint (silent-empty PRF_UNSUPPORTED alert,
//    "unlock" mode quick-unlock via #btn-webauthn-unlock, "2fa" mode #webauthn-2fa-modal)
// 3. Bonus B Encrypted Offline Edit Outbox (opt-in offline_edit_outbox, edit + create offline,
//    "Pending sync (2)", zero plaintext in raw IDB offline_outbox, remote divergence conflict diff
//    in #outbox-conflict-modal, "Save Mine as Copy")
// 4. #6 Browser-Native Full Encrypted Backup & Restore + Local CSV Import (Bitwarden & Chrome CSV,
//    both "One encrypted note per login" & "Single combined note", Quick-Copy verification)
// Usage: node phase3-wave3.test.cjs <baseUrl>   (normally via ../run-all.mjs)

const {
    chromium, fs, drive, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain,
} = require("./lib/harness.cjs");
const path = require("path");
const crypto = require("crypto");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const ALICE_EMAIL = "alice@example.com";
const ALICE_NAME = "Alice Example";
const ALICE_PW = "AlicePass1!";
const BOB_EMAIL = "bob@example.com";
const BOB_NAME = "Bob Example";
const BOB_PW = "BobPass2@";

function saveDriveSnapshot() {
    return {
        userEmail: drive.userEmail,
        displayName: drive.displayName,
        entries: JSON.parse(JSON.stringify([...drive.entries()])),
    };
}

function loadDriveSnapshot(snap) {
    drive.clear();
    for (const [id, rec] of snap.entries) {
        drive.set(id, JSON.parse(JSON.stringify(rec)));
    }
    drive.userEmail = snap.userEmail;
    drive.displayName = snap.displayName;
}

function clearDriveFor(email, displayName) {
    drive.clear();
    drive.userEmail = email;
    drive.displayName = displayName;
}

function fileByName(name) {
    return [...drive.values()].find((f) => f.name === name);
}

async function waitStatus(page) {
    await page.waitForFunction(() => {
        const el = document.querySelector(".status-overlay");
        return !el || el.hidden || getComputedStyle(el).display === "none";
    }, { timeout: 25000 });
}

async function dumpRawIdb(page) {
    return page.evaluate(async () => {
        const db = await new Promise((resolve, reject) => {
            const req = indexedDB.open("enotesmgr-vault");
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
        try {
            const readStore = (name) => new Promise((resolve, reject) => {
                if (!db.objectStoreNames.contains(name)) return resolve([]);
                const tx = db.transaction(name, "readonly");
                const out = [];
                const curReq = tx.objectStore(name).openCursor();
                curReq.onsuccess = () => {
                    const cur = curReq.result;
                    if (cur) {
                        out.push({ key: cur.key, value: cur.value });
                        cur.continue();
                    } else {
                        resolve(out);
                    }
                };
                curReq.onerror = () => reject(curReq.error);
            });
            return {
                version: db.version,
                storeNames: Array.from(db.objectStoreNames),
                device_meta: await readStore("device_meta"),
                vault_manifest: await readStore("vault_manifest"),
                vault_entries: await readStore("vault_entries"),
                vault_prefs: await readStore("vault_prefs"),
                webauthn_keys: await readStore("webauthn_keys"),
                offline_outbox: await readStore("offline_outbox"),
            };
        } finally {
            db.close();
        }
    });
}

async function setupTrustedAccount(page, { email, displayName, password }) {
    clearDriveFor(email, displayName);
    await login(page);
    await page.waitForSelector("#su-pwd");
    await page.fill("#su-pwd", password);
    await page.fill("#su-pwd2", password);
    await page.check("#setup-trust-device");
    const [dl] = await Promise.all([
        page.waitForEvent("download"),
        page.click("#su-finish"),
    ]);
    await dl.path();
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await waitStatus(page);
}

async function createAndSaveNote(page, name, text) {
    await page.click("#tb-new");
    const m = modal(page, "Enter a name");
    await m.waitFor();
    await m.locator("input").fill(name);
    await clickModal(page, "Enter a name", "OK");
    await waitStatus(page);
    await page.locator("#editor").click();
    await page.keyboard.type(text);
    await page.click("#tb-save");
    await waitStatus(page);
}

(async () => {
    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
        .toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;

    const browser = await chromium.launch();
    const pageErrors = [];
    try {
        const page = await newPage(browser, { viewport: { width: 1280, height: 800 } });
        page.on("pageerror", (e) => pageErrors.push(e.message));

        // Inject deterministic WebAuthn PRF mock (runs on every navigation/reload).
        await page.addInitScript(() => {
            if (!window.PublicKeyCredential) {
                window.PublicKeyCredential = function PublicKeyCredential() {};
            }
            const cfg = {
                mode: "prf_1step", // "prf_1step" | "silent_empty" | "wrong_prf" | "cancel"
                prfByte: 0x5a,
                credIdBytes: [11, 22, 33, 44, 55, 66, 77, 88, 99, 101, 102, 103, 104, 105, 106, 107],
                createCalls: [],
                getCalls: [],
            };
            window.__webauthnMock = cfg;

            const makePrfBytes = (byteVal) => {
                const arr = new Uint8Array(32);
                for (let i = 0; i < 32; i++) arr[i] = (byteVal + i * 7) & 0xff;
                return arr;
            };

            const mockCredentials = {
                async create(options) {
                    cfg.createCalls.push({ rpId: options?.publicKey?.rp?.id, user: options?.publicKey?.user?.name });
                    if (cfg.mode === "cancel") {
                        const err = new DOMException("User cancelled", "NotAllowedError");
                        throw err;
                    }
                    const rawId = new Uint8Array(cfg.credIdBytes).buffer;
                    if (cfg.mode === "silent_empty") {
                        return {
                            id: "mock-cred-empty",
                            type: "public-key",
                            rawId,
                            getClientExtensionResults: () => ({}),
                        };
                    }
                    const prfOut = makePrfBytes(cfg.prfByte);
                    return {
                        id: "mock-cred-prf",
                        type: "public-key",
                        rawId,
                        getClientExtensionResults: () => ({
                            prf: { enabled: true, results: { first: prfOut.buffer } },
                        }),
                    };
                },
                async get(options) {
                    cfg.getCalls.push({ rpId: options?.publicKey?.rpId });
                    if (cfg.mode === "cancel") {
                        throw new DOMException("User cancelled", "NotAllowedError");
                    }
                    const rawId = new Uint8Array(cfg.credIdBytes).buffer;
                    if (cfg.mode === "silent_empty") {
                        return {
                            id: "mock-cred-empty",
                            type: "public-key",
                            rawId,
                            getClientExtensionResults: () => ({}),
                        };
                    }
                    const byteVal = cfg.mode === "wrong_prf" ? (cfg.prfByte ^ 0xff) : cfg.prfByte;
                    const prfOut = makePrfBytes(byteVal);
                    return {
                        id: "mock-cred-prf",
                        type: "public-key",
                        rawId,
                        getClientExtensionResults: () => ({
                            prf: { results: { first: prfOut.buffer } },
                        }),
                    };
                },
            };

            Object.defineProperty(navigator, "credentials", {
                configurable: true,
                get: () => mockCredentials,
            });
        });

        // Reload once so initScript is active on initial document.
        await page.reload();
        await page.waitForSelector("#login-btn");

        // =====================================================================
        // 1. #20 Multi-Account / Multi-Vault Switcher
        // =====================================================================
        console.log("1. #20 Multi-Account / Multi-Vault Switcher");

        await setupTrustedAccount(page, { email: ALICE_EMAIL, displayName: ALICE_NAME, password: ALICE_PW });
        await createAndSaveNote(page, "Alice Secret Note", "ALICE_ONLY_SECRET_11111");
        const aliceDriveSnap = saveDriveSnapshot();
        const aliceFp = JSON.parse(C.decryptData(fileByName("config.json").content, ALICE_PW)).file_password;

        // Open Menu -> Switch Vault -> verify Alice listed -> Add Another Account
        await page.click("#btn-more");
        await page.waitForSelector("#menu-switch-vault");
        await page.click("#menu-switch-vault");
        await page.waitForSelector("#vault-switcher-modal");
        const switcherInitialText = await page.locator("#vault-switcher-modal").textContent();
        ok(
            switcherInitialText.includes(ALICE_EMAIL) && switcherInitialText.includes("Active"),
            "Switch Vault modal displays active trusted Alice vault"
        );
        await clickModal(page, "Switch Vault", "Add Another Account");
        await page.waitForSelector("#login-btn");
        const addAcctNotice = (await page.locator("#login-notice").textContent()) || "";
        ok(
            addAcctNotice.includes("Click Login with Google to sign in with or add another Google account."),
            'Switch Vault "Add Another Account" displays helpful Login notice'
        );

        // Setup Bob as second trusted account on the same device & verify GIS prompt=select_account with no hint
        await page.evaluate(() => { window.__gisCalls = []; });
        await setupTrustedAccount(page, { email: BOB_EMAIL, displayName: BOB_NAME, password: BOB_PW });
        const addGisCalls = await page.evaluate(() => window.__gisCalls || []);
        ok(
            addGisCalls.length >= 1 &&
                addGisCalls[addGisCalls.length - 1].prompt === "select_account" &&
                !addGisCalls[addGisCalls.length - 1].hint,
            `Add Another Account calls GIS with prompt="select_account" and no hint (${JSON.stringify(addGisCalls)})`
        );
        await createAndSaveNote(page, "Bob Secret Note", "BOB_ONLY_SECRET_22222");
        const bobFp = JSON.parse(C.decryptData(fileByName("config.json").content, BOB_PW)).file_password;
        let bobDriveSnap = saveDriveSnapshot();

        // Inspect IDB v5: two distinct accounts isolated cleanly
        const idbBoth = await dumpRawIdb(page);
        ok(
            idbBoth.version === 5 &&
                idbBoth.device_meta.length === 2 &&
                idbBoth.vault_manifest.length === 2,
            `IDB v${idbBoth.version} stores 2 isolated trusted vaults cleanly (metas=${idbBoth.device_meta.length})`
        );

        // Go 100% offline & reload: verify #mp-account-switcher shows both Alice and Bob
        drive.offline = true;
        drive.gisOffline = true;
        await page.reload();
        await page.waitForSelector("#mp-account-switcher");

        const pillEmails = await page.$$eval("#mp-account-switcher .account-pill-email", (els) =>
            els.map((e) => e.textContent.trim())
        );
        ok(
            pillEmails.length === 2 && pillEmails.includes(ALICE_EMAIL) && pillEmails.includes(BOB_EMAIL),
            `Offline unlock #mp-account-switcher renders both trusted accounts (${pillEmails.join(", ")})`
        );
        ok(
            (await page.locator("#mp-add-account").count()) === 1,
            'Offline unlock includes "Use another Google account" (#mp-add-account)'
        );
        await page.click("#mp-add-account");
        await page.waitForSelector("#login-btn");
        const offlineAddNotice = (await page.locator("#login-notice").textContent()) || "";
        ok(
            offlineAddNotice.includes("Click Login with Google to sign in with or add another Google account."),
            'Offline unlock #mp-add-account routes to Login with helpful notice'
        );
        await page.waitForSelector("#login-back-offline");
        await page.click("#login-back-offline");
        await page.waitForSelector("#mp-account-switcher");

        // Click Alice pill & unlock Alice offline -> verify zero Bob cross-contamination
        await page.locator("#mp-account-switcher .account-pill", { hasText: ALICE_EMAIL }).click();
        await page.waitForFunction((em) => {
            const el = document.getElementById("mp-account-email");
            return el && el.textContent.trim() === em;
        }, ALICE_EMAIL);
        await unlockInput(page, ALICE_PW);
        await onMain(page);
        await waitStatus(page);

        const aliceOptions = await page.$$eval("#file-select option", (os) => os.map((o) => o.textContent.trim()));
        await page.selectOption("#file-select", "Alice Secret Note");
        await waitStatus(page);
        const aliceEditorText = await page.locator("#editor").textContent();
        ok(
            aliceOptions.includes("Alice Secret Note") &&
                !aliceOptions.includes("Bob Secret Note") &&
                aliceEditorText.includes("ALICE_ONLY_SECRET_11111"),
            "Alice unlocks offline with only Alice's notes (zero Bob cross-contamination)"
        );

        // Switch from Alice -> Bob via Menu -> Switch Vault
        await page.click("#btn-more");
        await page.waitForSelector("#menu-switch-vault");
        await page.click("#menu-switch-vault");
        await page.waitForSelector("#vault-switcher-modal");
        await page.locator("#vault-switcher-modal .vault-switcher-row", { hasText: BOB_EMAIL })
            .locator(".vault-switch-btn")
            .click();
        await page.waitForSelector("#mp-input");
        await page.waitForFunction((em) => {
            const el = document.getElementById("mp-account-email");
            return el && el.textContent.trim() === em;
        }, BOB_EMAIL);

        // Unlock Bob offline -> verify zero Alice cross-contamination
        await unlockInput(page, BOB_PW);
        await onMain(page);
        await waitStatus(page);
        const bobOptions = await page.$$eval("#file-select option", (os) => os.map((o) => o.textContent.trim()));
        await page.selectOption("#file-select", "Bob Secret Note");
        await waitStatus(page);
        const bobEditorText = await page.locator("#editor").textContent();
        ok(
            bobOptions.includes("Bob Secret Note") &&
                !bobOptions.includes("Alice Secret Note") &&
                bobEditorText.includes("BOB_ONLY_SECRET_22222"),
            "Bob unlocks offline with only Bob's notes (zero Alice cross-contamination)"
        );

        // Go online as Bob, add a remote cloud note on Bob's Drive, sync Bob, and verify Alice's cache stays intact
        loadDriveSnapshot(bobDriveSnap);
        const bobEntriesFolder = [...drive.values()].find((f) => f.name === "Entries");
        const bobCloudCipher = C.encryptData("<div>BOB_CLOUD_NOTE_99999</div>", bobFp);
        drive.set("bob-cloud-note-id", {
            id: "bob-cloud-note-id",
            name: "Bob Cloud Note",
            mimeType: "text/plain",
            parents: [bobEntriesFolder.id],
            appProperties: { FileType: "richtext" },
            content: bobCloudCipher,
            modifiedTime: new Date(Date.now() + 5000).toISOString(),
            size: String(Buffer.byteLength(bobCloudCipher, "utf8")),
            md5Checksum: crypto.createHash("md5").update(bobCloudCipher, "utf8").digest("hex"),
            revisions: [],
        });
        drive.offline = false;
        drive.gisOffline = false;

        await page.click("#btn-connect-sync");
        await page.waitForFunction(() => document.getElementById("offline-bar").hidden === true, { timeout: 20000 });
        await waitStatus(page);
        const bobSyncedOptions = await page.$$eval("#file-select option", (os) => os.map((o) => o.textContent.trim()));
        ok(
            bobSyncedOptions.includes("Bob Cloud Note") && bobSyncedOptions.includes("Bob Secret Note"),
            "Syncing Bob online pulls Bob's remote cloud note"
        );

        // Verify Settings "Switch Vault / Add Another Google Account" button opens #vault-switcher-modal cleanly
        await page.click("#btn-settings");
        await page.waitForSelector("#btn-switch-vault");
        const setSwitchLabel = (await page.locator("#btn-switch-vault").textContent()).trim();
        ok(
            setSwitchLabel === "Switch Vault / Add Another Google Account",
            `Settings exposes "${setSwitchLabel}" inside Account & Lost-Phone Security`
        );
        await page.click("#btn-switch-vault");
        await page.waitForSelector("#vault-switcher-modal");
        const setSwitcherText = await page.locator("#vault-switcher-modal").textContent();
        ok(
            setSwitcherText.includes(ALICE_EMAIL) && setSwitcherText.includes(BOB_EMAIL),
            "Settings #btn-switch-vault opens #vault-switcher-modal listing both Alice and Bob"
        );

        // From Settings' Switch Vault -> Add Another Account -> Online Unlock shows email + "Use another Google account"
        await clickModal(page, "Switch Vault", "Add Another Account");
        await page.waitForSelector("#login-btn");
        const setAddNotice = (await page.locator("#login-notice").textContent()) || "";
        ok(
            setAddNotice.includes("Click Login with Google to sign in with or add another Google account."),
            'Settings Switch Vault -> "Add Another Account" shows clear Login notice'
        );

        loadDriveSnapshot(aliceDriveSnap);
        await page.evaluate(() => { window.__gisCalls = []; });
        await login(page);
        await page.waitForSelector("#mp-input");
        const onlineGisCalls = await page.evaluate(() => window.__gisCalls || []);
        const onlineEmailText = (await page.locator("#mp-account-email").textContent()).trim();
        const onlineEmailVisible = await page.locator("#mp-account-email").isVisible();
        const useAnotherVisible = await page.locator("#mp-use-another-account").isVisible();
        ok(
            onlineGisCalls.length >= 1 &&
                onlineGisCalls[onlineGisCalls.length - 1].prompt === "select_account" &&
                !onlineGisCalls[onlineGisCalls.length - 1].hint &&
                onlineEmailVisible &&
                onlineEmailText === ALICE_EMAIL &&
                useAnotherVisible,
            `Online Unlock uses prompt="select_account" without hint and shows signed-in email (${onlineEmailText}) + "Use another Google account"`
        );

        await page.click("#mp-use-another-account");
        await page.waitForSelector("#login-btn");
        const chooseAnotherNotice = (await page.locator("#login-notice").textContent()) || "";
        ok(
            chooseAnotherNotice.includes("Choose another Google account to sign in."),
            'Online Unlock "Use another Google account" logs out cleanly with chooser notice'
        );

        // Go offline, unlock Alice offline via #login-back-offline + switcher pill, and verify Alice's cached note was untouched by Bob's sync
        drive.offline = true;
        drive.gisOffline = true;
        await page.waitForSelector("#login-back-offline");
        await page.click("#login-back-offline");
        await page.waitForSelector("#mp-account-switcher");
        await page.locator("#mp-account-switcher .account-pill", { hasText: ALICE_EMAIL }).click();
        await page.waitForFunction((em) => {
            const el = document.getElementById("mp-account-email");
            return el && el.textContent.trim() === em;
        }, ALICE_EMAIL);
        await unlockInput(page, ALICE_PW);
        await onMain(page);
        await waitStatus(page);
        await page.selectOption("#file-select", "Alice Secret Note");
        await waitStatus(page);
        const aliceAfterBobSync = await page.locator("#editor").textContent();
        ok(
            aliceAfterBobSync.includes("ALICE_ONLY_SECRET_11111"),
            "Alice's offline cached notes remain 100% intact after Bob syncs online"
        );

        // Forget Bob via Switch Vault modal -> verify Alice still unlocks cleanly and switcher disappears
        await page.click("#btn-more");
        await page.waitForSelector("#menu-switch-vault");
        await page.click("#menu-switch-vault");
        await page.waitForSelector("#vault-switcher-modal");
        await page.locator("#vault-switcher-modal .vault-switcher-row", { hasText: BOB_EMAIL })
            .locator(".vault-forget-btn")
            .click();
        await clickModal(page, "Forget vault", "OK");
        await page.waitForFunction((em) => {
            const el = document.getElementById("vault-switcher-modal");
            return el && !el.textContent.includes(em);
        }, BOB_EMAIL);
        const rowsAfterForget = await page.locator("#vault-switcher-modal .vault-switcher-row").count();
        ok(rowsAfterForget === 1, "Forgetting Bob removes only Bob from Switch Vault modal");
        await clickModal(page, "Switch Vault", "Close");

        await page.click("#btn-lock");
        await page.waitForSelector("#mp-input");
        const switcherCountSingle = await page.locator("#mp-account-switcher").count();
        const remainingEmail = (await page.locator("#mp-account-email").textContent()).trim();
        ok(
            switcherCountSingle === 0 && remainingEmail === ALICE_EMAIL,
            "After forgetting Bob, offline unlock targets Alice directly without multi-account pills"
        );
        await unlockInput(page, ALICE_PW);
        await onMain(page);
        await waitStatus(page);

        // =====================================================================
        // 2. #7 WebAuthn PRF Hardware Passkey / Fingerprint
        // =====================================================================
        console.log("2. #7 WebAuthn PRF Hardware Passkey / Fingerprint (unlock & 2fa modes)");

        // Bring Alice back online for WebAuthn enrollment
        loadDriveSnapshot(aliceDriveSnap);
        drive.offline = false;
        drive.gisOffline = false;
        await page.click("#btn-connect-sync");
        await page.waitForFunction(() => document.getElementById("offline-bar").hidden === true, { timeout: 20000 });
        await waitStatus(page);

        await page.click("#btn-settings");
        await page.waitForSelector("#btn-webauthn-enable");
        await waitStatus(page);
        await page.waitForFunction(() => {
            const btn = document.getElementById("btn-webauthn-enable");
            const st = document.getElementById("webauthn-status");
            return btn && !btn.disabled && st && st.textContent.trim().length > 0;
        });
        const waStatusInitial = (await page.locator("#webauthn-status").textContent()).trim();
        ok(waStatusInitial.includes("Not enabled"), `Initial WebAuthn status is Not enabled ("${waStatusInitial}")`);

        // 2a. Silent-empty provider triggers clear non-blaming PRF_UNSUPPORTED alert
        await page.evaluate(() => { window.__webauthnMock.mode = "silent_empty"; });
        await page.click("#btn-webauthn-enable");
        await modal(page, "Enable Passkey / Fingerprint").locator("input").fill(ALICE_PW);
        await clickModal(page, "Enable Passkey / Fingerprint", "Continue");
        await modal(page, "Passkey PRF Not Supported").waitFor();
        const prfAlertText = await modal(page, "Passkey PRF Not Supported").textContent();
        ok(
            /PRF/i.test(prfAlertText) && /Master Password/i.test(prfAlertText),
            "Silent-empty WebAuthn provider shows clear non-blaming PRF_UNSUPPORTED alert"
        );
        await clickModal(page, "Passkey PRF Not Supported", "OK");
        const waStatusAfterFail = (await page.locator("#webauthn-status").textContent()).trim();
        ok(waStatusAfterFail.includes("Not enabled"), "WebAuthn remains Not enabled after PRF_UNSUPPORTED abort");

        // 2b. Enroll "unlock" mode with deterministic 32-byte PRF mock
        await page.evaluate(() => { window.__webauthnMock.mode = "prf_1step"; });
        await page.selectOption("#set-webauthn-mode", "unlock");
        await page.click("#btn-webauthn-enable");
        await modal(page, "Enable Passkey / Fingerprint").locator("input").fill(ALICE_PW);
        await clickModal(page, "Enable Passkey / Fingerprint", "Continue");
        await page.waitForFunction(() => {
            const el = document.getElementById("webauthn-status");
            return el && el.textContent.includes("Quick Unlock");
        });
        ok(
            !(await page.locator("#btn-webauthn-disable").isHidden()),
            "WebAuthn Quick-Unlock enrollment updates status and reveals Remove Passkey button"
        );

        // Audit raw IDB webauthn_keys for zero plaintext filePassword / Master Password
        const idbAfterWa = await dumpRawIdb(page);
        const rawWaJson = JSON.stringify(idbAfterWa.webauthn_keys);
        ok(
            idbAfterWa.webauthn_keys.length === 1 &&
                !rawWaJson.includes(aliceFp) &&
                !rawWaJson.includes(ALICE_PW),
            "Raw IndexedDB webauthn_keys stores double-wrapped record with zero plaintext filePassword or Master Password"
        );

        // Close Settings, go offline, lock -> tap #btn-webauthn-unlock WITHOUT typing Master Password
        await page.click("#set-cancel");
        await onMain(page);
        drive.offline = true;
        drive.gisOffline = true;
        await page.click("#btn-lock");
        await page.waitForSelector("#btn-webauthn-unlock");
        ok(
            (await page.locator("#mp-input").isVisible()) && (await page.locator("#btn-webauthn-unlock").isVisible()),
            "Offline unlock displays #btn-webauthn-unlock with Master Password input preserved as canonical fallback"
        );
        await page.click("#btn-webauthn-unlock");
        await onMain(page);
        await waitStatus(page);
        await page.selectOption("#file-select", "Alice Secret Note");
        await waitStatus(page);
        const unlockedViaPrfText = await page.locator("#editor").textContent();
        ok(
            unlockedViaPrfText.includes("ALICE_ONLY_SECRET_11111"),
            "Tapping #btn-webauthn-unlock unlocks the offline vault without typing Master Password"
        );

        // 2c. Switch to "2fa" mode -> verify #webauthn-2fa-modal prompts Passkey after Master Password
        drive.offline = false;
        drive.gisOffline = false;
        await page.click("#btn-connect-sync");
        await page.waitForFunction(() => document.getElementById("offline-bar").hidden === true, { timeout: 20000 });
        await waitStatus(page);
        await page.click("#btn-settings");
        await page.waitForSelector("#btn-webauthn-disable", { state: "visible" });
        await waitStatus(page);
        await page.click("#btn-webauthn-disable");
        await clickModal(page, "Remove Passkey", "OK");
        await page.waitForFunction(() => {
            const el = document.getElementById("webauthn-status");
            return el && el.textContent.includes("Not enabled");
        });

        await page.selectOption("#set-webauthn-mode", "2fa");
        await page.click("#btn-webauthn-enable");
        await modal(page, "Enable Passkey / Fingerprint").locator("input").fill(ALICE_PW);
        await clickModal(page, "Enable Passkey / Fingerprint", "Continue");
        await page.waitForFunction(() => {
            const el = document.getElementById("webauthn-status");
            return el && el.textContent.includes("Hardware 2FA");
        });
        await page.click("#set-cancel");
        await onMain(page);

        drive.offline = true;
        drive.gisOffline = true;
        await page.click("#btn-lock");
        await page.waitForSelector("#mp-input");
        ok(
            (await page.locator("#btn-webauthn-unlock").count()) === 0,
            'Hardware 2FA mode does NOT render quick-unlock #btn-webauthn-unlock'
        );
        await unlockInput(page, ALICE_PW);
        await page.waitForSelector("#webauthn-2fa-modal");
        ok(
            await page.locator("#webauthn-2fa-modal").isVisible(),
            'Hardware 2FA mode prompts #webauthn-2fa-modal immediately after Master Password'
        );
        await clickModal(page, "Hardware 2FA Required", "Verify with Passkey");
        await onMain(page);
        await waitStatus(page);
        ok(true, "Hardware 2FA passkey assertion completes unlock cleanly");

        // Reconnect online and remove Passkey so Flows 3 & 4 run directly
        drive.offline = false;
        drive.gisOffline = false;
        await page.click("#btn-connect-sync");
        await page.waitForFunction(() => document.getElementById("offline-bar").hidden === true, { timeout: 20000 });
        await waitStatus(page);
        await page.click("#btn-settings");
        await page.waitForSelector("#btn-webauthn-disable", { state: "visible" });
        await waitStatus(page);
        await page.click("#btn-webauthn-disable");
        await clickModal(page, "Remove Passkey", "OK");
        await page.waitForFunction(() => {
            const el = document.getElementById("webauthn-status");
            return el && el.textContent.includes("Not enabled");
        });

        // =====================================================================
        // 3. Bonus B Encrypted Offline Edit Outbox + Conflict Diff Resolution
        // =====================================================================
        console.log("3. Bonus B Encrypted Offline Edit Outbox + Conflict Diff");

        // Enable opt-in offline_edit_outbox in Settings and save
        await page.waitForSelector("#set-offline-outbox");
        await page.check("#set-offline-outbox");
        await page.click("#set-save");
        await onMain(page);
        await waitStatus(page);

        const settingsAfterOutbox = JSON.parse(C.decryptData(fileByName("settings.json").content, aliceFp));
        ok(
            settingsAfterOutbox.offline_edit_outbox === true,
            "Enabling #set-offline-outbox persists offline_edit_outbox: true in encrypted settings.json"
        );

        // Go 100% offline, reload, and unlock Alice offline
        drive.offline = true;
        drive.gisOffline = true;
        await page.reload();
        await page.waitForSelector("#mp-input");
        await unlockInput(page, ALICE_PW);
        await onMain(page);
        await waitStatus(page);

        await page.selectOption("#file-select", "Alice Secret Note");
        await waitStatus(page);

        const offlineBtnStates = await page.evaluate(() => ({
            editEnabled: !document.getElementById("btn-edit-toggle").disabled,
            newEnabled: !document.getElementById("tb-new").disabled,
            newSensEnabled: !document.getElementById("tb-new-sensitive").disabled,
            uploadDisabled: document.getElementById("tb-upload").disabled,
            renameDisabled: document.getElementById("tb-rename").disabled,
            deleteDisabled: document.getElementById("tb-delete").disabled,
        }));
        ok(
            offlineBtnStates.editEnabled &&
                offlineBtnStates.newEnabled &&
                offlineBtnStates.newSensEnabled &&
                offlineBtnStates.uploadDisabled &&
                offlineBtnStates.renameDisabled &&
                offlineBtnStates.deleteDisabled,
            "Offline Outbox keeps Edit/New/New-Sensitive enabled while Upload/Rename/Delete stay disabled"
        );

        // 3a. Edit existing note offline and save
        await page.click("#btn-edit-toggle");
        await page.locator("#editor").click();
        await page.keyboard.press("End");
        await page.keyboard.press("Enter");
        await page.keyboard.type("OFFLINE_EDIT_LINE_33333");
        await page.click("#tb-save");
        await waitStatus(page);

        const status1 = (await page.locator("#offline-sync-status").textContent()).trim();
        ok(status1.includes("Pending sync (1)"), `Offline banner displays "Pending sync (1)" ("${status1}")`);

        // 3b. Create a new note offline and save
        await createAndSaveNote(page, "Offline Created Note", "OFFLINE_NEW_SECRET_44444");
        const status2 = (await page.locator("#offline-sync-status").textContent()).trim();
        ok(status2.includes("Pending sync (2)"), `Offline banner displays "Pending sync (2)" ("${status2}")`);

        // 3c. Audit raw IndexedDB offline_outbox for ZERO plaintext
        const idbOutbox = await dumpRawIdb(page);
        const rawOutboxJson = JSON.stringify(idbOutbox.offline_outbox);
        ok(
            idbOutbox.offline_outbox.length === 2 &&
                !rawOutboxJson.includes("Alice Secret Note") &&
                !rawOutboxJson.includes("Offline Created Note") &&
                !rawOutboxJson.includes("OFFLINE_EDIT_LINE_33333") &&
                !rawOutboxJson.includes("OFFLINE_NEW_SECRET_44444") &&
                !rawOutboxJson.includes(ALICE_PW) &&
                !rawOutboxJson.includes(aliceFp),
            "Raw IndexedDB offline_outbox holds 2 encrypted ops with ZERO plaintext note names, content, or passwords"
        );

        // 3d. Mutate remote Drive note to create a divergence conflict, then Connect & Sync Google
        const remoteAliceNote = fileByName("Alice Secret Note");
        const remoteConflictHtml = "<div>ALICE_ONLY_SECRET_11111</div><div>CLOUD_CONFLICT_LINE_55555</div>";
        const remoteConflictCipher = C.encryptData(remoteConflictHtml, aliceFp);
        remoteAliceNote.content = remoteConflictCipher;
        remoteAliceNote.modifiedTime = new Date(Date.now() + 60000).toISOString();
        remoteAliceNote.size = String(Buffer.byteLength(remoteConflictCipher, "utf8"));
        remoteAliceNote.md5Checksum = crypto.createHash("md5").update(remoteConflictCipher, "utf8").digest("hex");

        drive.offline = false;
        drive.gisOffline = false;
        await page.click("#btn-connect-sync");
        await page.waitForSelector("#outbox-conflict-modal", { timeout: 20000 });

        const conflictInfo = await page.evaluate(() => {
            const modalEl = document.getElementById("outbox-conflict-modal");
            return {
                text: modalEl ? modalEl.textContent : "",
                adds: modalEl ? modalEl.querySelectorAll(".diff-line-add").length : 0,
                dels: modalEl ? modalEl.querySelectorAll(".diff-line-del").length : 0,
            };
        });
        ok(
            conflictInfo.adds > 0 &&
                conflictInfo.dels > 0 &&
                conflictInfo.text.includes("CLOUD_CONFLICT_LINE_55555") &&
                conflictInfo.text.includes("OFFLINE_EDIT_LINE_33333"),
            `#outbox-conflict-modal renders colored line diff (+${conflictInfo.adds}/-${conflictInfo.dels}) between Cloud and Offline edit`
        );

        // Choose "Save Mine as Copy" -> verify Cloud original, Offline Copy, and Newly Created note all exist on Drive!
        await clickModal(page, "Sync Conflict", "Save Mine as Copy");
        await page.waitForFunction(() => document.getElementById("offline-bar").hidden === true, { timeout: 20000 });
        await waitStatus(page);

        const cloudOrig = fileByName("Alice Secret Note");
        const offlineCopy = fileByName("Alice Secret Note (offline copy)");
        const offlineNew = fileByName("Offline Created Note");
        const idbAfterFlush = await dumpRawIdb(page);
        ok(
            cloudOrig && C.decryptData(cloudOrig.content, aliceFp).includes("CLOUD_CONFLICT_LINE_55555") &&
                offlineCopy && C.decryptData(offlineCopy.content, aliceFp).includes("OFFLINE_EDIT_LINE_33333") &&
                offlineNew && C.decryptData(offlineNew.content, aliceFp).includes("OFFLINE_NEW_SECRET_44444") &&
                idbAfterFlush.offline_outbox.length === 0,
            '"Save Mine as Copy" preserves Cloud original + saves "(offline copy)" + syncs offline-created note & clears outbox'
        );

        // =====================================================================
        // 4. #6 Browser-Native Full Encrypted Backup & Restore + Local CSV Import
        // =====================================================================
        console.log("4. #6 Full Encrypted Backup & Restore + Local CSV Import");

        await page.click("#btn-settings");
        await page.waitForSelector("#btn-backup-export");
        await waitStatus(page);
        await page.waitForFunction(() => !document.getElementById("btn-backup-export").disabled);

        // 4a. Export Full Encrypted Backup (.enotesmgr-backup.json)
        const [backupDl] = await Promise.all([
            page.waitForEvent("download"),
            page.click("#btn-backup-export"),
        ]);
        const backupFilename = backupDl.suggestedFilename();
        const backupPath = await backupDl.path();
        const backupRaw = fs.readFileSync(backupPath, "utf8");
        const backupParsed = JSON.parse(backupRaw);
        ok(
            /^enotesmgr-backup-\d{4}-\d{2}-\d{2}\.enotesmgr-backup\.json$/.test(backupFilename) &&
                backupParsed.schema === "enotesmgr-backup-v1" &&
                backupParsed.entries.length >= 3 &&
                !backupRaw.includes(ALICE_PW) &&
                !backupRaw.includes(aliceFp) &&
                !backupRaw.includes("CLOUD_CONFLICT_LINE_55555") &&
                !backupRaw.includes("OFFLINE_NEW_SECRET_44444") &&
                !backupRaw.includes("file_password"),
            `Encrypted backup (${backupFilename}) contains ${backupParsed.entries.length} encrypted entries and ZERO plaintext`
        );

        // Permanently delete "Offline Created Note" from fake Drive, then restore in Merge Missing Only mode
        const deletedTarget = fileByName("Offline Created Note");
        drive.delete(deletedTarget.id);
        ok(!fileByName("Offline Created Note"), "Simulated permanent deletion of 'Offline Created Note' from Drive");

        await page.setInputFiles("#backup-restore-input", backupPath);
        await modal(page, "Restore Encrypted Backup").locator("input").fill(ALICE_PW);
        await clickModal(page, "Restore Encrypted Backup", "Verify Backup");
        await page.waitForSelector("#backup-restore-modal");
        const mergeChecked = await page.locator("#backup-mode-merge").isChecked();
        ok(mergeChecked === true, "Restore Backup modal defaults to Merge Missing Only");
        await clickModal(page, "Restore Encrypted Backup", "Restore Backup");
        await modal(page, "Backup Restored").waitFor();
        const restoredMsg = await modal(page, "Backup Restored").textContent();
        ok(
            restoredMsg.includes("1 created") && restoredMsg.includes("0 overwritten"),
            `Merge restore reports exact summary ("${restoredMsg.trim().slice(0, 120)}")`
        );
        await clickModal(page, "Backup Restored", "OK");

        const restoredNote = fileByName("Offline Created Note");
        ok(
            restoredNote && C.decryptData(restoredNote.content, aliceFp).includes("OFFLINE_NEW_SECRET_44444"),
            "Merge restore recovers permanently deleted encrypted note with exact content"
        );

        // 4b. Local CSV Import — Bitwarden ("One encrypted note per login")
        const bitwardenCsv = [
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
            "Dev,0,login,GitHub Dev,Primary token,,0,https://github.com,dev@example.com,CsvSecretPass#77,otpauth://totp/GitHub:dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            "Web,0,login,Example Portal,Support login,,0,https://portal.example,alice@example.com,PortalPass#88,",
        ].join("\n");
        await page.setInputFiles("#csv-import-input", {
            name: "bitwarden-export.csv",
            mimeType: "text/csv",
            buffer: Buffer.from(bitwardenCsv, "utf8"),
        });
        await page.waitForSelector("#csv-import-modal");
        const csvModalInfo = await page.evaluate(() => {
            const m = document.getElementById("csv-import-modal");
            const fmt = document.getElementById("csv-detected-format")?.textContent || "";
            const pwCells = Array.from(m.querySelectorAll(".csv-masked-pwd")).map((td) => td.textContent.trim());
            return { fmt, pwCells, fullText: m.textContent };
        });
        ok(
            csvModalInfo.fmt.includes("Bitwarden") &&
                csvModalInfo.pwCells.length === 2 &&
                csvModalInfo.pwCells.every((c) => c === "••••••••") &&
                !csvModalInfo.fullText.includes("CsvSecretPass#77") &&
                !csvModalInfo.fullText.includes("PortalPass#88"),
            "CSV Import preview detects Bitwarden format and masks all passwords as ••••••••"
        );
        await clickModal(page, "Import Passwords from CSV", "Import Selected");
        await modal(page, "CSV Import Complete").waitFor();
        await clickModal(page, "CSV Import Complete", "OK");

        // 4c. Local CSV Import — Chrome ("Single combined note")
        const chromeCsv = [
            "name,url,username,password,note",
            "Acme Bank,https://acme.example,alice,ChromePass!42,Checking",
            "Cloud Mail,https://mail.example,alice,MailPass!99,Personal",
        ].join("\n");
        await page.setInputFiles("#csv-import-input", {
            name: "chrome-passwords.csv",
            mimeType: "text/csv",
            buffer: Buffer.from(chromeCsv, "utf8"),
        });
        await page.waitForSelector("#csv-import-modal");
        const chromeFmt = (await page.locator("#csv-detected-format").textContent()).trim();
        ok(chromeFmt.includes("Chrome"), `CSV Import detects Chrome format ("${chromeFmt}")`);
        await page.check("#csv-mode-combined");
        await clickModal(page, "Import Passwords from CSV", "Import Selected");
        await modal(page, "CSV Import Complete").waitFor();
        await clickModal(page, "CSV Import Complete", "OK");

        // Return to Main & verify imported notes in Quick-Copy (URL + masked password + live TOTP!)
        await page.click("#set-cancel");
        await onMain(page);
        await waitStatus(page);

        const finalOpts = await page.$$eval("#file-select option", (os) => os.map((o) => o.textContent.trim()));
        ok(
            finalOpts.includes("GitHub Dev") &&
                finalOpts.includes("Example Portal") &&
                finalOpts.includes("Imported Passwords"),
            "Main file selector includes both per-login notes and Single combined imported note"
        );

        await page.selectOption("#file-select", "GitHub Dev");
        await waitStatus(page);
        await page.click("#btn-copy-lines");
        await page.waitForSelector("#quick-copy-view");
        await page.waitForFunction(() => {
            const codes = Array.from(document.querySelectorAll("#quick-copy-view .quick-copy-totp-code"))
                .map((el) => el.textContent.trim());
            return codes.length >= 1 && /^\d{3}\s?\d{3}$/.test(codes[0]);
        });
        const qcInfo = await page.evaluate(() => {
            const view = document.getElementById("quick-copy-view");
            const urlBtns = view ? view.querySelectorAll('.quick-copy-action-btn[data-action-type="open"]').length : 0;
            const totpCodes = view
                ? Array.from(view.querySelectorAll(".quick-copy-totp-code")).map((el) => el.textContent.trim())
                : [];
            const text = view ? view.textContent : "";
            return { urlBtns, totpCodes, text };
        });
        ok(
            qcInfo.urlBtns >= 1 &&
                qcInfo.totpCodes.length >= 1 &&
                /^\d{3}\s?\d{3}$/.test(qcInfo.totpCodes[0]) &&
                qcInfo.text.includes("••••••••") &&
                !qcInfo.text.includes("CsvSecretPass#77"),
            `Imported "GitHub Dev" renders URL action, masked password, and live 6-digit TOTP (${qcInfo.totpCodes[0]}) in Quick-Copy`
        );
        await page.click("#btn-copy-lines"); // exit Quick-Copy

        await page.selectOption("#file-select", "Imported Passwords");
        await waitStatus(page);
        const combinedInfo = await page.evaluate(() => {
            const ed = document.getElementById("editor");
            const masks = Array.from(ed.querySelectorAll(".secret-mask"));
            const copyBtns = ed.querySelectorAll(".secret-copy-btn").length;
            return {
                text: ed.textContent,
                maskCount: masks.length,
                copyBtns,
                anyRevealed: masks.some((m) => m.classList.contains("secret-revealed")),
            };
        });
        ok(
            combinedInfo.text.includes("Acme Bank") &&
                combinedInfo.text.includes("Cloud Mail") &&
                combinedInfo.maskCount === 2 &&
                combinedInfo.copyBtns === 2 &&
                !combinedInfo.anyRevealed,
            'Single combined note "Imported Passwords" renders both logins with 2 unrevealed .secret-mask passwords in Read-Only'
        );

        // Verify Edit Mode keeps WYSIWYG .secret-mask pills with ZERO raw || syntax
        await page.click("#btn-edit-toggle");
        await page.waitForFunction(() => document.getElementById("editor")?.isContentEditable === true);
        const combinedEditInfo = await page.evaluate(() => {
            const ed = document.getElementById("editor");
            const masks = Array.from(ed.querySelectorAll(".secret-mask"));
            return {
                html: ed.innerHTML,
                text: ed.textContent || "",
                maskCount: masks.length,
                anyPipeAttr: masks.some((m) => m.dataset.pipeSecret === "1"),
            };
        });
        ok(
            combinedEditInfo.maskCount === 2 &&
                !combinedEditInfo.anyPipeAttr &&
                !combinedEditInfo.html.includes("||") &&
                !combinedEditInfo.text.includes("||"),
            'CSV-imported "Imported Passwords" opens in Edit Mode with 2 WYSIWYG .secret-mask pills and ZERO raw || syntax'
        );
        await page.click("#btn-edit-toggle");
        await page.waitForFunction(() => document.getElementById("editor")?.isContentEditable === false);

        // Final CSP & runtime error hygiene
        ok(page.cspViolations.length === 0, `Zero CSP violations (${page.cspViolations.length})`);
        ok(pageErrors.length === 0, `Zero uncaught pageerrors (${pageErrors.length})`);
    } finally {
        await browser.close();
        finish();
    }
})();
