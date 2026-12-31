// Phase 2 security & resilience browser suite:
// - Tightened CSP img-src 'self' data: blob: (blocks remote https: tracking pixels)
// - Paste HTML sanitization (strips <script>, event handlers, remote img, javascript:, preserves safe HTML + Ctrl+Z undo)
// - Privacy curtain on visibilitychange hidden/visible and desktop window blur setting
// - One-tap Lock Now (#btn-lock with dirty guard + L keyboard shortcut)
// - Sensitive-note background auto-re-lock (default 30s & configured 15s, main vault stays unlocked)
// - Lock-on-Background Immediate (0) + suspendSessionTimer suppression during file picker
// - Graceful 401 OAuth token expiry recovery during Save with zero lost edits
// - 30s clipboard auto-clear (Password Generator, Copy Export Token, Clear Now, wall-clock expiry)
// - Non-extractable WebCrypto device wrapping key (IndexedDB v2) + Phase 1 legacy plain-string migration
// - Lost-phone revoke kill switch (device_epoch mismatch wipes IDB and forces Login)
// - In-app Change Master Password (Drive config.json + local trusted cache + existing Recovery Codes)
// Usage: node phase2-security.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, fs, drive, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, readDownload,
} = require("./lib/harness.cjs");
const path = require("path");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";
const NEW_MASTER_PW = "NewMaster456";
const FINAL_MASTER_PW = "FinalPass789";
const SENS_PW = "SensPass9";
const DEFAULT_EMAIL = "tester@gmail.com";

async function installClipboardSpy(page) {
    const setup = () => {
        if (window.__clipSpyInstalled) return;
        window.__clipSpyInstalled = true;
        window.__clipWrites = [];
        window.__clipValue = "";
        const orig = navigator.clipboard;
        const origWrite = orig && typeof orig.writeText === "function" ? orig.writeText.bind(orig) : null;
        const stub = {
            async writeText(val) {
                const s = val == null ? "" : String(val);
                window.__clipWrites.push(s);
                window.__clipValue = s;
                if (origWrite) {
                    try { await origWrite(s); } catch (_) {}
                }
            },
            async readText() {
                return window.__clipValue;
            },
        };
        try {
            Object.defineProperty(navigator, "clipboard", { configurable: true, get: () => stub });
        } catch (_) {
            if (orig) {
                orig.writeText = stub.writeText;
                orig.readText = stub.readText;
            }
        }
    };
    await page.addInitScript(setup);
    await page.evaluate(setup);
}

async function getClipboardState(page) {
    return page.evaluate(() => ({
        value: window.__clipValue,
        writes: (window.__clipWrites || []).slice(),
    }));
}

async function setVisibility(page, visState) {
    await page.evaluate((vs) => {
        Object.defineProperty(document, "visibilityState", {
            configurable: true,
            get: () => vs,
        });
        document.dispatchEvent(new Event("visibilitychange"));
    }, visState);
}

async function restoreVisibility(page) {
    await page.evaluate(() => {
        try { delete document.visibilityState; } catch (_) {}
    });
}

async function installDateShift(page) {
    await page.evaluate(() => {
        if (!window.__realDateNow) {
            window.__realDateNow = Date.now.bind(Date);
            window.__dateShift = 0;
            Date.now = () => window.__realDateNow() + window.__dateShift;
        }
    });
}

async function advanceDateShift(page, deltaMs) {
    await page.evaluate((ms) => {
        window.__dateShift = (window.__dateShift || 0) + ms;
    }, deltaMs);
}

async function restoreDateNow(page) {
    await page.evaluate(() => {
        if (window.__realDateNow) {
            Date.now = window.__realDateNow;
            delete window.__realDateNow;
            window.__dateShift = 0;
        }
    });
}

async function dumpVaultIdb(page) {
    return page.evaluate(async () => {
        const db = await new Promise((resolve, reject) => {
            const req = indexedDB.open("enotesmgr-vault");
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
        try {
            const stores = Array.from(db.objectStoreNames);
            const readStore = (name) => {
                if (!stores.includes(name)) return Promise.resolve([]);
                return new Promise((resolve, reject) => {
                    const tx = db.transaction(name, "readonly");
                    const out = [];
                    const curReq = tx.objectStore(name).openCursor();
                    curReq.onsuccess = () => {
                        const cur = curReq.result;
                        if (cur) { out.push({ key: cur.key, value: cur.value }); cur.continue(); }
                        else resolve(out);
                    };
                    curReq.onerror = () => reject(curReq.error);
                });
            };

            let deviceKeyInfo = {
                exists: false,
                isCryptoKey: false,
                type: null,
                extractable: null,
                algorithm: null,
                exportRejected: false,
            };
            if (stores.includes("device_key")) {
                const rawKey = await new Promise((resolve, reject) => {
                    const tx = db.transaction("device_key", "readonly");
                    const g = tx.objectStore("device_key").get("primary");
                    g.onsuccess = () => resolve(g.result || null);
                    g.onerror = () => reject(g.error);
                });
                if (rawKey) {
                    let exportRejected = false;
                    try {
                        await crypto.subtle.exportKey("raw", rawKey);
                    } catch (_) {
                        exportRejected = true;
                    }
                    deviceKeyInfo = {
                        exists: true,
                        isCryptoKey: typeof CryptoKey !== "undefined" && rawKey instanceof CryptoKey,
                        type: rawKey.type || null,
                        extractable: rawKey.extractable,
                        algorithm: rawKey.algorithm ? rawKey.algorithm.name : null,
                        exportRejected,
                    };
                }
            }

            return {
                version: db.version,
                stores,
                device_meta: await readStore("device_meta"),
                vault_manifest: await readStore("vault_manifest"),
                vault_entries: await readStore("vault_entries"),
                device_key_info: deviceKeyInfo,
            };
        } finally {
            db.close();
        }
    });
}

const isVaultEmpty = (d) =>
    d.device_meta.length === 0 &&
    d.vault_manifest.length === 0 &&
    d.vault_entries.length === 0 &&
    !d.device_key_info.exists;

(async () => {
    globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm")).toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;

    const fileByName = (name) => [...drive.values()].find((f) => f.name === name);
    const browser = await chromium.launch();
    const pageErrors = [];
    const page = await newPage(browser, { permissions: ["clipboard-read", "clipboard-write"] });
    page.on("pageerror", (e) => pageErrors.push(e.message));
    await installClipboardSpy(page);

    const status = (p = page) =>
        p.waitForFunction(() => {
            const s = document.querySelector(".status-overlay");
            return !s || s.style.display === "none";
        });

    console.log("1. Tightened CSP img-src 'self' data: blob: & initial setup");
    {
        const csp = await page.evaluate(() => {
            const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
            return meta ? meta.getAttribute("content") || "" : "";
        });
        const imgDirective = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith("img-src")) || "";
        ok(
            imgDirective.includes("'self'") &&
            imgDirective.includes("data:") &&
            imgDirective.includes("blob:") &&
            !imgDirective.includes("https:") &&
            !imgDirective.includes("http:") &&
            !imgDirective.includes("*"),
            `CSP img-src tightened to 'self' data: blob: without https: (${imgDirective})`
        );
    }

    await login(page);
    await page.fill("#su-pwd", MASTER_PW);
    await page.fill("#su-pwd2", MASTER_PW);
    const [rcDl] = await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    const recoveryCodes = await readDownload(rcDl);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await status();

    const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;

    // Seed normal rich-text note with embedded PNG, uploaded media note, and sensitive note.
    await page.click("#tb-new");
    await modal(page, "Enter a name for the new note").locator("input").fill("sec-note");
    await clickModal(page, "Enter a name for the new note", "OK");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "sec-note");
    await status();
    await page.keyboard.type("Initial security body ");
    await page.setInputFiles("#hidden-ins-image", {
        name: "picture.png",
        mimeType: M.MEDIA["picture.png"].mime,
        buffer: M.MEDIA["picture.png"].bytes,
    });
    await page.waitForSelector("#editor .media-embed img");
    await page.click("#tb-save");
    await status();

    await page.setInputFiles("#hidden-upload", {
        name: "media.png",
        mimeType: M.MEDIA["picture.png"].mime,
        buffer: M.MEDIA["picture.png"].bytes,
    });
    await page.waitForFunction(() => document.querySelector("#file-select").value === "media.png");
    await status();
    await page.waitForSelector("#media-viewer img");

    await page.click("#tb-new-sensitive");
    await modal(page, "new sensitive note").locator("input").fill("sens-lock");
    await clickModal(page, "new sensitive note", "OK");
    const pwM = modal(page, "Choose an extra password");
    await pwM.waitFor();
    await pwM.locator("input[type=password]").nth(0).fill(SENS_PW);
    await pwM.locator("input[type=password]").nth(1).fill(SENS_PW);
    await clickModal(page, "Choose an extra password", "Create");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "sens-lock");
    await status();
    await page.keyboard.type("Top secret banking PIN 8822");
    await page.click("#tb-save");
    await status();

    ok(page.cspViolations.length === 0, "zero CSP violations across normal & media notes");

    console.log("2. Paste HTML sanitization + Ctrl+Z undo");
    await page.selectOption("#file-select", "sec-note");
    await status();
    await page.click("#btn-edit-toggle");
    await page.evaluate(() => {
        const ed = document.getElementById("editor");
        ed.focus();
        const r = document.createRange();
        r.selectNodeContents(ed);
        r.collapse(false);
        const s = window.getSelection();
        s.removeAllRanges();
        s.addRange(r);
    });
    await page.keyboard.type(" BeforePaste ");
    const safePngDataUrl = `data:image/png;base64,${M.MEDIA["picture.png"].b64}`;
    const hostileHtml =
        `<script>window.__xss=1</script>` +
        `<b>Bold</b>` +
        `<img src="https://evil.example/pixel.png" onerror="window.__xss=2">` +
        `<a href="javascript:alert(1)">LinkText</a>` +
        `<img src="${safePngDataUrl}">`;

    await page.evaluate((html) => {
        const ed = document.getElementById("editor");
        const dt = new DataTransfer();
        dt.setData("text/html", html);
        dt.setData("text/plain", "fallback");
        const ev = new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true });
        ed.dispatchEvent(ev);
    }, hostileHtml);
    await page.waitForTimeout(150);

    {
        const pasteRes = await page.evaluate((dataUrlPrefix) => {
            const ed = document.getElementById("editor");
            const html = ed.innerHTML;
            const boldEl = ed.querySelector("b");
            const imgs = Array.from(ed.querySelectorAll("img"));
            return {
                xss: window.__xss,
                hasScript: /<script/i.test(html),
                hasOnerror: /onerror/i.test(html),
                hasEvilHost: html.includes("evil.example"),
                hasJsProto: /javascript:/i.test(html),
                hasAnchor: Boolean(ed.querySelector("a")),
                hasBold: Boolean(boldEl && boldEl.textContent === "Bold"),
                hasLinkText: ed.textContent.includes("LinkText"),
                hasDataPng: imgs.some((img) => (img.getAttribute("src") || "").startsWith(dataUrlPrefix)),
            };
        }, "data:image/png;base64,");
        ok(
            pasteRes.xss === undefined &&
            !pasteRes.hasScript &&
            !pasteRes.hasOnerror &&
            !pasteRes.hasEvilHost &&
            !pasteRes.hasJsProto &&
            !pasteRes.hasAnchor,
            "hostile HTML stripped (<script>, onerror, https://evil.example, javascript:, <a>; window.__xss undefined)"
        );
        ok(
            pasteRes.hasBold && pasteRes.hasLinkText && pasteRes.hasDataPng,
            "safe pasted content survived (<b>Bold</b>, LinkText, valid data:image/png)"
        );
    }

    await page.keyboard.press("Control+z");
    await page.waitForTimeout(150);
    {
        const afterUndo = await page.evaluate(() => {
            const ed = document.getElementById("editor");
            return {
                text: ed.textContent,
                hasBold: Boolean(ed.querySelector("b")),
            };
        });
        ok(
            !afterUndo.hasBold && !afterUndo.text.includes("LinkText") && afterUndo.text.includes("BeforePaste"),
            "Ctrl+Z cleanly undoes sanitized paste while preserving earlier text"
        );
    }
    await page.click("#btn-edit-toggle");
    if (await modal(page, "Unsaved changes").count()) {
        await clickModal(page, "Unsaved changes", "Discard");
    }

    console.log("3. Privacy curtain (visibilitychange + desktop window blur setting)");
    await setVisibility(page, "hidden");
    {
        const shown = await page.evaluate(() => {
            const el = document.getElementById("privacy-curtain");
            return Boolean(el) && el.hidden === false && getComputedStyle(el).display !== "none";
        });
        ok(shown, "privacy curtain (#privacy-curtain) covers screen when visibilityState becomes hidden");
    }
    await setVisibility(page, "visible");
    {
        const hidden = await page.evaluate(() => {
            const el = document.getElementById("privacy-curtain");
            return Boolean(el) && el.hidden === true;
        });
        ok(hidden, "privacy curtain hides when visibilityState returns to visible");
    }

    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-blur-window").disabled);
    await page.check("#set-blur-window");
    await page.click("#set-save");
    await onMain(page);
    await status();

    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await page.evaluate(() => window.dispatchEvent(new Event("blur")));
    {
        const blurCovered = await page.evaluate(() => {
            const el = document.getElementById("privacy-curtain");
            return Boolean(el) && el.hidden === false;
        });
        ok(blurCovered, "with #set-blur-window enabled, window focus then blur shows #privacy-curtain");
    }
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    {
        const focusHidden = await page.evaluate(() => {
            const el = document.getElementById("privacy-curtain");
            return Boolean(el) && el.hidden === true;
        });
        ok(focusHidden, "window focus dismisses #privacy-curtain");
    }

    console.log("4. One-tap Lock Now (#btn-lock with dirty guard + L shortcut)");
    await page.selectOption("#file-select", "sec-note");
    await status();
    await page.click("#btn-edit-toggle");
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.type(" DIRTY_LOCK");
    await page.waitForTimeout(150);

    await page.click("#btn-lock");
    await modal(page, "Save before locking").waitFor();
    await clickModal(page, "Save before locking", "Cancel");
    ok(
        (await page.locator("#file-select").count()) === 1 && (await page.textContent("#editor")).includes("DIRTY_LOCK"),
        "#btn-lock dirty guard: Cancel keeps user on note with unsaved edits"
    );

    await page.click("#btn-lock");
    await clickModal(page, "Save before locking", "Discard");
    await page.waitForSelector("#login-btn");
    ok(true, "#btn-lock with Discard locks immediately back to Login");

    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.keyboard.press("Escape");
    await page.keyboard.press("l");
    await page.waitForSelector("#login-btn");
    ok(true, "pressing L keyboard shortcut locks immediately back to Login");

    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    console.log("5. Sensitive-note background auto-re-lock");
    await installDateShift(page);
    await page.selectOption("#file-select", "sens-lock");
    {
        const sm = modal(page, "is a sensitive note");
        await sm.waitFor();
        await sm.locator("input[type=password]").fill(SENS_PW);
        await clickModal(page, "is a sensitive note", "Unlock");
        await status();
    }
    ok((await page.textContent("#editor")).includes("Top secret banking PIN 8822"), "sensitive note opened before background test");

    await page.evaluate(() => document.dispatchEvent(new MouseEvent("mousemove")));
    await setVisibility(page, "hidden");
    await advanceDateShift(page, 35_000); // > 30s default relock, << 300s session timeout
    await setVisibility(page, "visible");
    await page.waitForFunction(() => document.getElementById("file-select").value === "");
    await status();

    {
        const relockState = await page.evaluate(() => ({
            mainPresent: Boolean(document.getElementById("file-select")),
            selected: document.getElementById("file-select").value,
            editorHtml: document.getElementById("editor").innerHTML,
            loginPresent: Boolean(document.getElementById("login-btn")),
        }));
        ok(
            relockState.mainPresent && !relockState.loginPresent &&
            relockState.selected === "" && relockState.editorHtml === "",
            "sensitive note wiped & closed after >30s hidden while main vault stays unlocked"
        );
    }

    // Re-selecting the sensitive note requires its password again.
    await page.selectOption("#file-select", "sens-lock");
    await modal(page, "is a sensitive note").waitFor();
    await clickModal(page, "is a sensitive note", "Cancel");
    ok(true, "re-opening auto-relocked sensitive note requires its password again");

    // Verify configured 15s setting (#set-sensitive-relock = 15) works too.
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-sensitive-relock").disabled);
    await page.selectOption("#set-sensitive-relock", "15");
    await page.uncheck("#set-blur-window");
    await page.click("#set-save");
    await onMain(page);
    await status();

    await page.selectOption("#file-select", "sens-lock");
    {
        const sm = modal(page, "is a sensitive note");
        await sm.waitFor();
        await sm.locator("input[type=password]").fill(SENS_PW);
        await clickModal(page, "is a sensitive note", "Unlock");
        await status();
    }
    await page.evaluate(() => document.dispatchEvent(new MouseEvent("mousemove")));
    await setVisibility(page, "hidden");
    await advanceDateShift(page, 16_000); // > 15s configured relock
    await setVisibility(page, "visible");
    await page.waitForFunction(() => document.getElementById("file-select").value === "");
    await status();
    ok((await page.evaluate(() => document.getElementById("editor").innerHTML)) === "", "configured #set-sensitive-relock=15s wipes & closes sensitive note after 16s hidden");

    console.log("6. Lock-on-Background Immediate (0) + file-picker suspendSessionTimer suppression");
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-bg-lock").disabled);
    await page.selectOption("#set-bg-lock", "0");
    await page.click("#set-save");
    await onMain(page);
    await status();

    // Clicking Upload suspends session timer while the native file picker is open.
    await page.evaluate(() => {
        const inp = document.getElementById("hidden-upload");
        window.__origUploadClick = inp.click.bind(inp);
        inp.click = () => {};
    });
    await page.click("#tb-upload");
    await setVisibility(page, "hidden");
    await page.waitForTimeout(150);
    ok(
        (await page.locator("#file-select").count()) === 1 && (await page.locator("#login-btn").count()) === 0,
        "suspendSessionTimer during file picker suppresses Lock-on-Background (no false lock)"
    );
    await setVisibility(page, "visible");
    await page.evaluate(() => {
        const inp = document.getElementById("hidden-upload");
        inp.dispatchEvent(new Event("cancel"));
        if (window.__origUploadClick) {
            inp.click = window.__origUploadClick;
            delete window.__origUploadClick;
        }
    });
    await page.waitForTimeout(50);

    // Now without suspension, hiding the tab locks immediately.
    await setVisibility(page, "hidden");
    await page.waitForSelector("#login-btn", { timeout: 5000 });
    ok(true, "Lock-on-Background Immediate (0) locks vault immediately on visibilitychange hidden");
    await restoreVisibility(page);

    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    // Non-zero Lock-on-Background (30s): short hide (<30s) stays unlocked; >=30s locks on return.
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-bg-lock").disabled);
    await page.selectOption("#set-bg-lock", "30");
    await page.click("#set-save");
    await onMain(page);
    await status();

    await installDateShift(page);
    await page.evaluate(() => document.dispatchEvent(new MouseEvent("mousemove")));
    await setVisibility(page, "hidden");
    await advanceDateShift(page, 10_000); // 10s < 30s -> stays unlocked
    await setVisibility(page, "visible");
    await page.waitForTimeout(100);
    ok(
        (await page.locator("#file-select").count()) === 1 && (await page.locator("#login-btn").count()) === 0,
        "Lock-on-Background (30s) keeps vault unlocked after short background toggle (<30s)"
    );

    await page.evaluate(() => document.dispatchEvent(new MouseEvent("mousemove")));
    await setVisibility(page, "hidden");
    await advanceDateShift(page, 31_000); // 31s >= 30s (<< 300s session timeout) -> locks on return
    await setVisibility(page, "visible");
    await page.waitForSelector("#login-btn", { timeout: 5000 });
    ok(true, "Lock-on-Background (30s) locks vault when returning after >=30s hidden");
    await restoreVisibility(page);
    await restoreDateNow(page);

    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-bg-lock").disabled);
    await page.selectOption("#set-bg-lock", "");
    await page.click("#set-save");
    await onMain(page);
    await status();

    console.log("7. Graceful 401 OAuth token expiry recovery on Save");
    await page.selectOption("#file-select", "sec-note");
    await status();
    await page.click("#btn-edit-toggle");
    await page.evaluate(() => {
        const ed = document.getElementById("editor");
        ed.focus();
        const r = document.createRange();
        r.selectNodeContents(ed);
        r.collapse(false);
        const s = window.getSelection();
        s.removeAllRanges();
        s.addRange(r);
        window.__gisCalls = [];
    });
    await page.keyboard.type(" important edit");
    drive.force401Next = true;
    await page.click("#tb-save");
    await status();

    {
        const gisCalls = await page.evaluate(() => window.__gisCalls || []);
        const driveDecrypted = C.decryptData(fileByName("sec-note").content, FP);
        ok(
            drive.force401Next === false &&
            gisCalls.some((c) => c.hint === DEFAULT_EMAIL) &&
            (await modal(page, "Could not save").count()) === 0 &&
            (await page.textContent("#editor")).includes("important edit") &&
            driveDecrypted.includes("important edit"),
            "401 on Save seamlessly refreshed token via GIS hint, retried Save, and persisted 'important edit' to Drive"
        );
    }

    console.log("8. 30s clipboard auto-clear (Password Generator, Export Token, Clear Now, wall-clock expiry)");
    await page.click("#btn-pw-gen");
    await page.waitForSelector("#pwgen-output");
    const genPw = (await page.textContent("#pwgen-output")).trim();
    await page.click("#btn-pwgen-copy");
    await page.waitForSelector("#clipboard-toast");
    {
        const toastText = await page.textContent("#clipboard-toast-text");
        const clip = await getClipboardState(page);
        ok(
            toastText.includes("Clearing clipboard in") && clip.value === genPw && genPw.length >= 8,
            `Password Generator Copy (30s) copied secret and showed #clipboard-toast countdown (${toastText})`
        );
    }
    await page.click("#btn-clipboard-clear");
    await page.waitForFunction(() => !document.getElementById("clipboard-toast"));
    {
        const clip = await getClipboardState(page);
        ok(clip.value === "", "#btn-clipboard-clear overwrote clipboard with '' and hid toast");
    }

    // Wall-clock auto-clear expiry test.
    await page.click("#btn-pwgen-copy");
    await page.waitForSelector("#clipboard-toast");
    await page.click("#btn-pwgen-close");
    await installDateShift(page);
    await page.evaluate(() => document.dispatchEvent(new MouseEvent("mousemove")));
    await advanceDateShift(page, 31_000);
    await page.waitForFunction(() => !document.getElementById("clipboard-toast"), null, { timeout: 5000 });
    {
        const clip = await getClipboardState(page);
        ok(clip.value === "", "wall-clock expiry automatically overwrote clipboard with '' and removed toast");
    }
    await restoreDateNow(page);

    // Desktop Copy Export Token via Menu.
    await page.click("#btn-more");
    await page.click('[data-action="copy-token"]');
    await modal(page, "Export token").waitFor();
    await page.waitForSelector("#clipboard-toast");
    {
        const toastText = await page.textContent("#clipboard-toast-text");
        const clip = await getClipboardState(page);
        ok(
            toastText.includes("Export token copied") && clip.value.startsWith("fake-token"),
            "Copy Export Token (desktop) uses 30s clipboard auto-clear toast"
        );
    }
    await clickModal(page, "Export token", "OK");
    await page.click("#btn-clipboard-clear");
    await page.waitForFunction(() => !document.getElementById("clipboard-toast"));
    ok((await getClipboardState(page)).value === "", "Export Token clipboard cleared via #btn-clipboard-clear");

    // clearClipboardOnLogout(): active sensitive clipboard copy is wiped and toast cleared on #btn-lock / logout.
    await page.click("#btn-pw-gen");
    await page.waitForSelector("#pwgen-output");
    const logoutPw = (await page.textContent("#pwgen-output")).trim();
    await page.click("#btn-pwgen-copy");
    await page.waitForSelector("#clipboard-toast");
    await page.click("#btn-pwgen-close");
    ok(
        logoutPw.length >= 8 &&
        (await getClipboardState(page)).value === logoutPw &&
        (await page.locator("#clipboard-toast").count()) === 1,
        "sensitive clipboard copy active with #clipboard-toast before #btn-lock"
    );

    // Leave Edit mode (note is clean) and click #btn-lock to trigger logout -> clearClipboardOnLogout().
    await page.click("#btn-edit-toggle");
    await page.click("#btn-lock");
    await page.waitForSelector("#login-btn");
    await page.waitForFunction(() => !document.getElementById("clipboard-toast") && window.__clipValue === "", null, { timeout: 5000 });
    {
        const clip = await getClipboardState(page);
        ok(
            clip.value === "" && (await page.locator("#clipboard-toast").count()) === 0,
            "clearClipboardOnLogout() wiped clipboard to '' and cleared #clipboard-toast on #btn-lock"
        );
    }

    // Log back in cleanly before Section 9.
    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    console.log("9. Non-extractable WebCrypto device wrapping key (IndexedDB v2) & Phase 1 legacy migration");
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("btn-trust-sync").disabled);
    await page.click("#btn-trust-sync");
    await status();
    await page.waitForFunction(() => !document.getElementById("btn-forget-device").hidden);
    await page.click("#set-cancel");
    await onMain(page);
    await status();

    const dumpV2 = await dumpVaultIdb(page);
    {
        const ki = dumpV2.device_key_info;
        ok(
            dumpV2.version >= 2 &&
            ki.exists && ki.isCryptoKey && ki.extractable === false &&
            ki.algorithm === "AES-GCM" && ki.exportRejected === true,
            "IndexedDB device_key['primary'] is a non-extractable AES-GCM CryptoKey (exportKey rejects)"
        );
        const rawMeta = dumpV2.device_meta[0] && dumpV2.device_meta[0].value;
        const rawMan = dumpV2.vault_manifest[0] && dumpV2.vault_manifest[0].value;
        const isWrapped = (b) => Boolean(b && typeof b === "object" && b.wrapped === true && typeof b.iv === "string" && b.iv.length > 0 && typeof b.ct === "string" && b.ct.length > 0);
        ok(
            isWrapped(rawMeta && rawMeta.configCipher) &&
            isWrapped(rawMeta && rawMeta.settingsCipher) &&
            isWrapped(rawMan && rawMan.cipher),
            "device_meta configCipher/settingsCipher and vault_manifest cipher are AES-GCM wrapped objects ({wrapped:true, iv, ct})"
        );
    }

    // Phase 1 legacy migration: write plain strings into IDB & clear device_key, then reload offline.
    {
        const secDriveFile = fileByName("sec-note");
        const matchedEntry = dumpV2.vault_entries.find((rec) => {
            try {
                return C.decryptData(rec.value.cipher, FP).includes("important edit");
            } catch (_) {
                return false;
            }
        });
        const legacyManifest = {
            schemaVersion: 1,
            syncedAt: Date.now(),
            totpEnabled: false,
            entries: [
                {
                    id: secDriveFile.id,
                    name: secDriveFile.name,
                    appProperties: secDriveFile.appProperties || null,
                    modifiedTime: secDriveFile.modifiedTime,
                    size: Number(secDriveFile.size),
                    md5Checksum: secDriveFile.md5Checksum,
                    cached: true,
                    skipReason: null,
                    localKey: matchedEntry.key,
                },
            ],
        };
        const legacyManifestCipher = C.encryptVerified(JSON.stringify(legacyManifest), FP);
        const plainConfigCipher = fileByName("config.json").content;
        const plainSettingsCipher = fileByName("settings.json").content;

        await page.evaluate(async ({ cfgStr, setStr, manStr }) => {
            const db = await new Promise((resolve, reject) => {
                const req = indexedDB.open("enotesmgr-vault");
                req.onsuccess = () => resolve(req.result);
                req.onerror = () => reject(req.error);
            });
            try {
                const tx = db.transaction(["device_meta", "vault_manifest", "device_key"], "readwrite");
                const done = new Promise((res, rej) => {
                    tx.oncomplete = res;
                    tx.onerror = () => rej(tx.error);
                    tx.onabort = () => rej(tx.error);
                });
                const meta = await new Promise((res, rej) => {
                    const g = tx.objectStore("device_meta").get("primary");
                    g.onsuccess = () => res(g.result);
                    g.onerror = () => rej(g.error);
                });
                meta.configCipher = cfgStr;
                meta.settingsCipher = setStr;
                tx.objectStore("device_meta").put(meta, "primary");
                tx.objectStore("vault_manifest").put({ cipher: manStr }, "primary");
                tx.objectStore("device_key").clear();
                await done;
            } finally {
                db.close();
            }
        }, { cfgStr: plainConfigCipher, setStr: plainSettingsCipher, manStr: legacyManifestCipher });

        drive.offline = true;
        drive.gisOffline = true;
        await page.reload();
        await page.waitForSelector("#mp-offline-badge");
        await unlockInput(page, MASTER_PW);
        await onMain(page);
        await status();
        await page.selectOption("#file-select", "sec-note");
        await status();
        ok(
            (await page.textContent("#editor")).includes("important edit"),
            "Phase 1 legacy plain-string IDB (configCipher/settingsCipher/vault_manifest.cipher) unlocks seamlessly offline"
        );

        // Re-sync online and verify IDB re-wraps cleanly with a fresh non-extractable device_key.
        drive.offline = false;
        drive.gisOffline = false;
        await page.click("#btn-sync-offline");
        await page.waitForFunction(
            () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
            null,
            { timeout: 15000 }
        );
        await status();
        const dumpMigrated = await dumpVaultIdb(page);
        ok(
            dumpMigrated.device_key_info.exists &&
            dumpMigrated.device_key_info.extractable === false &&
            dumpMigrated.device_meta[0].value.configCipher.wrapped === true &&
            dumpMigrated.vault_manifest[0].value.cipher.wrapped === true,
            "sync after Phase 1 legacy unlock upgrades IDB back to non-extractable wrapped blobs"
        );
    }

    console.log("10. Lost-phone revoke kill switch (device_epoch)");
    // Put context 1 into trusted offline mode (deviceEpoch === 0).
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    // Context 2 signs in online and clicks "Lost Phone? Revoke All Trusted Devices".
    drive.offline = false;
    drive.gisOffline = false;
    {
        const page2Errors = [];
        const page2 = await newPage(browser);
        page2.on("pageerror", (e) => page2Errors.push(e.message));
        await login(page2);
        await unlockInput(page2, MASTER_PW);
        await onMain(page2);
        await status(page2);

        await page2.click("#btn-settings");
        await page2.waitForFunction(() => !document.getElementById("btn-revoke-devices").disabled);
        await page2.click("#btn-revoke-devices");
        await clickModal(page2, "Revoke all trusted devices", "OK");
        const revPwdModal = modal(page2, "Enter your master password to continue");
        await revPwdModal.waitFor();
        await revPwdModal.locator("input[type=password]").fill(MASTER_PW);
        await clickModal(page2, "Enter your master password to continue", "Continue");
        await clickModal(page2, "Trusted devices revoked", "Done");

        const driveSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        ok(driveSettings.device_epoch === 1, `second session incremented Drive settings.json device_epoch to ${driveSettings.device_epoch}`);
        ok(page2.cspViolations.length === 0 && page2Errors.length === 0, "second context had zero CSP violations and zero pageerrors");
        await page2.context().close();
    }

    // Context 1 (trusted offline with deviceEpoch === 0) taps #btn-sync-offline -> revoked & wiped!
    await page.click("#btn-sync-offline");
    await modal(page, "This device was revoked from another session").waitFor({ timeout: 15000 });
    await clickModal(page, "This device was revoked from another session", "OK");
    await page.waitForSelector("#login-btn");
    ok(
        isVaultEmpty(await dumpVaultIdb(page)),
        "revoked offline context detected device_epoch mismatch, wiped IndexedDB, alerted, and logged out to Login"
    );

    console.log("11. In-app Change Master Password (Drive + trusted cache + existing Recovery Codes)");
    await login(page);
    await page.check("#mp-trust-device");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("btn-change-master-pwd").disabled);
    await page.click("#btn-change-master-pwd");

    const curPwdModal = modal(page, "Enter your master password to continue");
    await curPwdModal.waitFor();
    await curPwdModal.locator("input[type=password]").fill(MASTER_PW);
    await clickModal(page, "Enter your master password to continue", "Continue");

    const newPwdModal = modal(page, "Enter a new master password");
    await newPwdModal.waitFor();
    await newPwdModal.locator("input[type=password]").nth(0).fill(NEW_MASTER_PW);
    await newPwdModal.locator("input[type=password]").nth(1).fill(NEW_MASTER_PW);
    await clickModal(page, "Enter a new master password", "Change Password");
    await page.waitForFunction(() => {
        const s = document.querySelector(".status-overlay");
        return Boolean(s && s.style.display !== "none" && s.textContent.includes("Master password updated"));
    }, null, { timeout: 20000 });
    await status();

    {
        const newCfg = JSON.parse(C.decryptData(fileByName("config.json").content, NEW_MASTER_PW));
        let oldFailed = false;
        try { C.decryptData(fileByName("config.json").content, MASTER_PW); } catch (_) { oldFailed = true; }
        ok(
            newCfg.file_password === FP && oldFailed,
            "Drive config.json re-encrypted under NEW Master Password while preserving file_password (old password rejected)"
        );
    }

    // Reload offline: old Master Password fails, NEW Master Password unlocks local trusted cache!
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await page.waitForFunction(() => {
        const el = document.getElementById("mp-error");
        return Boolean(el && el.textContent.includes("Wrong master password"));
    });
    ok(true, "local trusted cache rejects old Master Password after Change Master Password");

    await unlockInput(page, NEW_MASTER_PW);
    await onMain(page);
    await status();
    await page.selectOption("#file-select", "sec-note");
    await status();
    ok((await page.textContent("#editor")).includes("important edit"), "local trusted cache unlocks with NEW Master Password and notes remain readable");

    // Verify existing Recovery Codes still work after Change Master Password!
    drive.offline = false;
    drive.gisOffline = false;
    await page.click("#btn-logout");
    await page.waitForSelector("#mp-google-signin");
    await page.click("#mp-google-signin");
    await page.waitForSelector("#login-btn");
    await login(page);
    await unlockInput(page, recoveryCodes[0]);
    await page.waitForSelector("#rmp-pwd", { timeout: 20000 });
    await page.fill("#rmp-pwd", FINAL_MASTER_PW);
    await page.fill("#rmp-pwd2", FINAL_MASTER_PW);
    await page.click("#rmp-reset");
    await clickModal(page, "Master password reset", "OK");
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, FINAL_MASTER_PW);
    await onMain(page);
    await status();
    await page.selectOption("#file-select", "sec-note");
    await status();
    ok((await page.textContent("#editor")).includes("important edit"), "existing Recovery Code still works after in-app Change Master Password and notes remain readable");

    console.log("12. CSP & runtime errors");
    ok(page.cspViolations.length === 0, "zero CSP violations" + (page.cspViolations.length ? ": " + page.cspViolations[0] : ""));
    ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors[0] : ""));

    await browser.close();
    finish();
})().catch((e) => {
    drive.offline = false;
    drive.gisOffline = false;
    drive.force401Next = false;
    drive.userEmail = DEFAULT_EMAIL;
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
