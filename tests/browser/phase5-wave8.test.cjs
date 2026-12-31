// Phase 5 Wave 8 end-to-end Playwright suite:
// Covers EVERY Wave 8 feature across happy paths, adversarial security paths,
// fault-injection paths, and narrow-mobile (360x700) + desktop (1280x800) viewports,
// asserting 0 pageerrors, 0 CSP violations, and 0 unexpected external network requests:
//
// 1. Single-Note "Structure as Login" Converter (Desktop 1280x800 & Mobile 360x700):
//    - Messy free-flowing bank note (prose, Website, Customer ID, masked Password,
//      Previous password, otpauth:// TOTP, customer-care phone, IFSC, embedded PNG, Help link)
//    - Pre-fill accuracy, Preserved Notes preview, .lc-pw-toggle eye, +Add / Remove entry
//    - Validation error (#lc-error) when all login inputs cleared; Cancel keeps note clean (dirty === false)
//    - Save as separate copy (#convert-save-copy checked) -> original byte-for-byte untouched + "<Name> (Login)" created
//    - Convert in place -> 100% of phone, IFSC, Previous password, embedded PNG, Help link preserved under Notes:,
//      AND Revision History Diff (#15) shows exact pre- vs post-conversion diff
//    - Binary PDF disables #btn-convert-login; Unlocked Sensitive Note preserves Sensitive: "yes" double encryption
//      with ZERO Sensitive plaintext in state.ramNoteTexts or raw IndexedDB; Offline Read-Only (Outbox OFF) disables
//      #btn-convert-login; Offline with Outbox ON converts & queues cleanly; Mobile 360x700 zero horizontal overflow
// 2. Batch "Scan & Convert Login Notes" Wizard (Happy + Error + Fault Injection):
//    - Mixed vault (2 unstructured normal login notes incl. 1 multi-login, 1 already-structured Login Template,
//      1 plain memo, 1 binary PDF, 1 locked Sensitive Note with bank login)
//    - Wizard surfaces ONLY the 2 unstructured normal login candidates ("Candidate 1 of 2") & skips locked Sensitive
//    - Fault injection: HTTP 500 on next PATCH -> #bc-error zero-secret error, stays on Candidate 1 without corruption
//    - Clear fault -> Apply advances to Candidate 2; Save as Copy + re-run Skip/Done mid-batch & #set-batch-convert-status
// 3. Smart #q=<domain> Search Inside eNotesMgr:
//    - #q=netbanking.hdfcbank.co.in immediately scrubs hash and lists BOTH exact-domain note first (.search-match-pill-domain)
//      AND title-only "HDFC Bank" note (.search-match-pill-title), while excluding locked Sensitive Notes & unrelated notes
// 4. Live Extension Bridge Security, Adversarial Rejection & Lock-Race Matrix (Real window.postMessage):
//    - ENOTESMGR_BRIDGE_HELLO -> 128-bit nonce ACK & live #set-ext-bridge-status === "Connected"
//    - QUERY_MATCHES metadata-only audit (ZERO passwords, ZERO TOTP Base32 seeds, ZERO raw HTML; domain before title;
//      locked Sensitive Note absent)
//    - Adversarial rejections: wrong/missing nonce (invalid_nonce), phishing lookalike (domain_mismatch),
//      title-only without allowTitleMatch (title_match_not_confirmed) vs with allowTitleMatch: true (succeeds),
//      exact-domain FETCH_CREDENTIAL returns live RFC 6238 6-digit totpCode without raw Base32 seed
//    - Settings Kill Switch (#set-ext-bridge-enabled): immediate ENOTESMGR_VAULT_LOCKED, settings.json
//      extension_bridge_disabled: true, QUERY_MATCHES rejected (bridge_disabled); re-enable omits key & restores bridge
//    - Mid-Dropdown Lock Race: query matchId -> Lock/Logout -> synchronous ENOTESMGR_VAULT_LOCKED & immediate
//      FETCH_CREDENTIAL fails cleanly with zero secrets
// 5. Real Chromium inline-suggest.js + Closed Shadow DOM + Difficult Bank Forms + Honeypots + Cross-Origin Iframe
//    + 2FA 30s Clipboard Auto-Clear Race + Per-Site Mute + Side Panel E2E:
//    - Local mock bank server bridged live into the unlocked eNotesMgr tab's real extensionBridge.js
//    - Closed Shadow DOM verified (host.shadowRoot === null to bank JS); zero silent autofill before click
//    - Standard bank form with 4 honeypots (display:none, visibility:hidden, opacity:0, 0x0 clipped) + React/Angular
//      input/change counters -> click exact-domain fills ONLY visible inputs, fires input+change, all 4 honeypots "",
//      copies live 6-digit TOTP, renders closed Shadow-DOM toast
//    - 2FA 30s clipboard auto-clear race: clears when unchanged, NEVER clobbers "unrelated-user-text"
//    - Cross-origin <iframe> running inline-suggest.js aborts immediately (window.top !== window, zero Shadow-DOM host)
//    - 2-step email/Customer-ID-first bank form (Step 1 username -> Step 2 revealed password + 2FA copy)
//    - Locked vault CTA ("Unlock eNotesMgr to see logins" -> fires OPEN_OR_FOCUS_VAULT, zero credentials)
//    - Per-site mute ("Pause on this site" -> persists mutedDomains, removes badge)
//    - Real Side Panel (chrome-extension/sidepanel/sidepanel.html) auto-suggestions, 1-click Fill (FILL_FROM_PANEL),
//      and instant VAULT_LOCKED wipe of rendered list & manual password input
// 6. Settings PC Extension .zip Download & 5-Step Install Guide (Desktop 1280x800 & Mobile 360x700):
//    - Fetch ./downloads/eNotesMgr-Companion-Chrome.zip -> HTTP 200, PK\x03\x04 ZIP header, > 10 KB, SHA-256 disk parity
//    - Settings displays #btn-download-ext-zip, #set-ext-install-steps (5 <li>), #set-ext-bridge-status,
//      #set-ext-bridge-enabled with zero horizontal overflow on both Desktop 1280x800 and Mobile 360x700
// 7. Global Integrity Audit (0 pageerrors, 0 CSP violations, 0 unexpected external requests, locked files & branding)
//
// Usage: node phase5-wave8.test.cjs [baseUrl]   (normally via ../run-all.mjs)

const http = require("http");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs");

const ROOT = path.join(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "chrome-extension");
const ZIP_DISK_PATH = path.join(ROOT, "www", "downloads", "eNotesMgr-Companion-Chrome.zip");

const MASTER_PW = "Wave8Master!2026";
const SENS_PW = "SensWave8!9999";
const DEFAULT_EMAIL = "tester@gmail.com";
const TEST_TOTP_SECRET = "JBSWY3DPEHPK3PXP";
const PRE_FEATURE_COMMIT = "0c53ab1";

const MOCK_BANK_HOST = "netbanking.hdfcbank.co.in";
const MOCK_BANK_ORIGIN = `https://${MOCK_BANK_HOST}`;
const MOCK_IFRAME_HOST = "ads.thirdparty.test";
const MOCK_IFRAME_ORIGIN = `https://${MOCK_IFRAME_HOST}`;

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

const MIME_BY_EXT = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
};

function startMockBankAndExtServer(fs) {
    const inlineSuggestCode = fs.readFileSync(path.join(EXT_DIR, "content", "inline-suggest.js"), "utf8");

    const bankStandardHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HDFC NetBanking Mock Login</title>
  <style>
    body { font-family: system-ui, sans-serif; padding: 28px; background: #f8fafc; }
    .login-card { max-width: 420px; padding: 20px; background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; }
    label { display: block; margin-top: 12px; font-weight: 600; font-size: 13px; }
    input.visible-field { display: block; width: 320px; height: 38px; padding: 6px 10px; margin-top: 4px; font-size: 14px; }
    .hp-display-none { display: none; }
    .hp-vis-hidden { visibility: hidden; width: 200px; height: 32px; }
    .hp-opacity-zero { opacity: 0; width: 200px; height: 32px; }
    .hp-clipped { position: absolute; clip: rect(0px, 0px, 0px, 0px); width: 1px; height: 1px; overflow: hidden; border: 0; padding: 0; }
    iframe { margin-top: 24px; width: 360px; height: 150px; border: 1px solid #94a3b8; }
  </style>
</head>
<body>
  <div class="login-card">
    <h1>HDFC NetBanking</h1>
    <form id="bank-login-form" autocomplete="on">
      <!-- 4 honeypot traps placed BEFORE the real visible login inputs -->
      <input id="hp-display-none" name="username" type="text" class="hp-display-none" autocomplete="username" />
      <input id="hp-visibility-hidden" name="user_trap" type="text" class="hp-vis-hidden" autocomplete="username" />
      <input id="hp-opacity-zero" name="pass_trap" type="password" class="hp-opacity-zero" autocomplete="current-password" />
      <input id="hp-clipped" name="clipped_trap" type="password" class="hp-clipped" autocomplete="current-password" />

      <label for="bank-username">Customer ID / Username</label>
      <input id="bank-username" name="customerId" type="text" class="visible-field" autocomplete="username" placeholder="Enter Customer ID" />

      <label for="bank-password">Password / IPIN</label>
      <input id="bank-password" name="ipin" type="password" class="visible-field" autocomplete="current-password" placeholder="Enter Password" />

      <button id="bank-submit" type="button" style="margin-top:14px;">Login</button>
    </form>
  </div>

  <iframe id="xorigin-frame" src="${MOCK_IFRAME_ORIGIN}/iframe-trap.html" title="Third-party frame"></iframe>

  <script src="/bank-standard-client.js"></script>
  <script src="/inline-suggest.js"></script>
</body>
</html>`;

    const bankStandardClientJs = `
window.__inputEvents = { user: 0, pass: 0 };
window.__changeEvents = { user: 0, pass: 0 };
const uEl = document.getElementById("bank-username");
const pEl = document.getElementById("bank-password");
uEl.addEventListener("input", () => { window.__inputEvents.user++; });
uEl.addEventListener("change", () => { window.__changeEvents.user++; });
pEl.addEventListener("input", () => { window.__inputEvents.pass++; });
pEl.addEventListener("change", () => { window.__changeEvents.pass++; });
`;

    const bankTwoStepHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HDFC 2-Step NetBanking</title>
  <style>
    body { font-family: system-ui, sans-serif; padding: 28px; }
    input.visible-field { display: block; width: 320px; height: 38px; padding: 6px 10px; margin-top: 6px; font-size: 14px; }
  </style>
</head>
<body>
  <h1>HDFC 2-Step Login</h1>
  <form id="twostep-form">
    <div id="step1-box">
      <label for="step1-user">Customer ID</label>
      <input id="step1-user" name="customer_id" type="text" class="visible-field" autocomplete="username" placeholder="Customer ID" />
      <button id="btn-next-step" type="button" style="margin-top:10px;">Continue</button>
    </div>
    <div id="step2-box" style="display:none;"></div>
  </form>
  <script src="/bank-2step-client.js"></script>
  <script src="/inline-suggest.js"></script>
</body>
</html>`;

    const bankTwoStepClientJs = `
document.getElementById("btn-next-step").addEventListener("click", () => {
  document.getElementById("step1-box").style.display = "none";
  const box = document.getElementById("step2-box");
  box.style.display = "block";
  const lbl = document.createElement("label");
  lbl.setAttribute("for", "step2-pass");
  lbl.textContent = "Password";
  const pw = document.createElement("input");
  pw.id = "step2-pass";
  pw.name = "password";
  pw.type = "password";
  pw.className = "visible-field";
  pw.setAttribute("autocomplete", "current-password");
  box.append(lbl, pw);
});
`;

    const iframeTrapHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Cross-Origin Iframe Trap</title>
  <style>
    body { font-family: system-ui, sans-serif; padding: 10px; }
    input { display: block; width: 220px; height: 30px; margin-bottom: 6px; }
  </style>
</head>
<body>
  <form id="iframe-form">
    <input id="iframe-user" name="username" type="text" autocomplete="username" placeholder="Iframe user" />
    <input id="iframe-pass" name="password" type="password" autocomplete="current-password" placeholder="Iframe pass" />
  </form>
  <script src="/inline-suggest.js"></script>
</body>
</html>`;

    const serveAsset = (pathname) => {
        if (pathname === "/bank-standard.html") return { status: 200, type: "text/html; charset=utf-8", body: bankStandardHtml };
        if (pathname === "/bank-standard-client.js") return { status: 200, type: "application/javascript; charset=utf-8", body: bankStandardClientJs };
        if (pathname === "/bank-2step.html") return { status: 200, type: "text/html; charset=utf-8", body: bankTwoStepHtml };
        if (pathname === "/bank-2step-client.js") return { status: 200, type: "application/javascript; charset=utf-8", body: bankTwoStepClientJs };
        if (pathname === "/iframe-trap.html") return { status: 200, type: "text/html; charset=utf-8", body: iframeTrapHtml };
        if (pathname === "/inline-suggest.js") return { status: 200, type: "application/javascript; charset=utf-8", body: inlineSuggestCode };
        if (pathname.startsWith("/ext/")) {
            const rel = pathname.slice("/ext/".length).replace(/^\/+/, "");
            const full = path.resolve(EXT_DIR, rel);
            if (!full.startsWith(EXT_DIR + path.sep) || !fs.existsSync(full) || !fs.statSync(full).isFile()) {
                return { status: 404, type: "text/plain", body: "Not found" };
            }
            const ext = path.extname(full).toLowerCase();
            return {
                status: 200,
                type: MIME_BY_EXT[ext] || "application/octet-stream",
                body: fs.readFileSync(full),
            };
        }
        return { status: 404, type: "text/plain", body: "Not found" };
    };

    return new Promise((resolve, reject) => {
        const server = http.createServer((req, res) => {
            const u = new URL(req.url, "http://127.0.0.1");
            const asset = serveAsset(u.pathname);
            res.writeHead(asset.status, {
                "Content-Type": asset.type,
                "Cache-Control": "no-store",
            });
            res.end(asset.body);
        });
        server.on("error", reject);
        server.listen(0, "127.0.0.1", () => {
            const { port } = server.address();
            resolve({
                server,
                origin: `http://127.0.0.1:${port}`,
                serveAsset,
                close: () => new Promise((r) => server.close(() => r())),
            });
        });
    });
}

(async () => {
    let ownedServer = null;
    if (!process.argv[2]) {
        const { startServer } = await import(pathToFileURL(path.join(ROOT, "tests/lib/serve.mjs")).href);
        ownedServer = await startServer({ root: ROOT, dir: path.join(ROOT, "www") });
        process.argv[2] = ownedServer.url;
    }

    const {
        chromium, fs, BASE, drive, folderByName, driveRoute, gisRoute,
        ok, finish, modal, clickModal, login, unlockInput, onMain,
    } = require("./lib/harness.cjs");

    const baseOrigin = new URL(BASE).origin;
    const mockServer = await startMockBankAndExtServer(fs);

    let failNextDrivePatch = false;

    const cleanup = async () => {
        drive.offline = false;
        drive.gisOffline = false;
        drive.userEmail = DEFAULT_EMAIL;
        drive.displayName = "Test User";
        drive.failSettingsDownload = false;
        failNextDrivePatch = false;
        global.slowDownloads = null;
        global.failConfigWrite = false;
        global.failUploads = false;
        try { await mockServer.close(); } catch (_) {}
        if (ownedServer && ownedServer.proc) {
            try { ownedServer.proc.kill(); } catch (_) {}
            ownedServer = null;
        }
    };

    try {
        globalThis.__CRYPTO_WASM_BYTES__ = fs
            .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
            .toString("base64");
        const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
        await C.cryptoReady;
        const TOTP = await import(pathToFileURL(path.join(ROOT, "www/js/lib/totp.js")).href);
        const SN = await import(pathToFileURL(path.join(ROOT, "www/js/lib/sensitiveNote.js")).href);
        const LP = await import(pathToFileURL(path.join(ROOT, "www/js/lib/loginParser.js")).href);
        const TPL = await import(pathToFileURL(path.join(ROOT, "www/js/lib/templates.js")).href);

        const browser = await chromium.launch();
        const allPageErrors = [];
        const allCspViolations = [];
        const unexpectedExternalRequests = [];

        const isAllowedUrl = (rawUrl) => {
            if (!rawUrl || rawUrl.startsWith("data:") || rawUrl.startsWith("blob:") || rawUrl.startsWith("about:")) {
                return true;
            }
            try {
                const u = new URL(rawUrl);
                if (u.origin === baseOrigin) return true;
                if (u.origin === mockServer.origin) return true;
                if (u.origin === MOCK_BANK_ORIGIN) return true;
                if (u.origin === MOCK_IFRAME_ORIGIN) return true;
                if (u.href.startsWith("https://accounts.google.com/gsi/client")) return true;
                if (u.origin === "https://www.googleapis.com") return true;
                return false;
            } catch (_) {
                return false;
            }
        };

        const createRoutedContext = async (opts = {}) => {
            const ctx = await browser.newContext({ acceptDownloads: true, ...opts });
            await ctx.route("**/*", async (route) => {
                const req = route.request();
                const url = req.url();
                if (url.startsWith("https://accounts.google.com/gsi/client")) {
                    return gisRoute(route);
                }
                if (url.startsWith("https://www.googleapis.com/")) {
                    if (
                        failNextDrivePatch &&
                        req.method() === "PATCH" &&
                        new URL(url).pathname.startsWith("/upload/drive/v3/files/")
                    ) {
                        failNextDrivePatch = false;
                        return route.fulfill({
                            status: 500,
                            contentType: "application/json",
                            body: JSON.stringify({ error: { code: 500, message: "Injected Wave 8 PATCH failure" } }),
                        });
                    }
                    return driveRoute(route);
                }
                if (url.startsWith(MOCK_BANK_ORIGIN + "/") || url.startsWith(MOCK_IFRAME_ORIGIN + "/")) {
                    const u = new URL(url);
                    const asset = mockServer.serveAsset(u.pathname);
                    return route.fulfill({
                        status: asset.status,
                        contentType: asset.type,
                        body: asset.body,
                    });
                }
                if (!isAllowedUrl(url)) {
                    unexpectedExternalRequests.push(`${req.method()} ${url}`);
                    return route.abort("blockedbyclient");
                }
                return route.continue();
            });

            await ctx.addInitScript(() => {
                if (window.__clipSpyInstalled) return;
                window.__clipSpyInstalled = true;
                window.__clipWrites = [];
                window.__clipValue = "";
                const stub = {
                    async writeText(val) {
                        const s = val == null ? "" : String(val);
                        window.__clipWrites.push(s);
                        window.__clipValue = s;
                    },
                    async readText() {
                        return window.__clipValue;
                    },
                };
                try {
                    Object.defineProperty(navigator, "clipboard", {
                        configurable: true,
                        get: () => stub,
                    });
                } catch (_) {
                    navigator.clipboard = stub;
                }
                window.__cspEvents = [];
                document.addEventListener("securitypolicyviolation", (ev) => {
                    window.__cspEvents.push(`${ev.violatedDirective}: ${ev.blockedURI || "inline"}`);
                });
            });
            return ctx;
        };

        const openPage = async (ctx, url = BASE) => {
            const page = await ctx.newPage();
            page.on("pageerror", (e) => allPageErrors.push(`[${url}] ${e.message}`));
            page.on("console", (msg) => {
                const txt = msg.text();
                if (/Content Security Policy/i.test(txt)) allCspViolations.push(`[${url}] ${txt}`);
            });
            await page.goto(url);
            return page;
        };

        const collectPageCspEvents = async (page) => {
            try {
                const evs = await page.evaluate(() => window.__cspEvents || []);
                for (const ev of evs) allCspViolations.push(ev);
            } catch (_) {}
        };

        const waitStatus = (page) =>
            page.waitForFunction(() => {
                const s = document.querySelector(".status-overlay");
                return !s || s.hidden || getComputedStyle(s).display === "none";
            }, { timeout: 25000 });

        const fileByName = (n) => [...drive.values()].find((f) => f.name === n);
        const getFilePassword = () =>
            JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
        const readDriveSettings = () => {
            const sf = fileByName("settings.json");
            return sf ? JSON.parse(C.decryptData(sf.content, getFilePassword())) : null;
        };
        const decryptNormalNote = (name) => {
            const f = fileByName(name);
            return f ? C.decryptData(f.content, getFilePassword()) : null;
        };
        const seedDriveNote = (name, html, { sensitive = false, notePw = SENS_PW, fileType = "richtext" } = {}) => {
            const fp = getFilePassword();
            const entriesFolder = folderByName("Entries");
            const payload = sensitive ? SN.wrapSensitive(C.encryptVerified(html, notePw)) : html;
            const cipher = C.encryptData(payload, fp);
            const id = "seed_" + crypto.randomBytes(6).toString("hex");
            const stamp = "2026-12-28T10:00";
            const appProperties = {
                DateTimeCreated: stamp,
                DateTimeModified: stamp,
                CreationMethod: fileType === "richtext" ? "new" : "app",
                FileType: fileType,
                ...(sensitive ? { Sensitive: "yes" } : {}),
            };
            const modifiedTime = new Date().toISOString();
            const size = String(Buffer.byteLength(cipher, "utf8"));
            const rec = {
                id,
                name,
                mimeType: "text/plain",
                parents: [entriesFolder.id],
                appProperties,
                content: cipher,
                modifiedTime,
                size,
                md5Checksum: crypto.createHash("md5").update(cipher, "utf8").digest("hex"),
                revisions: [{ id: "rev-1", modifiedTime, size, content: cipher }],
            };
            drive.set(id, rec);
            return rec;
        };

        const setupAccount = async (page, { trust = false } = {}) => {
            await login(page);
            await page.waitForSelector("#su-pwd", { timeout: 25000 });
            if (trust) await page.check("#setup-trust-device");
            await page.fill("#su-pwd", MASTER_PW);
            await page.fill("#su-pwd2", MASTER_PW);
            await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
            await clickModal(page, "Recovery codes downloaded", "I've saved them");
            await onMain(page);
            await waitStatus(page);
        };

        const createNoteViaUi = async (page, name, html) => {
            await page.click("#tb-new");
            const m = modal(page, "Enter a name");
            await m.waitFor();
            await m.locator("input").fill(name);
            await clickModal(page, "Enter a name", "OK");
            await waitStatus(page);
            await page.waitForFunction((n) => document.getElementById("file-select").value === n, name);
            if (html) {
                await page.evaluate((h) => {
                    const ed = document.getElementById("editor");
                    ed.innerHTML = h;
                    ed.dispatchEvent(new Event("input", { bubbles: true }));
                }, html);
                await page.click("#tb-save");
                await waitStatus(page);
            }
        };

        const openNote = async (page, name) => {
            await page.selectOption("#file-select", name);
            if (await modal(page, "Unsaved changes").count()) {
                await clickModal(page, "Unsaved changes", "Discard");
            }
            await page.waitForFunction((n) => document.getElementById("file-select").value === n, name);
            await waitStatus(page);
        };

        const logoutToUnlock = async (page) => {
            await page.click("#btn-logout");
            await page.waitForSelector("#mp-input, #login-btn");
        };

        const reunlockVault = async (page) => {
            await page.waitForSelector("#mp-input, #login-btn");
            if (await page.locator("#login-btn").count()) {
                await login(page);
            }
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatus(page);
        };

        const dumpAllIndexedDbText = async (page) => {
            return page.evaluate(async () => {
                const db = await new Promise((resolve, reject) => {
                    const req = indexedDB.open("enotesmgr-vault");
                    req.onsuccess = () => resolve(req.result);
                    req.onerror = () => reject(req.error);
                });
                try {
                    const names = Array.from(db.objectStoreNames);
                    const chunks = [];
                    for (const storeName of names) {
                        const rows = await new Promise((resolve) => {
                            try {
                                const tx = db.transaction(storeName, "readonly");
                                const st = tx.objectStore(storeName);
                                const out = [];
                                const curReq = st.openCursor();
                                curReq.onsuccess = (ev) => {
                                    const cur = ev.target.result;
                                    if (!cur) return resolve(out);
                                    try {
                                        out.push(JSON.stringify(cur.value));
                                    } catch (_) {
                                        out.push(String(cur.value));
                                    }
                                    cur.continue();
                                };
                                curReq.onerror = () => resolve(out);
                            } catch (_) {
                                resolve([]);
                            }
                        });
                        chunks.push(`${storeName}:${rows.join(",")}`);
                    }
                    return chunks.join("\n");
                } finally {
                    db.close();
                }
            });
        };

        // ====================================================================
        // 1. Single-Note "Structure as Login" Converter (Desktop + Mobile)
        // ====================================================================
        console.log("\n=== 1. Single-Note 'Structure as Login' Converter (Happy + Error + Edge + Mobile) ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            const pngDataUrl = `data:${M.MEDIA["picture.png"].mime};base64,${M.MEDIA["picture.png"].b64}`;
            const messyBankHtml = [
                "<div>Primary netbanking details for daily transfers and bill payments.</div>",
                "<div>Website: hdfcbank.co.in</div>",
                "<div>Customer ID: alice_hdfc</div>",
                "<div>Password: ||BankPass#42||</div>",
                "<div>Previous password (2026-01-01): ||OldBankPass#11||</div>",
                `<div>otpauth://totp/HDFC:alice?secret=${TEST_TOTP_SECRET}&amp;issuer=HDFC</div>`,
                "<div>Customer care: 1800-123-4567</div>",
                "<div>IFSC: HDFC0001234</div>",
                `<div><img src="${pngDataUrl}" alt="Card Scan" /></div>`,
                '<div><a href="https://hdfcbank.co.in/help">Help</a></div>',
            ].join("");

            await createNoteViaUi(page, "Messy HDFC Note", messyBankHtml);
            await createNoteViaUi(page, "Other Clean Note", "<div>Just a plain memo for switching.</div>");
            await openNote(page, "Messy HDFC Note");

            const origDriveCipher = fileByName("Messy HDFC Note").content;
            const origDriveHtml = decryptNormalNote("Messy HDFC Note");

            // Open Note Info -> Structure as Login
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");

            const prefill = await page.evaluate(() => {
                const modalEl = document.getElementById("login-convert-modal");
                const card = modalEl.querySelector(".lc-entry-card");
                const pw = card.querySelector(".lc-password");
                return {
                    cardCount: modalEl.querySelectorAll(".lc-entry-card").length,
                    website: card.querySelector(".lc-website").value,
                    username: card.querySelector(".lc-username").value,
                    password: pw.value,
                    pwType: pw.type,
                    totp: card.querySelector(".lc-totp").value,
                    notesPreview: document.getElementById("lc-notes-preview").textContent || "",
                };
            });

            ok(
                prefill.cardCount === 1 &&
                    prefill.website.includes("hdfcbank.co.in") &&
                    prefill.username === "alice_hdfc" &&
                    prefill.password === "BankPass#42" &&
                    prefill.pwType === "password" &&
                    prefill.totp.includes(TEST_TOTP_SECRET),
                `1a. #login-convert-modal pre-fills Website (${prefill.website}), Username (${prefill.username}), masked Password, & TOTP`
            );
            ok(
                prefill.notesPreview.includes("1800-123-4567") &&
                    prefill.notesPreview.includes("HDFC0001234") &&
                    prefill.notesPreview.includes("2026-01-01") &&
                    prefill.notesPreview.includes("Embedded image") &&
                    prefill.notesPreview.includes("Help"),
                "1b. #lc-notes-preview shows preserved customer-care phone, IFSC, Previous password, embedded PNG, and Help link"
            );

            // Toggle .lc-pw-toggle eye
            await page.click("#login-convert-modal .lc-pw-toggle");
            const pwRevealed = await page.evaluate(() => ({
                type: document.querySelector("#login-convert-modal .lc-password").type,
                pressed: document.querySelector("#login-convert-modal .lc-pw-toggle").getAttribute("aria-pressed"),
            }));
            await page.click("#login-convert-modal .lc-pw-toggle");
            const pwHiddenAgain = await page.evaluate(() => ({
                type: document.querySelector("#login-convert-modal .lc-password").type,
                pressed: document.querySelector("#login-convert-modal .lc-pw-toggle").getAttribute("aria-pressed"),
            }));
            ok(
                pwRevealed.type === "text" && pwRevealed.pressed === "true" &&
                    pwHiddenAgain.type === "password" && pwHiddenAgain.pressed === "false",
                "1c. .lc-pw-toggle toggles password visibility text <-> password cleanly with aria-pressed"
            );

            // + Add another login & Remove
            await page.click("#btn-lc-add-entry");
            const afterAddCount = await page.locator("#login-convert-modal .lc-entry-card").count();
            await page.locator("#login-convert-modal .lc-entry-card").nth(1).locator(".lc-remove-entry").click();
            const afterRemoveCount = await page.locator("#login-convert-modal .lc-entry-card").count();
            ok(
                afterAddCount === 2 && afterRemoveCount === 1,
                `1d. #btn-lc-add-entry adds 2nd card (${afterAddCount}) and .lc-remove-entry removes it cleanly (${afterRemoveCount})`
            );

            // Negative: Clear all login inputs and click Apply -> #lc-error validation error
            await page.evaluate(() => {
                const card = document.querySelector("#login-convert-modal .lc-entry-card");
                for (const sel of [".lc-label", ".lc-website", ".lc-username", ".lc-password", ".lc-totp"]) {
                    const el = card.querySelector(sel);
                    if (el) el.value = "";
                }
            });
            await page.click("#btn-lc-apply");
            const emptyErr = await page.evaluate(() => ({
                open: Boolean(document.getElementById("login-convert-modal")?.open),
                hidden: document.getElementById("lc-error")?.hidden,
                text: document.getElementById("lc-error")?.textContent?.trim() || "",
            }));
            ok(
                emptyErr.open && !emptyErr.hidden && emptyErr.text.length > 0,
                `1e. Negative: clearing all login inputs shows #lc-error validation error ("${emptyErr.text}")`
            );

            // Negative: Cancel leaves note clean (dirty === false)
            await page.click("#btn-lc-cancel");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await page.selectOption("#file-select", "Other Clean Note");
            await page.waitForTimeout(150);
            const dirtyModalCount = await modal(page, "Unsaved changes").count();
            await page.waitForFunction(() => document.getElementById("file-select").value === "Other Clean Note");
            await waitStatus(page);
            ok(
                dirtyModalCount === 0 && fileByName("Messy HDFC Note").content === origDriveCipher,
                "1f. Negative: Cancel closes modal without marking note dirty or modifying Drive"
            );

            // Save as separate copy (#convert-save-copy checked)
            await openNote(page, "Messy HDFC Note");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");
            await page.check("#convert-save-copy");
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const copyName = "Messy HDFC Note (Login)";
            const copyDriveFile = fileByName(copyName);
            const copySelected = await page.evaluate(() => document.getElementById("file-select").value);
            const copyDecrypted = decryptNormalNote(copyName);
            ok(
                fileByName("Messy HDFC Note").content === origDriveCipher &&
                    decryptNormalNote("Messy HDFC Note") === origDriveHtml &&
                    Boolean(copyDriveFile) &&
                    copySelected === copyName &&
                    LP.isAlreadyStructuredLogin(copyDecrypted),
                `1g. Save as separate copy keeps original byte-for-byte untouched AND creates structured "${copyName}"`
            );

            // Reopen original note -> convert in place (#convert-save-copy unchecked)
            await openNote(page, "Messy HDFC Note");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");
            const saveCopyDefaultUnchecked = await page.evaluate(
                () => document.getElementById("convert-save-copy").checked === false
            );
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const convertedHtml = decryptNormalNote("Messy HDFC Note");
            const editorInspect = await page.evaluate(() => {
                const ed = document.getElementById("editor");
                const img = ed.querySelector("img");
                const helpLink = Array.from(ed.querySelectorAll("a")).find(
                    (a) => a.getAttribute("href") === "https://hdfcbank.co.in/help"
                );
                return {
                    html: ed.innerHTML,
                    text: ed.innerText || ed.textContent || "",
                    imgSrc: img ? img.getAttribute("src") : "",
                    helpText: helpLink ? helpLink.textContent.trim() : "",
                };
            });

            ok(
                saveCopyDefaultUnchecked && LP.isAlreadyStructuredLogin(convertedHtml),
                "1h. Convert in place saves clean structured Login Template HTML"
            );
            const notesIdx = convertedHtml.indexOf("Notes:");
            const notesTail = notesIdx >= 0 ? convertedHtml.slice(notesIdx) : "";
            ok(
                notesIdx >= 0 &&
                    notesTail.includes("1800-123-4567") &&
                    notesTail.includes("HDFC0001234") &&
                    notesTail.includes("Previous password (2026-01-01)") &&
                    notesTail.includes("OldBankPass#11") &&
                    notesTail.includes(M.MEDIA["picture.png"].b64) &&
                    notesTail.includes("https://hdfcbank.co.in/help") &&
                    editorInspect.imgSrc.includes(M.MEDIA["picture.png"].b64) &&
                    editorInspect.helpText === "Help",
                "1i. Convert in place preserves 100% of phone, IFSC, Previous password, embedded PNG, and Help link verbatim under Notes:"
            );

            // Revision History Diff (#15): pre-conversion vs post-conversion diff
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-info-revisions");
            await page.click("#btn-info-revisions");
            await page.waitForSelector(".revisions-list .revision-row");
            const revCount = await page.locator(".revisions-list .revision-row").count();
            // index 0 is Latest (post-conversion), index 1 is pre-conversion
            await page.locator(".revisions-list .revision-row").nth(1).click();
            await page.waitForSelector("#rev-tab-diff");
            await page.click("#rev-tab-diff");
            await page.waitForSelector("#revision-diff:not([hidden])");
            const diffInfo = await page.evaluate(() => {
                const pane = document.getElementById("revision-diff");
                return {
                    adds: pane.querySelectorAll(".diff-line-add").length,
                    dels: pane.querySelectorAll(".diff-line-del").length,
                    text: pane.textContent || "",
                };
            });
            await clickModal(page, "Saved", "Close");
            ok(
                revCount >= 2 && diffInfo.adds > 0 && diffInfo.dels > 0 && diffInfo.text.includes("Username:"),
                `1j. Revision History Diff (#15) shows exact pre- vs post-conversion diff (revs=${revCount}, +${diffInfo.adds}/-${diffInfo.dels})`
            );

            // Negative: Binary PDF note disables #btn-convert-login
            await page.setInputFiles("#hidden-upload", {
                name: "statement.pdf",
                mimeType: M.MEDIA["doc.pdf"].mime,
                buffer: M.MEDIA["doc.pdf"].bytes,
            });
            await page.waitForFunction(() => document.getElementById("file-select").value === "statement.pdf");
            await waitStatus(page);
            await page.waitForSelector("#btn-media-info");
            await page.click("#btn-media-info");
            await page.waitForSelector("#btn-convert-login");
            const pdfConvertDisabled = await page.evaluate(
                () => document.getElementById("btn-convert-login").disabled === true
            );
            await clickModal(page, "Note Info & Actions", "Close");
            ok(pdfConvertDisabled, "1k. Negative: binary PDF note disables #btn-convert-login in Note Info");

            // Unlocked Sensitive Note converts cleanly, preserving Sensitive: "yes" double encryption
            // AND leaking ZERO Sensitive plaintext into state.ramNoteTexts or raw IndexedDB!
            await page.click("#tb-new-sensitive");
            const sensNameModal = modal(page, "Enter a name");
            await sensNameModal.waitFor();
            await sensNameModal.locator("input").fill("Sens Bank Note");
            await clickModal(page, "Enter a name", "OK");
            const sensPwModal = modal(page, "password");
            await sensPwModal.waitFor();
            const sensInputs = sensPwModal.locator('input[type="password"]');
            await sensInputs.nth(0).fill(SENS_PW);
            await sensInputs.nth(1).fill(SENS_PW);
            await sensPwModal.locator(".modal-actions button", { hasText: /OK|Create|Set/i }).first().click();
            await waitStatus(page);
            await page.waitForFunction(() => document.getElementById("file-select").value === "Sens Bank Note");

            await page.evaluate(() => {
                const ed = document.getElementById("editor");
                ed.innerHTML =
                    "<div>Website: sensbank.co.in</div><div>Username: sens_alice</div><div>Password: ||SensPass#99||</div><div>Branch secret code: BR-7744</div>";
                ed.dispatchEvent(new Event("input", { bubbles: true }));
            });
            await page.click("#tb-save");
            await waitStatus(page);

            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            const sensBtnEnabled = await page.evaluate(
                () => document.getElementById("btn-convert-login").disabled === false
            );
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const sensFile = fileByName("Sens Bank Note");
            const sensOuterDecrypted = C.decryptData(sensFile.content, getFilePassword());
            const sensInnerDecrypted = SN.isSensitiveContent(sensOuterDecrypted)
                ? C.decryptData(SN.unwrapSensitive(sensOuterDecrypted), SENS_PW)
                : "";
            const ramLeakCheck = await page.evaluate(async () => {
                const { state } = await import("./js/state.js");
                const dump = state.ramNoteTexts ? Array.from(state.ramNoteTexts.values()).join("\n") : "";
                return {
                    hasPass: dump.includes("SensPass#99"),
                    hasUser: dump.includes("sens_alice"),
                    hasBranch: dump.includes("BR-7744"),
                };
            });

            ok(
                sensBtnEnabled &&
                    sensFile.appProperties?.Sensitive === "yes" &&
                    SN.isSensitiveContent(sensOuterDecrypted) &&
                    !sensOuterDecrypted.includes("SensPass#99") &&
                    LP.isAlreadyStructuredLogin(sensInnerDecrypted) &&
                    sensInnerDecrypted.includes("SensPass#99") &&
                    sensInnerDecrypted.includes("BR-7744"),
                '1l. Unlocked Sensitive Note converts cleanly while preserving Sensitive: "yes" double encryption & extra notes'
            );
            ok(
                !ramLeakCheck.hasPass && !ramLeakCheck.hasUser && !ramLeakCheck.hasBranch,
                "1m. Converted Sensitive Note leaks ZERO plaintext into state.ramNoteTexts"
            );

            // Trust device & verify raw IndexedDB has ZERO Sensitive plaintext
            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.click("#btn-trust-sync");
            await waitStatus(page);
            const idbDump = await dumpAllIndexedDbText(page);
            ok(
                !idbDump.includes("SensPass#99") && !idbDump.includes("sens_alice") && !idbDump.includes("BR-7744"),
                "1n. Raw IndexedDB ('enotesmgr-vault') contains ZERO Sensitive Note plaintext after conversion & sync"
            );
            await page.click("#set-cancel");
            await onMain(page);
            await waitStatus(page);

            // Offline read-only (Outbox OFF) -> #btn-convert-login disabled
            await createNoteViaUi(
                page,
                "Offline Test Login",
                "<div>Website: offlinebank.com</div><div>Username: off_user</div><div>Password: ||OffPass#55||</div>"
            );
            await logoutToUnlock(page);
            drive.offline = true;
            drive.gisOffline = true;
            await page.waitForSelector("#mp-input");
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await openNote(page, "Offline Test Login");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            const offlineRoDisabled = await page.evaluate(
                () => document.getElementById("btn-convert-login").disabled === true
            );
            await clickModal(page, "Note Info & Actions", "Close");
            ok(offlineRoDisabled, "1o. Offline read-only (Outbox OFF) disables #btn-convert-login");

            // Go back online, enable Offline Outbox, go offline -> converts & queues cleanly!
            drive.offline = false;
            drive.gisOffline = false;
            await logoutToUnlock(page);
            // Click Connect & Sync / Sign in online via login or trusted unlock then Settings
            await page.waitForSelector("#mp-input, #login-btn");
            if (await page.locator("#mp-input").count()) {
                await unlockInput(page, MASTER_PW);
                await onMain(page);
                await page.click("#btn-settings");
                await page.waitForFunction(() => {
                    const isVis = (el) => Boolean(el && !el.hidden && el.offsetParent !== null);
                    return isVis(document.getElementById("btn-set-connect-sync")) ||
                        isVis(document.getElementById("set-offline-outbox"));
                });
                const connectBtn = page.locator("#btn-set-connect-sync");
                if (await connectBtn.count() && await connectBtn.isVisible()) {
                    await connectBtn.click();
                    await waitStatus(page);
                }
            } else {
                await login(page);
                await unlockInput(page, MASTER_PW);
                await onMain(page);
                await page.click("#btn-settings");
            }
            await page.waitForSelector("#set-save:not([disabled])");
            await page.check("#set-offline-outbox");
            await page.click("#set-save");
            await waitStatus(page);
            await onMain(page);
            await waitStatus(page);

            await logoutToUnlock(page);
            drive.offline = true;
            drive.gisOffline = true;
            await page.waitForSelector("#mp-input");
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await openNote(page, "Offline Test Login");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            const offlineOutboxEnabled = await page.evaluate(
                () => document.getElementById("btn-convert-login").disabled === false
            );
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const outboxQueued = await page.evaluate(async () => {
                const { state } = await import("./js/state.js");
                const ed = document.getElementById("editor").innerText || "";
                const bar = document.getElementById("offline-banner")?.textContent || document.body.innerText;
                return {
                    pendingCount: state.pendingOutboxCount,
                    hasWebsite: ed.includes("offlinebank.com"),
                    hasPendingText: /Pending sync\s*\(\s*1\s*\)/i.test(bar),
                };
            });
            ok(
                offlineOutboxEnabled && outboxQueued.pendingCount >= 1 && outboxQueued.hasWebsite,
                `1p. Offline with Outbox ON converts & queues cleanly (pendingOutboxCount=${outboxQueued.pendingCount})`
            );

            // Narrow Mobile 360x700 zero horizontal overflow on #login-convert-modal
            await page.setViewportSize({ width: 360, height: 700 });
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");
            const mobileOverflow = await page.evaluate(() => {
                const dlg = document.getElementById("login-convert-modal");
                const rect = dlg.getBoundingClientRect();
                return {
                    docScrollW: document.documentElement.scrollWidth,
                    docClientW: document.documentElement.clientWidth,
                    dlgScrollW: dlg.scrollWidth,
                    dlgClientW: dlg.clientWidth,
                    rectRight: rect.right,
                    rectLeft: rect.left,
                };
            });
            await page.click("#btn-lc-cancel");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            ok(
                mobileOverflow.docScrollW <= mobileOverflow.docClientW + 1 &&
                    mobileOverflow.dlgScrollW <= mobileOverflow.dlgClientW + 1 &&
                    mobileOverflow.rectLeft >= -1 &&
                    mobileOverflow.rectRight <= 361,
                `1q. Mobile 360x700: #login-convert-modal has zero horizontal overflow (doc=${mobileOverflow.docScrollW}/${mobileOverflow.docClientW}, dlg=${mobileOverflow.dlgScrollW}/${mobileOverflow.dlgClientW}, right=${Math.round(mobileOverflow.rectRight)})`
            );

            drive.offline = false;
            drive.gisOffline = false;
            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 2. Batch "Scan & Convert Login Notes" Wizard (Happy + Fault Injection)
        // ====================================================================
        console.log("\n=== 2. Batch 'Scan & Convert Login Notes' Wizard (Happy + Error + Fault Injection) ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            // Seed mixed vault:
            // - 2 unstructured normal login notes (1 single-login + 1 multi-login)
            // - 1 already-structured Login Template note
            // - 1 plain non-login memo
            // - 1 binary PDF
            // - 1 locked Sensitive Note containing a bank login
            seedDriveNote(
                "Alpha SBI Login",
                "<div>Website: onlinesbi.sbi</div><div>Username: bob_sbi</div><div>Password: ||SbiPass#21||</div><div>Branch: Mumbai Fort</div>"
            );
            seedDriveNote(
                "Beta Multi-Bank",
                [
                    "<div><b>Personal ICICI</b></div>",
                    "<div>Website: icicibank.com</div>",
                    "<div>Username: alice_icici</div>",
                    "<div>Password: ||IciciPass#33||</div>",
                    "<div><br></div>",
                    "<div><b>Corporate Axis</b></div>",
                    "<div>Website: axisbank.com</div>",
                    "<div>Username: corp_axis</div>",
                    "<div>Password: ||AxisPass#44||</div>",
                    "<div>Support: 1800-419-5959</div>",
                ].join("")
            );
            const loginTemplateDef = TPL.NOTE_TEMPLATES.find((t) => t.id === "login");
            seedDriveNote(
                "Structured GitHub",
                loginTemplateDef.html
                    .replace("https://example.com", "https://github.com")
                    .replace("user@example.com", "octocat")
                    .replace("••••••", "GhStructured#88")
            );
            seedDriveNote("Grocery List", "<div>Milk, eggs, bread, apples</div>");
            seedDriveNote(
                "bank-statement.pdf",
                `data:${M.MEDIA["doc.pdf"].mime};base64,${M.MEDIA["doc.pdf"].b64}`,
                { fileType: "pdf" }
            );
            seedDriveNote(
                "Locked Sensitive Axis",
                "<div>Website: axisbank.com</div><div>Username: secret_axis</div><div>Password: ||SensAxis#99||</div>",
                { sensitive: true }
            );

            // Open Settings (Batch Scan reads live Drive Entries directly)
            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.waitForSelector("#btn-batch-convert-logins:not([disabled])");
            await page.click("#btn-batch-convert-logins");
            await page.waitForSelector("#batch-convert-modal[open]");

            const cand1Info = await page.evaluate(() => {
                const dlg = document.getElementById("batch-convert-modal");
                return {
                    progress: document.getElementById("bc-progress")?.textContent || "",
                    bodyText: dlg.textContent || "",
                    cardCount: dlg.querySelectorAll(".lc-entry-card").length,
                };
            });
            const cand1Name = cand1Info.progress.includes("Alpha SBI Login") ? "Alpha SBI Login" : "Beta Multi-Bank";
            const cand2Name = cand1Name === "Alpha SBI Login" ? "Beta Multi-Bank" : "Alpha SBI Login";
            const cand1OrigCipher = fileByName(cand1Name).content;

            ok(
                cand1Info.progress.includes("Candidate 1 of 2") &&
                    cand1Info.bodyText.includes("Skipped 1 locked sensitive note") &&
                    !cand1Info.bodyText.includes("Structured GitHub") &&
                    !cand1Info.bodyText.includes("Grocery List") &&
                    !cand1Info.bodyText.includes("bank-statement.pdf") &&
                    !cand1Info.bodyText.includes("SensAxis#99"),
                `2a. Batch wizard surfaces ONLY the 2 unstructured normal login candidates ("${cand1Info.progress}") & skips locked Sensitive / structured / memo / PDF`
            );

            // Fault injection: HTTP 500 on next Drive PATCH -> #bc-error zero-secret, stays on Candidate 1 without corruption
            failNextDrivePatch = true;
            await page.click("#btn-bc-apply");
            await page.waitForSelector("#bc-error:not([hidden])");
            const faultState = await page.evaluate(() => ({
                errText: document.getElementById("bc-error")?.textContent?.trim() || "",
                progress: document.getElementById("bc-progress")?.textContent || "",
                applyEnabled: !document.getElementById("btn-bc-apply")?.disabled,
            }));
            ok(
                faultState.errText.length > 0 &&
                    !faultState.errText.includes("SbiPass#21") &&
                    !faultState.errText.includes("IciciPass#33") &&
                    !faultState.errText.includes("AxisPass#44") &&
                    faultState.progress.includes("Candidate 1 of 2") &&
                    faultState.applyEnabled &&
                    fileByName(cand1Name).content === cand1OrigCipher,
                `2b. Fault injection (HTTP 500 PATCH): #bc-error shows zero-secret error ("${faultState.errText}"), stays on Candidate 1, Drive uncorrupted`
            );

            // Clear fault -> retry Apply -> succeeds & advances to Candidate 2
            failNextDrivePatch = false;
            await page.click("#btn-bc-apply");
            await page.waitForFunction(
                () => (document.getElementById("bc-progress")?.textContent || "").includes("Candidate 2 of 2")
            );
            const cand2Info = await page.evaluate(() => ({
                progress: document.getElementById("bc-progress")?.textContent || "",
                cardCount: document.querySelectorAll("#batch-convert-modal .lc-entry-card").length,
                notesPreview: document.getElementById("bc-notes-preview")?.textContent || "",
            }));
            const multiLoginCardsSeen = cand1Name === "Beta Multi-Bank" ? cand1Info.cardCount : cand2Info.cardCount;
            ok(
                LP.isAlreadyStructuredLogin(decryptNormalNote(cand1Name)) &&
                    cand2Info.progress.includes(`Candidate 2 of 2`) &&
                    cand2Info.progress.includes(cand2Name) &&
                    multiLoginCardsSeen === 2,
                `2c. Retry Apply converts "${cand1Name}" & advances to Candidate 2 ("${cand2Name}"); multi-login candidate detected ${multiLoginCardsSeen} cards`
            );

            // On Candidate 2: Save as Copy & Next -> creates "<cand2Name> (Login)", preserves original, updates summary banner
            const cand2OrigCipher = fileByName(cand2Name).content;
            await page.click("#btn-bc-save-copy");
            await page.waitForFunction(() => !document.getElementById("batch-convert-modal"));
            const summary1 = await page.evaluate(() => ({
                hidden: document.getElementById("set-batch-convert-status")?.hidden,
                text: document.getElementById("set-batch-convert-status")?.textContent?.trim() || "",
            }));
            ok(
                fileByName(cand2Name).content === cand2OrigCipher &&
                    Boolean(fileByName(`${cand2Name} (Login)`)) &&
                    LP.isAlreadyStructuredLogin(decryptNormalNote(`${cand2Name} (Login)`)) &&
                    !summary1.hidden &&
                    summary1.text.includes("Converted 1 note") &&
                    summary1.text.includes("saved 1 copy") &&
                    summary1.text.includes("1 locked sensitive note"),
                `2d. Candidate 2 Save as Copy keeps original untouched, creates structured copy, and reports summary ("${summary1.text}")`
            );

            // Re-run batch scan -> only cand2Name remains unstructured -> test Skip + Done summary
            await page.click("#btn-batch-convert-logins");
            await page.waitForSelector("#batch-convert-modal[open]");
            const rerunProg = await page.textContent("#bc-progress");
            await page.click("#btn-bc-skip");
            await page.waitForFunction(() => !document.getElementById("batch-convert-modal"));
            const summary2 = await page.textContent("#set-batch-convert-status");
            ok(
                rerunProg.includes("Candidate 1 of 1") &&
                    rerunProg.includes(cand2Name) &&
                    summary2.includes("skipped 1"),
                `2e. Re-run surfaces remaining 1 candidate and #btn-bc-skip updates #set-batch-convert-status ("${summary2.trim()}")`
            );

            // Re-run again & test #btn-bc-done mid-batch exit
            await page.click("#btn-batch-convert-logins");
            await page.waitForSelector("#batch-convert-modal[open]");
            await page.click("#btn-bc-done");
            await page.waitForFunction(() => !document.getElementById("batch-convert-modal"));
            const summary3 = await page.textContent("#set-batch-convert-status");
            ok(
                summary3.includes("Converted 0 notes"),
                `2f. #btn-bc-done exits cleanly mid-batch with summary ("${summary3.trim()}")`
            );

            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 3, 4, 5, 6. Shared Live Vault: Smart #q=<domain> Search, Live Bridge
        // Security/Nonce/Race Matrix, Real Chromium inline-suggest.js + Bank Forms
        // + Side Panel E2E, and Settings Extension .zip + 5-Step PC Guide
        // ====================================================================
        console.log("\n=== 3. Smart #q=<domain> Search Inside eNotesMgr ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const vaultPage = await openPage(ctx);
            await setupAccount(vaultPage);

            // Seed notes for Sections 3, 4, 5:
            // 1. Exact-domain match (title does NOT contain "HDFC")
            seedDriveNote(
                "Personal Banking Portal",
                [
                    "<div>Website: https://hdfcbank.co.in/netbanking</div>",
                    "<div>Username: alice_hdfc</div>",
                    "<div>Password: ||BankPass#42||</div>",
                    `<div>otpauth://totp/HDFC:alice?secret=${TEST_TOTP_SECRET}&amp;issuer=HDFC</div>`,
                ].join("")
            );
            // 2. Title-only brand match ("HDFC Bank", NO explicit Website: line)
            seedDriveNote(
                "HDFC Bank",
                "<div>Username: title_only_alice</div><div>Password: ||TitleOnlyPass#55||</div>"
            );
            // 3. Locked Sensitive Note with hdfcbank.co.in inside body (MUST be excluded!)
            seedDriveNote(
                "Private Vault",
                "<div>Website: https://hdfcbank.co.in</div><div>Username: sens_alice</div><div>Password: ||SensSecret#88||</div>",
                { sensitive: true }
            );
            // 4. Unrelated normal note
            seedDriveNote(
                "Unrelated Shopping",
                "<div>Website: https://amazon.in</div><div>Username: shop_bob</div><div>Password: ||ShopPass#12||</div>"
            );

            // Reload entries list from Drive via Settings -> Cancel round-trip
            await vaultPage.click("#btn-settings");
            await vaultPage.waitForSelector("#set-save:not([disabled])");
            await vaultPage.click("#set-cancel");
            await onMain(vaultPage);
            await waitStatus(vaultPage);

            // Trigger #q=netbanking.hdfcbank.co.in while unlocked
            await vaultPage.evaluate(() => {
                window.location.hash = "#q=netbanking.hdfcbank.co.in";
            });
            await vaultPage.waitForSelector("#overlay-root .search-modal .search-input", { timeout: 10000 });
            // Wait for domain cache warm to surface exact-domain note first AND title-only note second
            await vaultPage.waitForFunction(() => {
                const items = Array.from(document.querySelectorAll("#overlay-root .search-modal .search-item"));
                return items.length === 2 && items[0]?.dataset?.name === "Personal Banking Portal";
            }, { timeout: 10000 });

            const smartSearch = await vaultPage.evaluate(() => {
                const items = Array.from(document.querySelectorAll("#overlay-root .search-modal .search-item")).map(
                    (el) => ({
                        name: el.dataset.name,
                        hasDomainPill: Boolean(el.querySelector(".search-match-pill-domain")),
                        hasTitlePill: Boolean(el.querySelector(".search-match-pill-title")),
                        pillText: el.querySelector(".search-match-pill")?.textContent?.trim() || "",
                    })
                );
                return {
                    hash: window.location.hash,
                    query: document.querySelector("#overlay-root .search-modal .search-input")?.value || "",
                    items,
                };
            });

            ok(
                smartSearch.hash === "" && smartSearch.query === MOCK_BANK_HOST,
                `3a. #q=${MOCK_BANK_HOST} scrubs location.hash immediately & pre-fills Search Dialog`
            );
            ok(
                smartSearch.items.length === 2 &&
                    smartSearch.items[0].name === "Personal Banking Portal" &&
                    smartSearch.items[0].hasDomainPill &&
                    smartSearch.items[1].name === "HDFC Bank" &&
                    smartSearch.items[1].hasTitlePill &&
                    !smartSearch.items.some((x) => x.name === "Private Vault" || x.name === "Unrelated Shopping"),
                `3b. Smart #q=<domain> ranks exact-domain note first (.search-match-pill-domain) & "HDFC Bank" second (.search-match-pill-title), excluding locked Sensitive & unrelated notes`
            );

            await vaultPage.click("#overlay-root .search-modal .search-cancel");
            await vaultPage.waitForFunction(() => !document.querySelector("#overlay-root .search-modal"));

            // ================================================================
            // 4. Live Extension Bridge Security, Adversarial Rejection & Lock-Race Matrix
            // ================================================================
            console.log("\n=== 4. Live Extension Bridge Security, Adversarial Rejection & Lock-Race Matrix ===");

            // Install persistent lock-event listener and postMessage helper in vaultPage
            await vaultPage.evaluate(() => {
                window.__bridgeLockEvents = [];
                window.addEventListener("message", (ev) => {
                    if (
                        ev.source === window &&
                        ev.origin === window.location.origin &&
                        ev.data &&
                        ev.data.channel === "enotesmgr-companion-v2" &&
                        ev.data.type === "ENOTESMGR_VAULT_LOCKED"
                    ) {
                        window.__bridgeLockEvents.push({
                            ts: Date.now(),
                            nonce: ev.data.nonce || null,
                        });
                    }
                });
                window.__bridgeReqSeq = 0;
                window.__bridgeCall = (payload, expectedType, timeoutMs = 4000) =>
                    new Promise((resolve, reject) => {
                        const requestId = `t_${++window.__bridgeReqSeq}_${Math.random().toString(36).slice(2, 8)}`;
                        const timer = setTimeout(() => {
                            window.removeEventListener("message", onMsg);
                            reject(new Error(`Timeout waiting for ${expectedType}`));
                        }, timeoutMs);
                        const onMsg = (ev) => {
                            if (ev.source !== window || ev.origin !== window.location.origin) return;
                            const d = ev.data;
                            if (!d || d.channel !== "enotesmgr-companion-v2") return;
                            if (d.requestId !== requestId || d.type !== expectedType) return;
                            clearTimeout(timer);
                            window.removeEventListener("message", onMsg);
                            resolve(d);
                        };
                        window.addEventListener("message", onMsg);
                        window.postMessage(
                            { channel: "enotesmgr-companion-v2", ...payload, requestId },
                            window.location.origin
                        );
                    });
            });

            // Open Settings to verify #set-ext-bridge-status transitions from "Not detected..." -> "Connected" live on HELLO
            await vaultPage.click("#btn-settings");
            await vaultPage.waitForSelector("#set-ext-bridge-status");
            const statusBeforeHello = await vaultPage.textContent("#set-ext-bridge-status");

            const helloAck = await vaultPage.evaluate(() =>
                window.__bridgeCall({ type: "ENOTESMGR_BRIDGE_HELLO" }, "ENOTESMGR_BRIDGE_ACK")
            );
            const statusAfterHello = await vaultPage.evaluate(() => ({
                text: document.getElementById("set-ext-bridge-status")?.textContent?.trim() || "",
                connected: document.getElementById("set-ext-bridge-status")?.classList.contains("is-connected"),
            }));
            ok(
                typeof helloAck.nonce === "string" &&
                    /^[0-9a-f]{32}$/.test(helloAck.nonce) &&
                    helloAck.unlocked === true &&
                    helloAck.bridgeDisabled === false,
                `4a. ENOTESMGR_BRIDGE_HELLO returns 128-bit hex nonce & unlocked=true`
            );
            ok(
                statusBeforeHello.includes("Not detected") &&
                    statusAfterHello.text === "Connected" &&
                    statusAfterHello.connected === true,
                `4b. #set-ext-bridge-status updates live from "${statusBeforeHello.trim()}" -> "${statusAfterHello.text}"`
            );

            await vaultPage.click("#set-cancel");
            await onMain(vaultPage);
            await waitStatus(vaultPage);

            // QUERY_MATCHES metadata-only security audit
            const queryRes = await vaultPage.evaluate(
                ({ nonce, host }) =>
                    window.__bridgeCall(
                        { type: "ENOTESMGR_QUERY_MATCHES", nonce, hostname: host },
                        "ENOTESMGR_QUERY_MATCHES_RESULT"
                    ),
                { nonce: helloAck.nonce, host: MOCK_BANK_HOST }
            );
            const serializedQuery = JSON.stringify(queryRes);
            ok(
                queryRes.ok === true &&
                    queryRes.unlocked === true &&
                    !serializedQuery.includes("BankPass#42") &&
                    !serializedQuery.includes("TitleOnlyPass#55") &&
                    !serializedQuery.includes("SensSecret#88") &&
                    !serializedQuery.includes(TEST_TOTP_SECRET) &&
                    !serializedQuery.includes("<div") &&
                    !serializedQuery.includes("<span"),
                "4c. ENOTESMGR_QUERY_MATCHES_RESULT contains ZERO passwords, ZERO TOTP Base32 seeds, and ZERO raw note HTML"
            );
            ok(
                Array.isArray(queryRes.matches) &&
                    queryRes.matches.length === 2 &&
                    queryRes.matches[0].noteTitle === "Personal Banking Portal" &&
                    queryRes.matches[0].matchType === "domain" &&
                    queryRes.matches[0].hasPassword === true &&
                    queryRes.matches[0].hasTotp === true &&
                    queryRes.matches[1].noteTitle === "HDFC Bank" &&
                    queryRes.matches[1].matchType === "title" &&
                    !queryRes.matches.some((m) => m.noteTitle === "Private Vault"),
                "4d. Exact-domain match appears before title-only match, and locked Sensitive Note is strictly absent"
            );

            const domainMatch = queryRes.matches[0];
            const titleMatch = queryRes.matches[1];

            // Adversarial rejections
            const advResults = await vaultPage.evaluate(
                async ({ nonce, domainMatchId, titleMatchId, host }) => {
                    const wrongNonceQ = await window.__bridgeCall(
                        { type: "ENOTESMGR_QUERY_MATCHES", nonce: "0".repeat(32), hostname: host },
                        "ENOTESMGR_QUERY_MATCHES_RESULT"
                    );
                    const missingNonceQ = await window.__bridgeCall(
                        { type: "ENOTESMGR_QUERY_MATCHES", hostname: host },
                        "ENOTESMGR_QUERY_MATCHES_RESULT"
                    );
                    const wrongNonceF = await window.__bridgeCall(
                        {
                            type: "ENOTESMGR_FETCH_CREDENTIAL",
                            nonce: "f".repeat(32),
                            matchId: domainMatchId,
                            hostname: host,
                        },
                        "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                    );
                    const phishingFetch = await window.__bridgeCall(
                        {
                            type: "ENOTESMGR_FETCH_CREDENTIAL",
                            nonce,
                            matchId: domainMatchId,
                            hostname: "hdfcbank-login.co.in",
                        },
                        "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                    );
                    const titleUnconfirmed = await window.__bridgeCall(
                        {
                            type: "ENOTESMGR_FETCH_CREDENTIAL",
                            nonce,
                            matchId: titleMatchId,
                            hostname: host,
                        },
                        "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                    );
                    const titleConfirmed = await window.__bridgeCall(
                        {
                            type: "ENOTESMGR_FETCH_CREDENTIAL",
                            nonce,
                            matchId: titleMatchId,
                            hostname: host,
                            allowTitleMatch: true,
                        },
                        "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                    );
                    const exactFetch = await window.__bridgeCall(
                        {
                            type: "ENOTESMGR_FETCH_CREDENTIAL",
                            nonce,
                            matchId: domainMatchId,
                            hostname: host,
                        },
                        "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                    );
                    return {
                        wrongNonceQ,
                        missingNonceQ,
                        wrongNonceF,
                        phishingFetch,
                        titleUnconfirmed,
                        titleConfirmed,
                        exactFetch,
                    };
                },
                {
                    nonce: helloAck.nonce,
                    domainMatchId: domainMatch.matchId,
                    titleMatchId: titleMatch.matchId,
                    host: MOCK_BANK_HOST,
                }
            );

            ok(
                advResults.wrongNonceQ.ok === false &&
                    advResults.wrongNonceQ.error === "invalid_nonce" &&
                    advResults.missingNonceQ.ok === false &&
                    advResults.missingNonceQ.error === "invalid_nonce" &&
                    advResults.wrongNonceF.ok === false &&
                    advResults.wrongNonceF.error === "invalid_nonce",
                "4e. Adversarial: wrong & missing nonce rejected with invalid_nonce on QUERY_MATCHES and FETCH_CREDENTIAL"
            );
            ok(
                advResults.phishingFetch.ok === false &&
                    advResults.phishingFetch.error === "domain_mismatch" &&
                    !advResults.phishingFetch.password &&
                    !advResults.phishingFetch.totpCode,
                "4f. Adversarial: FETCH_CREDENTIAL for phishing lookalike hdfcbank-login.co.in rejected (domain_mismatch, zero secrets)"
            );
            ok(
                advResults.titleUnconfirmed.ok === false &&
                    advResults.titleUnconfirmed.error === "title_match_not_confirmed" &&
                    !advResults.titleUnconfirmed.password &&
                    advResults.titleConfirmed.ok === true &&
                    advResults.titleConfirmed.username === "title_only_alice" &&
                    advResults.titleConfirmed.password === "TitleOnlyPass#55",
                "4g. Adversarial: title-only match rejected without allowTitleMatch (title_match_not_confirmed) and succeeds with allowTitleMatch: true"
            );
            const totpValid =
                /^\d{6}$/.test(advResults.exactFetch.totpCode || "") &&
                (await TOTP.verifyTotp(TEST_TOTP_SECRET, advResults.exactFetch.totpCode));
            ok(
                advResults.exactFetch.ok === true &&
                    advResults.exactFetch.username === "alice_hdfc" &&
                    advResults.exactFetch.password === "BankPass#42" &&
                    totpValid &&
                    !JSON.stringify(advResults.exactFetch).includes(TEST_TOTP_SECRET),
                `4h. Exact-domain FETCH_CREDENTIAL returns real username, password, & RFC 6238 live 6-digit totpCode (${advResults.exactFetch.totpCode}) with ZERO raw Base32 seed`
            );

            // Settings Kill Switch (#set-ext-bridge-enabled)
            const lockCountBeforeKill = await vaultPage.evaluate(() => window.__bridgeLockEvents.length);
            await vaultPage.click("#btn-settings");
            await vaultPage.waitForSelector("#set-save:not([disabled])");
            await vaultPage.uncheck("#set-ext-bridge-enabled");
            await vaultPage.click("#set-save");
            await waitStatus(vaultPage);
            await onMain(vaultPage);
            await waitStatus(vaultPage);

            const killCheck = await vaultPage.evaluate(async (host) => {
                const lockCount = window.__bridgeLockEvents.length;
                const ack = await window.__bridgeCall({ type: "ENOTESMGR_BRIDGE_HELLO" }, "ENOTESMGR_BRIDGE_ACK");
                const q = await window.__bridgeCall(
                    { type: "ENOTESMGR_QUERY_MATCHES", nonce: ack.nonce, hostname: host },
                    "ENOTESMGR_QUERY_MATCHES_RESULT"
                );
                return { lockCount, ack, q };
            }, MOCK_BANK_HOST);
            const settingsWhenDisabled = readDriveSettings();
            ok(
                killCheck.lockCount > lockCountBeforeKill &&
                    settingsWhenDisabled.extension_bridge_disabled === true &&
                    killCheck.ack.bridgeDisabled === true &&
                    killCheck.q.ok === false &&
                    killCheck.q.error === "bridge_disabled",
                "4i. Settings Kill Switch: unchecking #set-ext-bridge-enabled fires ENOTESMGR_VAULT_LOCKED immediately, saves extension_bridge_disabled: true, and rejects QUERY_MATCHES (bridge_disabled)"
            );

            // Re-check Kill Switch & Save -> omits extension_bridge_disabled cleanly and restores bridge
            await vaultPage.click("#btn-settings");
            await vaultPage.waitForSelector("#set-save:not([disabled])");
            await vaultPage.check("#set-ext-bridge-enabled");
            await vaultPage.click("#set-save");
            await waitStatus(vaultPage);
            await onMain(vaultPage);
            await waitStatus(vaultPage);

            const restoredCheck = await vaultPage.evaluate(async (host) => {
                const ack = await window.__bridgeCall({ type: "ENOTESMGR_BRIDGE_HELLO" }, "ENOTESMGR_BRIDGE_ACK");
                const q = await window.__bridgeCall(
                    { type: "ENOTESMGR_QUERY_MATCHES", nonce: ack.nonce, hostname: host },
                    "ENOTESMGR_QUERY_MATCHES_RESULT"
                );
                return { ack, q };
            }, MOCK_BANK_HOST);
            const settingsWhenRestored = readDriveSettings();
            ok(
                !("extension_bridge_disabled" in settingsWhenRestored) &&
                    restoredCheck.ack.bridgeDisabled === false &&
                    restoredCheck.q.ok === true &&
                    restoredCheck.q.matches.length === 2,
                "4j. Re-enabling #set-ext-bridge-enabled omits extension_bridge_disabled from settings.json & restores live bridge"
            );

            // Mid-Dropdown Lock Race: query fresh matchId while unlocked -> Lock -> synchronous ENOTESMGR_VAULT_LOCKED & FETCH fails cleanly
            const raceMatchId = restoredCheck.q.matches[0].matchId;
            const raceNonce = restoredCheck.ack.nonce;
            const locksBeforeRace = await vaultPage.evaluate(() => window.__bridgeLockEvents.length);

            const lockRaceOutcome = await vaultPage.evaluate(
                async ({ matchId, nonce, host }) => {
                    const lockBtn = document.getElementById("btn-lock");
                    lockBtn.click();
                    const fetchWithOldNonce = await window.__bridgeCall(
                        { type: "ENOTESMGR_FETCH_CREDENTIAL", nonce, matchId, hostname: host },
                        "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                    );
                    const ackWhileLocked = await window.__bridgeCall(
                        { type: "ENOTESMGR_BRIDGE_HELLO" },
                        "ENOTESMGR_BRIDGE_ACK"
                    );
                    const fetchWithNewNonce = await window.__bridgeCall(
                        { type: "ENOTESMGR_FETCH_CREDENTIAL", nonce: ackWhileLocked.nonce, matchId, hostname: host },
                        "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                    );
                    return {
                        lockEvents: window.__bridgeLockEvents.length,
                        fetchWithOldNonce,
                        ackWhileLocked,
                        fetchWithNewNonce,
                    };
                },
                { matchId: raceMatchId, nonce: raceNonce, host: MOCK_BANK_HOST }
            );
            await vaultPage.waitForSelector("#mp-input, #login-btn");
            ok(
                lockRaceOutcome.lockEvents > locksBeforeRace &&
                    lockRaceOutcome.fetchWithOldNonce.ok === false &&
                    !lockRaceOutcome.fetchWithOldNonce.password &&
                    lockRaceOutcome.ackWhileLocked.unlocked === false &&
                    lockRaceOutcome.fetchWithNewNonce.ok === false &&
                    !lockRaceOutcome.fetchWithNewNonce.password,
                `4k. Mid-Dropdown Lock Race: Lock fires ENOTESMGR_VAULT_LOCKED synchronously & immediate FETCH_CREDENTIAL fails cleanly (${lockRaceOutcome.fetchWithOldNonce.error} / ${lockRaceOutcome.fetchWithNewNonce.error}) with zero secrets`
            );

            // Unlock vaultPage again for Section 5
            await reunlockVault(vaultPage);

            // ================================================================
            // 5. Real Chromium inline-suggest.js on Difficult Bank Forms +
            //    Honeypots + Cross-Origin Iframe + 2FA Clipboard Race + Mute + Side Panel E2E
            // ================================================================
            console.log("\n=== 5. Real Chromium inline-suggest.js + Bank Forms + Iframe + 2FA Race + Side Panel ===");

            // Shared Node-side extension bridge router forwarding directly to the LIVE vaultPage extensionBridge.js
            const extState = {
                vaultBaseUrl: BASE,
                mutedDomains: [],
                openOrFocusVaultCalls: [],
                fillFromPanelCalls: [],
                vaultNonce: null,
                activeBankTabUrl: `${MOCK_BANK_ORIGIN}/bank-standard.html`,
                activeBankTabId: 101,
            };

            const callLiveVaultBridge = async (msg) => {
                // Always obtain/refresh nonce from live vaultPage extensionBridge.js
                const ensureNonce = async (force = false) => {
                    if (!force && extState.vaultNonce) return extState.vaultNonce;
                    const ack = await vaultPage.evaluate(() =>
                        window.__bridgeCall({ type: "ENOTESMGR_BRIDGE_HELLO" }, "ENOTESMGR_BRIDGE_ACK")
                    );
                    extState.vaultNonce = ack.nonce;
                    return ack;
                };

                if (msg.type === "QUERY_DOMAIN_MATCHES") {
                    const ack = await vaultPage.evaluate(() =>
                        window.__bridgeCall({ type: "ENOTESMGR_BRIDGE_HELLO" }, "ENOTESMGR_BRIDGE_ACK")
                    );
                    extState.vaultNonce = ack.nonce;
                    if (ack.bridgeDisabled) {
                        return { ok: false, unlocked: false, bridgeDisabled: true, reason: "bridge_disabled", matches: [] };
                    }
                    if (!ack.unlocked) {
                        return { ok: false, unlocked: false, bridgeDisabled: false, reason: "vault_locked", matches: [] };
                    }
                    const res = await vaultPage.evaluate(
                        ({ nonce, hostname }) =>
                            window.__bridgeCall(
                                { type: "ENOTESMGR_QUERY_MATCHES", nonce, hostname },
                                "ENOTESMGR_QUERY_MATCHES_RESULT"
                            ),
                        { nonce: ack.nonce, hostname: msg.hostname }
                    );
                    return {
                        ok: Boolean(res.ok),
                        unlocked: Boolean(res.unlocked),
                        bridgeDisabled: Boolean(res.bridgeDisabled),
                        reason: res.error,
                        matches: Array.isArray(res.matches) ? res.matches : [],
                        vaultTabId: 1,
                    };
                }

                if (msg.type === "FETCH_CREDENTIAL") {
                    await ensureNonce(false);
                    const res = await vaultPage.evaluate(
                        ({ nonce, matchId, hostname, allowTitleMatch }) =>
                            window.__bridgeCall(
                                { type: "ENOTESMGR_FETCH_CREDENTIAL", nonce, matchId, hostname, allowTitleMatch },
                                "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                            ),
                        {
                            nonce: extState.vaultNonce,
                            matchId: msg.matchId,
                            hostname: msg.hostname,
                            allowTitleMatch: Boolean(msg.allowTitleMatch),
                        }
                    );
                    return {
                        ok: Boolean(res.ok),
                        reason: res.error,
                        username: res.username || "",
                        password: res.password || "",
                        totpCode: res.totpCode || "",
                        noteTitle: res.noteTitle || "",
                        label: res.label || "",
                    };
                }

                if (msg.type === "OPEN_OR_FOCUS_VAULT") {
                    extState.openOrFocusVaultCalls.push({ ts: Date.now(), msg });
                    return { ok: true, action: "focused", tabId: 1 };
                }

                if (msg.type === "TOGGLE_MUTE_DOMAIN") {
                    const host = String(msg.hostname || "").trim().toLowerCase().replace(/\.+$/, "");
                    const dom = host.startsWith("www.") && host.slice(4).includes(".") ? host.slice(4) : host;
                    const set = new Set(extState.mutedDomains);
                    const nextMuted = typeof msg.muted === "boolean" ? msg.muted : !set.has(dom);
                    if (nextMuted) set.add(dom);
                    else set.delete(dom);
                    extState.mutedDomains = Array.from(set).sort();
                    return { ok: true, domain: dom, muted: nextMuted, mutedDomains: extState.mutedDomains };
                }

                if (msg.type === "GET_ACTIVE_TAB_INFO") {
                    const u = new URL(extState.activeBankTabUrl);
                    return {
                        ok: true,
                        tabId: extState.activeBankTabId,
                        windowId: 1,
                        url: extState.activeBankTabUrl,
                        domain: u.hostname,
                        hostname: u.hostname,
                        origin: u.origin,
                        originPattern: `${u.origin}/*`,
                        isVaultTab: false,
                        isMandatoryHost: false,
                        muted: extState.mutedDomains.includes(u.hostname),
                    };
                }

                if (msg.type === "FILL_FROM_PANEL") {
                    extState.fillFromPanelCalls.push(msg);
                    const cred = await callLiveVaultBridge({
                        type: "FETCH_CREDENTIAL",
                        matchId: msg.matchId,
                        hostname: msg.hostname,
                        allowTitleMatch: Boolean(msg.allowTitleMatch),
                    });
                    if (!cred.ok) {
                        return { ok: false, reason: cred.reason || "vault_locked", error: "Unlock eNotesMgr to fill this login." };
                    }
                    return {
                        ok: true,
                        filledCount: (cred.username ? 1 : 0) + (cred.password ? 1 : 0),
                        filledUsername: Boolean(cred.username),
                        filledPassword: Boolean(cred.password),
                        totpCode: cred.totpCode || "",
                        noteTitle: cred.noteTitle || "",
                        label: cred.label || "",
                    };
                }

                return { ok: false, reason: "unsupported_message" };
            };

            const storageGetHandler = (keys) => {
                const store = {
                    vaultBaseUrl: extState.vaultBaseUrl,
                    mutedDomains: extState.mutedDomains.slice(),
                };
                if (!keys) return store;
                if (typeof keys === "string") return { [keys]: store[keys] };
                if (Array.isArray(keys)) {
                    const out = {};
                    for (const k of keys) out[k] = store[k];
                    return out;
                }
                return store;
            };

            const attachBankExtensionShim = async (targetPage) => {
                await targetPage.exposeFunction("__nodeExtSendMessage", (msg) => callLiveVaultBridge(msg));
                await targetPage.exposeFunction("__nodeExtStorageGet", (keys) => storageGetHandler(keys));
                await targetPage.addInitScript(() => {
                    // 1. Capture closed ShadowRoot reference for test assertions ONLY (host.shadowRoot stays null!).
                    const origAttachShadow = Element.prototype.attachShadow;
                    window.__capturedClosedShadows = [];
                    Element.prototype.attachShadow = function (init) {
                        const sr = origAttachShadow.call(this, init);
                        if (init && init.mode === "closed") {
                            window.__capturedClosedShadows.push({ host: this, root: sr });
                        }
                        return sr;
                    };

                    // 2. Capture 30-second TOTP auto-clear timers so we can verify exact clear & race deterministically.
                    const origSetTimeout = window.setTimeout.bind(window);
                    const origClearTimeout = window.clearTimeout.bind(window);
                    window.__scheduled30s = [];
                    window.setTimeout = function (fn, delay, ...args) {
                        const id = origSetTimeout(fn, delay, ...args);
                        if (delay === 30000) {
                            window.__scheduled30s.push({
                                id,
                                fired: false,
                                cleared: false,
                                run: () => {
                                    if (typeof fn === "function") fn(...args);
                                },
                            });
                        }
                        return id;
                    };
                    window.clearTimeout = function (id) {
                        for (const entry of window.__scheduled30s) {
                            if (entry.id === id) entry.cleared = true;
                        }
                        return origClearTimeout(id);
                    };

                    // 3. Minimal MV3 chrome.* bridge shim forwarding to Node -> live vaultPage extensionBridge.js
                    const runtimeListeners = [];
                    const storageListeners = [];
                    window.__dispatchExtRuntimeMessage = (msg) => {
                        for (const fn of runtimeListeners) {
                            try { fn(msg, { id: "enotesmgr-test-ext" }, () => {}); } catch (_) {}
                        }
                    };
                    window.chrome = {
                        runtime: {
                            id: "enotesmgr-test-ext",
                            sendMessage: (msg) => {
                                if (typeof window.__nodeExtSendMessage === "function") {
                                    return window.__nodeExtSendMessage(msg);
                                }
                                return Promise.resolve({ ok: false, reason: "subframe_no_bridge" });
                            },
                            onMessage: {
                                addListener: (fn) => runtimeListeners.push(fn),
                            },
                        },
                        storage: {
                            local: {
                                get: (keys) => {
                                    if (typeof window.__nodeExtStorageGet === "function") {
                                        return window.__nodeExtStorageGet(keys);
                                    }
                                    return Promise.resolve({ vaultBaseUrl: "", mutedDomains: [] });
                                },
                                set: () => Promise.resolve(),
                            },
                            onChanged: {
                                addListener: (fn) => storageListeners.push(fn),
                            },
                        },
                    };
                });
            };

            // 5A. Standard Bank Login + Controlled Input + 4 Honeypots + Cross-Origin Iframe + 2FA Clipboard Race
            const bankPage = await ctx.newPage();
            bankPage.on("pageerror", (e) => allPageErrors.push(`[bank] ${e.message}`));
            bankPage.on("console", (msg) => {
                if (/Content Security Policy/i.test(msg.text())) allCspViolations.push(`[bank] ${msg.text()}`);
            });
            await attachBankExtensionShim(bankPage);
            await bankPage.goto(`${MOCK_BANK_ORIGIN}/bank-standard.html`, { waitUntil: "load" });
            await bankPage.waitForTimeout(250);

            // Assert ZERO silent autofill before click
            const beforeFocusVals = await bankPage.evaluate(() => ({
                user: document.getElementById("bank-username").value,
                pass: document.getElementById("bank-password").value,
                hp1: document.getElementById("hp-display-none").value,
                hp2: document.getElementById("hp-visibility-hidden").value,
                hp3: document.getElementById("hp-opacity-zero").value,
                hp4: document.getElementById("hp-clipped").value,
            }));
            ok(
                beforeFocusVals.user === "" &&
                    beforeFocusVals.pass === "" &&
                    beforeFocusVals.hp1 === "" &&
                    beforeFocusVals.hp2 === "" &&
                    beforeFocusVals.hp3 === "" &&
                    beforeFocusVals.hp4 === "",
                "5a. Zero silent autofill on bank page load (real inputs & all 4 honeypots remain empty)"
            );

            // Focus real username input -> verify closed Shadow DOM & badge -> test badge toggle -> verify dropdown ordering
            await bankPage.focus("#bank-username");
            await bankPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-dropdown.open .enm-option"));
            }, { timeout: 10000 });

            // Close dropdown via Escape, then click 🔒 badge to verify badge click opens dropdown cleanly
            await bankPage.keyboard.press("Escape");
            await bankPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && !cap.root.querySelector(".enm-dropdown.open"));
            });
            await bankPage.evaluate(() => {
                const cap = window.__capturedClosedShadows[0];
                cap.root.querySelector(".enm-badge").click();
            });
            await bankPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-dropdown.open .enm-option"));
            }, { timeout: 10000 });

            const dropdownAudit = await bankPage.evaluate(() => {
                const host = document.querySelector('[data-enotesmgr-companion-host="1"]');
                const cap = window.__capturedClosedShadows[0];
                const badge = cap.root.querySelector(".enm-badge");
                const dd = cap.root.querySelector(".enm-dropdown");
                const children = Array.from(dd.children);
                const opts = Array.from(dd.querySelectorAll(".enm-option"));
                const warn = dd.querySelector(".enm-warn-header");
                return {
                    hostExists: Boolean(host),
                    shadowRootExposedToPage: host ? host.shadowRoot : "missing",
                    badgeVisible: badge?.classList.contains("visible"),
                    userValBeforeClick: document.getElementById("bank-username").value,
                    passValBeforeClick: document.getElementById("bank-password").value,
                    optCount: opts.length,
                    firstOptText: opts[0]?.textContent || "",
                    firstIsTitle: opts[0]?.classList.contains("title-match"),
                    secondOptText: opts[1]?.textContent || "",
                    secondIsTitle: opts[1]?.classList.contains("title-match"),
                    warnText: warn?.textContent?.trim() || "",
                    domainBeforeWarn: children.indexOf(opts[0]) < children.indexOf(warn),
                    warnBeforeTitle: children.indexOf(warn) < children.indexOf(opts[1]),
                };
            });
            ok(
                dropdownAudit.hostExists &&
                    dropdownAudit.shadowRootExposedToPage === null &&
                    dropdownAudit.badgeVisible === true,
                "5b. Closed Shadow DOM verified (host.shadowRoot === null to bank-page JS) & 🔒 badge visible"
            );
            ok(
                dropdownAudit.userValBeforeClick === "" &&
                    dropdownAudit.passValBeforeClick === "" &&
                    dropdownAudit.optCount === 2 &&
                    dropdownAudit.firstOptText.includes("Personal Banking Portal") &&
                    !dropdownAudit.firstIsTitle &&
                    dropdownAudit.warnText.includes("Verify domain (title match)") &&
                    dropdownAudit.domainBeforeWarn &&
                    dropdownAudit.warnBeforeTitle &&
                    dropdownAudit.secondOptText.includes("HDFC Bank") &&
                    dropdownAudit.secondIsTitle,
                '5c. Zero autofill before click; dropdown shows exact-domain match above "⚠ Verify domain (title match)" & title match'
            );

            // Click exact-domain match -> fills real visible inputs, fires input+change, leaves ALL 4 honeypots "",
            // copies live 6-digit TOTP, renders closed Shadow-DOM toast!
            await bankPage.evaluate(() => {
                const cap = window.__capturedClosedShadows[0];
                cap.root.querySelector(".enm-option:not(.title-match)").click();
            });
            await bankPage.waitForFunction(() => document.getElementById("bank-password").value === "BankPass#42", {
                timeout: 10000,
            });
            await bankPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-toast.visible"));
            }, { timeout: 5000 });

            const fillAudit = await bankPage.evaluate(() => {
                const cap = window.__capturedClosedShadows[0];
                return {
                    user: document.getElementById("bank-username").value,
                    pass: document.getElementById("bank-password").value,
                    inputEvents: window.__inputEvents,
                    changeEvents: window.__changeEvents,
                    hp1: document.getElementById("hp-display-none").value,
                    hp2: document.getElementById("hp-visibility-hidden").value,
                    hp3: document.getElementById("hp-opacity-zero").value,
                    hp4: document.getElementById("hp-clipped").value,
                    clipValue: window.__clipValue,
                    toastText: cap.root.querySelector(".enm-toast")?.textContent || "",
                    timers30s: window.__scheduled30s.filter((t) => !t.cleared).length,
                };
            });
            const bankTotpValid =
                /^\d{6}$/.test(fillAudit.clipValue) &&
                (await TOTP.verifyTotp(TEST_TOTP_SECRET, fillAudit.clipValue));
            ok(
                fillAudit.user === "alice_hdfc" &&
                    fillAudit.pass === "BankPass#42" &&
                    fillAudit.inputEvents.user >= 1 &&
                    fillAudit.changeEvents.user >= 1 &&
                    fillAudit.inputEvents.pass >= 1 &&
                    fillAudit.changeEvents.pass >= 1 &&
                    fillAudit.hp1 === "" &&
                    fillAudit.hp2 === "" &&
                    fillAudit.hp3 === "" &&
                    fillAudit.hp4 === "",
                "5d. Click-to-fill fills ONLY visible inputs, fires input+change events on both, and leaves ALL 4 honeypots empty"
            );
            ok(
                bankTotpValid &&
                    fillAudit.toastText.includes("2FA code") &&
                    fillAudit.timers30s >= 1,
                `5e. Click-to-fill copies live RFC 6238 6-digit TOTP (${fillAudit.clipValue}), schedules 30s auto-clear, & renders closed Shadow-DOM toast`
            );

            // 5B. 2FA 30s Clipboard Auto-Clear Race
            const clipAfterTimerUnchanged = await bankPage.evaluate(async () => {
                const active = window.__scheduled30s.filter((t) => !t.cleared);
                const latest = active[active.length - 1];
                latest.run();
                await new Promise((r) => setTimeout(r, 30));
                return window.__clipValue;
            });
            ok(
                clipAfterTimerUnchanged === "",
                "5f. 2FA 30s clipboard auto-clear clears clipboard cleanly when unchanged"
            );

            // Trigger a second fill so a fresh 30s timer is scheduled, then simulate user copying "unrelated-user-text"
            await bankPage.evaluate(() => {
                const cap = window.__capturedClosedShadows[0];
                cap.root.querySelector(".enm-badge").click();
            });
            await bankPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-dropdown.open .enm-option"));
            });
            await bankPage.evaluate(() => {
                const cap = window.__capturedClosedShadows[0];
                cap.root.querySelector(".enm-option:not(.title-match)").click();
            });
            await bankPage.waitForFunction(() => /^\d{6}$/.test(window.__clipValue), { timeout: 5000 });

            const clipAfterUserOverwriteRace = await bankPage.evaluate(async () => {
                await navigator.clipboard.writeText("unrelated-user-text");
                const active = window.__scheduled30s.filter((t) => !t.cleared);
                const latest = active[active.length - 1];
                latest.run();
                await new Promise((r) => setTimeout(r, 30));
                return window.__clipValue;
            });
            ok(
                clipAfterUserOverwriteRace === "unrelated-user-text",
                '5g. 2FA 30s clipboard race: timer does NOT overwrite "unrelated-user-text" copied before timer fires'
            );

            // 5C. Cross-Origin <iframe> Trap
            const iframeObj = bankPage.frames().find((f) => f.url().includes("iframe-trap.html"));
            ok(Boolean(iframeObj), "5h-pre. Cross-origin <iframe> loaded inside mock bank page");
            if (iframeObj) {
                await iframeObj.waitForSelector("#iframe-user");
                await iframeObj.focus("#iframe-user");
                await bankPage.waitForTimeout(200);
                const iframeAudit = await iframeObj.evaluate(() => ({
                    isTop: window.top === window,
                    installedFlag: Boolean(window.__ENOTESMGR_INLINE_SUGGEST_INSTALLED__),
                    hostEl: document.querySelector("[data-enotesmgr-companion-host]"),
                    closedShadows: (window.__capturedClosedShadows || []).length,
                }));
                ok(
                    iframeAudit.isTop === false &&
                        iframeAudit.installedFlag === false &&
                        iframeAudit.hostEl === null &&
                        iframeAudit.closedShadows === 0,
                    "5h. Cross-origin <iframe> trap: inline-suggest.js aborts immediately (window.top !== window) with ZERO Shadow-DOM host or badge"
                );
            }

            // 5D. 2-Step Email / Customer-ID-First Bank Form
            const twoStepPage = await ctx.newPage();
            twoStepPage.on("pageerror", (e) => allPageErrors.push(`[bank-2step] ${e.message}`));
            twoStepPage.on("console", (msg) => {
                if (/Content Security Policy/i.test(msg.text())) allCspViolations.push(`[bank-2step] ${msg.text()}`);
            });
            await attachBankExtensionShim(twoStepPage);
            await twoStepPage.goto(`${MOCK_BANK_ORIGIN}/bank-2step.html`, { waitUntil: "load" });
            await twoStepPage.waitForTimeout(200);

            await twoStepPage.focus("#step1-user");
            await twoStepPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-dropdown.open .enm-option"));
            }, { timeout: 10000 });
            await twoStepPage.evaluate(() => {
                window.__capturedClosedShadows[0].root.querySelector(".enm-option:not(.title-match)").click();
            });
            await twoStepPage.waitForFunction(() => document.getElementById("step1-user").value === "alice_hdfc", {
                timeout: 10000,
            });
            const step1Filled = await twoStepPage.inputValue("#step1-user");

            // Advance to Step 2 revealing password input
            await twoStepPage.click("#btn-next-step");
            await twoStepPage.waitForSelector("#step2-pass");
            await twoStepPage.evaluate(() => { window.__clipValue = ""; });
            await twoStepPage.focus("#step2-pass");
            await twoStepPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-dropdown.open .enm-option"));
            }, { timeout: 10000 });
            await twoStepPage.evaluate(() => {
                window.__capturedClosedShadows[0].root.querySelector(".enm-option:not(.title-match)").click();
            });
            await twoStepPage.waitForFunction(() => document.getElementById("step2-pass").value === "BankPass#42", {
                timeout: 10000,
            });
            const step2Result = await twoStepPage.evaluate(() => ({
                pass: document.getElementById("step2-pass").value,
                clip: window.__clipValue,
            }));
            const step2TotpValid =
                /^\d{6}$/.test(step2Result.clip) &&
                (await TOTP.verifyTotp(TEST_TOTP_SECRET, step2Result.clip));
            ok(
                step1Filled === "alice_hdfc" && step2Result.pass === "BankPass#42" && step2TotpValid,
                `5i. 2-step bank form: Step 1 fills username ("${step1Filled}") -> Step 2 reveals password, fills it & copies live 2FA (${step2Result.clip})`
            );
            await collectPageCspEvents(twoStepPage);
            await twoStepPage.close();

            // 5E. Locked Vault CTA on bankPage
            await vaultPage.click("#btn-lock");
            await vaultPage.waitForSelector("#mp-input, #login-btn");
            await bankPage.evaluate(() => {
                window.__dispatchExtRuntimeMessage({ type: "VAULT_LOCKED" });
            });
            await bankPage.evaluate(() => {
                const cap = window.__capturedClosedShadows[0];
                cap.root.querySelector(".enm-badge").click();
            });
            await bankPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-dropdown.open .enm-cta"));
            }, { timeout: 10000 });

            const lockedCtaAudit = await bankPage.evaluate(() => {
                const cap = window.__capturedClosedShadows[0];
                const dd = cap.root.querySelector(".enm-dropdown");
                return {
                    ctaText: dd.querySelector(".enm-cta")?.textContent?.trim() || "",
                    optionCount: dd.querySelectorAll(".enm-option").length,
                    ddText: dd.textContent || "",
                };
            });
            const openVaultCallsBefore = extState.openOrFocusVaultCalls.length;
            await bankPage.evaluate(() => {
                window.__capturedClosedShadows[0].root.querySelector(".enm-cta").click();
            });
            await bankPage.waitForTimeout(150);
            ok(
                lockedCtaAudit.ctaText === "Unlock eNotesMgr to see logins" &&
                    lockedCtaAudit.optionCount === 0 &&
                    !lockedCtaAudit.ddText.includes("alice_hdfc") &&
                    !lockedCtaAudit.ddText.includes("BankPass#42") &&
                    extState.openOrFocusVaultCalls.length === openVaultCallsBefore + 1,
                '5j. Locked vault CTA shows "Unlock eNotesMgr to see logins" with zero credentials & fires OPEN_OR_FOCUS_VAULT'
            );

            // Re-unlock vaultPage for Mute + Side Panel tests
            await reunlockVault(vaultPage);

            // 5F. Per-Site Mute ("Pause on this site")
            await bankPage.evaluate(() => {
                window.__capturedClosedShadows[0].root.querySelector(".enm-badge").click();
            });
            await bankPage.waitForFunction(() => {
                const cap = window.__capturedClosedShadows?.[0];
                return Boolean(cap && cap.root.querySelector(".enm-dropdown.open .enm-link-muted"));
            }, { timeout: 10000 });
            await bankPage.evaluate(() => {
                window.__capturedClosedShadows[0].root.querySelector(".enm-link-muted").click();
            });
            await bankPage.waitForFunction(() => !document.querySelector('[data-enotesmgr-companion-host="1"]'), {
                timeout: 5000,
            });
            // Refocusing input while muted must NOT re-inject badge
            await bankPage.evaluate(() => document.getElementById("bank-password").focus());
            await bankPage.waitForTimeout(150);
            const afterMuteHost = await bankPage.evaluate(
                () => document.querySelector('[data-enotesmgr-companion-host="1"]')
            );
            ok(
                extState.mutedDomains.includes(MOCK_BANK_HOST) && afterMuteHost === null,
                `5k. Per-site mute: "Pause on this site" persists "${MOCK_BANK_HOST}" in mutedDomains & removes 🔒 badge cleanly`
            );

            // Clear mute before Side Panel check
            extState.mutedDomains = [];
            await collectPageCspEvents(bankPage);
            await bankPage.close();

            // 5G. Real Side Panel (chrome-extension/sidepanel/sidepanel.html)
            const sidepanelPage = await ctx.newPage();
            sidepanelPage.on("pageerror", (e) => allPageErrors.push(`[sidepanel] ${e.message}`));
            sidepanelPage.on("console", (msg) => {
                if (/Content Security Policy/i.test(msg.text())) allCspViolations.push(`[sidepanel] ${msg.text()}`);
            });
            await sidepanelPage.exposeFunction("__nodeExtSendMessage", (msg) => callLiveVaultBridge(msg));
            await sidepanelPage.exposeFunction("__nodeExtStorageGet", (keys) => storageGetHandler(keys));
            await sidepanelPage.exposeFunction("__nodeExtStorageSet", (obj) => {
                if (obj && typeof obj.vaultBaseUrl === "string") extState.vaultBaseUrl = obj.vaultBaseUrl;
                if (obj && Array.isArray(obj.mutedDomains)) extState.mutedDomains = obj.mutedDomains.slice();
                return true;
            });
            await sidepanelPage.addInitScript(() => {
                const runtimeListeners = [];
                window.__dispatchPanelRuntimeMessage = (msg) => {
                    for (const fn of runtimeListeners) {
                        try { fn(msg, { id: "enotesmgr-test-ext" }, () => {}); } catch (_) {}
                    }
                };
                const noopEvent = () => ({ addListener: () => {} });
                window.chrome = {
                    runtime: {
                        id: "enotesmgr-test-ext",
                        sendMessage: (msg) => window.__nodeExtSendMessage(msg),
                        onMessage: { addListener: (fn) => runtimeListeners.push(fn) },
                    },
                    storage: {
                        local: {
                            get: (keys) => window.__nodeExtStorageGet(keys),
                            set: (obj) => window.__nodeExtStorageSet(obj),
                        },
                        onChanged: noopEvent(),
                    },
                    permissions: {
                        contains: () => Promise.resolve(true),
                        request: () => Promise.resolve(true),
                        remove: () => Promise.resolve(true),
                        onAdded: noopEvent(),
                        onRemoved: noopEvent(),
                    },
                    windows: {
                        WINDOW_ID_NONE: -1,
                        getCurrent: () => Promise.resolve({ id: 1, tabs: [] }),
                        onFocusChanged: noopEvent(),
                    },
                    tabs: {
                        onActivated: noopEvent(),
                        onUpdated: noopEvent(),
                    },
                    sidePanel: {
                        open: () => Promise.resolve(),
                    },
                };
            });

            await sidepanelPage.goto(`${mockServer.origin}/ext/sidepanel/sidepanel.html`, { waitUntil: "load" });
            await sidepanelPage.waitForSelector("#matches-container .match-row", { timeout: 10000 });

            const panelInitial = await sidepanelPage.evaluate(() => {
                const rows = Array.from(document.querySelectorAll("#matches-container .match-row"));
                return {
                    domain: document.getElementById("active-domain")?.textContent?.trim() || "",
                    pill: document.getElementById("permission-pill")?.textContent?.trim() || "",
                    rowCount: rows.length,
                    firstTitle: rows[0]?.querySelector(".match-title")?.textContent?.trim() || "",
                    firstHas2fa: Boolean(rows[0]?.querySelector(".badge-2fa")),
                    secondTitle: rows[1]?.querySelector(".match-title")?.textContent?.trim() || "",
                    hasWarnHeader: Boolean(document.querySelector("#matches-container .match-warn-header")),
                };
            });
            ok(
                panelInitial.domain === MOCK_BANK_HOST &&
                    panelInitial.pill === "Vault connected" &&
                    panelInitial.rowCount === 2 &&
                    panelInitial.firstTitle.includes("Personal Banking Portal") &&
                    panelInitial.firstHas2fa &&
                    panelInitial.hasWarnHeader &&
                    panelInitial.secondTitle.includes("HDFC Bank"),
                "5l. Real Side Panel auto-populates exact-domain (with 2FA badge) & title-match suggestions for active bank tab"
            );

            // 1-click Fill triggers FILL_FROM_PANEL & copies live 2FA code
            const fillCallsBefore = extState.fillFromPanelCalls.length;
            await sidepanelPage.locator("#matches-container .match-row .match-fill-btn").first().click();
            await sidepanelPage.waitForSelector("#status-banner:not([hidden])");
            const panelFillAudit = await sidepanelPage.evaluate(() => ({
                statusText: document.getElementById("status-banner")?.textContent?.trim() || "",
                clip: window.__clipValue,
            }));
            const panelTotpValid =
                /^\d{6}$/.test(panelFillAudit.clip) &&
                (await TOTP.verifyTotp(TEST_TOTP_SECRET, panelFillAudit.clip));
            ok(
                extState.fillFromPanelCalls.length === fillCallsBefore + 1 &&
                    extState.fillFromPanelCalls[fillCallsBefore].hostname === MOCK_BANK_HOST &&
                    extState.fillFromPanelCalls[fillCallsBefore].allowTitleMatch === false &&
                    panelFillAudit.statusText.includes("Filled username & password") &&
                    panelTotpValid,
                `5m. Side Panel 1-click Fill dispatches FILL_FROM_PANEL & copies live 2FA (${panelFillAudit.clip})`
            );

            // Type password into manual fallback input, then lock vault & send VAULT_LOCKED -> instant wipe!
            await sidepanelPage.evaluate(() => {
                document.getElementById("manual-fill-panel").open = true;
            });
            await sidepanelPage.fill("#autofill-password", "TempManualSecret!99");
            await vaultPage.click("#btn-lock");
            await vaultPage.waitForSelector("#mp-input, #login-btn");
            await sidepanelPage.evaluate(() => {
                window.__dispatchPanelRuntimeMessage({ type: "VAULT_LOCKED" });
            });
            const panelAfterLock = await sidepanelPage.evaluate(() => ({
                rowCount: document.querySelectorAll("#matches-container .match-row").length,
                containerText: document.getElementById("matches-container")?.textContent || "",
                manualPwValue: document.getElementById("autofill-password")?.value || "",
                pill: document.getElementById("permission-pill")?.textContent?.trim() || "",
            }));
            ok(
                panelAfterLock.rowCount === 0 &&
                    panelAfterLock.containerText.includes("Unlock eNotesMgr to see logins") &&
                    panelAfterLock.manualPwValue === "" &&
                    panelAfterLock.pill !== "Vault connected",
                "5n. Side Panel VAULT_LOCKED immediately clears rendered match list AND wipes manual password input"
            );

            await collectPageCspEvents(sidepanelPage);
            await sidepanelPage.close();

            // Unlock vaultPage for Section 6
            await reunlockVault(vaultPage);

            // ================================================================
            // 6. Settings PC Extension .zip Download & 5-Step Install Guide
            // ================================================================
            console.log("\n=== 6. Settings PC Extension .zip Download & 5-Step Install Guide ===");

            const zipFetch = await vaultPage.evaluate(async () => {
                const res = await fetch("./downloads/eNotesMgr-Companion-Chrome.zip");
                const buf = new Uint8Array(await res.arrayBuffer());
                let b64 = "";
                for (let i = 0; i < buf.length; i += 0x8000) {
                    b64 += String.fromCharCode(...buf.subarray(i, i + 0x8000));
                }
                return {
                    status: res.status,
                    byteLength: buf.byteLength,
                    magic: Array.from(buf.slice(0, 4)),
                    base64: btoa(b64),
                };
            });
            const fetchedZipBuf = Buffer.from(zipFetch.base64, "base64");
            const diskZipBuf = fs.readFileSync(ZIP_DISK_PATH);
            const fetchedSha = crypto.createHash("sha256").update(fetchedZipBuf).digest("hex");
            const diskSha = crypto.createHash("sha256").update(diskZipBuf).digest("hex");

            ok(
                zipFetch.status === 200 &&
                    zipFetch.magic[0] === 0x50 &&
                    zipFetch.magic[1] === 0x4b &&
                    zipFetch.magic[2] === 0x03 &&
                    zipFetch.magic[3] === 0x04 &&
                    zipFetch.byteLength > 10240 &&
                    fetchedSha === diskSha,
                `6a. GET ./downloads/eNotesMgr-Companion-Chrome.zip -> HTTP 200, valid PK\\x03\\x04 ZIP header, ${zipFetch.byteLength} bytes (>10 KB), exact SHA-256 disk parity`
            );

            // Desktop 1280x800 Settings Extension card + 5-step install guide + zero overflow
            await vaultPage.click("#btn-settings");
            await vaultPage.waitForSelector("#btn-download-ext-zip");
            const desktopExtUi = await vaultPage.evaluate(() => {
                const dl = document.getElementById("btn-download-ext-zip");
                const steps = Array.from(document.querySelectorAll("#set-ext-install-steps li")).map((li) =>
                    li.textContent.trim()
                );
                const status = document.getElementById("set-ext-bridge-status");
                const toggle = document.getElementById("set-ext-bridge-enabled");
                const box = document.querySelector(".ext-companion-box");
                const rect = box ? box.getBoundingClientRect() : null;
                return {
                    href: dl?.getAttribute("href") || "",
                    download: dl?.getAttribute("download") || "",
                    stepCount: steps.length,
                    stepsJoined: steps.join(" | "),
                    statusVisible: Boolean(status && status.offsetParent !== null),
                    toggleVisible: Boolean(toggle && toggle.offsetParent !== null),
                    toggleChecked: Boolean(toggle?.checked),
                    docScrollW: document.documentElement.scrollWidth,
                    docClientW: document.documentElement.clientWidth,
                    boxRight: rect ? rect.right : 0,
                };
            });
            ok(
                desktopExtUi.href === "./downloads/eNotesMgr-Companion-Chrome.zip" &&
                    desktopExtUi.download === "eNotesMgr-Companion-Chrome.zip" &&
                    desktopExtUi.stepCount === 5 &&
                    desktopExtUi.stepsJoined.includes("chrome://extensions") &&
                    desktopExtUi.stepsJoined.includes("Developer mode") &&
                    desktopExtUi.stepsJoined.includes("Load unpacked") &&
                    desktopExtUi.stepsJoined.includes("Alt+Shift+E") &&
                    desktopExtUi.statusVisible &&
                    desktopExtUi.toggleVisible &&
                    desktopExtUi.toggleChecked &&
                    desktopExtUi.docScrollW <= desktopExtUi.docClientW + 1,
                `6b. Desktop 1280x800 Settings renders #btn-download-ext-zip, #set-ext-install-steps (${desktopExtUi.stepCount} items), #set-ext-bridge-status & #set-ext-bridge-enabled with zero overflow`
            );

            // Mobile 360x700 Settings Extension card zero horizontal overflow
            await vaultPage.setViewportSize({ width: 360, height: 700 });
            await vaultPage.waitForTimeout(100);
            const mobileExtUi = await vaultPage.evaluate(() => {
                const box = document.querySelector(".ext-companion-box");
                const rect = box ? box.getBoundingClientRect() : null;
                return {
                    docScrollW: document.documentElement.scrollWidth,
                    docClientW: document.documentElement.clientWidth,
                    boxScrollW: box ? box.scrollWidth : 0,
                    boxClientW: box ? box.clientWidth : 0,
                    boxRight: rect ? rect.right : 0,
                    stepCount: document.querySelectorAll("#set-ext-install-steps li").length,
                };
            });
            ok(
                mobileExtUi.stepCount === 5 &&
                    mobileExtUi.docScrollW <= mobileExtUi.docClientW + 1 &&
                    mobileExtUi.boxScrollW <= mobileExtUi.boxClientW + 1 &&
                    mobileExtUi.boxRight <= 361,
                `6c. Mobile 360x700 Settings Extension card & 5-step install guide have zero horizontal overflow (doc=${mobileExtUi.docScrollW}/${mobileExtUi.docClientW}, box=${mobileExtUi.boxScrollW}/${mobileExtUi.boxClientW}, right=${Math.round(mobileExtUi.boxRight)})`
            );

            await collectPageCspEvents(vaultPage);
            await ctx.close();
        }

        // ====================================================================
        // 7. Interactive Tap/Highlight Login Mapper UI (Desktop + Mobile 360x700)
        // ====================================================================
        console.log("\n=== 7. Interactive Tap/Highlight Login Mapper UI (Desktop, Mobile 360x700, Batch & Edge Cases) ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            const pngDataUrl = `data:${M.MEDIA["picture.png"].mime};base64,${M.MEDIA["picture.png"].b64}`;

            // 7a. User's Exact Screenshot Note ("This is a test\nDdastoor\nPajuhf187") + Mobile 360x700 sticky actions
            await createNoteViaUi(
                page,
                "Screenshot Note",
                "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>"
            );
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");

            const screenshotState = await page.evaluate(() => {
                const dlg = document.getElementById("login-convert-modal");
                const card = dlg.querySelector(".lc-entry-card");
                const label = dlg.querySelector(".lc-notes-preview-label")?.textContent || "";
                const rows = Array.from(dlg.querySelectorAll(".lc-source-lines .lc-source-line")).map((r) => ({
                    text: r.querySelector(".lc-line-text")?.textContent || "",
                    assigned: r.classList.contains("is-assigned"),
                    badges: Array.from(r.querySelectorAll(".lc-line-badge")).map((b) => b.textContent.trim()),
                }));
                const assignDisabled = Array.from(dlg.querySelectorAll(".btn-lc-assign")).every((b) => b.disabled);
                const returnDisabled = Boolean(dlg.querySelector(".btn-lc-return-notes")?.disabled);
                return {
                    username: card.querySelector(".lc-username").value,
                    password: card.querySelector(".lc-password").value,
                    activeTarget: card.classList.contains("is-active-target"),
                    label,
                    rows,
                    assignDisabled,
                    returnDisabled,
                };
            });

            ok(
                screenshotState.username === "Ddastoor" &&
                    screenshotState.password === "Pajuhf187" &&
                    screenshotState.activeTarget &&
                    screenshotState.label.includes("1 kept under Notes:") &&
                    screenshotState.rows.length === 3 &&
                    screenshotState.rows[0].text === "This is a test" &&
                    !screenshotState.rows[0].assigned &&
                    screenshotState.rows[1].text === "Ddastoor" &&
                    screenshotState.rows[1].assigned &&
                    screenshotState.rows[1].badges.includes("Username") &&
                    screenshotState.rows[2].text === "Pajuhf187" &&
                    screenshotState.rows[2].assigned &&
                    screenshotState.rows[2].badges.includes("Password") &&
                    screenshotState.assignDisabled &&
                    screenshotState.returnDisabled,
                "7a. Exact screenshot note pre-fills Ddastoor/Pajuhf187, marks 1 kept under Notes: & Username/Password badges, and disables assign chips until selection"
            );

            // Resize to Mobile 360x700 while open -> BOTH Cancel and Apply Conversion 100% visible inside viewport with zero horizontal overflow
            await page.setViewportSize({ width: 360, height: 700 });
            await page.waitForTimeout(100);
            const mobileViewportAudit = await page.evaluate(() => {
                const dlg = document.getElementById("login-convert-modal");
                const card = dlg.querySelector(".native-modal-card");
                const cancelRect = document.getElementById("btn-lc-cancel").getBoundingClientRect();
                const applyRect = document.getElementById("btn-lc-apply").getBoundingClientRect();
                const inViewport = (r) =>
                    r.width > 0 && r.height > 0 && r.top >= 0 && r.bottom <= 700 && r.left >= 0 && r.right <= 360;
                return {
                    docScrollW: document.documentElement.scrollWidth,
                    docClientW: document.documentElement.clientWidth,
                    dlgScrollW: dlg.scrollWidth,
                    dlgClientW: dlg.clientWidth,
                    cardScrollW: card.scrollWidth,
                    cardClientW: card.clientWidth,
                    cancelVisible: inViewport(cancelRect),
                    applyVisible: inViewport(applyRect),
                    cancelBottom: Math.round(cancelRect.bottom),
                    applyBottom: Math.round(applyRect.bottom),
                };
            });
            ok(
                mobileViewportAudit.cancelVisible &&
                    mobileViewportAudit.applyVisible &&
                    mobileViewportAudit.docScrollW <= mobileViewportAudit.docClientW + 1 &&
                    mobileViewportAudit.dlgScrollW <= mobileViewportAudit.dlgClientW + 1 &&
                    mobileViewportAudit.cardScrollW <= mobileViewportAudit.cardClientW + 1,
                `7b. Mobile 360x700: Cancel (bottom=${mobileViewportAudit.cancelBottom}) & Apply Conversion (bottom=${mobileViewportAudit.applyBottom}) are 100% visible inside viewport with zero overflow`
            );

            await page.click("#btn-lc-cancel");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));

            // 7c. Interactive 1-Tap Line Assign, Keyboard Toggle & Misclassification Swap on Mobile 360x700
            await createNoteViaUi(
                page,
                "Swap Misclass Note",
                "<div>Info note</div><div>WrongGuess99</div><div>RealUserHandle</div><div>RealSecret#77</div>"
            );
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");

            // Keyboard Enter toggles selection on first source line
            const firstRow = page.locator("#login-convert-modal .lc-source-line").first();
            await firstRow.focus();
            await page.keyboard.press("Enter");
            const kbSelectedOn = await firstRow.evaluate((el) => el.classList.contains("is-selected"));
            await page.keyboard.press("Enter");
            const kbSelectedOff = await firstRow.evaluate((el) => !el.classList.contains("is-selected"));

            // Tap RealUserHandle -> Username
            await page.locator("#login-convert-modal .lc-source-line", { hasText: "RealUserHandle" }).click();
            await page.click('#login-convert-modal .btn-lc-assign[data-assign-field="username"]');

            // Tap RealSecret#77 -> Password
            await page.locator("#login-convert-modal .lc-source-line", { hasText: "RealSecret#77" }).click();
            await page.click('#login-convert-modal .btn-lc-assign[data-assign-field="password"]');

            // Tap WrongGuess99: if still assigned, return to Notes; also explicitly verify Return to Notes round-trip
            const wrongRow = page.locator("#login-convert-modal .lc-source-line", { hasText: "WrongGuess99" });
            await wrongRow.click();
            const wrongWasAssigned = await wrongRow.evaluate((el) => el.classList.contains("is-assigned"));
            if (!wrongWasAssigned) {
                await page.click('#login-convert-modal .btn-lc-assign[data-assign-field="website"]');
            }
            const wrongAssignedNow = await wrongRow.evaluate((el) => el.classList.contains("is-assigned"));
            await page.click("#login-convert-modal .btn-lc-return-notes");
            const wrongReturned = await page.evaluate(() => {
                const rows = Array.from(document.querySelectorAll("#login-convert-modal .lc-source-line"));
                const target = rows.find((r) => (r.querySelector(".lc-line-text")?.textContent || "") === "WrongGuess99");
                return {
                    assigned: Boolean(target?.classList.contains("is-assigned")),
                    websiteVal: document.querySelector("#login-convert-modal .lc-website")?.value || "",
                    labelText: document.querySelector("#login-convert-modal .lc-notes-preview-label")?.textContent || "",
                };
            });

            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const swappedHtml = decryptNormalNote("Swap Misclass Note");
            const swappedExtracted = LP.extractAllLoginsFromHtml(swappedHtml, "Swap Misclass Note");
            const swapNotesIdx = swappedHtml.indexOf("Notes:");
            const swapNotesTail = swapNotesIdx >= 0 ? swappedHtml.slice(swapNotesIdx) : "";
            const countOcc = (hay, needle) => hay.split(needle).length - 1;

            ok(
                kbSelectedOn &&
                    kbSelectedOff &&
                    wrongAssignedNow &&
                    !wrongReturned.assigned &&
                    wrongReturned.websiteVal === "" &&
                    wrongReturned.labelText.includes("2 kept under Notes:"),
                "7c. Keyboard Enter toggles selection & Return to Notes unassigns line and clears field cleanly"
            );
            ok(
                LP.isAlreadyStructuredLogin(swappedHtml) &&
                    swappedExtracted.logins.length === 1 &&
                    swappedExtracted.logins[0].username === "RealUserHandle" &&
                    swappedExtracted.logins[0].password === "RealSecret#77" &&
                    swapNotesTail.includes("Info note") &&
                    swapNotesTail.includes("WrongGuess99") &&
                    countOcc(swappedHtml, "RealUserHandle") === 1 &&
                    countOcc(swappedHtml, "RealSecret#77") === 1 &&
                    countOcc(swappedHtml, "Info note") === 1 &&
                    countOcc(swappedHtml, "WrongGuess99") === 1,
                "7d. 1-Tap Line Assign & Misclassification Swap on Mobile 360x700 saves exact Username/Password & preserves Info note + WrongGuess99 under Notes: with ZERO duplicates or drops"
            );

            // Return to Desktop 1280x800 for Substring Highlight, Multi-Login, Image Block & Batch Wizard
            await page.setViewportSize({ width: 1280, height: 800 });

            // 7e. Interactive Highlight Substring Assign
            await createNoteViaUi(
                page,
                "Substring Prose Note",
                "<div>My bank login is ddastoor and support is 1800-123-4567</div>"
            );
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");

            await page.evaluate(() => {
                const textEl = document.querySelector("#login-convert-modal .lc-source-line .lc-line-text");
                const textNode = textEl.firstChild;
                const start = textNode.nodeValue.indexOf("ddastoor");
                const range = document.createRange();
                range.setStart(textNode, start);
                range.setEnd(textNode, start + "ddastoor".length);
                const sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(range);
            });
            await page.waitForFunction(() => {
                const hint = document.querySelector("#login-convert-modal .lc-assign-hint")?.textContent || "";
                const btn = document.querySelector('#login-convert-modal .btn-lc-assign[data-assign-field="username"]');
                return hint.includes("ddastoor") && hint.includes("keeps rest of line in Notes:") && btn && !btn.disabled;
            }, { timeout: 5000 });

            await page.click('#login-convert-modal .btn-lc-assign[data-assign-field="username"]');
            const afterSubAssign = await page.evaluate(() => {
                const dlg = document.getElementById("login-convert-modal");
                const row = dlg.querySelector(".lc-source-line");
                return {
                    username: dlg.querySelector(".lc-username").value,
                    lineAssigned: Boolean(row?.classList.contains("is-assigned")),
                    label: dlg.querySelector(".lc-notes-preview-label")?.textContent || "",
                };
            });
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const subFinalHtml = decryptNormalNote("Substring Prose Note");
            const subNotesIdx = subFinalHtml.indexOf("Notes:");
            const subNotesTail = subNotesIdx >= 0 ? subFinalHtml.slice(subNotesIdx) : "";
            ok(
                afterSubAssign.username === "ddastoor" &&
                    !afterSubAssign.lineAssigned &&
                    afterSubAssign.label.includes("1 kept under Notes:") &&
                    subFinalHtml.includes("ddastoor") &&
                    subNotesTail.includes("My bank login is ddastoor and support is 1800-123-4567"),
                "7e. Highlight Substring Assign extracts 'ddastoor' into Username while keeping full prose sentence unassigned under Notes:"
            );

            // 7f. Multi-Login Interactive Assignment & Remove Returns Lines to Notes:
            await createNoteViaUi(
                page,
                "Multi Assign Note",
                "<div>PrimaryMemo</div><div>SecondHandle</div><div>SecondPass#88</div><div>FooterNote</div>"
            );
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");

            await page.click("#btn-lc-add-entry");
            const afterAddTarget = await page.evaluate(() => {
                const cards = document.querySelectorAll("#login-convert-modal .lc-entry-card");
                return {
                    count: cards.length,
                    card0Active: cards[0]?.classList.contains("is-active-target"),
                    card1Active: cards[1]?.classList.contains("is-active-target"),
                    targetText: document.querySelector("#login-convert-modal .lc-assign-target")?.textContent || "",
                };
            });

            // Switch to card 0 and back to card 1 to verify target toggling
            await page.locator("#login-convert-modal .lc-entry-card").nth(0).click();
            const targetAfterClick0 = await page.textContent("#login-convert-modal .lc-assign-target");
            await page.locator("#login-convert-modal .lc-entry-card").nth(1).click();

            // Assign SecondHandle & SecondPass#88 to Login 2
            await page.locator("#login-convert-modal .lc-source-line", { hasText: "SecondHandle" }).click();
            await page.click('#login-convert-modal .btn-lc-assign[data-assign-field="username"]');
            await page.locator("#login-convert-modal .lc-source-line", { hasText: "SecondPass#88" }).click();
            await page.click('#login-convert-modal .btn-lc-assign[data-assign-field="password"]');

            const multiAssigned = await page.evaluate(() => {
                const cards = document.querySelectorAll("#login-convert-modal .lc-entry-card");
                const badges = Array.from(document.querySelectorAll("#login-convert-modal .lc-line-badge")).map((b) =>
                    b.textContent.trim()
                );
                return {
                    card1User: cards[1]?.querySelector(".lc-username")?.value || "",
                    card1Pass: cards[1]?.querySelector(".lc-password")?.value || "",
                    badges,
                };
            });

            // Remove Login 2 -> verify lines return to Notes:
            await page.locator("#login-convert-modal .lc-entry-card").nth(1).locator(".lc-remove-entry").click();
            const afterRemoveMulti = await page.evaluate(() => {
                const rows = Array.from(document.querySelectorAll("#login-convert-modal .lc-source-line"));
                const byText = (t) => rows.find((r) => (r.querySelector(".lc-line-text")?.textContent || "") === t);
                return {
                    cardCount: document.querySelectorAll("#login-convert-modal .lc-entry-card").length,
                    targetText: document.querySelector("#login-convert-modal .lc-assign-target")?.textContent || "",
                    secondHandleAssigned: Boolean(byText("SecondHandle")?.classList.contains("is-assigned")),
                    secondPassAssigned: Boolean(byText("SecondPass#88")?.classList.contains("is-assigned")),
                };
            });
            await page.click("#btn-lc-cancel");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));

            ok(
                afterAddTarget.count === 2 &&
                    !afterAddTarget.card0Active &&
                    afterAddTarget.card1Active &&
                    afterAddTarget.targetText.includes("Login 2") &&
                    targetAfterClick0.includes("Login 1") &&
                    multiAssigned.card1User === "SecondHandle" &&
                    multiAssigned.card1Pass === "SecondPass#88" &&
                    multiAssigned.badges.includes("Login 2 \u00b7 Username") &&
                    multiAssigned.badges.includes("Login 2 \u00b7 Password") &&
                    afterRemoveMulti.cardCount === 1 &&
                    afterRemoveMulti.targetText.includes("Login 1") &&
                    !afterRemoveMulti.secondHandleAssigned &&
                    !afterRemoveMulti.secondPassAssigned,
                "7f. Multi-Login interactive assignment switches active targets cleanly, labels Login 2 badges, and returns lines to Notes: on Remove"
            );

            // 7g. Negative/Edge: Image-Only Block (.is-image-block) keeps assign buttons disabled & preserves image
            await createNoteViaUi(
                page,
                "Image Guard Note",
                `<div>Website: imgbank.co.in</div><div>Username: img_user</div><div>Password: ||ImgPass#33||</div><div><img src="${pngDataUrl}" alt="Card Scan" /></div>`
            );
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");

            // First select a normal line (enables assign buttons), then click .is-image-block -> disables all assign buttons
            await page.locator("#login-convert-modal .lc-source-line:not(.is-image-block)").first().click();
            const enabledBeforeImg = await page.evaluate(
                () => !document.querySelector('#login-convert-modal .btn-lc-assign[data-assign-field="username"]').disabled
            );
            await page.locator("#login-convert-modal .lc-source-line.is-image-block").first().click({ force: true });
            const imgClickState = await page.evaluate(() => {
                const dlg = document.getElementById("login-convert-modal");
                const imgRow = dlg.querySelector(".lc-source-line.is-image-block");
                return {
                    allAssignDisabled: Array.from(dlg.querySelectorAll(".btn-lc-assign")).every((b) => b.disabled),
                    returnDisabled: Boolean(dlg.querySelector(".btn-lc-return-notes")?.disabled),
                    ariaDisabled: imgRow?.getAttribute("aria-disabled"),
                    imgText: imgRow?.textContent || "",
                };
            });
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const imgConvertedHtml = decryptNormalNote("Image Guard Note");
            const imgNotesTail = imgConvertedHtml.slice(Math.max(0, imgConvertedHtml.indexOf("Notes:")));
            ok(
                enabledBeforeImg &&
                    imgClickState.allAssignDisabled &&
                    imgClickState.returnDisabled &&
                    imgClickState.ariaDisabled === "true" &&
                    imgClickState.imgText.includes("Embedded image") &&
                    imgNotesTail.includes(M.MEDIA["picture.png"].b64),
                "7g. Negative: clicking .is-image-block disables all assign chips and preserves embedded PNG verbatim under Notes:"
            );

            // 7h. Batch Wizard Interactive Assignment & Mobile 360x700 zero overflow
            seedDriveNote(
                "Batch Interactive Bank",
                "<div>Website: batchtap.co.in</div><div>old_wrong_user</div><div>Password: ||BatchTap#66||</div><div>real_batch_user</div><div>Branch: Pune</div>"
            );
            await page.click("#btn-settings");
            await page.waitForSelector("#btn-batch-convert-logins:not([disabled])");
            await page.click("#btn-batch-convert-logins");
            await page.waitForSelector("#batch-convert-modal[open]");

            // Advance past any other unstructured notes until "Batch Interactive Bank" is active
            for (let guard = 0; guard < 5; guard++) {
                const prog = (await page.textContent("#bc-progress")) || "";
                if (prog.includes("Batch Interactive Bank")) break;
                await page.click("#btn-bc-skip");
                await page.waitForTimeout(100);
            }

            // First assign old_wrong_user as Username, then tap real_batch_user -> verify lossless swap!
            await page.locator("#batch-convert-modal .lc-source-line", { hasText: "old_wrong_user" }).click();
            await page.click('#batch-convert-modal .btn-lc-assign[data-assign-field="username"]');
            await page.locator("#batch-convert-modal .lc-source-line", { hasText: "real_batch_user" }).click();
            await page.click('#batch-convert-modal .btn-lc-assign[data-assign-field="username"]');
            const batchInteractiveCheck = await page.evaluate(() => {
                const dlg = document.getElementById("batch-convert-modal");
                const rows = Array.from(dlg.querySelectorAll(".lc-source-line"));
                const oldRow = rows.find((r) => (r.querySelector(".lc-line-text")?.textContent || "") === "old_wrong_user");
                return {
                    usernameVal: dlg.querySelector(".lc-username")?.value || "",
                    oldAssigned: Boolean(oldRow?.classList.contains("is-assigned")),
                    lineCount: rows.length,
                };
            });

            // Mobile 360x700 zero overflow on #batch-convert-modal
            await page.setViewportSize({ width: 360, height: 700 });
            await page.waitForTimeout(100);
            const batchMobileOverflow = await page.evaluate(() => {
                const dlg = document.getElementById("batch-convert-modal");
                const card = dlg.querySelector(".native-modal-card");
                const rect = dlg.getBoundingClientRect();
                return {
                    docScrollW: document.documentElement.scrollWidth,
                    docClientW: document.documentElement.clientWidth,
                    dlgScrollW: dlg.scrollWidth,
                    dlgClientW: dlg.clientWidth,
                    cardScrollW: card.scrollWidth,
                    cardClientW: card.clientWidth,
                    rectLeft: rect.left,
                    rectRight: rect.right,
                };
            });

            await page.click("#btn-bc-apply");
            await page.waitForFunction(() => {
                const dlg = document.getElementById("batch-convert-modal");
                if (!dlg) return true;
                const prog = document.getElementById("bc-progress")?.textContent || "";
                return !prog.includes("Batch Interactive Bank");
            }, { timeout: 10000 });
            if (await page.locator("#batch-convert-modal[open]").count()) {
                await page.click("#btn-bc-done");
            }
            await page.waitForFunction(() => !document.getElementById("batch-convert-modal"));

            const batchSavedHtml = decryptNormalNote("Batch Interactive Bank");
            const batchSavedExtracted = LP.extractAllLoginsFromHtml(batchSavedHtml, "Batch Interactive Bank");
            const batchNotesTail = batchSavedHtml.slice(Math.max(0, batchSavedHtml.indexOf("Notes:")));

            ok(
                batchInteractiveCheck.lineCount >= 4 &&
                    batchInteractiveCheck.usernameVal === "real_batch_user" &&
                    !batchInteractiveCheck.oldAssigned &&
                    LP.isAlreadyStructuredLogin(batchSavedHtml) &&
                    batchSavedExtracted.logins[0]?.username === "real_batch_user" &&
                    batchNotesTail.includes("old_wrong_user") &&
                    batchNotesTail.includes("Branch: Pune"),
                "7h. Batch Wizard (#batch-convert-modal) supports 1-tap .lc-source-lines assignment & lossless swap into saved note"
            );
            ok(
                batchMobileOverflow.docScrollW <= batchMobileOverflow.docClientW + 1 &&
                    batchMobileOverflow.dlgScrollW <= batchMobileOverflow.dlgClientW + 1 &&
                    batchMobileOverflow.cardScrollW <= batchMobileOverflow.cardClientW + 1 &&
                    batchMobileOverflow.rectLeft >= -1 &&
                    batchMobileOverflow.rectRight <= 361,
                `7i. Mobile 360x700: #batch-convert-modal has zero horizontal overflow (doc=${batchMobileOverflow.docScrollW}/${batchMobileOverflow.docClientW}, dlg=${batchMobileOverflow.dlgScrollW}/${batchMobileOverflow.dlgClientW}, right=${Math.round(batchMobileOverflow.rectRight)})`
            );

            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 8. End-to-End Rotate Password <-> Converter / Bridge / Hygiene / Multi-Login
        // ====================================================================
        console.log("\n=== 8. Rotate Password <-> Login Parser / Converter / Bridge / Hygiene / Multi-Login Interop ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            const ensureEditMode = async (p) => {
                const inEdit = await p.evaluate(
                    () => document.getElementById("btn-edit-toggle")?.getAttribute("aria-pressed") === "true"
                );
                if (!inEdit) {
                    await p.click("#btn-edit-toggle");
                }
                await p.waitForSelector("#btn-rotate-password:visible", { timeout: 10000 });
            };

            // Install postMessage bridge helper in page
            await page.evaluate(() => {
                window.__interopSeq = 0;
                window.__interopBridgeCall = (payload, expectedType, timeoutMs = 4000) =>
                    new Promise((resolve, reject) => {
                        const requestId = `ir_${++window.__interopSeq}_${Math.random().toString(36).slice(2, 8)}`;
                        const timer = setTimeout(() => {
                            window.removeEventListener("message", onMsg);
                            reject(new Error(`Timeout waiting for ${expectedType}`));
                        }, timeoutMs);
                        const onMsg = (ev) => {
                            if (ev.source !== window || ev.origin !== window.location.origin) return;
                            const d = ev.data;
                            if (!d || d.channel !== "enotesmgr-companion-v2") return;
                            if (d.requestId !== requestId || d.type !== expectedType) return;
                            clearTimeout(timer);
                            window.removeEventListener("message", onMsg);
                            resolve(d);
                        };
                        window.addEventListener("message", onMsg);
                        window.postMessage(
                            { channel: "enotesmgr-companion-v2", ...payload, requestId },
                            window.location.origin
                        );
                    });
            });

            // 8a. Convert -> Rotate -> Bridge / Batch / Hygiene Interop
            await createNoteViaUi(
                page,
                "HDFC Interop Note",
                "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>"
            );
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");
            await page.fill("#login-convert-modal .lc-website", "hdfcbank.co.in");
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            // Edit -> Rotate Password -> verify single-login hides #rotate-pw-target -> Apply -> Save
            await ensureEditMode(page);
            await page.click("#btn-rotate-password");
            await page.waitForSelector("#rotate-password-modal[open]");

            const singleRotateUi = await page.evaluate(() => ({
                targetHidden: Boolean(document.getElementById("rotate-pw-target")?.hidden),
                preview: document.getElementById("rotate-pw-preview")?.textContent?.trim() || "",
            }));
            await page.click("#btn-rotate-pw-apply");
            await page.waitForFunction(() => !document.getElementById("rotate-password-modal"));
            await page.click("#tb-save");
            await waitStatus(page);

            const hdfcRotatedHtml = decryptNormalNote("HDFC Interop Note");
            const hdfcExtracted = LP.extractAllLoginsFromHtml(hdfcRotatedHtml, "HDFC Interop Note");
            ok(
                singleRotateUi.targetHidden &&
                    singleRotateUi.preview.length >= 16 &&
                    singleRotateUi.preview !== "Pajuhf187" &&
                    hdfcExtracted.logins.length === 1 &&
                    hdfcExtracted.logins[0].password === singleRotateUi.preview &&
                    /Previous password \(\d{4}-\d{2}-\d{2}\):/.test(hdfcRotatedHtml) &&
                    hdfcRotatedHtml.includes('<span class="secret-mask">Pajuhf187</span>') &&
                    hdfcRotatedHtml.includes("This is a test"),
                "8a. Convert -> Rotate hides #rotate-pw-target on single login, updates active password & archives old password masked"
            );

            // Live extensionBridge FETCH_CREDENTIAL returns ONLY the NEW rotated password!
            const bridgeAfterRotate = await page.evaluate(async (host) => {
                const ack = await window.__interopBridgeCall(
                    { type: "ENOTESMGR_BRIDGE_HELLO" },
                    "ENOTESMGR_BRIDGE_ACK"
                );
                const q = await window.__interopBridgeCall(
                    { type: "ENOTESMGR_QUERY_MATCHES", nonce: ack.nonce, hostname: host },
                    "ENOTESMGR_QUERY_MATCHES_RESULT"
                );
                const first = q.matches?.[0];
                const cred = first
                    ? await window.__interopBridgeCall(
                          {
                              type: "ENOTESMGR_FETCH_CREDENTIAL",
                              nonce: ack.nonce,
                              matchId: first.matchId,
                              hostname: host,
                          },
                          "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                      )
                    : null;
                return { q, cred };
            }, MOCK_BANK_HOST);

            ok(
                bridgeAfterRotate.q?.ok === true &&
                    bridgeAfterRotate.q.matches.length === 1 &&
                    bridgeAfterRotate.cred?.ok === true &&
                    bridgeAfterRotate.cred.username === "Ddastoor" &&
                    bridgeAfterRotate.cred.password === singleRotateUi.preview &&
                    bridgeAfterRotate.cred.password !== "Pajuhf187",
                "8b. Live extensionBridge FETCH_CREDENTIAL returns ONLY the NEW rotated password (never archived Pajuhf187)"
            );

            // Settings Batch Wizard skips rotated structured note AND Password Hygiene Audit ignores archived old password!
            await page.click("#btn-settings");
            await page.waitForSelector("#btn-batch-convert-logins:not([disabled])");
            await page.click("#btn-batch-convert-logins");
            await page.waitForSelector("#set-batch-convert-status:not([hidden])");
            const batchAfterRotate = await page.evaluate(() => ({
                modalOpen: Boolean(document.getElementById("batch-convert-modal")),
                status: document.getElementById("set-batch-convert-status")?.textContent?.trim() || "",
            }));

            await page.click("#btn-audit-passwords");
            await page.waitForSelector("#audit-results:not([hidden])");
            const hygieneAfterRotate = await page.evaluate(() => ({
                summary: document.getElementById("audit-local-summary")?.textContent?.trim() || "",
                fullText: document.getElementById("audit-results")?.textContent?.trim() || "",
            }));

            ok(
                !batchAfterRotate.modalOpen &&
                    batchAfterRotate.status.includes("No unstructured login notes found"),
                `8c. Settings Batch Wizard skips rotated structured note ("${batchAfterRotate.status}")`
            );
            ok(
                hygieneAfterRotate.summary.includes("Checked: 1") &&
                    hygieneAfterRotate.summary.includes("Weak: 0") &&
                    hygieneAfterRotate.fullText.includes("All audited passwords look strong and unique"),
                `8d. Settings Password Hygiene Audit ignores archived weak old password ("${hygieneAfterRotate.summary}")`
            );

            await page.click("#set-cancel");
            await onMain(page);
            await waitStatus(page);

            // 8e. Rotate FIRST -> Convert SECOND
            await createNoteViaUi(
                page,
                "ICICI Rotate First",
                "<div>Website: icicibank.co.in</div><div>Username: user1</div><div>Password: ||OldWeak123||</div>"
            );
            await ensureEditMode(page);
            await page.click("#btn-rotate-password");
            await page.waitForSelector("#rotate-password-modal[open]");
            const iciciRotatedPw = await page.evaluate(
                () => document.getElementById("rotate-pw-preview")?.textContent?.trim() || ""
            );
            await page.click("#btn-rotate-pw-apply");
            await page.waitForFunction(() => !document.getElementById("rotate-password-modal"));
            await page.click("#tb-save");
            await waitStatus(page);

            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");

            const rotateFirstPrefill = await page.evaluate(() => {
                const dlg = document.getElementById("login-convert-modal");
                const prevRow = Array.from(dlg.querySelectorAll(".lc-source-line")).find((r) =>
                    (r.querySelector(".lc-line-text")?.textContent || "").includes("Previous password")
                );
                return {
                    website: dlg.querySelector(".lc-website")?.value || "",
                    username: dlg.querySelector(".lc-username")?.value || "",
                    password: dlg.querySelector(".lc-password")?.value || "",
                    prevFound: Boolean(prevRow),
                    prevAssigned: Boolean(prevRow?.classList.contains("is-assigned")),
                };
            });
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            const iciciConvertedHtml = decryptNormalNote("ICICI Rotate First");
            const iciciNotesTail = iciciConvertedHtml.slice(Math.max(0, iciciConvertedHtml.indexOf("Notes:")));
            const iciciExtracted = LP.extractAllLoginsFromHtml(iciciConvertedHtml, "ICICI Rotate First");
            ok(
                rotateFirstPrefill.website.includes("icicibank.co.in") &&
                    rotateFirstPrefill.username === "user1" &&
                    rotateFirstPrefill.password === iciciRotatedPw &&
                    rotateFirstPrefill.prevFound &&
                    !rotateFirstPrefill.prevAssigned &&
                    LP.isAlreadyStructuredLogin(iciciConvertedHtml) &&
                    iciciExtracted.logins[0]?.password === iciciRotatedPw &&
                    /Previous password \(\d{4}-\d{2}-\d{2}\):/.test(iciciNotesTail) &&
                    iciciNotesTail.includes('<span class="secret-mask">OldWeak123</span>'),
                "8e. Rotate FIRST -> Convert SECOND extracts active rotated password & preserves Previous password masked (<span class=\"secret-mask\">) inside Notes:"
            );

            // 8f. Multi-Login Converted Note -> Rotate Login 2 via #rotate-pw-target
            await createNoteViaUi(
                page,
                "Dual Portal Bank",
                [
                    "<div><b>Personal</b></div>",
                    "<div>Website: personal.hdfcbank.co.in</div>",
                    "<div>Username: alice</div>",
                    "<div>Password: ||PassOne#11||</div>",
                    "<div><br></div>",
                    "<div><b>Corporate</b></div>",
                    "<div>Website: corp.hdfcbank.co.in</div>",
                    "<div>Username: corp_alice</div>",
                    "<div>Password: ||PassTwo#22||</div>",
                    "<div>Account manager: Raj</div>",
                ].join("")
            );
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-convert-login");
            await page.click("#btn-convert-login");
            await page.waitForSelector("#login-convert-modal[open]");
            await page.click("#btn-lc-apply");
            await page.waitForFunction(() => !document.getElementById("login-convert-modal"));
            await waitStatus(page);

            await ensureEditMode(page);
            await page.click("#btn-rotate-password");
            await page.waitForSelector("#rotate-password-modal[open]");

            const multiRotateUi = await page.evaluate(() => {
                const sel = document.getElementById("rotate-pw-target");
                const opts = sel
                    ? Array.from(sel.options).map((o) => ({ value: o.value, text: o.textContent.trim() }))
                    : [];
                return {
                    visible: Boolean(sel && !sel.hidden && sel.offsetParent !== null),
                    opts,
                    preview: document.getElementById("rotate-pw-preview")?.textContent?.trim() || "",
                };
            });

            await page.selectOption("#rotate-pw-target", "1");
            await page.click("#btn-rotate-pw-apply");
            await page.waitForFunction(() => !document.getElementById("rotate-password-modal"));
            await page.click("#tb-save");
            await waitStatus(page);

            const dualRotatedHtml = decryptNormalNote("Dual Portal Bank");
            const dualExtracted = LP.extractAllLoginsFromHtml(dualRotatedHtml, "Dual Portal Bank");
            ok(
                multiRotateUi.visible &&
                    multiRotateUi.opts.length === 2 &&
                    multiRotateUi.opts[0].value === "0" &&
                    multiRotateUi.opts[0].text.includes("Login 1") &&
                    multiRotateUi.opts[0].text.includes("Personal") &&
                    multiRotateUi.opts[0].text.includes("alice") &&
                    multiRotateUi.opts[1].value === "1" &&
                    multiRotateUi.opts[1].text.includes("Login 2") &&
                    multiRotateUi.opts[1].text.includes("Corporate") &&
                    multiRotateUi.opts[1].text.includes("corp_alice") &&
                    dualExtracted.logins.length === 2 &&
                    dualExtracted.logins[0].password === "PassOne#11" &&
                    dualExtracted.logins[1].password === multiRotateUi.preview &&
                    dualRotatedHtml.includes('<span class="secret-mask">PassTwo#22</span>') &&
                    dualRotatedHtml.includes("Account manager: Raj"),
                "8f. Multi-login converted note shows #rotate-pw-target with 2 labeled options, rotates ONLY Login 2 while keeping Login 1 completely untouched"
            );

            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 9. Global Integrity Audit (Errors, CSP, External Net, Locked Files, Branding)
        // ====================================================================
        console.log("\n=== 9. Global Integrity Audit ===");
        ok(
            allPageErrors.length === 0,
            "0 uncaught pageerrors across all Wave 8 browser flows" +
                (allPageErrors.length ? ": " + allPageErrors.join(" | ") : "")
        );
        ok(
            allCspViolations.length === 0,
            "0 CSP violations across all Wave 8 browser flows" +
                (allCspViolations.length ? ": " + allCspViolations.join(" | ") : "")
        );
        ok(
            unexpectedExternalRequests.length === 0,
            "0 unexpected external network requests across all Wave 8 browser flows" +
                (unexpectedExternalRequests.length ? ": " + unexpectedExternalRequests.join(" | ") : "")
        );

        const coreDiff = spawnSync(
            "git",
            ["-C", ROOT, "diff", "--name-only", PRE_FEATURE_COMMIT, "--", ...CORE_FORMAT_CODE],
            { encoding: "utf8" }
        );
        ok(
            coreDiff.status === 0 && coreDiff.stdout.trim() === "",
            `${CORE_FORMAT_CODE.length} locked CORE_FORMAT_CODE files remain byte-for-byte unchanged from ${PRE_FEATURE_COMMIT}`
        );

        const exportDiff = spawnSync(
            "git",
            ["-C", ROOT, "diff", "--name-only", "HEAD", "--", "www/js/lib/noteExport.js"],
            { encoding: "utf8" }
        );
        ok(
            exportDiff.status === 0 && exportDiff.stdout.trim() === "",
            "www/js/lib/noteExport.js remains untouched"
        );

        const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b");
        const wave8Files = [
            "www/js/lib/loginParser.js",
            "www/js/lib/extensionBridge.js",
            "www/js/pages/main.js",
            "www/js/pages/settings.js",
            "www/css/styles.css",
            "chrome-extension/content/inline-suggest.js",
            "chrome-extension/content/vault-bridge.js",
            "chrome-extension/lib/companion-ui.js",
            "chrome-extension/sidepanel/sidepanel.html",
            "chrome-extension/sidepanel/sidepanel.js",
            "tests/phase5-wave8.test.mjs",
            "tests/browser/phase5-wave8.test.cjs",
        ];
        const bareHits = wave8Files.filter((rel) => bareNameRe.test(fs.readFileSync(path.join(ROOT, rel), "utf8")));
        ok(
            bareHits.length === 0,
            "0 bare product-name typos across Wave 8 libraries, UI pages, styles, extension, and test suites" +
                (bareHits.length ? ": " + bareHits.join(", ") : "")
        );

        await browser.close();
        finish();
    } finally {
        await cleanup();
    }
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
