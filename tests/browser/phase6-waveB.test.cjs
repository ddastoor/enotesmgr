// Phase 6 Wave B end-to-end Playwright suite (PC Web + Chrome Companion Extension v2.1.0):
// Covers EVERY Wave B feature on real Chromium:
//   1. Companion Extension v2.1.0 + Live Bridge + Closed Shadow DOM (#6, #7, #17, #18, #20):
//      - #7  Inline Password Generator on signup / change-password (fills BOTH new + confirm!)
//      - #20 Inline +alias Email Insert + Settings custom email_alias_base (0-byte default parity)
//            + Used Email Aliases Tracker modal (excludes locked Sensitive Notes) + Login Converter +alias helper
//      - #6  Save New Login prompt (creates structured encrypted Drive note) & Update Password prompt
//            (rotates active password preserving Previous password: line!), disabled when vault locked
//      - #18 Lookalike / Phishing Domain Guard flags hdfc.bank.in.evil.com (subdomain_spoof) &
//            xn--hdfc-8ve.com (punycode_homograph) in closed Shadow DOM
//      - #17 Context menu actions (fill-user, fill-pass, copy-totp, gen-pass, insert-alias) &
//            Ctrl+Shift+L quick-fill shortcut with closed Shadow DOM feedback toast
//   2. #8  Side-by-Side Split View on PC (1280x800):
//      - Pin reference note, independent scroll, Shoulder-Surfing masking, locked Sensitive exclusion,
//        immediate DOM scrub on Lock, hidden on narrow mobile viewport (390x844)
//   3. #19 PC Drag-and-Drop Multi-File Upload & Drop-Into-Editor:
//      - Drop image onto #editor in Edit Mode -> embeds inline .media-embed img
//      - Drop 2 files onto workspace -> #batch-upload-modal uploads as Normal Notes AND Sensitive Notes
//   4. #9  Local Encrypted Folder Backup Reminder (stubbed window.showDirectoryPicker):
//      - Pick folder in Settings, write encrypted .enotesmgr-backup.json, verify zero plaintext,
//        verify overdue reminder pill appears on main page & hides after 1-click Backup Now
//   5. Global Integrity Audit (0 pageerrors, 0 CSP violations, 0 unexpected external requests)
//
// Usage: node phase6-waveB.test.cjs [baseUrl]   (normally via ../run-all.mjs)

const http = require("http");
const path = require("path");
const crypto = require("crypto");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs");

const ROOT = path.join(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "chrome-extension");

const MASTER_PW = "WaveBMaster!2027";
const SENS_PW = "SensWaveB!9999";
const DEFAULT_EMAIL = "tester@gmail.com";
const TEST_TOTP_SECRET = "JBSWY3DPEHPK3PXP";

const MOCK_SIGNUP_HOST = "accounts.shopdemo.com";
const MOCK_SIGNUP_ORIGIN = `https://${MOCK_SIGNUP_HOST}`;
const MOCK_BANK_HOST = "now.hdfc.bank.in";
const MOCK_BANK_ORIGIN = `https://${MOCK_BANK_HOST}`;
const MOCK_SPOOF_HOST = "hdfc.bank.in.evil.com";
const MOCK_SPOOF_ORIGIN = `https://${MOCK_SPOOF_HOST}`;
const MOCK_PUNY_HOST = "xn--hdfc-8ve.com";
const MOCK_PUNY_ORIGIN = `https://${MOCK_PUNY_HOST}`;

function startWaveBMockServer(fs) {
    const inlineSuggestCode = fs.readFileSync(path.join(EXT_DIR, "content", "inline-suggest.js"), "utf8");

    const signupHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ShopDemo Signup</title>
  <style>
    body { font-family: system-ui, sans-serif; padding: 24px; }
    input { display: block; width: 320px; height: 36px; margin: 8px 0 14px; padding: 4px 10px; }
  </style>
</head>
<body>
  <h1>Create ShopDemo Account</h1>
  <form id="signup-form">
    <label for="su-email">Email Address</label>
    <input id="su-email" name="email" type="email" autocomplete="email" />
    <label for="su-new-pw">New Password</label>
    <input id="su-new-pw" name="new_password" type="password" autocomplete="new-password" />
    <label for="su-confirm-pw">Confirm Password</label>
    <input id="su-confirm-pw" name="confirm_password" type="password" autocomplete="new-password" />
    <button id="su-submit" type="submit">Create Account</button>
  </form>
  <script src="/form-prevent.js"></script>
  <script src="/inline-suggest.js"></script>
</body>
</html>`;

    const bankLoginHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>HDFC NetBanking Login</title>
  <style>
    body { font-family: system-ui, sans-serif; padding: 24px; }
    input { display: block; width: 320px; height: 36px; margin: 8px 0 14px; padding: 4px 10px; }
  </style>
</head>
<body>
  <h1>HDFC NetBanking</h1>
  <form id="bank-form">
    <label for="bank-user">Username / Customer ID</label>
    <input id="bank-user" name="username" type="text" autocomplete="username" />
    <label for="bank-pass">Password</label>
    <input id="bank-pass" name="password" type="password" autocomplete="current-password" />
    <button id="bank-submit" type="submit">Sign In</button>
  </form>
  <script src="/form-prevent.js"></script>
  <script src="/inline-suggest.js"></script>
</body>
</html>`;

    const formPreventJs = `
document.querySelectorAll("form").forEach((f) => {
  f.addEventListener("submit", (e) => {
    e.preventDefault();
    window.__lastSubmitted = true;
  });
});
`;

    const serveAsset = (pathname) => {
        if (pathname === "/signup.html") return { status: 200, type: "text/html; charset=utf-8", body: signupHtml };
        if (pathname === "/login.html") return { status: 200, type: "text/html; charset=utf-8", body: bankLoginHtml };
        if (pathname === "/form-prevent.js") return { status: 200, type: "application/javascript; charset=utf-8", body: formPreventJs };
        if (pathname === "/inline-suggest.js") return { status: 200, type: "application/javascript; charset=utf-8", body: inlineSuggestCode };
        return { status: 404, type: "text/plain", body: "Not found" };
    };

    return new Promise((resolve, reject) => {
        const server = http.createServer((req, res) => {
            const u = new URL(req.url, "http://127.0.0.1");
            const asset = serveAsset(u.pathname);
            res.writeHead(asset.status, { "Content-Type": asset.type, "Cache-Control": "no-store" });
            res.end(asset.body);
        });
        server.on("error", reject);
        server.listen(0, "127.0.0.1", () => {
            const { port } = server.address();
            resolve({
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
    const mockServer = await startWaveBMockServer(fs);

    const cleanup = async () => {
        drive.offline = false;
        drive.gisOffline = false;
        drive.userEmail = DEFAULT_EMAIL;
        drive.displayName = "Test User";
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
        const SN = await import(pathToFileURL(path.join(ROOT, "www/js/lib/sensitiveNote.js")).href);
        const VB = await import(pathToFileURL(path.join(ROOT, "www/js/lib/vaultBackup.js")).href);
        const TOTP = await import(pathToFileURL(path.join(ROOT, "www/js/lib/totp.js")).href);
        const PG = await import(pathToFileURL(path.join(ROOT, "chrome-extension/lib/phishing-guard.js")).href);

        const browser = await chromium.launch();
        const allPageErrors = [];
        const allCspViolations = [];
        const unexpectedExternalRequests = [];

        const MOCK_ORIGINS = new Set([
            MOCK_SIGNUP_ORIGIN,
            MOCK_BANK_ORIGIN,
            MOCK_SPOOF_ORIGIN,
            MOCK_PUNY_ORIGIN,
        ]);

        const isAllowedUrl = (rawUrl) => {
            if (!rawUrl || rawUrl.startsWith("data:") || rawUrl.startsWith("blob:") || rawUrl.startsWith("about:")) {
                return true;
            }
            try {
                const u = new URL(rawUrl);
                if (u.origin === baseOrigin || u.origin === mockServer.origin || MOCK_ORIGINS.has(u.origin)) {
                    return true;
                }
                if (u.href.startsWith("https://accounts.google.com/gsi/client")) return true;
                if (u.origin === "https://www.googleapis.com") return true;
                return false;
            } catch (_) {
                return false;
            }
        };

        const createContext = async (opts = {}) => {
            const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 800 }, ...opts });
            await ctx.route("**/*", async (route) => {
                const req = route.request();
                const url = req.url();
                if (url.startsWith("https://accounts.google.com/gsi/client")) return gisRoute(route);
                if (url.startsWith("https://www.googleapis.com/")) return driveRoute(route);
                try {
                    const u = new URL(url);
                    if (MOCK_ORIGINS.has(u.origin)) {
                        const asset = mockServer.serveAsset(u.pathname);
                        return route.fulfill({ status: asset.status, contentType: asset.type, body: asset.body });
                    }
                } catch (_) {}
                if (!isAllowedUrl(url)) {
                    unexpectedExternalRequests.push(`${req.method()} ${url}`);
                    return route.abort("blockedbyclient");
                }
                return route.continue();
            });
            await ctx.addInitScript(() => {
                if (window.__waveBInitDone) return;
                window.__waveBInitDone = true;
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
                    Object.defineProperty(navigator, "clipboard", { configurable: true, get: () => stub });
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
                if (/Content Security Policy/i.test(msg.text())) allCspViolations.push(`[${url}] ${msg.text()}`);
            });
            await page.goto(url);
            return page;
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
            const stamp = "2027-01-02T10:00";
            const rec = {
                id,
                name,
                mimeType: "text/plain",
                parents: [entriesFolder.id],
                appProperties: {
                    DateTimeCreated: stamp,
                    DateTimeModified: stamp,
                    CreationMethod: fileType === "richtext" ? "new" : "upload",
                    FileType: fileType,
                    ...(sensitive ? { Sensitive: "yes" } : {}),
                },
                content: cipher,
                modifiedTime: new Date().toISOString(),
                size: String(Buffer.byteLength(cipher, "utf8")),
                md5Checksum: crypto.createHash("md5").update(cipher, "utf8").digest("hex"),
                revisions: [{ id: "rev-1", modifiedTime: new Date().toISOString(), size: "100", content: cipher }],
            };
            drive.set(id, rec);
            return rec;
        };

        const setupAccount = async (page) => {
            await login(page);
            await page.waitForSelector("#su-pwd", { timeout: 25000 });
            await page.fill("#su-pwd", MASTER_PW);
            await page.fill("#su-pwd2", MASTER_PW);
            await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
            await clickModal(page, "Recovery codes downloaded", "I've saved them");
            await onMain(page);
            await waitStatus(page);
        };

        const reloadVaultMain = async (page) => {
            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.click("#set-cancel");
            await onMain(page);
            await waitStatus(page);
        };

        // ====================================================================
        // 1. Live Companion Bridge + Closed Shadow DOM (#6, #7, #17, #18, #20)
        // ====================================================================
        console.log("\n=== 1. Companion Extension v2.1.0 + Live Bridge (#6, #7, #17, #18, #20) ===");
        {
            drive.clear();
            const ctx = await createContext();
            const vaultPage = await openPage(ctx);
            await setupAccount(vaultPage);

            // Seed existing HDFC login note + locked Sensitive Note with an alias
            seedDriveNote(
                "HDFC Bank",
                [
                    "<h3>Login / Account</h3>",
                    "<div><strong>Website:</strong> https://now.hdfc.bank.in/auth</div>",
                    "<div><strong>Username:</strong> tester+hdfc@gmail.com</div>",
                    "<div><strong>Password:</strong> <span class=\"secret-mask\">OldHdfcPass!2026</span></div>",
                    `<div>otpauth://totp/HDFC:tester?secret=${TEST_TOTP_SECRET}&amp;issuer=HDFC</div>`,
                ].join("\n")
            );
            seedDriveNote(
                "Secret Vault",
                "<div>Username: tester+secretvault@gmail.com</div><div>Password: ||SecretOnly#99||</div>",
                { sensitive: true }
            );
            await reloadVaultMain(vaultPage);

            // Install window.postMessage bridge helper inside vaultPage
            await vaultPage.evaluate(() => {
                window.__wbSeq = 0;
                window.__wbCall = (payload, expectedType, timeoutMs = 8000) =>
                    new Promise((resolve, reject) => {
                        const requestId = `wb_${++window.__wbSeq}_${Math.random().toString(36).slice(2, 8)}`;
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

            const bridgeForward = async (msg) => {
                const ack = await vaultPage.evaluate(() =>
                    window.__wbCall({ type: "ENOTESMGR_BRIDGE_HELLO" }, "ENOTESMGR_BRIDGE_ACK")
                );
                if (!ack || !ack.unlocked || ack.bridgeDisabled) {
                    return {
                        ok: false,
                        unlocked: false,
                        bridgeDisabled: Boolean(ack?.bridgeDisabled),
                        reason: ack?.bridgeDisabled ? "bridge_disabled" : "vault_locked",
                        matches: [],
                        aliasBaseEmail: "",
                        savedDomainIndex: [],
                        phishingRisk: PG.assessDomainPhishingRisk(msg.hostname || "", []),
                    };
                }
                const nonce = ack.nonce;

                if (msg.type === "QUERY_DOMAIN_MATCHES") {
                    const res = await vaultPage.evaluate(
                        ({ n, h }) =>
                            window.__wbCall(
                                { type: "ENOTESMGR_QUERY_MATCHES", nonce: n, hostname: h },
                                "ENOTESMGR_QUERY_MATCHES_RESULT"
                            ),
                        { n: nonce, h: msg.hostname || "" }
                    );
                    return { ...res, vaultTabId: 1 };
                }
                if (msg.type === "FETCH_CREDENTIAL") {
                    return vaultPage.evaluate(
                        ({ n, id, h, allow }) =>
                            window.__wbCall(
                                {
                                    type: "ENOTESMGR_FETCH_CREDENTIAL",
                                    nonce: n,
                                    matchId: id,
                                    hostname: h,
                                    allowTitleMatch: allow,
                                },
                                "ENOTESMGR_FETCH_CREDENTIAL_RESULT"
                            ),
                        { n: nonce, id: msg.matchId, h: msg.hostname, allow: Boolean(msg.allowTitleMatch) }
                    );
                }
                if (msg.type === "GET_EXTENSION_CONTEXT") {
                    const res = await vaultPage.evaluate(
                        (n) =>
                            window.__wbCall(
                                { type: "ENOTESMGR_GET_EXTENSION_CONTEXT", nonce: n },
                                "ENOTESMGR_GET_EXTENSION_CONTEXT_RESULT"
                            ),
                        nonce
                    );
                    return {
                        ...res,
                        phishingRisk: PG.assessDomainPhishingRisk(msg.hostname || "", res.savedDomainIndex || []),
                    };
                }
                if (msg.type === "GENERATE_PASSWORD") {
                    return vaultPage.evaluate(
                        ({ n, len }) =>
                            window.__wbCall(
                                { type: "ENOTESMGR_GENERATE_PASSWORD", nonce: n, length: len },
                                "ENOTESMGR_GENERATE_PASSWORD_RESULT"
                            ),
                        { n: nonce, len: msg.length || 20 }
                    );
                }
                if (msg.type === "SAVE_OR_UPDATE_LOGIN") {
                    return vaultPage.evaluate(
                        ({ n, p }) =>
                            window.__wbCall(
                                {
                                    type: "ENOTESMGR_SAVE_OR_UPDATE_LOGIN",
                                    nonce: n,
                                    hostname: p.hostname,
                                    url: p.url,
                                    username: p.username,
                                    password: p.password,
                                    title: p.title,
                                    mode: p.mode,
                                    targetNoteId: p.targetNoteId,
                                },
                                "ENOTESMGR_SAVE_OR_UPDATE_LOGIN_RESULT"
                            ),
                        { n: nonce, p: msg }
                    );
                }
                return { ok: false, reason: "unsupported" };
            };

            const attachExtShim = async (targetPage) => {
                await targetPage.exposeFunction("__wbExtSend", (msg) => bridgeForward(msg));
                await targetPage.addInitScript(() => {
                    const origAttach = Element.prototype.attachShadow;
                    window.__closedShadows = [];
                    Element.prototype.attachShadow = function (init) {
                        const sr = origAttach.call(this, init);
                        if (init && init.mode === "closed") {
                            window.__closedShadows.push({ host: this, root: sr });
                        }
                        return sr;
                    };
                    const listeners = [];
                    window.__dispatchExtMsg = (msg) => {
                        for (const fn of listeners) {
                            try { fn(msg, { id: "enotesmgr-test-v21" }, () => {}); } catch (_) {}
                        }
                    };
                    window.chrome = {
                        runtime: {
                            id: "enotesmgr-test-v21",
                            sendMessage: (msg) => window.__wbExtSend(msg),
                            onMessage: { addListener: (fn) => listeners.push(fn) },
                        },
                        storage: {
                            local: {
                                get: () => Promise.resolve({ vaultBaseUrl: "", mutedDomains: [] }),
                                set: () => Promise.resolve(),
                            },
                            onChanged: { addListener: () => {} },
                        },
                    };
                });
            };

            // 1A. #7 Inline Password Generator + #20 Inline +Alias Email + #6 Save New Login Prompt
            const signupPage = await ctx.newPage();
            signupPage.on("pageerror", (e) => allPageErrors.push(`[signup] ${e.message}`));
            await attachExtShim(signupPage);
            await signupPage.goto(`${MOCK_SIGNUP_ORIGIN}/signup.html`, { waitUntil: "load" });
            await signupPage.waitForTimeout(200);

            // Focus email input -> closed Shadow DOM shows Insert +alias Email -> click inserts tester+shopdemo@gmail.com
            await signupPage.focus("#su-email");
            await signupPage.waitForFunction(() => {
                const sr = window.__closedShadows?.[0]?.root;
                return Boolean(sr && sr.querySelector('.enm-action-btn[data-action="insert-alias"]'));
            }, { timeout: 10000 });
            const aliasBtnText = await signupPage.evaluate(() => {
                const sr = window.__closedShadows[0].root;
                const btn = sr.querySelector('.enm-action-btn[data-action="insert-alias"]');
                const txt = btn.textContent;
                btn.click();
                return txt;
            });
            await signupPage.waitForFunction(
                () => document.getElementById("su-email").value === "tester+shopdemo@gmail.com"
            );
            ok(
                aliasBtnText.includes("tester+shopdemo@gmail.com") &&
                    (await signupPage.inputValue("#su-email")) === "tester+shopdemo@gmail.com",
                "1a. (#20) Inline +alias button in closed Shadow DOM inserts tester+shopdemo@gmail.com into email field"
            );

            // Focus new-password -> closed Shadow DOM shows Generate Strong Password -> click fills BOTH new & confirm!
            await signupPage.focus("#su-new-pw");
            await signupPage.waitForFunction(() => {
                const sr = window.__closedShadows?.[0]?.root;
                return Boolean(sr && sr.querySelector('.enm-action-btn[data-action="gen-pass"]'));
            }, { timeout: 10000 });
            await signupPage.evaluate(() => {
                const sr = window.__closedShadows[0].root;
                sr.querySelector('.enm-action-btn[data-action="gen-pass"]').click();
            });
            await signupPage.waitForFunction(() => {
                const p1 = document.getElementById("su-new-pw").value;
                const p2 = document.getElementById("su-confirm-pw").value;
                return p1.length === 20 && p1 === p2;
            }, { timeout: 10000 });
            const generatedPw = await signupPage.inputValue("#su-new-pw");
            ok(
                generatedPw.length === 20 && (await signupPage.inputValue("#su-confirm-pw")) === generatedPw,
                "1b. (#7) Inline Generate Strong Password fills BOTH new-password and confirm-password fields cleanly"
            );

            // Submit signup form -> Save Login banner appears in closed Shadow DOM -> click Save Login -> encrypted Drive note created!
            await signupPage.click("#su-submit");
            await signupPage.waitForFunction(() => {
                const sr = window.__closedShadows?.[0]?.root;
                return Boolean(sr && sr.querySelector(".enm-save-banner.visible .enm-save-confirm"));
            }, { timeout: 10000 });
            const saveBannerTitle = await signupPage.evaluate(() => {
                const sr = window.__closedShadows[0].root;
                const title = sr.querySelector(".enm-save-title")?.textContent || "";
                sr.querySelector(".enm-save-confirm").click();
                return title;
            });
            await signupPage.waitForFunction(() => {
                const sr = window.__closedShadows?.[0]?.root;
                return Boolean(sr && (sr.querySelector(".enm-toast.visible")?.textContent || "").includes("Saved login"));
            }, { timeout: 10000 });
            const createdShopNote = [...drive.values()].find(
                (f) => f.name && /shopdemo/i.test(f.name)
            );
            const createdShopHtml = createdShopNote ? C.decryptData(createdShopNote.content, getFilePassword()) : "";
            const escapedGeneratedPw = generatedPw.replace(/[&<>"']/g, (c) => ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#39;",
            }[c]));
            ok(
                saveBannerTitle.includes("Save Login to eNotesMgr") &&
                    Boolean(createdShopNote) &&
                    createdShopHtml.includes("tester+shopdemo@gmail.com") &&
                    (createdShopHtml.includes(escapedGeneratedPw) || createdShopHtml.includes(generatedPw)) &&
                    createdShopHtml.includes("accounts.shopdemo.com"),
                `1c. (#6) Save New Login banner creates encrypted Drive note "${createdShopNote?.name}" with website, +alias username, and masked password`
            );
            await signupPage.close();

            // 1B. #17 Context Menu Actions + Ctrl+Shift+L + #6 Update Existing Password Prompt
            const bankPage = await ctx.newPage();
            bankPage.on("pageerror", (e) => allPageErrors.push(`[bank] ${e.message}`));
            await attachExtShim(bankPage);
            await bankPage.goto(`${MOCK_BANK_ORIGIN}/login.html`, { waitUntil: "load" });
            await bankPage.waitForTimeout(200);

            // Context menu: fill-user, fill-pass, copy-totp
            await bankPage.focus("#bank-user");
            await bankPage.evaluate(() =>
                window.__dispatchExtMsg({ type: "CONTEXT_MENU_ACTION", action: "fill-user" })
            );
            await bankPage.waitForFunction(
                () => document.getElementById("bank-user").value === "tester+hdfc@gmail.com"
            );
            await bankPage.evaluate(() =>
                window.__dispatchExtMsg({ type: "CONTEXT_MENU_ACTION", action: "fill-pass" })
            );
            await bankPage.waitForFunction(
                () => document.getElementById("bank-pass").value === "OldHdfcPass!2026"
            );
            await bankPage.evaluate(() =>
                window.__dispatchExtMsg({ type: "CONTEXT_MENU_ACTION", action: "copy-totp" })
            );
            await bankPage.waitForFunction(() => /^\d{6}$/.test(window.__clipValue || ""));
            const ctxTotp = await bankPage.evaluate(() => window.__clipValue);
            const ctxToast = await bankPage.evaluate(
                () => window.__closedShadows?.[0]?.root?.querySelector(".enm-toast")?.textContent || ""
            );
            ok(
                (await bankPage.inputValue("#bank-user")) === "tester+hdfc@gmail.com" &&
                    (await bankPage.inputValue("#bank-pass")) === "OldHdfcPass!2026" &&
                    (await TOTP.verifyTotp(TEST_TOTP_SECRET, ctxTotp)) &&
                    ctxToast.includes("2FA"),
                `1d. (#17) Context menu fill-user, fill-pass & copy-totp (${ctxTotp}) work with closed-Shadow-DOM toast feedback`
            );

            // Clear inputs and test Ctrl+Shift+L (TRIGGER_AUTOFILL_SHORTCUT)
            await bankPage.fill("#bank-user", "");
            await bankPage.fill("#bank-pass", "");
            await bankPage.evaluate(() =>
                window.__dispatchExtMsg({ type: "TRIGGER_AUTOFILL_SHORTCUT" })
            );
            await bankPage.waitForFunction(
                () =>
                    document.getElementById("bank-user").value === "tester+hdfc@gmail.com" &&
                    document.getElementById("bank-pass").value === "OldHdfcPass!2026"
            );
            ok(true, "1e. (#17) Ctrl+Shift+L quick-fill fills exact-domain login immediately");

            // Now type a NEW rotated password and submit -> Update Password banner -> preserves Previous password:!
            await bankPage.fill("#bank-pass", "BrandNewHdfc!2027");
            await bankPage.click("#bank-submit");
            await bankPage.waitForFunction(() => {
                const sr = window.__closedShadows?.[0]?.root;
                return Boolean(sr && sr.querySelector(".enm-save-banner.visible .enm-save-confirm"));
            }, { timeout: 10000 });
            const updateBannerTitle = await bankPage.evaluate(() => {
                const sr = window.__closedShadows[0].root;
                const title = sr.querySelector(".enm-save-title")?.textContent || "";
                sr.querySelector(".enm-save-confirm").click();
                return title;
            });
            await bankPage.waitForFunction(() => {
                const sr = window.__closedShadows?.[0]?.root;
                return Boolean(sr && (sr.querySelector(".enm-toast.visible")?.textContent || "").includes("Updated password"));
            }, { timeout: 10000 });
            const updatedHdfcHtml = decryptNormalNote("HDFC Bank");
            ok(
                updateBannerTitle.includes('Update Password in "HDFC Bank"') &&
                    updatedHdfcHtml.includes("BrandNewHdfc!2027") &&
                    updatedHdfcHtml.includes("Previous password") &&
                    updatedHdfcHtml.includes("OldHdfcPass!2026"),
                "1f. (#6) Update Password banner rotates active password in Drive note & preserves OldHdfcPass!2026 under Previous password:"
            );
            await bankPage.close();

            // 1C. #18 Lookalike / Phishing Domain Guard: subdomain spoof + punycode
            for (const [origin, expectedCode, label] of [
                [MOCK_SPOOF_ORIGIN, "subdomain_spoof", "hdfc.bank.in.evil.com"],
                [MOCK_PUNY_ORIGIN, "punycode_homograph", "xn--hdfc-8ve.com"],
            ]) {
                const phishPage = await ctx.newPage();
                phishPage.on("pageerror", (e) => allPageErrors.push(`[phish:${label}] ${e.message}`));
                await attachExtShim(phishPage);
                await phishPage.goto(`${origin}/login.html`, { waitUntil: "load" });
                await phishPage.focus("#bank-user");
                await phishPage.waitForFunction(() => {
                    const sr = window.__closedShadows?.[0]?.root;
                    return Boolean(sr && sr.querySelector(".enm-phishing-banner.is-danger"));
                }, { timeout: 10000 });
                const riskAudit = await phishPage.evaluate(() => {
                    const host = document.querySelector('[data-enotesmgr-companion-host="1"]');
                    const sr = window.__closedShadows[0].root;
                    const banner = sr.querySelector(".enm-phishing-banner.is-danger");
                    const badge = sr.querySelector(".enm-badge");
                    return {
                        closedShadow: host && host.shadowRoot === null,
                        level: banner?.dataset?.riskLevel || "",
                        code: banner?.dataset?.riskCode || "",
                        badgeDanger: Boolean(badge?.classList.contains("is-danger")),
                    };
                });
                ok(
                    riskAudit.closedShadow &&
                        riskAudit.level === "danger" &&
                        riskAudit.code === expectedCode &&
                        riskAudit.badgeDanger,
                    `1g. (#18) Phishing Guard flags ${label} (${riskAudit.code}) with closed Shadow DOM danger banner & badge`
                );
                await phishPage.close();
            }

            // 1D. #20 Settings email_alias_base (custom -> saved; blank -> omitted!) + Alias Tracker Modal
            await vaultPage.click("#btn-settings");
            await vaultPage.waitForSelector("#set-email-alias-base:not([disabled])");
            await vaultPage.fill("#set-email-alias-base", "CustomBase+stripme@Example.COM");
            await vaultPage.click("#set-save");
            await waitStatus(vaultPage);
            await onMain(vaultPage);
            const savedAliasSetting = readDriveSettings()?.email_alias_base;
            ok(
                savedAliasSetting === "custombase@example.com",
                `1h. (#20) Settings saves normalized email_alias_base ("${savedAliasSetting}")`
            );

            // View Used Email Aliases modal (shows normal note aliases, strictly excludes locked Sensitive Note!)
            await vaultPage.click("#btn-settings");
            await vaultPage.waitForSelector("#btn-view-email-aliases");
            await vaultPage.click("#btn-view-email-aliases");
            await vaultPage.waitForSelector("#email-aliases-modal");
            const trackerText = await vaultPage.textContent("#email-aliases-modal");
            await clickModal(vaultPage, "Used Email +Aliases", "Close");
            ok(
                trackerText.includes("tester+hdfc@gmail.com") &&
                    trackerText.includes("tester+shopdemo@gmail.com") &&
                    !trackerText.includes("secretvault"),
                "1i. (#20) Used Email +Aliases tracker lists normal note aliases and strictly excludes locked Sensitive Note"
            );

            // Clear custom base email -> omitted from settings.json (0-byte fresh-vault parity)
            await vaultPage.fill("#set-email-alias-base", "");
            await vaultPage.click("#set-save");
            await waitStatus(vaultPage);
            await onMain(vaultPage);
            ok(
                !("email_alias_base" in readDriveSettings()),
                "1j. (#20) Clearing email_alias_base omits key from settings.json"
            );

            // Login Converter #btn-insert-email-alias helper
            await vaultPage.selectOption("#file-select", "HDFC Bank");
            await waitStatus(vaultPage);
            await vaultPage.click("#btn-note-info");
            await vaultPage.waitForSelector("#btn-convert-login");
            await vaultPage.click("#btn-convert-login");
            await vaultPage.waitForSelector("#login-convert-modal[open]");
            await vaultPage.fill("#login-convert-modal .lc-website", "https://portal.axis.bank.in/login");
            await vaultPage.click("#btn-insert-email-alias");
            const convAliasVal = await vaultPage.inputValue("#login-convert-modal .lc-username");
            await vaultPage.click("#btn-lc-cancel");
            await vaultPage.waitForFunction(() => !document.getElementById("login-convert-modal"));
            ok(
                convAliasVal === "tester+axis@gmail.com",
                `1k. (#20) Login Converter #btn-insert-email-alias populates "${convAliasVal}"`
            );

            await ctx.close();
        }

        // ====================================================================
        // 2. #8 Side-by-Side Split View (PC 1280x800 + Mobile Hide + Lock Scrub)
        // ====================================================================
        console.log("\n=== 2. Side-by-Side Split View (#8) ===");
        {
            drive.clear();
            const ctx = await createContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            seedDriveNote("Note Alpha", "<div>Primary working note content.</div>");
            seedDriveNote(
                "Note Beta",
                '<div>Reference guide secret: <span class="secret-mask">SplitSecret#77</span></div>' +
                    "<div>Line item filler</div>".repeat(45)
            );
            seedDriveNote("Locked Sens Split", "<div>SuperSecretSplitData</div>", { sensitive: true });
            await reloadVaultMain(page);

            // On empty Home Dashboard, #btn-split-view is hidden
            ok(
                await page.locator("#btn-split-view").isHidden(),
                "2a. #btn-split-view is hidden on empty Home Dashboard"
            );

            await page.selectOption("#file-select", "Note Alpha");
            await waitStatus(page);
            await page.waitForSelector("#btn-split-view:visible");
            await page.click("#btn-split-view");
            await page.waitForSelector("#split-pane:visible");

            const splitOpts = await page.$$eval("#split-pane-select option", (os) =>
                os.map((o) => ({ value: o.value, text: o.textContent.trim() }))
            );
            const betaOpt = splitOpts.find((o) => o.text === "Note Beta");
            if (betaOpt) await page.selectOption("#split-pane-select", betaOpt.value);
            await page.waitForFunction(() =>
                (document.getElementById("split-pane-body")?.textContent || "").includes("Reference guide secret")
            );

            const splitLayout = await page.evaluate(() => {
                const body = document.getElementById("split-pane-body");
                const style = getComputedStyle(body);
                return {
                    hasBeta: body.textContent.includes("Reference guide secret"),
                    overflowY: style.overflowY,
                    hasLockedSensOption: Array.from(document.getElementById("split-pane-select").options).some((o) =>
                        o.textContent.includes("Locked Sens Split")
                    ),
                };
            });
            ok(
                splitLayout.hasBeta &&
                    splitLayout.overflowY === "auto" &&
                    !splitLayout.hasLockedSensOption,
                "2b. Split View renders Note Beta with independent scroll and strictly excludes Locked Sensitive Notes"
            );

            // Shoulder-Surfing Mode masks Split View titles & blurs secrets
            await page.click("#btn-more");
            await page.waitForSelector('[data-action="shoulder-surfing"]');
            await page.click('[data-action="shoulder-surfing"]');
            const maskedOptText = await page.$$eval("#split-pane-select option", (os) =>
                os.slice(1).map((o) => o.textContent.trim())
            );
            ok(
                maskedOptText.length >= 2 && maskedOptText.every((t) => t === "\u2022\u2022\u2022\u2022\u2022\u2022"),
                "2c. Shoulder-Surfing Mode masks Split View note selector titles"
            );

            // Narrow viewport (390x844) auto-closes and hides Split View
            await page.setViewportSize({ width: 390, height: 844 });
            await page.waitForTimeout(120);
            ok(
                (await page.locator("#split-pane").isHidden()) && (await page.locator("#btn-split-view").isHidden()),
                "2d. Mobile viewport (390x844) closes and hides Split View cleanly"
            );

            // Re-open on PC (1280x800), then click Lock -> DOM immediately scrubbed!
            await page.setViewportSize({ width: 1280, height: 800 });
            await page.waitForSelector("#btn-split-view:visible");
            await page.click("#btn-split-view");
            await page.waitForSelector("#split-pane:visible");
            await page.click("#btn-lock");
            await page.waitForSelector("#mp-input, #login-btn");
            const bodyAfterLock = await page.evaluate(() => document.body.innerHTML);
            ok(
                !bodyAfterLock.includes("Reference guide secret") && !bodyAfterLock.includes("SplitSecret#77"),
                "2e. Lock immediately scrubs Split View DOM content"
            );

            await ctx.close();
        }

        // ====================================================================
        // 3. #19 PC Drag-and-Drop Multi-File Upload & Drop-Into-Editor
        // ====================================================================
        console.log("\n=== 3. PC Drag-and-Drop Multi-File Upload & Drop-Into-Editor (#19) ===");
        {
            drive.clear();
            const ctx = await createContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            // Create a rich-text note (opens directly in Edit Mode) and drop PNG onto #editor -> embeds inline!
            await page.click("#tb-new");
            await modal(page, "Enter a name").locator("input").fill("Drop Target Note");
            await clickModal(page, "Enter a name", "OK");
            await waitStatus(page);

            await page.evaluate(
                ({ b64, mime }) => {
                    const bin = atob(b64);
                    const bytes = new Uint8Array(bin.length);
                    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                    const file = new File([bytes], "dropped.png", { type: mime });
                    const dt = new DataTransfer();
                    dt.items.add(file);
                    const ed = document.getElementById("editor");
                    ed.dispatchEvent(new DragEvent("dragenter", { bubbles: true, cancelable: true, dataTransfer: dt }));
                    ed.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
                },
                { b64: M.MEDIA["picture.png"].b64, mime: M.MEDIA["picture.png"].mime }
            );
            await page.waitForSelector("#editor .media-embed img", { timeout: 10000 });
            ok(true, "3a. Dropping PNG onto #editor in Edit Mode embeds inline .media-embed img");

            await page.click("#tb-save");
            await waitStatus(page);
            await page.click("#btn-edit-toggle"); // Switch to Read-Only mode

            // Drop 2 files onto workspace -> #batch-upload-modal opens -> upload as Normal Notes
            const dispatchMultiDrop = async () => {
                await page.evaluate(
                    ({ pdfB64, pdfMime, jpgB64, jpgMime }) => {
                        const toFile = (b64, name, type) => {
                            const bin = atob(b64);
                            const bytes = new Uint8Array(bin.length);
                            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                            return new File([bytes], name, { type });
                        };
                        const dt = new DataTransfer();
                        dt.items.add(toFile(pdfB64, "invoice.pdf", pdfMime));
                        dt.items.add(toFile(jpgB64, "receipt.jpg", jpgMime));
                        const mp = document.querySelector(".main-page");
                        mp.dispatchEvent(new DragEvent("dragenter", { bubbles: true, cancelable: true, dataTransfer: dt }));
                        mp.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
                    },
                    {
                        pdfB64: M.MEDIA["doc.pdf"].b64,
                        pdfMime: M.MEDIA["doc.pdf"].mime,
                        jpgB64: M.MEDIA["photo.jpg"].b64,
                        jpgMime: M.MEDIA["photo.jpg"].mime,
                    }
                );
            };

            await dispatchMultiDrop();
            await page.waitForSelector("#batch-upload-modal[open]");
            const normalModalText = await page.textContent("#batch-upload-modal");
            await page.click("#btn-batch-upload-confirm");
            await page.waitForFunction(() => !document.getElementById("batch-upload-modal"), { timeout: 15000 });
            await waitStatus(page);
            ok(
                normalModalText.includes("invoice.pdf") &&
                    normalModalText.includes("receipt.jpg") &&
                    Boolean(fileByName("invoice.pdf")) &&
                    Boolean(fileByName("receipt.jpg")) &&
                    !fileByName("invoice.pdf").appProperties?.Sensitive,
                "3b. Dropping 2 files onto workspace batch-uploads both as Normal encrypted Drive notes"
            );

            // Drop the same 2 files again -> upload as Sensitive Notes (deduped names + Sensitive: "yes")
            await dispatchMultiDrop();
            await page.waitForSelector("#batch-upload-modal[open]");
            await page.check("#batch-upload-mode-sensitive");
            await page.fill("#batch-upload-pw", "short");
            await page.fill("#batch-upload-pw-confirm", "short");
            await page.click("#btn-batch-upload-confirm");
            await page.waitForSelector("#batch-upload-error:not([hidden])");

            await page.fill("#batch-upload-pw", SENS_PW);
            await page.fill("#batch-upload-pw-confirm", SENS_PW);
            await page.click("#btn-batch-upload-confirm");
            await page.waitForFunction(() => !document.getElementById("batch-upload-modal"), { timeout: 15000 });
            await waitStatus(page);

            const sensPdf = fileByName("invoice (2).pdf");
            const sensJpg = fileByName("receipt (2).jpg");
            const sensPdfOuter = sensPdf ? C.decryptData(sensPdf.content, getFilePassword()) : "";
            ok(
                Boolean(sensPdf) &&
                    Boolean(sensJpg) &&
                    sensPdf.appProperties?.Sensitive === "yes" &&
                    sensJpg.appProperties?.Sensitive === "yes" &&
                    SN.isSensitiveContent(sensPdfOuter),
                "3c. Batch drop upload as Sensitive Notes validates password, deduplicates filenames, and double-encrypts with Sensitive: 'yes'"
            );

            await ctx.close();
        }

        // ====================================================================
        // 4. #9 Local Encrypted Folder Backup Reminder (stubbed showDirectoryPicker)
        // ====================================================================
        console.log("\n=== 4. Local Encrypted Folder Backup Reminder (#9) ===");
        {
            drive.clear();
            const ctx = await createContext({ viewport: { width: 1280, height: 800 } });
            await ctx.addInitScript(() => {
                window.__localBackupFiles = [];
                window.showDirectoryPicker = async () => ({
                    name: "MyUSBBackup",
                    async queryPermission() { return "granted"; },
                    async requestPermission() { return "granted"; },
                    async getFileHandle(fname) {
                        return {
                            async createWritable() {
                                let content = "";
                                return {
                                    async write(chunk) { content += String(chunk); },
                                    async close() {
                                        window.__localBackupFiles.push({ name: fname, content });
                                    },
                                };
                            },
                        };
                    },
                });
            });
            const page = await openPage(ctx);
            await setupAccount(page);
            seedDriveNote("Backup Verification Note", "<div>TOP_SECRET_BACKUP_MARKER_9922</div>");

            await page.click("#btn-settings");
            await page.waitForSelector("#btn-pick-backup-folder");
            await page.click("#btn-pick-backup-folder");
            await page.waitForFunction(() =>
                (document.getElementById("local-backup-status")?.textContent || "").includes("MyUSBBackup")
            );
            await page.click("#btn-run-local-backup-now");
            await page.waitForFunction(() => window.__localBackupFiles.length === 1, { timeout: 15000 });
            await waitStatus(page);

            const written1 = await page.evaluate(() => window.__localBackupFiles[0]);
            const parsedBackup1 = VB.parseEncryptedBackupPayload(written1.content);
            ok(
                written1.name.endsWith(".enotesmgr-backup.json") &&
                    parsedBackup1.counts.entries >= 1 &&
                    !written1.content.includes("TOP_SECRET_BACKUP_MARKER_9922") &&
                    !written1.content.includes(MASTER_PW),
                `4a. Settings Backup Now writes zero-knowledge encrypted "${written1.name}" (${parsedBackup1.counts.entries} entries, zero plaintext)`
            );

            // Backdate lastBackupAt in enotesmgr-local-backup-meta IDB by 35 days
            await page.evaluate(async () => {
                const db = await new Promise((resolve, reject) => {
                    const r = indexedDB.open("enotesmgr-local-backup-meta", 1);
                    r.onsuccess = () => resolve(r.result);
                    r.onerror = () => reject(r.error);
                });
                try {
                    const cur = await new Promise((resolve, reject) => {
                        const tx = db.transaction("config", "readonly");
                        const g = tx.objectStore("config").get("default");
                        g.onsuccess = () => resolve(g.result);
                        g.onerror = () => reject(g.error);
                    });
                    const overdue = {
                        ...cur,
                        lastBackupAt: Date.now() - 35 * 86_400_000,
                    };
                    await new Promise((resolve, reject) => {
                        const tx = db.transaction("config", "readwrite");
                        tx.objectStore("config").put(overdue, "default");
                        tx.oncomplete = () => resolve();
                        tx.onerror = () => reject(tx.error);
                    });
                } finally {
                    db.close();
                }
            });

            // Return to Main -> overdue reminder pill appears cleanly -> click Backup Now!
            await page.click("#set-cancel");
            await onMain(page);
            await page.waitForSelector("#local-backup-reminder-pill:visible", { timeout: 10000 });
            const pillText = await page.textContent("#local-backup-reminder-text");

            await page.click("#btn-local-backup-pill-now");
            await page.waitForFunction(() => window.__localBackupFiles.length === 2, { timeout: 15000 });
            await waitStatus(page);
            await page.waitForFunction(() => document.getElementById("local-backup-reminder-pill")?.hidden === true);

            // Verify zero secrets inside enotesmgr-local-backup-meta IDB
            const metaDump = await page.evaluate(async () => {
                const db = await new Promise((resolve, reject) => {
                    const r = indexedDB.open("enotesmgr-local-backup-meta", 1);
                    r.onsuccess = () => resolve(r.result);
                    r.onerror = () => reject(r.error);
                });
                try {
                    const rec = await new Promise((resolve) => {
                        const tx = db.transaction("config", "readonly");
                        const g = tx.objectStore("config").get("default");
                        g.onsuccess = () => resolve(g.result);
                        g.onerror = () => resolve(null);
                    });
                    return JSON.stringify(rec);
                } finally {
                    db.close();
                }
            });
            const written2 = await page.evaluate(() => window.__localBackupFiles[1]);
            const parsedBackup2 = VB.parseEncryptedBackupPayload(written2.content);
            ok(
                pillText.includes("MyUSBBackup") &&
                    (await page.locator("#local-backup-reminder-pill").isHidden()) &&
                    parsedBackup2.counts.entries >= 1 &&
                    !written2.content.includes("TOP_SECRET_BACKUP_MARKER_9922") &&
                    !metaDump.includes(MASTER_PW) &&
                    !metaDump.includes("TOP_SECRET_BACKUP_MARKER_9922"),
                "4b. Overdue reminder pill appears, 1-click Backup Now writes fresh encrypted backup & hides pill, and IDB stores ZERO vault secrets"
            );

            await ctx.close();
        }

        // ====================================================================
        // 5. Global Integrity Audit
        // ====================================================================
        console.log("\n=== 5. Global Integrity Audit ===");
        ok(
            allPageErrors.length === 0,
            `zero uncaught pageerrors${allPageErrors.length ? ": " + allPageErrors.join(" | ") : ""}`
        );
        ok(
            allCspViolations.length === 0,
            `zero CSP violations${allCspViolations.length ? ": " + allCspViolations.join(" | ") : ""}`
        );
        ok(
            unexpectedExternalRequests.length === 0,
            `zero unexpected external requests${unexpectedExternalRequests.length ? ": " + unexpectedExternalRequests.join(" | ") : ""}`
        );

        await browser.close();
        await cleanup();
        finish();
    } catch (err) {
        console.error("PHASE 6 WAVE B BROWSER HARNESS ERROR:", err);
        await cleanup();
        process.exit(2);
    }
})();
