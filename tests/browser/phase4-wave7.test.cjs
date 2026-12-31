// Phase 4 Wave 7 end-to-end Playwright suite (Round 2 Features #29-#34):
// Covers ALL 6 Wave 7 features across happy paths, error/fault-injection paths,
// and real-world edge cases on both Desktop (1280x800) and Mobile (360x700),
// asserting 0 pageerrors, 0 CSP violations, and 0 unexpected external network requests:
//
// 1. #29 Numbered Character-Position Grid (#123):
//    - Mixed character classes (upper/lower/digit/space/symbol) + Unicode/emoji surrogate pairs,
//      exact 1-based positions, aria-label, visible countdown (#char-grid-countdown)
//    - Live TOTP row displays 6 numbered live TOTP digits (NEVER raw Base32 seed)
//    - Complete DOM scrub on Escape (cancel/close), window blur, visibilitychange (hidden),
//      and real 10s auto-close expiry
//    - Shoulder-Surfing Mode Gate: ZERO secret chars rendered until #btn-char-grid-confirm
// 2. #30 1-Tap Rotate Password with Old-Password Safety Line:
//    - Happy path: Password: ||OldWeakPass123|| -> Edit -> #btn-rotate-password -> Regenerate,
//      length control, charset guard -> Apply -> active Password updated + masked
//      Previous password (YYYY-MM-DD): archived -> Settings Password Hygiene Audit &
//      Mobile Quick-Copy Login Relay ignore the archived Previous password line
//    - Negative/Edge: note with NO Password: line -> #rotate-pw-error shown & #editor untouched;
//      placeholder Password: •••••• -> rotates without archiving placeholder
// 3. #31 In-RAM PDF.js & Paired Front/Back ID Viewer:
//    - Valid 2-page PDF: 0 CSP violations, 0 external network requests, #pdf-page-indicator
//      Page 1 / 2, painted non-blank .pdf-page-canvas pixels, Next Page -> Page 2 / 2,
//      Zoom In/Out/Reset, Rotate 90deg, Fullscreen <dialog> & Escape restore, explicit
//      #btn-pdf-download matching SHA-256
//    - Privacy pause on visibilitychange (hidden) & blur -> canvas destroyed/zeroed +
//      #btn-pdf-resume -> resumes cleanly; note switch tears down PDF viewer completely
//    - Fault paths: corrupted/truncated PDF & password-protected encrypted PDF -> .pdf-error-box
//      friendly error + explicit #btn-pdf-download fallback, 0 auto-downloads, 0 pageerrors
//    - Paired Front/Back ID Viewer (Desktop 1280x800 + Mobile 360x700): 1 image keeps
//      #btn-id-front-back hidden; 2 images shows in Read-Only (hidden in Edit) ->
//      #id-card-viewer-modal Front (1 / 2) -> #btn-id-flip -> Back (2 / 2) -> Zoom/Rotate/Reset ->
//      Escape & blur close modal AND scrub img.getAttribute("src") === null
// 4. #32 Quick Scratchpad / Inbox:
//    - Menu #menu-scratchpad auto-creates "Scratchpad" in Edit mode with YYYY-MM-DD HH:MM — focused
//    - #action=scratchpad deep link reopens same note in Edit mode appending a 2nd timestamped line
//    - Settings #set-scratchpad-note custom target saved when custom, omitted when Auto, and
//      pruned when target note is deleted
//    - Negative/Offline: #action=scratchpad while locked waits behind unlock screen; offline
//      read-only (Outbox OFF) shows clean notice; offline with Outbox ON creates/edits cleanly
// 5. #33 Duplicate Login Detector:
//    - Vault with 2 same-domain (hdfcbank.co.in) notes, 2 similar-title ("Amazon" & "Amazon Account")
//      notes, 2 unrelated notes sharing personal Gmail (Netflix & Spotify -> 0 false positive),
//      and 1 locked Sensitive Note containing hdfcbank.co.in (skipped!)
//    - Settings #btn-audit-duplicates -> exact 2 clusters, skippedSensitiveCount === 1, 0 passwords
//      exposed -> .btn-dup-compare opens #dup-diff-modal colored diff -> .btn-dup-trash Cancel
//      leaves intact, Confirm moves to Trash and updates cluster immediately; offline read-only
//      disables .btn-dup-trash cleanly
// 6. #34 Custom Encrypted Templates:
//    - Note with ||RealSecret77|| + otpauth://totp/... -> Note Info -> #btn-save-template ->
//      #save-tpl-secret-warning shown with ZERO plaintext secret leaked & #save-tpl-strip-secrets
//      checked by default -> saved settings.json.custom_templates has secrets stripped
//    - Edit -> Templates -> My Custom Templates alongside 5 built-ins -> insert -> delete via
//      .template-custom-del-btn -> custom_templates omitted from settings.json when empty
//    - Negative/Validation/Cap: blank name rejected in #save-tpl-error; 25-template cap rejects
//      26th; binary note & offline read-only disable #btn-save-template
// 7. Mobile 360x700 zero-overflow check + Global Integrity Audit
//
// Usage: node phase4-wave7.test.cjs [baseUrl]   (normally via ../run-all.mjs)

const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Wave7Master!2026";
const SENS_PW = "SensWave7!9999";
const DEFAULT_EMAIL = "tester@gmail.com";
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

function buildMinimalEncryptedPdf() {
    const objs = [
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n",
        "4 0 obj\n<< /Filter /Standard /V 1 /R 2 /O <28BF4E5E4E758A4164004E56FFFA01082E2E00B6D0683E802F0CA9FE6453697A> /U <000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F> /P -4 >>\nendobj\n",
    ];
    let pdf = "%PDF-1.4\n";
    const offsets = [0];
    for (const o of objs) {
        offsets.push(Buffer.byteLength(pdf, "latin1"));
        pdf += o;
    }
    const xrefPos = Buffer.byteLength(pdf, "latin1");
    pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= objs.length; i++) {
        pdf += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
    }
    pdf += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R /Encrypt 4 0 R /ID [<0123456789ABCDEF><0123456789ABCDEF>] >>\nstartxref\n${xrefPos}\n%%EOF\n`;
    return Buffer.from(pdf, "latin1");
}

function buildCorruptedPdf() {
    return Buffer.from(
        "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 999 0 R >>\nendobj\nTRUNCATED_CORRUPT_BODY_NO_XREF",
        "latin1"
    );
}

(async () => {
    let ownedServer = null;
    if (!process.argv[2]) {
        const { startServer } = await import(pathToFileURL(path.join(ROOT, "tests/lib/serve.mjs")).href);
        ownedServer = await startServer({ root: ROOT, dir: path.join(ROOT, "www") });
        process.argv[2] = ownedServer.url;
    }

    const {
        chromium, fs, BASE, drive, children, folderByName, driveRoute, gisRoute,
        ok, finish, modal, clickModal, login, unlockInput, onMain, logout,
    } = require("./lib/harness.cjs");

    const baseOrigin = new URL(BASE).origin;

    const cleanup = () => {
        drive.offline = false;
        drive.gisOffline = false;
        drive.userEmail = DEFAULT_EMAIL;
        drive.displayName = "Test User";
        drive.failSettingsDownload = false;
        global.slowDownloads = null;
        global.failConfigWrite = false;
        global.failUploads = false;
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
                const url = route.request().url();
                if (url.startsWith("https://accounts.google.com/gsi/client")) {
                    return gisRoute(route);
                }
                if (url.startsWith("https://www.googleapis.com/")) {
                    return driveRoute(route);
                }
                if (!isAllowedUrl(url)) {
                    unexpectedExternalRequests.push(`${route.request().method()} ${url}`);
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
            page.on("pageerror", (e) => allPageErrors.push(e.message));
            page.on("console", (msg) => {
                const txt = msg.text();
                if (/Content Security Policy/i.test(txt)) allCspViolations.push(txt);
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
                return !s || s.style.display === "none";
            });

        const fileByName = (n) => [...drive.values()].find((f) => f.name === n);
        const getFilePassword = () =>
            JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;
        const readDriveSettings = () => {
            const sf = fileByName("settings.json");
            return sf ? JSON.parse(C.decryptData(sf.content, getFilePassword())) : null;
        };
        const writeDriveSettings = (obj) => {
            const sf = fileByName("settings.json");
            sf.content = C.encryptVerified(JSON.stringify(obj), getFilePassword());
            sf.modifiedTime = new Date().toISOString();
            sf.md5Checksum = crypto.createHash("md5").update(sf.content, "utf8").digest("hex");
            sf.size = String(Buffer.byteLength(sf.content, "utf8"));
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
            const rec = {
                id,
                name,
                mimeType: "text/plain",
                parents: [entriesFolder.id],
                appProperties,
                content: cipher,
                modifiedTime: new Date().toISOString(),
                size: String(Buffer.byteLength(cipher, "utf8")),
                md5Checksum: crypto.createHash("md5").update(cipher, "utf8").digest("hex"),
                revisions: [],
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

        const setDocumentHidden = async (page, hidden) => {
            await page.evaluate((isHidden) => {
                Object.defineProperty(document, "hidden", { configurable: true, get: () => isHidden });
                Object.defineProperty(document, "visibilityState", {
                    configurable: true,
                    get: () => (isHidden ? "hidden" : "visible"),
                });
                document.dispatchEvent(new Event("visibilitychange"));
            }, hidden);
        };

        const logoutToUnlock = async (page) => {
            await page.click("#btn-logout");
            await page.waitForSelector("#mp-input, #login-btn");
        };

        const waitPdfReady = async (page, expectedPage = null, timeout = 20000) => {
            await page.waitForFunction(
                (wantPage) => {
                    const host = document.getElementById("pdf-viewer-host");
                    if (!host) return false;
                    const canvas = host.querySelector(".pdf-page-canvas");
                    const indicator = host.querySelector("#pdf-page-indicator");
                    const loading = host.querySelector(".pdf-loading-status");
                    if (!canvas || canvas.width <= 0 || canvas.height <= 0 || loading) return false;
                    if (!canvas.dataset.renderedPage) return false;
                    if (wantPage !== null && canvas.dataset.renderedPage !== String(wantPage)) return false;
                    return Boolean(indicator && !indicator.textContent.includes("—"));
                },
                expectedPage,
                { timeout }
            );
        };

        const waitPdfRenderCount = async (page, fnBefore) => {
            const before = await page.evaluate(() => {
                const c = document.querySelector("#pdf-viewer-host .pdf-page-canvas, .pdf-fullscreen-dialog .pdf-page-canvas");
                return c ? { w: c.width, h: c.height, cssW: c.style.width, cssH: c.style.height } : null;
            });
            await fnBefore();
            return before;
        };

        const sampleCanvasNonBlank = (page) =>
            page.evaluate(() => {
                const c = document.querySelector("#pdf-viewer-host .pdf-page-canvas, .pdf-fullscreen-dialog .pdf-page-canvas");
                if (!c || c.width === 0 || c.height === 0) return { ok: false, width: 0, height: 0, distinct: 0, hash: "" };
                const ctx = c.getContext("2d");
                if (!ctx) return { ok: false, width: c.width, height: c.height, distinct: 0, hash: "" };
                const data = ctx.getImageData(0, 0, c.width, c.height).data;
                const colors = new Set();
                let nonZeroAlpha = 0;
                let acc = 0;
                const step = Math.max(4, Math.floor(data.length / 4000) * 4);
                for (let i = 0; i < data.length; i += step) {
                    const r = data[i], g = data[i + 1], b = data[i + 2], a = data[i + 3];
                    if (a > 0) nonZeroAlpha++;
                    if (colors.size < 32) colors.add((r << 24) ^ (g << 16) ^ (b << 8) ^ a);
                    acc = (acc * 31 + r + g * 3 + b * 7 + a * 11) >>> 0;
                }
                return {
                    ok: nonZeroAlpha > 0 && colors.size >= 2,
                    width: c.width,
                    height: c.height,
                    cssWidth: parseInt(c.style.width || "0", 10),
                    cssHeight: parseInt(c.style.height || "0", 10),
                    distinct: colors.size,
                    hash: `${c.width}x${c.height}:${acc}`,
                };
            });

        // ====================================================================
        // 1. #29 Numbered Character-Position Grid (#123) — Desktop 1280x800
        // ====================================================================
        console.log("\n=== 1. #29 Numbered Character-Position Grid (#123) ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            const TOTP_SEED = "JBSWY3DPEHPK3PXP";
            const GRID_SECRET = "Ab0 !@\u{1F511}\u00E9";
            await createNoteViaUi(
                page,
                "Grid Secrets",
                [
                    "<div><strong>Website:</strong> https://grid.example.com</div>",
                    `<div><strong>Password:</strong> ||${GRID_SECRET}||</div>`,
                    `<div><strong>2FA:</strong> otpauth://totp/VaultGrid:alice@example.com?secret=${TOTP_SEED}&amp;issuer=VaultGrid</div>`,
                ].join("")
            );
            await createNoteViaUi(page, "Anchor Note", "<div>Anchor text</div>");
            await openNote(page, "Grid Secrets");

            await page.click("#btn-copy-lines");
            await page.waitForSelector("#quick-copy-view:not([hidden])");

            const pwRow = page.locator(".quick-copy-row").filter({ hasText: "Password" }).first();
            await pwRow.locator(".quick-copy-grid-btn").click();
            await page.waitForSelector("#char-grid-modal[open]");

            const gridInfo = await page.evaluate(() => {
                const dlg = document.getElementById("char-grid-modal");
                const cd = document.getElementById("char-grid-countdown");
                const cells = [...dlg.querySelectorAll(".char-grid-cell")].map((c) => ({
                    pos: c.querySelector(".char-grid-pos")?.textContent?.trim(),
                    val: c.querySelector(".char-grid-val")?.textContent,
                    cls: c.className,
                    aria: c.getAttribute("aria-label"),
                }));
                return {
                    open: dlg.open,
                    countdownHidden: cd.hidden,
                    countdownText: cd.textContent.trim(),
                    cells,
                };
            });
            ok(
                gridInfo.open &&
                    !gridInfo.countdownHidden &&
                    /^\d+s$/.test(gridInfo.countdownText) &&
                    gridInfo.cells.length === 8 &&
                    gridInfo.cells.map((c) => c.pos).join(",") === "1,2,3,4,5,6,7,8" &&
                    gridInfo.cells[0].val === "A" && gridInfo.cells[0].cls.includes("kind-upper") &&
                    gridInfo.cells[1].val === "b" && gridInfo.cells[1].cls.includes("kind-lower") &&
                    gridInfo.cells[2].val === "0" && gridInfo.cells[2].cls.includes("kind-digit") &&
                    gridInfo.cells[3].val === "\u2423" && gridInfo.cells[3].cls.includes("kind-space") &&
                    gridInfo.cells[4].val === "!" && gridInfo.cells[4].cls.includes("kind-symbol") &&
                    gridInfo.cells[5].val === "@" && gridInfo.cells[5].cls.includes("kind-symbol") &&
                    gridInfo.cells[6].val === "\u{1F511}" && gridInfo.cells[6].cls.includes("kind-symbol") &&
                    gridInfo.cells[7].val === "\u00E9" && gridInfo.cells[7].cls.includes("kind-symbol"),
                `#29 Password #123 grid rendered exact 1..8 positions, upper/lower/digit/space/symbol, Unicode & emoji surrogate pairs (${gridInfo.countdownText})`
            );

            // Escape closes & scrubs DOM completely
            await page.keyboard.press("Escape");
            await page.waitForFunction(() => !document.getElementById("char-grid-modal"));
            const bodyAfterEsc = await page.evaluate(() => document.body.innerText);
            ok(
                !bodyAfterEsc.includes(GRID_SECRET),
                "#29 Escape closes #char-grid-modal and scrubs all secret characters from DOM"
            );

            // Live TOTP row #123 displays 6 live digits, NEVER raw Base32 seed
            const totpRow = page.locator(".quick-copy-row.is-totp-row").first();
            const nowBefore = Date.now();
            await totpRow.locator(".quick-copy-grid-btn").click();
            await page.waitForSelector("#char-grid-modal[open] .char-grid-cell");
            const nowAfter = Date.now();
            const validTotps = new Set([
                await TOTP.computeTotp(TOTP_SEED, { timestampMs: nowBefore }),
                await TOTP.computeTotp(TOTP_SEED, { timestampMs: nowAfter }),
            ]);
            const totpGrid = await page.evaluate(() => {
                const dlg = document.getElementById("char-grid-modal");
                const cells = [...dlg.querySelectorAll(".char-grid-cell")].map((c) => ({
                    pos: c.querySelector(".char-grid-pos")?.textContent?.trim(),
                    val: c.querySelector(".char-grid-val")?.textContent,
                    cls: c.className,
                }));
                return { text: dlg.textContent || "", cells };
            });
            const renderedCode = totpGrid.cells.map((c) => c.val).join("");
            ok(
                totpGrid.cells.length === 6 &&
                    totpGrid.cells.every((c) => c.cls.includes("kind-digit")) &&
                    validTotps.has(renderedCode) &&
                    !totpGrid.text.includes(TOTP_SEED),
                `#29 TOTP #123 displays live 6-digit code (${renderedCode}) and NEVER exposes Base32 seed`
            );

            // Window blur auto-closes & scrubs DOM
            await page.evaluate(() => window.dispatchEvent(new Event("blur")));
            await page.waitForFunction(() => !document.getElementById("char-grid-modal"));
            ok(true, "#29 window blur auto-closes #char-grid-modal and scrubs DOM");

            // visibilitychange (hidden) auto-closes & scrubs DOM
            await pwRow.locator(".quick-copy-grid-btn").click();
            await page.waitForSelector("#char-grid-modal[open] .char-grid-cell");
            await setDocumentHidden(page, true);
            await page.waitForFunction(() => !document.getElementById("char-grid-modal"));
            await setDocumentHidden(page, false);
            await page.evaluate(() => {
                const curtain = document.getElementById("privacy-curtain");
                if (curtain) curtain.hidden = true;
            });
            ok(true, "#29 visibilitychange (hidden) auto-closes #char-grid-modal and scrubs DOM");

            // Real 10s expiry auto-close + countdown tick verification
            await pwRow.locator(".quick-copy-grid-btn").click();
            await page.waitForSelector("#char-grid-modal[open] .char-grid-cell");
            const cdStart = parseInt((await page.textContent("#char-grid-countdown")).trim(), 10);
            await page.waitForFunction(
                (start) => {
                    const el = document.getElementById("char-grid-countdown");
                    return el && parseInt(el.textContent.trim(), 10) < start;
                },
                cdStart,
                { timeout: 3000 }
            );
            const cdMid = parseInt((await page.textContent("#char-grid-countdown")).trim(), 10);
            await page.waitForFunction(() => !document.getElementById("char-grid-modal"), null, { timeout: 13000 });
            ok(
                cdStart <= 10 && cdMid < cdStart,
                `#29 real 10s auto-close ticked (${cdStart}s -> ${cdMid}s -> closed) and scrubbed DOM`
            );

            // Shoulder-Surfing Mode Gate: ZERO secret chars rendered until #btn-char-grid-confirm
            await page.click("#btn-more");
            await page.waitForSelector("#menu-shoulder-surfing");
            await page.click("#menu-shoulder-surfing");
            await page.waitForSelector("#shoulder-surfing-pill:not([hidden])");

            await page.locator(".quick-copy-grid-btn").nth(1).click(); // Password row (row 0 = Website, row 1 = Password)
            await page.waitForSelector("#char-grid-modal[open]");
            const gatedState = await page.evaluate((secret) => {
                const dlg = document.getElementById("char-grid-modal");
                const confirmBtn = document.getElementById("btn-char-grid-confirm");
                const cd = document.getElementById("char-grid-countdown");
                const text = dlg.textContent || "";
                return {
                    cellCount: dlg.querySelectorAll(".char-grid-cell").length,
                    hasConfirm: Boolean(confirmBtn && confirmBtn.textContent.includes("Reveal for 10s")),
                    countdownHidden: cd.hidden,
                    leaksSecret: text.includes(secret) || text.includes("\u{1F511}"),
                };
            }, GRID_SECRET);
            ok(
                gatedState.cellCount === 0 &&
                    gatedState.hasConfirm &&
                    gatedState.countdownHidden &&
                    !gatedState.leaksSecret,
                "#29 Shoulder-Surfing Mode: #123 renders ZERO secret cells/chars until user clicks #btn-char-grid-confirm ('Reveal for 10s')"
            );

            await page.click("#btn-char-grid-confirm");
            await page.waitForSelector("#char-grid-modal[open] .char-grid-cell");
            const revealedCount = await page.locator("#char-grid-modal .char-grid-cell").count();
            const cdVisibleAfter = await page.evaluate(() => !document.getElementById("char-grid-countdown").hidden);
            ok(
                revealedCount === 8 && cdVisibleAfter,
                `#29 Shoulder-Surfing Mode: clicking #btn-char-grid-confirm reveals all ${revealedCount} cells & starts 10s countdown`
            );
            await page.click("#btn-char-grid-close");
            await page.waitForFunction(() => !document.getElementById("char-grid-modal"));
            await page.click("#shoulder-surfing-pill");

            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 2. #30 1-Tap Rotate Password with Old-Password Safety Line
        // ====================================================================
        console.log("\n=== 2. #30 1-Tap Rotate Password with Old-Password Safety Line ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            const TOTP_SEED = "JBSWY3DPEHPK3PXP";
            const OLD_PW = "OldWeakPass123";
            await createNoteViaUi(
                page,
                "Rotate Bank",
                [
                    "<div><strong>Website:</strong> https://bank-rotate.example.com</div>",
                    "<div><strong>Username:</strong> alice@rotate.example</div>",
                    `<div><strong>Password:</strong> ||${OLD_PW}||</div>`,
                    `<div><strong>2FA:</strong> otpauth://totp/RotateBank:alice@rotate.example?secret=${TOTP_SEED}&amp;issuer=RotateBank</div>`,
                ].join("")
            );
            // Second note sharing OLD_PW so local Password Hygiene Audit would report a reused group
            // ONLY if the archived Previous password line in "Rotate Bank" were mistakenly scanned!
            await createNoteViaUi(
                page,
                "Other Old Account",
                `<div><strong>Password:</strong> <span class="secret-mask">${OLD_PW}</span></div>`
            );
            await createNoteViaUi(page, "No Password Note", "<div><strong>Shopping:</strong> apples, milk</div>");
            await createNoteViaUi(
                page,
                "Placeholder Pw Note",
                '<div><strong>Password:</strong> <span class="secret-mask">••••••</span></div>'
            );

            // Reopen "Rotate Bank" in Read-Only -> switch to Edit -> Rotate Password
            await openNote(page, "Rotate Bank");
            const rotateHiddenReadOnly = await page.evaluate(() => {
                const ctrl = document.getElementById("editor-format-controls");
                return ctrl.hidden;
            });
            await page.click("#btn-edit-toggle");
            await page.waitForSelector("#btn-rotate-password:visible");
            await page.click("#btn-rotate-password");
            await page.waitForSelector("#rotate-password-modal[open]");

            const pw1 = (await page.textContent("#rotate-pw-preview")).trim();
            await page.click("#btn-rotate-pw-regen");
            const pw2 = (await page.textContent("#rotate-pw-preview")).trim();

            // Negative charset check: unchecking all 4 sets disables Apply and shows #rotate-pw-error
            for (const id of ["#rotate-pw-upper", "#rotate-pw-lower", "#rotate-pw-digits", "#rotate-pw-symbols"]) {
                await page.uncheck(id);
            }
            const zeroSetErr = await page.evaluate(() => ({
                errHidden: document.getElementById("rotate-pw-error").hidden,
                applyDisabled: document.getElementById("btn-rotate-pw-apply").disabled,
            }));
            for (const id of ["#rotate-pw-upper", "#rotate-pw-lower", "#rotate-pw-digits", "#rotate-pw-symbols"]) {
                await page.check(id);
            }

            // Length control -> 24 chars
            await page.fill("#rotate-pw-len", "24");
            await page.dispatchEvent("#rotate-pw-len", "change");
            const newStrongPw = (await page.textContent("#rotate-pw-preview")).trim();
            ok(
                rotateHiddenReadOnly &&
                    pw1.length === 20 &&
                    pw2.length === 20 &&
                    pw1 !== pw2 &&
                    !zeroSetErr.errHidden &&
                    zeroSetErr.applyDisabled &&
                    newStrongPw.length === 24,
                `#30 Rotate Password modal: hidden in Read-Only, Regenerate works, 0-charset guarded, length=24 applied`
            );

            await page.click("#btn-rotate-pw-apply");
            await page.waitForFunction(() => !document.getElementById("rotate-password-modal"));

            const rotatedHtml = await page.evaluate(() => document.getElementById("editor").innerHTML);
            const expectedDate = await page.evaluate(() => {
                const d = new Date();
                const p = (n) => String(n).padStart(2, "0");
                return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
            });
            const activeLineOk = await page.evaluate(({ npw, opw, dt }) => {
                const ed = document.getElementById("editor");
                const text = ed.innerText;
                const masks = [...ed.querySelectorAll(".secret-mask")].map((s) => s.textContent);
                return {
                    hasNewMask: masks.includes(npw),
                    hasOldMask: masks.includes(opw),
                    hasArchiveHeading: text.includes(`Previous password (${dt}):`),
                };
            }, { npw: newStrongPw, opw: OLD_PW, dt: expectedDate });
            ok(
                activeLineOk.hasNewMask && activeLineOk.hasOldMask && activeLineOk.hasArchiveHeading,
                `#30 Apply updated active Password to new strong masked password AND appended masked 'Previous password (${expectedDate}):'`
            );

            await page.click("#tb-save");
            await waitStatus(page);

            // Verify Settings -> Password Hygiene Audit ignores archived Previous password (0 reused groups!)
            await page.click("#btn-settings");
            await page.waitForSelector("#btn-audit-passwords:not([disabled])");
            await page.click("#btn-audit-passwords");
            await page.waitForSelector("#audit-results:not([hidden])");
            const auditText = await page.textContent("#audit-results");
            ok(
                auditText.includes("Reused groups: 0") && !auditText.includes("Rotate Bank"),
                `#30 Settings Password Hygiene Audit ignores archived Previous password (Reused groups: 0, Rotate Bank clean)`
            );
            await page.click("#set-cancel");
            await onMain(page);
            await waitStatus(page);

            // Negative edge 1: Note with NO Password: line -> #rotate-pw-error shown, #editor untouched
            await openNote(page, "No Password Note");
            await page.click("#btn-edit-toggle");
            const beforeNoPw = await page.evaluate(() => document.getElementById("editor").innerHTML);
            await page.click("#btn-rotate-password");
            await page.waitForSelector("#rotate-password-modal[open]");
            await page.click("#btn-rotate-pw-apply");
            const noPwState = await page.evaluate(() => ({
                stillOpen: Boolean(document.getElementById("rotate-password-modal")?.open),
                errHidden: document.getElementById("rotate-pw-error")?.hidden,
                errText: document.getElementById("rotate-pw-error")?.textContent?.trim() || "",
                editorHtml: document.getElementById("editor").innerHTML,
            }));
            ok(
                noPwState.stillOpen &&
                    !noPwState.errHidden &&
                    /No active Password:/i.test(noPwState.errText) &&
                    noPwState.editorHtml === beforeNoPw,
                `#30 negative (no Password: line): #rotate-pw-error shown ("${noPwState.errText}") and #editor untouched`
            );
            await page.click("#btn-rotate-pw-cancel");
            await page.waitForFunction(() => !document.getElementById("rotate-password-modal"));

            // Negative edge 2: Note with placeholder Password: •••••• -> rotates without archiving placeholder
            await openNote(page, "Placeholder Pw Note");
            await page.click("#btn-edit-toggle");
            await page.click("#btn-rotate-password");
            await page.waitForSelector("#rotate-password-modal[open]");
            const placeholderNewPw = (await page.textContent("#rotate-pw-preview")).trim();
            await page.click("#btn-rotate-pw-apply");
            await page.waitForFunction(() => !document.getElementById("rotate-password-modal"));
            const placeholderAfter = await page.evaluate(() => document.getElementById("editor").innerText);
            ok(
                placeholderAfter.includes(placeholderNewPw) &&
                    !placeholderAfter.includes("Previous password") &&
                    !placeholderAfter.includes("••••••"),
                "#30 edge (placeholder Password: ••••••): rotated cleanly without archiving placeholder"
            );
            await page.click("#tb-save");
            await waitStatus(page);

            await collectPageCspEvents(page);
            await ctx.close();

            // Verify Quick-Copy Login Relay on Mobile (360x700) skips archived Previous password!
            const mobCtx = await createRoutedContext({ viewport: { width: 360, height: 700 } });
            const mob = await openPage(mobCtx);
            await login(mob);
            await unlockInput(mob, MASTER_PW);
            await onMain(mob);
            await openNote(mob, "Rotate Bank");
            await mob.click("#btn-copy-lines");
            await mob.waitForSelector("#quick-copy-view:not([hidden])");

            const userRow = mob.locator(".quick-copy-row").filter({ hasText: "Username" }).first();
            await userRow.locator(".quick-copy-btn").first().click();
            await mob.waitForSelector("#qc-login-relay:not([hidden])");
            const clipUser = await mob.evaluate(() => window.__clipValue);

            await mob.click("#btn-qc-relay-next");
            const clipPass = await mob.evaluate(() => window.__clipValue);

            const t0 = Date.now();
            await mob.click("#btn-qc-relay-next");
            await mob.waitForFunction(() => document.getElementById("qc-login-relay").hidden === true);
            const clipTotp = await mob.evaluate(() => window.__clipValue);
            const validTotps = new Set([
                await TOTP.computeTotp(TOTP_SEED, { timestampMs: t0 }),
                await TOTP.computeTotp(TOTP_SEED, { timestampMs: Date.now() }),
            ]);
            ok(
                clipUser === "alice@rotate.example" &&
                    clipPass === newStrongPw &&
                    clipPass !== OLD_PW &&
                    validTotps.has(clipTotp),
                "#30 Mobile Login Relay copied Username -> rotated active Password (skipping archived Previous password) -> live 2FA"
            );

            await collectPageCspEvents(mob);
            await mobCtx.close();
        }

        // ====================================================================
        // 3. #31 In-RAM PDF.js & Paired Front/Back ID Viewer (Desktop + Mobile)
        // ====================================================================
        console.log("\n=== 3. #31 In-RAM PDF.js & Paired Front/Back ID Viewer ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page);

            await createNoteViaUi(page, "Plain Text Switch", "<div>Normal text note</div>");

            // 3a. Valid 2-page PDF happy path
            const extBeforePdf = unexpectedExternalRequests.length;
            const cspBeforePdf = allCspViolations.length;
            await page.setInputFiles("#hidden-upload", {
                name: "doc.pdf",
                mimeType: M.MEDIA["doc.pdf"].mime,
                buffer: M.MEDIA["doc.pdf"].bytes,
            });
            await page.waitForFunction(() => document.getElementById("file-select").value === "doc.pdf");
            await waitStatus(page);
            await waitPdfReady(page);

            await collectPageCspEvents(page);
            const p1Sample = await sampleCanvasNonBlank(page);
            const p1Indicator = (await page.textContent("#pdf-page-indicator")).trim();
            const p1Btns = await page.evaluate(() => ({
                prevDisabled: document.getElementById("btn-pdf-prev").disabled,
                nextDisabled: document.getElementById("btn-pdf-next").disabled,
                hasDownload: Boolean(document.getElementById("btn-pdf-download")),
            }));
            ok(
                p1Indicator === "Page 1 / 2" &&
                    p1Sample.ok &&
                    p1Sample.width > 0 &&
                    p1Sample.height > 0 &&
                    p1Btns.prevDisabled &&
                    !p1Btns.nextDisabled &&
                    p1Btns.hasDownload &&
                    unexpectedExternalRequests.length === extBeforePdf &&
                    allCspViolations.length === cspBeforePdf,
                `#31 valid 2-page PDF: Page 1 / 2 rendered non-blank canvas (${p1Sample.width}x${p1Sample.height}, ${p1Sample.distinct} colors), 0 CSP violations, 0 external requests`
            );

            // Next Page -> Page 2 / 2
            await page.click("#btn-pdf-next");
            await page.waitForFunction(
                (prevHash) => {
                    const ind = document.getElementById("pdf-page-indicator");
                    const prevBtn = document.getElementById("btn-pdf-prev");
                    const nextBtn = document.getElementById("btn-pdf-next");
                    return ind && ind.textContent.trim() === "Page 2 / 2" && !prevBtn.disabled && nextBtn.disabled;
                },
                p1Sample.hash,
                { timeout: 10000 }
            );
            await page.waitForTimeout(250);
            const p2Sample = await sampleCanvasNonBlank(page);
            ok(
                p2Sample.ok && p2Sample.hash !== p1Sample.hash,
                `#31 Next Page -> Page 2 / 2 rendered distinct non-blank pixels (${p2Sample.hash} !== ${p1Sample.hash})`
            );

            // Zoom In / Out / Reset
            const cssW100 = p2Sample.cssWidth;
            await page.click("#btn-pdf-zoom-in");
            await page.waitForFunction(
                (w0) => {
                    const lbl = document.getElementById("pdf-zoom-label");
                    const c = document.querySelector("#pdf-viewer-host .pdf-page-canvas");
                    return lbl && lbl.textContent.trim() === "125%" && c && parseInt(c.style.width || "0", 10) > w0;
                },
                cssW100,
                { timeout: 10000 }
            );
            const cssW125 = (await sampleCanvasNonBlank(page)).cssWidth;

            await page.click("#btn-pdf-zoom-out");
            await page.click("#btn-pdf-zoom-out");
            await page.waitForFunction(
                (w0) => {
                    const lbl = document.getElementById("pdf-zoom-label");
                    const c = document.querySelector("#pdf-viewer-host .pdf-page-canvas");
                    return lbl && lbl.textContent.trim() === "75%" && c && parseInt(c.style.width || "0", 10) < w0;
                },
                cssW100,
                { timeout: 10000 }
            );
            const cssW75 = (await sampleCanvasNonBlank(page)).cssWidth;

            await page.click("#btn-pdf-zoom-reset");
            await page.waitForFunction(() => document.getElementById("pdf-zoom-label")?.textContent?.trim() === "100%");
            ok(
                cssW125 > cssW100 && cssW75 < cssW100,
                `#31 PDF Zoom In (${cssW125}px) / Out (${cssW75}px) / Reset (100% = ${cssW100}px) works cleanly`
            );

            // Rotate 90deg
            await page.waitForTimeout(150);
            const beforeRot = await sampleCanvasNonBlank(page);
            await page.click("#btn-pdf-rotate");
            await page.waitForFunction(
                ({ w0, h0 }) => {
                    const c = document.querySelector("#pdf-viewer-host .pdf-page-canvas");
                    if (!c) return false;
                    const w = parseInt(c.style.width || "0", 10);
                    const h = parseInt(c.style.height || "0", 10);
                    return Math.abs(w - h0) <= 6 && Math.abs(h - w0) <= 6;
                },
                { w0: beforeRot.cssWidth, h0: beforeRot.cssHeight },
                { timeout: 10000 }
            );
            ok(true, `#31 PDF Rotate 90deg swapped canvas orientation cleanly`);

            // Fullscreen <dialog> open & Escape restore
            await page.click("#btn-pdf-fullscreen");
            await page.waitForSelector("dialog.pdf-fullscreen-dialog[open]");
            const fsOpenState = await page.evaluate(() => ({
                inDialog: Boolean(document.querySelector("dialog.pdf-fullscreen-dialog .pdf-viewer-root")),
                indicatorCount: document.querySelectorAll("#pdf-page-indicator").length,
                pressed: document.getElementById("btn-pdf-fullscreen")?.getAttribute("aria-pressed"),
            }));
            await page.keyboard.press("Escape");
            await page.waitForFunction(() => !document.querySelector("dialog.pdf-fullscreen-dialog"));
            const fsClosedState = await page.evaluate(() => ({
                restoredInHost: Boolean(document.querySelector("#pdf-viewer-host .pdf-viewer-root")),
                pressed: document.getElementById("btn-pdf-fullscreen")?.getAttribute("aria-pressed"),
            }));
            ok(
                fsOpenState.inDialog &&
                    fsOpenState.indicatorCount === 1 &&
                    fsOpenState.pressed === "true" &&
                    fsClosedState.restoredInHost &&
                    fsClosedState.pressed === "false",
                "#31 PDF Fullscreen <dialog> opens with zero duplicate IDs and restores cleanly on Escape"
            );

            // Explicit #btn-pdf-download triggers download matching SHA-256
            const [pdfDl] = await Promise.all([
                page.waitForEvent("download"),
                page.click("#btn-pdf-download"),
            ]);
            const pdfDlBytes = fs.readFileSync(await pdfDl.path());
            ok(
                M.sha(pdfDlBytes) === M.MEDIA["doc.pdf"].sha256,
                "#31 explicit #btn-pdf-download downloads exact uploaded PDF bytes (SHA-256)"
            );

            // Privacy Pause on visibilitychange (hidden) & Resume
            await setDocumentHidden(page, true);
            await page.waitForSelector("#btn-pdf-resume");
            const pausedOnHide = await page.evaluate(() => {
                const canvases = [...document.querySelectorAll(".pdf-page-canvas")];
                return canvases.every((c) => c.width === 0 && c.height === 0) && !document.getElementById("pdf-viewer-host");
            });
            await setDocumentHidden(page, false);
            await page.evaluate(() => {
                const curtain = document.getElementById("privacy-curtain");
                if (curtain) curtain.hidden = true;
            });
            await page.click("#btn-pdf-resume");
            await waitPdfReady(page);
            const resumed1 = await sampleCanvasNonBlank(page);
            ok(
                pausedOnHide && resumed1.ok,
                "#31 Privacy Pause on visibilitychange (hidden) destroys canvas & shows #btn-pdf-resume; Resume re-renders cleanly"
            );

            // Privacy Pause on window blur & Resume
            await page.evaluate(() => window.dispatchEvent(new Event("blur")));
            await page.waitForSelector("#btn-pdf-resume");
            const pausedOnBlur = await page.evaluate(() => !document.getElementById("pdf-viewer-host"));
            await page.click("#btn-pdf-resume");
            await waitPdfReady(page);
            const resumed2 = await sampleCanvasNonBlank(page);
            ok(
                pausedOnBlur && resumed2.ok,
                "#31 Privacy Pause on window blur destroys canvas & shows #btn-pdf-resume; Resume re-renders cleanly"
            );

            // Switch to text note -> PDF viewer completely torn down
            await openNote(page, "Plain Text Switch");
            const tornDown = await page.evaluate(() => {
                const mv = document.getElementById("media-viewer");
                return mv.hidden && mv.innerHTML === "" && !document.getElementById("pdf-viewer-host");
            });
            ok(tornDown, "#31 switching to text note completely tears down PDF viewer and clears #media-viewer");

            // 3b. Negative / Fault-Injection PDF paths: corrupted & password-protected PDFs
            let unexpectedDownloads = 0;
            const onAnyDownload = () => unexpectedDownloads++;
            page.on("download", onAnyDownload);

            const corruptBytes = buildCorruptedPdf();
            await page.setInputFiles("#hidden-upload", {
                name: "corrupt.pdf",
                mimeType: "application/pdf",
                buffer: corruptBytes,
            });
            await page.waitForFunction(() => document.getElementById("file-select").value === "corrupt.pdf");
            await waitStatus(page);
            await page.waitForSelector("#pdf-viewer-host .pdf-error-box", { timeout: 15000 });
            const corruptState = await page.evaluate(() => ({
                msg: document.querySelector("#pdf-viewer-host .pdf-error-message")?.textContent?.trim() || "",
                hasDlBtn: Boolean(document.querySelector("#pdf-viewer-host .pdf-error-box #btn-pdf-download")),
            }));
            ok(
                /corrupted|unsupported|Unable to preview/i.test(corruptState.msg) &&
                    corruptState.hasDlBtn &&
                    unexpectedDownloads === 0,
                `#31 negative (corrupted PDF): renders .pdf-error-box ("${corruptState.msg}") + #btn-pdf-download, 0 auto-downloads`
            );

            // Explicit fallback download on corrupted PDF still works
            page.off("download", onAnyDownload);
            const [corruptDl] = await Promise.all([
                page.waitForEvent("download"),
                page.click("#btn-pdf-download"),
            ]);
            ok(
                Buffer.compare(fs.readFileSync(await corruptDl.path()), corruptBytes) === 0,
                "#31 corrupted PDF explicit #btn-pdf-download fallback returns exact bytes"
            );

            // Password-protected (encrypted) PDF
            page.on("download", onAnyDownload);
            const encPdfBytes = buildMinimalEncryptedPdf();
            await page.setInputFiles("#hidden-upload", {
                name: "locked.pdf",
                mimeType: "application/pdf",
                buffer: encPdfBytes,
            });
            await page.waitForFunction(() => document.getElementById("file-select").value === "locked.pdf");
            await waitStatus(page);
            await page.waitForSelector("#pdf-viewer-host .pdf-error-box", { timeout: 15000 });
            const encState = await page.evaluate(() => ({
                msg: document.querySelector("#pdf-viewer-host .pdf-error-message")?.textContent?.trim() || "",
                hasDlBtn: Boolean(document.querySelector("#pdf-viewer-host .pdf-error-box #btn-pdf-download")),
            }));
            page.off("download", onAnyDownload);
            ok(
                /password-protected/i.test(encState.msg) &&
                    encState.hasDlBtn &&
                    unexpectedDownloads === 0,
                `#31 negative (password-protected PDF): renders friendly error ("${encState.msg}") + #btn-pdf-download, 0 auto-downloads, 0 crash`
            );

            // 3c. Paired Front/Back ID Viewer (Desktop + Mobile)
            await createNoteViaUi(
                page,
                "Single Image Note",
                `<div>Only front:</div><span class="media-embed" contenteditable="false"><img src="${M.MEDIA["picture.png"].dataUrl}" alt="Front only"></span>`
            );
            await createNoteViaUi(
                page,
                "Driver License ID",
                [
                    "<div>Driver License</div>",
                    `<span class="media-embed" contenteditable="false"><img src="${M.MEDIA["picture.png"].dataUrl}" alt="License Front"></span>`,
                    `<span class="media-embed" contenteditable="false"><img src="${M.MEDIA["photo.jpg"].dataUrl}" alt="License Back"></span>`,
                ].join("")
            );

            await openNote(page, "Single Image Note");
            const hiddenForOne = await page.evaluate(() => document.getElementById("btn-id-front-back").hidden);
            ok(hiddenForOne, "#31 ID Viewer: note with 1 embedded image keeps #btn-id-front-back hidden");

            await openNote(page, "Driver License ID");
            const visibleInReadOnly = await page.evaluate(() => !document.getElementById("btn-id-front-back").hidden);
            await page.click("#btn-edit-toggle");
            const hiddenInEdit = await page.evaluate(() => document.getElementById("btn-id-front-back").hidden);
            await page.click("#btn-edit-toggle");
            const visibleAgain = await page.evaluate(() => !document.getElementById("btn-id-front-back").hidden);
            ok(
                visibleInReadOnly && hiddenInEdit && visibleAgain,
                "#31 ID Viewer: note with 2 embedded images shows #btn-id-front-back in Read-Only and hides it in Edit mode"
            );

            await page.click("#btn-id-front-back");
            await page.waitForSelector("#id-card-viewer-modal[open]");
            const frontState = await page.evaluate(async () => {
                const img = document.querySelector("#id-card-viewer-modal .id-viewer-img");
                if (!img.complete) await new Promise((r) => img.addEventListener("load", r, { once: true }));
                window.__trackedIdImg = img;
                return {
                    badge: document.getElementById("id-viewer-badge")?.textContent?.trim(),
                    w: img.naturalWidth,
                    h: img.naturalHeight,
                };
            });
            await page.click("#btn-id-flip");
            const backState = await page.evaluate(async () => {
                const img = document.querySelector("#id-card-viewer-modal .id-viewer-img");
                if (!img.complete) await new Promise((r) => img.addEventListener("load", r, { once: true }));
                return {
                    badge: document.getElementById("id-viewer-badge")?.textContent?.trim(),
                    w: img.naturalWidth,
                    h: img.naturalHeight,
                };
            });
            await page.click("#btn-id-zoom-in");
            await page.click("#btn-id-rotate");
            const idTransform = await page.evaluate(() => ({
                zoom: document.getElementById("id-zoom-label")?.textContent?.trim(),
                transform: document.querySelector("#id-card-viewer-modal .id-viewer-img")?.style?.transform || "",
            }));
            ok(
                frontState.badge === "Front (1 / 2)" &&
                    frontState.w === 200 &&
                    backState.badge === "Back (2 / 2)" &&
                    backState.w === 320 &&
                    idTransform.zoom === "125%" &&
                    idTransform.transform.includes("scale(1.25)") &&
                    idTransform.transform.includes("rotate(90deg)"),
                "#31 ID Viewer: Front (1 / 2) -> #btn-id-flip -> Back (2 / 2), Zoom 125% & Rotate 90deg verified"
            );

            // Save button (#btn-id-save) downloads Back (2/2) exact JPEG bytes & guards blur during save!
            const [backSaveDl] = await Promise.all([
                page.waitForEvent("download"),
                page.click("#btn-id-save"),
            ]);
            const backSaveBytes = fs.readFileSync(await backSaveDl.path());
            await page.evaluate(() => window.dispatchEvent(new Event("blur")));
            const stayedOpenDuringSaveBlur = await page.evaluate(() => Boolean(document.getElementById("id-card-viewer-modal")?.open));
            ok(
                M.sha(backSaveBytes) === M.MEDIA["photo.jpg"].sha256 &&
                    backSaveDl.suggestedFilename().endsWith(".jpg") &&
                    stayedOpenDuringSaveBlur,
                `#31 ID Viewer: #btn-id-save downloads exact Back JPEG (${backSaveDl.suggestedFilename()}) & guards window blur during save`
            );

            // Flip back to Front (1/2) and test long-press (~500ms) cancellation (move > 10px, pointercancel, 2-finger pinch) + real long-press save!
            await page.click("#btn-id-flip");
            let spuriousIdDownloads = 0;
            const countSpuriousDl = () => spuriousIdDownloads++;
            page.on("download", countSpuriousDl);
            await page.evaluate(() => {
                const vp = document.querySelector("#id-card-viewer-modal .id-viewer-viewport");
                // (a) Pointer move > 10px cancels long-press
                vp.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 11, clientX: 200, clientY: 200, button: 0, bubbles: true }));
                vp.dispatchEvent(new PointerEvent("pointermove", { pointerId: 11, clientX: 225, clientY: 200, bubbles: true }));
                // (b) 2-finger pinch cancels long-press
                vp.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 12, clientX: 260, clientY: 200, button: 0, bubbles: true }));
                vp.dispatchEvent(new PointerEvent("pointerup", { pointerId: 11, clientX: 225, clientY: 200, bubbles: true }));
                vp.dispatchEvent(new PointerEvent("pointerup", { pointerId: 12, clientX: 260, clientY: 200, bubbles: true }));
                // (c) pointercancel cancels long-press
                vp.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 13, clientX: 200, clientY: 200, button: 0, bubbles: true }));
                vp.dispatchEvent(new PointerEvent("pointercancel", { pointerId: 13, clientX: 200, clientY: 200, bubbles: true }));
            });
            await page.waitForTimeout(600);
            page.off("download", countSpuriousDl);
            ok(spuriousIdDownloads === 0, "#31 ID Viewer: long-press cancels cleanly on move > 10px, 2-finger pinch, and pointercancel (0 downloads)");

            // Real long-press (~500ms) on .id-viewer-viewport triggers Front PNG download!
            const [lpFrontDl] = await Promise.all([
                page.waitForEvent("download", { timeout: 5000 }),
                page.evaluate(() => {
                    const vp = document.querySelector("#id-card-viewer-modal .id-viewer-viewport");
                    vp.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 21, clientX: 220, clientY: 220, button: 0, bubbles: true }));
                    setTimeout(() => {
                        vp.dispatchEvent(new PointerEvent("pointerup", { pointerId: 21, clientX: 220, clientY: 220, bubbles: true }));
                    }, 560);
                }),
            ]);
            const lpFrontBytes = fs.readFileSync(await lpFrontDl.path());
            ok(
                M.sha(lpFrontBytes) === M.MEDIA["picture.png"].sha256 && lpFrontDl.suggestedFilename().endsWith(".png"),
                `#31 ID Viewer: long-press (~500ms) on .id-viewer-viewport saves exact Front PNG (${lpFrontDl.suggestedFilename()})`
            );

            // Escape closes modal AND scrubs img.getAttribute("src") === null
            await page.keyboard.press("Escape");
            await page.waitForFunction(() => !document.getElementById("id-card-viewer-modal"));
            const srcAfterEsc = await page.evaluate(() => window.__trackedIdImg.getAttribute("src"));
            ok(srcAfterEsc === null, "#31 ID Viewer: Escape closes modal and scrubs img.getAttribute('src') === null");

            // Window blur closes modal AND scrubs img.getAttribute("src") === null (when no save is in flight)
            await page.click("#btn-id-front-back");
            await page.waitForSelector("#id-card-viewer-modal[open]");
            await page.evaluate(() => {
                window.__trackedIdImg = document.querySelector("#id-card-viewer-modal .id-viewer-img");
                window.dispatchEvent(new Event("blur"));
            });
            await page.waitForFunction(() => !document.getElementById("id-card-viewer-modal"));
            const srcAfterBlur = await page.evaluate(() => window.__trackedIdImg.getAttribute("src"));
            ok(srcAfterBlur === null, "#31 ID Viewer: window blur closes modal and scrubs img.getAttribute('src') === null");

            // 3d. PC Web Read-Only Single-Image Full-Screen Lightbox (embedded image + standalone image + Sensitive confirm)
            await openNote(page, "Single Image Note");
            await page.locator("#editor .media-embed img").first().click();
            await page.waitForSelector("#id-card-viewer-modal[open]");
            const singleLbInit = await page.evaluate(() => ({
                flipHidden: Boolean(document.getElementById("btn-id-flip")?.hidden),
                floatHidden: Boolean(document.getElementById("id-viewer-float-bar")?.hidden),
                hasSave: Boolean(document.getElementById("btn-id-save")),
            }));
            // Tapping the viewport in single-image mode reveals the floating Save action bar & highlights #btn-id-save.
            await page.locator("#id-card-viewer-modal .id-viewer-viewport").click();
            const singleLbTap = await page.evaluate(() => ({
                floatVisible: !document.getElementById("id-viewer-float-bar")?.hidden,
                saveHighlighted: Boolean(document.getElementById("btn-id-save")?.classList.contains("is-highlighted")),
            }));
            const [singleFloatDl] = await Promise.all([
                page.waitForEvent("download"),
                page.click("#btn-id-float-save"),
            ]);
            const singleFloatBytes = fs.readFileSync(await singleFloatDl.path());
            ok(
                singleLbInit.flipHidden &&
                    singleLbInit.floatHidden &&
                    singleLbInit.hasSave &&
                    singleLbTap.floatVisible &&
                    singleLbTap.saveHighlighted &&
                    M.sha(singleFloatBytes) === M.MEDIA["picture.png"].sha256,
                "#31 PC Read-Only embedded image opens single-image lightbox, tap reveals floating Save bar, Save downloads exact PNG"
            );
            await page.keyboard.press("Escape");
            await page.waitForFunction(() => !document.getElementById("id-card-viewer-modal"));

            // Edit mode on PC MUST keep wireEmbedSelection untouched (clicking selects embed, does NOT open lightbox).
            await page.click("#btn-edit-toggle");
            await page.locator("#editor .media-embed img").first().click();
            const editClickState = await page.evaluate(() => ({
                selected: Boolean(document.querySelector("#editor .media-embed.selected")),
                modalOpened: Boolean(document.getElementById("id-card-viewer-modal")),
            }));
            ok(
                editClickState.selected && !editClickState.modalOpened,
                "#31 PC Edit mode: clicking embedded image keeps wireEmbedSelection intact and does NOT open lightbox"
            );
            await page.click("#btn-edit-toggle");

            // Standalone uploaded image note (.viewer-image) on PC opens full-screen lightbox & saves exact JPEG.
            await page.setInputFiles("#hidden-upload", {
                name: "standalone-id.jpg",
                mimeType: M.MEDIA["photo.jpg"].mime,
                buffer: M.MEDIA["photo.jpg"].bytes,
            });
            await page.waitForFunction(() => document.getElementById("file-select").value === "standalone-id.jpg");
            await waitStatus(page);
            await page.locator("#media-viewer .viewer-image").click();
            await page.waitForSelector("#id-card-viewer-modal[open]");
            const [standaloneDl] = await Promise.all([
                page.waitForEvent("download"),
                page.click("#btn-id-save"),
            ]);
            const standaloneBytes = fs.readFileSync(await standaloneDl.path());
            ok(
                M.sha(standaloneBytes) === M.MEDIA["photo.jpg"].sha256 && standaloneDl.suggestedFilename() === "standalone-id.jpg",
                `#31 PC standalone .viewer-image opens full-screen lightbox & #btn-id-save downloads exact JPEG (${standaloneDl.suggestedFilename()})`
            );
            await page.keyboard.press("Escape");
            await page.waitForFunction(() => !document.getElementById("id-card-viewer-modal"));

            // Sensitive Note PC Lightbox shows inline confirm ("Export unencrypted image to device?") before saving.
            seedDriveNote(
                "Sensitive Passport Scan",
                `<div>Passport scan:</div><span class="media-embed" contenteditable="false"><img src="${M.MEDIA["picture.png"].dataUrl}" alt="Passport"></span>`,
                { sensitive: true, notePw: SENS_PW }
            );
            // Reload main page's Drive entries list so the newly seeded Sensitive Note appears in #file-select.
            await page.click("#btn-settings");
            await page.waitForSelector("#set-cancel");
            await waitStatus(page);
            await page.click("#set-cancel");
            await onMain(page);
            await waitStatus(page);
            await page.selectOption("#file-select", "Sensitive Passport Scan");
            const sensPrompt = modal(page, "is a sensitive note");
            await sensPrompt.waitFor({ timeout: 10000 });
            await sensPrompt.locator("input").fill(SENS_PW);
            await clickModal(page, "is a sensitive note", "Unlock");
            await waitStatus(page);

            await page.locator("#editor .media-embed img").first().click();
            await page.waitForSelector("#id-card-viewer-modal[open]");
            let sensPrematureDl = 0;
            const onSensDl = () => sensPrematureDl++;
            page.on("download", onSensDl);
            await page.click("#btn-id-save");
            await page.waitForSelector("#id-viewer-save-confirm:not([hidden])");
            const sensConfirmTxt = (await page.textContent("#id-viewer-save-confirm")).trim();
            await page.click("#btn-id-save-cancel");
            await page.waitForFunction(() => document.getElementById("id-viewer-save-confirm")?.hidden === true);
            page.off("download", onSensDl);
            await page.click("#btn-id-save");
            await page.waitForSelector("#id-viewer-save-confirm:not([hidden])");
            const [sensExportDl] = await Promise.all([
                page.waitForEvent("download"),
                page.click("#btn-id-save-confirm"),
            ]);
            const sensExportBytes = fs.readFileSync(await sensExportDl.path());
            ok(
                sensPrematureDl === 0 &&
                    sensConfirmTxt.includes("Export unencrypted image to device?") &&
                    M.sha(sensExportBytes) === M.MEDIA["picture.png"].sha256,
                "#31 Sensitive Note lightbox requires inline 'Export unencrypted image to device?' confirm before downloading PNG"
            );
            await page.keyboard.press("Escape");
            await page.waitForFunction(() => !document.getElementById("id-card-viewer-modal"));

            // Bonus: Clipboard image paste routes through EXIF strip when strip_gallery_exif is enabled.
            const curSettings = readDriveSettings() || {};
            writeDriveSettings({ ...curSettings, strip_gallery_exif: true });
            await page.click("#btn-settings");
            await page.waitForSelector("#set-strip-gallery-exif");
            await waitStatus(page);
            await page.waitForFunction(() => {
                const el = document.getElementById("set-strip-gallery-exif");
                return Boolean(el && !el.disabled);
            });
            await page.check("#set-strip-gallery-exif");
            await page.click("#set-save");
            await onMain(page);
            await waitStatus(page);
            await openNote(page, "Plain Text Switch");
            await page.click("#btn-edit-toggle");
            // Build a JPEG with a synthetic APP1 EXIF marker inside the browser and dispatch paste!
            const pasteResult = await page.evaluate(async (jpgB64) => {
                const bin = atob(jpgB64);
                const orig = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) orig[i] = bin.charCodeAt(i);
                // Inject APP1 Exif\0\0 segment right after SOI (FF D8)
                const exifPayload = new TextEncoder().encode("Exif\0\0GPS_TAG_TEST_123456");
                const segLen = exifPayload.length + 2;
                const withExif = new Uint8Array(orig.length + 2 + segLen);
                withExif.set(orig.subarray(0, 2), 0);
                withExif[2] = 0xff;
                withExif[3] = 0xe1;
                withExif[4] = (segLen >> 8) & 0xff;
                withExif[5] = segLen & 0xff;
                withExif.set(exifPayload, 6);
                withExif.set(orig.subarray(2), 6 + exifPayload.length);
                const file = new File([withExif], "clipboard-photo.jpg", { type: "image/jpeg" });
                const ed = document.getElementById("editor");
                ed.focus();
                const evt = new Event("paste", { bubbles: true, cancelable: true });
                Object.defineProperty(evt, "clipboardData", {
                    value: {
                        items: [{ kind: "file", type: "image/jpeg", getAsFile: () => file }],
                        getData: () => "",
                    },
                });
                ed.dispatchEvent(evt);
                const deadline = Date.now() + 8000;
                while (Date.now() < deadline) {
                    const img = ed.querySelector(".media-embed img");
                    if (img && img.src.startsWith("data:image/")) {
                        const rawB64 = img.src.split(",")[1] || "";
                        const decoded = atob(rawB64);
                        return {
                            ok: true,
                            mimePrefix: img.src.slice(0, 30),
                            hasExifTag: decoded.includes("GPS_TAG_TEST_123456"),
                        };
                    }
                    await new Promise((r) => setTimeout(r, 50));
                }
                return { ok: false, mimePrefix: "", hasExifTag: true };
            }, M.MEDIA["photo.jpg"].b64);
            ok(
                pasteResult.ok && pasteResult.mimePrefix.startsWith("data:image/jpeg;base64,") && !pasteResult.hasExifTag,
                "#31 Bonus EXIF-strip: clipboard image paste strips APP1 EXIF metadata when strip_gallery_exif is enabled"
            );
            await page.click("#btn-edit-toggle");
            if (await modal(page, "Unsaved changes").count()) {
                await clickModal(page, "Unsaved changes", "Discard");
            }

            await collectPageCspEvents(page);
            await ctx.close();

            // Mobile 360x700 sweep for PDF Viewer, Paired Front/Back ID Viewer, AND Mobile openInNewWindow Save to Device!
            const mobCtx = await createRoutedContext({ viewport: { width: 360, height: 700 }, isMobile: true, hasTouch: true });
            const mob = await openPage(mobCtx);
            await login(mob);
            await unlockInput(mob, MASTER_PW);
            await onMain(mob);

            await openNote(mob, "doc.pdf");
            await waitPdfReady(mob);
            const mobPdfOverflow = await mob.evaluate(() => ({
                scrollW: document.documentElement.scrollWidth,
                clientW: document.documentElement.clientWidth,
                ind: document.getElementById("pdf-page-indicator")?.textContent?.trim(),
            }));

            await openNote(mob, "Driver License ID");
            await mob.click("#btn-id-front-back");
            await mob.waitForSelector("#id-card-viewer-modal[open]");
            const mobIdCheck = await mob.evaluate(() => {
                const dlg = document.getElementById("id-card-viewer-modal");
                const rect = dlg.getBoundingClientRect();
                return {
                    badge: document.getElementById("id-viewer-badge")?.textContent?.trim(),
                    dlgFits: rect.width <= 360.5,
                    scrollW: document.documentElement.scrollWidth,
                    clientW: document.documentElement.clientWidth,
                };
            });
            await mob.click("#btn-id-flip");
            const mobFlippedBadge = (await mob.textContent("#id-viewer-badge")).trim();
            await mob.click("#btn-id-close");
            await mob.waitForFunction(() => !document.getElementById("id-card-viewer-modal"));

            ok(
                mobPdfOverflow.ind === "Page 1 / 2" &&
                    mobPdfOverflow.scrollW <= mobPdfOverflow.clientW + 1 &&
                    mobIdCheck.badge === "Front (1 / 2)" &&
                    mobFlippedBadge === "Back (2 / 2)" &&
                    mobIdCheck.dlgFits &&
                    mobIdCheck.scrollW <= mobIdCheck.clientW + 1,
                `#31 Mobile 360x700: PDF Viewer & Front/Back ID Viewer flip & render with zero horizontal overflow (${mobPdfOverflow.scrollW}/${mobPdfOverflow.clientW})`
            );

            // Mobile openInNewWindow Save to Device + tap toggle + long-press + invariants (regular & sensitive)
            await openNote(mob, "Single Image Note");
            const [mobPopup] = await Promise.all([
                mob.waitForEvent("popup"),
                mob.locator("#editor .media-embed img").first().click(),
            ]);
            await mobPopup.waitForSelector("#img-popup-actions");
            const mobPopInvariants = await mobPopup.evaluate(() => ({
                title: document.title,
                imgs: document.images.length,
                hasOnerror: Boolean(document.images[0]?.hasAttribute("onerror")),
                saveBtn: document.getElementById("btn-popup-save")?.textContent?.trim(),
                closeBtn: document.getElementById("btn-popup-close")?.textContent?.trim(),
                barVisible: !document.getElementById("img-popup-actions")?.hidden,
            }));
            // Tapping the image toggles the floating action bar off and back on.
            await mobPopup.locator("img").first().click();
            const hiddenAfterTap = await mobPopup.evaluate(() => Boolean(document.getElementById("img-popup-actions")?.hidden));
            await mobPopup.locator("img").first().click();
            const visibleAfterTap2 = await mobPopup.evaluate(() => !document.getElementById("img-popup-actions")?.hidden);

            const [mobBtnDl] = await Promise.all([
                mobPopup.waitForEvent("download"),
                mobPopup.click("#btn-popup-save"),
            ]);
            const mobBtnDlBytes = fs.readFileSync(await mobBtnDl.path());

            const [mobLpDl] = await Promise.all([
                mobPopup.waitForEvent("download", { timeout: 5000 }),
                mobPopup.evaluate(() => {
                    const img = document.images[0];
                    img.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 31, clientX: 50, clientY: 50, button: 0, bubbles: true }));
                    setTimeout(() => {
                        img.dispatchEvent(new PointerEvent("pointerup", { pointerId: 31, clientX: 50, clientY: 50, bubbles: true }));
                    }, 560);
                }),
            ]);
            const mobLpDlBytes = fs.readFileSync(await mobLpDl.path());
            await mobPopup.click("#btn-popup-close");
            await mobPopup.waitForEvent("close").catch(() => {});

            ok(
                mobPopInvariants.title === "Image" &&
                    mobPopInvariants.imgs === 1 &&
                    !mobPopInvariants.hasOnerror &&
                    mobPopInvariants.saveBtn === "Save to Device" &&
                    mobPopInvariants.closeBtn === "Close" &&
                    mobPopInvariants.barVisible &&
                    hiddenAfterTap &&
                    visibleAfterTap2 &&
                    M.sha(mobBtnDlBytes) === M.MEDIA["picture.png"].sha256 &&
                    M.sha(mobLpDlBytes) === M.MEDIA["picture.png"].sha256,
                "#31 Mobile openInNewWindow preserves title='Image'/imgs=1/no-onerror, toggles floating Save bar on tap, and saves exact PNG via button & long-press"
            );

            // Mobile Sensitive Note openInNewWindow shows inline confirm before export!
            await mob.selectOption("#file-select", "Sensitive Passport Scan");
            const mobSensPrompt = modal(mob, "is a sensitive note");
            await mobSensPrompt.waitFor({ timeout: 10000 });
            await mobSensPrompt.locator("input").fill(SENS_PW);
            await clickModal(mob, "is a sensitive note", "Unlock");
            await waitStatus(mob);
            const [mobSensPop] = await Promise.all([
                mob.waitForEvent("popup"),
                mob.locator("#editor .media-embed img").first().click(),
            ]);
            await mobSensPop.waitForSelector("#btn-popup-save");
            let mobSensPremature = 0;
            const onMobSensDl = () => mobSensPremature++;
            mobSensPop.on("download", onMobSensDl);
            await mobSensPop.click("#btn-popup-save");
            await mobSensPop.waitForSelector("#img-popup-sensitive-confirm:not([hidden])");
            const mobSensConfirmText = (await mobSensPop.textContent("#img-popup-sensitive-confirm")).trim();
            mobSensPop.off("download", onMobSensDl);
            const [mobSensExportDl] = await Promise.all([
                mobSensPop.waitForEvent("download"),
                mobSensPop.click("#btn-popup-confirm-save"),
            ]);
            const mobSensExportBytes = fs.readFileSync(await mobSensExportDl.path());
            const mobSensImgs = await mobSensPop.evaluate(() => ({ title: document.title, imgs: document.images.length }));
            await mobSensPop.close();
            ok(
                mobSensPremature === 0 &&
                    mobSensImgs.title === "Image" &&
                    mobSensImgs.imgs === 1 &&
                    mobSensConfirmText.includes("Export unencrypted image to device?") &&
                    M.sha(mobSensExportBytes) === M.MEDIA["picture.png"].sha256,
                "#31 Mobile Sensitive Note openInNewWindow requires inline 'Export unencrypted image to device?' confirm before download (title='Image', imgs=1)"
            );

            await collectPageCspEvents(mob);
            await mobCtx.close();
        }

        // ====================================================================
        // 4. #32 Quick Scratchpad / Inbox (Desktop + Locked + Offline + Outbox)
        // ====================================================================
        console.log("\n=== 4. #32 Quick Scratchpad / Inbox ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page, { trust: true });

            // Menu -> #menu-scratchpad auto-creates "Scratchpad" in Edit mode with timestamped line focused
            await page.click("#btn-more");
            await page.waitForSelector("#menu-scratchpad");
            await page.click("#menu-scratchpad");
            await waitStatus(page);
            await page.waitForFunction(() => document.getElementById("file-select").value === "Scratchpad");

            const createdState = await page.evaluate(() => {
                const ed = document.getElementById("editor");
                return {
                    editable: ed.contentEditable === "true",
                    focused: document.activeElement === ed,
                    text: ed.textContent,
                };
            });
            ok(
                createdState.editable &&
                    createdState.focused &&
                    /^\d{4}-\d{2}-\d{2} \d{2}:\d{2} \u2014[\s\u00a0]/.test(createdState.text),
                `#32 #menu-scratchpad auto-created 'Scratchpad' in Edit mode with focused timestamped line ("${createdState.text.trim()}")`
            );

            await page.keyboard.type("First scratch entry");
            await page.click("#tb-save");
            await waitStatus(page);

            await createNoteViaUi(page, "Custom Inbox", "<div>Existing inbox line</div>");
            await openNote(page, "Custom Inbox");

            // #action=scratchpad deep link while unlocked -> scrubs hash & reopens Scratchpad appending 2nd timestamped line
            await page.evaluate(() => {
                window.location.hash = "#action=scratchpad";
            });
            await page.waitForFunction(() => document.getElementById("file-select").value === "Scratchpad");
            await waitStatus(page);
            const afterDeepLink = await page.evaluate(() => {
                const ed = document.getElementById("editor");
                const matches = (ed.textContent.match(/\d{4}-\d{2}-\d{2} \d{2}:\d{2} \u2014[\s\u00a0]/g) || []).length;
                return {
                    hash: window.location.hash,
                    editable: ed.contentEditable === "true",
                    hasFirst: ed.textContent.includes("First scratch entry"),
                    tsCount: matches,
                    text: ed.textContent,
                };
            });
            ok(
                afterDeepLink.hash === "" &&
                    afterDeepLink.editable &&
                    afterDeepLink.hasFirst &&
                    afterDeepLink.tsCount === 2,
                `#32 #action=scratchpad scrubbed hash, reopened 'Scratchpad' in Edit mode, and appended 2nd timestamped line (tsCount=${afterDeepLink.tsCount})`
            );
            await page.keyboard.type("Second scratch entry");
            await page.click("#tb-save");
            await waitStatus(page);

            // Settings #set-scratchpad-note: default omitted, custom saved, Auto omits again, delete prunes
            const initSettings = readDriveSettings();
            ok(
                !("scratchpad_note_id" in initSettings),
                "#32 fresh settings.json omits scratchpad_note_id when set to Auto"
            );

            const customInboxId = fileByName("Custom Inbox").id;
            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.selectOption("#set-scratchpad-note", customInboxId);
            await page.click("#set-save");
            await onMain(page);
            await waitStatus(page);

            const customSettings = readDriveSettings();
            ok(
                customSettings.scratchpad_note_id === customInboxId,
                `#32 Settings #set-scratchpad-note saved scratchpad_note_id (${customSettings.scratchpad_note_id})`
            );

            // Trigger Quick Scratchpad -> opens "Custom Inbox" instead of "Scratchpad"!
            await page.click("#btn-more");
            await page.click("#menu-scratchpad");
            await waitStatus(page);
            await page.waitForFunction(() => document.getElementById("file-select").value === "Custom Inbox");
            const customOpened = await page.evaluate(() => ({
                editable: document.getElementById("editor").contentEditable === "true",
                text: document.getElementById("editor").textContent,
            }));
            ok(
                customOpened.editable &&
                    customOpened.text.includes("Existing inbox line") &&
                    /\d{4}-\d{2}-\d{2} \d{2}:\d{2} \u2014[\s\u00a0]/.test(customOpened.text),
                "#32 Quick Scratchpad opens configured custom target ('Custom Inbox') in Edit mode with timestamped line"
            );

            // Discard edit, switch Settings back to Auto -> scratchpad_note_id omitted
            await page.click("#btn-settings");
            if (await modal(page, "Unsaved changes").count()) {
                await clickModal(page, "Unsaved changes", "Discard");
            }
            await page.waitForSelector("#set-save:not([disabled])");
            await page.selectOption("#set-scratchpad-note", "");
            await page.click("#set-save");
            await onMain(page);
            await waitStatus(page);
            ok(
                !("scratchpad_note_id" in readDriveSettings()),
                "#32 switching #set-scratchpad-note back to Auto omits scratchpad_note_id from settings.json"
            );

            // Re-set custom target then delete "Custom Inbox" -> scratchpad_note_id pruned automatically
            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.selectOption("#set-scratchpad-note", customInboxId);
            await page.click("#set-save");
            await onMain(page);
            await waitStatus(page);
            await openNote(page, "Custom Inbox");
            await page.click("#btn-edit-toggle");
            await page.click("#tb-delete");
            await clickModal(page, "Move", "OK");
            await waitStatus(page);
            ok(
                !("scratchpad_note_id" in readDriveSettings()),
                "#32 deleting the configured Scratchpad target prunes scratchpad_note_id from settings.json"
            );

            // Negative 1: #action=scratchpad while locked waits behind unlock screen (zero auth bypass)
            await logoutToUnlock(page);
            await page.goto(BASE + "#action=scratchpad");
            await page.waitForSelector("#mp-input");
            const lockedState = await page.evaluate(() => ({
                hash: window.location.hash,
                hasEditor: Boolean(document.getElementById("editor")),
                hasMpInput: Boolean(document.getElementById("mp-input")),
            }));
            ok(
                lockedState.hash === "" && !lockedState.hasEditor && lockedState.hasMpInput,
                "#32 negative: #action=scratchpad while locked scrubs hash & waits behind unlock screen (zero auth bypass)"
            );

            // Unlock offline (still trusted, Outbox OFF):
            drive.offline = true;
            drive.gisOffline = true;
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatus(page);
            // The queued #action=scratchpad intent fires on main while offline read-only -> shows clean alert!
            await modal(page, "Read-Only (Offline)").waitFor({ timeout: 10000 });
            const offlineRoMsg = await modal(page, "Read-Only (Offline)").textContent();
            await clickModal(page, "Read-Only (Offline)", "OK");
            const roAfterAlert = await page.evaluate(() => document.getElementById("editor").contentEditable === "false");
            ok(
                /Offline read-only mode|Connect & Sync/i.test(offlineRoMsg) && roAfterAlert,
                "#32 negative (offline read-only, Outbox OFF): #action=scratchpad shows clean notice without crashing and stays Read-Only"
            );

            // Also test clicking #menu-scratchpad directly while offline read-only
            await page.click("#btn-more");
            await page.click("#menu-scratchpad");
            await modal(page, "Read-Only (Offline)").waitFor({ timeout: 10000 });
            await clickModal(page, "Read-Only (Offline)", "OK");
            ok(true, "#32 negative (offline read-only): #menu-scratchpad shows clean notice without crashing");

            // Offline with Outbox ON: reconnect online -> enable #set-offline-outbox -> go offline -> Quick Scratchpad works!
            drive.offline = false;
            drive.gisOffline = false;
            await page.click("#btn-settings");
            await page.waitForSelector("#btn-set-connect-sync");
            await page.click("#btn-set-connect-sync");
            await waitStatus(page);
            await page.waitForFunction(() => !document.getElementById("set-save").disabled, null, { timeout: 15000 });
            await page.check("#set-offline-outbox");
            await page.click("#set-save");
            await onMain(page);
            await waitStatus(page);

            // Re-lock and unlock offline with Outbox ON
            await logoutToUnlock(page);
            drive.offline = true;
            drive.gisOffline = true;
            await page.waitForSelector("#mp-input");
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await waitStatus(page);

            await page.click("#btn-more");
            await page.click("#menu-scratchpad");
            await waitStatus(page);
            await page.waitForFunction(() => document.getElementById("file-select").value === "Scratchpad");
            const outboxEdit = await page.evaluate(() => document.getElementById("editor").contentEditable === "true");
            await page.keyboard.type("Offline Outbox scratchpad entry");
            await page.click("#tb-save");
            await waitStatus(page);
            const offlinePending = await page.evaluate(() => ({
                text: document.getElementById("offline-sync-status")?.textContent || "",
                badgeCount: document.getElementById("btn-sync-offline")?.getAttribute("data-pending-count") || "",
                hasBadge: Boolean(document.getElementById("btn-sync-offline")?.classList.contains("has-pending-badge")),
            }));
            ok(
                outboxEdit && /Pending sync/i.test(offlinePending.text) && offlinePending.hasBadge && offlinePending.badgeCount === "1",
                `#32 offline with Outbox ON: Quick Scratchpad opens in Edit mode and queues save cleanly ("${offlinePending.text.trim()}", badge=${offlinePending.badgeCount})`
            );

            drive.offline = false;
            drive.gisOffline = false;
            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 5. #33 Duplicate Login Detector (Desktop + Offline Read-Only)
        // ====================================================================
        console.log("\n=== 5. #33 Duplicate Login Detector ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page, { trust: true });

            seedDriveNote(
                "HDFC Savings",
                "<div>Website: https://netbanking.hdfcbank.co.in/login</div><div>Username: sal_alice</div><div>Password: ||HdfcSecretPass11||</div>"
            );
            seedDriveNote(
                "HDFC Card",
                "<div>Portal: hdfcbank.co.in</div><div>Username: card_alice</div><div>Password: ||HdfcSecretPass22||</div>"
            );
            seedDriveNote(
                "Amazon",
                "<div>Username: shop_user</div><div>Password: ||AmzSecretPass33||</div>"
            );
            seedDriveNote(
                "Amazon Account",
                "<div>Username: shop_user_old</div><div>Password: ||AmzSecretPass44||</div>"
            );
            seedDriveNote(
                "Netflix",
                "<div>Website: https://www.netflix.com/login</div><div>Email: personal.me@gmail.com</div><div>Password: ||NfSecretPass55||</div>"
            );
            seedDriveNote(
                "Spotify",
                "<div>Website: https://accounts.spotify.com</div><div>Email: personal.me@gmail.com</div><div>Password: ||SpSecretPass66||</div>"
            );
            seedDriveNote(
                "HDFC Secret Vault",
                "<div>Website: https://netbanking.hdfcbank.co.in/secret</div><div>Password: ||LockedSensPass77||</div>",
                { sensitive: true, notePw: SENS_PW }
            );

            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.click("#btn-audit-duplicates");
            await page.waitForSelector("#set-dup-audit-results:not([hidden])");

            const dupAudit = await page.evaluate(() => {
                const box = document.getElementById("set-dup-audit-results");
                const summary = document.getElementById("dup-audit-summary")?.textContent || "";
                const cards = [...box.querySelectorAll(".dup-cluster-card")].map((c) => ({
                    reason: c.querySelector(".dup-reason-badge")?.textContent?.trim(),
                    detail: c.querySelector(".dup-match-detail")?.textContent?.trim(),
                    names: [...c.querySelectorAll(".dup-item-name")].map((el) => el.textContent.trim()),
                }));
                return { text: box.textContent || "", summary, cards };
            });

            const secretList = [
                "HdfcSecretPass11",
                "HdfcSecretPass22",
                "AmzSecretPass33",
                "AmzSecretPass44",
                "NfSecretPass55",
                "SpSecretPass66",
                "LockedSensPass77",
            ];
            const hdfcCluster = dupAudit.cards.find((c) => c.detail === "hdfcbank.co.in");
            const amzCluster = dupAudit.cards.find((c) => c.names.includes("Amazon") && c.names.includes("Amazon Account"));
            ok(
                dupAudit.cards.length === 2 &&
                    dupAudit.summary.includes("Duplicate groups: 2") &&
                    dupAudit.summary.includes("Scanned: 6") &&
                    dupAudit.text.includes("1 locked sensitive note") &&
                    Boolean(hdfcCluster) &&
                    hdfcCluster.names.length === 2 &&
                    !hdfcCluster.names.includes("HDFC Secret Vault") &&
                    Boolean(amzCluster) &&
                    !dupAudit.text.includes("Netflix") &&
                    !dupAudit.text.includes("Spotify") &&
                    secretList.every((s) => !dupAudit.text.includes(s)),
                "#33 Duplicate Login Detector: exact 2 clusters (hdfcbank.co.in + Amazon), skipped 1 locked Sensitive Note, 0 personal-Gmail false positives, 0 passwords exposed"
            );

            // Compare Diff -> opens #dup-diff-modal with colored diff lines
            await page.locator(".dup-cluster-card").first().locator(".btn-dup-compare").first().click();
            await page.waitForSelector("#dup-diff-modal[open]");
            const diffInfo = await page.evaluate(() => ({
                adds: document.querySelectorAll("#dup-diff-modal .diff-line-add").length,
                dels: document.querySelectorAll("#dup-diff-modal .diff-line-del").length,
                title: document.getElementById("dup-diff-title")?.textContent?.trim(),
            }));
            ok(
                diffInfo.title === "Compare Duplicate Notes" && diffInfo.adds > 0 && diffInfo.dels > 0,
                `#33 .btn-dup-compare opened #dup-diff-modal with colored diff (+${diffInfo.adds} / -${diffInfo.dels})`
            );
            await page.click("#btn-dup-diff-close");
            await page.waitForFunction(() => !document.getElementById("dup-diff-modal"));

            // .btn-dup-trash Cancel -> leaves note intact
            const amzRow = page.locator(".dup-item-row").filter({ hasText: "Amazon Account" }).first();
            await amzRow.locator(".btn-dup-trash").click();
            await clickModal(page, "Move to Trash", "Cancel");
            const entriesId = folderByName("Entries").id;
            const stillInEntriesAfterCancel = fileByName("Amazon Account")?.parents?.includes(entriesId);
            const clustersAfterCancel = await page.locator("#set-dup-audit-results .dup-cluster-card").count();
            ok(
                stillInEntriesAfterCancel && clustersAfterCancel === 2,
                "#33 .btn-dup-trash Cancel leaves 'Amazon Account' intact in Drive Entries and cluster unchanged"
            );

            // .btn-dup-trash Confirm -> moves stale duplicate to Trash and updates cluster immediately
            await amzRow.locator(".btn-dup-trash").click();
            await clickModal(page, "Move to Trash", "OK");
            await waitStatus(page);
            await page.waitForFunction(() =>
                document.getElementById("dup-audit-summary")?.textContent?.includes("Duplicate groups: 1")
            );
            const trashFolder = folderByName("Trash");
            const movedToTrash = Boolean(trashFolder && fileByName("Amazon Account")?.parents?.includes(trashFolder.id));
            ok(
                movedToTrash && (await page.locator("#set-dup-audit-results .dup-cluster-card").count()) === 1,
                "#33 .btn-dup-trash Confirm moves 'Amazon Account' to Trash and immediately updates Duplicate groups -> 1"
            );

            // Sync offline vault and verify offline read-only disables .btn-dup-trash cleanly
            await page.click("#btn-trust-sync");
            await waitStatus(page);
            await page.click("#set-cancel");
            await onMain(page);
            await logoutToUnlock(page);

            drive.offline = true;
            drive.gisOffline = true;
            await page.waitForSelector("#mp-input");
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await page.click("#btn-settings");
            await page.waitForSelector("#btn-audit-duplicates");
            await page.click("#btn-audit-duplicates");
            await page.waitForSelector("#set-dup-audit-results:not([hidden])");
            const offlineTrashBtns = await page.evaluate(() => {
                const btns = [...document.querySelectorAll("#set-dup-audit-results .btn-dup-trash")];
                return { count: btns.length, allDisabled: btns.length > 0 && btns.every((b) => b.disabled) };
            });
            ok(
                offlineTrashBtns.allDisabled,
                `#33 offline read-only: duplicate clusters still scan locally and all ${offlineTrashBtns.count} .btn-dup-trash buttons are disabled`
            );

            drive.offline = false;
            drive.gisOffline = false;
            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 6. #34 Custom Encrypted Templates (Desktop + Cap + Binary/Offline)
        // ====================================================================
        console.log("\n=== 6. #34 Custom Encrypted Templates ===");
        {
            drive.clear();
            const ctx = await createRoutedContext({ viewport: { width: 1280, height: 800 } });
            const page = await openPage(ctx);
            await setupAccount(page, { trust: true });

            await createNoteViaUi(
                page,
                "Prod DB Access",
                [
                    "<h3>Production DB</h3>",
                    "<div><strong>Host:</strong> db.prod.internal</div>",
                    "<div><strong>Password:</strong> ||RealSecret77||</div>",
                    "<div><strong>2FA:</strong> otpauth://totp/ProdDB:ops@example.com?secret=JBSWY3DPEHPK3PXP&amp;issuer=ProdDB</div>",
                ].join("")
            );
            await openNote(page, "Prod DB Access");

            // Note Info -> #btn-save-template
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-save-template");
            await page.click("#btn-save-template");
            await page.waitForSelector("#save-template-modal[open]");

            const warnCheck = await page.evaluate(() => {
                const warn = document.getElementById("save-tpl-secret-warning");
                const stripCb = document.getElementById("save-tpl-strip-secrets");
                const text = warn ? warn.textContent : "";
                return {
                    hasWarn: Boolean(warn),
                    stripChecked: Boolean(stripCb && stripCb.checked),
                    leaksSecret: text.includes("RealSecret77") || text.includes("JBSWY3DPEHPK3PXP"),
                };
            });
            ok(
                warnCheck.hasWarn && warnCheck.stripChecked && !warnCheck.leaksSecret,
                "#34 #save-tpl-secret-warning shown with ZERO plaintext secret leaked and #save-tpl-strip-secrets checked by default"
            );

            // Negative: Blank name rejected in #save-tpl-error
            await page.fill("#save-tpl-name", "   ");
            await page.click("#btn-save-tpl-confirm");
            const blankNameErr = await page.evaluate(() => ({
                stillOpen: Boolean(document.getElementById("save-template-modal")?.open),
                errHidden: document.getElementById("save-tpl-error")?.hidden,
                errText: document.getElementById("save-tpl-error")?.textContent?.trim() || "",
            }));
            ok(
                blankNameErr.stillOpen && !blankNameErr.errHidden && /name is required/i.test(blankNameErr.errText),
                `#34 negative (blank name): rejected in #save-tpl-error ("${blankNameErr.errText}")`
            );

            // Save with valid name
            await page.fill("#save-tpl-name", "DB Runbook");
            await page.click("#btn-save-tpl-confirm");
            await page.waitForFunction(() => !document.getElementById("save-template-modal"));
            await waitStatus(page);

            const settingsAfterSave = readDriveSettings();
            const savedTpl = settingsAfterSave?.custom_templates?.[0];
            ok(
                Array.isArray(settingsAfterSave?.custom_templates) &&
                    settingsAfterSave.custom_templates.length === 1 &&
                    savedTpl.name === "DB Runbook" &&
                    savedTpl.html.includes("db.prod.internal") &&
                    !savedTpl.html.includes("RealSecret77") &&
                    !savedTpl.html.includes("JBSWY3DPEHPK3PXP") &&
                    !savedTpl.html.includes("||") &&
                    savedTpl.html.includes('<span class="secret-mask">••••••••••••</span>') &&
                    savedTpl.html.includes("your-2fa-secret"),
                "#34 settings.json.custom_templates stores stripped template (WYSIWYG .secret-mask, zero raw ||, RealSecret77 & TOTP seed replaced)"
            );

            // Edit mode -> Templates -> My Custom Templates + 5 built-ins -> insert -> delete -> key omitted
            await createNoteViaUi(page, "New DB Instance", "");
            await page.click("#btn-ins-template");
            await page.waitForSelector(".template-picker-modal");
            const pickerState = await page.evaluate(() => ({
                builtins: document.querySelectorAll(".template-option-btn:not(.template-option-custom)").length,
                customs: [...document.querySelectorAll(".template-option-custom .template-option-name")].map((e) => e.textContent.trim()),
                sectionTitle: document.querySelector(".template-picker-section-title")?.textContent?.trim() || "",
            }));
            ok(
                pickerState.builtins === 5 &&
                    pickerState.sectionTitle.includes("My") &&
                    pickerState.customs.length === 1 &&
                    pickerState.customs[0] === "DB Runbook",
                `#34 Template picker shows ${pickerState.builtins} built-ins + "${pickerState.sectionTitle}" with "DB Runbook"`
            );

            // Insert custom template into new note
            await page.locator(".template-option-custom").first().click();
            await page.waitForFunction(() => !document.querySelector(".template-picker-modal"));
            const insertedDom = await page.evaluate(() => {
                const ed = document.getElementById("editor");
                return {
                    text: ed.innerText || "",
                    html: ed.innerHTML || "",
                    maskCount: ed.querySelectorAll(".secret-mask").length,
                };
            });
            ok(
                insertedDom.text.includes("db.prod.internal") &&
                    insertedDom.text.includes("your-2fa-secret") &&
                    !insertedDom.text.includes("RealSecret77") &&
                    !insertedDom.text.includes("||") &&
                    !insertedDom.html.includes("||") &&
                    insertedDom.maskCount >= 1,
                "#34 inserting custom template populates structure with WYSIWYG .secret-mask placeholder, zero raw ||, and zero secrets"
            );
            await page.click("#tb-save");
            await waitStatus(page);

            // Delete custom template via .template-custom-del-btn -> custom_templates omitted from settings.json
            await page.click("#btn-ins-template");
            await page.waitForSelector(".template-custom-del-btn");
            await page.click(".template-custom-del-btn");
            await clickModal(page, "Delete Custom Template", "OK");
            await page.waitForFunction(() => document.querySelectorAll(".template-option-custom").length === 0);
            await waitStatus(page);
            const settingsAfterDel = readDriveSettings();
            ok(
                !("custom_templates" in settingsAfterDel),
                "#34 deleting last custom template via .template-custom-del-btn omits custom_templates key from settings.json"
            );
            await page.locator(".template-picker-modal .modal-actions button", { hasText: "Cancel" }).click();
            await page.waitForFunction(() => !document.querySelector(".template-picker-modal"));

            // Negative: 25-template cap rejects 26th cleanly
            const curSettings = readDriveSettings();
            curSettings.custom_templates = Array.from({ length: 25 }, (_, i) => ({
                id: `tpl_cap_${i + 1}`,
                name: `Cap Template ${i + 1}`,
                html: `<div>Cap Body ${i + 1}</div>`,
                createdAt: "2026-12-28T00:00:00.000Z",
            }));
            writeDriveSettings(curSettings);
            // Reload settings into app by visiting Settings then returning to main
            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.click("#set-cancel");
            await onMain(page);
            await waitStatus(page);

            await openNote(page, "Prod DB Access");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-save-template");
            await page.click("#btn-save-template");
            await page.waitForSelector("#save-template-modal[open]");
            await page.fill("#save-tpl-name", "26th Template");
            await page.click("#btn-save-tpl-confirm");
            const capErr = await page.evaluate(() => ({
                stillOpen: Boolean(document.getElementById("save-template-modal")?.open),
                errHidden: document.getElementById("save-tpl-error")?.hidden,
                errText: document.getElementById("save-tpl-error")?.textContent?.trim() || "",
            }));
            ok(
                capErr.stillOpen &&
                    !capErr.errHidden &&
                    /25/.test(capErr.errText) &&
                    readDriveSettings().custom_templates.length === 25,
                `#34 negative (25-template cap): 26th rejected cleanly in #save-tpl-error ("${capErr.errText}")`
            );
            await page.click("#btn-save-tpl-cancel");
            await page.waitForFunction(() => !document.getElementById("save-template-modal"));

            // Negative: binary note disables #btn-save-template
            await page.setInputFiles("#hidden-upload", {
                name: "doc.pdf",
                mimeType: M.MEDIA["doc.pdf"].mime,
                buffer: M.MEDIA["doc.pdf"].bytes,
            });
            await page.waitForFunction(() => document.getElementById("file-select").value === "doc.pdf");
            await waitStatus(page);
            await page.waitForSelector("#btn-media-info");
            await page.click("#btn-media-info");
            await page.waitForSelector("#btn-save-template");
            const binDisabled = await page.evaluate(() => document.getElementById("btn-save-template").disabled);
            await clickModal(page, "Note info", "Close");
            ok(binDisabled, "#34 negative (binary PDF note): #btn-save-template is disabled in Note Info");

            // Negative: offline read-only disables #btn-save-template
            await page.click("#btn-settings");
            await page.waitForSelector("#set-save:not([disabled])");
            await page.click("#btn-trust-sync");
            await waitStatus(page);
            await page.click("#set-cancel");
            await onMain(page);
            await logoutToUnlock(page);

            drive.offline = true;
            drive.gisOffline = true;
            await page.waitForSelector("#mp-input");
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await openNote(page, "Prod DB Access");
            await page.click("#btn-note-info");
            await page.waitForSelector("#btn-save-template");
            const offlineTplDisabled = await page.evaluate(() => document.getElementById("btn-save-template").disabled);
            await clickModal(page, "Note info", "Close");
            ok(offlineTplDisabled, "#34 negative (offline read-only): #btn-save-template is disabled in Note Info");

            drive.offline = false;
            drive.gisOffline = false;
            await collectPageCspEvents(page);
            await ctx.close();
        }

        // ====================================================================
        // 7. Global Integrity Audit (Errors, CSP, External Net, Locked Files, Branding)
        // ====================================================================
        console.log("\n=== 7. Global Integrity Audit ===");
        ok(
            allPageErrors.length === 0,
            "0 uncaught pageerrors across all Wave 7 browser flows" +
                (allPageErrors.length ? ": " + allPageErrors.join(" | ") : "")
        );
        ok(
            allCspViolations.length === 0,
            "0 CSP violations across all Wave 7 browser flows" +
                (allCspViolations.length ? ": " + allCspViolations.join(" | ") : "")
        );
        ok(
            unexpectedExternalRequests.length === 0,
            "0 unexpected external network requests across all Wave 7 browser flows (PDF.js/ID/Duplicate Audit 100% local)" +
                (unexpectedExternalRequests.length ? ": " + unexpectedExternalRequests.join(" | ") : "")
        );

        const coreDiff = spawnSync("git", ["-C", ROOT, "diff", "--name-only", PRE_FEATURE_COMMIT, "--", ...CORE_FORMAT_CODE], {
            encoding: "utf8",
        });
        ok(
            coreDiff.status === 0 && coreDiff.stdout.trim() === "",
            `${CORE_FORMAT_CODE.length} locked CORE_FORMAT_CODE files remain byte-for-byte unchanged from ${PRE_FEATURE_COMMIT}`
        );

        const bareNameRe = new RegExp("\\be" + "Notes(?!(?:Mgr| Manager))\\b");
        const wave7Files = [
            "www/js/lib/pdfViewer.js",
            "www/js/lib/duplicateAudit.js",
            "www/js/lib/smartNote.js",
            "www/js/lib/templates.js",
            "www/js/lib/breachAudit.js",
            "tests/browser/phase4-wave7.test.cjs",
        ];
        const bareHits = wave7Files.filter((rel) => bareNameRe.test(fs.readFileSync(path.join(ROOT, rel), "utf8")));
        ok(
            bareHits.length === 0,
            "0 bare product-name typos across Wave 7 libraries and browser suite" +
                (bareHits.length ? ": " + bareHits.join(", ") : "")
        );

        await browser.close();
        finish();
    } finally {
        cleanup();
    }
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
