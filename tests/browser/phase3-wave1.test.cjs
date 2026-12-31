// Phase 3 Wave 1 browser end-to-end suite:
// - Bonus A: Desktop Split-View Sidebar (visible/expanded at 1280x800, live search, tag filter,
//   collapse/expand + sidebar_collapsed persistence, hidden on mobile 390x844)
// - #2 & #19: Read-Only actionable links (https, mailto, tel, UPI, Address/Maps; javascript: NOT
//   linkified), Quick-Copy Copy Password & Open Site combo, clean stripping on Edit/Save
// - #3: Quick-Copy QR Transfer modal + Guest Wi-Fi QR + auto-close on visibilitychange hidden + >213B guard
// - #5: Live 2FA (otpauth:// & TOTP:) in Read-Only & Quick-Copy on normal + unlocked Sensitive Note,
//   matching computeTotp, clipboard copy, and interval cleanup on Edit
// - #14 & #19: Smart Card grouping (4-digit display, raw digits copied) + Edit-mode Luhn typo warning
//   outside #editor (zero saved DOM leak)
// - #18: [[Cross-Note Links]] jump (normal + Sensitive password prompt + missing), Note Info Backlinks,
//   and Rename Link Update helper
// - #8: Camera Scan (#btn-scan-photo) EXIF-strip & resize/compress + Settings strip_gallery_exif toggle
// - #10: Encrypted Voice Memo Recorder (#btn-record-voice) with mocked MediaRecorder/getUserMedia
//   (tracks stopped on Stop & Cancel/Escape, clean data:audio/webm;base64,... with NO ;codecs=)
// - Zero CSP violations, zero pageerrors, zero horizontal page overflow at 1280x720 and 390x844.
// Usage: node phase3-wave1.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, fs, drive, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain,
} = require("./lib/harness.cjs");
const path = require("path");
const { pathToFileURL } = require("url");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";
const SENS_PW = "SensPass8";
const TEST_TOTP_SECRET = "JBSWY3DPEHPK3PXP";

async function installBrowserSpies(page) {
    const setup = () => {
        if (window.__wave1SpiesInstalled) return;
        window.__wave1SpiesInstalled = true;

        // Clipboard spy
        window.__clipWrites = [];
        window.__clipValue = "";
        const origClip = navigator.clipboard;
        const origWrite = origClip && typeof origClip.writeText === "function" ? origClip.writeText.bind(origClip) : null;
        const clipStub = {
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
            Object.defineProperty(navigator, "clipboard", { configurable: true, get: () => clipStub });
        } catch (_) {
            if (origClip) {
                origClip.writeText = clipStub.writeText;
                origClip.readText = clipStub.readText;
            }
        }

        // window.open spy
        window.__openedUrls = [];
        const origOpen = window.open.bind(window);
        window.open = function (url, target, features) {
            window.__openedUrls.push({ url, target, features, ts: Date.now() });
            return { closed: false, close() {} };
        };
        window.__origWindowOpen = origOpen;

        // setInterval / clearInterval tracker for 1000ms TOTP timers
        window.__active1sIntervals = new Set();
        const origSetInt = window.setInterval.bind(window);
        const origClearInt = window.clearInterval.bind(window);
        window.setInterval = function (fn, ms, ...args) {
            const id = origSetInt(fn, ms, ...args);
            if (ms === 1000) window.__active1sIntervals.add(id);
            return id;
        };
        window.clearInterval = function (id) {
            window.__active1sIntervals.delete(id);
            return origClearInt(id);
        };

        // Clean Voice Memo mock (MediaRecorder + navigator.mediaDevices.getUserMedia)
        window.__voiceMock = {
            started: 0,
            tracksCreated: 0,
            tracksStopped: 0,
            recorderStops: 0,
        };
        const mockGetUserMedia = async () => {
            window.__voiceMock.tracksCreated++;
            const track = {
                kind: "audio",
                readyState: "live",
                stop() {
                    if (this.readyState !== "ended") {
                        this.readyState = "ended";
                        window.__voiceMock.tracksStopped++;
                    }
                },
            };
            return {
                getTracks: () => [track],
                getAudioTracks: () => [track],
            };
        };
        try {
            Object.defineProperty(navigator, "mediaDevices", {
                configurable: true,
                value: { getUserMedia: mockGetUserMedia },
            });
        } catch (_) {
            if (navigator.mediaDevices) navigator.mediaDevices.getUserMedia = mockGetUserMedia;
        }

        class MockMediaRecorder extends EventTarget {
            static isTypeSupported(mime) {
                return mime === "audio/webm;codecs=opus" || mime === "audio/webm";
            }
            constructor(stream, opts = {}) {
                super();
                this.stream = stream;
                this.mimeType = opts.mimeType || "audio/webm;codecs=opus";
                this.state = "inactive";
            }
            start() {
                this.state = "recording";
                window.__voiceMock.started++;
            }
            stop() {
                if (this.state === "inactive") return;
                this.state = "inactive";
                window.__voiceMock.recorderStops++;
                // Synthetic EBML/WebM-prefixed audio bytes with codec param on blob type
                const bytes = new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0xf7, 0x81, 0x01, 0x00, 0x11, 0x22]);
                const blob = new Blob([bytes], { type: this.mimeType });
                setTimeout(() => {
                    const da = new Event("dataavailable");
                    da.data = blob;
                    this.dispatchEvent(da);
                    this.dispatchEvent(new Event("stop"));
                }, 25);
            }
        }
        window.MediaRecorder = MockMediaRecorder;
    };
    await page.addInitScript(setup);
    await page.evaluate(setup);
}

async function generateOversizedPngBuffer(page, width = 2400, height = 1800) {
    const b64 = await page.evaluate(({ w, h }) => {
        const c = document.createElement("canvas");
        c.width = w;
        c.height = h;
        const ctx = c.getContext("2d");
        ctx.fillStyle = "#4c3575";
        ctx.fillRect(0, 0, w, h);
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(80, 80, w - 160, h - 160);
        ctx.fillStyle = "#222222";
        ctx.fillRect(200, 200, 600, 120);
        const url = c.toDataURL("image/png");
        c.width = 0;
        c.height = 0;
        return url.split(",")[1];
    }, { w: width, h: height });
    return Buffer.from(b64, "base64");
}

(async () => {
    globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm")).toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    const T = await import(pathToFileURL(path.join(ROOT, "www/js/lib/totp.js")).href);
    const S = await import(pathToFileURL(path.join(ROOT, "www/js/lib/smartNote.js")).href);
    await C.cryptoReady;

    const fileByName = (name) => [...drive.values()].find((f) => f.name === name);
    const browser = await chromium.launch();
    const pageErrors = [];
    const page = await newPage(browser, {
        viewport: { width: 1280, height: 800 },
        permissions: ["clipboard-read", "clipboard-write"],
    });
    page.on("pageerror", (e) => pageErrors.push(e.message));
    await installBrowserSpies(page);

    const status = (p = page) =>
        p.waitForFunction(() => {
            const s = document.querySelector(".status-overlay");
            return !s || s.style.display === "none";
        });

    async function createNote(name, lines = []) {
        await page.click("#tb-new");
        await modal(page, "Enter a name for the new note").locator("input").fill(name);
        await clickModal(page, "Enter a name for the new note", "OK");
        await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
        await status();
        for (let i = 0; i < lines.length; i++) {
            if (i > 0) await page.keyboard.press("Enter");
            await page.keyboard.type(lines[i]);
        }
        if (lines.length) {
            await page.click("#tb-save");
            await status();
        }
    }

    async function createSensitiveNote(name, pw, lines = []) {
        await page.click("#tb-new-sensitive");
        await modal(page, "new sensitive note").locator("input").fill(name);
        await clickModal(page, "new sensitive note", "OK");
        const pwM = modal(page, "Choose an extra password");
        await pwM.waitFor();
        await pwM.locator("input[type=password]").nth(0).fill(pw);
        await pwM.locator("input[type=password]").nth(1).fill(pw);
        await clickModal(page, "Choose an extra password", "Create");
        await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
        await status();
        for (let i = 0; i < lines.length; i++) {
            if (i > 0) await page.keyboard.press("Enter");
            await page.keyboard.type(lines[i]);
        }
        if (lines.length) {
            await page.click("#tb-save");
            await status();
        }
    }

    async function getTotpWindowCodes(secret) {
        const now = Date.now();
        const cNow = await T.computeTotp(secret, now);
        const cPrev = await T.computeTotp(secret, now - 2000);
        const cNext = await T.computeTotp(secret, now + 2000);
        return new Set([cNow, cPrev, cNext]);
    }

    console.log("0. Setup account");
    await login(page);
    await page.fill("#su-pwd", MASTER_PW);
    await page.fill("#su-pwd2", MASTER_PW);
    await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await status();

    const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;

    // Confirm default settings.json omits both sidebar_collapsed and strip_gallery_exif
    {
        const initSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        ok(
            !("sidebar_collapsed" in initSettings) && !("strip_gallery_exif" in initSettings),
            "default settings.json omits sidebar_collapsed and strip_gallery_exif"
        );
    }

    console.log("1. Desktop Split-View Sidebar (Bonus A: 1280x800 expanded, filter, collapse/persist, mobile hidden)");
    await createNote("Alpha Note", ["Alpha body"]);
    await createNote("Beta Vault", ["Beta body"]);

    // Pin Beta Vault and tag it "Work" to verify sidebar Pinned section + tag pills
    await page.click("#btn-note-info");
    await modal(page, "Note Info & Actions").waitFor();
    await page.click("#btn-info-pin");
    await page.waitForFunction(() => document.getElementById("btn-info-pin")?.textContent.includes("Unpin"));
    await status();
    await page.fill("#info-tag-input", "Work");
    await page.click("#btn-info-add-tag");
    await page.waitForFunction(() => document.querySelectorAll(".info-tags-list .tag-chip").length > 0);
    await status();
    await clickModal(page, "Note Info & Actions", "Close");

    {
        const sb = await page.evaluate(() => {
            const aside = document.getElementById("note-sidebar");
            const expand = document.getElementById("btn-sidebar-expand");
            const rect = aside.getBoundingClientRect();
            const items = Array.from(document.querySelectorAll("#sidebar-list .sidebar-item")).map((b) => b.dataset.noteName);
            const headers = Array.from(document.querySelectorAll("#sidebar-list .sidebar-section-header")).map((h) => h.textContent.trim());
            const tags = Array.from(document.querySelectorAll("#sidebar-tags .sidebar-tag-pill")).map((p) => p.textContent.trim());
            return {
                visible: getComputedStyle(aside).display !== "none" && rect.width >= 220 && rect.width <= 280,
                expandHidden: getComputedStyle(expand).display === "none",
                items,
                headers,
                tags,
            };
        });
        ok(
            sb.visible && sb.expandHidden && sb.items[0] === "Beta Vault" &&
            sb.headers.some((h) => h.includes("Pinned")) && sb.tags.includes("Work"),
            `desktop 1280x800: sidebar visible & expanded with Pinned section & Work tag pill (${JSON.stringify(sb.items)})`
        );
    }

    // Live search filter in sidebar
    await page.fill("#sidebar-search", "alpha");
    {
        const filtered = await page.$$eval("#sidebar-list .sidebar-item", (els) => els.map((e) => e.dataset.noteName));
        ok(filtered.length === 1 && filtered[0] === "Alpha Note", `sidebar live search filters to ["Alpha Note"] (got ${JSON.stringify(filtered)})`);
    }
    await page.locator('#sidebar-list .sidebar-item[data-note-name="Alpha Note"]').click();
    await status();
    ok((await page.inputValue("#file-select")) === "Alpha Note", "clicking sidebar item opens Alpha Note");
    await page.fill("#sidebar-search", "");

    // Collapse sidebar -> persists sidebar_collapsed: true -> survives logout/re-login!
    await page.click("#btn-sidebar-toggle");
    await status();
    {
        const collapsedState = await page.evaluate(() => ({
            hasClass: document.getElementById("workspace-split").classList.contains("is-sidebar-collapsed"),
            asideHidden: getComputedStyle(document.getElementById("note-sidebar")).display === "none",
            expandVisible: getComputedStyle(document.getElementById("btn-sidebar-expand")).display !== "none",
        }));
        const decSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        ok(
            collapsedState.hasClass && collapsedState.asideHidden && collapsedState.expandVisible &&
            decSettings.sidebar_collapsed === true,
            "collapsing sidebar hides #note-sidebar, shows #btn-sidebar-expand, and persists sidebar_collapsed: true"
        );
    }

    await page.click("#btn-logout");
    await page.waitForSelector("#login-btn");
    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    ok(
        await page.evaluate(() =>
            document.getElementById("workspace-split").classList.contains("is-sidebar-collapsed") &&
            getComputedStyle(document.getElementById("btn-sidebar-expand")).display !== "none"
        ),
        "sidebar_collapsed: true persists across logout and re-login"
    );

    // Expand sidebar -> omits sidebar_collapsed from settings.json
    await page.click("#btn-sidebar-expand");
    await status();
    {
        const decSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        ok(
            !("sidebar_collapsed" in decSettings) &&
            (await page.evaluate(() => getComputedStyle(document.getElementById("note-sidebar")).display !== "none")),
            "expanding sidebar restores #note-sidebar and omits sidebar_collapsed from settings.json"
        );
    }

    // Mobile 390x844: sidebar & expand strip completely hidden + zero overflow
    {
        const mobErrors = [];
        const mob = await newPage(browser, {
            viewport: { width: 390, height: 844 },
            isMobile: true,
            hasTouch: true,
        });
        mob.on("pageerror", (e) => mobErrors.push(e.message));
        await login(mob);
        await unlockInput(mob, MASTER_PW);
        await onMain(mob);
        await status(mob);
        const mobCheck = await mob.evaluate(() => ({
            asideDisplay: getComputedStyle(document.getElementById("note-sidebar")).display,
            expandDisplay: getComputedStyle(document.getElementById("btn-sidebar-expand")).display,
            docScrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
        }));
        ok(
            mobCheck.asideDisplay === "none" && mobCheck.expandDisplay === "none" &&
            mobCheck.docScrollWidth <= mobCheck.innerWidth &&
            mob.cspViolations.length === 0 && mobErrors.length === 0,
            `mobile 390x844: sidebar & expand strip hidden with zero overflow (${mobCheck.docScrollWidth} <= ${mobCheck.innerWidth})`
        );
        await mob.context().close();
    }

    console.log("2. Read-Only actionable links, javascript: safety, Login Combo & Edit stripping (#2, #19)");
    await createNote("Smart Links", [
        "Website: https://portal.example.org/login",
        "Username: alice",
        "Password: ||S3cret!Pass||",
        "Email: alice@example.org",
        "Phone: +1-555-234-5678",
        "UPI: alice@okaxis",
        "Address: 1600 Amphitheatre Parkway, Mountain View",
        "Bad: javascript:alert(1)",
    ]);
    await page.click("#tb-refresh");
    await status();

    {
        const linksInfo = await page.evaluate(() => {
            const ed = document.getElementById("editor");
            const links = Array.from(ed.querySelectorAll("a.note-smart-link")).map((a) => ({
                href: a.getAttribute("href"),
                type: a.dataset.smartType,
                target: a.getAttribute("target"),
                rel: a.getAttribute("rel"),
                text: a.textContent,
            }));
            const badJsLinks = ed.querySelectorAll('a[href^="javascript:"]').length;
            return { links, badJsLinks, fullText: ed.textContent };
        });
        const hasHttps = linksInfo.links.some((l) => l.href === "https://portal.example.org/login" && l.target === "_blank" && l.rel === "noopener noreferrer");
        const hasMail = linksInfo.links.some((l) => l.href === "mailto:alice@example.org");
        const hasTel = linksInfo.links.some((l) => l.href === "tel:+15552345678");
        const hasUpi = linksInfo.links.some((l) => l.href.startsWith("upi://pay?pa=alice%40okaxis"));
        const hasMaps = linksInfo.links.some((l) => l.href.startsWith("https://www.google.com/maps/search/?api=1&query=") && l.target === "_blank");
        ok(
            hasHttps && hasMail && hasTel && hasUpi && hasMaps &&
            linksInfo.badJsLinks === 0 && linksInfo.fullText.includes("javascript:alert(1)"),
            "Read-Only decorates https, mailto, tel, UPI, and Address/Maps safely while leaving javascript: as plain text"
        );
    }

    // Quick-Copy Copy Password & Open Site combo + per-row smart action buttons
    await page.click("#btn-copy-lines");
    await page.waitForSelector("#btn-copy-open-site");
    {
        const actionTypes = await page.$$eval("#quick-copy-view .quick-copy-action-btn", (els) => els.map((e) => e.dataset.actionType));
        ok(
            actionTypes.includes("open") && actionTypes.includes("mail") &&
            actionTypes.includes("call") && actionTypes.includes("upi") && actionTypes.includes("maps"),
            `Quick-Copy renders per-row action buttons for open/mail/call/upi/maps (got ${JSON.stringify(actionTypes)})`
        );
    }
    await page.evaluate(() => { window.__openedUrls = []; window.__clipValue = ""; });
    await page.click("#btn-copy-open-site");
    await page.waitForSelector("#clipboard-toast");
    {
        const comboRes = await page.evaluate(() => ({
            opened: window.__openedUrls,
            clip: window.__clipValue,
        }));
        ok(
            comboRes.opened.length === 1 &&
            comboRes.opened[0].url === "https://portal.example.org/login" &&
            comboRes.opened[0].target === "_blank" &&
            comboRes.opened[0].features === "noopener,noreferrer" &&
            comboRes.clip === "S3cret!Pass",
            "Quick-Copy Copy Password & Open Site opens URL synchronously with noopener,noreferrer and copies secret"
        );
    }
    await page.click("#btn-clipboard-clear");
    await page.click("#btn-copy-lines");

    // Switch to Edit mode & Save -> assert runtime widgets stripped cleanly from DOM and saved ciphertext
    await page.click("#btn-edit-toggle");
    {
        const editClean = await page.evaluate(() => ({
            runtimeWidgets: document.querySelectorAll('#editor [data-smart-runtime="1"]').length,
            smartLinks: document.querySelectorAll("#editor .note-smart-link").length,
            textHasUrl: document.getElementById("editor").textContent.includes("https://portal.example.org/login"),
        }));
        ok(
            editClean.runtimeWidgets === 0 && editClean.smartLinks === 0 && editClean.textHasUrl,
            "entering Edit mode strips all runtime smart decorations while keeping exact raw text"
        );
    }
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.type(" edited");
    await page.click("#tb-save");
    await status();
    {
        const savedPlain = C.decryptData(fileByName("Smart Links").content, FP);
        ok(
            !savedPlain.includes("data-smart-runtime") && !savedPlain.includes("note-smart-link") &&
            savedPlain.includes("https://portal.example.org/login"),
            "saved ciphertext contains zero runtime smart widget markup"
        );
    }

    console.log("3. Quick-Copy QR Transfer, Guest Wi-Fi QR, auto-close on hidden & >213B guard (#3)");
    const long230 = "X".repeat(230);
    await createNote("Guest Wifi", [
        "SSID: GuestNet",
        "Password: WifiPass!23",
        "Security: WPA",
        `Oversized: ${long230}`,
    ]);
    await page.click("#tb-refresh");
    await status();
    await page.click("#btn-copy-lines");
    await page.waitForSelector("#btn-wifi-qr");
    await page.click("#btn-wifi-qr");
    await page.waitForSelector("#qr-transfer-modal svg[role='img']");
    {
        const qrOk = await page.evaluate(() => {
            const svg = document.querySelector("#qr-transfer-modal svg[role='img']");
            const pathEl = svg && svg.querySelector("path");
            return Boolean(svg && pathEl && (pathEl.getAttribute("d") || "").length > 40);
        });
        ok(qrOk, "Guest Wi-Fi QR button opens #qr-transfer-modal with inline SVG QR code");
    }

    // Auto-close immediately on visibilitychange hidden!
    await page.evaluate(() => {
        Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
        document.dispatchEvent(new Event("visibilitychange"));
    });
    await page.waitForFunction(() => !document.getElementById("qr-transfer-modal"));
    ok(true, "#qr-transfer-modal auto-closes immediately on visibilitychange hidden");
    await page.evaluate(() => {
        Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
        document.dispatchEvent(new Event("visibilitychange"));
    });

    // Per-row QR button on normal row
    await page.locator("#quick-copy-view .quick-copy-row").filter({ hasText: "SSID" }).locator(".quick-copy-qr-btn").click();
    await page.waitForSelector("#qr-transfer-modal svg[role='img']");
    ok(true, "per-row QR button renders QR transfer SVG for SSID");
    await clickModal(page, "QR Transfer", "Close");

    // >213B guard on Oversized row
    await page.locator("#quick-copy-view .quick-copy-row").filter({ hasText: "Oversized" }).locator(".quick-copy-qr-btn").click();
    await modal(page, "QR code too large").waitFor();
    ok(
        (await modal(page, "QR code too large").textContent()).includes("213"),
        ">213-byte payload shows clean QR size limit alert"
    );
    await clickModal(page, "QR code too large", "OK");
    await page.click("#btn-copy-lines");

    console.log("4. Live 2FA in Read-Only & Quick-Copy on normal & unlocked Sensitive Note (#5)");
    await createNote("Totp Normal", [
        `otpauth://totp/GitHub:alice?secret=${TEST_TOTP_SECRET}&issuer=GitHub`,
        `TOTP: ${TEST_TOTP_SECRET}`,
    ]);
    await page.click("#tb-refresh");
    await status();
    await page.waitForFunction(() => {
        const codes = Array.from(document.querySelectorAll("#editor .note-totp-code")).map((el) => el.textContent.trim());
        return codes.length === 2 && codes.every((c) => /^\d{6}$/.test(c));
    });
    {
        const validSet = await getTotpWindowCodes(TEST_TOTP_SECRET);
        const totpRo = await page.evaluate(() => ({
            codes: Array.from(document.querySelectorAll("#editor .note-totp-code")).map((e) => e.textContent.trim()),
            timers: Array.from(document.querySelectorAll("#editor .note-totp-countdown")).map((e) => e.textContent.trim()),
            intervals: window.__active1sIntervals.size,
        }));
        ok(
            totpRo.codes.length === 2 &&
            totpRo.codes.every((c) => validSet.has(c)) &&
            totpRo.timers.every((t) => /^\d+s$/.test(t)) &&
            totpRo.intervals >= 2,
            `normal note Read-Only renders 2 live 2FA chips matching computeTotp (${totpRo.codes.join(", ")}, ${totpRo.timers.join(", ")})`
        );
    }

    // 1-tap Copy on Read-Only TOTP chip
    await page.locator("#editor .note-totp-copy").first().click();
    await page.waitForSelector("#clipboard-toast");
    {
        const validSet = await getTotpWindowCodes(TEST_TOTP_SECRET);
        const clip = await page.evaluate(() => window.__clipValue);
        ok(validSet.has(clip), `Read-Only TOTP Copy puts live 6-digit code (${clip}) on clipboard`);
    }
    await page.click("#btn-clipboard-clear");

    // Quick-Copy live 2FA row
    await page.click("#btn-copy-lines");
    await page.waitForFunction(() => {
        const codes = Array.from(document.querySelectorAll("#quick-copy-view .quick-copy-totp-code")).map((e) => e.textContent.trim());
        return codes.length === 2 && codes.every((c) => /^\d{6}$/.test(c));
    });
    await page.locator("#quick-copy-view .is-totp-row .quick-copy-btn").first().click();
    await page.waitForSelector("#clipboard-toast");
    {
        const validSet = await getTotpWindowCodes(TEST_TOTP_SECRET);
        const clip = await page.evaluate(() => window.__clipValue);
        ok(validSet.has(clip), `Quick-Copy live 2FA Copy puts live 6-digit code (${clip}) on clipboard`);
    }
    await page.click("#btn-clipboard-clear");
    await page.click("#btn-copy-lines");

    // Entering Edit mode strips chips and cleans up active TOTP intervals!
    await page.click("#btn-edit-toggle");
    {
        const afterEdit = await page.evaluate(() => ({
            chips: document.querySelectorAll("#editor .note-totp-chip").length,
            intervals: window.__active1sIntervals.size,
            rawText: document.getElementById("editor").textContent,
        }));
        ok(
            afterEdit.chips === 0 && afterEdit.intervals === 0 &&
            afterEdit.rawText.includes("otpauth://totp/GitHub:alice") &&
            afterEdit.rawText.includes(TEST_TOTP_SECRET),
            "entering Edit mode strips .note-totp-chip and clears all active TOTP intervals (0 leaked)"
        );
    }

    // Unlocked Sensitive Note with TOTP
    await createSensitiveNote("Totp Secret", SENS_PW, [`TOTP: ${TEST_TOTP_SECRET}`]);
    await page.click("#tb-refresh");
    {
        const m = modal(page, "is a sensitive note");
        await m.waitFor();
        await m.locator("input[type=password]").fill(SENS_PW);
        await clickModal(page, "is a sensitive note", "Unlock");
        await status();
    }
    await page.waitForFunction(() => /^\d{6}$/.test(document.querySelector("#editor .note-totp-code")?.textContent?.trim() || ""));
    {
        const validSet = await getTotpWindowCodes(TEST_TOTP_SECRET);
        const code = (await page.textContent("#editor .note-totp-code")).trim();
        const outerPlain = C.decryptData(fileByName("Totp Secret").content, FP);
        ok(
            validSet.has(code) && outerPlain.startsWith("<<eNotesMgr") && !outerPlain.includes("note-totp-chip"),
            `unlocked Sensitive Note renders live 2FA code (${code}) while Drive stays double-encrypted with zero widget markup`
        );
    }

    console.log("5. Smart Card Formatting (#14) & Edit-Mode Luhn Typo Warning (#19)");
    const VALID_CARD = "4532015112830366";
    const INVALID_CARD = "4532015112830367";
    ok(S.isValidLuhn(VALID_CARD) && !S.isValidLuhn(INVALID_CARD), "sanity check: test card Luhn validity");

    await createNote("Cards Note");
    await page.keyboard.type(`Card: ${INVALID_CARD}`);
    await page.waitForFunction(() => !document.getElementById("luhn-warning-bar").hidden, null, { timeout: 5000 });
    {
        const luhnInfo = await page.evaluate(() => {
            const bar = document.getElementById("luhn-warning-bar");
            const ed = document.getElementById("editor");
            return {
                text: bar.textContent.trim(),
                outsideEditor: !ed.contains(bar),
            };
        });
        ok(
            luhnInfo.outsideEditor && luhnInfo.text.includes("Luhn check failed") && luhnInfo.text.includes("0367"),
            `Luhn warning renders outside #editor for invalid card (${luhnInfo.text})`
        );
    }
    await page.click("#tb-save");
    await status();
    {
        const savedCardPlain = C.decryptData(fileByName("Cards Note").content, FP);
        ok(
            !savedCardPlain.includes("Luhn check failed") && !savedCardPlain.includes("luhn-warning-bar"),
            "Luhn warning never leaks into saved encrypted note HTML"
        );
    }

    // Fix last digit -> warning clears automatically
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.press("Backspace");
    await page.keyboard.type("6");
    await page.waitForFunction(() => document.getElementById("luhn-warning-bar").hidden, null, { timeout: 5000 });
    ok(true, "Luhn warning clears automatically once card number becomes valid");

    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();
    await page.click("#btn-copy-lines");
    {
        const cardRow = page.locator("#quick-copy-view .quick-copy-row").filter({ hasText: "Card" });
        const shown = (await cardRow.locator(".quick-copy-value").textContent()).trim();
        await cardRow.locator(".quick-copy-btn").click();
        await page.waitForSelector("#clipboard-toast");
        const copied = await page.evaluate(() => window.__clipValue);
        ok(
            shown === "4532 0151 1283 0366" && copied === VALID_CARD,
            `Quick-Copy displays grouped card "${shown}" and copies raw digits "${copied}"`
        );
    }
    await page.click("#btn-clipboard-clear");
    await page.click("#btn-copy-lines");

    console.log("6. [[Cross-Note Links]] jump, Backlinks in Note Info & Rename Link Helper (#18)");
    await createNote("Target Note", ["Destination content here"]);
    await createSensitiveNote("Secret Target", SENS_PW, ["Protected wiki destination"]);
    await createNote("Hub Note", ["Jump to [[Target Note]], [[Secret Target]], and [[Missing Note]]"]);
    await page.click("#tb-refresh");
    await status();

    {
        const wikiTargets = await page.$$eval("#editor .note-wiki-link", (bs) => bs.map((b) => b.dataset.wikiTarget));
        ok(
            wikiTargets.length === 3 &&
            wikiTargets.includes("Target Note") &&
            wikiTargets.includes("Secret Target") &&
            wikiTargets.includes("Missing Note"),
            `Read-Only renders 3 .note-wiki-link pills (${JSON.stringify(wikiTargets)})`
        );
    }

    // Missing note stays on Hub Note
    await page.locator('#editor .note-wiki-link[data-wiki-target="Missing Note"]').click();
    await status();
    ok((await page.inputValue("#file-select")) === "Hub Note", "clicking [[Missing Note]] stays on Hub Note cleanly");

    // Normal target jump
    await page.locator('#editor .note-wiki-link[data-wiki-target="Target Note"]').click();
    await status();
    ok(
        (await page.inputValue("#file-select")) === "Target Note" &&
        (await page.textContent("#editor")).includes("Destination content here"),
        "clicking [[Target Note]] jumps directly to Target Note"
    );

    // Note Info Backlinks on Target Note -> shows Hub Note (skips locked Sensitive Notes)
    await page.click("#btn-note-info");
    await modal(page, "Note Info & Actions").waitFor();
    await page.waitForSelector('#info-backlinks-list .backlink-item[data-note-name="Hub Note"]');
    {
        const blNames = await page.$$eval("#info-backlinks-list .backlink-item", (els) => els.map((e) => e.dataset.noteName));
        ok(
            blNames.length === 1 && blNames[0] === "Hub Note",
            `Note Info Backlinks lists ["Hub Note"] (${JSON.stringify(blNames)})`
        );
    }
    // Click backlink to jump back to Hub Note
    await page.click('#info-backlinks-list .backlink-item[data-note-name="Hub Note"]');
    await status();
    ok((await page.inputValue("#file-select")) === "Hub Note", "clicking backlink in Note Info jumps back to Hub Note");

    // Sensitive target jump prompts for password
    await page.locator('#editor .note-wiki-link[data-wiki-target="Secret Target"]').click();
    {
        const m = modal(page, "is a sensitive note");
        await m.waitFor();
        await m.locator("input[type=password]").fill(SENS_PW);
        await clickModal(page, "is a sensitive note", "Unlock");
        await status();
    }
    ok(
        (await page.inputValue("#file-select")) === "Secret Target" &&
        (await page.textContent("#editor")).includes("Protected wiki destination"),
        "clicking [[Secret Target]] prompts for per-note password and unlocks Sensitive Note"
    );

    // Rename Target Note -> offer to update [[Target Note]] in Hub Note!
    await page.selectOption("#file-select", "Target Note");
    await status();
    await page.click("#btn-edit-toggle");
    await page.click("#tb-rename");
    await modal(page, "Enter a new name").locator("input").fill("Renamed Target");
    await clickModal(page, "Enter a new name", "OK");
    await modal(page, "Update note links").waitFor();
    await clickModal(page, "Update note links", "OK");
    await status();
    {
        const updatedHubPlain = C.decryptData(fileByName("Hub Note").content, FP);
        ok(
            updatedHubPlain.includes("[[Renamed Target]]") && !updatedHubPlain.includes("[[Target Note]]"),
            "Rename Link Helper updates [[Target Note]] -> [[Renamed Target]] in linking Hub Note"
        );
    }

    console.log("7. Camera Scan (#btn-scan-photo) & Gallery EXIF-Strip Settings toggle (#8)");
    const bigPng = await generateOversizedPngBuffer(page, 2400, 1800);
    await createNote("Scan Note");
    await page.setInputFiles("#scan-photo-input", {
        name: "camera-doc.png",
        mimeType: "image/png",
        buffer: bigPng,
    });
    await page.waitForSelector("#editor .media-embed img");
    await status();
    {
        const scanImg = await page.evaluate(async () => {
            const img = document.querySelector("#editor .media-embed img");
            if (!img.complete) await new Promise((r) => { img.onload = r; });
            return {
                srcPrefix: img.src.slice(0, 32),
                w: img.naturalWidth,
                h: img.naturalHeight,
                len: img.src.length,
            };
        });
        ok(
            scanImg.srcPrefix.startsWith("data:image/jpeg;base64,") &&
            scanImg.w === 1600 && scanImg.h === 1200,
            `#btn-scan-photo resizes 2400x1800 PNG to ${scanImg.w}x${scanImg.h} EXIF-stripped JPEG (${scanImg.srcPrefix}...)`
        );
    }
    await page.click("#tb-save");
    await status();

    // Settings gallery EXIF-strip toggle
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-strip-gallery-exif")?.disabled);
    ok(
        !(await page.isChecked("#set-strip-gallery-exif")),
        "#set-strip-gallery-exif is unchecked by default"
    );
    await page.check("#set-strip-gallery-exif");
    await page.click("#set-save");
    await onMain(page);
    await status();
    {
        const decSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        ok(decSettings.strip_gallery_exif === true, "enabling #set-strip-gallery-exif persists strip_gallery_exif: true");
    }

    await createNote("Gallery Strip Note");
    await page.setInputFiles("#hidden-ins-image", {
        name: "gallery-big.png",
        mimeType: "image/png",
        buffer: bigPng,
    });
    await page.waitForSelector("#editor .media-embed img");
    await status();
    {
        const galImg = await page.evaluate(async () => {
            const img = document.querySelector("#editor .media-embed img");
            if (!img.complete) await new Promise((r) => { img.onload = r; });
            return {
                srcPrefix: img.src.slice(0, 32),
                w: img.naturalWidth,
                h: img.naturalHeight,
            };
        });
        ok(
            galImg.srcPrefix.startsWith("data:image/jpeg;base64,") &&
            galImg.w === 1600 && galImg.h === 1200,
            `with strip_gallery_exif enabled, regular gallery #ins-image also strips EXIF & resizes to ${galImg.w}x${galImg.h} JPEG`
        );
    }
    await page.click("#tb-save");
    await status();

    // Disable strip_gallery_exif -> omitted again from settings.json
    await page.click("#btn-settings");
    await page.waitForFunction(() => !document.getElementById("set-strip-gallery-exif")?.disabled);
    await page.uncheck("#set-strip-gallery-exif");
    await page.click("#set-save");
    await onMain(page);
    await status();
    {
        const decSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        ok(!("strip_gallery_exif" in decSettings), "disabling #set-strip-gallery-exif omits key from settings.json");
    }

    console.log("8. Voice Memo Recorder (#btn-record-voice, clean MIME without ;codecs=, track stop on Stop & Cancel) (#10)");
    await createNote("Voice Note");
    await page.click("#btn-record-voice");
    await page.waitForSelector("#voice-memo-modal");
    ok((await page.textContent("#voice-memo-timer")).trim() === "0:00", "#voice-memo-modal opens with timer at 0:00");

    // Start then Cancel via Escape -> verify mic track stopped and zero audio embedded
    await page.click("#btn-voice-action");
    await page.waitForFunction(() => document.getElementById("btn-voice-action")?.textContent.includes("Stop"));
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.getElementById("voice-memo-modal"));
    {
        const cancelCheck = await page.evaluate(() => ({
            tracksCreated: window.__voiceMock.tracksCreated,
            tracksStopped: window.__voiceMock.tracksStopped,
            audios: document.querySelectorAll("#editor .media-embed audio").length,
        }));
        ok(
            cancelCheck.tracksCreated === 1 && cancelCheck.tracksStopped === 1 && cancelCheck.audios === 0,
            "Escape mid-recording immediately stops microphone tracks and embeds nothing"
        );
    }

    // Record -> Stop & Embed -> verify clean data:audio/webm;base64,... with NO ;codecs=
    await page.click("#btn-record-voice");
    await page.waitForSelector("#voice-memo-modal");
    await page.click("#btn-voice-action");
    await page.waitForFunction(() => document.getElementById("btn-voice-action")?.textContent.includes("Stop"));
    await page.waitForTimeout(350);
    await page.click("#btn-voice-action");
    await page.waitForSelector("#editor .media-embed audio");
    await status();
    {
        const voiceCheck = await page.evaluate(() => {
            const audio = document.querySelector("#editor .media-embed audio");
            const cap = document.querySelector("#editor .media-embed .voice-memo-caption");
            return {
                src: audio ? audio.getAttribute("src") : "",
                hasControls: Boolean(audio && audio.hasAttribute("controls")),
                caption: cap ? cap.textContent.trim() : "",
                tracksCreated: window.__voiceMock.tracksCreated,
                tracksStopped: window.__voiceMock.tracksStopped,
            };
        });
        ok(
            voiceCheck.src.startsWith("data:audio/webm;base64,") &&
            !voiceCheck.src.includes(";codecs=") &&
            voiceCheck.hasControls &&
            voiceCheck.caption.includes("Voice memo") &&
            voiceCheck.tracksCreated === voiceCheck.tracksStopped,
            `Voice Memo stops tracks and embeds clean data:audio/webm;base64,... (NO ;codecs=) with caption "${voiceCheck.caption}"`
        );
    }
    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();
    {
        const savedVoicePlain = C.decryptData(fileByName("Voice Note").content, FP);
        const reopenedAudioSrc = await page.evaluate(() => document.querySelector("#editor .media-embed audio")?.getAttribute("src") || "");
        ok(
            savedVoicePlain.includes("data:audio/webm;base64,") &&
            !savedVoicePlain.includes(";codecs=") &&
            reopenedAudioSrc.startsWith("data:audio/webm;base64,"),
            "recorded Voice Memo saves encrypted and reopens cleanly in Read-Only mode"
        );
    }

    console.log("9. Layout overflow (1280x720), CSP & zero runtime errors");
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.waitForTimeout(100);
    {
        const layout720 = await page.evaluate(() => ({
            docScrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
            edHeight: document.getElementById("editor").getBoundingClientRect().height,
        }));
        ok(
            layout720.docScrollWidth <= layout720.innerWidth && layout720.edHeight >= 320,
            `1280x720 with split sidebar: zero horizontal overflow (${layout720.docScrollWidth} <= ${layout720.innerWidth}) and #editor height ${Math.round(layout720.edHeight)}px >= 320px`
        );
    }
    ok(page.cspViolations.length === 0, "zero CSP violations" + (page.cspViolations.length ? ": " + page.cspViolations[0] : ""));
    ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors.join(" | ") : ""));

    await browser.close();
    finish();
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
