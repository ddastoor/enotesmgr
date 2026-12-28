// Shared harness for the browser test suites: an in-memory fake Google Drive
// (served to the page by intercepting www.googleapis.com), a stub for Google
// sign-in (GIS), and page helpers. No real Google account is ever touched.
// Each suite is run as: node <suite>.test.cjs <baseUrl>  (see ../../run-all.mjs)
const { chromium } = require("playwright");
const crypto = require("crypto");
const fs = require("fs");

const BASE = process.argv[2];
const FOLDER = "application/vnd.google-apps.folder";

// ---------------- fake Google Drive ----------------
const drive = new Map(); // id -> {id,name,mimeType,parents,appProperties,content,modifiedTime,size,md5Checksum,revisions}
drive.offline = false;
drive.gisOffline = false;
drive.userEmail = "tester@gmail.com";
drive.displayName = "Test User";
drive.failSettingsDownload = false;
drive.force401Next = false;
drive.expiredTokens = new Set();

let idc = 0;
let lastModMs = 0;
const newId = () => "f" + (++idc).toString(36) + Math.random().toString(36).slice(2, 8);
const nextModifiedTime = () => {
    const now = Date.now();
    lastModMs = now > lastModMs ? now : lastModMs + 1;
    return new Date(lastModMs).toISOString();
};
const contentSize = (c) => String(Buffer.byteLength(c || "", "utf8"));
const contentMd5 = (c) => crypto.createHash("md5").update(c || "", "utf8").digest("hex");
function stampMeta(f) {
    f.modifiedTime = nextModifiedTime();
    f.size = contentSize(f.content);
    f.md5Checksum = contentMd5(f.content);
    return f;
}
function pushRevision(f) {
    if (!Array.isArray(f.revisions)) f.revisions = [];
    f.revisions.push({
        id: "rev-" + (f.revisions.length + 1),
        modifiedTime: f.modifiedTime,
        size: f.size,
        content: f.content,
    });
    return f;
}
const children = (pid) => [...drive.values()].filter((f) => f.parents.includes(pid));
const pub = (f, fields = "") => {
    const out = { id: f.id, name: f.name, mimeType: f.mimeType, appProperties: f.appProperties };
    if (fields.includes("modifiedTime")) out.modifiedTime = f.modifiedTime || nextModifiedTime();
    if (fields.includes("size")) out.size = f.size !== undefined ? String(f.size) : contentSize(f.content);
    if (fields.includes("md5Checksum")) out.md5Checksum = contentMd5(f.content);
    if (fields.includes("parents")) out.parents = [...(f.parents || [])];
    return out;
};
function delTree(id) { children(id).forEach((c) => delTree(c.id)); drive.delete(id); }
function folderByName(name) { return [...drive.values()].find((f) => f.name === name && f.mimeType === FOLDER); }
function parseMultipart(body, ctype) {
    const boundary = /boundary=(.+)$/.exec(ctype)[1];
    const parts = body.split("--" + boundary).slice(1, -1).map((p) => {
        const i = p.indexOf("\r\n\r\n");
        return p.slice(i + 4).replace(/\r\n$/, "");
    });
    return { meta: JSON.parse(parts[0]), content: parts[1] };
}
let driveCalls = 0;
const driveLog = []; // every Drive request (method + decoded URL)
async function driveRoute(route) {
    if (drive.offline) return route.abort("internetdisconnected");
    driveCalls++;
    const req = route.request();
    driveLog.push(req.method() + ' ' + decodeURIComponent(req.url()));
    const url = new URL(req.url());
    const m = req.method();
    const auth = req.headers()["authorization"] || "";
    const json = (obj, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(obj) });
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!token.startsWith("fake-token")) return json({ error: "unauthorized" }, 401);
    if (drive.force401Next) {
        drive.force401Next = false;
        return json({ error: "token expired" }, 401);
    }
    if (drive.expiredTokens && drive.expiredTokens.has(token)) {
        return json({ error: "token expired" }, 401);
    }
    // Failure injection, switched on by the suites via global flags.
    if (global.failUploads && m === "POST" && url.pathname === "/upload/drive/v3/files") return json({ error: "injected failure" }, 500);
    if (global.failConfigWrite && m === "PATCH" && url.pathname.startsWith("/upload/drive/v3/files/")) return json({ error: "injected failure" }, 500);
    if (global.failRecoveryUploads && m === "POST" && url.pathname === "/upload/drive/v3/files") {
        const { meta } = parseMultipart(req.postData(), req.headers()["content-type"]);
        const rec = folderByName("Recovery");
        if (rec && (meta.parents || []).includes(rec.id)) return json({ error: "injected failure" }, 500);
    }
    if (global.failDeletes && m === "DELETE") return json({ error: "injected failure" }, 500);
    const p = url.pathname;
    let mm;
    if (p === "/drive/v3/about") return json({ user: { emailAddress: drive.userEmail, displayName: drive.displayName } });
    if (p === "/drive/v3/files" && m === "GET") {
        const q = url.searchParams.get("q");
        const fields = url.searchParams.get("fields") || "";
        const parent = /'([^']+)' in parents/.exec(q)[1];
        const nm = /name='((?:\\.|[^'\\])*)'/.exec(q);
        const name = nm ? nm[1].replace(/\\(.)/g, "$1") : null;
        const folderOnly = q.includes("mimeType='" + FOLDER + "'");
        // Simulated Drive glitch: global.hideLookups = { "<name>": n } makes the next
        // n name lookups for <name> come back empty although the item exists.
        if (name !== null && global.hideLookups && global.hideLookups[name] > 0) {
            global.hideLookups[name]--;
            return json({ files: [] });
        }
        const files = children(parent).filter((f) => (name === null || f.name === name) && (!folderOnly || f.mimeType === FOLDER));
        // Simulated slow Drive: global.slowLookups = { "<name>": [ms, ...] } makes the next name
        // lookups for <name> take that long (answered as of the time of the request).
        const wait = name !== null && global.slowLookups && global.slowLookups[name] && global.slowLookups[name].length ? global.slowLookups[name].shift() : 0;
        const answer = files.map((f) => pub(f, fields));
        if (wait > 0) await new Promise((r) => setTimeout(r, wait));
        return json({ files: answer });
    }
    if (p === "/drive/v3/files" && m === "POST") {
        const meta = JSON.parse(req.postData());
        const f = pushRevision(stampMeta({ id: newId(), name: meta.name, mimeType: meta.mimeType, parents: meta.parents || [], appProperties: meta.appProperties, content: "", revisions: [] }));
        drive.set(f.id, f);
        return json({ id: f.id, name: f.name });
    }
    if ((mm = /^\/drive\/v3\/files\/([^/]+)\/revisions$/.exec(p)) && m === "GET") {
        const f = drive.get(decodeURIComponent(mm[1]));
        if (!f) return json({ error: "not found" }, 404);
        return json({ revisions: (f.revisions || []).map((r) => ({ id: r.id, modifiedTime: r.modifiedTime, size: r.size })) });
    }
    if ((mm = /^\/drive\/v3\/files\/([^/]+)\/revisions\/([^/]+)$/.exec(p)) && m === "GET") {
        const f = drive.get(decodeURIComponent(mm[1]));
        if (!f) return json({ error: "not found" }, 404);
        const revId = decodeURIComponent(mm[2]);
        const rev = (f.revisions || []).find((r) => r.id === revId);
        if (!rev) return json({ error: "not found" }, 404);
        if (url.searchParams.get("alt") === "media") {
            return route.fulfill({ status: 200, contentType: "text/plain", body: rev.content });
        }
        return json({ id: rev.id, modifiedTime: rev.modifiedTime, size: rev.size });
    }
    if ((mm = /^\/drive\/v3\/files\/([^/]+)$/.exec(p))) {
        const f = drive.get(decodeURIComponent(mm[1]));
        if (!f) return json({ error: "not found" }, 404);
        if (m === "GET" && url.searchParams.get("alt") === "media") {
            if (typeof f.mimeType === "string" && f.mimeType.startsWith("application/vnd.google-apps.")) {
                return json({ error: { code: 403, message: "Only files with binary content can be downloaded." } }, 403);
            }
            if (drive.failSettingsDownload && f.name === "settings.json") return json({ error: "injected failure" }, 500);
            // Simulated slow / failing Drive: global.slowDownloads = { "<name>": [ms | "fail" | "fail:<status>", ...] }
            // makes the next downloads of <name> take that long (the content is the one at the time
            // of the request, as over a slow connection), or fail with a server error.
            const plan = global.slowDownloads && global.slowDownloads[f.name];
            const step = plan && plan.length ? plan.shift() : 0;
            if (step === "fail") return json({ error: "injected failure" }, 500);
            if (typeof step === "string" && /^fail:\d{3}$/.test(step)) {
                return json({ error: "injected failure" }, Number(step.slice(5)));
            }
            const body = f.content;
            if (step > 0) await new Promise((r) => setTimeout(r, step));
            return route.fulfill({ status: 200, contentType: "text/plain", body });
        }
        if (m === "PATCH") {
            const rawBody = req.postData();
            const patch = rawBody ? JSON.parse(rawBody) : {};
            if (patch && typeof patch === "object") {
                if (patch.name !== undefined) f.name = patch.name;
                if (patch.appProperties && typeof patch.appProperties === "object") {
                    const nextProps = { ...(f.appProperties || {}) };
                    for (const [k, v] of Object.entries(patch.appProperties)) {
                        if (v === null) delete nextProps[k];
                        else nextProps[k] = v;
                    }
                    f.appProperties = nextProps;
                }
            }
            const removeParents = (url.searchParams.get("removeParents") || "")
                .split(",").map((s) => s.trim()).filter(Boolean);
            const addParents = (url.searchParams.get("addParents") || "")
                .split(",").map((s) => s.trim()).filter(Boolean);
            if (removeParents.length || addParents.length) {
                const nextParents = (Array.isArray(f.parents) ? f.parents : []).filter((pid) => !removeParents.includes(pid));
                for (const pid of addParents) {
                    if (!nextParents.includes(pid)) nextParents.push(pid);
                }
                f.parents = nextParents;
            }
            stampMeta(f);
            const fields = url.searchParams.get("fields") || "";
            const resp = { id: f.id, name: f.name };
            if (fields.includes("parents")) resp.parents = [...(f.parents || [])];
            if (fields.includes("modifiedTime")) resp.modifiedTime = f.modifiedTime;
            if (fields.includes("appProperties")) resp.appProperties = f.appProperties;
            return json(resp);
        }
        if (m === "DELETE") { delTree(f.id); return route.fulfill({ status: 204, body: "" }); }
    }
    if (p === "/upload/drive/v3/files" && m === "POST") {
        const { meta, content } = parseMultipart(req.postData(), req.headers()["content-type"]);
        const f = pushRevision(stampMeta({ id: newId(), name: meta.name, mimeType: meta.mimeType, parents: meta.parents, appProperties: meta.appProperties, content, revisions: [] }));
        drive.set(f.id, f);
        return json({ id: f.id, name: f.name });
    }
    if ((mm = /^\/upload\/drive\/v3\/files\/([^/]+)$/.exec(p)) && m === "PATCH") {
        const f = drive.get(mm[1]);
        if (!f) return json({ error: "not found" }, 404);
        if (url.searchParams.get("uploadType") === "media") f.content = req.postData();
        else {
            const { meta, content } = parseMultipart(req.postData(), req.headers()["content-type"]);
            f.content = content;
            f.appProperties = { ...(f.appProperties || {}), ...(meta.appProperties || {}) };
        }
        stampMeta(f);
        pushRevision(f);
        return json({ id: f.id, name: f.name });
    }
    console.log("UNHANDLED drive call", m, req.url());
    return json({ error: "unhandled" }, 500);
}

const GIS_STUB = `window.google = { accounts: { oauth2: { initTokenClient(cfg) {
  const c = {
    callback: cfg.callback,
    error_callback: cfg.error_callback,
    requestAccessToken(opts) {
      window.__gisCalls = window.__gisCalls || [];
      window.__gisCalls.push({ prompt: opts?.prompt, hint: opts?.hint });
      if (window.__gisFailNext) {
        const err = window.__gisFailNext;
        window.__gisFailNext = null;
        setTimeout(() => c.error_callback && c.error_callback({ type: err }), 10);
        return;
      }
      if (window.__gisFailPromptNone && opts && opts.prompt === "") {
        setTimeout(() => c.error_callback && c.error_callback({ type: "interaction_required" }), 10);
        return;
      }
      window.__gisTokenCounter = (window.__gisTokenCounter || 0) + 1;
      const tok = window.__gisNextToken || ("fake-token-" + window.__gisTokenCounter);
      window.__gisNextToken = null;
      setTimeout(() => c.callback({ access_token: tok }), 10);
    },
  };
  return c; } } } };`;

function gisRoute(route) {
    if (drive.gisOffline) return route.abort("internetdisconnected");
    return route.fulfill({ contentType: "application/javascript", body: GIS_STUB });
}

// ---------------- helpers ----------------
let failures = 0;
const ok = (c, msg) => { console.log((c ? "  PASS " : "  FAIL ") + msg); if (!c) failures++; };

async function newPage(browser, opts = {}) {
    const ctx = await browser.newContext({ acceptDownloads: true, ...opts });
    await ctx.route("https://accounts.google.com/gsi/client", gisRoute);
    await ctx.route("https://fonts.googleapis.com/**", (r) => r.fulfill({ contentType: "text/css", body: "" }));
    await ctx.route("https://www.googleapis.com/**", driveRoute);
    const page = await ctx.newPage();
    page.cspViolations = [];
    page.on("console", (msg) => { if (/Content Security Policy/i.test(msg.text())) page.cspViolations.push(msg.text()); });
    page.on("pageerror", (e) => console.log("  [pageerror]", e.message));
    await page.goto(BASE);
    return page;
}
const modal = (page, text) => page.locator(".modal-card").filter({ hasText: text });
async function clickModal(page, text, label) {
    const m = modal(page, text);
    await m.waitFor();
    await m.locator(".modal-actions button", { hasText: label }).click();
}
async function login(page) {
    await page.click("#login-btn");
    await page.waitForSelector("#mp-input, #su-pwd");
}
async function unlockInput(page, value) {
    await page.fill("#mp-input", value);
    await page.press("#mp-input", "Enter");
}
async function onMain(page) {
    await page.waitForSelector("#file-select", { timeout: 20000 });
    await page.waitForTimeout(400); // let the low-codes reminder (if any) appear
    const r = page.locator(".modal-card").filter({ hasText: "recovery codes left" });
    if (await r.count()) { page.sawReminder = true; await r.locator(".modal-actions button", { hasText: "Later" }).click(); }
    else page.sawReminder = false;
}
// Open the search popup (toolbar button) and wait until its search box has the focus. The popup
// focuses it a moment after opening; keys pressed before that (faster than any person types, but
// possible for a test on a busy machine) would go elsewhere - e.g. a second Enter meant to open the
// highlighted note would land back in the box and open nothing.
async function openSearch(page) {
    await page.click("#tb-search");
    await page.waitForFunction(() => document.activeElement && document.activeElement.classList.contains("search-input"));
}
async function logout(page) { await page.click("#btn-logout"); await page.waitForSelector("#login-btn"); }
const recoveryFiles = () => children(folderByName("Recovery").id).filter((f) => !f.name.startsWith("one-or-no"));
async function readDownload(dl) { return fs.readFileSync(await dl.path(), "utf8").trim().split("\n"); }

function finish() {
    console.log(failures ? `\n${failures} FAILURE(S)` : "\nALL PASSED");
    process.exitCode = failures ? 1 : 0;
}

module.exports = {
    chromium, fs, BASE, FOLDER, drive, children, folderByName, parseMultipart, driveLog, driveRoute, gisRoute, GIS_STUB,
    ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, logout, recoveryFiles, readDownload, openSearch,
};
