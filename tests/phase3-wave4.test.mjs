// Phase 3 Wave 4 pure Node unit & MV3 compliance test suite:
// - chrome-extension/manifest.json schema, MV3 permissions, Side Panel trigger & file existence
// - Real PNG header & IHDR dimension verification (16x16, 48x48, 128x128)
// - Static MV3 CSP, gesture-ordering, zero-telemetry, stateless SW & branding compliance audit
// - Pure unit tests for chrome-extension/lib/domain.js
// - Mocked Chrome MV3 behavioral tests for chrome-extension/background/service-worker.js
// - `node --check` syntax validation on all chrome-extension/**/*.js files
//
// Usage: node tests/phase3-wave4.test.mjs

import fs from "fs";
import path from "path";
import { execFileSync } from "child_process";
import { fileURLToPath, pathToFileURL } from "url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const extDir = path.join(root, "chrome-extension");
const imp = (p) => import(pathToFileURL(path.join(root, p)).href);

let passed = 0;
let failures = 0;
const ok = (cond, msg) => {
  if (cond) {
    passed++;
    console.log("  PASS " + msg);
  } else {
    failures++;
    console.log("  FAIL " + msg);
  }
};

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function readPngDimensions(filePath) {
  const buf = fs.readFileSync(filePath);
  const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const validSig = buf.length >= 24 && buf.subarray(0, 8).equals(PNG_SIG);
  const ihdrTag = buf.length >= 24 ? buf.subarray(12, 16).toString("ascii") : "";
  const width = buf.length >= 24 ? buf.readUInt32BE(16) : 0;
  const height = buf.length >= 24 ? buf.readUInt32BE(20) : 0;
  return { validSig, ihdrTag, width, height, bytes: buf.length };
}

console.log("\n=== 1. Manifest V3 Schema & Asset Integrity ===");
{
  const manifestPath = path.join(extDir, "manifest.json");
  ok(fs.existsSync(manifestPath), "chrome-extension/manifest.json exists");

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  ok(manifest.manifest_version === 3, "manifest_version is strictly 3");
  ok(manifest.name === "eNotesMgr Companion", "manifest name is 'eNotesMgr Companion'");
  ok(
    typeof manifest.version === "string" && /^\d+\.\d+\.\d+$/.test(manifest.version),
    "manifest version is valid semver"
  );
  ok(
    typeof manifest.description === "string" &&
      manifest.description.length >= 20 &&
      manifest.description.length <= 132,
    "manifest description is concise and CWS-compatible (<= 132 chars)"
  );

  // Zero V2 keys
  ok(
    !("browser_action" in manifest) &&
      !("page_action" in manifest) &&
      !("scripts" in (manifest.background || {})) &&
      !("persistent" in (manifest.background || {})),
    "manifest contains zero Manifest V2 legacy keys"
  );

  // Permissions least-privilege check
  const perms = Array.isArray(manifest.permissions) ? manifest.permissions : [];
  for (const required of ["tabs", "scripting", "sidePanel", "storage", "contextMenus"]) {
    ok(perms.includes(required), `permissions includes '${required}'`);
  }
  for (const forbidden of ["identity", "<all_urls>", "cookies", "history", "webRequest", "bookmarks"]) {
    ok(!perms.includes(forbidden), `permissions excludes '${forbidden}'`);
  }

  const hostPerms = Array.isArray(manifest.host_permissions)
    ? manifest.host_permissions
    : [];
  ok(
    hostPerms.includes("https://*/*") &&
      hostPerms.includes("http://127.0.0.1/*") &&
      hostPerms.includes("http://localhost/*"),
    "host_permissions declares https://*/*, http://127.0.0.1/*, and http://localhost/*"
  );
  ok(
    !hostPerms.includes("<all_urls>") && !hostPerms.includes("http://*/*"),
    "host_permissions excludes '<all_urls>' and broad plaintext http://*/*"
  );

  const optHosts = Array.isArray(manifest.optional_host_permissions)
    ? manifest.optional_host_permissions
    : [];
  ok(
    !optHosts.includes("<all_urls>"),
    "optional_host_permissions excludes '<all_urls>'"
  );

  const contentScripts = Array.isArray(manifest.content_scripts)
    ? manifest.content_scripts
    : [];
  const vaultBridgeCs = contentScripts.find((cs) => cs.js?.includes("content/vault-bridge.js"));
  const inlineSuggestCs = contentScripts.find((cs) => cs.js?.includes("content/inline-suggest.js"));
  ok(
    Boolean(vaultBridgeCs) &&
      vaultBridgeCs.all_frames === false &&
      vaultBridgeCs.run_at === "document_idle",
    "content_scripts registers top-frame-only content/vault-bridge.js at document_idle"
  );
  ok(
    Boolean(inlineSuggestCs) &&
      inlineSuggestCs.all_frames === false &&
      inlineSuggestCs.run_at === "document_idle" &&
      !inlineSuggestCs.matches?.includes("<all_urls>"),
    "content_scripts registers top-frame-only content/inline-suggest.js at document_idle without <all_urls>"
  );

  // Surface declarations
  ok(
    manifest.action?.default_popup === "popup/popup.html",
    "action.default_popup points to popup/popup.html"
  );
  ok(
    manifest.side_panel?.default_path === "sidepanel/sidepanel.html",
    "side_panel.default_path points to sidepanel/sidepanel.html"
  );
  ok(
    manifest.background?.service_worker === "background/service-worker.js" &&
      manifest.background?.type === "module",
    "background.service_worker is module background/service-worker.js"
  );
  ok(
    Boolean(manifest.commands?.["open-side-panel"]?.suggested_key?.default) &&
      Boolean(manifest.commands?.["open-side-panel"]?.description),
    "commands.open-side-panel keyboard shortcut is declared"
  );
  ok(
    manifest.commands?.["trigger-autofill"]?.suggested_key?.default === "Ctrl+Shift+L" &&
      Boolean(manifest.commands?.["trigger-autofill"]?.description),
    "commands.trigger-autofill Ctrl+Shift+L shortcut is declared"
  );

  // Verify every file referenced in manifest exists on disk
  const manifestRefs = [
    ...Object.values(manifest.icons || {}),
    ...Object.values(manifest.action?.default_icon || {}),
    manifest.action?.default_popup,
    manifest.side_panel?.default_path,
    manifest.background?.service_worker,
    ...contentScripts.flatMap((cs) => cs.js || []),
  ].filter(Boolean);

  for (const rel of new Set(manifestRefs)) {
    const abs = path.join(extDir, rel);
    ok(fs.existsSync(abs), `manifest referenced file exists: ${rel}`);
  }

  // Verify required extension files exist
  for (const rel of [
    "lib/domain.js",
    "lib/phishing-guard.js",
    "lib/companion-ui.js",
    "content/autofill.js",
    "content/vault-bridge.js",
    "content/inline-suggest.js",
    "popup/popup.html",
    "popup/popup.js",
    "popup/popup.css",
    "sidepanel/sidepanel.html",
    "sidepanel/sidepanel.js",
    "sidepanel/sidepanel.css",
    "README.md",
  ]) {
    ok(fs.existsSync(path.join(extDir, rel)), `required extension file exists: ${rel}`);
  }
}

console.log("\n=== 2. Real PNG Icon Binary & IHDR Dimension Verification ===");
{
  const manifest = JSON.parse(
    fs.readFileSync(path.join(extDir, "manifest.json"), "utf8")
  );
  const expectedSizes = [16, 48, 128];
  const uniquePaths = new Set();

  for (const size of expectedSizes) {
    const rel = manifest.icons?.[String(size)];
    const actionRel = manifest.action?.default_icon?.[String(size)];
    ok(
      rel === `icons/icon-${size}.png` && actionRel === rel,
      `manifest declares distinct icon-${size}.png for icons & action.default_icon`
    );
    uniquePaths.add(rel);

    const abs = path.join(extDir, rel);
    const info = readPngDimensions(abs);
    ok(info.validSig && info.ihdrTag === "IHDR", `${rel} has valid PNG signature and IHDR chunk`);
    ok(
      info.width === size && info.height === size,
      `${rel} exact pixel dimensions are ${size}x${size} (got ${info.width}x${info.height})`
    );
    ok(info.bytes > 100, `${rel} is a non-trivial PNG (${info.bytes} bytes)`);
  }
  ok(uniquePaths.size === 3, "all three icon sizes map to separate PNG files");
}

console.log("\n=== 3. Static MV3 Compliance, CSP, Gesture & Branding Audit ===");
{
  const allFiles = walkFiles(extDir);
  const textExts = new Set([".json", ".html", ".css", ".js", ".md"]);
  const textFiles = allFiles.filter((f) => textExts.has(path.extname(f).toLowerCase()));
  const htmlFiles = allFiles.filter((f) => f.endsWith(".html"));
  const jsFiles = allFiles.filter((f) => f.endsWith(".js"));

  ok(htmlFiles.length === 2, `found expected HTML extension pages (${htmlFiles.length})`);
  ok(jsFiles.length >= 6, `found expected JS modules/scripts (${jsFiles.length})`);

  // Branding: zero bare "eNotes" anywhere in chrome-extension/
  const bareEnotesHits = [];
  for (const file of textFiles) {
    const content = fs.readFileSync(file, "utf8");
    if (/\beNotes\b(?!\s+Manager)/.test(content)) {
      bareEnotesHits.push(path.relative(extDir, file));
    }
  }
  ok(
    bareEnotesHits.length === 0,
    `zero bare "eNotes" across all chrome-extension files${
      bareEnotesHits.length ? " (found in: " + bareEnotesHits.join(", ") + ")" : ""
    }`
  );

  // HTML CSP & external asset verification
  for (const file of htmlFiles) {
    const rel = path.relative(extDir, file);
    const html = fs.readFileSync(file, "utf8");

    // Every <script> tag must have src="..." and empty body (zero inline scripts)
    const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    ok(scriptTags.length >= 1, `${rel} loads external script(s)`);
    const hasInlineScript = scriptTags.some(
      ([, attrs, body]) => !/\bsrc\s*=\s*["'][^"']+["']/i.test(attrs) || body.trim().length > 0
    );
    ok(!hasInlineScript, `${rel} has zero inline <script> blocks`);

    // Zero inline event handlers (onclick=, onsubmit=, etc.)
    ok(!/\son[a-z]+\s*=/i.test(html), `${rel} has zero inline on* event handlers`);
    ok(!/javascript:/i.test(html), `${rel} has zero javascript: URIs`);

    // Every referenced local href/src asset exists on disk
    const assetRefs = [...html.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)].map(
      (m) => m[1]
    );
    for (const assetRef of assetRefs) {
      if (/^(https?:|mailto:|#)/i.test(assetRef)) continue;
      const resolved = path.resolve(path.dirname(file), assetRef);
      ok(fs.existsSync(resolved), `${rel} local asset exists: ${assetRef}`);
    }
  }

  // Popup explicitly includes Side Panel trigger button
  const popupHtml = fs.readFileSync(path.join(extDir, "popup/popup.html"), "utf8");
  ok(
    popupHtml.includes('id="open-sidepanel-btn"'),
    "popup.html provides explicit Open Side Panel trigger button"
  );

  // JS static compliance audit
  const forbiddenPatterns = [
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function(", re: /\bnew\s+Function\s*\(/ },
    { name: "chrome.windows.query", re: /\bchrome\.windows\.query\b/ },
    { name: "openPanelOnActionIconClick", re: /\bopenPanelOnActionIconClick\b/ },
    { name: "openPanelOnActionClick", re: /\bopenPanelOnActionClick\b/ },
    { name: "chrome.identity", re: /\bchrome\.identity\b/ },
    { name: "chrome.browserAction", re: /\bchrome\.browserAction\b/ },
    { name: "chrome.tabs.executeScript", re: /\bchrome\.tabs\.executeScript\b/ },
    { name: ".then( chains", re: /\.then\s*\(/ },
    { name: "fetch( network calls", re: /\bfetch\s*\(/ },
    { name: "XMLHttpRequest", re: /\bXMLHttpRequest\b/ },
  ];

  for (const { name, re } of forbiddenPatterns) {
    const hits = [];
    for (const file of jsFiles) {
      const src = fs.readFileSync(file, "utf8");
      if (re.test(src)) {
        hits.push(path.relative(extDir, file));
      }
    }
    ok(
      hits.length === 0,
      `zero ${name} across all chrome-extension JS files${
        hits.length ? " (found in: " + hits.join(", ") + ")" : ""
      }`
    );
  }

  // Service worker stateless & lifecycle checks
  const swSrc = fs.readFileSync(path.join(extDir, "background/service-worker.js"), "utf8");
  const topLevelMutable = /^(?:let|var)\s+/m.test(swSrc);
  ok(!topLevelMutable, "service-worker.js has zero top-level mutable let/var state");
  ok(
    !/\bset(?:Timeout|Interval)\s*\(/.test(swSrc),
    "service-worker.js avoids setTimeout/setInterval timers"
  );
  ok(
    swSrc.includes("chrome.commands.onCommand.addListener") &&
      swSrc.includes("chrome.sidePanel.open") &&
      swSrc.includes("chrome.runtime.onMessage.addListener") &&
      swSrc.includes("return true;"),
    "service-worker.js registers commands + async onMessage with return true"
  );

  // Gesture ordering verification in lib/companion-ui.js:
  // 1) chrome.permissions.request before any await in autofillForm submit handler
  // 2) chrome.sidePanel.open before any await in openSidePanelBtn click handler
  const uiSrc = fs.readFileSync(path.join(extDir, "lib/companion-ui.js"), "utf8");
  const uiCodeOnly = uiSrc
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/[^\n]*/g, "");

  const submitMatch = uiCodeOnly.match(
    /autofillForm\.addEventListener\(\s*"submit",\s*async[\s\S]*?chrome\.permissions\.request\(/
  );
  ok(
    Boolean(submitMatch) && !/\bawait\b/.test(submitMatch[0]),
    "companion-ui.js calls chrome.permissions.request() synchronously BEFORE any await in submit gesture"
  );

  const sidePanelMatch = uiCodeOnly.match(
    /openSidePanelBtn\.addEventListener\(\s*"click",\s*async[\s\S]*?chrome\.sidePanel\.open\(/
  );
  ok(
    Boolean(sidePanelMatch) && !/\bawait\b/.test(sidePanelMatch[0]),
    "companion-ui.js calls chrome.sidePanel.open() synchronously BEFORE any await in click gesture"
  );

  // Content script idempotency, framework compatibility & zero storage/logging
  const contentSrc = fs.readFileSync(path.join(extDir, "content/autofill.js"), "utf8");
  ok(
    contentSrc.includes("__ENOTESMGR_AUTOFILL_INSTALLED__"),
    "content/autofill.js guards against duplicate listener stacking on re-injection"
  );
  ok(
    contentSrc.includes("HTMLInputElement.prototype") &&
      contentSrc.includes('new Event("input"') &&
      contentSrc.includes('new Event("change"'),
    "content/autofill.js uses native HTMLInputElement value setter and bubbling input/change events"
  );
  ok(
    contentSrc.includes("attachShadow") && contentSrc.includes("enotesmgr-ext-toast"),
    "content/autofill.js renders confirmation toast in isolated Shadow DOM"
  );
  ok(
    !contentSrc.includes("console.log") && !contentSrc.includes("chrome.storage"),
    "content/autofill.js has zero credential logging and zero storage persistence"
  );
}

console.log("\n=== 4. Unit Tests: chrome-extension/lib/domain.js ===");
{
  const D = await imp("chrome-extension/lib/domain.js");

  ok(
    D.DEFAULT_VAULT_BASE_URL === "https://ddastoor.github.io/enotesmgr/www/",
    "DEFAULT_VAULT_BASE_URL matches live GitHub Pages eNotesMgr URL"
  );

  // normalizeVaultBaseUrl
  ok(
    D.normalizeVaultBaseUrl("") === D.DEFAULT_VAULT_BASE_URL &&
      D.normalizeVaultBaseUrl("   ") === D.DEFAULT_VAULT_BASE_URL &&
      D.normalizeVaultBaseUrl(undefined) === D.DEFAULT_VAULT_BASE_URL &&
      D.normalizeVaultBaseUrl(null) === D.DEFAULT_VAULT_BASE_URL,
    "normalizeVaultBaseUrl defaults empty/null/undefined to DEFAULT_VAULT_BASE_URL"
  );
  ok(
    D.normalizeVaultBaseUrl("https://ddastoor.github.io/enotesmgr/www") ===
      "https://ddastoor.github.io/enotesmgr/www/",
    "normalizeVaultBaseUrl appends trailing slash"
  );
  ok(
    D.normalizeVaultBaseUrl("https://example.com/vault/index.html?foo=1#q=bar") ===
      "https://example.com/vault/",
    "normalizeVaultBaseUrl strips index.html, query string, and hash"
  );
  ok(
    D.normalizeVaultBaseUrl("http://localhost:8000/www") === "http://localhost:8000/www/",
    "normalizeVaultBaseUrl supports custom localhost dev URLs with port"
  );
  for (const bad of [
    "javascript:alert(1)",
    "chrome://extensions",
    "chrome-extension://abcdef/popup.html",
    "file:///etc/passwd",
    "data:text/html,<h1>x</h1>",
    "ftp://example.com/vault/",
    "https://user:secret@example.com/www/",
    "not a url",
    12345,
  ]) {
    ok(
      D.normalizeVaultBaseUrl(bad) === null,
      `normalizeVaultBaseUrl rejects invalid/unsafe input: ${String(bad)}`
    );
  }
  ok(
    D.resolveVaultBaseUrl("javascript:alert(1)") === D.DEFAULT_VAULT_BASE_URL,
    "resolveVaultBaseUrl safely falls back to default on invalid URL"
  );

  // extractLookupDomain
  ok(
    D.extractLookupDomain("https://www.github.com/login") === "github.com",
    "extractLookupDomain strips www. prefix"
  );
  ok(
    D.extractLookupDomain("HTTPS://WWW.Example.COM:8443/signin?next=/") === "example.com",
    "extractLookupDomain lowercases host and ignores port/path/query"
  );
  ok(
    D.extractLookupDomain("https://accounts.google.com/v3/signin") === "accounts.google.com",
    "extractLookupDomain preserves non-www subdomains"
  );
  ok(
    D.extractLookupDomain("https://www.com/login") === "www.com",
    "extractLookupDomain preserves www.com instead of stripping to bare TLD"
  );
  ok(
    D.extractLookupDomain("https://www.bank.example.co.uk./auth") === "bank.example.co.uk",
    "extractLookupDomain strips trailing FQDN dot"
  );
  ok(
    D.extractLookupDomain("http://localhost:3000/login") === "localhost",
    "extractLookupDomain supports http://localhost"
  );
  for (const unsupported of [
    "chrome://extensions/",
    "chrome-extension://abc123/popup.html",
    "about:blank",
    "file:///home/user/test.html",
    "javascript:alert(1)",
    "data:text/html,hello",
    "edge://settings",
    "",
    null,
    undefined,
  ]) {
    ok(
      D.extractLookupDomain(unsupported) === null,
      `extractLookupDomain returns null for non-http(s): ${String(unsupported)}`
    );
  }

  // toOriginPattern
  ok(
    D.toOriginPattern("https://github.com/login?return_to=%2F") === "https://github.com/*",
    "toOriginPattern builds exact per-origin HTTPS match pattern"
  );
  ok(
    D.toOriginPattern("https://www.github.com/login") === "https://www.github.com/*",
    "toOriginPattern preserves exact www. host required by Chrome host permissions"
  );
  ok(
    D.toOriginPattern("http://localhost:8080/login") === "http://localhost/*",
    "toOriginPattern strips port for valid Chrome MV3 match pattern"
  );
  ok(
    D.toOriginPattern("https://Sub.Bank.Example:443/a") === "https://sub.bank.example/*",
    "toOriginPattern lowercases host and omits port"
  );
  for (const unsupported of [
    "chrome://settings",
    "about:blank",
    "file:///tmp/login.html",
    "javascript:void(0)",
    "chrome-extension://abc/sidepanel.html",
    "",
    null,
  ]) {
    ok(
      D.toOriginPattern(unsupported) === null,
      `toOriginPattern returns null for unsupported scheme: ${String(unsupported)}`
    );
  }

  // buildVaultLookupUrl
  ok(
    D.buildVaultLookupUrl("", "github.com") ===
      "https://ddastoor.github.io/enotesmgr/www/#q=github.com",
    "buildVaultLookupUrl appends #q=domain to default vault URL"
  );
  ok(
    D.buildVaultLookupUrl("https://vault.example/app", "accounts.google.com") ===
      "https://vault.example/app/#q=accounts.google.com",
    "buildVaultLookupUrl normalizes custom base URL and appends #q=domain"
  );
  ok(
    D.buildVaultLookupUrl("https://vault.example/app/", "my site&a=1") ===
      "https://vault.example/app/#q=my%20site%26a%3D1",
    "buildVaultLookupUrl safely percent-encodes domain query"
  );
  ok(
    D.buildVaultLookupUrl("https://ddastoor.github.io/enotesmgr/www/", "") ===
      "https://ddastoor.github.io/enotesmgr/www/",
    "buildVaultLookupUrl omits #q= when domain is empty"
  );
  ok(
    D.buildVaultLookupUrl("javascript:alert(1)", "github.com") === null,
    "buildVaultLookupUrl returns null for unsafe vaultBaseUrl"
  );

  // isVaultTabUrl
  ok(
    D.isVaultTabUrl(
      "https://ddastoor.github.io/enotesmgr/www/#q=old",
      "https://ddastoor.github.io/enotesmgr/www/"
    ) === true,
    "isVaultTabUrl matches active vault tab with existing hash"
  );
  ok(
    D.isVaultTabUrl(
      "https://ddastoor.github.io/enotesmgr/www/index.html",
      "https://ddastoor.github.io/enotesmgr/www"
    ) === true,
    "isVaultTabUrl matches vault index.html"
  );
  ok(
    D.isVaultTabUrl(
      "https://ddastoor.github.io/other-app/",
      "https://ddastoor.github.io/enotesmgr/www/"
    ) === false,
    "isVaultTabUrl rejects unrelated path on same host"
  );
  ok(
    D.isVaultTabUrl(
      "https://evil.example/enotesmgr/www/",
      "https://ddastoor.github.io/enotesmgr/www/"
    ) === false,
    "isVaultTabUrl rejects different origin"
  );
}

console.log("\n=== 5. Mocked MV3 Service Worker Behavioral Tests ===");
{
  const listeners = {
    onInstalled: [],
    onCommand: [],
    onMessage: [],
  };
  const storageData = {};
  const grantedOrigins = new Set();
  const openedSidePanels = [];
  const createdTabs = [];
  const updatedTabs = [];
  const focusedWindows = [];
  const executedScripts = [];
  const sentTabMessages = [];

  let mockTabs = [
    {
      id: 10,
      windowId: 100,
      active: true,
      url: "https://www.github.com/login",
      title: "Sign in to GitHub",
    },
  ];

  globalThis.chrome = {
    runtime: {
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
    },
    commands: {
      onCommand: { addListener: (fn) => listeners.onCommand.push(fn) },
    },
    storage: {
      local: {
        async get(key) {
          if (typeof key === "string") return { [key]: storageData[key] };
          return { ...storageData };
        },
        async set(obj) {
          Object.assign(storageData, obj);
        },
      },
    },
    sidePanel: {
      async open(opts) {
        openedSidePanels.push(opts);
      },
    },
    tabs: {
      async query(queryInfo = {}) {
        if (queryInfo.active) {
          return mockTabs.filter((t) => t.active);
        }
        return [...mockTabs];
      },
      async get(tabId) {
        const found = mockTabs.find((t) => t.id === tabId);
        if (!found) throw new Error("No tab with id");
        return found;
      },
      async create(opts) {
        const created = { id: 20 + createdTabs.length, windowId: 100, active: true, ...opts };
        createdTabs.push(created);
        mockTabs.push(created);
        return created;
      },
      async update(tabId, opts) {
        updatedTabs.push({ tabId, opts });
        const found = mockTabs.find((t) => t.id === tabId);
        if (found) Object.assign(found, opts);
        return found;
      },
      async sendMessage(tabId, msg) {
        sentTabMessages.push({ tabId, msg });
        return {
          ok: true,
          filledCount: 2,
          filledUsername: Boolean(msg.username),
          filledPassword: Boolean(msg.password),
        };
      },
    },
    windows: {
      async getLastFocused() {
        return { id: 100, tabs: mockTabs };
      },
      async update(windowId, opts) {
        focusedWindows.push({ windowId, opts });
        return { id: windowId, ...opts };
      },
    },
    permissions: {
      async contains({ origins = [] }) {
        return origins.every((o) => grantedOrigins.has(o));
      },
    },
    scripting: {
      async executeScript(opts) {
        executedScripts.push(opts);
        return [{ result: true }];
      },
    },
  };

  await imp("chrome-extension/background/service-worker.js");

  const dispatchMessage = (message) =>
    new Promise((resolve) => {
      let keptOpen = false;
      for (const fn of listeners.onMessage) {
        const ret = fn(message, {}, (resp) => resolve({ keptOpen, resp }));
        if (ret === true) keptOpen = true;
      }
      if (!keptOpen) resolve({ keptOpen: false, resp: undefined });
    });

  ok(listeners.onCommand.length === 1, "service worker registers chrome.commands.onCommand listener");
  ok(listeners.onMessage.length === 1, "service worker registers chrome.runtime.onMessage listener");

  // Command shortcut opens side panel
  await listeners.onCommand[0]("open-side-panel");
  ok(
    openedSidePanels.length === 1 && openedSidePanels[0].windowId === 100,
    "open-side-panel command invokes chrome.sidePanel.open({ windowId: 100 })"
  );

  // GET_ACTIVE_TAB_INFO returns extracted domain & per-origin match pattern
  const tabInfoRes = await dispatchMessage({ type: "GET_ACTIVE_TAB_INFO" });
  ok(
    tabInfoRes.keptOpen === true &&
      tabInfoRes.resp?.ok === true &&
      tabInfoRes.resp.domain === "github.com" &&
      tabInfoRes.resp.originPattern === "https://www.github.com/*" &&
      tabInfoRes.resp.tabId === 10 &&
      tabInfoRes.resp.windowId === 100,
    "GET_ACTIVE_TAB_INFO returns clean domain (github.com), exact originPattern (https://www.github.com/*), tabId, windowId"
  );

  // OPEN_VAULT_FOR_DOMAIN creates a new vault tab when none exists
  const openRes1 = await dispatchMessage({
    type: "OPEN_VAULT_FOR_DOMAIN",
    domain: "github.com",
  });
  ok(
    openRes1.resp?.ok === true &&
      openRes1.resp.action === "created" &&
      openRes1.resp.url === "https://ddastoor.github.io/enotesmgr/www/#q=github.com" &&
      createdTabs.length === 1,
    "OPEN_VAULT_FOR_DOMAIN creates new tab with #q=github.com when vault is not open"
  );

  // Second OPEN_VAULT_FOR_DOMAIN focuses & updates existing vault tab (no duplicate tab!)
  const openRes2 = await dispatchMessage({
    type: "OPEN_VAULT_FOR_DOMAIN",
    domain: "accounts.google.com",
  });
  ok(
    openRes2.resp?.ok === true &&
      openRes2.resp.action === "focused" &&
      createdTabs.length === 1 &&
      updatedTabs.length === 1 &&
      updatedTabs[0].opts.url ===
        "https://ddastoor.github.io/enotesmgr/www/#q=accounts.google.com" &&
      focusedWindows.length === 1 &&
      focusedWindows[0].opts.focused === true,
    "OPEN_VAULT_FOR_DOMAIN focuses & updates existing eNotesMgr tab without opening duplicates"
  );

  // INJECT_AUTOFILL refuses when origin permission has NOT been granted
  const deniedFill = await dispatchMessage({
    type: "INJECT_AUTOFILL",
    tabId: 10,
    username: "alice@example.com",
    password: "temp-password",
  });
  ok(
    deniedFill.resp?.ok === false && executedScripts.length === 0,
    "INJECT_AUTOFILL refuses injection when per-origin permission is not granted"
  );

  // INJECT_AUTOFILL succeeds once per-origin permission IS granted
  grantedOrigins.add("https://www.github.com/*");
  const okFill = await dispatchMessage({
    type: "INJECT_AUTOFILL",
    tabId: 10,
    username: "alice@example.com",
    password: "temp-password",
  });
  ok(
    okFill.resp?.ok === true &&
      okFill.resp.filledCount === 2 &&
      okFill.resp.filledUsername === true &&
      okFill.resp.filledPassword === true &&
      executedScripts.length === 1 &&
      executedScripts[0].target.tabId === 10 &&
      executedScripts[0].files[0] === "content/autofill.js" &&
      sentTabMessages.length === 1 &&
      sentTabMessages[0].msg.type === "FILL_CREDENTIALS",
    "INJECT_AUTOFILL injects content/autofill.js and sends FILL_CREDENTIALS after origin grant"
  );

  // Cleanup mock global
  delete globalThis.chrome;
}

console.log("\n=== 6. Mocked DOM Runtime Tests: content/autofill.js ===");
{
  const vm = await import("vm");
  const autofillCode = fs.readFileSync(path.join(extDir, "content/autofill.js"), "utf8");

  class MockHTMLInputElement {
    constructor({ type = "text", name = "", id = "", disabled = false, readOnly = false, visible = true, form = null, autocomplete = "" } = {}) {
      this.tagName = "INPUT";
      this.type = type;
      this.name = name;
      this.id = id;
      this.disabled = disabled;
      this.readOnly = readOnly;
      this._visible = visible;
      this.form = form;
      this._attrs = { type, autocomplete };
      this._value = "";
      this.events = [];
      this.focused = false;
      this.nativeSetterCalls = 0;
    }
    get value() {
      return this._value;
    }
    set value(v) {
      this.nativeSetterCalls++;
      this._value = String(v);
    }
    getAttribute(k) {
      return this._attrs[k] ?? null;
    }
    getClientRects() {
      return this._visible ? [{ width: 200, height: 32 }] : [];
    }
    getBoundingClientRect() {
      return this._visible ? { width: 200, height: 32 } : { width: 0, height: 0 };
    }
    focus() {
      this.focused = true;
    }
    dispatchEvent(evt) {
      this.events.push({ type: evt.type, bubbles: evt.bubbles });
      return true;
    }
  }

  function createMockElement(tag) {
    const el = {
      tagName: tag.toUpperCase(),
      id: "",
      className: "",
      style: {},
      textContent: "",
      children: [],
      isConnected: false,
      classList: {
        _set: new Set(),
        add(c) { this._set.add(c); },
        remove(c) { this._set.delete(c); },
      },
      setAttribute() {},
      appendChild(child) {
        child.isConnected = true;
        this.children.push(child);
        return child;
      },
      remove() {
        this.isConnected = false;
      },
      attachShadow() {
        const shadow = { children: [], appendChild(c) { this.children.push(c); return c; } };
        this.shadowRoot = shadow;
        return shadow;
      },
    };
    return el;
  }

  const formObj = { id: "login-form" };
  const hiddenInput = new MockHTMLInputElement({ type: "hidden", name: "csrf", form: formObj, visible: false });
  const disabledUser = new MockHTMLInputElement({ type: "text", name: "user", disabled: true, form: formObj, visible: true });
  const visibleUser = new MockHTMLInputElement({ type: "email", name: "email", autocomplete: "username", form: formObj, visible: true });
  const visiblePass = new MockHTMLInputElement({ type: "password", name: "password", form: formObj, visible: true });

  let domInputs = [hiddenInput, disabledUser, visibleUser, visiblePass];
  const body = createMockElement("body");
  const contentListeners = [];

  const sandbox = {
    HTMLInputElement: MockHTMLInputElement,
    Event: class MockEvent {
      constructor(type, opts = {}) {
        this.type = type;
        this.bubbles = Boolean(opts.bubbles);
        this.composed = Boolean(opts.composed);
      }
    },
    window: {
      getComputedStyle(el) {
        return el._visible
          ? { display: "block", visibility: "visible", opacity: "1" }
          : { display: "none", visibility: "hidden", opacity: "0" };
      },
    },
    document: {
      body,
      documentElement: body,
      activeElement: null,
      querySelectorAll() {
        return domInputs;
      },
      getElementById(id) {
        return body.children.find((c) => c.id === id && c.isConnected) || null;
      },
      createElement(tag) {
        return createMockElement(tag);
      },
    },
    chrome: {
      runtime: {
        onMessage: {
          addListener(fn) {
            contentListeners.push(fn);
          },
        },
      },
    },
    requestAnimationFrame(cb) {
      cb();
      return 1;
    },
    setTimeout() {
      return 1;
    },
  };
  sandbox.globalThis = sandbox;

  // Run twice to confirm idempotent guard prevents stacked listeners
  vm.runInNewContext(autofillCode, sandbox);
  vm.runInNewContext(autofillCode, sandbox);
  ok(
    contentListeners.length === 1,
    "content/autofill.js re-injection installs exactly 1 message listener (idempotent)"
  );

  const sendFill = (msg) =>
    new Promise((resolve) => {
      contentListeners[0](msg, {}, resolve);
    });

  const fillOutcome = await sendFill({
    type: "FILL_CREDENTIALS",
    username: "user@example.com",
    password: "SuperSecretPassword!",
  });

  ok(
    fillOutcome.ok === true &&
      fillOutcome.filledCount === 2 &&
      fillOutcome.filledUsername === true &&
      fillOutcome.filledPassword === true,
    "content/autofill.js fills visible username and password and skips hidden/disabled inputs"
  );
  ok(
    visibleUser.value === "user@example.com" &&
      visiblePass.value === "SuperSecretPassword!" &&
      hiddenInput.value === "" &&
      disabledUser.value === "",
    "content/autofill.js writes exact values to visible login inputs only"
  );
  ok(
    visibleUser.nativeSetterCalls === 1 &&
      visiblePass.nativeSetterCalls === 1 &&
      visibleUser.events.some((e) => e.type === "input" && e.bubbles) &&
      visibleUser.events.some((e) => e.type === "change" && e.bubbles) &&
      visiblePass.events.some((e) => e.type === "input" && e.bubbles) &&
      visiblePass.events.some((e) => e.type === "change" && e.bubbles),
    "content/autofill.js uses native value setter and dispatches bubbling input & change events"
  );

  const toastHost = body.children.find((c) => c.id === "enotesmgr-ext-toast-host");
  const toastText = toastHost?.shadowRoot?.children?.[1]?.children?.[1]?.textContent || "";
  ok(
    Boolean(toastHost?.shadowRoot) && toastText === "Filled username & password via eNotesMgr",
    "content/autofill.js renders Shadow-DOM confirmation toast with eNotesMgr copy"
  );

  // Empty page returns filledCount: 0 cleanly
  domInputs = [];
  const emptyOutcome = await sendFill({
    type: "FILL_CREDENTIALS",
    username: "user@example.com",
    password: "SuperSecretPassword!",
  });
  ok(
    emptyOutcome.ok === true &&
      emptyOutcome.filledCount === 0 &&
      emptyOutcome.filledUsername === false &&
      emptyOutcome.filledPassword === false,
    "content/autofill.js cleanly reports 0 filled fields when no visible login inputs exist"
  );
}

console.log("\n=== 7. Syntax Validation (`node --check`) on All Extension JS Files ===");
{
  const jsFiles = walkFiles(extDir).filter((f) => f.endsWith(".js"));
  for (const file of jsFiles) {
    const rel = path.relative(extDir, file);
    let syntaxOk = false;
    let errMsg = "";
    try {
      execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
      syntaxOk = true;
    } catch (err) {
      errMsg = err?.stderr?.toString() || err?.message || "syntax error";
    }
    ok(syntaxOk, `node --check passes: chrome-extension/${rel}${errMsg ? ` (${errMsg})` : ""}`);
  }
}

console.log(`\nSummary: ${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
