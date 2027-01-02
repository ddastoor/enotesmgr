// Self-contained offline encrypted HTML ("Dead Drop") generator for eNotesMgr.
// Produces a single standalone .html file encrypted with a one-time passphrase
// via eNotesMgr's Argon2id + XSalsa20-Poly1305 WASM crypto module. Never embeds
// Master Password, file_password, Google email, or Drive IDs.
// Pure ESM, zero external dependencies, zero DOM HTML sinks, works in browsers and Node 22.

import { sanitizeName } from "./noteExport.js";

export const DEAD_DROP_CSP =
    "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:; object-src 'none'; base-uri 'none'; form-action 'none';";

const MIN_PASSPHRASE_LENGTH = 8;
const HTML_TAG_RE = /<\/?(?:div|p|br|span|strong|b|em|i|u|s|del|ins|sub|sup|h[1-6]|ul|ol|li|pre|code|blockquote|table|thead|tbody|tr|td|th|img|audio|hr|input)\b[^>]*>/i;

export function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, (c) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
    }[c]));
}

export function escapeScriptSource(js) {
    return String(js)
        .replace(/<\/script/gi, "<\\/script")
        .replace(/<!--/g, "<\\!--");
}

export function safeJsonForScript(value) {
    return JSON.stringify(value)
        .replace(/</g, "\\u003c")
        .replace(/>/g, "\\u003e")
        .replace(/&/g, "\\u0026")
        .replace(/\u2028/g, "\\u2028")
        .replace(/\u2029/g, "\\u2029");
}

export function bytesToBase64(bytes) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
        const slice = bytes.subarray(i, Math.min(i + chunk, bytes.length));
        binary += String.fromCharCode(...slice);
    }
    return btoa(binary);
}

/**
 * Validate a one-time passphrase for Dead Drop export.
 * Requires at least 8 non-empty characters.
 * @param {string} passphrase
 * @returns {{ ok: boolean, reason: string }}
 */
export function validateDeadDropPassphrase(passphrase) {
    if (typeof passphrase !== "string" || passphrase.length === 0) {
        return { ok: false, reason: "Passphrase is required." };
    }
    if (passphrase.trim().length === 0) {
        return { ok: false, reason: "Passphrase cannot be only whitespace." };
    }
    if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
        return {
            ok: false,
            reason: `Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`,
        };
    }
    return { ok: true, reason: "" };
}

function parseExportBlock(specList) {
    const entries = [];
    for (const part of specList.split(",")) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        const asMatch = /^([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$/.exec(trimmed);
        if (asMatch) {
            entries.push(`${asMatch[2]}: ${asMatch[1]}`);
        } else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmed)) {
            entries.push(`${trimmed}: ${trimmed}`);
        }
    }
    return entries;
}

// Convert bundled ESM wasi-shim.js source into a classic-script factory body
// that returns { WASI, OpenFile, File, ConsoleStdout } with zero module imports.
export function transformWasiShimToBody(wasiShimJs) {
    const exportedPairs = [];
    let body = String(wasiShimJs);

    body = body.replace(
        /^\s*export\s+(const|let|var|function|async\s+function|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm,
        (_, decl, name) => {
            exportedPairs.push(`${name}: ${name}`);
            return `${decl} ${name}`;
        }
    );

    body = body.replace(/^\s*export\s*\{([\s\S]*?)\}\s*;?/gm, (_, specList) => {
        exportedPairs.push(...parseExportBlock(specList));
        return "";
    });

    const retLine = exportedPairs.length > 0
        ? `return { ${exportedPairs.join(", ")} };`
        : "return { WASI, OpenFile, File, ConsoleStdout };";

    return `${escapeScriptSource(body)}\n${retLine}`;
}

// Convert ESM crypto.js source into a classic-script factory body taking
// __wasiShim and returning { cryptoReady, encryptData, encryptVerified, decryptData }.
export function transformCryptoJsToBody(cryptoJs) {
    const exportedNames = [];
    let body = String(cryptoJs);

    body = body.replace(
        /^\s*import\s*\{([^}]+)\}\s*from\s*["'][^"']+["']\s*;?/gm,
        (_, imports) => {
            const mapped = imports
                .split(",")
                .map((item) => item.trim())
                .filter(Boolean)
                .map((item) => {
                    const asMatch = /^([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$/.exec(item);
                    return asMatch ? `${asMatch[1]}: ${asMatch[2]}` : item;
                })
                .join(", ");
            return `const { ${mapped} } = __wasiShim;`;
        }
    );

    body = body.replace(
        /^\s*export\s+(const|let|var|function|async\s+function|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm,
        (_, decl, name) => {
            exportedNames.push(name);
            return `${decl} ${name}`;
        }
    );

    body = body.replace(/^\s*export\s*\{([\s\S]*?)\}\s*;?/gm, (_, specList) => {
        for (const pair of parseExportBlock(specList)) {
            exportedNames.push(pair);
        }
        return "";
    });

    const retExpr = exportedNames.length > 0
        ? `return { ${exportedNames.join(", ")} };`
        : "return { cryptoReady, decryptData };";

    return `${escapeScriptSource(body)}\n${retExpr}`;
}

const DEAD_DROP_CSS = `
:root {
  color-scheme: light dark;
  --bg: #f6f4fb;
  --card: #ffffff;
  --fg: #1c1b1f;
  --muted: #5c5768;
  --border: #dfd8ee;
  --accent: #6750a4;
  --accent-fg: #ffffff;
  --surface: #f0edf7;
  --danger-bg: #fce8e6;
  --danger-fg: #b3261e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #141218;
    --card: #1d1b22;
    --fg: #e6e1e5;
    --muted: #b0a7c0;
    --border: #332f3d;
    --accent: #b69df8;
    --accent-fg: #1e1038;
    --surface: #272430;
    --danger-bg: #3b1c1c;
    --danger-fg: #f2b8b5;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--fg);
  display: flex;
  justify-content: center;
  padding: 24px 16px;
}
.card {
  width: 100%;
  max-width: 720px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 24px;
  box-shadow: 0 6px 24px rgba(0, 0, 0, 0.08);
  align-self: flex-start;
}
.badge {
  display: inline-block;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.03em;
  color: var(--accent);
  background: var(--surface);
  padding: 4px 10px;
  border-radius: 999px;
  margin-bottom: 10px;
}
h1 { margin: 0 0 6px; font-size: 22px; line-height: 1.3; word-break: break-word; }
.meta { margin: 0 0 18px; font-size: 13px; color: var(--muted); }
.unlock-form { display: flex; flex-direction: column; gap: 12px; }
label { font-size: 14px; font-weight: 600; }
.input-row { display: flex; gap: 8px; }
input[type="password"], input[type="text"] {
  flex: 1;
  min-width: 0;
  padding: 10px 12px;
  font-size: 15px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--fg);
}
button {
  cursor: pointer;
  border: 0;
  border-radius: 10px;
  padding: 10px 16px;
  font-size: 14px;
  font-weight: 600;
}
.btn-primary { background: var(--accent); color: var(--accent-fg); }
.btn-primary:disabled { opacity: 0.6; cursor: wait; }
.btn-tonal { background: var(--surface); color: var(--fg); }
.status {
  margin-top: 12px;
  padding: 10px 12px;
  border-radius: 10px;
  font-size: 14px;
  background: var(--danger-bg);
  color: var(--danger-fg);
}
.hidden { display: none !important; }
.viewer-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 12px;
  margin-bottom: 14px;
  border-bottom: 1px solid var(--border);
}
.viewer-content { font-size: 16px; line-height: 1.6; word-break: break-word; }
.viewer-content img { max-width: 100%; height: auto; border-radius: 8px; }
.viewer-content audio { display: block; margin: 8px 0; max-width: 100%; }
.plain-text {
  margin: 0;
  white-space: pre-wrap;
  font-family: inherit;
  font-size: 15px;
  line-height: 1.6;
}
.mono-inline {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.92em;
  background: var(--surface);
  padding: 1px 5px;
  border-radius: 5px;
}
.media-embed {
  display: inline-block;
  margin: 4px;
  padding: 4px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
}
.checklist-row { display: flex; align-items: flex-start; gap: 8px; margin: 4px 0; }
.checklist-box { flex: 0 0 auto; width: 17px; height: 17px; margin: 4px 0 0; }
.secret-mask {
  display: inline-block;
  background: var(--surface);
  border: 1px dashed var(--accent);
  border-radius: 5px;
  padding: 0 5px;
  filter: blur(5px);
  cursor: pointer;
  transition: filter 0.15s;
}
.secret-mask:hover, .secret-mask:focus, .secret-mask.revealed { filter: none; }
.footer { margin-top: 20px; font-size: 12px; color: var(--muted); }
`;

// Self-contained client decrypt & safe DOM rendering controller (DOM nodes only).
function buildViewerControllerJs({ ciphertext, cryptoWasmB64, wasiShimJs, cryptoJs }) {
    const wasiBody = transformWasiShimToBody(wasiShimJs);
    const cryptoBody = transformCryptoJsToBody(cryptoJs);

    return `(function () {
"use strict";
const DEAD_DROP_CIPHERTEXT = ${safeJsonForScript(ciphertext)};
globalThis.__CRYPTO_WASM_BYTES__ = ${safeJsonForScript(cryptoWasmB64)};

const __wasiShim = (function () {
${wasiBody}
})();

const __crypto = (function (__wasiShim) {
${cryptoBody}
})(__wasiShim);

__crypto.cryptoReady.then(function () {
  try { delete globalThis.__CRYPTO_WASM_BYTES__; } catch (_) {}
}, function () {});

const ELEMENT_NODE = 1;
const TEXT_NODE = 3;
const HTML_NS = "http://www.w3.org/1999/xhtml";
const DROP_TAGS = new Set([
  "script", "style", "iframe", "object", "embed", "applet",
  "svg", "math", "form", "link", "meta", "base", "noscript",
  "template", "textarea", "select", "button", "option",
  "video", "source", "track"
]);
const ALLOWED_TAGS = new Set([
  "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
  "sub", "sup", "code", "pre", "p", "div", "br", "hr",
  "ul", "ol", "li", "blockquote",
  "h1", "h2", "h3", "h4", "h5", "h6",
  "span", "img", "audio", "input",
  "table", "thead", "tbody", "tr", "td", "th"
]);
const VOID_TAGS = new Set(["br", "hr", "img", "input"]);
const ALLOWED_CLASSES = new Set([
  "media-embed", "secret-mask", "mono-inline", "checklist-row", "checklist-box"
]);

function isSafeImageDataUrl(src) {
  if (typeof src !== "string") return false;
  const trimmed = src.trim();
  if (!/^data:image\\//i.test(trimmed)) return false;
  if (/^data:image\\/svg/i.test(trimmed)) return false;
  return true;
}

function isSafeAudioDataUrl(src) {
  return typeof src === "string" && /^data:audio\\//i.test(src.trim());
}

function appendSanitized(sourceParent, targetParent, targetDoc) {
  for (const child of sourceParent.childNodes) {
    sanitizeInto(child, targetParent, targetDoc);
  }
}

function sanitizeInto(node, targetParent, targetDoc) {
  if (!node) return;
  if (node.nodeType === TEXT_NODE) {
    targetParent.appendChild(targetDoc.createTextNode(node.nodeValue || ""));
    return;
  }
  if (node.nodeType !== ELEMENT_NODE) return;

  const tag = (node.tagName || "").toLowerCase();
  if (!tag || DROP_TAGS.has(tag)) return;
  if (node.namespaceURI && node.namespaceURI !== HTML_NS) return;

  if (!ALLOWED_TAGS.has(tag)) {
    appendSanitized(node, targetParent, targetDoc);
    return;
  }

  if (tag === "img") {
    const src = node.getAttribute("src");
    if (!isSafeImageDataUrl(src)) return;
    const img = targetDoc.createElement("img");
    img.setAttribute("src", src.trim());
    const alt = node.getAttribute("alt");
    if (alt !== null) img.setAttribute("alt", alt);
    targetParent.appendChild(img);
    return;
  }

  if (tag === "audio") {
    const src = node.getAttribute("src");
    if (!isSafeAudioDataUrl(src)) return;
    const audio = targetDoc.createElement("audio");
    audio.setAttribute("src", src.trim());
    audio.setAttribute("controls", "");
    targetParent.appendChild(audio);
    return;
  }

  if (tag === "input") {
    const type = (node.getAttribute("type") || "").trim().toLowerCase();
    if (type !== "checkbox") return;
    const cb = targetDoc.createElement("input");
    cb.setAttribute("type", "checkbox");
    cb.disabled = true;
    if (node.hasAttribute("checked")) cb.setAttribute("checked", "");
    const rawCls = node.getAttribute("class") || "";
    if (rawCls.trim().split(/\\s+/).includes("checklist-box")) {
      cb.setAttribute("class", "checklist-box");
    }
    targetParent.appendChild(cb);
    return;
  }

  const cleanEl = targetDoc.createElement(tag);
  const rawClass = node.getAttribute("class");
  if (rawClass) {
    const kept = [];
    for (const token of rawClass.trim().split(/\\s+/)) {
      if (ALLOWED_CLASSES.has(token) && !kept.includes(token)) kept.push(token);
    }
    if (kept.length > 0) {
      cleanEl.setAttribute("class", kept.join(" "));
      if (kept.includes("secret-mask")) {
        cleanEl.setAttribute("tabindex", "0");
        cleanEl.addEventListener("click", function () {
          cleanEl.classList.toggle("revealed");
        });
        cleanEl.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            cleanEl.classList.toggle("revealed");
          }
        });
      }
    }
  }
  if (!VOID_TAGS.has(tag)) {
    appendSanitized(node, cleanEl, targetDoc);
  }
  targetParent.appendChild(cleanEl);
}

function renderDecryptedPayload(container, rawText) {
  while (container.firstChild) container.removeChild(container.firstChild);

  let parsed = null;
  try {
    const candidate = JSON.parse(rawText);
    if (candidate && typeof candidate === "object" && candidate.v === 1 && typeof candidate.body === "string") {
      parsed = candidate;
    }
  } catch (_) {}

  if (parsed && parsed.kind === "html" && typeof DOMParser === "function") {
    const doc = new DOMParser().parseFromString(parsed.body, "text/html");
    if (doc && doc.body) {
      const frag = document.createDocumentFragment();
      appendSanitized(doc.body, frag, document);
      container.appendChild(frag);
      return;
    }
  }

  const pre = document.createElement("pre");
  pre.className = "plain-text";
  pre.textContent = parsed ? parsed.body : rawText;
  container.appendChild(pre);
}

async function decryptDeadDrop(passphrase) {
  await __crypto.cryptoReady;
  return __crypto.decryptData(DEAD_DROP_CIPHERTEXT, passphrase);
}

// Expose deterministic helper for offline verification harnesses without leaking secrets.
globalThis.__ENOTESMGR_DEAD_DROP__ = Object.freeze({
  decrypt: decryptDeadDrop,
  ready: __crypto.cryptoReady
});

function initUi() {
  if (typeof document === "undefined") return;
  const form = document.getElementById("unlock-form");
  const input = document.getElementById("passphrase-input");
  const toggleBtn = document.getElementById("toggle-btn");
  const submitBtn = document.getElementById("decrypt-btn");
  const statusEl = document.getElementById("status-msg");
  const unlockView = document.getElementById("unlock-view");
  const viewerView = document.getElementById("viewer-view");
  const contentEl = document.getElementById("decrypted-content");
  const lockBtn = document.getElementById("lock-btn");

  if (!form || !input || !submitBtn || !statusEl || !unlockView || !viewerView || !contentEl) return;

  function showError(msg) {
    statusEl.textContent = msg;
    statusEl.classList.remove("hidden");
  }
  function clearError() {
    statusEl.textContent = "";
    statusEl.classList.add("hidden");
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      toggleBtn.textContent = hidden ? "Hide" : "Show";
    });
  }

  if (lockBtn) {
    lockBtn.addEventListener("click", function () {
      while (contentEl.firstChild) contentEl.removeChild(contentEl.firstChild);
      input.value = "";
      input.type = "password";
      if (toggleBtn) toggleBtn.textContent = "Show";
      clearError();
      viewerView.classList.add("hidden");
      unlockView.classList.remove("hidden");
      input.focus();
    });
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    clearError();
    const pass = input.value;
    if (!pass) {
      showError("Please enter the one-time passphrase.");
      return;
    }
    submitBtn.disabled = true;
    try {
      const plaintext = await decryptDeadDrop(pass);
      input.value = "";
      renderDecryptedPayload(contentEl, plaintext);
      unlockView.classList.add("hidden");
      viewerView.classList.remove("hidden");
    } catch (_) {
      showError("Decryption failed. Check the one-time passphrase and try again.");
    } finally {
      submitBtn.disabled = false;
    }
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initUi);
  } else {
    initUi();
  }
}
})();`;
}

/**
 * Build a compact, self-contained, offline Dead Drop HTML document embedding
 * the encrypted ciphertext, base64 crypto.wasm, WASI shim, and Argon2id +
 * XSalsa20-Poly1305 decryption UI under a strict Content-Security-Policy.
 * @param {{
 *   title: string,
 *   ciphertext: string,
 *   cryptoWasmB64: string,
 *   wasiShimJs: string,
 *   cryptoJs: string,
 *   createdIso?: string
 * }} params
 * @returns {string}
 */
export function buildDeadDropHtml({
    title,
    ciphertext,
    cryptoWasmB64,
    wasiShimJs,
    cryptoJs,
    createdIso,
} = {}) {
    if (typeof ciphertext !== "string" || ciphertext.trim().length === 0) {
        throw new Error("Missing ciphertext for Dead Drop HTML.");
    }
    if (typeof cryptoWasmB64 !== "string" || cryptoWasmB64.trim().length === 0) {
        throw new Error("Missing base64 crypto.wasm payload for Dead Drop HTML.");
    }
    if (typeof wasiShimJs !== "string" || wasiShimJs.trim().length === 0) {
        throw new Error("Missing wasi-shim.js source for Dead Drop HTML.");
    }
    if (typeof cryptoJs !== "string" || cryptoJs.trim().length === 0) {
        throw new Error("Missing crypto.js source for Dead Drop HTML.");
    }

    const safeTitle =
        typeof title === "string" && title.trim() ? title.trim() : "Encrypted Note";
    const escapedTitle = escapeHtml(safeTitle);
    const metaText = createdIso
        ? `Offline encrypted note created ${createdIso} with eNotesMgr.`
        : "Offline encrypted note created with eNotesMgr.";

    const scriptBody = buildViewerControllerJs({
        ciphertext: ciphertext.trim(),
        cryptoWasmB64: cryptoWasmB64.trim(),
        wasiShimJs,
        cryptoJs,
    });

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="${DEAD_DROP_CSP}" />
<title>${escapedTitle} — eNotesMgr Dead Drop</title>
<style>${DEAD_DROP_CSS}</style>
</head>
<body>
<main class="card">
  <span class="badge">eNotesMgr Offline Dead Drop</span>
  <h1>${escapedTitle}</h1>
  <p class="meta">${escapeHtml(metaText)}</p>
  <section id="unlock-view">
    <form id="unlock-form" class="unlock-form" autocomplete="off">
      <label for="passphrase-input">One-Time Passphrase</label>
      <div class="input-row">
        <input id="passphrase-input" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Enter passphrase to decrypt" required />
        <button id="toggle-btn" type="button" class="btn-tonal">Show</button>
      </div>
      <div>
        <button id="decrypt-btn" type="submit" class="btn-primary">Decrypt Note</button>
      </div>
    </form>
    <div id="status-msg" class="status hidden" role="alert" aria-live="polite"></div>
  </section>
  <section id="viewer-view" class="hidden">
    <div class="viewer-header">
      <strong>Decrypted Content</strong>
      <button id="lock-btn" type="button" class="btn-tonal">Lock Note</button>
    </div>
    <div id="decrypted-content" class="viewer-content"></div>
  </section>
  <p class="footer">Decrypts locally in your browser using Argon2id + XSalsa20-Poly1305. No network requests are ever made.</p>
</main>
<script>
${scriptBody}
</script>
</body>
</html>`;
}

export async function defaultLoadBrowserAssets() {
    if (typeof fetch !== "function") {
        throw new Error("Fetch API is unavailable; provide loadAssetsFn.");
    }
    const [wasmRes, wasiRes, cryptoRes] = await Promise.all([
        fetch("./js/crypto/crypto.wasm"),
        fetch("./js/crypto/wasi-shim-vendor/dist/wasi-shim.js"),
        fetch("./js/crypto/crypto.js"),
    ]);
    if (!wasmRes.ok) throw new Error(`Failed to load crypto.wasm (${wasmRes.status})`);
    if (!wasiRes.ok) throw new Error(`Failed to load wasi-shim.js (${wasiRes.status})`);
    if (!cryptoRes.ok) throw new Error(`Failed to load crypto.js (${cryptoRes.status})`);

    const [wasmBuf, wasiShimJs, cryptoJs] = await Promise.all([
        wasmRes.arrayBuffer(),
        wasiRes.text(),
        cryptoRes.text(),
    ]);

    return {
        cryptoWasmB64: bytesToBase64(new Uint8Array(wasmBuf)),
        wasiShimJs,
        cryptoJs,
    };
}

export async function defaultEncrypt(plaintext, passphrase) {
    const mod = await import("../crypto/crypto.js");
    await mod.cryptoReady;
    return mod.encryptVerified(plaintext, passphrase);
}

/**
 * High-level orchestrator to build a downloadable self-contained Dead Drop
 * .html file from a note's title, content, and one-time passphrase.
 * @param {{
 *   title: string,
 *   noteHtmlOrText: string,
 *   passphrase: string,
 *   kind?: "html"|"text",
 *   encryptFn?: (plaintext: string, passphrase: string) => string|Promise<string>,
 *   loadAssetsFn?: () => Promise<{ cryptoWasmB64: string, wasiShimJs: string, cryptoJs: string }>,
 *   createdIso?: string
 * }} params
 * @returns {Promise<{ filename: string, html: string }>}
 */
export async function createDeadDropFile({
    title,
    noteHtmlOrText,
    passphrase,
    kind,
    encryptFn,
    loadAssetsFn,
    createdIso,
} = {}) {
    const check = validateDeadDropPassphrase(passphrase);
    if (!check.ok) {
        throw new Error(check.reason);
    }

    const safeTitle =
        typeof title === "string" && title.trim() ? title.trim() : "Encrypted Note";
    const body = typeof noteHtmlOrText === "string" ? noteHtmlOrText : "";
    const resolvedKind =
        kind === "html" || kind === "text"
            ? kind
            : HTML_TAG_RE.test(body)
                ? "html"
                : "text";

    const payloadJson = JSON.stringify({
        v: 1,
        title: safeTitle,
        kind: resolvedKind,
        body,
    });

    const encrypt = typeof encryptFn === "function" ? encryptFn : defaultEncrypt;
    const loadAssets = typeof loadAssetsFn === "function" ? loadAssetsFn : defaultLoadBrowserAssets;

    const [ciphertext, assets] = await Promise.all([
        Promise.resolve().then(() => encrypt(payloadJson, passphrase)),
        Promise.resolve().then(() => loadAssets()),
    ]);

    const html = buildDeadDropHtml({
        title: safeTitle,
        ciphertext,
        cryptoWasmB64: assets && assets.cryptoWasmB64,
        wasiShimJs: assets && assets.wasiShimJs,
        cryptoJs: assets && assets.cryptoJs,
        createdIso: createdIso || new Date().toISOString(),
    });

    const cleanBase = sanitizeName(safeTitle).replace(/\.html?$/i, "") || "note";
    const filename = `${cleanBase}-deaddrop.html`;

    return { filename, html };
}
