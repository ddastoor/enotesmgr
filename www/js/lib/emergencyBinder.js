// Multi-Note Encrypted Emergency Family Binder (.html) generator for eNotesMgr
// (Phase 6 Wave A #22).
// Reuses eNotesMgr's audited Argon2id + XSalsa20-Poly1305 WASM/WASI offline
// bundler and strict DEAD_DROP_CSP with zero external CDNs and zero innerHTML.
// Pure ESM, compatible with modern browsers and Node 22.

import { sanitizeName } from "./noteExport.js";
import { isSensitiveContent } from "./sensitiveNote.js";
import {
    DEAD_DROP_CSP,
    validateDeadDropPassphrase,
    escapeHtml,
    safeJsonForScript,
    bytesToBase64,
    transformWasiShimToBody,
    transformCryptoJsToBody,
    defaultLoadBrowserAssets,
    defaultEncrypt,
} from "./deadDrop.js";

export const EMERGENCY_BINDER_FORMAT = "enotesmgr-emergency-binder-v1";
export const EMERGENCY_BINDER_CSP = DEAD_DROP_CSP;

function isEntryMarkedSensitive(entry) {
    if (!entry || typeof entry !== "object") return false;
    if (entry.sensitive === true) return true;
    const meta = entry.meta || entry.appProperties || null;
    return Boolean(meta && meta.Sensitive === "yes");
}

function isEntryBinaryUpload(entry) {
    if (!entry || typeof entry !== "object") return false;
    const meta = entry.meta || entry.appProperties || null;
    if (!meta) return false;
    if (typeof meta.FileType === "string" && meta.FileType !== "" && meta.FileType !== "richtext") {
        return true;
    }
    if (meta.CreationMethod === "upload") return true;
    return false;
}

function getRamText(ramNoteTexts, noteId) {
    if (!ramNoteTexts || typeof noteId !== "string" || !noteId) return null;
    if (ramNoteTexts instanceof Map) {
        const val = ramNoteTexts.get(noteId);
        return typeof val === "string" ? val : null;
    }
    if (typeof ramNoteTexts === "object" && Object.prototype.hasOwnProperty.call(ramNoteTexts, noteId)) {
        const val = ramNoteTexts[noteId];
        return typeof val === "string" ? val : null;
    }
    return null;
}

function getTagsForNote(settingsJson, noteId) {
    const map =
        settingsJson &&
        typeof settingsJson === "object" &&
        settingsJson.note_tags &&
        typeof settingsJson.note_tags === "object" &&
        !Array.isArray(settingsJson.note_tags)
            ? settingsJson.note_tags
            : null;
    if (!map || !Object.prototype.hasOwnProperty.call(map, noteId)) return [];
    const raw = map[noteId];
    if (!Array.isArray(raw)) return [];
    const out = [];
    const seen = new Set();
    for (const t of raw) {
        if (typeof t !== "string") continue;
        const clean = t.trim();
        if (!clean) continue;
        const key = clean.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(clean);
    }
    return out;
}

function toOptionalIdSet(selectedIds) {
    if (selectedIds === null || selectedIds === undefined) return null;
    if (selectedIds instanceof Set) return selectedIds;
    if (typeof selectedIds[Symbol.iterator] === "function") {
        return new Set(selectedIds);
    }
    return null;
}

/**
 * Collect normal rich-text notes eligible for an Emergency Family Binder.
 * Strictly skips locked/marked Sensitive Notes and binary file uploads.
 * Supports optional filtering by Tag AND/OR an explicit set of `selectedIds`.
 *
 * @param {{
 *   entries?: Array<object>,
 *   settingsJson?: object|null,
 *   ramNoteTexts?: Map<string, string>|Record<string, string>|null,
 *   selectedTag?: string|null,
 *   selectedIds?: Set<string>|Iterable<string>|null
 * }} [params]
 * @returns {Array<{ id: string, name: string, tags: string[], html: string }>}
 */
export function collectEligibleBinderNotes({
    entries = [],
    settingsJson = null,
    ramNoteTexts = null,
    selectedTag = null,
    selectedIds = null,
} = {}) {
    const tagNeedle =
        typeof selectedTag === "string" && selectedTag.trim()
            ? selectedTag.trim().toLowerCase()
            : null;
    const idSet = toOptionalIdSet(selectedIds);

    const eligible = [];
    for (const entry of Array.isArray(entries) ? entries : []) {
        if (!entry || typeof entry.id !== "string" || !entry.id) continue;
        if (isEntryMarkedSensitive(entry)) continue;
        if (isEntryBinaryUpload(entry)) continue;

        const html = getRamText(ramNoteTexts, entry.id);
        if (typeof html !== "string") continue;
        if (isSensitiveContent(html)) continue;
        if (html.trimStart().startsWith("data:")) continue;

        const tags = getTagsForNote(settingsJson, entry.id);
        if (tagNeedle && !tags.some((t) => t.toLowerCase() === tagNeedle)) continue;
        if (idSet !== null && !idSet.has(entry.id)) continue;

        eligible.push({
            id: entry.id,
            name: typeof entry.name === "string" && entry.name.trim() ? entry.name.trim() : "Untitled",
            tags,
            html,
        });
    }

    eligible.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
    return eligible;
}

function normalizeWasmBase64(wasmBytes, cryptoWasmB64) {
    if (typeof cryptoWasmB64 === "string" && cryptoWasmB64.trim()) {
        return cryptoWasmB64.trim();
    }
    if (wasmBytes instanceof Uint8Array) {
        return bytesToBase64(wasmBytes);
    }
    if (ArrayBuffer.isView(wasmBytes)) {
        return bytesToBase64(new Uint8Array(wasmBytes.buffer, wasmBytes.byteOffset, wasmBytes.byteLength));
    }
    if (wasmBytes instanceof ArrayBuffer) {
        return bytesToBase64(new Uint8Array(wasmBytes));
    }
    if (typeof wasmBytes === "string" && wasmBytes.trim()) {
        return wasmBytes.trim();
    }
    return "";
}

const BINDER_CSS = `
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
  padding: 20px 16px;
}
.card {
  width: 100%;
  max-width: 1040px;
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
  font-weight: 700;
  letter-spacing: 0.03em;
  color: var(--accent);
  background: var(--surface);
  padding: 4px 10px;
  border-radius: 999px;
  margin-bottom: 10px;
}
h1 { margin: 0 0 6px; font-size: 22px; line-height: 1.3; word-break: break-word; }
.meta { margin: 0 0 18px; font-size: 13px; color: var(--muted); }
.unlock-form { display: flex; flex-direction: column; gap: 12px; max-width: 520px; }
label { font-size: 14px; font-weight: 600; }
.input-row { display: flex; gap: 8px; }
input[type="password"], input[type="text"], input[type="search"] {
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
.binder-topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding-bottom: 14px;
  margin-bottom: 16px;
  border-bottom: 1px solid var(--border);
}
.binder-topbar-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.binder-layout {
  display: grid;
  grid-template-columns: minmax(220px, 280px) minmax(0, 1fr);
  gap: 18px;
  align-items: start;
}
@media (max-width: 720px) {
  .binder-layout { grid-template-columns: 1fr; }
}
.binder-sidebar {
  display: flex;
  flex-direction: column;
  gap: 10px;
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 12px;
  background: var(--bg);
}
.binder-note-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 60vh;
  overflow-y: auto;
}
.binder-nav-item {
  width: 100%;
  text-align: left;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--card);
  border: 1px solid var(--border);
  color: var(--fg);
  font-weight: 600;
  font-size: 14px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.binder-nav-item.is-active {
  background: var(--accent);
  color: var(--accent-fg);
  border-color: var(--accent);
}
.binder-nav-tags { display: flex; flex-wrap: wrap; gap: 4px; }
.binder-tag-pill {
  display: inline-block;
  font-size: 11px;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--surface);
  color: var(--muted);
}
.binder-nav-item.is-active .binder-tag-pill {
  background: rgba(255, 255, 255, 0.2);
  color: var(--accent-fg);
}
.binder-reader {
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px;
  min-height: 240px;
  background: var(--card);
}
.binder-note-title { margin: 0 0 8px; font-size: 20px; }
.binder-note-tags { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }
.viewer-content { font-size: 15.5px; line-height: 1.6; word-break: break-word; }
.viewer-content img { max-width: 100%; height: auto; border-radius: 8px; }
.viewer-content audio { display: block; margin: 8px 0; max-width: 100%; }
.viewer-content table { border-collapse: collapse; width: 100%; margin: 8px 0; }
.viewer-content th, .viewer-content td { border: 1px solid var(--border); padding: 6px 8px; text-align: left; }
.plain-text { margin: 0; white-space: pre-wrap; font-family: inherit; font-size: 15px; line-height: 1.6; }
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
.binder-empty { font-size: 13.5px; color: var(--muted); padding: 10px 4px; }
.binder-print-all { display: none; }
.footer { margin-top: 20px; font-size: 12px; color: var(--muted); }
@media print {
  body { background: #ffffff; color: #000000; padding: 0; }
  .card { box-shadow: none; border: 0; max-width: 100%; padding: 0; }
  #unlock-view, .binder-topbar, .binder-layout, .footer { display: none !important; }
  .binder-print-all { display: block !important; }
  .binder-print-section { page-break-inside: avoid; margin-bottom: 24px; padding-bottom: 16px; border-bottom: 1px solid #cccccc; }
  .secret-mask { filter: none !important; }
}
`;

function buildBinderControllerJs({ ciphertext, cryptoWasmB64, wasiShimJs, cryptoJs }) {
    const wasiBody = transformWasiShimToBody(wasiShimJs);
    const cryptoBody = transformCryptoJsToBody(cryptoJs);

    return `(function () {
"use strict";
const BINDER_CIPHERTEXT = ${safeJsonForScript(ciphertext)};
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
  "a", "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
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
const SAFE_HREF_PROTOS = new Set(["https:", "http:", "mailto:", "tel:"]);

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

function parseSafeHref(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (!SAFE_HREF_PROTOS.has(parsed.protocol)) return null;
    return parsed.href;
  } catch (_) {
    return null;
  }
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

  if (tag === "a") {
    const safeHref = parseSafeHref(node.getAttribute("href"));
    if (!safeHref) {
      appendSanitized(node, targetParent, targetDoc);
      return;
    }
    const a = targetDoc.createElement("a");
    a.setAttribute("href", safeHref);
    a.setAttribute("rel", "noopener noreferrer");
    a.setAttribute("target", "_blank");
    appendSanitized(node, a, targetDoc);
    targetParent.appendChild(a);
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

function renderSanitizedHtml(container, rawHtml) {
  while (container.firstChild) container.removeChild(container.firstChild);
  const text = typeof rawHtml === "string" ? rawHtml : "";
  if (typeof DOMParser === "function" && /<[a-zA-Z]/.test(text)) {
    const doc = new DOMParser().parseFromString(text, "text/html");
    if (doc && doc.body) {
      const frag = document.createDocumentFragment();
      appendSanitized(doc.body, frag, document);
      container.appendChild(frag);
      return;
    }
  }
  const pre = document.createElement("pre");
  pre.className = "plain-text";
  pre.textContent = text;
  container.appendChild(pre);
}

function extractPlainSearchText(rawHtml) {
  if (typeof rawHtml !== "string") return "";
  if (typeof DOMParser === "function" && /<[a-zA-Z]/.test(rawHtml)) {
    try {
      const doc = new DOMParser().parseFromString(rawHtml, "text/html");
      return ((doc && doc.body && doc.body.textContent) || "").toLowerCase();
    } catch (_) {}
  }
  return rawHtml.toLowerCase();
}

async function decryptEmergencyBinder(passphrase) {
  await __crypto.cryptoReady;
  const raw = __crypto.decryptData(BINDER_CIPHERTEXT, passphrase);
  const parsed = JSON.parse(raw);
  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.format !== ${safeJsonForScript(EMERGENCY_BINDER_FORMAT)} ||
    !Array.isArray(parsed.notes)
  ) {
    throw new Error("Invalid binder format");
  }
  return parsed;
}

globalThis.__ENOTESMGR_EMERGENCY_BINDER__ = Object.freeze({
  decrypt: decryptEmergencyBinder,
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
  const countBadge = document.getElementById("binder-count-badge");
  const searchInput = document.getElementById("binder-search");
  const listEl = document.getElementById("binder-note-list");
  const noteTitleEl = document.getElementById("binder-note-title");
  const noteTagsEl = document.getElementById("binder-note-tags");
  const noteContentEl = document.getElementById("binder-note-content");
  const printAllEl = document.getElementById("binder-print-all");
  const printBtn = document.getElementById("print-binder-btn");
  const lockBtn = document.getElementById("lock-btn");

  if (!form || !input || !submitBtn || !statusEl || !unlockView || !viewerView || !listEl || !noteContentEl) return;

  let binderNotes = [];
  let activeIndex = -1;

  function showError(msg) {
    statusEl.textContent = msg;
    statusEl.classList.remove("hidden");
  }
  function clearError() {
    statusEl.textContent = "";
    statusEl.classList.add("hidden");
  }
  function clearChildren(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function renderSelectedNote(idx) {
    activeIndex = idx;
    const note = binderNotes[idx] || null;
    clearChildren(noteTagsEl);
    clearChildren(noteContentEl);
    if (!note) {
      if (noteTitleEl) noteTitleEl.textContent = "";
      return;
    }
    if (noteTitleEl) noteTitleEl.textContent = note.name || "Untitled";
    if (noteTagsEl && Array.isArray(note.tags)) {
      for (const t of note.tags) {
        const pill = document.createElement("span");
        pill.className = "binder-tag-pill";
        pill.textContent = t;
        noteTagsEl.appendChild(pill);
      }
    }
    renderSanitizedHtml(noteContentEl, note.html || "");
  }

  function renderSidebarList() {
    clearChildren(listEl);
    const q = searchInput ? searchInput.value.trim().toLowerCase() : "";
    const matching = [];
    for (let i = 0; i < binderNotes.length; i++) {
      const n = binderNotes[i];
      if (!q) {
        matching.push({ note: n, idx: i });
        continue;
      }
      const inName = (n.name || "").toLowerCase().includes(q);
      const inTags = Array.isArray(n.tags) && n.tags.some(function (t) { return String(t).toLowerCase().includes(q); });
      const inBody = (n._plain || "").includes(q);
      if (inName || inTags || inBody) matching.push({ note: n, idx: i });
    }

    if (matching.length === 0) {
      const empty = document.createElement("div");
      empty.className = "binder-empty";
      empty.textContent = "No matching notes in binder.";
      listEl.appendChild(empty);
      renderSelectedNote(-1);
      return;
    }

    if (!matching.some(function (m) { return m.idx === activeIndex; })) {
      activeIndex = matching[0].idx;
    }

    for (const item of matching) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "binder-nav-item" + (item.idx === activeIndex ? " is-active" : "");
      btn.dataset.noteIndex = String(item.idx);

      const titleSpan = document.createElement("span");
      titleSpan.textContent = item.note.name || "Untitled";
      btn.appendChild(titleSpan);

      if (Array.isArray(item.note.tags) && item.note.tags.length > 0) {
        const tagRow = document.createElement("span");
        tagRow.className = "binder-nav-tags";
        for (const t of item.note.tags) {
          const pill = document.createElement("span");
          pill.className = "binder-tag-pill";
          pill.textContent = t;
          tagRow.appendChild(pill);
        }
        btn.appendChild(tagRow);
      }

      btn.addEventListener("click", function () {
        activeIndex = item.idx;
        renderSidebarList();
      });
      listEl.appendChild(btn);
    }

    renderSelectedNote(activeIndex);
  }

  function populatePrintAll() {
    clearChildren(printAllEl);
    for (const note of binderNotes) {
      const sec = document.createElement("section");
      sec.className = "binder-print-section";
      const h2 = document.createElement("h2");
      h2.textContent = note.name || "Untitled";
      sec.appendChild(h2);
      if (Array.isArray(note.tags) && note.tags.length > 0) {
        const p = document.createElement("p");
        p.className = "meta";
        p.textContent = "Tags: " + note.tags.join(", ");
        sec.appendChild(p);
      }
      const bodyDiv = document.createElement("div");
      bodyDiv.className = "viewer-content";
      renderSanitizedHtml(bodyDiv, note.html || "");
      sec.appendChild(bodyDiv);
      printAllEl.appendChild(sec);
    }
  }

  function lockAndClear() {
    binderNotes = [];
    activeIndex = -1;
    clearChildren(listEl);
    clearChildren(noteTagsEl);
    clearChildren(noteContentEl);
    clearChildren(printAllEl);
    if (noteTitleEl) noteTitleEl.textContent = "";
    if (searchInput) searchInput.value = "";
    input.value = "";
    input.type = "password";
    if (toggleBtn) toggleBtn.textContent = "Show";
    clearError();
    viewerView.classList.add("hidden");
    unlockView.classList.remove("hidden");
    input.focus();
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      toggleBtn.textContent = hidden ? "Hide" : "Show";
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", renderSidebarList);
  }

  if (printBtn) {
    printBtn.addEventListener("click", function () {
      populatePrintAll();
      window.addEventListener("afterprint", function () {
        clearChildren(printAllEl);
      }, { once: true });
      try { window.print(); } catch (_) { clearChildren(printAllEl); }
    });
  }

  if (lockBtn) {
    lockBtn.addEventListener("click", lockAndClear);
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    clearError();
    const pass = input.value;
    if (!pass) {
      showError("Please enter the emergency passphrase.");
      return;
    }
    submitBtn.disabled = true;
    try {
      const binder = await decryptEmergencyBinder(pass);
      input.value = "";
      binderNotes = binder.notes.map(function (n) {
        return {
          name: typeof n.name === "string" ? n.name : "Untitled",
          tags: Array.isArray(n.tags) ? n.tags : [],
          html: typeof n.html === "string" ? n.html : "",
          _plain: extractPlainSearchText(n.html || "")
        };
      });
      activeIndex = binderNotes.length > 0 ? 0 : -1;
      if (countBadge) {
        countBadge.textContent = binderNotes.length + " note" + (binderNotes.length === 1 ? "" : "s");
      }
      if (searchInput) searchInput.value = "";
      renderSidebarList();
      unlockView.classList.add("hidden");
      viewerView.classList.remove("hidden");
    } catch (_) {
      showError("Decryption failed. Check the emergency passphrase and try again.");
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
 * Build a self-contained, zero-CDN, strict-CSP offline Emergency Family Binder
 * `.html` string containing multiple normal notes encrypted with Argon2id +
 * XSalsa20-Poly1305 under an emergency passphrase.
 *
 * @param {{
 *   title: string,
 *   notes: Array<{ name: string, tags?: string[], html: string, isSensitive?: boolean }>,
 *   passphrase: string,
 *   wasmBytes?: Uint8Array|ArrayBuffer|string,
 *   cryptoWasmB64?: string,
 *   wasiShimJs?: string,
 *   cryptoJs?: string,
 *   encryptFn?: (plaintext: string, passphrase: string) => string|Promise<string>,
 *   loadAssetsFn?: () => Promise<{ cryptoWasmB64: string, wasiShimJs: string, cryptoJs: string }>,
 *   createdIso?: string
 * }} params
 * @returns {Promise<string>}
 */
export async function buildEmergencyBinderHtml({
    title,
    notes,
    passphrase,
    wasmBytes,
    cryptoWasmB64,
    wasiShimJs,
    cryptoJs,
    encryptFn,
    loadAssetsFn,
    createdIso,
} = {}) {
    const check = validateDeadDropPassphrase(passphrase);
    if (!check.ok) {
        throw new Error(check.reason);
    }
    if (!Array.isArray(notes) || notes.length === 0) {
        throw new Error("Select at least one normal note to include in the Emergency Binder.");
    }

    const sanitizedNotes = [];
    for (const n of notes) {
        if (!n || typeof n !== "object") continue;
        if (n.isSensitive === true) {
            throw new Error("Locked Sensitive Notes cannot be exported into an Emergency Binder.");
        }
        const html = typeof n.html === "string" ? n.html : "";
        if (isSensitiveContent(html)) {
            throw new Error("Locked Sensitive Notes cannot be exported into an Emergency Binder.");
        }
        const tags = Array.isArray(n.tags)
            ? n.tags.filter((t) => typeof t === "string" && t.trim()).map((t) => t.trim())
            : [];
        sanitizedNotes.push({
            name: typeof n.name === "string" && n.name.trim() ? n.name.trim() : "Untitled",
            tags,
            html,
        });
    }
    if (sanitizedNotes.length === 0) {
        throw new Error("Select at least one normal note to include in the Emergency Binder.");
    }

    const safeTitle =
        typeof title === "string" && title.trim()
            ? title.trim()
            : "Family Emergency Binder";
    const createdAt = createdIso || new Date().toISOString();

    const payloadJson = JSON.stringify({
        format: EMERGENCY_BINDER_FORMAT,
        title: safeTitle,
        createdAt,
        notes: sanitizedNotes,
    });

    let resolvedWasmB64 = normalizeWasmBase64(wasmBytes, cryptoWasmB64);
    let resolvedWasi = typeof wasiShimJs === "string" ? wasiShimJs : "";
    let resolvedCrypto = typeof cryptoJs === "string" ? cryptoJs : "";

    if (!resolvedWasmB64 || !resolvedWasi || !resolvedCrypto) {
        const loader = typeof loadAssetsFn === "function" ? loadAssetsFn : defaultLoadBrowserAssets;
        const loaded = await loader();
        if (!resolvedWasmB64) resolvedWasmB64 = loaded && loaded.cryptoWasmB64 ? loaded.cryptoWasmB64 : "";
        if (!resolvedWasi) resolvedWasi = loaded && loaded.wasiShimJs ? loaded.wasiShimJs : "";
        if (!resolvedCrypto) resolvedCrypto = loaded && loaded.cryptoJs ? loaded.cryptoJs : "";
    }

    if (!resolvedWasmB64 || !resolvedWasi || !resolvedCrypto) {
        throw new Error("Missing embedded WASM/WASI crypto assets for Emergency Binder HTML.");
    }

    const encrypt = typeof encryptFn === "function" ? encryptFn : defaultEncrypt;
    const ciphertext = await Promise.resolve().then(() => encrypt(payloadJson, passphrase));
    if (typeof ciphertext !== "string" || !ciphertext.trim()) {
        throw new Error("Emergency Binder encryption failed.");
    }

    const escapedTitle = escapeHtml(safeTitle);
    const metaText = `Offline encrypted binder (${sanitizedNotes.length} note${sanitizedNotes.length === 1 ? "" : "s"}) created ${createdAt} with eNotesMgr.`;
    const scriptBody = buildBinderControllerJs({
        ciphertext: ciphertext.trim(),
        cryptoWasmB64: resolvedWasmB64.trim(),
        wasiShimJs: resolvedWasi,
        cryptoJs: resolvedCrypto,
    });

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="${DEAD_DROP_CSP}" />
<title>${escapedTitle} — eNotesMgr Emergency Binder</title>
<style>${BINDER_CSS}</style>
</head>
<body>
<main class="card">
  <span class="badge">eNotesMgr Offline Emergency Family Binder</span>
  <h1>${escapedTitle}</h1>
  <p class="meta">${escapeHtml(metaText)}</p>
  <section id="unlock-view">
    <form id="unlock-form" class="unlock-form" autocomplete="off">
      <label for="passphrase-input">Emergency Passphrase</label>
      <div class="input-row">
        <input id="passphrase-input" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Enter emergency passphrase to unlock binder" required />
        <button id="toggle-btn" type="button" class="btn-tonal">Show</button>
      </div>
      <div>
        <button id="decrypt-btn" type="submit" class="btn-primary">Unlock Emergency Binder</button>
      </div>
    </form>
    <div id="status-msg" class="status hidden" role="alert" aria-live="polite"></div>
  </section>
  <section id="viewer-view" class="hidden">
    <div class="binder-topbar">
      <div>
        <strong>Unlocked Binder</strong>
        <span id="binder-count-badge" class="badge" style="margin:0 0 0 8px;"></span>
      </div>
      <div class="binder-topbar-actions">
        <button id="print-binder-btn" type="button" class="btn-tonal">Print Binder</button>
        <button id="lock-btn" type="button" class="btn-primary">Lock / Clear</button>
      </div>
    </div>
    <div class="binder-layout">
      <aside class="binder-sidebar" aria-label="Binder notes">
        <input id="binder-search" type="search" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Filter binder notes..." aria-label="Filter binder notes" />
        <div id="binder-note-list" class="binder-note-list" role="list"></div>
      </aside>
      <article class="binder-reader">
        <h2 id="binder-note-title" class="binder-note-title"></h2>
        <div id="binder-note-tags" class="binder-note-tags"></div>
        <div id="binder-note-content" class="viewer-content"></div>
      </article>
    </div>
    <div id="binder-print-all" class="binder-print-all"></div>
  </section>
  <p class="footer">Decrypts locally in your browser using Argon2id + XSalsa20-Poly1305. No network requests are ever made.</p>
</main>
<script>
${scriptBody}
</script>
</body>
</html>`;
}

/**
 * High-level helper returning `{ filename, html, noteCount }` for downloading
 * an Emergency Family Binder `.html` file.
 *
 * @param {object} params
 * @returns {Promise<{ filename: string, html: string, noteCount: number }>}
 */
export async function createEmergencyBinderFile(params = {}) {
    const safeTitle =
        typeof params.title === "string" && params.title.trim()
            ? params.title.trim()
            : "Family Emergency Binder";
    const html = await buildEmergencyBinderHtml({ ...params, title: safeTitle });
    const cleanBase = sanitizeName(safeTitle)
        .replace(/\.html?$/i, "")
        .replace(/\s+/g, "-")
        .replace(/-+/g, "-")
        .replace(/^-|-$/g, "") || "emergency-binder";
    const filename = `${cleanBase}-emergency-binder.html`;
    return {
        filename,
        html,
        noteCount: Array.isArray(params.notes) ? params.notes.length : 0,
    };
}
