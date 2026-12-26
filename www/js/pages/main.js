import { navigate, logout, applyTheme } from "../app.js";
import {
    state,
    filePassword,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
    MAX_FAILED_TOTP_ATTEMPTS,
} from "../state.js";
import {
    listChildren,
    listChildrenForSync,
    downloadText,
    createTextFile,
    updateTextFile,
    renameFile,
    deleteFile,
    findChild,
    findChildren,
    getUserInfo,
} from "../drive.js";
import { ensureFolders } from "../flow.js";
import { requestAccessTokenWithHint } from "../lib/google.js";
import { encryptData, encryptVerified, decryptData } from "../crypto/crypto.js";
import {
    withStatus,
    flashStatus,
    showAlert,
    showPrompt,
    showConfirm,
    showYesNo,
    buildModal,
    showPasswordPrompt,
    showTotpPrompt,
} from "../lib/dialogs.js";
import { nowStamp } from "../lib/meta.js";
import { detectFileType } from "../lib/fileType.js";
import { buildNoteExport } from "../lib/noteExport.js";
import { showNoteSearch } from "../lib/searchDialog.js";
import { isSensitiveContent, wrapSensitive, unwrapSensitive } from "../lib/sensitiveNote.js";
import {
    getTrustedDeviceMeta,
    forgetDevice,
    readDecryptedManifest,
    readCachedEntryCipher,
    syncVaultFromDrive,
    cacheUpsertedNote,
    cacheRenamedNote,
    cacheDeletedNote,
    recordFailedTotpAttempt,
    resetFailedTotpAttempts,
} from "../lib/localVault.js";
import { verifyTotp } from "../lib/totp.js";
import { openMenu } from "./menu.js";

// --- page-local state --------------------------------------------------------
let entries = [];          // [{id, name, meta, ...}] sorted alphabetically
let current = null;        // {id, name, meta, sensitive, notePassword, cached?, localKey?} or null (dummy); see note-meta-data.md
// A sensitive note (see instructions/sensitive-notes.md) is sensitive from the
// moment it is created and stays so. While it is the open note it has
// sensitive: true and notePassword: its own extra password (needed to save it
// again). The password is dropped when another note is opened and when the page
// is left (teardown: settings, logout, session timeout).
let dirty = false;
let editMode = false;
// The dropdown value of the note that is actually on screen ("" = none). When
// opening a sensitive note is aborted, the dropdown goes back to this.
let shownSelection = "";
// SHA-256 (hex) and clean HTML snapshot of the loaded/saved richtext note's
// content, used to detect true unsaved changes, skip no-op Saves, and perform
// instant in-memory reverts without hitting Drive.
let savedContentHash = null;
let savedContentHtml = null;
let cachedManifest = null;
let keydownHandler = null;
let beforeUnloadHandler = null;
let popStateHandler = null;
let hasUnsavedHistoryEntry = false;
let reconcileTimer = null;
let handlingPopState = false;
let connecting = false;

const isMobile = () => window.matchMedia("(max-width: 768px)").matches;

// SHA-256 of a string as a lowercase hex digest (Web Crypto; secure-context).
async function sha256Hex(str) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
    return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Snapshot the current editor content's hash as the "last saved" baseline, so a
// later Save can be skipped when nothing changed. Computed from the exact same
// serialization (readEditorContent) that Save uses, so an unchanged note hashes
// identically and the Save becomes a no-op.
async function snapshotContentHash() {
    savedContentHash = await sha256Hex(readEditorContent());
}

// --- note metadata -----------------------------------------------------------
// A note entry's metadata (DateTimeCreated/DateTimeModified/CreationMethod/
// FileType) is stored as Drive custom file properties (appProperties), NOT in the
// file contents - the encrypted file holds only the actual note content. See
// instructions/note-meta-data.md. nowStamp() lives in ../lib/meta.js.
//
// Legacy fallback: notes written before this change embedded the metadata in the
// content as a "[metadata begin]...[metadata end]" section followed by one
// newline. parseNote() below reads that old layout when a file has no
// appProperties; such notes migrate to appProperties the next time they're saved.
const META_BEGIN = "[metadata begin]";
const META_END = "[metadata end]";

// Strip a trailing extension from a user-entered filename ('mynote.txt' -> 'mynote').
function stripExtension(name) {
    return name.replace(/\.[^.]+$/, "");
}

// Parse a legacy decrypted note entry (metadata embedded in the content) into
// { meta, content }. Only used as a fallback for notes that have no appProperties
// metadata; the oldest files have no metadata section at all, so we infer it.
function parseNote(text) {
    const beginIdx = text.indexOf(META_BEGIN);
    const endIdx = text.indexOf(META_END);
    if (beginIdx === -1 || endIdx === -1 || endIdx < beginIdx) {
        return { meta: inferLegacyMeta(text), content: text };
    }
    const meta = {};
    text.slice(beginIdx + META_BEGIN.length, endIdx).split("\n").forEach((line) => {
        const eq = line.indexOf("=");
        if (eq === -1) return;
        const key = line.slice(0, eq).trim();
        if (key) meta[key] = line.slice(eq + 1).trim();
    });
    // Content follows [metadata end] and exactly one newline.
    let rest = text.slice(endIdx + META_END.length);
    if (rest.startsWith("\r\n")) rest = rest.slice(2);
    else if (rest.startsWith("\n")) rest = rest.slice(1);
    return { meta, content: rest };
}

// Derive metadata for a legacy file that has no embedded metadata section.
function inferLegacyMeta(text) {
    const t = text.trimStart();
    const fileType = t.startsWith("data:image/") ? "image"
        : t.startsWith("data:audio/") ? "audio"
        : "richtext";
    return {
        DateTimeCreated: "",
        DateTimeModified: "",
        CreationMethod: fileType === "richtext" ? "new" : "upload",
        FileType: fileType,
    };
}

const isMediaType = (meta) => meta && meta.FileType !== "richtext";

// Display content using the right control per the FileType metadata key.
//   image / audio -> their media viewer (contents rendered)
//   any other UPLOADED file (a detected non-media MIME type, or "UNKNOWN") ->
//     a "Download this note to view" message; contents are NOT rendered.
//   everything else (richtext) -> the rich text editor.
function displayNote(meta, content) {
    const ft = meta && meta.FileType;
    if (ft === "image" || ft === "audio") {
        showMedia(content, ft);
    } else if (meta && meta.CreationMethod === "upload") {
        showUndisplayable();
    } else {
        showEditor(content);
    }
}

// --- render ------------------------------------------------------------------
export function render(container) {
    container.innerHTML = `
        <div class="page main-page">
            <header class="app-header">
                <div class="header-top">
                    <h1 class="brand-title gradient">eNotesMgr</h1>
                    <div class="header-actions">
                        <button id="btn-settings" class="icon-btn" title="Settings">⚙️</button>
                        <button id="btn-more" class="icon-btn" title="More options">☰</button>
                        <button id="btn-logout" class="icon-btn" title="Logout" aria-label="Logout"><svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor" aria-hidden="true"><path d="M5 11H13V13H5V16L0 12L5 8V11ZM3.99927 18H6.70835C8.11862 19.2447 9.97111 20 12 20C16.4183 20 20 16.4183 20 12C20 7.58172 16.4183 4 12 4C9.97111 4 8.11862 4.75527 6.70835 6H3.99927C5.82368 3.57111 8.72836 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22C8.72836 22 5.82368 20.4289 3.99927 18Z"/></svg></button>
                    </div>
                </div>
                <div id="username" class="username"></div>
                <div id="fullname" class="fullname"></div>
                <div id="kbd-hint" class="kbd-hint">(? for keyboard shortcuts)</div>
            </header>

            <div id="offline-bar" class="offline-bar" hidden>
                <span id="offline-sync-status" class="offline-sync-status"></span>
                <button id="btn-connect-sync" class="btn btn-filled btn-connect-sync" type="button">Connect &amp; Sync Google</button>
            </div>

            <section class="toolbar glass">
                <select id="file-select" class="file-select" title="Select a note"></select>
                <button id="tb-search" class="btn btn-tonal tb-search" title="Search notes" aria-label="Search notes"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg></button>
                <button id="tb-refresh" class="btn btn-tonal" title="Refresh the current note" aria-label="Refresh">↻</button>
                <button id="tb-new" class="btn btn-tonal" title="Create a new note">New</button>
                <button id="tb-upload" class="btn btn-tonal" title="Upload">↑U</button>
                <button id="tb-download" class="btn btn-tonal" title="Download">↓D</button>
                <button id="tb-save" class="btn btn-filled" title="Save the current note">Save</button>
                <button id="tb-rename" class="btn btn-tonal" title="Rename the current note">Rename</button>
                <button id="tb-new-sensitive" class="btn btn-tonal tb-sensitive" title="Create a new SENSITIVE note (protected by an extra password of its own)" aria-label="New sensitive note"><svg class="lock-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10.5" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg><span>New</span></button>
                <button id="tb-upload-sensitive" class="btn btn-tonal tb-sensitive" title="Upload a file as a SENSITIVE note (protected by an extra password of its own)" aria-label="Upload a sensitive file"><svg class="lock-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10.5" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg><span>↑U</span></button>
                <button id="tb-delete" class="btn btn-danger" title="Delete the current note">Delete</button>
            </section>

            <section class="note-area">
                <div id="editor-wrap" class="editor-wrap is-readonly">
                    <div class="editor-toolbar">
                        <button id="btn-edit-toggle" class="edit-toggle-btn" type="button" aria-pressed="false" title="Toggle Read-Only / Edit mode (E)">🔒 Read-Only · Edit</button>
                        <div class="editor-format-controls" id="editor-format-controls" hidden>
                            <button data-cmd="undo" class="fmt-btn fmt-btn-compact" title="Undo" type="button">↶</button>
                            <button data-cmd="redo" class="fmt-btn fmt-btn-compact" title="Redo" type="button">↷</button>
                            <button data-cmd="bold" class="fmt-btn" title="Bold" type="button"><b>B</b></button>
                            <button data-cmd="italic" class="fmt-btn" title="Italic" type="button"><i>I</i></button>
                            <button data-cmd="underline" class="fmt-btn" title="Underline" type="button"><u>U</u></button>
                            <button id="ins-image" class="fmt-btn" title="Insert Image from local device" type="button">🖼️</button>
                            <button id="ins-audio" class="fmt-btn" title="Insert Audio from local device" type="button">🔊</button>
                        </div>
                    </div>
                    <!-- spellcheck off: browser "enhanced" / cloud spell checkers
                         (Chrome, Edge) send the typed text to their servers. -->
                    <div id="editor" class="editor is-readonly" contenteditable="false" spellcheck="false"
                         data-placeholder="Write your note here..."></div>
                </div>
                <div id="media-viewer" class="media-viewer" hidden></div>
            </section>
        </div>

        <input id="hidden-upload" type="file" hidden />
        <input id="hidden-upload-sensitive" type="file" hidden />
        <input id="hidden-ins-image" type="file" accept="image/*" hidden />
        <input id="hidden-ins-audio" type="file" accept="audio/*" hidden />`;

    container.querySelector("#username").textContent = state.username || "";
    container.querySelector("#fullname").textContent = state.fullName || "";

    // Header buttons
    container.querySelector("#btn-settings").addEventListener("click", async () => {
        if (!(await confirmLeaveIfDirty("You have unsaved changes. Save before opening Settings?"))) return;
        navigate("settings");
    });
    container.querySelector("#btn-more").addEventListener("click", () =>
        openMenu({
            confirmLeave: () => confirmLeaveIfDirty("You have unsaved changes. Save before leaving this note?"),
        })
    );
    container.querySelector("#btn-logout").addEventListener("click", async () => {
        if (!(await confirmLeaveIfDirty("You have unsaved changes. Save before logging out?"))) return;
        logout();
    });

    // Offline banner button
    container.querySelector("#btn-connect-sync").addEventListener("click", onConnectAndSync);

    // Per-note Read-Only / Edit mode toggle
    container.querySelector("#btn-edit-toggle").addEventListener("click", onToggleEdit);

    // Toolbar buttons
    container.querySelector("#tb-refresh").addEventListener("click", onRefresh);
    container.querySelector("#tb-new").addEventListener("click", onNew);
    container.querySelector("#tb-upload").addEventListener("click", () => {
        if (state.mode === "offline") return;
        container.querySelector("#hidden-upload").click();
    });
    container.querySelector("#tb-download").addEventListener("click", onDownload);
    container.querySelector("#tb-save").addEventListener("click", onSave);
    container.querySelector("#tb-rename").addEventListener("click", onRename);
    container.querySelector("#tb-new-sensitive").addEventListener("click", onNewSensitive);
    container.querySelector("#tb-upload-sensitive").addEventListener("click", () => {
        if (state.mode === "offline") return;
        container.querySelector("#hidden-upload-sensitive").click();
    });
    container.querySelector("#tb-delete").addEventListener("click", onDelete);

    container.querySelector("#file-select").addEventListener("change", onSelectChange);
    container.querySelector("#tb-search").addEventListener("click", onSearch);

    // Editor format buttons (Edit mode only)
    container.querySelectorAll(".editor-toolbar [data-cmd]").forEach((btn) => {
        btn.addEventListener("mousedown", (e) => {
            e.preventDefault(); // keep selection in editor
            if (!editMode) return;
            document.execCommand(btn.dataset.cmd, false, null);
            markDirty();
        });
    });
    container.querySelector("#ins-image").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        container.querySelector("#hidden-ins-image").click();
    });
    container.querySelector("#ins-audio").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        container.querySelector("#hidden-ins-audio").click();
    });

    container.querySelector("#editor").addEventListener("input", markDirty);

    // Intercept pasted images (e.g. screenshots) so they get wrapped in the same
    // .media-embed structure (with the ✕ delete button) as the Insert Image
    // button, instead of the browser's bare <img>.
    container.querySelector("#editor").addEventListener("paste", onEditorPaste);

    // Keyboard undo/redo. Routed through the same execCommand the toolbar
    // Undo/Redo buttons use, so the keyboard and buttons share one history.
    // Ctrl/Cmd+Z = undo, Ctrl/Cmd+Y or Ctrl/Cmd+Shift+Z = redo.
    container.querySelector("#editor").addEventListener("keydown", (e) => {
        if (!editMode) return;
        if (!(e.ctrlKey || e.metaKey)) return;
        const k = e.key.toLowerCase();
        if (k === "z" && !e.shiftKey) {
            e.preventDefault();
            document.execCommand("undo");
            markDirty();
        } else if (k === "y" || (k === "z" && e.shiftKey)) {
            e.preventDefault();
            document.execCommand("redo");
            markDirty();
        }
    });

    // On PC, let the user click an embedded image/audio to select it and then
    // remove it with Delete / Backspace (Edit mode only).
    if (!isMobile()) wireEmbedSelection(container.querySelector("#editor"));

    // Hidden file inputs
    container.querySelector("#hidden-upload").addEventListener("change", onUploadFile);
    container.querySelector("#hidden-upload-sensitive").addEventListener("change", onUploadSensitiveFile);
    container.querySelector("#hidden-ins-image").addEventListener("change", onInsertImage);
    container.querySelector("#hidden-ins-audio").addEventListener("change", onInsertAudio);

    // Browser tab close / reload guard (only while editing with unsaved changes).
    beforeUnloadHandler = (e) => {
        if (current && editMode && dirty) {
            e.preventDefault();
            e.returnValue = "";
        }
    };
    window.addEventListener("beforeunload", beforeUnloadHandler);

    // Phone Back / swipe-back guard while editing with unsaved changes.
    popStateHandler = () => {
        if (!(current && editMode && dirty)) {
            hasUnsavedHistoryEntry = false;
            return;
        }
        try {
            history.pushState({ enotesmgrUnsaved: true }, "");
            hasUnsavedHistoryEntry = true;
        } catch (_) {
            /* ignore */
        }
        if (handlingPopState) return;
        handlingPopState = true;
        confirmLeaveIfDirty("You have unsaved changes. Save before leaving edit mode?")
            .then((proceed) => {
                if (proceed && current && editMode) setEditMode(false);
            })
            .finally(() => {
                handlingPopState = false;
            });
    };
    window.addEventListener("popstate", popStateHandler);

    // Keyboard shortcuts are PC-only (see instructions/UI/keyboard-shortcuts.md).
    if (!isMobile()) {
        keydownHandler = onGlobalKeydown;
        document.addEventListener("keydown", keydownHandler);
    }

    updateOfflineBar();
    setEditMode(false);
    refreshEntries();
}

export function teardown() {
    // Leaving the main page (settings, recovery codes, logout, session timeout):
    // forget the open sensitive note's password and clean up all listeners/state.
    if (current) current.notePassword = null;
    if (keydownHandler) {
        document.removeEventListener("keydown", keydownHandler);
        keydownHandler = null;
    }
    if (beforeUnloadHandler) {
        window.removeEventListener("beforeunload", beforeUnloadHandler);
        beforeUnloadHandler = null;
    }
    if (popStateHandler) {
        window.removeEventListener("popstate", popStateHandler);
        popStateHandler = null;
    }
    if (reconcileTimer) {
        clearTimeout(reconcileTimer);
        reconcileTimer = null;
    }
    current = null;
    entries = [];
    dirty = false;
    editMode = false;
    shownSelection = "";
    savedContentHash = null;
    savedContentHtml = null;
    cachedManifest = null;
    hasUnsavedHistoryEntry = false;
    handlingPopState = false;
    connecting = false;
}

// --- keyboard shortcuts (PC only) --------------------------------------------
// True while a modal/drawer popup is open over the main page; shortcuts are
// suppressed in that case. The transient status spinner (.status-overlay) is
// intentionally not counted as a popup.
function popupOpen() {
    return !!document.querySelector(".modal-backdrop, .drawer-backdrop");
}

function clickToolbar(id) {
    const btn = document.getElementById(id);
    if (btn) btn.click(); // disabled buttons ignore clicks, so state is respected
}

function onGlobalKeydown(e) {
    if (isMobile()) return;
    if (popupOpen()) return; // no shortcuts while another popup is over the page

    const editor = document.getElementById("editor");
    const ae = document.activeElement;
    const inEditor = !!(editor && ae && (ae === editor || editor.contains(ae)));

    const ctrl = e.ctrlKey || e.metaKey;
    const key = e.key.toLowerCase();

    // Escape: drop focus from wherever it is (the rich text editor, a button, a
    // text/dropdown control, ...) back onto the page. Works regardless of current
    // focus. (When a popup is open it handles Escape itself — we returned above.)
    if (e.key === "Escape") {
        e.preventDefault();
        if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
        return;
    }

    // Ctrl+S: Save. Works anywhere, including inside the editor.
    if (ctrl && !e.altKey && key === "s") {
        e.preventDefault();
        clickToolbar("tb-save");
        return;
    }
    // Ctrl+K: open search. Not while typing in the editor.
    if (ctrl && !e.altKey && key === "k") {
        if (inEditor) return;
        e.preventDefault();
        clickToolbar("tb-search");
        return;
    }

    // Alt+N / Alt+U: like the sensitive (padlock) New / Upload buttons. Not in
    // the editor: on a Mac, Option+N / Option+U type accents (ñ, ü) there.
    // Matched on the physical key (e.code), since on a Mac e.key is the accent.
    if (e.altKey && !ctrl && !e.shiftKey && (e.code === "KeyN" || e.code === "KeyU")) {
        if (inEditor) return;
        e.preventDefault();
        clickToolbar(e.code === "KeyN" ? "tb-new-sensitive" : "tb-upload-sensitive");
        return;
    }

    // Remaining shortcuts: single keys, no Ctrl/Alt/Meta, and not in the editor.
    if (ctrl || e.altKey) return;
    if (inEditor) return;

    switch (e.key) {
        case "/": e.preventDefault(); clickToolbar("tb-search"); break;
        case "?": e.preventDefault(); showShortcutsHelp(); break;
        case "e": case "E": {
            const toggle = document.getElementById("btn-edit-toggle");
            const wrap = document.getElementById("editor-wrap");
            if (toggle && !toggle.disabled && !toggle.hidden && (!wrap || !wrap.hidden)) {
                e.preventDefault();
                toggle.click();
            }
            break;
        }
        case "n": case "N": e.preventDefault(); clickToolbar("tb-new"); break;
        case "u": case "U": e.preventDefault(); clickToolbar("tb-upload"); break;
        case "r": case "R": e.preventDefault(); clickToolbar("tb-rename"); break;
        case "d": case "D": e.preventDefault(); clickToolbar("tb-download"); break;
        case "s": case "S": e.preventDefault(); clickToolbar("btn-settings"); break;
        case "m": case "M": e.preventDefault(); clickToolbar("btn-more"); break;
        case "x": case "X": e.preventDefault(); clickToolbar("tb-delete"); break;
        case "q": case "Q": e.preventDefault(); clickToolbar("btn-logout"); break;
    }
}

// '?' help popup listing the main-page keyboard shortcuts.
function showShortcutsHelp() {
    const rows = [
        ["/ &nbsp;or&nbsp; Ctrl + K", "Search notes"],
        ["<kbd>E</kbd>", "Toggle Read-Only / Edit mode"],
        ["Ctrl + S", "Save the current note"],
        ["N", "New note"],
        ["U", "Upload a file"],
        ["Alt + N", "New sensitive note (extra password)"],
        ["Alt + U", "Upload a file as a sensitive note"],
        ["R", "Rename the current note"],
        ["D", "Download the current note"],
        ["X", "Delete the current note"],
        ["S", "Open Settings"],
        ["M", "Open the More options menu"],
        ["Q", "Log out"],
        ["?", "Show this keyboard shortcuts help"],
        ["Esc", "Move focus back to the page"],
    ];
    const body = document.createElement("div");
    body.className = "modal-text";
    body.innerHTML = `<dl class="shortcuts-list">${rows
        .map(([k, d]) => `<div><dt>${k}</dt><dd>${d}</dd></div>`)
        .join("")}</dl>`;
    return buildModal({
        title: "Keyboard shortcuts",
        body,
        buttons: [{ label: "Close", value: true, primary: true, variant: "btn-filled", isCancel: true }],
    });
}

// --- entries / selector ------------------------------------------------------
function sortEntries() {
    entries.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
}

function rebuildSelect(selectedName = "") {
    const sel = document.getElementById("file-select");
    sel.innerHTML = "";
    const dummy = document.createElement("option");
    dummy.value = "";
    dummy.textContent = "";
    sel.appendChild(dummy);
    entries.forEach((e) => {
        const opt = document.createElement("option");
        opt.value = e.name;
        opt.textContent = optionLabel(e);
        sel.appendChild(opt);
    });
    sel.value = selectedName;
    shownSelection = sel.value;
}

// A sensitive note is listed (and shown while open) as its name + a padlock.
function optionLabel(e) {
    return isMarkedSensitive(e.meta) ? `${e.name} \u{1F512}` : e.name;
}

async function refreshEntries(selectedName = "") {
    try {
        if (state.mode === "offline") {
            cachedManifest = await withStatus("Loading...", () => readDecryptedManifest(filePassword()));
            const list = (cachedManifest && Array.isArray(cachedManifest.entries)) ? cachedManifest.entries : [];
            if (cachedManifest && typeof cachedManifest.syncedAt === "number" && !state.lastSyncAt) {
                state.lastSyncAt = cachedManifest.syncedAt;
            }
            entries = list.map((f) => ({
                id: f.id,
                name: f.name,
                meta: f.appProperties || null,
                appProperties: f.appProperties || null,
                cached: f.cached !== false,
                skipReason: f.skipReason || null,
                localKey: f.localKey || null,
            }));
            updateOfflineBar();
        } else {
            const files = await withStatus("Loading...", () => listChildren(state.folders.entries));
            entries = files.map((f) => ({ id: f.id, name: f.name, meta: f.appProperties || null }));
        }
        sortEntries();
        rebuildSelect(selectedName);
        updateButtons();
    } catch (e) {
        console.error(e);
        await showAlert("Could not load your notes.", "Error");
    }
}

async function onSelectChange(e) {
    const sel = e.target;
    const name = sel.value;
    // Switching away from a rich text note with unsaved changes: offer to save
    // or discard first. The dropdown already shows the new pick, so on Cancel -
    // or if the save fails - put it back and stay on the current note with its
    // edits intact. Search selections come through here too.
    if (current && !(await confirmLeaveIfDirty())) {
        sel.value = current.name;
        return;
    }
    if (!name) {
        current = null;
        showEditor("");
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
        shownSelection = "";
        return;
    }
    const entry = entries.find((x) => x.name === name);
    if (entry) {
        const result = await loadNote(entry);
        if (result === "shown") shownSelection = name;
        // Opening a note was aborted (Cancel / wrong password / missing cache)
        // or failed: stay on the note that is on screen (if any), as it was.
        else sel.value = shownSelection;
    }
}

// Open the note-search dialog; if the user picks a note, select it in the
// dropdown and run the normal file-selection flow.
async function onSearch() {
    const chosen = await showNoteSearch(
        entries.map((e) => e.name), // entries are pre-sorted
        new Set(entries.filter((e) => isMarkedSensitive(e.meta)).map((e) => e.name)), // listed with a padlock
    );
    if (!chosen) return;
    const sel = document.getElementById("file-select");
    sel.value = chosen;
    sel.dispatchEvent(new Event("change"));
}

// --- load / save -------------------------------------------------------------
// Returns "shown", "failed" (error shown), or "aborted" (opening a sensitive
// note was cancelled / its password was wrong / it was refused / offline cache
// missing; the note that was open stays exactly as it was).
// A sensitive note asks for its password EVERY time it is loaded: selected in
// the dropdown or via search (even the note already open), and on Refresh.
async function loadNote(entry) {
    try {
        if (state.mode === "offline" && entry.cached === false) {
            const editor = document.getElementById("editor");
            if (editor) editor.innerHTML = "";
            showViewerMessage(
                "This file exceeds the 2 MB offline cache limit. Tap Connect & Sync Google to view or download it."
            );
            const meta = entry.appProperties || entry.meta || {};
            current = {
                id: entry.id,
                name: entry.name,
                meta,
                sensitive: isMarkedSensitive(meta),
                notePassword: null,
                cached: false,
                localKey: entry.localKey || null,
            };
            savedContentHash = null;
            savedContentHtml = null;
            dirty = false;
            disarmUnsavedGuards();
            setEditMode(false);
            return "shown";
        }

        let stored;
        if (state.mode === "offline") {
            const cipher = await withStatus("Loading...", () => readCachedEntryCipher(entry.localKey));
            if (cipher === null) {
                const sel = document.getElementById("file-select");
                if (sel) sel.value = shownSelection;
                await showAlert("Cached note not found. Tap Connect & Sync Google to refresh.", "Offline cache");
                return "aborted";
            }
            stored = await withStatus("Loading...", async () => decryptData(cipher, filePassword()));
        } else {
            stored = await withStatus("Loading...", async () => {
                const cipher = await downloadText(entry.id);
                return decryptData(cipher, filePassword());
            });
        }

        let decrypted = stored;
        let notePassword = null;
        if (isSensitiveContent(stored)) {
            // A sensitive note is still locked with its own password: ask for it.
            const unlocked = await unlockSensitive(entry.name, stored);
            if (!unlocked) return "aborted";
            ({ content: decrypted, password: notePassword } = unlocked);
            // Always shown with its padlock while open (and remembered in its
            // metadata from its next save on), even if the mark was missing.
            if (entry.meta && entry.meta.FileType && !isMarkedSensitive(entry.meta)) {
                entry.meta = { ...entry.meta, Sensitive: "yes" };
                const opt = [...document.getElementById("file-select").options].find((o) => o.value === entry.name);
                if (opt) opt.textContent = optionLabel(entry);
            }
        } else if (isMarkedSensitive(entry.meta)) {
            // Created sensitive, but no longer locked with a note password: it was
            // changed outside the app. Never show (and later save) it as a normal note.
            await showAlert(`"${entry.name}" was created as a sensitive note, but it is no longer locked ` +
                "with its note password - it may have been changed outside eNotesMgr. It was not opened.",
                "Sensitive note");
            return "aborted";
        }
        // Metadata comes from the file's appProperties; the decrypted file is
        // pure content. Fall back to the legacy embedded-metadata layout for
        // notes saved before this change (they have no appProperties).
        const { meta, content } = entry.meta && entry.meta.FileType
            ? { meta: entry.meta, content: decrypted }
            : parseNote(decrypted);
        current = {
            id: entry.id,
            name: entry.name,
            meta,
            sensitive: notePassword !== null,
            notePassword,
            cached: entry.cached !== false,
            localKey: entry.localKey || null,
        };
        displayNote(meta, content);
        if (isMediaType(meta)) {
            savedContentHash = null;
            savedContentHtml = null;
        } else {
            savedContentHtml = content;
            await snapshotContentHash();
        }
        dirty = false;
        disarmUnsavedGuards();
        // Existing rich-text notes always open in Read-Only mode without
        // auto-focusing the editor (prevents accidental edits & mobile keyboard popup).
        setEditMode(false);
        return "shown";
    } catch (e) {
        console.error(e);
        await showAlert("Could not open this note.", "Error");
        return "failed";
    }
}

async function onRefresh() {
    if (!current) return;
    if (!(await confirmLeaveIfDirty("You have unsaved changes. Save before refreshing this note?"))) return;
    const entry = entries.find((x) => x.id === current.id);
    if (entry) await loadNote(entry);
}

// --- sensitive notes (see instructions/sensitive-notes.md) --------------------
// Layers: content -> encrypted with the NOTE password (+ marker) -> encrypted
// with the FILE password (like every note). Opening reverses that.

// Ask for a sensitive note's password - once. Returns { content, password }, or
// null if the user cancels or the password is wrong (the caller then aborts and
// stays on the note that is open). `stored` is the note's text after the
// file-password layer was removed.
async function unlockSensitive(name, stored) {
    const payload = unwrapSensitive(stored);
    if (!payload) throw new Error("Malformed sensitive note");
    const tryOpen = (pwd) => {
        try { return decryptData(payload, pwd); } catch (_) { return null; }
    };
    const pwd = await showPasswordPrompt(`"${name}" is a sensitive note. Enter its password:`, {
        title: "Sensitive note",
        okLabel: "Unlock",
    });
    if (pwd === null) return null;
    const content = await withStatus("Unlocking...", async () => tryOpen(pwd));
    if (content !== null) return { content, password: pwd };
    await flashStatus("Wrong password - the note was not opened.", 1500);
    return null;
}

// What gets encrypted with the file password for `note`: its content as-is, or -
// for a sensitive note - the content locked with the note's own password first
// (verified: it must decrypt back, since nothing else can recover this layer).
// Never falls back to the file password alone for a sensitive note.
function sealContent(content, note) {
    if (!note.sensitive) return content;
    if (!note.notePassword) throw new Error("The sensitive note's password is not available");
    return wrapSensitive(encryptVerified(content, note.notePassword));
}

// Re-fetch an uploaded note from Drive (or local cache in offline mode) and
// return its actual content (both layers removed if sensitive). Used by
// Download, since an upload isn't kept on screen.
async function fetchNoteContent(note) {
    let cipher;
    if (state.mode === "offline") {
        cipher = await readCachedEntryCipher(note.localKey);
        if (cipher === null) throw new Error("Cached note not found");
    } else {
        cipher = await downloadText(note.id);
    }
    const stored = decryptData(cipher, filePassword());
    return isSensitiveContent(stored)
        ? decryptData(unwrapSensitive(stored), note.notePassword)
        : stored;
}

// Sensitive note password rule (it is the only protection of a note exported by
// the export utility, so it can't be trivially short).
function validateNotePassword(pwd) {
    return pwd.length < 8 ? "The password must be at least 8 characters long." : null;
}

// Whether a note's metadata says it was created sensitive (appProperty
// Sensitive = "yes"; absent on every other note). Used for the dropdown mark;
// whether a note is actually locked is decided by its content (the envelope).
function isMarkedSensitive(meta) {
    return !!(meta && meta.Sensitive === "yes");
}

// Ask for the new note's own password (twice). null if cancelled.
function askNewNotePassword(name) {
    return showPasswordPrompt(
        `Choose an extra password for the sensitive note "${name}". It will be asked for every time this note is opened.`,
        {
            title: "New sensitive note",
            okLabel: "Create",
            confirm: true,
            validate: validateNotePassword,
            warning: "Keep this password safe: if you forget it, this note can NOT be recovered " +
                "(recovery codes only restore your master password, not note passwords). " +
                "A note is sensitive for its whole life: this can't be switched off later.",
        });
}

// Create a sensitive note in Drive: the content is locked with the note
// password, then encrypted with the file password like every note, so it is
// never stored without the note password. Then show it like New / Upload do.
async function createSensitiveNote(name, content, meta, notePassword, status) {
    const created = await withStatus(status, async () => {
        const cipher = encryptData(sealContent(content, { sensitive: true, notePassword }), filePassword());
        const res = await createTextFile(name, cipher, state.folders.entries, meta);
        await writeThroughUpsert(res.id, name, meta, cipher);
        return res;
    });
    entries.push({ id: created.id, name, meta });
    sortEntries();
    rebuildSelect(name);
    current = { id: created.id, name, meta, sensitive: true, notePassword };
    displayNote(meta, content);
    if (isMediaType(meta)) {
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
    } else {
        savedContentHtml = "";
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(true);
        document.getElementById("editor").focus();
    }
}

// "New" sensitive rich text note: same as New, plus the note's own password.
async function onNewSensitive() {
    if (state.mode === "offline") return;
    const entered = await showPrompt("Enter a name for the new sensitive note:", { title: "New sensitive note" });
    if (!entered) return;
    const name = stripExtension(entered.trim());
    if (!name) return;
    if (entries.some((e) => e.name === name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    const notePassword = await askNewNotePassword(name);
    if (notePassword === null) return;
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "new",
            FileType: "richtext",
            Sensitive: "yes",
        };
        await createSensitiveNote(name, "", meta, notePassword, "Creating...");
    } catch (e) {
        console.error(e);
        await showAlert("Could not create the note.", "Error");
    }
}

// "Upload" a file as a sensitive note: same as Upload, plus the note's own password.
async function onUploadSensitiveFile(e) {
    const file = e.target.files[0];
    e.target.value = ""; // allow re-selecting same file later
    if (!file || state.mode === "offline") return;

    const fileType = await detectFileType(file);
    if (entries.some((x) => x.name === file.name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    const notePassword = await askNewNotePassword(file.name);
    if (notePassword === null) return;
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const dataUrl = await readFileAsDataURL(file);
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "upload",
            FileType: fileType,
            Sensitive: "yes",
        };
        await createSensitiveNote(file.name, dataUrl, meta, notePassword, "Uploading...");
    } catch (err) {
        console.error(err);
        await showAlert("Could not upload the file.", "Error");
    }
}

// Returns true if it actually wrote to Drive, false if it was a no-op
// (content unchanged) so callers can react (e.g. flash "Nothing to save..").
async function saveCurrentNote() {
    if (!current || isMediaType(current.meta) || state.mode !== "online") return false;
    const content = readEditorContent();
    // Skip the Drive round trip entirely if the content is byte-for-byte what we
    // last loaded/saved (compared via SHA-256 of the content only).
    const hash = await sha256Hex(content);
    if (hash === savedContentHash) {
        savedContentHtml = content;
        dirty = false;
        disarmUnsavedGuards();
        return false;
    }
    // Content changed: encrypt the content alone and update the file's metadata
    // (appProperties) with a refreshed DateTimeModified.
    const meta = { ...current.meta, DateTimeModified: nowStamp() };
    await withStatus("Saving...", async () => {
        // (A sensitive note is locked with its own password first.)
        const cipher = encryptData(sealContent(content, current), filePassword());
        await updateTextFile(current.id, cipher, meta);
        await writeThroughUpsert(current.id, current.name, meta, cipher);
    });
    current.meta = meta;
    const listed = entries.find((x) => x.id === current.id);
    if (listed) listed.meta = meta;
    savedContentHash = hash;
    savedContentHtml = content;
    dirty = false;
    disarmUnsavedGuards();
    return true;
}

async function onSave() {
    if (!current || !editMode || isMediaType(current.meta) || state.mode !== "online") return;
    try {
        const saved = await saveCurrentNote();
        if (!saved) await flashStatus("Nothing to save..", 600);
    } catch (e) {
        console.error(e);
        await showAlert("Could not save this note.", "Error");
    }
    // Stay in Edit mode after Save; move focus out of the rich text editor.
    document.getElementById("editor").blur();
}

// Guard any in-app navigation or action that leaves the current edited note.
// Uses SHA-256 content comparison so edits that were undone back to saved
// state never trigger a false-positive prompt.
async function confirmLeaveIfDirty(msg = "You have unsaved changes. Save before continuing?") {
    if (!(await hasUnsavedChanges())) {
        dirty = false;
        disarmUnsavedGuards();
        return true;
    }
    const choice = await showYesNo(msg, "Unsaved changes", {
        yesLabel: "Save",
        noLabel: "Discard",
    });
    if (choice === "cancel") return false;
    if (choice === "yes") {
        try {
            await saveCurrentNote();
            return true;
        } catch (err) {
            console.error(err);
            await showAlert(
                "Could not save this note. Please check your connection and try again.",
                "Save failed"
            );
            return false;
        }
    }
    revertUnsavedChanges();
    return true;
}

// --- New / Upload / Rename / Delete -----------------------------------------
async function onNew() {
    if (state.mode === "offline") return;
    const entered = await showPrompt("Enter a name for the new note:", { title: "New note" });
    if (!entered) return;
    const name = stripExtension(entered.trim());
    if (!name) return;
    if (entries.some((e) => e.name === name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "new",
            FileType: "richtext",
        };
        const created = await withStatus("Creating...", async () => {
            const cipher = encryptData("", filePassword());
            const res = await createTextFile(name, cipher, state.folders.entries, meta);
            await writeThroughUpsert(res.id, name, meta, cipher);
            return res;
        });
        entries.push({ id: created.id, name, meta });
        sortEntries();
        rebuildSelect(name);
        current = { id: created.id, name, meta, sensitive: false, notePassword: null };
        displayNote(meta, "");
        savedContentHtml = "";
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(true);
        // A brand-new note opens directly in Edit mode with the caret focused.
        document.getElementById("editor").focus();
    } catch (e) {
        console.error(e);
        await showAlert("Could not create the note.", "Error");
    }
}

async function onUploadFile(e) {
    const file = e.target.files[0];
    e.target.value = ""; // allow re-selecting same file later
    if (!file || state.mode === "offline") return;

    // Determine the type from the file's CONTENT (magic number), not its
    // extension / File.type — see ../lib/fileType.js. Any file may be uploaded;
    // an unrecognised signature is recorded as "UNKNOWN".
    const fileType = await detectFileType(file);
    if (entries.some((x) => x.name === file.name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const dataUrl = await readFileAsDataURL(file);
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "upload",
            FileType: fileType,
        };
        const created = await withStatus("Uploading...", async () => {
            const cipher = encryptData(dataUrl, filePassword());
            const res = await createTextFile(file.name, cipher, state.folders.entries, meta);
            await writeThroughUpsert(res.id, file.name, meta, cipher);
            return res;
        });
        entries.push({ id: created.id, name: file.name, meta });
        sortEntries();
        rebuildSelect(file.name);
        current = { id: created.id, name: file.name, meta, sensitive: false, notePassword: null };
        displayNote(meta, dataUrl);
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
    } catch (err) {
        console.error(err);
        await showAlert("Could not upload the file.", "Error");
    }
}

// Download the currently loaded note in UNENCRYPTED form. Reuses the export
// utility's logic (buildNoteExport) so the file is byte-for-byte what the CLI
// would write: a rich-text note becomes a standalone .html, an uploaded file is
// decoded back to its original bytes under its own name.
async function onDownload() {
    if (!current) return;
    if (state.mode === "offline" && current.cached === false) return;
    // A sensitive note downloads unlocked (it is open), so check first.
    if (current.sensitive && !(await showConfirm(
        `"${current.name}" is a sensitive note. The downloaded file will NOT be encrypted: ` +
        "anyone who gets hold of it can read it. Download anyway?", "Download sensitive note"))) return;
    try {
        // Get the note's decrypted content. Rich text comes from the editor (so
        // any on-screen edits are included); an uploaded file (image/audio/other)
        // can't be edited, so re-fetch + decrypt its stored data: URL.
        let content;
        if (isMediaType(current.meta)) {
            content = await withStatus("Preparing download...", () => fetchNoteContent(current));
        } else {
            content = readEditorContent();
        }
        const { filename, bytes, mime } = buildNoteExport(current.name, content);
        downloadBlob(filename, new Blob([bytes], { type: mime }));
    } catch (e) {
        console.error(e);
        await showAlert("Could not download this note.", "Error");
    }
}

// Trigger a browser download of `blob` as `filename`.
function downloadBlob(filename, blob) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function onRename() {
    if (!current || state.mode === "offline") return;
    if (!isMediaType(current.meta) && !editMode) return;
    const name = await showPrompt("Enter a new name for this note:", {
        title: "Rename note",
        initial: current.name,
        selectAll: true,
    });
    if (!name || name === current.name) return;
    if (entries.some((x) => x.name === name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    try {
        await withStatus("Renaming...", async () => {
            await renameFile(current.id, name);
            if (state.mode === "online" && state.trustedDevice) {
                state.lastSyncAt = Date.now();
                await cacheRenamedNote({ filePassword: filePassword(), id: current.id, name }).catch(() => {});
            }
        });
        const entry = entries.find((x) => x.id === current.id);
        if (entry) entry.name = name;
        current.name = name;
        sortEntries();
        rebuildSelect(name);
        updateButtons();
    } catch (e) {
        console.error(e);
        await showAlert("Could not rename the note.", "Error");
    }
}

async function onDelete() {
    if (!current || state.mode === "offline") return;
    if (!isMediaType(current.meta) && !editMode) return;
    const ok = await showConfirm(`Delete "${current.name}"? This cannot be undone.`, "Delete note");
    if (!ok) return;
    try {
        const deletedId = current.id;
        await withStatus("Deleting...", async () => {
            await deleteFile(deletedId);
            if (state.mode === "online" && state.trustedDevice) {
                state.lastSyncAt = Date.now();
                await cacheDeletedNote({ filePassword: filePassword(), id: deletedId }).catch(() => {});
            }
        });
        entries = entries.filter((x) => x.id !== deletedId);
        current = null;
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        sortEntries();
        rebuildSelect("");
        showEditor("");
        setEditMode(false);
    } catch (e) {
        console.error(e);
        await showAlert("Could not delete the note.", "Error");
    }
}

// --- editor / media views ----------------------------------------------------
function showEditor(html) {
    document.getElementById("media-viewer").hidden = true;
    const wrap = document.getElementById("editor-wrap");
    wrap.hidden = false;
    const editor = document.getElementById("editor");
    editor.innerHTML = html;
    decorateEmbeds(editor);
}

function showMedia(dataUrl, fileType) {
    document.getElementById("editor-wrap").hidden = true;
    const viewer = document.getElementById("media-viewer");
    viewer.hidden = false;
    viewer.innerHTML = "";
    if (fileType === "image") {
        const img = document.createElement("img");
        img.src = dataUrl;
        img.className = "viewer-image";
        if (isMobile()) {
            img.classList.add("mobile-img");
            img.addEventListener("click", () => openInNewWindow(dataUrl));
        }
        viewer.appendChild(img);
    } else {
        const audio = document.createElement("audio");
        audio.controls = true;
        audio.src = dataUrl;
        viewer.appendChild(audio);
    }
}

// Show a centered informational message inside #media-viewer (used for
// undisplayable uploaded files and >2 MB files skipped from the offline cache).
function showViewerMessage(text) {
    document.getElementById("editor-wrap").hidden = true;
    const viewer = document.getElementById("media-viewer");
    viewer.hidden = false;
    viewer.innerHTML = "";
    const msg = document.createElement("div");
    msg.className = "viewer-message";
    msg.textContent = text;
    viewer.appendChild(msg);
}

// For an uploaded note that isn't image/audio (a detected non-media type, or
// UNKNOWN): we don't render its contents, just show a centered prompt to
// download it (e.g. via the export utility). See instructions/UI/main-page.md.
function showUndisplayable() {
    showViewerMessage("Download this note to view");
}

// --- rich text embeds --------------------------------------------------------
async function onInsertImage(e) {
    const file = e.target.files[0];
    e.target.value = "";
    if (!editMode || !file) return;
    const dataUrl = await readFileAsDataURL(file);
    insertImageEmbed(dataUrl);
}

// Build the .media-embed wrapper for an image (with the ✕ delete button and
// mobile tap-to-open) and drop it at the caret. Shared by the Insert Image
// button and the paste handler.
function insertImageEmbed(dataUrl) {
    const span = document.createElement("span");
    span.className = "media-embed";
    span.contentEditable = "false";
    const img = document.createElement("img");
    img.src = dataUrl;
    if (isMobile()) {
        img.className = "mobile-img";
        img.addEventListener("click", () => openInNewWindow(dataUrl));
    }
    span.appendChild(img);
    addEmbedDeleteButton(span);
    insertNodeAtCursor(span);
    markDirty();
}

// When an image (e.g. a pasted screenshot) is on the clipboard, intercept the
// paste and insert it as a proper .media-embed instead of the browser's bare
// <img>. Non-image pastes (text, etc.) fall through to default handling.
async function onEditorPaste(e) {
    if (!editMode) return;
    const items = e.clipboardData && e.clipboardData.items;
    if (!items) return;
    const imageItem = Array.from(items)
        .find((it) => it.kind === "file" && it.type.startsWith("image/"));
    if (!imageItem) return;
    const file = imageItem.getAsFile();
    if (!file) return;
    e.preventDefault();
    const dataUrl = await readFileAsDataURL(file);
    insertImageEmbed(dataUrl);
}

async function onInsertAudio(e) {
    const file = e.target.files[0];
    e.target.value = "";
    if (!editMode || !file) return;
    const dataUrl = await readFileAsDataURL(file);
    const span = document.createElement("span");
    span.className = "media-embed";
    span.contentEditable = "false";
    const audio = document.createElement("audio");
    audio.controls = true;
    audio.src = dataUrl;
    span.appendChild(audio);
    addEmbedDeleteButton(span);
    insertNodeAtCursor(span);
    markDirty();
}

// Re-decorate embeds after loading saved HTML: mobile tap-to-open handlers, and
// the ✕ delete button on each embed.
function decorateEmbeds(editor) {
    if (isMobile()) {
        editor.querySelectorAll(".media-embed img").forEach((img) => {
            img.classList.add("mobile-img");
            img.addEventListener("click", () => openInNewWindow(img.src));
        });
    }
    editor.querySelectorAll(".media-embed").forEach(addEmbedDeleteButton);
}

// Add a ✕ button to an embed so it can be removed with a click/tap.
// Idempotent: never adds a second button to the same embed.
//   - PC: the badge shows on hover/selection (CSS) and the ✕ click is handled by
//     the delegated handler in wireEmbedSelection().
//   - Mobile: the badge is visible in Edit mode (hidden in Read-Only via CSS);
//     since mobile has no easy undo, the tap here confirms before deleting.
function addEmbedDeleteButton(embed) {
    if (embed.querySelector(":scope > .embed-del")) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "embed-del";
    btn.title = "Remove";
    btn.textContent = "✕";
    btn.contentEditable = "false";
    if (isMobile()) {
        btn.addEventListener("click", async (e) => {
            e.stopPropagation();
            if (!editMode) return;
            const kind = embed.querySelector("audio") ? "audio" : "image";
            if (await showConfirm(`Remove this ${kind}?`, "Remove")) deleteEmbed(embed);
        });
    }
    embed.appendChild(btn);
}

// Serialize the editor's note content, stripping runtime-only decorations (the
// ✕ delete buttons and the selection highlight) so they never get persisted.
function readEditorContent() {
    const clone = document.getElementById("editor").cloneNode(true);
    clone.querySelectorAll(".embed-del").forEach((el) => el.remove());
    clone.querySelectorAll(".media-embed.selected")
        .forEach((el) => el.classList.remove("selected"));
    return clone.innerHTML;
}

// Remove an embed via execCommand so the removal is recorded on the
// contenteditable native undo stack (Ctrl+Z). A direct embed.remove() mutates
// the DOM outside that stack and so cannot be undone.
function deleteEmbed(embed) {
    if (!editMode) return;
    const editor = document.getElementById("editor");
    editor.focus();
    const sel = window.getSelection();
    const range = document.createRange();
    range.selectNode(embed);
    sel.removeAllRanges();
    sel.addRange(range);
    document.execCommand("delete");
    markDirty();
}

// Allow embedded media (images / audio) to be selected by clicking and then
// removed with Delete or Backspace. Embeds are contenteditable="false", so the
// browser won't let the caret enter them or delete them normally; we handle the
// selection and removal ourselves (Edit mode only).
function wireEmbedSelection(editor) {
    const clearSelection = () =>
        editor.querySelectorAll(".media-embed.selected")
            .forEach((el) => el.classList.remove("selected"));

    editor.addEventListener("click", (e) => {
        if (!editMode || popupOpen()) return;
        // Clicking the ✕ button removes the embed outright.
        if (e.target.closest(".embed-del")) {
            const embed = e.target.closest(".media-embed");
            if (embed) deleteEmbed(embed);
            return;
        }
        const embed = e.target.closest(".media-embed");
        clearSelection();
        if (embed) embed.classList.add("selected");
    });

    // The Delete/Backspace and outside-click handlers live on `document` because
    // a contenteditable="false" embed does NOT give keyboard focus to the
    // editor, so a keydown listener on the editor itself would never fire.
    // Registered once at module level so re-rendering the page doesn't stack up
    // duplicate document listeners.
    if (!wireEmbedSelection.bound) {
        const clearAll = () =>
            document.querySelectorAll(".media-embed.selected")
                .forEach((el) => el.classList.remove("selected"));

        // Clicking anywhere outside an editor drops the selection highlight.
        document.addEventListener("click", (e) => {
            if (!editMode || popupOpen()) return;
            if (e.target.closest(".editor")) return;
            clearAll();
        });

        document.addEventListener("keydown", (e) => {
            if (!editMode || popupOpen()) return;
            if (e.key !== "Delete" && e.key !== "Backspace") return;
            const selected = document.querySelector(".media-embed.selected");
            if (!selected) return;
            e.preventDefault();
            deleteEmbed(selected);
        });

        wireEmbedSelection.bound = true;
    }
}

function insertNodeAtCursor(node) {
    const editor = document.getElementById("editor");
    editor.focus();
    const sel = window.getSelection();
    let range;
    if (sel && sel.rangeCount && editor.contains(sel.anchorNode)) {
        range = sel.getRangeAt(0);
        range.deleteContents();
    } else {
        range = document.createRange();
        range.selectNodeContents(editor);
        range.collapse(false);
    }
    range.insertNode(node);
    // Place a space + caret after the embed so typing continues normally.
    const space = document.createTextNode("\u00a0");
    range.setStartAfter(node);
    range.insertNode(space);
    range.setStartAfter(space);
    range.collapse(true);
    sel.removeAllRanges();
    sel.addRange(range);
}

// Built with DOM calls, never an HTML string: the popup shares this page's
// origin, and a crafted image URL (a data: URL can contain a `"`) pasted into an
// HTML string could break out of the src attribute and add an event handler.
function openInNewWindow(dataUrl) {
    const w = window.open();
    if (!w) return;
    const doc = w.document;
    doc.title = "Image";
    const body = doc.body || doc.documentElement.appendChild(doc.createElement("body"));
    Object.assign(body.style, {
        margin: "0",
        background: "#111",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        minHeight: "100vh",
    });
    const img = doc.createElement("img");
    img.src = dataUrl;
    img.style.maxWidth = "100%";
    img.style.height = "auto";
    body.appendChild(img);
}

// --- read-only / edit mode & unsaved-changes guards --------------------------
function setEditMode(enabled) {
    const wrap = document.getElementById("editor-wrap");
    const editor = document.getElementById("editor");
    const fmtControls = document.getElementById("editor-format-controls");
    const toggleBtn = document.getElementById("btn-edit-toggle");

    const canEdit = state.mode === "online" && Boolean(current && !isMediaType(current.meta));
    editMode = Boolean(enabled) && canEdit;

    if (wrap) {
        wrap.classList.toggle("is-editing", editMode);
        wrap.classList.toggle("is-readonly", !editMode);
    }
    if (editor) {
        editor.contentEditable = editMode ? "true" : "false";
        editor.classList.toggle("is-readonly", !editMode);
        if (!editMode) {
            editor.querySelectorAll(".media-embed.selected")
                .forEach((el) => el.classList.remove("selected"));
        }
    }
    if (fmtControls) {
        fmtControls.hidden = !editMode;
    }
    if (toggleBtn) {
        toggleBtn.setAttribute("aria-pressed", String(editMode));
        toggleBtn.classList.toggle("is-offline", state.mode === "offline");
        toggleBtn.classList.toggle("is-editing", editMode);
        toggleBtn.disabled = !current || isMediaType(current.meta);
        if (state.mode === "offline") {
            toggleBtn.textContent = "🔒 Read-Only (Offline)";
        } else if (editMode) {
            toggleBtn.textContent = "✏️ Editing · Done";
        } else {
            toggleBtn.textContent = "🔒 Read-Only · Edit";
        }
    }
    updateButtons();
}

async function hasUnsavedChanges() {
    if (!current || !editMode || isMediaType(current.meta) || savedContentHash === null) return false;
    const editor = document.getElementById("editor");
    if (!editor) return false;
    return (await sha256Hex(readEditorContent())) !== savedContentHash;
}

function armUnsavedHistoryGuard() {
    if (!dirty || hasUnsavedHistoryEntry) return;
    try {
        history.pushState({ enotesmgrUnsaved: true }, "");
        hasUnsavedHistoryEntry = true;
    } catch (_) {
        /* ignore if history API is restricted */
    }
}

function disarmUnsavedGuards() {
    if (reconcileTimer) {
        clearTimeout(reconcileTimer);
        reconcileTimer = null;
    }
    hasUnsavedHistoryEntry = false;
}

function markDirty() {
    if (!editMode || !current || isMediaType(current.meta)) return;
    dirty = true;
    armUnsavedHistoryGuard();
    if (reconcileTimer) clearTimeout(reconcileTimer);
    reconcileTimer = setTimeout(reconcileDirtyState, 120);
}

async function reconcileDirtyState() {
    reconcileTimer = null;
    if (!current || !editMode || isMediaType(current.meta) || savedContentHash === null) {
        dirty = false;
        return;
    }
    const editor = document.getElementById("editor");
    if (!editor) return;
    const currentId = current.id;
    const expectedHash = savedContentHash;
    const hash = await sha256Hex(readEditorContent());
    if (!current || current.id !== currentId || savedContentHash !== expectedHash) return;
    if (hash === expectedHash) {
        dirty = false;
    } else {
        dirty = true;
        armUnsavedHistoryGuard();
    }
}

// Instant in-memory revert of unsaved edits without reloading from Drive or
// re-prompting for a sensitive note's password.
function revertUnsavedChanges() {
    const editor = document.getElementById("editor");
    if (editor && savedContentHtml !== null) {
        editor.innerHTML = savedContentHtml;
        decorateEmbeds(editor);
    }
    dirty = false;
    disarmUnsavedGuards();
    setEditMode(false);
}

async function onToggleEdit() {
    if (!current || isMediaType(current.meta)) return;
    if (state.mode === "offline") {
        const ok = await showConfirm(
            "Offline / cached mode is read-only. Connect & Sync with Google Drive to edit notes?",
            "Read-Only (Offline)"
        );
        if (ok) await onConnectAndSync();
        return;
    }
    if (!editMode) {
        setEditMode(true);
        const editor = document.getElementById("editor");
        if (editor) editor.focus();
        return;
    }
    if (!(await hasUnsavedChanges())) {
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
        return;
    }
    const choice = await showYesNo(
        "You have unsaved changes. Save before switching to Read-Only?",
        "Unsaved changes",
        { yesLabel: "Save", noLabel: "Discard" }
    );
    if (choice === "yes") {
        try {
            await saveCurrentNote();
            setEditMode(false);
        } catch (err) {
            console.error(err);
            await showAlert(
                "Could not save this note. Please check your connection and try again.",
                "Save failed"
            );
        }
    } else if (choice === "no") {
        revertUnsavedChanges();
    }
}

// --- offline bar, write-through cache & Connect & Sync Google ----------------
function formatLastSync(ts) {
    if (typeof ts !== "number" || !Number.isFinite(ts)) return "previously";
    try {
        return new Date(ts).toLocaleString(undefined, {
            dateStyle: "medium",
            timeStyle: "short",
        });
    } catch (_) {
        return new Date(ts).toLocaleString();
    }
}

function updateOfflineBar() {
    const bar = document.getElementById("offline-bar");
    const status = document.getElementById("offline-sync-status");
    if (!bar || !status) return;
    if (state.mode === "offline") {
        const ts = state.lastSyncAt ?? (cachedManifest && cachedManifest.syncedAt) ?? null;
        status.textContent = `Offline / Cached · Last synced ${formatLastSync(ts)}`;
        bar.hidden = false;
    } else {
        bar.hidden = true;
    }
}

async function writeThroughUpsert(id, name, meta, cipher) {
    if (state.mode !== "online" || !state.trustedDevice) return;
    state.lastSyncAt = Date.now();
    await cacheUpsertedNote({
        filePassword: filePassword(),
        entry: {
            id,
            name,
            appProperties: meta,
            modifiedTime: new Date().toISOString(),
            size: cipher.length,
        },
        cipher,
    }).catch(() => {});
}

async function onConnectAndSync() {
    if (state.mode !== "offline" || connecting) return;
    connecting = true;
    try {
        // 1. Obtain Google OAuth token hinted with the offline vault's account.
        let token;
        try {
            token = await requestAccessTokenWithHint(state.userEmail);
        } catch (err) {
            console.error(err);
            await showAlert("Google sign-in was cancelled or failed. Staying in offline mode.", "Sign-in failed");
            return;
        }

        // 2. Temporarily set accessToken to verify the signed-in Google account matches.
        state.accessToken = token;
        let userInfo;
        try {
            userInfo = await withStatus("Connecting to Google Drive...", () => getUserInfo());
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            await showAlert("Could not reach Google Drive. Staying in offline mode.", "Connection failed");
            return;
        }
        const signedInEmail = (userInfo && userInfo.emailAddress) || "";
        const expectedEmail = state.userEmail || "";
        if (!signedInEmail || !expectedEmail || signedInEmail.toLowerCase() !== expectedEmail.toLowerCase()) {
            state.accessToken = null;
            await showAlert(
                `Signed-in Google account (${signedInEmail || "unknown"}) does not match the offline vault account (${expectedEmail}). Staying in offline mode.`,
                "Account mismatch"
            );
            return;
        }
        if (userInfo.displayName) {
            state.fullName = userInfo.displayName;
            const fnEl = document.getElementById("fullname");
            if (fnEl) fnEl.textContent = state.fullName;
        }

        // 3. Resolve Drive folder IDs.
        try {
            await withStatus("Connecting to Google Drive...", () => ensureFolders());
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            await showAlert("Could not access your Google Drive folders. Staying in offline mode.", "Connection failed");
            return;
        }

        // 4. Verify Drive Config/config.json and Config/settings.json before granting online access.
        let meta;
        let configFiles;
        let driveConfigCipher = null;
        let driveSettingsCipher = null;
        try {
            meta = await getTrustedDeviceMeta();
            await withStatus("Verifying vault...", async () => {
                configFiles = await findChildren(state.folders.config, CONFIG_FILE_NAME);
                const settingsFile = await findChild(state.folders.config, SETTINGS_FILE_NAME);
                if (configFiles.length === 1) {
                    driveConfigCipher = await downloadText(configFiles[0].id);
                } else if (configFiles.length > 1) {
                    const ciphers = await Promise.all(configFiles.map((f) => downloadText(f.id)));
                    driveConfigCipher = (meta && meta.configCipher && ciphers.find((c) => c === meta.configCipher)) || ciphers[0];
                }
                if (settingsFile) {
                    driveSettingsCipher = await downloadText(settingsFile.id);
                }
            });
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            await showAlert("Could not verify your Google Drive vault. Staying in offline mode.", "Verification failed");
            return;
        }

        if (!configFiles || configFiles.length === 0 || !driveConfigCipher) {
            await forgetDevice().catch(() => {});
            await showAlert(
                "Your eNotesMgr configuration file was not found on Google Drive. This device's offline cache has been cleared — please sign in again.",
                "Vault not found"
            );
            logout({ forceLogin: true });
            return;
        }

        // Fail-closed on Drive settings.json decryption: if it exists and fails to
        // decrypt with the current file_password, the vault key was rotated remotely.
        let driveSettings = null;
        if (driveSettingsCipher !== null) {
            try {
                driveSettings = JSON.parse(decryptData(driveSettingsCipher, filePassword()));
            } catch (_) {
                await forgetDevice().catch(() => {});
                await showAlert(
                    "Your vault encryption key changed on Google Drive. Please sign in again.",
                    "Encryption key changed"
                );
                logout({ forceLogin: true });
                return;
            }
        }

        // If Drive's config.json changed remotely (e.g., master password reset or key
        // rotation), require the current master password before upgrading the session.
        if (meta && meta.configCipher && driveConfigCipher !== meta.configCipher) {
            let verified = false;
            let promptError = "";
            while (!verified) {
                const enteredMaster = await showPasswordPrompt(
                    "Your master password or vault configuration changed on Google Drive. Enter your current master password to connect and sync:",
                    {
                        title: "Verify Master Password",
                        okLabel: "Verify",
                        error: promptError,
                    }
                );
                if (enteredMaster === null) {
                    state.accessToken = null;
                    return;
                }
                let remoteConfig = null;
                try {
                    remoteConfig = await withStatus("Verifying...", async () =>
                        JSON.parse(decryptData(driveConfigCipher, enteredMaster))
                    );
                } catch (_) {
                    remoteConfig = null;
                }
                if (!remoteConfig || typeof remoteConfig.file_password !== "string" || !remoteConfig.file_password) {
                    promptError = "Incorrect master password. Please try again.";
                    continue;
                }
                if (remoteConfig.file_password !== filePassword()) {
                    await forgetDevice().catch(() => {});
                    await showAlert(
                        "Your vault encryption key changed on Google Drive. Please sign in again.",
                        "Encryption key changed"
                    );
                    logout({ forceLogin: true });
                    return;
                }
                verified = true;
            }
        }

        // If 2FA is enabled on Drive and either wasn't verified in this session or its
        // secret changed remotely, require a live 6-digit TOTP code before going online.
        const driveTotpEnabled = Boolean(driveSettings && driveSettings.totp && driveSettings.totp.enabled);
        const driveTotpSecret = driveSettings && driveSettings.totp && driveSettings.totp.secret;
        const localTotpSecret = state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.secret;
        if (driveTotpEnabled && (!state.totpVerified || driveTotpSecret !== localTotpSecret)) {
            if (!driveTotpSecret) {
                state.accessToken = null;
                await showAlert(
                    "Two-factor authentication configuration on Google Drive is invalid. Staying in offline mode.",
                    "Two-Factor Authentication"
                );
                return;
            }
            let lockedOut = false;
            const totpPeriod = typeof driveSettings.totp.period === "number" && driveSettings.totp.period > 0
                ? driveSettings.totp.period
                : 30;
            const totpDigits = Number.isInteger(driveSettings.totp.digits) && driveSettings.totp.digits >= 1 && driveSettings.totp.digits <= 10
                ? driveSettings.totp.digits
                : 6;
            const ok = await showTotpPrompt({
                title: "Two-Factor Authentication",
                message: "Enter the 6-digit code from your authenticator app to connect and sync.",
                okLabel: "Verify",
                onVerify: async (code) => {
                    const valid = await verifyTotp(driveTotpSecret, code, {
                        period: totpPeriod,
                        digits: totpDigits,
                    });
                    if (valid) {
                        await resetFailedTotpAttempts().catch(() => {});
                        return { ok: true };
                    }
                    const res = await recordFailedTotpAttempt().catch(() => ({ attempts: 0, lockedOut: false }));
                    if (res.lockedOut) {
                        lockedOut = true;
                        return { abort: true };
                    }
                    const remaining = Math.max(0, MAX_FAILED_TOTP_ATTEMPTS - res.attempts);
                    return {
                        error: remaining > 0
                            ? `Invalid code. ${remaining} attempt(s) remaining.`
                            : "Invalid code.",
                    };
                },
            });
            if (ok !== true) {
                state.accessToken = null;
                if (lockedOut) {
                    await showAlert(
                        "Too many invalid authenticator codes. Please sign in again later.",
                        "Two-Factor Authentication"
                    );
                    logout({ forceLogin: true });
                }
                return;
            }
            state.totpVerified = true;
        }

        // 5. Sync from Drive, switch to online mode, update theme/UI, and refresh open view.
        const effectiveSettings = driveSettings || state.settingsJson;
        const prevOpenId = current ? current.id : null;
        const prevOpenName = current ? current.name : "";
        const prevOpenSensitive = current ? Boolean(current.sensitive) : false;
        const prevOpenCached = current ? current.cached !== false : true;

        try {
            await withStatus("Syncing with Google Drive...", async () => {
                const remoteEntries = await listChildrenForSync(state.folders.entries);
                await syncVaultFromDrive({
                    filePassword: filePassword(),
                    configCipher: driveConfigCipher,
                    settingsCipher: driveSettingsCipher,
                    settingsJson: effectiveSettings,
                    accountEmail: state.userEmail,
                    username: state.username,
                    fullName: state.fullName,
                    entriesList: remoteEntries,
                    downloadFn: (id) => downloadText(id),
                    totpEnabled: Boolean(effectiveSettings && effectiveSettings.totp && effectiveSettings.totp.enabled),
                });
            });
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            await showAlert("Could not sync with Google Drive. Staying in offline mode.", "Sync failed");
            return;
        }

        state.mode = "online";
        state.trustedDevice = true;
        state.settingsJson = effectiveSettings;
        state.lastSyncAt = Date.now();
        applyTheme();
        updateOfflineBar();

        await refreshEntries(prevOpenName);
        const stillThere = prevOpenId
            ? entries.find((x) => x.id === prevOpenId) || entries.find((x) => x.name === prevOpenName)
            : null;
        if (stillThere) {
            if (stillThere.name !== prevOpenName) rebuildSelect(stillThere.name);
            if (prevOpenSensitive && prevOpenCached && current && current.notePassword) {
                // Re-sync already-unlocked sensitive note with its in-memory password so
                // the user isn't re-prompted unnecessarily.
                try {
                    const stored = await withStatus("Refreshing...", async () => {
                        const cipher = await downloadText(stillThere.id);
                        return decryptData(cipher, filePassword());
                    });
                    if (isSensitiveContent(stored)) {
                        const decrypted = decryptData(unwrapSensitive(stored), current.notePassword);
                        const { meta: noteMeta, content } = stillThere.meta && stillThere.meta.FileType
                            ? { meta: stillThere.meta, content: decrypted }
                            : parseNote(decrypted);
                        current = {
                            id: stillThere.id,
                            name: stillThere.name,
                            meta: noteMeta,
                            sensitive: true,
                            notePassword: current.notePassword,
                            cached: true,
                            localKey: null,
                        };
                        displayNote(noteMeta, content);
                        if (isMediaType(noteMeta)) {
                            savedContentHash = null;
                            savedContentHtml = null;
                        } else {
                            savedContentHtml = content;
                            await snapshotContentHash();
                        }
                        dirty = false;
                        disarmUnsavedGuards();
                        setEditMode(false);
                    } else {
                        const res = await loadNote(stillThere);
                        if (res === "shown") {
                            shownSelection = stillThere.name;
                        } else {
                            current = null;
                            savedContentHash = null;
                            savedContentHtml = null;
                            dirty = false;
                            disarmUnsavedGuards();
                            showEditor("");
                            rebuildSelect("");
                            setEditMode(false);
                        }
                    }
                } catch (_) {
                    const res = await loadNote(stillThere);
                    if (res === "shown") {
                        shownSelection = stillThere.name;
                    } else {
                        current = null;
                        savedContentHash = null;
                        savedContentHtml = null;
                        dirty = false;
                        disarmUnsavedGuards();
                        showEditor("");
                        rebuildSelect("");
                        setEditMode(false);
                    }
                }
            } else {
                const res = await loadNote(stillThere);
                if (res === "shown") {
                    shownSelection = stillThere.name;
                } else {
                    current = null;
                    savedContentHash = null;
                    savedContentHtml = null;
                    dirty = false;
                    disarmUnsavedGuards();
                    showEditor("");
                    rebuildSelect("");
                    setEditMode(false);
                }
            }
        } else {
            current = null;
            savedContentHash = null;
            savedContentHtml = null;
            dirty = false;
            disarmUnsavedGuards();
            showEditor("");
            rebuildSelect("");
            setEditMode(false);
        }

        updateButtons();
        await flashStatus("Synced with Google Drive", 1300);
    } finally {
        connecting = false;
    }
}

// --- helpers -----------------------------------------------------------------
function readFileAsDataURL(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}

function updateButtons() {
    const isOffline = state.mode === "offline";
    const isDummy = !current;
    const isMedia = Boolean(current && isMediaType(current.meta));

    const tbNew = document.getElementById("tb-new");
    const tbUpload = document.getElementById("tb-upload");
    const tbNewSensitive = document.getElementById("tb-new-sensitive");
    const tbUploadSensitive = document.getElementById("tb-upload-sensitive");
    const tbRefresh = document.getElementById("tb-refresh");
    const tbDownload = document.getElementById("tb-download");
    const tbSave = document.getElementById("tb-save");
    const tbRename = document.getElementById("tb-rename");
    const tbDelete = document.getElementById("tb-delete");

    if (!tbRefresh) return;

    if (isOffline) {
        tbNew.disabled = true;
        tbUpload.disabled = true;
        tbNewSensitive.disabled = true;
        tbUploadSensitive.disabled = true;
        tbSave.disabled = true;
        tbRename.disabled = true;
        tbDelete.disabled = true;
        tbRefresh.disabled = isDummy;
        tbDownload.disabled = isDummy || current.cached === false;
        return;
    }

    tbNew.disabled = false;
    tbUpload.disabled = false;
    tbNewSensitive.disabled = false;
    tbUploadSensitive.disabled = false;
    tbRefresh.disabled = isDummy;
    tbDownload.disabled = isDummy;

    if (isDummy) {
        tbSave.disabled = true;
        tbRename.disabled = true;
        tbDelete.disabled = true;
    } else if (isMedia) {
        tbSave.disabled = true;
        tbRename.disabled = false;
        tbDelete.disabled = false;
    } else {
        tbSave.disabled = !editMode;
        tbRename.disabled = !editMode;
        tbDelete.disabled = !editMode;
    }
}
