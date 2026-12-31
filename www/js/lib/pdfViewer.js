// In-RAM PDF.js viewer (#31) and Paired Front/Back ID Card Viewer for eNotes Manager.
// - Zero startup overhead: dynamically imports vendored pdfjs-dist only on first PDF preview.
// - Strict in-RAM rendering: never creates blob: URLs for PDFs and never auto-downloads.
// - Zero raw HTML sinks: all DOM nodes are constructed via document.createElement + textContent.
// - Browser ESM module with guarded globals so pure helpers can be unit-tested directly in Node.

export const PDF_MIN_SCALE = 0.5;
export const PDF_MAX_SCALE = 3.0;
export const PDF_DEFAULT_SCALE = 1.0;
export const PDF_ZOOM_STEP = 0.25;
export const PDF_MAX_DPR = 2.5;

// Conservative canvas pixel ceiling (< 12M pixels) to prevent GPU/RAM OOM on iOS Safari
// (~16.7M pixel canvas cap) and mobile WebViews when viewing large pages at high zoom + HiDPI.
const MAX_CANVAS_PIXELS = 12_000_000;

const UI_ICON_CLASS_RE = /\b(?:ui-icon|btn-icon|toolbar-icon|menu-icon|nav-icon|icon|emoji)\b/i;
const SAFE_DATA_IMAGE_RE = /^data:image\/[a-z0-9.+-]+(?:;[a-z0-9.=+-]+)*,/i;
const SVG_DATA_IMAGE_RE = /^data:image\/svg/i;
const SAFE_BLOB_URL_RE = /^blob:(?:https?:\/\/|null\/)[^\s]+$/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

let _pdfjsPromise = null;
let _activeIdViewerClose = null;

/**
 * Resolve same-origin URLs for vendored PDF.js worker, Wasm codecs, and ICC profiles
 * strictly relative to this module's URL. Both `wasmUrl` and `iccUrl` include trailing
 * slashes as required by PDF.js.
 *
 * @returns {{ workerSrc: string, wasmUrl: string, iccUrl: string }}
 */
export function getPdfJsAssetUrls() {
    return {
        workerSrc: new URL("../vendor/pdfjs/pdf.worker.min.mjs", import.meta.url).href,
        wasmUrl: new URL("../vendor/pdfjs/wasm/", import.meta.url).href,
        iccUrl: new URL("../vendor/pdfjs/iccs/", import.meta.url).href,
    };
}

/**
 * Lazily load the vendored PDF.js module on first use and configure its same-origin worker.
 * Clears the cached promise on load failure so a subsequent retry can succeed.
 *
 * @returns {Promise<typeof import("../vendor/pdfjs/pdf.min.mjs")>}
 */
export function loadPdfJs() {
    if (_pdfjsPromise) {
        return _pdfjsPromise;
    }
    const { workerSrc } = getPdfJsAssetUrls();
    _pdfjsPromise = import("../vendor/pdfjs/pdf.min.mjs")
        .then((pdfjsLib) => {
            if (pdfjsLib && pdfjsLib.GlobalWorkerOptions) {
                pdfjsLib.GlobalWorkerOptions.workerSrc = workerSrc;
            }
            return pdfjsLib;
        })
        .catch((err) => {
            _pdfjsPromise = null;
            throw err;
        });
    return _pdfjsPromise;
}

/**
 * Clamp a viewer zoom scale into [0.5, 3.0], falling back to 1.0 for null/empty/NaN values.
 * Rounds to 3 decimal places to prevent floating-point drift on repeated zoom steps.
 *
 * @param {number} scale
 * @returns {number}
 */
export function clampPdfScale(scale) {
    if (scale === null || scale === undefined || scale === "") {
        return PDF_DEFAULT_SCALE;
    }
    const n = Number(scale);
    if (Number.isNaN(n)) {
        return PDF_DEFAULT_SCALE;
    }
    if (n <= PDF_MIN_SCALE) return PDF_MIN_SCALE;
    if (n >= PDF_MAX_SCALE) return PDF_MAX_SCALE;
    return Math.round(n * 1000) / 1000;
}

/**
 * Normalize an arbitrary rotation angle in degrees to a canonical 90-degree step:
 * 0, 90, 180, or 270 (never -0).
 *
 * @param {number} deg
 * @returns {0 | 90 | 180 | 270}
 */
export function normalizeRotation(deg) {
    if (deg === null || deg === undefined || deg === "") return 0;
    const n = Number(deg);
    if (!Number.isFinite(n)) return 0;
    const snapped = Math.round(n / 90) * 90;
    const mod = ((snapped % 360) + 360) % 360;
    // Adding 0 guarantees +0 rather than -0.
    return /** @type {0 | 90 | 180 | 270} */ (mod + 0);
}

/**
 * Classify a PDF.js / viewer error into a stable error code and user-friendly message.
 *
 * @param {unknown} err
 * @returns {{ code: "password" | "invalid" | "empty" | "cancelled" | "load_error", message: string }}
 */
export function classifyPdfError(err) {
    const name = err && typeof err === "object" && typeof err.name === "string"
        ? err.name
        : "";
    const message = err && typeof err === "object" && typeof err.message === "string"
        ? err.message
        : (typeof err === "string" ? err : "");
    const code = err && typeof err === "object" ? err.code : undefined;

    if (
        name === "RenderingCancelledException" ||
        name === "AbortException" ||
        code === "cancelled"
    ) {
        return {
            code: "cancelled",
            message: "PDF rendering was cancelled.",
        };
    }

    if (
        code === "empty" ||
        name === "EmptyPDFError"
    ) {
        return {
            code: "empty",
            message: "Unable to preview this PDF (file is empty or invalid).",
        };
    }

    if (
        name === "PasswordException" ||
        /password/i.test(name) ||
        ((code === 1 || code === 2) && /password/i.test(message)) ||
        /no password given|incorrect password|password-protected/i.test(message)
    ) {
        return {
            code: "password",
            message: "This PDF is password-protected and cannot be previewed in-app.",
        };
    }

    if (
        name === "InvalidPDFException" ||
        name === "FormatError" ||
        name === "MissingPDFException" ||
        /invalid pdf|corrupt|format error|missing pdf|bad xref|invalid root/i.test(message)
    ) {
        return {
            code: "invalid",
            message: "Unable to preview this PDF (file may be corrupted or unsupported).",
        };
    }

    return {
        code: "load_error",
        message: "Unable to preview this PDF right now. You can download it to view externally.",
    };
}

/**
 * Validate whether an image URL is safe to display in the ID Card Viewer.
 * Permits non-SVG `data:image/` URLs (matching sanitize.js) and standard same-browser `blob:` URLs.
 *
 * @param {unknown} src
 * @returns {boolean}
 */
export function isSafeViewerImageSrc(src) {
    if (typeof src !== "string") return false;
    const trimmed = src.trim();
    if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) return false;
    if (SAFE_DATA_IMAGE_RE.test(trimmed)) {
        return !SVG_DATA_IMAGE_RE.test(trimmed);
    }
    if (SAFE_BLOB_URL_RE.test(trimmed)) {
        return true;
    }
    return false;
}

const SAFE_DOWNLOAD_IMAGE_MIME_EXT = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "image/bmp": ".bmp",
    "image/avif": ".avif",
    "image/heic": ".heic",
};

const SAFE_BASE64_DATA_IMAGE_RE = /^data:(image\/[a-z0-9.+-]+)(?:;[a-z0-9.=+-]+)*;base64,([^\s]+)$/i;
const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function sanitizeDownloadImageStem(suggestedName) {
    if (typeof suggestedName !== "string") return "enotesmgr-image";
    let s = suggestedName
        .replace(/[\u0000-\u001f\u007f]/g, "")
        .replace(/[/\\:*?"<>|]+/g, "_")
        .replace(/\.{2,}/g, "_")
        .replace(/_+/g, "_")
        .replace(/^[\s._-]+|[\s._-]+$/g, "")
        .trim();
    s = s
        .replace(/\.(?:jpe?g|png|webp|gif|bmp|avif|heic)$/i, "")
        .replace(/[\s._-]+$/g, "")
        .trim();
    if (s.length > 100) {
        s = s.slice(0, 100).replace(/[\s._-]+$/g, "").trim();
    }
    return s || "enotesmgr-image";
}

/**
 * Validate a base64 image data URL against a strict raster image MIME allowlist and
 * decode it into a safe downloadable Blob + sanitized filename.
 * Rejects SVG, javascript:, remote http(s):, blob:, non-base64, and malformed base64 inputs.
 *
 * @param {unknown} dataUrl
 * @param {unknown} [suggestedName]
 * @returns {{ filename: string, mimeType: string, bytes: Uint8Array, blob: Blob | null } | null}
 */
export function buildSafeImageDownloadSpec(dataUrl, suggestedName) {
    if (typeof dataUrl !== "string" || CONTROL_CHAR_RE.test(dataUrl)) return null;
    if (!isSafeViewerImageSrc(dataUrl)) return null;
    const trimmed = dataUrl.trim();
    const match = SAFE_BASE64_DATA_IMAGE_RE.exec(trimmed);
    if (!match) return null;

    const mimeType = match[1].toLowerCase();
    const ext = SAFE_DOWNLOAD_IMAGE_MIME_EXT[mimeType];
    if (!ext) return null;

    const b64 = match[2];
    if (!b64 || b64.length % 4 === 1 || !STRICT_BASE64_RE.test(b64)) return null;
    if (b64.includes("=") && b64.length % 4 !== 0) return null;

    let binary;
    try {
        binary = atob(b64);
    } catch {
        return null;
    }
    if (!binary || binary.length === 0) return null;

    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    const blob = typeof Blob === "function" ? new Blob([bytes], { type: mimeType }) : null;
    const stem = sanitizeDownloadImageStem(suggestedName);
    return {
        filename: `${stem}${ext}`,
        mimeType,
        bytes,
        blob,
    };
}

/**
 * Format the side indicator badge for the Front/Back ID Card Viewer.
 *
 * @param {number} index - Zero-based active image index
 * @param {number} total - Total number of images
 * @returns {string}
 */
export function formatIdSideBadge(index, total) {
    const safeTotal = Math.max(1, Math.floor(Number(total) || 1));
    const safeIndex = Math.min(Math.max(0, Math.floor(Number(index) || 0)), safeTotal - 1);
    if (safeTotal === 2) {
        return safeIndex === 0 ? "Front (1 / 2)" : "Back (2 / 2)";
    }
    return `Side ${safeIndex + 1} / ${safeTotal}`;
}

function getElementAttr(el, name) {
    if (!el || typeof el !== "object") return null;
    if (typeof el.getAttribute === "function") {
        return el.getAttribute(name);
    }
    if (name in el && el[name] !== undefined && el[name] !== null) {
        return String(el[name]);
    }
    return null;
}

function isUiIconImage(img) {
    const ariaHidden = (getElementAttr(img, "aria-hidden") || "").trim().toLowerCase();
    if (ariaHidden === "true") return true;

    const role = (getElementAttr(img, "role") || "").trim().toLowerCase();
    if (role === "presentation" || role === "none") return true;

    if (
        getElementAttr(img, "data-ui-icon") !== null ||
        getElementAttr(img, "data-icon") !== null
    ) {
        return true;
    }

    const cls = typeof img.className === "string"
        ? img.className
        : (getElementAttr(img, "class") || "");
    if (cls && UI_ICON_CLASS_RE.test(cls)) return true;

    if (typeof img.closest === "function") {
        if (img.closest("button, .toolbar, .note-toolbar, .media-embed-del, .pdf-toolbar")) {
            return true;
        }
    }

    return false;
}

/**
 * Extract valid embedded note images (`data:image/` non-SVG or safe `blob:`) from a DOM container,
 * ignoring UI icons, decorative images, and unsafe/external URLs.
 *
 * @param {Element | null | undefined} el
 * @returns {Array<{ src: string, alt: string, label: string }>}
 */
export function extractEmbeddedImagesFromElement(el) {
    if (!el || typeof el.querySelectorAll !== "function") {
        return [];
    }
    const nodes = el.querySelectorAll("img");
    const results = [];
    for (const img of nodes) {
        if (!img || isUiIconImage(img)) continue;
        // Prefer raw attribute to avoid browser resolving relative icon paths into http(s) URLs.
        const rawSrc = getElementAttr(img, "src") ?? (typeof img.src === "string" ? img.src : "");
        const trimmedSrc = typeof rawSrc === "string" ? rawSrc.trim() : "";
        if (!isSafeViewerImageSrc(trimmedSrc)) continue;

        const alt = (getElementAttr(img, "alt") || "").trim();
        const label = (
            getElementAttr(img, "data-label") ||
            getElementAttr(img, "title") ||
            alt
        ).trim();
        results.push({ src: trimmedSrc, alt, label });
    }
    return results;
}

function toUint8Array(input) {
    if (input instanceof Uint8Array) {
        return input;
    }
    if (input instanceof ArrayBuffer) {
        return new Uint8Array(input);
    }
    if (ArrayBuffer.isView(input)) {
        return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    return null;
}

function createEl(tag, { id, className, text, attrs } = {}) {
    const el = document.createElement(tag);
    if (id) el.id = id;
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    if (attrs) {
        for (const [k, v] of Object.entries(attrs)) {
            if (v !== undefined && v !== null) {
                el.setAttribute(k, String(v));
            }
        }
    }
    return el;
}

function setButtonDisabled(btn, shouldDisable, fallbackFocusEl) {
    if (!btn) return;
    if (
        shouldDisable &&
        typeof document !== "undefined" &&
        document.activeElement === btn &&
        fallbackFocusEl &&
        typeof fallbackFocusEl.focus === "function"
    ) {
        fallbackFocusEl.focus();
    }
    btn.disabled = shouldDisable;
}

function pointerDistance(p1, p2) {
    return Math.hypot(p2.x - p1.x, p2.y - p1.y);
}

/**
 * Attach 2-pointer pinch-zoom and optional 1-pointer drag panning to a viewport element.
 * Returns a cleanup function that detaches all listeners cleanly.
 */
function attachPinchAndPan(viewport, {
    getScale,
    onPinchMove,
    onPinchEnd,
    onPanDelta,
}) {
    const pointers = new Map();
    let pinchActive = false;
    let pinchStartDist = 0;
    let pinchStartScale = PDF_DEFAULT_SCALE;
    let lastSinglePos = null;

    function onPointerDown(e) {
        if (!e || e.pointerId === undefined) return;
        // Only handle primary button for mouse pointers; allow all touch/pen pointers.
        if (e.pointerType === "mouse" && e.button !== 0) return;

        pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
        if (typeof viewport.setPointerCapture === "function") {
            try {
                viewport.setPointerCapture(e.pointerId);
            } catch { /* synthetic events may not have active pointerId */ }
        }

        if (pointers.size === 2) {
            const [p1, p2] = Array.from(pointers.values());
            pinchStartDist = pointerDistance(p1, p2);
            pinchStartScale = getScale();
            pinchActive = pinchStartDist > 0;
            lastSinglePos = null;
        } else if (pointers.size === 1) {
            lastSinglePos = { x: e.clientX, y: e.clientY };
        }
    }

    function onPointerMove(e) {
        if (!e || !pointers.has(e.pointerId)) return;
        pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });

        if (pointers.size === 2 && pinchActive && pinchStartDist > 0) {
            const [p1, p2] = Array.from(pointers.values());
            const dist = pointerDistance(p1, p2);
            if (dist > 0) {
                const nextScale = clampPdfScale(pinchStartScale * (dist / pinchStartDist));
                onPinchMove(nextScale);
            }
            return;
        }

        if (pointers.size === 1 && !pinchActive && lastSinglePos && typeof onPanDelta === "function") {
            const dx = e.clientX - lastSinglePos.x;
            const dy = e.clientY - lastSinglePos.y;
            lastSinglePos = { x: e.clientX, y: e.clientY };
            if (dx !== 0 || dy !== 0) {
                onPanDelta(dx, dy);
            }
        }
    }

    function onPointerEnd(e) {
        if (!e || !pointers.has(e.pointerId)) return;
        pointers.delete(e.pointerId);
        if (typeof viewport.releasePointerCapture === "function") {
            try {
                if (viewport.hasPointerCapture?.(e.pointerId)) {
                    viewport.releasePointerCapture(e.pointerId);
                }
            } catch { /* ignore */ }
        }

        if (pinchActive && pointers.size < 2) {
            pinchActive = false;
            pinchStartDist = 0;
            onPinchEnd();
        }
        if (pointers.size === 1) {
            const [remaining] = Array.from(pointers.values());
            lastSinglePos = { x: remaining.x, y: remaining.y };
        } else {
            lastSinglePos = null;
        }
    }

    viewport.addEventListener("pointerdown", onPointerDown);
    viewport.addEventListener("pointermove", onPointerMove);
    viewport.addEventListener("pointerup", onPointerEnd);
    viewport.addEventListener("pointercancel", onPointerEnd);
    viewport.addEventListener("lostpointercapture", onPointerEnd);

    return () => {
        pointers.clear();
        pinchActive = false;
        pinchStartDist = 0;
        lastSinglePos = null;
        viewport.removeEventListener("pointerdown", onPointerDown);
        viewport.removeEventListener("pointermove", onPointerMove);
        viewport.removeEventListener("pointerup", onPointerEnd);
        viewport.removeEventListener("pointercancel", onPointerEnd);
        viewport.removeEventListener("lostpointercapture", onPointerEnd);
    };
}

function renderPdfErrorFallback(container, message, onDownload) {
    container.replaceChildren();
    const box = createEl("div", {
        className: "pdf-error-box",
        attrs: { role: "alert" },
    });
    const textEl = createEl("p", {
        className: "pdf-error-message",
        text: message,
    });
    box.appendChild(textEl);

    if (typeof onDownload === "function") {
        const btnDownload = createEl("button", {
            id: "btn-pdf-download",
            className: "btn btn-tonal btn-sm pdf-error-download-btn",
            text: "Download PDF",
            attrs: { type: "button" },
        });
        btnDownload.addEventListener("click", () => {
            onDownload();
        });
        box.appendChild(btnDownload);
    }

    container.appendChild(box);
}

/**
 * Mount a secure in-RAM PDF.js viewer inside `container`.
 *
 * @param {HTMLElement} container
 * @param {Uint8Array | ArrayBuffer} pdfBytes
 * @param {{
 *   fileName?: string,
 *   onDownload?: () => void,
 *   onError?: (err: unknown) => void,
 *   onStatusAnnounce?: (msg: string) => void,
 *   _pdfjsLoader?: () => Promise<any>,
 * }} [options]
 * @returns {{
 *   ready: Promise<{ ok: boolean, numPages?: number, errorCode?: string }>,
 *   destroy: () => Promise<void>,
 *   goToPage: (pageNum: number) => Promise<void>,
 *   setZoom: (scale: number) => Promise<void>,
 *   rotate: (deltaDeg?: number) => Promise<void>,
 *   getState: () => {
 *     pageNum: number,
 *     numPages: number,
 *     scale: number,
 *     rotation: number,
 *     isFullscreen: boolean,
 *     destroyed: boolean,
 *     status: string,
 *   },
 * }}
 */
export function mountInRamPdfViewer(container, pdfBytes, options = {}) {
    const fileName = typeof options.fileName === "string" ? options.fileName.trim() : "";
    const onDownload = typeof options.onDownload === "function" ? options.onDownload : null;
    const onError = typeof options.onError === "function" ? options.onError : null;
    const onStatusAnnounce = typeof options.onStatusAnnounce === "function" ? options.onStatusAnnounce : null;
    const pdfjsLoader = typeof options._pdfjsLoader === "function" ? options._pdfjsLoader : loadPdfJs;

    let destroyed = false;
    let status = "loading";
    let pageNum = 1;
    let numPages = 0;
    let scale = PDF_DEFAULT_SCALE;
    let renderedScale = PDF_DEFAULT_SCALE;
    let rotation = 0;
    let isFullscreen = false;

    let loadingTask = null;
    let pdfDoc = null;
    let activeRenderTask = null;
    let renderGeneration = 0;
    let fullscreenDialog = null;
    let detachPointers = null;
    let pinchRenderTimer = null;

    function notifyError(err) {
        if (!onError) return;
        try {
            onError(err);
        } catch (cbErr) {
            console.error("PDF viewer onError callback failed", cbErr);
        }
    }

    function announce(msg) {
        if (!onStatusAnnounce) return;
        try {
            onStatusAnnounce(msg);
        } catch (cbErr) {
            console.error("PDF viewer onStatusAnnounce callback failed", cbErr);
        }
    }

    function getState() {
        return {
            pageNum,
            numPages,
            scale,
            rotation,
            isFullscreen,
            destroyed,
            status,
        };
    }

    const bytes = toUint8Array(pdfBytes);
    if (!container || !bytes || bytes.byteLength === 0) {
        const emptyErr = Object.assign(new Error("Empty or invalid PDF data"), {
            name: "EmptyPDFError",
            code: "empty",
        });
        const classified = classifyPdfError(emptyErr);
        status = "error";
        if (container && typeof container.replaceChildren === "function") {
            renderPdfErrorFallback(container, classified.message, onDownload);
        }
        notifyError(emptyErr);
        return {
            ready: Promise.resolve({ ok: false, errorCode: classified.code }),
            destroy: async () => {
                destroyed = true;
                if (container && typeof container.replaceChildren === "function") {
                    container.replaceChildren();
                }
            },
            goToPage: async () => {},
            setZoom: async () => {},
            rotate: async () => {},
            getState,
        };
    }

    // Build viewer DOM strictly with document.createElement + textContent (no raw HTML injection).
    container.replaceChildren();

    const viewerRoot = createEl("div", {
        className: "pdf-viewer-root",
    });

    const toolbar = createEl("div", {
        className: "pdf-toolbar",
        attrs: { role: "toolbar", "aria-label": fileName ? `PDF controls for ${fileName}` : "PDF controls" },
    });

    const navGroup = createEl("div", { className: "pdf-toolbar-group" });
    const btnPrev = createEl("button", {
        id: "btn-pdf-prev",
        className: "btn btn-tonal btn-sm",
        text: "◀ Prev",
        attrs: { type: "button", disabled: "", "aria-label": "Previous page" },
    });
    const pageIndicator = createEl("span", {
        id: "pdf-page-indicator",
        className: "pdf-page-indicator",
        text: "Page 1 / —",
        attrs: { "aria-live": "polite" },
    });
    const btnNext = createEl("button", {
        id: "btn-pdf-next",
        className: "btn btn-tonal btn-sm",
        text: "Next ▶",
        attrs: { type: "button", disabled: "", "aria-label": "Next page" },
    });
    navGroup.append(btnPrev, pageIndicator, btnNext);

    const zoomGroup = createEl("div", { className: "pdf-toolbar-group" });
    const btnZoomOut = createEl("button", {
        id: "btn-pdf-zoom-out",
        className: "btn btn-tonal btn-sm",
        text: "−",
        attrs: { type: "button", disabled: "", "aria-label": "Zoom out" },
    });
    const zoomLabel = createEl("span", {
        id: "pdf-zoom-label",
        className: "pdf-zoom-label",
        text: "100%",
        attrs: { "aria-live": "polite" },
    });
    const btnZoomIn = createEl("button", {
        id: "btn-pdf-zoom-in",
        className: "btn btn-tonal btn-sm",
        text: "+",
        attrs: { type: "button", disabled: "", "aria-label": "Zoom in" },
    });
    const btnZoomReset = createEl("button", {
        id: "btn-pdf-zoom-reset",
        className: "btn btn-tonal btn-sm",
        text: "Reset",
        attrs: { type: "button", disabled: "", "aria-label": "Reset zoom to 100%" },
    });
    zoomGroup.append(btnZoomOut, zoomLabel, btnZoomIn, btnZoomReset);

    const actionGroup = createEl("div", { className: "pdf-toolbar-group" });
    const btnRotate = createEl("button", {
        id: "btn-pdf-rotate",
        className: "btn btn-tonal btn-sm",
        text: "↻ 90°",
        attrs: { type: "button", disabled: "", "aria-label": "Rotate 90 degrees clockwise" },
    });
    const btnFullscreen = createEl("button", {
        id: "btn-pdf-fullscreen",
        className: "btn btn-tonal btn-sm",
        text: "⛶ Fullscreen",
        attrs: { type: "button", disabled: "", "aria-pressed": "false", "aria-label": "Toggle fullscreen PDF preview" },
    });
    actionGroup.append(btnRotate, btnFullscreen);

    let btnDownload = null;
    if (onDownload) {
        btnDownload = createEl("button", {
            id: "btn-pdf-download",
            className: "btn btn-tonal btn-sm",
            text: "Download",
            attrs: { type: "button", "aria-label": "Download PDF file" },
        });
        actionGroup.appendChild(btnDownload);
    }

    toolbar.append(navGroup, zoomGroup, actionGroup);

    const loadingStatus = createEl("div", {
        className: "pdf-loading-status",
        text: "Loading PDF preview...",
        attrs: { role: "status", "aria-live": "polite" },
    });

    const viewportEl = createEl("div", {
        className: "pdf-canvas-viewport",
        attrs: {
            tabindex: "0",
            role: "region",
            "aria-label": fileName ? `PDF page preview: ${fileName}` : "PDF page preview",
        },
    });
    // Scope touch-action strictly to the canvas viewport so surrounding UI scrolls normally.
    viewportEl.style.touchAction = "none";

    const canvas = createEl("canvas", {
        className: "pdf-page-canvas",
    });
    viewportEl.appendChild(canvas);

    viewerRoot.append(toolbar, loadingStatus, viewportEl);
    container.appendChild(viewerRoot);

    function syncControls() {
        const loaded = Boolean(pdfDoc) && !destroyed && status === "ready";
        pageIndicator.textContent = numPages > 0 ? `Page ${pageNum} / ${numPages}` : "Page 1 / —";
        zoomLabel.textContent = `${Math.round(scale * 100)}%`;

        setButtonDisabled(btnPrev, !loaded || pageNum <= 1, viewportEl);
        setButtonDisabled(btnNext, !loaded || pageNum >= numPages, viewportEl);
        setButtonDisabled(btnZoomOut, !loaded || scale <= PDF_MIN_SCALE, viewportEl);
        setButtonDisabled(btnZoomIn, !loaded || scale >= PDF_MAX_SCALE, viewportEl);
        setButtonDisabled(btnZoomReset, !loaded || scale === PDF_DEFAULT_SCALE, viewportEl);
        setButtonDisabled(btnRotate, !loaded, viewportEl);
        setButtonDisabled(btnFullscreen, !loaded, viewportEl);
        btnFullscreen.textContent = isFullscreen ? "✕ Exit Fullscreen" : "⛶ Fullscreen";
        btnFullscreen.setAttribute("aria-pressed", isFullscreen ? "true" : "false");
    }

    async function cancelActiveRender() {
        const task = activeRenderTask;
        activeRenderTask = null;
        if (!task) return;
        try {
            if (typeof task.cancel === "function") {
                task.cancel();
            }
        } catch { /* ignore */ }
        try {
            await task.promise;
        } catch { /* RenderingCancelledException is expected */ }
    }

    let completedRenderSeq = 0;

    async function renderCurrentPage() {
        if (destroyed || !pdfDoc) return;
        const myGen = ++renderGeneration;
        delete canvas.dataset.renderedPage;

        await cancelActiveRender();
        if (destroyed || myGen !== renderGeneration || !pdfDoc) return;

        try {
            const page = await pdfDoc.getPage(pageNum);
            if (destroyed || myGen !== renderGeneration || !pdfDoc) return;

            const intrinsicRotate = Number(page.rotate) || 0;
            const effectiveRotate = normalizeRotation(intrinsicRotate + rotation);
            const pdfViewport = page.getViewport({ scale, rotation: effectiveRotate });

            const cssWidth = Math.max(1, pdfViewport.width);
            const cssHeight = Math.max(1, pdfViewport.height);
            const rawDpr = Math.min(Math.max(Number(globalThis.devicePixelRatio) || 1, 1), PDF_MAX_DPR);
            const maxDprForPixels = Math.sqrt(MAX_CANVAS_PIXELS / (cssWidth * cssHeight));
            const effectiveDpr = Math.max(0.25, Math.min(rawDpr, maxDprForPixels));

            const pixelWidth = Math.max(1, Math.floor(cssWidth * effectiveDpr));
            const pixelHeight = Math.max(1, Math.floor(cssHeight * effectiveDpr));

            canvas.style.transform = "";
            canvas.width = pixelWidth;
            canvas.height = pixelHeight;
            canvas.style.width = `${Math.floor(cssWidth)}px`;
            canvas.style.height = `${Math.floor(cssHeight)}px`;

            const transform = effectiveDpr !== 1
                ? [effectiveDpr, 0, 0, effectiveDpr, 0, 0]
                : undefined;

            const renderParams = transform
                ? { canvas, viewport: pdfViewport, transform }
                : { canvas, viewport: pdfViewport };

            const task = page.render(renderParams);
            activeRenderTask = task;

            try {
                await task.promise;
            } catch (renderErr) {
                const classified = classifyPdfError(renderErr);
                if (classified.code === "cancelled" || destroyed || myGen !== renderGeneration) {
                    return;
                }
                throw renderErr;
            } finally {
                if (activeRenderTask === task) {
                    activeRenderTask = null;
                }
            }

            if (destroyed || myGen !== renderGeneration) return;
            renderedScale = scale;
            canvas.dataset.renderedPage = String(pageNum);
            canvas.dataset.renderSeq = String(++completedRenderSeq);
            syncControls();
            announce(`Page ${pageNum} of ${numPages}, ${Math.round(scale * 100)}%`);
        } catch (err) {
            if (destroyed || myGen !== renderGeneration) return;
            const classified = classifyPdfError(err);
            if (classified.code === "cancelled") return;
            status = "error";
            closeFullscreenDialog();
            renderPdfErrorFallback(container, classified.message, onDownload);
            notifyError(err);
        }
    }

    async function goToPage(targetPage) {
        if (destroyed || !pdfDoc || numPages <= 0) return;
        const clamped = Math.min(Math.max(1, Math.trunc(Number(targetPage) || 1)), numPages);
        if (clamped === pageNum && status === "ready") return;
        pageNum = clamped;
        syncControls();
        await renderCurrentPage();
    }

    async function setZoom(targetScale) {
        if (destroyed || !pdfDoc) return;
        const clamped = clampPdfScale(targetScale);
        if (clamped === scale && canvas.style.transform === "") return;
        scale = clamped;
        syncControls();
        await renderCurrentPage();
    }

    async function rotate(deltaDeg = 90) {
        if (destroyed || !pdfDoc) return;
        const step = Number.isFinite(Number(deltaDeg)) ? Number(deltaDeg) : 90;
        rotation = normalizeRotation(rotation + step);
        syncControls();
        await renderCurrentPage();
    }

    function restoreFromFullscreen() {
        isFullscreen = false;
        const dlg = fullscreenDialog;
        fullscreenDialog = null;
        if (dlg) {
            dlg.removeEventListener("cancel", onFullscreenDialogCancel);
            dlg.removeEventListener("close", onFullscreenDialogClose);
            dlg.returnValue = "";
            if (!destroyed && container && viewerRoot.parentNode !== container) {
                container.appendChild(viewerRoot);
            }
            if (dlg.open && typeof dlg.close === "function") {
                try {
                    dlg.close();
                } catch { /* ignore */ }
            }
            dlg.remove();
        }
        syncControls();
    }

    function onFullscreenDialogCancel(e) {
        if (e && typeof e.preventDefault === "function") {
            e.preventDefault();
        }
        restoreFromFullscreen();
    }

    function onFullscreenDialogClose() {
        restoreFromFullscreen();
    }

    function closeFullscreenDialog() {
        if (!fullscreenDialog) return;
        restoreFromFullscreen();
    }

    function openFullscreenDialog() {
        if (destroyed || !pdfDoc || isFullscreen) return;

        const titleId = `pdf-fs-title-${Date.now()}`;
        const dlg = createEl("dialog", {
            className: "modal-dialog pdf-fullscreen-dialog",
            attrs: { "aria-labelledby": titleId },
        });
        dlg.style.overscrollBehavior = "contain";

        const shell = createEl("div", { className: "pdf-fullscreen-shell" });
        const header = createEl("div", { className: "pdf-fullscreen-header" });
        const heading = createEl("h1", {
            id: titleId,
            className: "pdf-fullscreen-title",
            text: fileName || "PDF Preview",
        });
        const body = createEl("div", { className: "pdf-fullscreen-body" });

        header.appendChild(heading);
        // Move the live in-RAM viewer root into the native modal <dialog> so there are
        // zero duplicate IDs and zero duplicated canvas memory.
        body.appendChild(viewerRoot);
        shell.append(header, body);
        dlg.appendChild(shell);

        fullscreenDialog = dlg;
        isFullscreen = true;
        dlg.addEventListener("cancel", onFullscreenDialogCancel);
        dlg.addEventListener("close", onFullscreenDialogClose);
        document.body.appendChild(dlg);

        if (typeof dlg.showModal === "function") {
            dlg.showModal();
        } else {
            dlg.setAttribute("open", "");
        }
        syncControls();
        btnFullscreen.focus();
    }

    function onPrevClick() { void goToPage(pageNum - 1); }
    function onNextClick() { void goToPage(pageNum + 1); }
    function onZoomOutClick() { void setZoom(scale - PDF_ZOOM_STEP); }
    function onZoomInClick() { void setZoom(scale + PDF_ZOOM_STEP); }
    function onZoomResetClick() { void setZoom(PDF_DEFAULT_SCALE); }
    function onRotateClick() { void rotate(90); }
    function onFullscreenClick() {
        if (isFullscreen) {
            closeFullscreenDialog();
        } else {
            openFullscreenDialog();
        }
    }
    function onDownloadClick() {
        if (onDownload) onDownload();
    }

    function onViewportKeyDown(e) {
        if (destroyed || !pdfDoc) return;
        if (e.ctrlKey || e.metaKey || e.altKey) return;

        switch (e.key) {
            case "ArrowLeft":
            case "PageUp":
                e.preventDefault();
                void goToPage(pageNum - 1);
                break;
            case "ArrowRight":
            case "PageDown":
                e.preventDefault();
                void goToPage(pageNum + 1);
                break;
            case "+":
            case "=":
                e.preventDefault();
                void setZoom(scale + PDF_ZOOM_STEP);
                break;
            case "-":
            case "_":
                e.preventDefault();
                void setZoom(scale - PDF_ZOOM_STEP);
                break;
            case "0":
                e.preventDefault();
                void setZoom(PDF_DEFAULT_SCALE);
                break;
            case "r":
            case "R":
                e.preventDefault();
                void rotate(90);
                break;
            default:
                break;
        }
    }

    btnPrev.addEventListener("click", onPrevClick);
    btnNext.addEventListener("click", onNextClick);
    btnZoomOut.addEventListener("click", onZoomOutClick);
    btnZoomIn.addEventListener("click", onZoomInClick);
    btnZoomReset.addEventListener("click", onZoomResetClick);
    btnRotate.addEventListener("click", onRotateClick);
    btnFullscreen.addEventListener("click", onFullscreenClick);
    if (btnDownload) {
        btnDownload.addEventListener("click", onDownloadClick);
    }
    viewportEl.addEventListener("keydown", onViewportKeyDown);

    detachPointers = attachPinchAndPan(viewportEl, {
        getScale: () => scale,
        onPinchMove: (nextScale) => {
            if (destroyed || !pdfDoc) return;
            scale = nextScale;
            zoomLabel.textContent = `${Math.round(scale * 100)}%`;
            const ratio = renderedScale > 0 ? scale / renderedScale : 1;
            canvas.style.transformOrigin = "top left";
            canvas.style.transform = ratio === 1 ? "" : `scale(${ratio})`;
            if (pinchRenderTimer) clearTimeout(pinchRenderTimer);
            pinchRenderTimer = setTimeout(() => {
                pinchRenderTimer = null;
                void renderCurrentPage();
            }, 140);
        },
        onPinchEnd: () => {
            if (pinchRenderTimer) {
                clearTimeout(pinchRenderTimer);
                pinchRenderTimer = null;
            }
            if (!destroyed && pdfDoc) {
                void renderCurrentPage();
            }
        },
        onPanDelta: (dx, dy) => {
            viewportEl.scrollLeft -= dx;
            viewportEl.scrollTop -= dy;
        },
    });

    async function destroy() {
        if (destroyed) return;
        destroyed = true;
        status = "destroyed";
        renderGeneration += 1;

        if (pinchRenderTimer) {
            clearTimeout(pinchRenderTimer);
            pinchRenderTimer = null;
        }

        btnPrev.removeEventListener("click", onPrevClick);
        btnNext.removeEventListener("click", onNextClick);
        btnZoomOut.removeEventListener("click", onZoomOutClick);
        btnZoomIn.removeEventListener("click", onZoomInClick);
        btnZoomReset.removeEventListener("click", onZoomResetClick);
        btnRotate.removeEventListener("click", onRotateClick);
        btnFullscreen.removeEventListener("click", onFullscreenClick);
        if (btnDownload) {
            btnDownload.removeEventListener("click", onDownloadClick);
        }
        viewportEl.removeEventListener("keydown", onViewportKeyDown);

        if (detachPointers) {
            detachPointers();
            detachPointers = null;
        }

        closeFullscreenDialog();

        try {
            await cancelActiveRender();
        } finally {
            const docToDestroy = pdfDoc;
            const taskToDestroy = loadingTask;
            pdfDoc = null;
            loadingTask = null;

            try {
                if (docToDestroy && typeof docToDestroy.destroy === "function") {
                    await docToDestroy.destroy();
                } else if (taskToDestroy && typeof taskToDestroy.destroy === "function") {
                    await taskToDestroy.destroy();
                }
            } catch { /* ignore cleanup errors */ }

            // Release backing canvas pixel memory immediately.
            canvas.width = 0;
            canvas.height = 0;
            canvas.style.width = "";
            canvas.style.height = "";
            canvas.style.transform = "";

            if (container && typeof container.replaceChildren === "function") {
                container.replaceChildren();
            }
        }
    }

    const ready = (async () => {
        try {
            const pdfjsLib = await pdfjsLoader();
            if (destroyed) {
                return { ok: false, errorCode: "destroyed" };
            }

            const { wasmUrl, iccUrl } = getPdfJsAssetUrls();
            // Always slice bytes because PDF.js transfers the buffer to its Web Worker,
            // which detaches the passed Uint8Array's underlying ArrayBuffer.
            loadingTask = pdfjsLib.getDocument({
                data: bytes.slice(),
                wasmUrl,
                iccUrl,
                enableScripting: false,
                enableXfa: false,
                useSystemFonts: true,
                disableRange: true,
                disableStream: true,
                isEvalSupported: false,
            });

            const doc = await loadingTask.promise;
            if (destroyed) {
                try {
                    if (doc && typeof doc.destroy === "function") {
                        await doc.destroy();
                    }
                } catch { /* ignore */ }
                return { ok: false, errorCode: "destroyed" };
            }

            pdfDoc = doc;
            numPages = Math.max(0, Number(doc.numPages) || 0);
            if (numPages === 0) {
                const emptyPagesErr = Object.assign(new Error("PDF document contains no pages"), {
                    name: "InvalidPDFException",
                });
                throw emptyPagesErr;
            }

            status = "ready";
            loadingStatus.remove();
            syncControls();
            await renderCurrentPage();

            if (destroyed) {
                return { ok: false, errorCode: "destroyed" };
            }
            return { ok: true, numPages };
        } catch (err) {
            if (destroyed) {
                return { ok: false, errorCode: "destroyed" };
            }
            const classified = classifyPdfError(err);
            status = "error";

            const taskToDestroy = loadingTask;
            loadingTask = null;
            if (taskToDestroy && typeof taskToDestroy.destroy === "function") {
                try {
                    await taskToDestroy.destroy();
                } catch { /* ignore */ }
            }

            renderPdfErrorFallback(container, classified.message, onDownload);
            notifyError(err);
            return { ok: false, errorCode: classified.code };
        }
    })();

    return {
        ready,
        destroy,
        goToPage,
        setZoom,
        rotate,
        getState,
    };
}

function triggerDirectImageDownload(spec) {
    if (!spec || !spec.blob || typeof document === "undefined" || typeof URL === "undefined") return false;
    const url = URL.createObjectURL(spec.blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = spec.filename;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => {
        try { URL.revokeObjectURL(url); } catch { /* ignore */ }
    }, 1500);
    return true;
}

function defaultImageSuggestedName(noteName, item, index, total) {
    const base = (noteName || "").trim();
    if (total <= 1) {
        return base || item?.label || item?.alt || "enotesmgr-image";
    }
    const side = total === 2 ? (index === 0 ? "front" : "back") : `side-${index + 1}`;
    return base ? `${base}-${side}` : (item?.label || item?.alt || `enotesmgr-image-${side}`);
}

/**
 * Open a native `<dialog>` paired Front/Back ID Card Viewer (or single-image lightbox)
 * for embedded or standalone note images.
 * Auto-closes and scrubs `img.removeAttribute("src")` on `visibilitychange` (hidden),
 * `window` `blur` (unless `options.closeOnBlur === false` or briefly guarded during a Save
 * download), or explicit `close()`.
 *
 * @param {Array<{ src: string, alt?: string, label?: string }>} images
 * @param {{
 *   noteName?: string,
 *   onClose?: () => void,
 *   onSaveImage?: (img: { src: string, alt: string, label: string }, index: number) => void | Promise<void>,
 *   isSensitive?: boolean,
 *   closeOnBlur?: boolean,
 * }} [options]
 * @returns {{ close: () => void, dialog: HTMLDialogElement | null, isBlurGuarded: () => boolean }}
 */
export function openFrontBackIdViewer(images, options = {}) {
    const validImages = Array.isArray(images)
        ? images
            .filter((item) => item && isSafeViewerImageSrc(item.src))
            .map((item) => ({
                src: item.src.trim(),
                alt: typeof item.alt === "string" ? item.alt.trim() : "",
                label: typeof item.label === "string" ? item.label.trim() : "",
            }))
        : [];

    if (validImages.length === 0) {
        return { close: () => {}, dialog: null, isBlurGuarded: () => false };
    }

    // Ensure only one #id-card-viewer-modal instance exists at a time.
    if (typeof _activeIdViewerClose === "function") {
        _activeIdViewerClose();
    }

    const noteName = typeof options.noteName === "string" ? options.noteName.trim() : "";
    const closeOnBlur = options.closeOnBlur !== false;
    const isSensitive = Boolean(options.isSensitive);
    const onSaveImage = typeof options.onSaveImage === "function" ? options.onSaveImage : null;
    const isSingleImage = validImages.length === 1;

    const LONG_PRESS_MS = 500;
    const LONG_PRESS_MOVE_PX = 10;
    const SAVE_BLUR_GUARD_MS = 2500;

    let currentIndex = 0;
    let scale = PDF_DEFAULT_SCALE;
    let rotation = 0;
    let panX = 0;
    let panY = 0;
    let closed = false;
    let suppressBlurUntil = 0;
    let longPressTimer = null;
    let longPressFired = false;
    let pressMoved = false;
    let gestureMultiTouch = false;
    let pressOrigin = null;
    const gesturePointers = new Set();

    const dialog = createEl("dialog", {
        id: "id-card-viewer-modal",
        className: `modal-dialog id-viewer-dialog${isSingleImage ? " is-single-image" : ""}`,
        attrs: { "aria-labelledby": "id-viewer-title" },
    });
    dialog.style.overscrollBehavior = "contain";

    const shell = createEl("div", { className: "id-viewer-shell" });

    const header = createEl("div", { className: "id-viewer-header" });
    const titleEl = createEl("h1", {
        id: "id-viewer-title",
        className: "id-viewer-title",
        text: isSingleImage
            ? (noteName ? `${noteName} — Image Viewer` : "Image Viewer")
            : (noteName ? `${noteName} — ID Card Viewer` : "ID Card Viewer"),
    });
    const badgeEl = createEl("span", {
        id: "id-viewer-badge",
        className: "id-viewer-badge",
        attrs: { "aria-live": "polite" },
    });
    if (isSingleImage) {
        badgeEl.hidden = true;
    }
    const btnClose = createEl("button", {
        id: "btn-id-close",
        className: "btn btn-tonal btn-sm",
        text: "✕ Close",
        attrs: { type: "button", "aria-label": isSingleImage ? "Close Image Viewer" : "Close ID Card Viewer" },
    });
    header.append(titleEl, badgeEl, btnClose);

    const stageEl = createEl("div", { className: "id-viewer-stage" });

    const viewportEl = createEl("div", {
        className: "id-viewer-viewport",
        attrs: {
            tabindex: "0",
            role: "region",
            "aria-label": isSingleImage ? "Full-screen image viewport" : "ID card image viewport",
        },
    });
    // Scope touch-action strictly to the image viewport so gestures never hijack surrounding controls.
    viewportEl.style.touchAction = "none";

    const imgEl = createEl("img", {
        className: "id-viewer-img",
        attrs: { draggable: "false" },
    });
    imgEl.style.transformOrigin = "center center";
    viewportEl.appendChild(imgEl);
    stageEl.appendChild(viewportEl);

    // Single-image floating Save action bar revealed cleanly on tap.
    let floatBar = null;
    let btnFloatSave = null;
    if (isSingleImage) {
        floatBar = createEl("div", {
            id: "id-viewer-float-bar",
            className: "id-viewer-float-bar",
            attrs: { role: "toolbar", "aria-label": "Quick image actions" },
        });
        floatBar.hidden = true;
        btnFloatSave = createEl("button", {
            id: "btn-id-float-save",
            className: "btn btn-filled btn-sm",
            text: "Save to Device",
            attrs: { type: "button", "aria-label": "Save image to device" },
        });
        floatBar.appendChild(btnFloatSave);
        stageEl.appendChild(floatBar);
    }

    // Inline top-layer-safe confirmation bar for Sensitive Note unencrypted image exports.
    const saveConfirmBar = createEl("div", {
        id: "id-viewer-save-confirm",
        className: "id-viewer-save-confirm",
        attrs: { role: "alert" },
    });
    saveConfirmBar.hidden = true;
    const saveConfirmText = createEl("span", {
        className: "id-viewer-save-confirm-text",
        text: "Export unencrypted image to device?",
    });
    const saveConfirmActions = createEl("div", { className: "id-viewer-save-confirm-actions" });
    const btnSaveCancel = createEl("button", {
        id: "btn-id-save-cancel",
        className: "btn btn-tonal btn-sm",
        text: "Cancel",
        attrs: { type: "button" },
    });
    const btnSaveConfirm = createEl("button", {
        id: "btn-id-save-confirm",
        className: "btn btn-filled btn-sm",
        text: "Save Unencrypted",
        attrs: { type: "button" },
    });
    saveConfirmActions.append(btnSaveCancel, btnSaveConfirm);
    saveConfirmBar.append(saveConfirmText, saveConfirmActions);

    const toolbar = createEl("div", {
        className: "id-viewer-toolbar",
        attrs: { role: "toolbar", "aria-label": isSingleImage ? "Image viewer controls" : "ID card viewer controls" },
    });

    const btnFlip = createEl("button", {
        id: "btn-id-flip",
        className: "btn btn-filled btn-sm",
        text: "🔄 Flip Front ↔ Back",
        attrs: { type: "button", "aria-label": "Flip between Front and Back" },
    });
    if (isSingleImage) {
        btnFlip.disabled = true;
        btnFlip.hidden = true;
        btnClose.setAttribute("autofocus", "");
    } else {
        btnFlip.setAttribute("autofocus", "");
    }
    toolbar.appendChild(btnFlip);

    let btnPrev = null;
    let btnNext = null;
    if (validImages.length > 2) {
        btnPrev = createEl("button", {
            id: "btn-id-prev",
            className: "btn btn-tonal btn-sm",
            text: "◀ Prev",
            attrs: { type: "button", "aria-label": "Previous ID image" },
        });
        btnNext = createEl("button", {
            id: "btn-id-next",
            className: "btn btn-tonal btn-sm",
            text: "Next ▶",
            attrs: { type: "button", "aria-label": "Next ID image" },
        });
        toolbar.append(btnPrev, btnNext);
    }

    const btnZoomOut = createEl("button", {
        id: "btn-id-zoom-out",
        className: "btn btn-tonal btn-sm",
        text: "−",
        attrs: { type: "button", "aria-label": "Zoom out" },
    });
    const zoomLabel = createEl("span", {
        id: "id-zoom-label",
        className: "id-zoom-label",
        text: "100%",
        attrs: { "aria-live": "polite" },
    });
    const btnZoomIn = createEl("button", {
        id: "btn-id-zoom-in",
        className: "btn btn-tonal btn-sm",
        text: "+",
        attrs: { type: "button", "aria-label": "Zoom in" },
    });
    const btnZoomReset = createEl("button", {
        id: "btn-id-zoom-reset",
        className: "btn btn-tonal btn-sm",
        text: "Reset",
        attrs: { type: "button", "aria-label": "Reset zoom and position" },
    });
    const btnRotate = createEl("button", {
        id: "btn-id-rotate",
        className: "btn btn-tonal btn-sm",
        text: "↻ 90°",
        attrs: { type: "button", "aria-label": "Rotate 90 degrees clockwise" },
    });
    const btnSave = createEl("button", {
        id: "btn-id-save",
        className: "btn btn-tonal btn-sm",
        text: "Save",
        attrs: { type: "button", "aria-label": "Save image to device" },
    });
    toolbar.append(btnZoomOut, zoomLabel, btnZoomIn, btnZoomReset, btnRotate, btnSave);

    shell.append(header, stageEl, saveConfirmBar, toolbar);
    dialog.appendChild(shell);

    function setFloatBarVisible(visible) {
        if (!floatBar) return;
        floatBar.hidden = !visible;
        btnSave.classList.toggle("is-highlighted", Boolean(visible));
    }

    function hideSaveConfirm() {
        saveConfirmBar.hidden = true;
    }

    function canSaveCurrentImage() {
        const item = validImages[currentIndex];
        if (!item) return false;
        const spec = buildSafeImageDownloadSpec(
            item.src,
            defaultImageSuggestedName(noteName, item, currentIndex, validImages.length),
        );
        return Boolean(spec);
    }

    function isBlurGuarded() {
        return Date.now() < suppressBlurUntil;
    }

    function performSaveCurrentImage() {
        if (closed) return;
        const item = validImages[currentIndex];
        if (!item) return;
        const fallbackName = defaultImageSuggestedName(noteName, item, currentIndex, validImages.length);
        const spec = buildSafeImageDownloadSpec(item.src, fallbackName);
        if (!spec) return;

        hideSaveConfirm();
        setFloatBarVisible(false);
        suppressBlurUntil = Date.now() + SAVE_BLUR_GUARD_MS;

        if (onSaveImage) {
            try {
                const res = onSaveImage({ ...item }, currentIndex);
                if (res && typeof res.catch === "function") {
                    res.catch((err) => console.error("ID viewer onSaveImage callback failed", err));
                }
            } catch (err) {
                console.error("ID viewer onSaveImage callback failed", err);
            }
            return;
        }

        triggerDirectImageDownload(spec);
    }

    function requestSaveCurrentImage() {
        if (closed || !canSaveCurrentImage()) return;
        if (isSensitive) {
            saveConfirmBar.hidden = false;
            btnSaveCancel.focus();
            return;
        }
        performSaveCurrentImage();
    }

    function clearLongPressTimer() {
        if (longPressTimer !== null) {
            clearTimeout(longPressTimer);
            longPressTimer = null;
        }
    }

    function applyTransform() {
        imgEl.style.transform = `translate(${Math.round(panX)}px, ${Math.round(panY)}px) scale(${scale}) rotate(${rotation}deg)`;
        zoomLabel.textContent = `${Math.round(scale * 100)}%`;
        setButtonDisabled(btnZoomOut, scale <= PDF_MIN_SCALE, viewportEl);
        setButtonDisabled(btnZoomIn, scale >= PDF_MAX_SCALE, viewportEl);
        setButtonDisabled(
            btnZoomReset,
            scale === PDF_DEFAULT_SCALE && panX === 0 && panY === 0 && rotation === 0,
            viewportEl,
        );
    }

    function renderActiveSide() {
        if (closed) return;
        hideSaveConfirm();
        setFloatBarVisible(false);
        const item = validImages[currentIndex];
        const badgeText = formatIdSideBadge(currentIndex, validImages.length);
        badgeEl.textContent = badgeText;
        imgEl.setAttribute("src", item.src);
        imgEl.alt = item.alt || item.label || badgeText;
        panX = 0;
        panY = 0;
        setButtonDisabled(btnPrev, currentIndex <= 0, viewportEl);
        setButtonDisabled(btnNext, currentIndex >= validImages.length - 1, viewportEl);
        const saveable = canSaveCurrentImage();
        setButtonDisabled(btnSave, !saveable, viewportEl);
        if (btnFloatSave) setButtonDisabled(btnFloatSave, !saveable, viewportEl);
        applyTransform();
    }

    function flipSide() {
        if (closed || validImages.length < 2) return;
        currentIndex = validImages.length === 2
            ? (currentIndex === 0 ? 1 : 0)
            : (currentIndex + 1) % validImages.length;
        renderActiveSide();
    }

    function stepSide(delta) {
        if (closed || validImages.length < 2) return;
        const next = Math.min(Math.max(0, currentIndex + delta), validImages.length - 1);
        if (next === currentIndex) return;
        currentIndex = next;
        renderActiveSide();
    }

    function setScale(nextScale) {
        if (closed) return;
        scale = clampPdfScale(nextScale);
        if (scale <= PDF_DEFAULT_SCALE) {
            panX = 0;
            panY = 0;
        }
        applyTransform();
    }

    function resetView() {
        if (closed) return;
        scale = PDF_DEFAULT_SCALE;
        rotation = 0;
        panX = 0;
        panY = 0;
        applyTransform();
    }

    function rotateSide(deltaDeg = 90) {
        if (closed) return;
        rotation = normalizeRotation(rotation + deltaDeg);
        applyTransform();
    }

    function onFlipClick() { flipSide(); }
    function onPrevClick() { stepSide(-1); }
    function onNextClick() { stepSide(1); }
    function onZoomOutClick() { setScale(scale - PDF_ZOOM_STEP); }
    function onZoomInClick() { setScale(scale + PDF_ZOOM_STEP); }
    function onZoomResetClick() { resetView(); }
    function onRotateClick() { rotateSide(90); }
    function onSaveClick() { requestSaveCurrentImage(); }
    function onSaveCancelClick() {
        hideSaveConfirm();
        btnSave.focus();
    }
    function onSaveConfirmClick() { performSaveCurrentImage(); }
    function onCloseClick() { close(); }

    function onGesturePointerDown(e) {
        if (closed || !e || e.pointerId === undefined) return;
        if (e.pointerType === "mouse" && e.button !== 0) return;
        gesturePointers.add(e.pointerId);
        if (gesturePointers.size > 1) {
            gestureMultiTouch = true;
            clearLongPressTimer();
            return;
        }
        pressOrigin = { pointerId: e.pointerId, x: e.clientX, y: e.clientY };
        pressMoved = false;
        longPressFired = false;
        gestureMultiTouch = false;
        clearLongPressTimer();
        if (canSaveCurrentImage()) {
            longPressTimer = setTimeout(() => {
                longPressTimer = null;
                if (closed || pressMoved || gestureMultiTouch || gesturePointers.size !== 1) return;
                longPressFired = true;
                requestSaveCurrentImage();
            }, LONG_PRESS_MS);
        }
    }

    function onGesturePointerMove(e) {
        if (!e || !pressOrigin || e.pointerId !== pressOrigin.pointerId) return;
        const dist = Math.hypot(e.clientX - pressOrigin.x, e.clientY - pressOrigin.y);
        if (dist > LONG_PRESS_MOVE_PX) {
            pressMoved = true;
            clearLongPressTimer();
        }
    }

    function onGesturePointerUp(e) {
        if (!e || e.pointerId === undefined) return;
        gesturePointers.delete(e.pointerId);
        clearLongPressTimer();
        if (
            isSingleImage &&
            pressOrigin &&
            e.pointerId === pressOrigin.pointerId &&
            !pressMoved &&
            !longPressFired &&
            !gestureMultiTouch &&
            gesturePointers.size === 0 &&
            canSaveCurrentImage()
        ) {
            setFloatBarVisible(Boolean(floatBar && floatBar.hidden));
        }
        if (gesturePointers.size === 0) {
            pressOrigin = null;
            gestureMultiTouch = false;
        }
    }

    function onGesturePointerCancel(e) {
        if (e && e.pointerId !== undefined) {
            gesturePointers.delete(e.pointerId);
        }
        pressMoved = true;
        clearLongPressTimer();
        if (gesturePointers.size === 0) {
            pressOrigin = null;
            gestureMultiTouch = false;
        }
    }

    function onViewportContextMenu(e) {
        if (longPressFired || longPressTimer !== null) {
            e.preventDefault();
        }
    }

    const hasNativeModal = typeof dialog.showModal === "function";

    function onDialogKeyDown(e) {
        if (closed) return;
        if (e.ctrlKey || e.metaKey || e.altKey) return;

        // Space flips Front/Back unless focus is on another interactive button (preventing
        // accidental flips when activating Close/Zoom, and preventing double-flip on btnFlip).
        if (e.key === " " || e.code === "Space") {
            const target = e.target;
            const isOtherButton =
                target &&
                target !== btnFlip &&
                typeof target.tagName === "string" &&
                target.tagName.toUpperCase() === "BUTTON";
            if (!isOtherButton) {
                e.preventDefault();
                flipSide();
            }
            return;
        }

        switch (e.key) {
            case "f":
            case "F":
                e.preventDefault();
                flipSide();
                break;
            case "ArrowLeft":
                e.preventDefault();
                stepSide(-1);
                break;
            case "ArrowRight":
                e.preventDefault();
                stepSide(1);
                break;
            case "+":
            case "=":
                e.preventDefault();
                setScale(scale + PDF_ZOOM_STEP);
                break;
            case "-":
            case "_":
                e.preventDefault();
                setScale(scale - PDF_ZOOM_STEP);
                break;
            case "0":
                e.preventDefault();
                resetView();
                break;
            case "r":
            case "R":
                e.preventDefault();
                rotateSide(90);
                break;
            case "Escape":
                // Native modal <dialog> handles Escape via cancel -> close automatically.
                // Only handle Escape manually if running in a non-native fallback environment.
                if (!hasNativeModal) {
                    e.preventDefault();
                    close();
                }
                break;
            default:
                break;
        }
    }

    function onVisibilityChange() {
        if (document.hidden) {
            close();
        }
    }

    function onWindowBlur() {
        if (isBlurGuarded()) return;
        close();
    }

    function onDialogCancel(e) {
        if (e && typeof e.preventDefault === "function") {
            e.preventDefault();
        }
        close();
    }

    function onDialogClose() {
        close();
    }

    const detachPointers = attachPinchAndPan(viewportEl, {
        getScale: () => scale,
        onPinchMove: (nextScale) => {
            clearLongPressTimer();
            setFloatBarVisible(false);
            setScale(nextScale);
        },
        onPinchEnd: () => {
            applyTransform();
        },
        onPanDelta: (dx, dy) => {
            if (scale <= PDF_DEFAULT_SCALE) return;
            panX += dx;
            panY += dy;
            applyTransform();
        },
    });

    function close() {
        if (closed) return;
        closed = true;
        clearLongPressTimer();
        gesturePointers.clear();
        pressOrigin = null;

        document.removeEventListener("visibilitychange", onVisibilityChange);
        if (closeOnBlur && typeof window !== "undefined") {
            window.removeEventListener("blur", onWindowBlur);
        }
        dialog.removeEventListener("cancel", onDialogCancel);
        dialog.removeEventListener("close", onDialogClose);
        dialog.removeEventListener("keydown", onDialogKeyDown);

        btnFlip.removeEventListener("click", onFlipClick);
        if (btnPrev) btnPrev.removeEventListener("click", onPrevClick);
        if (btnNext) btnNext.removeEventListener("click", onNextClick);
        btnZoomOut.removeEventListener("click", onZoomOutClick);
        btnZoomIn.removeEventListener("click", onZoomInClick);
        btnZoomReset.removeEventListener("click", onZoomResetClick);
        btnRotate.removeEventListener("click", onRotateClick);
        btnSave.removeEventListener("click", onSaveClick);
        if (btnFloatSave) btnFloatSave.removeEventListener("click", onSaveClick);
        btnSaveCancel.removeEventListener("click", onSaveCancelClick);
        btnSaveConfirm.removeEventListener("click", onSaveConfirmClick);
        btnClose.removeEventListener("click", onCloseClick);

        viewportEl.removeEventListener("pointerdown", onGesturePointerDown);
        viewportEl.removeEventListener("pointermove", onGesturePointerMove);
        viewportEl.removeEventListener("pointerup", onGesturePointerUp);
        viewportEl.removeEventListener("pointercancel", onGesturePointerCancel);
        viewportEl.removeEventListener("contextmenu", onViewportContextMenu);
        detachPointers();

        // Security scrub: immediately clear sensitive ID image data URL from DOM.
        imgEl.removeAttribute("src");
        imgEl.alt = "";
        dialog.returnValue = "";

        if (dialog.open && typeof dialog.close === "function") {
            try {
                dialog.close();
            } catch { /* ignore */ }
        }
        dialog.remove();

        if (_activeIdViewerClose === close) {
            _activeIdViewerClose = null;
        }

        if (typeof options.onClose === "function") {
            try {
                options.onClose();
            } catch (cbErr) {
                console.error("ID viewer onClose callback failed", cbErr);
            }
        }
    }

    btnFlip.addEventListener("click", onFlipClick);
    if (btnPrev) btnPrev.addEventListener("click", onPrevClick);
    if (btnNext) btnNext.addEventListener("click", onNextClick);
    btnZoomOut.addEventListener("click", onZoomOutClick);
    btnZoomIn.addEventListener("click", onZoomInClick);
    btnZoomReset.addEventListener("click", onZoomResetClick);
    btnRotate.addEventListener("click", onRotateClick);
    btnSave.addEventListener("click", onSaveClick);
    if (btnFloatSave) btnFloatSave.addEventListener("click", onSaveClick);
    btnSaveCancel.addEventListener("click", onSaveCancelClick);
    btnSaveConfirm.addEventListener("click", onSaveConfirmClick);
    btnClose.addEventListener("click", onCloseClick);

    viewportEl.addEventListener("pointerdown", onGesturePointerDown);
    viewportEl.addEventListener("pointermove", onGesturePointerMove);
    viewportEl.addEventListener("pointerup", onGesturePointerUp);
    viewportEl.addEventListener("pointercancel", onGesturePointerCancel);
    viewportEl.addEventListener("contextmenu", onViewportContextMenu);

    dialog.addEventListener("keydown", onDialogKeyDown);
    dialog.addEventListener("cancel", onDialogCancel);
    dialog.addEventListener("close", onDialogClose);
    document.addEventListener("visibilitychange", onVisibilityChange);
    if (closeOnBlur && typeof window !== "undefined") {
        window.addEventListener("blur", onWindowBlur);
    }

    _activeIdViewerClose = close;
    renderActiveSide();
    document.body.appendChild(dialog);

    if (hasNativeModal) {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }

    return { close, dialog, isBlurGuarded };
}
