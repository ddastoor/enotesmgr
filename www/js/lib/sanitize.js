// Strict allowlist HTML sanitizer for note content (on render, paste, and save).
// Parses untrusted HTML inside an inert DOMParser document so no scripts execute
// and no external network requests fire while sanitizing.

const ELEMENT_NODE = 1;
const TEXT_NODE = 3;
const HTML_NS = "http://www.w3.org/1999/xhtml";

// Dangerous elements whose entire subtrees (including text children) are dropped.
const DROP_TAGS = new Set([
    "script", "style", "iframe", "object", "embed", "applet",
    "svg", "math", "form", "link", "meta", "base", "noscript",
    "template", "textarea", "select", "button", "option",
    "video", "source", "track",
]);

// Safe rich-text, structure, table, media, link, and checklist elements.
const ALLOWED_TAGS = new Set([
    "a", "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
    "sub", "sup", "code", "pre", "p", "div", "br", "hr",
    "ul", "ol", "li", "blockquote",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "span", "img", "audio", "input",
    "table", "thead", "tbody", "tr", "td", "th",
]);

const SAFE_LINK_PROTOCOLS = new Set(["https:", "http:", "mailto:", "tel:"]);
// eslint-disable-next-line no-control-regex
const LINK_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

// Void elements that never take children.
const VOID_TAGS = new Set(["br", "hr", "img", "input"]);

// Only these app-owned CSS classes may survive sanitization.
const ALLOWED_CLASSES = new Set([
    "media-embed",
    "secret-mask",
    "mono-inline",
    "checklist-row",
    "checklist-box",
]);

function parseSafeLinkHref(rawHref) {
    if (typeof rawHref !== "string" || LINK_CONTROL_CHAR_RE.test(rawHref)) return null;
    const trimmed = rawHref.trim();
    if (!trimmed) return null;
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        return null;
    }
    if (!SAFE_LINK_PROTOCOLS.has(parsed.protocol)) return null;
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        if (!parsed.hostname) return null;
    } else if (parsed.protocol === "mailto:") {
        const addr = parsed.pathname.trim();
        if (!addr || !addr.includes("@")) return null;
    } else if (parsed.protocol === "tel:") {
        const num = parsed.pathname.trim();
        if (!num || !/\d/.test(num)) return null;
    }
    return parsed.href;
}

function isSafeImageDataUrl(src) {
    if (typeof src !== "string") return false;
    const trimmed = src.trim();
    if (!/^data:image\//i.test(trimmed)) return false;
    // Block SVG data URLs to prevent script/SMIL execution in image contexts.
    if (/^data:image\/svg/i.test(trimmed)) return false;
    return true;
}

function isSafeAudioDataUrl(src) {
    if (typeof src !== "string") return false;
    return /^data:audio\//i.test(src.trim());
}

function filterClasses(rawClass, allowSet) {
    if (!rawClass) return [];
    const tokens = rawClass.trim().split(/\s+/);
    const seen = new Set();
    const kept = [];
    for (const cls of tokens) {
        if (allowSet.has(cls) && !seen.has(cls)) {
            seen.add(cls);
            kept.push(cls);
        }
    }
    return kept;
}

function appendSanitizedChildren(sourceParent, targetParent, doc) {
    for (const child of sourceParent.childNodes) {
        sanitizeNode(child, targetParent, doc);
    }
}

function sanitizeNode(node, targetParent, doc) {
    if (!node) return;

    if (node.nodeType === TEXT_NODE) {
        targetParent.appendChild(doc.createTextNode(node.nodeValue || ""));
        return;
    }

    if (node.nodeType !== ELEMENT_NODE) {
        // Drop comments, processing instructions, etc.
        return;
    }

    const tag = (node.tagName || "").toLowerCase();
    if (!tag || DROP_TAGS.has(tag)) {
        return;
    }

    // Defense-in-depth: drop any foreign-namespace element (SVG/MathML).
    if (node.namespaceURI && node.namespaceURI !== HTML_NS) {
        return;
    }

    // Unlisted tags (e.g. <font>, <section>, <article>) are unwrapped so
    // pasted prose is preserved while dangerous attributes are stripped.
    if (!ALLOWED_TAGS.has(tag)) {
        appendSanitizedChildren(node, targetParent, doc);
        return;
    }

    // Special element: <a> — allow only strict http(s)/mailto/tel hrefs with
    // rel="noopener noreferrer"; unwrap unsafe/missing-href anchors into plain text.
    if (tag === "a") {
        const safeHref = parseSafeLinkHref(node.getAttribute("href"));
        if (!safeHref) {
            appendSanitizedChildren(node, targetParent, doc);
            return;
        }
        const cleanLink = doc.createElement("a");
        cleanLink.setAttribute("href", safeHref);
        cleanLink.setAttribute("rel", "noopener noreferrer");
        appendSanitizedChildren(node, cleanLink, doc);
        targetParent.appendChild(cleanLink);
        return;
    }

    // Special element: <img> — allow only non-SVG data:image/ URLs.
    if (tag === "img") {
        const src = node.getAttribute("src");
        if (!isSafeImageDataUrl(src)) return;
        const cleanImg = doc.createElement("img");
        cleanImg.setAttribute("src", src.trim());
        const alt = node.getAttribute("alt");
        if (alt !== null) cleanImg.setAttribute("alt", alt);
        targetParent.appendChild(cleanImg);
        return;
    }

    // Special element: <audio> — allow only data:audio/ URLs with controls.
    if (tag === "audio") {
        const src = node.getAttribute("src");
        if (!isSafeAudioDataUrl(src)) return;
        const cleanAudio = doc.createElement("audio");
        cleanAudio.setAttribute("src", src.trim());
        cleanAudio.setAttribute("controls", "");
        targetParent.appendChild(cleanAudio);
        return;
    }

    // Special element: <input> — allow only checkboxes for note checklists.
    if (tag === "input") {
        const type = (node.getAttribute("type") || "").trim().toLowerCase();
        if (type !== "checkbox") return;
        const cleanInput = doc.createElement("input");
        cleanInput.setAttribute("type", "checkbox");
        if (node.hasAttribute("checked")) {
            cleanInput.setAttribute("checked", "");
        }
        const rawClass = node.getAttribute("class");
        if (rawClass && rawClass.trim().split(/\s+/).includes("checklist-box")) {
            cleanInput.setAttribute("class", "checklist-box");
        }
        targetParent.appendChild(cleanInput);
        return;
    }

    const cleanEl = doc.createElement(tag);

    const keptClasses = filterClasses(node.getAttribute("class"), ALLOWED_CLASSES);
    if (keptClasses.length > 0) {
        cleanEl.setAttribute("class", keptClasses.join(" "));
    }

    // Preserve contenteditable="false" strictly on .media-embed wrappers.
    if (
        keptClasses.includes("media-embed") &&
        (node.getAttribute("contenteditable") || "").trim().toLowerCase() === "false"
    ) {
        cleanEl.setAttribute("contenteditable", "false");
    }

    if (!VOID_TAGS.has(tag)) {
        appendSanitizedChildren(node, cleanEl, doc);
    }

    targetParent.appendChild(cleanEl);
}

/**
 * Sanitize untrusted note HTML using a strict tag and attribute allowlist.
 * @param {string} dirtyHtml
 * @returns {string}
 */
export function sanitizeHtml(dirtyHtml) {
    if (typeof dirtyHtml !== "string" || dirtyHtml.length === 0) return "";
    const doc = new DOMParser().parseFromString(dirtyHtml, "text/html");
    if (!doc || !doc.body) return "";
    const out = doc.createElement("div");
    appendSanitizedChildren(doc.body, out, doc);
    return out.innerHTML;
}
