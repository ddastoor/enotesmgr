// Pure line-by-line diff and safe HTML-to-lines conversion for eNotesMgr
// (Revision Diff & Conflict Resolution). Zero external dependencies, zero
// unsafe DOM HTML string sinks, compatible with modern browsers and Node 22.

const BLOCK_TAGS = new Set([
    "address", "article", "aside", "blockquote", "dd", "details", "dialog",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
    "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "tfoot",
    "thead", "tr", "ul",
]);

const DROP_TAGS = new Set([
    "script", "style", "noscript", "template", "iframe", "object",
    "embed", "applet", "svg", "math",
]);

const NAMED_ENTITIES = Object.freeze({
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " ",
    ndash: "\u2013",
    mdash: "\u2014",
    hellip: "\u2026",
    bull: "\u2022",
    copy: "\u00a9",
    reg: "\u00ae",
    trade: "\u2122",
});

const ENTITY_RE = /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,15}));/g;
const HAS_HTML_TAG_RE = /<\/?[a-zA-Z][a-zA-Z0-9-]*(?:\s[^>]*)?\/?>|<!--/;
const DROP_SUBTREE_RE = /<(script|style|noscript|template|iframe|object|embed|applet|svg|math)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;

function decodeHtmlEntities(str) {
    if (!str || str.indexOf("&") === -1) return str;
    return str.replace(ENTITY_RE, (full, hex, dec, name) => {
        if (hex !== undefined) {
            const cp = parseInt(hex, 16);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        if (dec !== undefined) {
            const cp = parseInt(dec, 10);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        const key = name.toLowerCase();
        return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, key)
            ? NAMED_ENTITIES[key]
            : full;
    });
}

/**
 * Normalize CRLF/CR line endings to LF and split cleanly into lines.
 * A single trailing newline terminator is stripped so "a\n" yields ["a"],
 * while preserving intentional blank lines ("a\n\n" -> ["a", ""]).
 * @param {string} text
 * @returns {string[]}
 */
export function normalizeTextForDiff(text) {
    if (text == null) return [];
    const s = String(text);
    if (s.length === 0) return [];
    const normalized = s.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    if (normalized === "\n") return [""];
    const trimmed = normalized.endsWith("\n") ? normalized.slice(0, -1) : normalized;
    return trimmed.split("\n");
}

function isBlockElement(node) {
    return Boolean(node && node.nodeType === 1 && BLOCK_TAGS.has((node.tagName || "").toLowerCase()));
}

function isIgnorableInterBlockWhitespace(node, inPre) {
    if (inPre || !node || node.nodeType !== 3) return false;
    const val = node.nodeValue || "";
    if (!val || !/^[\t\r\n ]+$/.test(val) || !/[\r\n]/.test(val)) return false;
    const prev = node.previousSibling;
    const next = node.nextSibling;
    if (isBlockElement(prev) || isBlockElement(next)) return true;
    const parentTag = (node.parentNode && node.parentNode.tagName || "").toLowerCase();
    if (parentTag === "body" && (!prev || !next)) return true;
    return false;
}

function isEmptyBrOnlyBlock(el) {
    if (!el || !el.childNodes) return false;
    let brCount = 0;
    for (const child of el.childNodes) {
        if (child.nodeType === 3) {
            if ((child.nodeValue || "").trim() !== "") return false;
        } else if (child.nodeType === 1 && (child.tagName || "").toLowerCase() === "br") {
            brCount++;
        } else {
            return false;
        }
    }
    return brCount === 1;
}

function extractTextWithDomParser(html) {
    const doc = new DOMParser().parseFromString(html, "text/html");
    if (!doc || !doc.body) return [];

    const chunks = [];
    const endsWithNewline = () => {
        for (let i = chunks.length - 1; i >= 0; i--) {
            if (chunks[i].length > 0) return chunks[i].endsWith("\n");
        }
        return true;
    };
    const ensureNewline = () => {
        if (chunks.length > 0 && !endsWithNewline()) chunks.push("\n");
    };

    function walk(node, inPre) {
        if (!node) return;
        if (node.nodeType === 3) {
            if (isIgnorableInterBlockWhitespace(node, inPre)) return;
            let txt = (node.nodeValue || "").replace(/\u00a0/g, " ").replace(/\r\n?/g, "\n");
            if (!inPre) {
                txt = txt.replace(/[ \t]*\n[ \t]*/g, "\n");
            }
            if (txt) chunks.push(txt);
            return;
        }
        if (node.nodeType !== 1) return;

        const tag = (node.tagName || "").toLowerCase();
        if (DROP_TAGS.has(tag)) return;

        if (tag === "br") {
            chunks.push("\n");
            return;
        }
        if (tag === "hr") {
            ensureNewline();
            chunks.push("---\n");
            return;
        }
        if (tag === "input") {
            const type = (node.getAttribute("type") || "").trim().toLowerCase();
            if (type === "checkbox") {
                chunks.push(node.hasAttribute("checked") ? "[x] " : "[ ] ");
            }
            return;
        }
        if (tag === "img") {
            const alt = (node.getAttribute("alt") || "").trim();
            chunks.push(alt ? `[Image: ${alt}]` : "[Image]");
            return;
        }
        if (tag === "audio") {
            chunks.push("[Audio]");
            return;
        }

        if (tag === "td" || tag === "th") {
            let prev = node.previousSibling;
            while (prev && prev.nodeType === 3 && !(prev.nodeValue || "").trim()) {
                prev = prev.previousSibling;
            }
            if (prev && prev.nodeType === 1) {
                const prevTag = (prev.tagName || "").toLowerCase();
                if (prevTag === "td" || prevTag === "th") chunks.push(" | ");
            }
            for (const child of node.childNodes) walk(child, inPre);
            return;
        }

        if (tag === "li") {
            ensureNewline();
            chunks.push("- ");
            for (const child of node.childNodes) walk(child, inPre);
            ensureNewline();
            return;
        }

        if (BLOCK_TAGS.has(tag)) {
            if (tag === "div" || tag === "p") {
                if (isEmptyBrOnlyBlock(node)) {
                    ensureNewline();
                    chunks.push("\n");
                    return;
                }
            }
            ensureNewline();
            const childPre = inPre || tag === "pre";
            const beforeLen = chunks.length;
            for (const child of node.childNodes) walk(child, childPre);
            if (chunks.length > beforeLen) ensureNewline();
            return;
        }

        for (const child of node.childNodes) walk(child, inPre);
    }

    for (const child of doc.body.childNodes) walk(child, false);

    return finalizeExtractedLines(chunks.join(""));
}

function readAttr(tagAttrs, attrName) {
    const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + "`" + `]+))`, "i");
    const m = re.exec(tagAttrs);
    if (!m) return null;
    return decodeHtmlEntities(m[1] ?? m[2] ?? m[3] ?? "");
}

function extractTextFallback(html) {
    let s = String(html).replace(/\r\n/g, "\n").replace(/\r/g, "\n");

    // Strip HTML comments and dangerous/non-text subtrees completely.
    s = s.replace(/<!--[\s\S]*?-->/g, "");
    s = s.replace(DROP_SUBTREE_RE, "");

    // Collapse source-formatting newlines between adjacent block tags so
    // "<h3>Title</h3>\n<div>Line</div>" does not emit spurious blank lines.
    s = s.replace(
        /(<\/?(?:address|article|aside|blockquote|dd|details|dialog|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|header|hgroup|hr|li|main|nav|ol|p|pre|section|table|tbody|tfoot|thead|tr|ul)\b[^>]*>)[ \t]*\n+[ \t]*(?=<\/?(?:address|article|aside|blockquote|dd|details|dialog|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|header|hgroup|hr|li|main|nav|ol|p|pre|section|table|tbody|tfoot|thead|tr|ul)\b)/gi,
        "$1"
    );

    // Preserve newlines inside <pre> blocks verbatim.
    s = s.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre\s*>/gi, (_, inner) => {
        return "\n" + inner.replace(/\n/g, "\u0001") + "\n";
    });

    // Preserve contenteditable blank lines like <div><br></div> as a single blank line.
    s = s.replace(/<(div|p)\b[^>]*>\s*<br\s*\/?>\s*<\/\1\s*>/gi, "\n\u0000BLANK\u0000\n");

    // Special inline / media / checklist elements.
    s = s.replace(/<input\b([^>]*)>/gi, (_, attrs) => {
        const type = (readAttr(attrs, "type") || "").trim().toLowerCase();
        if (type !== "checkbox") return "";
        const isChecked = /\bchecked(?:\s*=|\s|\/|$)/i.test(attrs);
        return isChecked ? "[x] " : "[ ] ";
    });
    s = s.replace(/<img\b([^>]*)>/gi, (_, attrs) => {
        const alt = (readAttr(attrs, "alt") || "").trim();
        return alt ? `[Image: ${alt}]` : "[Image]";
    });
    s = s.replace(/<audio\b[^>]*>(?:[\s\S]*?<\/audio\s*>)?/gi, "[Audio]");
    s = s.replace(/<hr\b[^>]*\/?>/gi, "\n---\n");
    s = s.replace(/<br\b[^>]*\/?>/gi, "\u0001");

    // Table cell boundaries.
    s = s.replace(/<\/t[dh]\s*>[ \t\n]*<t[dh]\b[^>]*>/gi, " | ");

    // List items.
    s = s.replace(/<li\b[^>]*>/gi, "\n- ");
    s = s.replace(/<\/li\s*>/gi, "\n");

    // Block element boundaries.
    s = s.replace(
        /<\/?(?:address|article|aside|blockquote|dd|details|dialog|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|header|hgroup|main|nav|ol|p|pre|section|table|tbody|tfoot|thead|tr|ul)\b[^>]*>/gi,
        "\n"
    );

    // Strip any remaining inline HTML tags.
    s = s.replace(/<\/?[a-zA-Z][a-zA-Z0-9-]*(?:\s[^>]*)?\/?>/g, "");

    // Decode HTML entities in a single pass and normalize NBSP.
    s = decodeHtmlEntities(s).replace(/\u00a0/g, " ");

    // Collapse multiple boundary newlines generated by nested block tags
    // (e.g. </ul></div>), while keeping <br>, <pre>, and blank-line sentinels intact.
    s = s.replace(/\n{2,}/g, "\n");
    s = s.replace(/\u0001/g, "\n");
    s = s.replace(/\u0000BLANK\u0000/g, "");

    return finalizeExtractedLines(s);
}

function finalizeExtractedLines(raw) {
    if (!raw) return [];
    const lines = raw.split("\n").map((line) =>
        line.replace(/[ \t]+$/g, "").replace(/^(\s*\[[ x]\])[ \t]+/, "$1 ")
    );
    let start = 0;
    let end = lines.length;
    while (start < end && lines[start] === "") start++;
    while (end > start && lines[end - 1] === "") end--;
    return lines.slice(start, end);
}

/**
 * Safely convert note HTML (or plain text) into clean, human-readable lines
 * suitable for Revision Diff. Uses DOMParser in browsers (inert document, zero
 * script execution) and a lightweight tag/entity decoder in Node.
 * @param {string} html
 * @returns {string[]}
 */
export function htmlToDiffLines(html) {
    if (html == null) return [];
    const s = String(html);
    if (s.length === 0) return [];
    if (!HAS_HTML_TAG_RE.test(s)) {
        return normalizeTextForDiff(decodeHtmlEntities(s).replace(/\u00a0/g, " "))
            .map((line) => line.replace(/[ \t]+$/g, ""));
    }
    if (typeof DOMParser === "function") {
        return extractTextWithDomParser(s);
    }
    return extractTextFallback(s);
}

/**
 * Compute a pure line-by-line diff between oldText and newText.
 * Strips common prefix and suffix first so large mostly-unchanged notes are
 * O(N), then runs exact LCS via a flat Uint32Array when m * n <= maxCells,
 * falling back cleanly to a simple block diff when m * n > maxCells so giant
 * notes never freeze the browser tab.
 *
 * @param {string|string[]} oldText
 * @param {string|string[]} newText
 * @param {{ maxCells?: number }} [options]
 * @returns {{
 *   lines: Array<{ type: "same"|"add"|"del", oldLine: number|null, newLine: number|null, text: string }>,
 *   added: number,
 *   removed: number,
 *   unchanged: number
 * }}
 */
export function computeLineDiff(oldText, newText, { maxCells = 400_000 } = {}) {
    const oldLines = Array.isArray(oldText) ? oldText.map(String) : normalizeTextForDiff(oldText);
    const newLines = Array.isArray(newText) ? newText.map(String) : normalizeTextForDiff(newText);

    const M = oldLines.length;
    const N = newLines.length;
    const cellLimit = Number.isFinite(maxCells) && maxCells >= 0 ? maxCells : 400_000;

    // 1. Strip identical prefix.
    let prefix = 0;
    while (prefix < M && prefix < N && oldLines[prefix] === newLines[prefix]) {
        prefix++;
    }

    // 2. Strip identical suffix (without overlapping the prefix).
    let suffix = 0;
    while (
        suffix < M - prefix &&
        suffix < N - prefix &&
        oldLines[M - 1 - suffix] === newLines[N - 1 - suffix]
    ) {
        suffix++;
    }

    const lines = [];
    let added = 0;
    let removed = 0;
    let unchanged = 0;

    // Emit common prefix.
    for (let k = 0; k < prefix; k++) {
        lines.push({ type: "same", oldLine: k + 1, newLine: k + 1, text: oldLines[k] });
        unchanged++;
    }

    const oldMidStart = prefix;
    const oldMidEnd = M - suffix;
    const newMidStart = prefix;
    const newMidEnd = N - suffix;
    const m = oldMidEnd - oldMidStart;
    const n = newMidEnd - newMidStart;

    // Emit changed middle region.
    if (m === 0 && n > 0) {
        for (let j = 0; j < n; j++) {
            lines.push({ type: "add", oldLine: null, newLine: newMidStart + j + 1, text: newLines[newMidStart + j] });
            added++;
        }
    } else if (n === 0 && m > 0) {
        for (let i = 0; i < m; i++) {
            lines.push({ type: "del", oldLine: oldMidStart + i + 1, newLine: null, text: oldLines[oldMidStart + i] });
            removed++;
        }
    } else if (m > 0 && n > 0) {
        if (m * n > cellLimit) {
            // Safe O(m + n) block-diff fallback for giant heavily-edited notes.
            for (let i = 0; i < m; i++) {
                lines.push({ type: "del", oldLine: oldMidStart + i + 1, newLine: null, text: oldLines[oldMidStart + i] });
                removed++;
            }
            for (let j = 0; j < n; j++) {
                lines.push({ type: "add", oldLine: null, newLine: newMidStart + j + 1, text: newLines[newMidStart + j] });
                added++;
            }
        } else {
            // Exact LCS table stored in a compact flat Uint32Array.
            const cols = n + 1;
            const dp = new Uint32Array((m + 1) * cols);

            for (let i = m - 1; i >= 0; i--) {
                const oldItem = oldLines[oldMidStart + i];
                const rowOff = i * cols;
                const nextRowOff = (i + 1) * cols;
                for (let j = n - 1; j >= 0; j--) {
                    if (oldItem === newLines[newMidStart + j]) {
                        dp[rowOff + j] = dp[nextRowOff + j + 1] + 1;
                    } else {
                        const down = dp[nextRowOff + j];
                        const right = dp[rowOff + j + 1];
                        dp[rowOff + j] = down >= right ? down : right;
                    }
                }
            }

            let i = 0;
            let j = 0;
            while (i < m && j < n) {
                const oldItem = oldLines[oldMidStart + i];
                const newItem = newLines[newMidStart + j];
                if (oldItem === newItem) {
                    lines.push({
                        type: "same",
                        oldLine: oldMidStart + i + 1,
                        newLine: newMidStart + j + 1,
                        text: oldItem,
                    });
                    unchanged++;
                    i++;
                    j++;
                } else if (dp[(i + 1) * cols + j] >= dp[i * cols + j + 1]) {
                    lines.push({ type: "del", oldLine: oldMidStart + i + 1, newLine: null, text: oldItem });
                    removed++;
                    i++;
                } else {
                    lines.push({ type: "add", oldLine: null, newLine: newMidStart + j + 1, text: newItem });
                    added++;
                    j++;
                }
            }
            while (i < m) {
                lines.push({ type: "del", oldLine: oldMidStart + i + 1, newLine: null, text: oldLines[oldMidStart + i] });
                removed++;
                i++;
            }
            while (j < n) {
                lines.push({ type: "add", oldLine: null, newLine: newMidStart + j + 1, text: newLines[newMidStart + j] });
                added++;
                j++;
            }
        }
    }

    // Emit common suffix.
    for (let k = 0; k < suffix; k++) {
        const oi = M - suffix + k;
        const ni = N - suffix + k;
        lines.push({ type: "same", oldLine: oi + 1, newLine: ni + 1, text: oldLines[oi] });
        unchanged++;
    }

    return { lines, added, removed, unchanged };
}
