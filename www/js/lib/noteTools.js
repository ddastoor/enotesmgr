// Wave 6 pure note utility helpers for eNotesMgr:
// - Previous password label detection (used by Password Aging & Login Relay)
// - Note Outline heading extraction (DOM element + Node 22-safe HTML string)
// - Unique duplicate note naming
// - Safe browser selection HTML fragment extraction
// - Vault note sort orders & non-mutating vault entry sorting
// - Quick-Copy Login Relay step sequencing (Username -> Password -> 2FA)
//
// Pure ESM, zero untrusted innerHTML assignments, 100% Node 22 importable.

import { parseSafeUrl, parseTotpLine } from "./smartNote.js";

// ============================================================================
// 1. Previous password label detection
// ============================================================================

const PREVIOUS_PASSWORD_LABEL_RE =
    /^previous(?:\s+password)?(?:\s*\(\d{4}-\d{2}-\d{2}\))?$/i;

/**
 * Return true when a Quick-Copy / key-value label represents an archived
 * previous password entry (e.g. "Previous", "Previous password",
 * "Previous password (2026-01-15)").
 *
 * @param {string} label
 * @returns {boolean}
 */
export function detectPreviousPasswordLabel(label) {
    if (typeof label !== "string") return false;
    return PREVIOUS_PASSWORD_LABEL_RE.test(label.trim());
}

// ============================================================================
// 2. Note Outline heading extraction (DOM element & pure-JS HTML parser)
// ============================================================================

const MAX_HEADING_LABEL_LEN = 80;
const MIN_BOLD_HEADING_LEN = 2;

const HEADING_TAGS = new Set(["h1", "h2", "h3", "h4"]);
const BOLD_TAGS = new Set(["b", "strong"]);
const BOLD_CONTAINER_TAGS = new Set(["p", "div"]);

const BLOCK_TAGS = new Set([
    "address", "article", "aside", "blockquote", "dd", "details", "dialog",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
    "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "tfoot",
    "thead", "tr", "ul",
]);

const DROP_SUBTREE_TAGS = new Set([
    "script", "style", "noscript", "template", "iframe", "object",
    "embed", "applet", "svg", "math", "button", "audio", "video",
    "img", "input", "textarea", "select", "option",
]);

const VOID_HTML_TAGS = new Set([
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
]);

const AUTO_CLOSE_ON_BLOCK = new Set(["p", "h1", "h2", "h3", "h4", "h5", "h6"]);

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
const MARKDOWN_HEADING_RE = /^(#{1,4})\s+(.+?)(?:\s+#+)?$/;
const EQUALS_DIVIDER_RE =
    /^(?:={3,}\s*([^=\r\n](?:.*?[^=\r\n])?)\s*={3,}|={2}\s+([^=\r\n](?:.*?[^=\r\n])?)\s+={2})$/;
const DASH_DIVIDER_RE =
    /^(?:-{3,}\s*([^-\r\n](?:.*?[^-\r\n])?)\s*-{3,}|-{2}\s+([^-\r\n](?:.*?[^-\r\n])?)\s+-{2})$/;
const HAS_ALNUM_RE = /[A-Za-z0-9\p{L}\p{N}]/u;
const BOLD_DISQUALIFY_PASSWORD_RE = /password\s*:/i;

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

function cleanHeadingText(raw) {
    if (typeof raw !== "string") return "";
    return raw
        .replace(/[\u0000-\u001f\u007f]/g, " ")
        .replace(/\u00a0/g, " ")
        .replace(/\s+/g, " ")
        .trim();
}

function capHeadingLabel(text) {
    const cleaned = cleanHeadingText(text);
    if (!cleaned) return "";
    if (cleaned.length <= MAX_HEADING_LABEL_LEN) return cleaned;
    return cleaned.slice(0, MAX_HEADING_LABEL_LEN).trim();
}

function makeHeadingId(label, index) {
    const slug = label
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 32);
    return slug ? `heading-${index}-${slug}` : `heading-${index}`;
}

function parseClassList(attrText) {
    if (!attrText) return [];
    const m = /\bclass\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrText);
    const raw = m ? (m[1] ?? m[2] ?? m[3] ?? "") : "";
    return raw ? raw.trim().split(/\s+/).filter(Boolean) : [];
}

function findTagEnd(html, startIdx) {
    let quote = null;
    for (let i = startIdx; i < html.length; i++) {
        const ch = html[i];
        if (quote) {
            if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (ch === ">") {
            return i;
        }
    }
    return -1;
}

/**
 * Pure-JS lightweight HTML tokenizer -> AST for Node 22 & browser parity
 * without ever touching live DOM or innerHTML sinks.
 */
function parseHtmlToAst(html) {
    const root = { type: "element", tag: "root", classes: [], children: [] };
    if (typeof html !== "string" || !html) return root;

    const stack = [root];
    const len = html.length;
    let i = 0;

    while (i < len) {
        const lt = html.indexOf("<", i);
        if (lt === -1) {
            const txt = decodeHtmlEntities(html.slice(i));
            if (txt) stack[stack.length - 1].children.push({ type: "text", text: txt });
            break;
        }

        if (lt > i) {
            const txt = decodeHtmlEntities(html.slice(i, lt));
            if (txt) stack[stack.length - 1].children.push({ type: "text", text: txt });
        }

        // HTML comment <!-- ... -->
        if (html.startsWith("<!--", lt)) {
            const close = html.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }

        // Declaration / DOCTYPE / CDATA <! ... >
        if (html[lt + 1] === "!" || html[lt + 1] === "?") {
            const end = findTagEnd(html, lt + 2);
            i = end === -1 ? len : end + 1;
            continue;
        }

        // Closing tag </tag>
        if (html[lt + 1] === "/") {
            const end = findTagEnd(html, lt + 2);
            if (end === -1) {
                const txt = decodeHtmlEntities(html.slice(lt));
                if (txt) stack[stack.length - 1].children.push({ type: "text", text: txt });
                break;
            }
            const closeName = html.slice(lt + 2, end).trim().split(/\s+/)[0].toLowerCase();
            if (closeName) {
                for (let k = stack.length - 1; k >= 1; k--) {
                    if (stack[k].tag === closeName) {
                        stack.length = k;
                        break;
                    }
                }
            }
            i = end + 1;
            continue;
        }

        // Opening tag <tag ...>
        const nameMatch = /^<([A-Za-z][A-Za-z0-9:-]*)/.exec(html.slice(lt));
        if (!nameMatch) {
            stack[stack.length - 1].children.push({ type: "text", text: "<" });
            i = lt + 1;
            continue;
        }

        const tag = nameMatch[1].toLowerCase();
        const tagEnd = findTagEnd(html, lt + nameMatch[0].length);
        if (tagEnd === -1) {
            const txt = decodeHtmlEntities(html.slice(lt));
            if (txt) stack[stack.length - 1].children.push({ type: "text", text: txt });
            break;
        }

        const attrStr = html.slice(lt + nameMatch[0].length, tagEnd);
        const selfClosing = /\/\s*$/.test(attrStr) || VOID_HTML_TAGS.has(tag);

        // Drop dangerous / non-text subtrees completely (including their inner text).
        if (DROP_SUBTREE_TAGS.has(tag)) {
            if (selfClosing) {
                i = tagEnd + 1;
                continue;
            }
            const closeRe = new RegExp(`</${tag}\\s*>`, "gi");
            closeRe.lastIndex = tagEnd + 1;
            const closeMatch = closeRe.exec(html);
            i = closeMatch ? closeMatch.index + closeMatch[0].length : len;
            continue;
        }

        // Auto-close implicit <p> / <h1>-<h6> when a new block element starts.
        if (BLOCK_TAGS.has(tag) && stack.length > 1 && AUTO_CLOSE_ON_BLOCK.has(stack[stack.length - 1].tag)) {
            stack.pop();
        }

        const node = {
            type: "element",
            tag,
            classes: parseClassList(attrStr),
            children: [],
        };
        stack[stack.length - 1].children.push(node);
        if (!selfClosing) {
            stack.push(node);
        }
        i = tagEnd + 1;
    }

    return root;
}

// Uniform adapter helpers allowing the exact same extraction logic over both
// live browser DOM nodes and pure-JS AST nodes.
function isTextNode(node, isDom) {
    return isDom ? node.nodeType === 3 : node.type === "text";
}

function isElementNode(node, isDom) {
    return isDom ? node.nodeType === 1 : node.type === "element";
}

function getTagName(node, isDom) {
    return isDom ? (node.tagName || "").toLowerCase() : node.tag;
}

function getChildNodes(node, isDom) {
    return isDom ? Array.from(node.childNodes || []) : (node.children || []);
}

function getTextValue(node, isDom) {
    return isDom ? (node.nodeValue || "") : (node.text || "");
}

function nodeHasClass(node, className, isDom) {
    if (isDom) {
        return Boolean(node.classList && node.classList.contains(className));
    }
    return Array.isArray(node.classes) && node.classes.includes(className);
}

function isIgnoredElement(node, isDom) {
    const tag = getTagName(node, isDom);
    if (DROP_SUBTREE_TAGS.has(tag)) return true;
    if (
        nodeHasClass(node, "embed-del", isDom) ||
        nodeHasClass(node, "secret-copy-btn", isDom) ||
        nodeHasClass(node, "voice-memo-caption", isDom)
    ) {
        return true;
    }
    return false;
}

function subtreeHasSecretMask(node, isDom) {
    if (!node || !isElementNode(node, isDom)) return false;
    if (nodeHasClass(node, "secret-mask", isDom)) return true;
    for (const child of getChildNodes(node, isDom)) {
        if (isElementNode(child, isDom) && subtreeHasSecretMask(child, isDom)) {
            return true;
        }
    }
    return false;
}

function subtreeHasBlockChild(node, isDom) {
    for (const child of getChildNodes(node, isDom)) {
        if (!isElementNode(child, isDom)) continue;
        const tag = getTagName(child, isDom);
        if (BLOCK_TAGS.has(tag) || subtreeHasBlockChild(child, isDom)) {
            return true;
        }
    }
    return false;
}

function extractLinesFromNodeList(nodes, isDom, { skipSecretMask = false } = {}) {
    const lines = [];
    let current = "";

    const flush = () => {
        lines.push(current);
        current = "";
    };

    const walkInline = (node) => {
        if (!node) return;
        if (isTextNode(node, isDom)) {
            const val = getTextValue(node, isDom);
            if (!val) return;
            const parts = val.split(/\r?\n/);
            for (let p = 0; p < parts.length; p++) {
                if (p > 0) flush();
                current += parts[p];
            }
            return;
        }
        if (!isElementNode(node, isDom)) return;
        if (isIgnoredElement(node, isDom)) return;
        if (skipSecretMask && nodeHasClass(node, "secret-mask", isDom)) return;

        // Preserve exact lossless raw source text for runtime smart spans.
        if (isDom && node.dataset && node.dataset.smartRuntime === "1") {
            const raw = node.getAttribute("data-raw") || "";
            if (raw) current += raw;
            return;
        }

        const tag = getTagName(node, isDom);
        if (tag === "br") {
            flush();
            return;
        }
        for (const child of getChildNodes(node, isDom)) {
            walkInline(child);
        }
    };

    for (const n of nodes) walkInline(n);
    flush();

    return lines;
}

function parsePlainLineHeading(rawLine) {
    const line = cleanHeadingText(rawLine);
    if (!line) return null;

    // Rule 3: Markdown headings (# Heading, ## Heading, ### Heading, #### Heading)
    const mdMatch = MARKDOWN_HEADING_RE.exec(line);
    if (mdMatch) {
        const label = capHeadingLabel(mdMatch[2]);
        if (label) {
            return { label, level: mdMatch[1].length };
        }
        return null;
    }

    // Rule 4: Divider heading lines (=== Section === or --- Section ---)
    const eqMatch = EQUALS_DIVIDER_RE.exec(line);
    if (eqMatch) {
        const rawInner = eqMatch[1] ?? eqMatch[2] ?? "";
        const label = capHeadingLabel(rawInner);
        if (label && HAS_ALNUM_RE.test(label)) {
            return { label, level: 2 };
        }
        return null;
    }

    const dashMatch = DASH_DIVIDER_RE.exec(line);
    if (dashMatch) {
        const rawInner = dashMatch[1] ?? dashMatch[2] ?? "";
        const label = capHeadingLabel(rawInner);
        if (label && HAS_ALNUM_RE.test(label)) {
            return { label, level: 3 };
        }
        return null;
    }

    return null;
}

/**
 * Inspect whether a `<p>` or `<div>` leaf block has a sole meaningful child
 * that is `<b>` or `<strong>` (ignoring whitespace text nodes and trailing `<br>`).
 */
function findSoleBoldChild(blockNode, isDom) {
    const children = getChildNodes(blockNode, isDom);
    let boldEl = null;

    for (let i = 0; i < children.length; i++) {
        const child = children[i];
        if (isTextNode(child, isDom)) {
            if (cleanHeadingText(getTextValue(child, isDom)) !== "") {
                return null;
            }
            continue;
        }
        if (!isElementNode(child, isDom)) continue;
        if (isIgnoredElement(child, isDom)) continue;

        const tag = getTagName(child, isDom);
        if (tag === "br") {
            // Allow trailing <br> inserted by contenteditable after the sole <b>/<strong>.
            const hasMoreMeaningfulAfter = children.slice(i + 1).some((next) => {
                if (isTextNode(next, isDom)) return cleanHeadingText(getTextValue(next, isDom)) !== "";
                if (isElementNode(next, isDom)) {
                    return !isIgnoredElement(next, isDom) && getTagName(next, isDom) !== "br";
                }
                return false;
            });
            if (hasMoreMeaningfulAfter) return null;
            continue;
        }

        if (BOLD_TAGS.has(tag)) {
            if (boldEl) return null;
            boldEl = child;
            continue;
        }

        return null;
    }

    return boldEl;
}

function extractHeadingsFromRoot(root, isDom) {
    const results = [];
    const seenDomElements = isDom ? new WeakSet() : null;

    const pushHeading = (label, level, domElement) => {
        const safeLabel = capHeadingLabel(label);
        if (!safeLabel) return;
        const index = results.length;
        const entry = {
            id: makeHeadingId(safeLabel, index),
            label: safeLabel,
            level,
            index,
        };
        if (isDom && domElement) {
            entry.element = domElement;
        }
        results.push(entry);
    };

    const scanInlineRun = (inlineNodes, anchorEl) => {
        if (inlineNodes.length === 0) return;
        const lines = extractLinesFromNodeList(inlineNodes, isDom, { skipSecretMask: true });
        for (const line of lines) {
            const parsed = parsePlainLineHeading(line);
            if (parsed) {
                pushHeading(parsed.label, parsed.level, anchorEl);
            }
        }
    };

    const walkBlock = (container, anchorEl) => {
        const children = getChildNodes(container, isDom);
        let inlineRun = [];

        const flushInlineRun = () => {
            if (inlineRun.length > 0) {
                scanInlineRun(inlineRun, anchorEl);
                inlineRun = [];
            }
        };

        for (const child of children) {
            if (isTextNode(child, isDom)) {
                inlineRun.push(child);
                continue;
            }
            if (!isElementNode(child, isDom)) continue;
            if (isIgnoredElement(child, isDom)) continue;
            if (nodeHasClass(child, "secret-mask", isDom)) {
                if (BLOCK_TAGS.has(getTagName(child, isDom))) flushInlineRun();
                continue;
            }

            const tag = getTagName(child, isDom);
            if (!BLOCK_TAGS.has(tag)) {
                inlineRun.push(child);
                continue;
            }

            flushInlineRun();

            // Rule 1: <h1> - <h4> elements
            if (HEADING_TAGS.has(tag)) {
                if (isDom) {
                    if (seenDomElements.has(child)) continue;
                    seenDomElements.add(child);
                }
                const lines = extractLinesFromNodeList([child], isDom, { skipSecretMask: true });
                const label = capHeadingLabel(lines.join(" "));
                if (label) {
                    pushHeading(label, Number(tag[1]), child);
                }
                continue;
            }

            // Rule 2: Standalone bold lines (<p> or <div> whose sole meaningful child is <b>/<strong>)
            if (BOLD_CONTAINER_TAGS.has(tag) && !subtreeHasBlockChild(child, isDom)) {
                const soleBold = findSoleBoldChild(child, isDom);
                if (soleBold) {
                    const boldLines = extractLinesFromNodeList([soleBold], isDom)
                        .map((l) => cleanHeadingText(l))
                        .filter(Boolean);
                    if (boldLines.length === 1) {
                        const rawBoldText = boldLines[0];
                        const hasSecret = subtreeHasSecretMask(soleBold, isDom) || rawBoldText.includes("||");
                        const isPasswordLine = BOLD_DISQUALIFY_PASSWORD_RE.test(rawBoldText);

                        if (!hasSecret && !isPasswordLine) {
                            const mdOrDivider = parsePlainLineHeading(rawBoldText);
                            if (mdOrDivider) {
                                if (!isDom || !seenDomElements.has(child)) {
                                    if (isDom) seenDomElements.add(child);
                                    pushHeading(mdOrDivider.label, mdOrDivider.level, child);
                                }
                                continue;
                            }
                            if (
                                rawBoldText.length >= MIN_BOLD_HEADING_LEN &&
                                rawBoldText.length <= MAX_HEADING_LABEL_LEN
                            ) {
                                if (!isDom || !seenDomElements.has(child)) {
                                    if (isDom) seenDomElements.add(child);
                                    pushHeading(rawBoldText, 2, child);
                                }
                                continue;
                            }
                        }
                        // Disqualified standalone bold line: do not fall through to emit raw text.
                        continue;
                    }
                }
            }

            // Recurse into container blocks (preserves document order for nested blocks & line headings).
            walkBlock(child, isDom ? child : null);
        }

        flushInlineRun();
    };

    walkBlock(root, isDom ? root : null);
    return results;
}

/**
 * Extract ordered outline headings from a live DOM editor/viewer element.
 * Detects `<h1>`–`<h4>`, standalone bold lines (`<p>`/`<div>` with sole `<b>`/`<strong>`),
 * markdown headings (`#`–`####`), and divider headings (`=== Section ===` / `--- Section ---`).
 *
 * @param {Element|null|undefined} editorEl
 * @returns {Array<{ id: string, label: string, level: number, index: number, element: Element }>}
 */
export function extractNoteHeadingsFromElement(editorEl) {
    if (!editorEl || typeof editorEl !== "object" || editorEl.nodeType !== 1) {
        return [];
    }
    return extractHeadingsFromRoot(editorEl, true);
}

/**
 * Extract ordered outline headings from a note HTML string (100% pure JS,
 * Node 22 + browser safe, zero innerHTML execution).
 *
 * @param {string} html
 * @returns {Array<{ id: string, label: string, level: number, index: number }>}
 */
export function extractNoteHeadingsFromHtml(html) {
    if (typeof html !== "string" || !html.trim()) return [];
    const ast = parseHtmlToAst(html);
    return extractHeadingsFromRoot(ast, false);
}

// ============================================================================
// 3. Duplicate note naming
// ============================================================================

const TRAILING_COPY_SUFFIX_RE = /\s+\(copy(?:\s+\d+)?\)$/i;

/**
 * Build a clean, collision-free copy name ("Bank Notes (copy)",
 * "Bank Notes (copy 2)", ...) avoiding case-insensitive collisions against
 * `existingNames`. Trailing " (copy)" / " (copy N)" suffixes on `baseName`
 * are stripped cleanly first so cloning a copy never nests "(copy) (copy)".
 *
 * @param {string} baseName
 * @param {Iterable<string|{name: string}>} [existingNames=[]]
 * @returns {string}
 */
export function buildDuplicateNoteName(baseName, existingNames = []) {
    let stem = typeof baseName === "string" ? baseName.trim() : "";
    if (!stem) stem = "Untitled";

    while (TRAILING_COPY_SUFFIX_RE.test(stem)) {
        const stripped = stem.replace(TRAILING_COPY_SUFFIX_RE, "").trim();
        if (!stripped) break;
        stem = stripped;
    }

    const existingLower = new Set();
    if (existingNames && typeof existingNames[Symbol.iterator] === "function") {
        for (const item of existingNames) {
            const name = typeof item === "string"
                ? item
                : (item && typeof item.name === "string" ? item.name : "");
            const normalized = name.trim().toLowerCase();
            if (normalized) existingLower.add(normalized);
        }
    }

    let candidate = `${stem} (copy)`;
    if (!existingLower.has(candidate.toLowerCase())) {
        return candidate;
    }

    let n = 2;
    while (true) {
        candidate = `${stem} (copy ${n})`;
        if (!existingLower.has(candidate.toLowerCase())) {
            return candidate;
        }
        n++;
    }
}

// ============================================================================
// 4. Browser selection HTML fragment extractor
// ============================================================================

/**
 * Inspect `window.getSelection()`, confirm the selection is non-collapsed and
 * completely contained within `editorEl`, clone its contents, strip runtime UI
 * chrome, sanitize via `sanitizeFn`, and return `{ html, text, range }` or `null`.
 *
 * @param {Element|null|undefined} editorEl
 * @param {(dirtyHtml: string) => string} [sanitizeFn]
 * @returns {{ html: string, text: string, range: Range } | null}
 */
export function extractSelectedHtmlFragment(editorEl, sanitizeFn) {
    if (
        !editorEl ||
        typeof editorEl.contains !== "function" ||
        typeof window === "undefined" ||
        typeof window.getSelection !== "function"
    ) {
        return null;
    }

    const sel = window.getSelection();
    if (!sel || sel.rangeCount === 0 || sel.isCollapsed) return null;

    const range = sel.getRangeAt(0);
    if (!range || range.collapsed) return null;

    // Require the entire selection range to remain strictly inside editorEl.
    if (
        !editorEl.contains(range.commonAncestorContainer) ||
        !editorEl.contains(range.startContainer) ||
        !editorEl.contains(range.endContainer)
    ) {
        return null;
    }

    const doc = editorEl.ownerDocument || (typeof document !== "undefined" ? document : null);
    if (!doc || typeof doc.createElement !== "function") return null;

    const fragment = range.cloneContents();
    const wrapper = doc.createElement("div");
    wrapper.appendChild(fragment);

    // Strip ephemeral viewer/editor chrome and unwrap runtime smart decorations
    // back to their exact raw text so extracted notes stay clean and lossless.
    if (typeof wrapper.querySelectorAll === "function") {
        wrapper
            .querySelectorAll(".embed-del, .secret-copy-btn, .voice-memo-caption, button")
            .forEach((el) => el.remove());

        wrapper.querySelectorAll('[data-smart-runtime="1"]').forEach((el) => {
            const raw = el.getAttribute("data-raw");
            const replacement = doc.createTextNode(raw !== null ? raw : (el.textContent || ""));
            el.replaceWith(replacement);
        });
    }

    const text = (wrapper.textContent || "").replace(/\u00a0/g, " ").trim();
    const hasMedia = Boolean(
        typeof wrapper.querySelector === "function" && wrapper.querySelector("img, audio")
    );
    if (!text && !hasMedia) return null;

    const serialized = wrapper.innerHTML;
    const html = typeof sanitizeFn === "function" ? sanitizeFn(serialized) : serialized;
    if (typeof html !== "string" || !html.trim()) return null;

    // Re-verify non-empty content survived sanitization (e.g. if selection held only stripped tags).
    const strippedCheck = cleanHeadingText(
        html
            .replace(/<(?:img|audio)\b[^>]*>/gi, " MEDIA ")
            .replace(/<[^>]+>/g, " ")
    );
    if (!strippedCheck) return null;

    const preservedRange = typeof range.cloneRange === "function" ? range.cloneRange() : range;
    return { html, text, range: preservedRange };
}

// ============================================================================
// 5. Vault note sort orders & non-mutating sorter
// ============================================================================

export const VALID_NOTE_SORT_ORDERS = Object.freeze(["alpha", "modified", "recent"]);
export const DEFAULT_NOTE_SORT_ORDER = "alpha";

/**
 * Resolve a valid vault note sort order from decrypted `settingsJson`.
 * Defaults safely to `"alpha"`.
 *
 * @param {object|null|undefined} settingsJson
 * @returns {"alpha"|"modified"|"recent"}
 */
export function resolveNoteSortOrder(settingsJson) {
    if (!settingsJson || typeof settingsJson !== "object") {
        return DEFAULT_NOTE_SORT_ORDER;
    }
    const raw =
        settingsJson.note_sort_order ??
        settingsJson.note_sort ??
        settingsJson.sort_order;
    if (typeof raw === "string") {
        const normalized = raw.trim().toLowerCase();
        if (VALID_NOTE_SORT_ORDERS.includes(normalized)) {
            return normalized;
        }
    }
    return DEFAULT_NOTE_SORT_ORDER;
}

function getEntryTimestamp(entry) {
    if (!entry || typeof entry !== "object") return "";
    return (
        entry.meta?.DateTimeModified ||
        entry.appProperties?.DateTimeModified ||
        entry.modifiedTime ||
        entry.meta?.DateTimeCreated ||
        entry.appProperties?.DateTimeCreated ||
        ""
    );
}

function parseTimestampMs(raw) {
    if (typeof raw === "number" && Number.isFinite(raw)) return raw;
    if (typeof raw !== "string") return -Infinity;
    const trimmed = raw.trim();
    if (!trimmed) return -Infinity;
    const ms = Date.parse(trimmed);
    return Number.isFinite(ms) ? ms : -Infinity;
}

function compareEntriesAlpha(a, b) {
    const aName = typeof a?.name === "string" ? a.name : "";
    const bName = typeof b?.name === "string" ? b.name : "";
    return aName.localeCompare(bName, undefined, { sensitivity: "base" });
}

function compareEntriesModifiedDesc(a, b) {
    const aRaw = getEntryTimestamp(a);
    const bRaw = getEntryTimestamp(b);
    const aMs = parseTimestampMs(aRaw);
    const bMs = parseTimestampMs(bRaw);

    if (aMs !== bMs) {
        if (aMs === -Infinity) return 1;
        if (bMs === -Infinity) return -1;
        return bMs - aMs;
    }

    const aStr = typeof aRaw === "string" ? aRaw.trim() : "";
    const bStr = typeof bRaw === "string" ? bRaw.trim() : "";
    if (aStr !== bStr) {
        if (!aStr) return 1;
        if (!bStr) return -1;
        return bStr.localeCompare(aStr);
    }

    return compareEntriesAlpha(a, b);
}

/**
 * Return a new sorted copy of `files` (never mutating the input array).
 * Pinned notes always remain grouped before unpinned notes, with the selected
 * sort order applied cleanly within each group.
 *
 * @param {Array<object>} files
 * @param {{ order?: "alpha"|"modified"|"recent", pinnedIds?: Iterable<string>, recentIds?: Iterable<string> }} [options]
 * @returns {Array<object>}
 */
export function sortVaultEntries(
    files,
    { order = DEFAULT_NOTE_SORT_ORDER, pinnedIds = [], recentIds = [] } = {}
) {
    if (!Array.isArray(files)) return [];

    const normalizedOrder =
        typeof order === "string" && VALID_NOTE_SORT_ORDERS.includes(order.trim().toLowerCase())
            ? order.trim().toLowerCase()
            : DEFAULT_NOTE_SORT_ORDER;

    const pinnedSet =
        pinnedIds instanceof Set
            ? pinnedIds
            : new Set(
                pinnedIds && typeof pinnedIds[Symbol.iterator] === "function"
                    ? pinnedIds
                    : []
            );

    const recentRank = new Map();
    if (recentIds && typeof recentIds[Symbol.iterator] === "function") {
        let rank = 0;
        for (const id of recentIds) {
            if (typeof id === "string" && id && !recentRank.has(id)) {
                recentRank.set(id, rank++);
            }
        }
    }

    return files.slice().sort((a, b) => {
        const aPinned = pinnedSet.has(a?.id) ? 0 : 1;
        const bPinned = pinnedSet.has(b?.id) ? 0 : 1;
        if (aPinned !== bPinned) return aPinned - bPinned;

        if (normalizedOrder === "modified") {
            return compareEntriesModifiedDesc(a, b);
        }

        if (normalizedOrder === "recent") {
            const aRank = recentRank.has(a?.id) ? recentRank.get(a.id) : Infinity;
            const bRank = recentRank.has(b?.id) ? recentRank.get(b.id) : Infinity;
            if (aRank !== bRank) return aRank - bRank;
            return compareEntriesModifiedDesc(a, b);
        }

        return compareEntriesAlpha(a, b);
    });
}

// ============================================================================
// 6. Quick-Copy Login Relay sequence builder
// ============================================================================

const RELAY_URL_ONLY_LABEL_RE =
    /^(?:website|url|site|login\s*url|portal|host(?:\s*\/\s*endpoint)?|endpoint|link|app\s*url|web)$/i;

const RELAY_USERNAME_LABEL_RE =
    /^(?:(?:login|account|app|web|portal|site|work|personal)\s+)?(?:user\s*(?:name|id)?|login(?:\s*(?:id|name))?|e-?mail(?:\s*(?:address|id))?|account\s*(?:id|name)|customer\s*id|member\s*id|client\s*id|handle|uid|id)$/i;

const RELAY_PASSWORD_LABEL_RE =
    /^(?:(?:login|account|app|web|portal|master|user|site|current|active|new|atm|banking|netbanking|transaction|wifi|wi-fi)\s+)?(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|api\s*key(?:\s*\/\s*token)?|token)$/i;

const RELAY_NON_PASSWORD_LABEL_RE =
    /\b(?:2fa|totp|otp|authenticator|recovery|backup|card|visa|master\s*card|amex|rupay|debit|credit|cvv|pan|passport|ssn|aadhaar)\b/i;

function isHttpUrlValue(val) {
    if (typeof val !== "string") return false;
    const trimmed = val.trim();
    if (!trimmed) return false;
    if (/https?:\/\//i.test(trimmed)) return true;
    const safe = parseSafeUrl(trimmed);
    return Boolean(safe && (safe.startsWith("https://") || safe.startsWith("http://")));
}

function isPlaceholderBullets(val) {
    return typeof val === "string" && /^•{3,}$/.test(val.trim());
}

/**
 * Identify the primary login relay sequence from Quick-Copy parsed rows:
 *   1. Username / Email / Login / User ID row (non-secret, non-URL, not Previous password)
 *   2. Active Password / Passcode / PIN row (excluding Previous password labels)
 *   3. Live 2FA / TOTP row (if present)
 *
 * Accepts either normalized rows `{ index, label, value, raw, isSecret, isTotp, totpSpec }`
 * or `main.js` `extractQuickCopyLines()` row objects `{ kind, label, value, fullText, valueMasked, hasSecret }`.
 *
 * @param {Array<object>} parsedRows
 * @returns {{
 *   steps: Array<{ role: "username"|"password"|"totp", rowIndex: number, label: string }>,
 *   getNextAfter: (rowIndex: number) => ({ role: "username"|"password"|"totp", rowIndex: number, label: string } | null)
 * }}
 */
export function buildLoginRelaySequence(parsedRows) {
    if (!Array.isArray(parsedRows) || parsedRows.length === 0) {
        return { steps: [], getNextAfter: () => null };
    }

    const rows = [];
    for (let i = 0; i < parsedRows.length; i++) {
        const r = parsedRows[i];
        if (!r || typeof r !== "object") continue;

        const rowIndex =
            typeof r.index === "number" && Number.isInteger(r.index) ? r.index : i;
        const label = typeof r.label === "string" ? r.label.trim() : "";
        const value =
            typeof r.value === "string"
                ? r.value.trim()
                : typeof r.fullText === "string"
                    ? r.fullText.trim()
                    : typeof r.raw === "string"
                        ? r.raw.trim()
                        : "";
        const raw =
            typeof r.raw === "string"
                ? r.raw.trim()
                : typeof r.fullText === "string"
                    ? r.fullText.trim()
                    : label && value
                        ? `${label}: ${value}`
                        : value;
        const isSecret = Boolean(r.isSecret || r.valueMasked || r.hasSecret);
        const totpSpec = r.totpSpec || parseTotpLine(raw);
        const isTotp = Boolean(r.isTotp || totpSpec);

        rows.push({ rowIndex, label, value, raw, isSecret, isTotp, totpSpec });
    }

    // 1. Primary Username / Email / Login / User ID row
    let usernameRow = null;
    for (const row of rows) {
        if (row.isTotp || row.isSecret) continue;
        if (!row.label || !row.value) continue;
        if (detectPreviousPasswordLabel(row.label)) continue;
        if (RELAY_URL_ONLY_LABEL_RE.test(row.label)) continue;
        if (isHttpUrlValue(row.value)) continue;
        if (RELAY_PASSWORD_LABEL_RE.test(row.label) || RELAY_NON_PASSWORD_LABEL_RE.test(row.label)) {
            continue;
        }
        if (RELAY_USERNAME_LABEL_RE.test(row.label)) {
            usernameRow = row;
            break;
        }
    }

    // 2. Active Password / Passcode / PIN row (explicit label first, then secret fallback)
    let passwordRow = null;
    for (const row of rows) {
        if (row === usernameRow || row.isTotp) continue;
        if (!row.value || isPlaceholderBullets(row.value)) continue;
        if (row.label && detectPreviousPasswordLabel(row.label)) continue;
        if (row.label && RELAY_NON_PASSWORD_LABEL_RE.test(row.label)) continue;
        if (row.label && RELAY_URL_ONLY_LABEL_RE.test(row.label)) continue;
        if (isHttpUrlValue(row.value)) continue;
        if (row.label && RELAY_PASSWORD_LABEL_RE.test(row.label)) {
            passwordRow = row;
            break;
        }
    }
    if (!passwordRow) {
        for (const row of rows) {
            if (row === usernameRow || row.isTotp) continue;
            if (!row.isSecret) continue;
            if (!row.value || isPlaceholderBullets(row.value)) continue;
            if (row.label && detectPreviousPasswordLabel(row.label)) continue;
            if (row.label && RELAY_NON_PASSWORD_LABEL_RE.test(row.label)) continue;
            if (row.label && RELAY_URL_ONLY_LABEL_RE.test(row.label)) continue;
            if (isHttpUrlValue(row.value)) continue;
            passwordRow = row;
            break;
        }
    }

    // 3. Live 2FA / TOTP row
    let totpRow = null;
    for (const row of rows) {
        if (row === usernameRow || row === passwordRow) continue;
        if (row.isTotp) {
            totpRow = row;
            break;
        }
    }

    const steps = [];
    if (usernameRow) {
        steps.push({
            role: "username",
            rowIndex: usernameRow.rowIndex,
            label: usernameRow.label || "Username",
        });
    }
    if (passwordRow) {
        steps.push({
            role: "password",
            rowIndex: passwordRow.rowIndex,
            label: passwordRow.label || "Password",
        });
    }
    if (totpRow) {
        const totpLabel =
            totpRow.label ||
            (totpRow.totpSpec &&
                [totpRow.totpSpec.issuer, totpRow.totpSpec.label].filter(Boolean).join(" \u00b7 ")) ||
            "2FA";
        steps.push({
            role: "totp",
            rowIndex: totpRow.rowIndex,
            label: totpLabel,
        });
    }

    function getNextAfter(rowIndex) {
        if (typeof rowIndex !== "number" || !Number.isInteger(rowIndex)) return null;
        const pos = steps.findIndex((s) => s.rowIndex === rowIndex);
        if (pos === -1 || pos + 1 >= steps.length) return null;
        return steps[pos + 1];
    }

    return { steps, getNextAfter };
}

// ============================================================================
// 7. Reusable Checklists progress counter & lossless Uncheck All (Wave A #24)
// ============================================================================

const CHECKLIST_DROP_SUBTREE_TAGS = new Set(["script", "style", "noscript", "template"]);

function parseInputTagAttributes(attrStr) {
    const attrs = [];
    if (!attrStr) return attrs;
    let i = 0;
    const len = attrStr.length;
    while (i < len) {
        while (i < len && /[\s/]/.test(attrStr[i])) i++;
        if (i >= len) break;
        const attrStart = i;
        const nameStart = i;
        while (i < len && !/[\s=/>]/.test(attrStr[i])) i++;
        const name = attrStr.slice(nameStart, i).toLowerCase();
        while (i < len && /\s/.test(attrStr[i])) i++;
        let hasValue = false;
        let value = "";
        if (i < len && attrStr[i] === "=") {
            hasValue = true;
            i++;
            while (i < len && /\s/.test(attrStr[i])) i++;
            if (i < len && (attrStr[i] === '"' || attrStr[i] === "'")) {
                const q = attrStr[i++];
                const valStart = i;
                const qEnd = attrStr.indexOf(q, i);
                if (qEnd === -1) {
                    value = attrStr.slice(valStart);
                    i = len;
                } else {
                    value = attrStr.slice(valStart, qEnd);
                    i = qEnd + 1;
                }
            } else {
                const valStart = i;
                while (i < len && !/[\s/>]/.test(attrStr[i])) i++;
                value = attrStr.slice(valStart, i);
            }
        }
        attrs.push({ name, hasValue, value, start: attrStart, end: i });
    }
    return attrs;
}

function scanCheckboxInputTags(html) {
    const found = [];
    if (typeof html !== "string" || !html) return found;

    const len = html.length;
    let i = 0;
    while (i < len) {
        const lt = html.indexOf("<", i);
        if (lt === -1) break;

        if (html.startsWith("<!--", lt)) {
            const close = html.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }

        const openMatch = /^<([A-Za-z][A-Za-z0-9:-]*)(?=[\s/>])/.exec(html.slice(lt));
        if (!openMatch) {
            i = lt + 1;
            continue;
        }

        const tag = openMatch[1].toLowerCase();
        const tagEnd = findTagEnd(html, lt + openMatch[0].length);
        if (tagEnd === -1) break;

        if (CHECKLIST_DROP_SUBTREE_TAGS.has(tag)) {
            const closeRe = new RegExp(`</${tag}\\s*>`, "gi");
            closeRe.lastIndex = tagEnd + 1;
            const cm = closeRe.exec(html);
            i = cm ? cm.index + cm[0].length : len;
            continue;
        }

        if (tag === "input") {
            const attrOffset = lt + openMatch[0].length;
            const attrStr = html.slice(attrOffset, tagEnd);
            const attrs = parseInputTagAttributes(attrStr);
            const typeAttr = attrs.find((a) => a.name === "type");
            if (typeAttr && typeAttr.value.trim().toLowerCase() === "checkbox") {
                const checkedAttr = attrs.find((a) => a.name === "checked");
                const dataCheckedAttr = attrs.find((a) => a.name === "data-checked");
                const isChecked =
                    Boolean(checkedAttr && checkedAttr.value.trim().toLowerCase() !== "false") ||
                    Boolean(dataCheckedAttr && dataCheckedAttr.value.trim().toLowerCase() === "true");
                found.push({
                    tagStart: lt,
                    tagEnd,
                    attrOffset,
                    attrStr,
                    attrs,
                    isChecked,
                });
            }
        }

        i = tagEnd + 1;
    }

    return found;
}

/**
 * Count checked (`done`) and total checkboxes in a note's HTML string.
 * Pure JS, zero DOM/innerHTML execution, 100% Node 22 compatible.
 *
 * @param {string} html
 * @returns {{ done: number, total: number }}
 */
export function countChecklistProgress(html) {
    const boxes = scanCheckboxInputTags(html);
    let done = 0;
    for (const box of boxes) {
        if (box.isChecked) done++;
    }
    return { done, total: boxes.length };
}

/**
 * Reset every checked `<input type="checkbox">` in a note's HTML string to
 * unchecked while preserving 100% of surrounding text, formatting, masked
 * secrets, and embedded media byte-for-byte.
 *
 * @param {string} html
 * @returns {string}
 */
export function uncheckAllChecklists(html) {
    if (typeof html !== "string" || !html) return typeof html === "string" ? html : "";
    const boxes = scanCheckboxInputTags(html);
    if (boxes.length === 0) return html;

    const removals = [];
    for (const box of boxes) {
        if (!box.isChecked) continue;
        for (const attr of box.attrs) {
            if (attr.name === "checked" || attr.name === "data-checked") {
                let start = box.attrOffset + attr.start;
                const end = box.attrOffset + attr.end;
                // Consume preceding whitespace inside the tag so we do not leave double spaces.
                while (start > box.attrOffset && /\s/.test(html[start - 1])) {
                    start--;
                }
                removals.push({ start, end });
            }
        }
    }

    if (removals.length === 0) return html;
    removals.sort((a, b) => a.start - b.start);

    let out = "";
    let cursor = 0;
    for (const rem of removals) {
        if (rem.start < cursor) continue;
        out += html.slice(cursor, rem.start);
        cursor = rem.end;
    }
    out += html.slice(cursor);
    return out;
}
