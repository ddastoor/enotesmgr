// Vault Storage Analyzer & One-Tap Embedded Media Compressor for eNotesMgr
// (Phase 6 Wave A #23).
// Pure ESM core (100% Node 22 importable, zero DOM requirements for analysis &
// compression pipeline) plus guarded browser Canvas WebP/JPEG compressor helper.

import { isSensitiveContent } from "./sensitiveNote.js";
import { stripAndCompressImage } from "./mediaCapture.js";

export const EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES = 300 * 1024; // 300 KB

const utf8Encoder = new TextEncoder();

function isEntryMarkedSensitive(entry) {
    if (!entry || typeof entry !== "object") return false;
    if (entry.sensitive === true) return true;
    const meta = entry.meta || entry.appProperties || null;
    return Boolean(meta && meta.Sensitive === "yes");
}

function isEntryMedia(entry) {
    if (!entry || typeof entry !== "object") return false;
    const meta = entry.meta || entry.appProperties || null;
    return Boolean(
        meta &&
        typeof meta.FileType === "string" &&
        meta.FileType !== "" &&
        meta.FileType !== "richtext"
    );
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

function isSafeRasterImageDataUrl(url) {
    if (typeof url !== "string") return false;
    const trimmed = url.trim();
    if (!/^data:image\//i.test(trimmed)) return false;
    if (/^data:image\/svg/i.test(trimmed)) return false;
    return trimmed.includes(",");
}

/**
 * Estimate exact decoded byte length of a `data:image/...` URL.
 *
 * @param {string} dataUrl
 * @returns {number}
 */
export function estimateDataUrlDecodedBytes(dataUrl) {
    if (typeof dataUrl !== "string") return 0;
    const trimmed = dataUrl.trim();
    if (!trimmed.toLowerCase().startsWith("data:")) return 0;
    const commaIdx = trimmed.indexOf(",");
    if (commaIdx === -1) return 0;
    const header = trimmed.slice(0, commaIdx);
    const payload = trimmed.slice(commaIdx + 1);
    if (/;base64$/i.test(header)) {
        const cleanB64 = payload.replace(/\s+/g, "");
        if (!cleanB64) return 0;
        const padding = cleanB64.endsWith("==") ? 2 : cleanB64.endsWith("=") ? 1 : 0;
        return Math.max(0, Math.floor((cleanB64.length * 3) / 4) - padding);
    }
    try {
        return utf8Encoder.encode(decodeURIComponent(payload)).byteLength;
    } catch {
        return utf8Encoder.encode(payload).byteLength;
    }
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
 * Locate all embedded raster `<img ... src="data:image/...">` spans in HTML
 * without touching live DOM or corrupting surrounding markup.
 *
 * @param {string} html
 * @returns {Array<{
 *   valueStart: number,
 *   valueEnd: number,
 *   dataUrl: string,
 *   decodedBytes: number
 * }>}
 */
export function findEmbeddedImagesInHtml(html) {
    if (typeof html !== "string" || !html) return [];
    const results = [];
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

        const tagMatch = /^<img(?=[\s/>])/i.exec(html.slice(lt));
        if (!tagMatch) {
            i = lt + 1;
            continue;
        }

        const tagEnd = findTagEnd(html, lt + tagMatch[0].length);
        if (tagEnd === -1) break;

        // Scan attributes inside <img ...> for exact src value offsets.
        let pos = lt + tagMatch[0].length;
        while (pos < tagEnd) {
            while (pos < tagEnd && /[\s/]/.test(html[pos])) pos++;
            if (pos >= tagEnd) break;

            const nameStart = pos;
            while (pos < tagEnd && !/[\s=/>]/.test(html[pos])) pos++;
            const attrName = html.slice(nameStart, pos).toLowerCase();

            while (pos < tagEnd && /\s/.test(html[pos])) pos++;
            if (pos >= tagEnd || html[pos] !== "=") continue;
            pos++; // skip '='
            while (pos < tagEnd && /\s/.test(html[pos])) pos++;
            if (pos >= tagEnd) break;

            let valueStart;
            let valueEnd;
            const q = html[pos];
            if (q === '"' || q === "'") {
                pos++;
                valueStart = pos;
                const qEnd = html.indexOf(q, pos);
                if (qEnd === -1 || qEnd > tagEnd) {
                    valueEnd = tagEnd;
                    pos = tagEnd;
                } else {
                    valueEnd = qEnd;
                    pos = qEnd + 1;
                }
            } else {
                valueStart = pos;
                while (pos < tagEnd && !/[\s>]/.test(html[pos])) pos++;
                valueEnd = pos;
            }

            if (attrName === "src") {
                const rawSrc = html.slice(valueStart, valueEnd);
                if (isSafeRasterImageDataUrl(rawSrc)) {
                    results.push({
                        valueStart,
                        valueEnd,
                        dataUrl: rawSrc.trim(),
                        decodedBytes: estimateDataUrlDecodedBytes(rawSrc),
                    });
                }
                break;
            }
        }

        i = tagEnd + 1;
    }

    return results;
}

function resolveEntryBytes(entry, ramHtml) {
    const rawSize = entry && entry.size !== undefined && entry.size !== null ? Number(entry.size) : NaN;
    if (Number.isFinite(rawSize) && rawSize > 0) return Math.round(rawSize);
    const approx = entry && entry.approxBytes !== undefined && entry.approxBytes !== null ? Number(entry.approxBytes) : NaN;
    if (Number.isFinite(approx) && approx > 0) return Math.round(approx);
    if (typeof ramHtml === "string" && ramHtml.length > 0) {
        return utf8Encoder.encode(ramHtml).byteLength;
    }
    return 0;
}

/**
 * Analyze vault encrypted storage across all entries and identify normal
 * rich-text notes containing oversized embedded `data:image/` payloads
 * (`>= EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES`).
 *
 * @param {{
 *   entries?: Array<object>,
 *   ramNoteTexts?: Map<string, string>|Record<string, string>|null,
 *   thresholdBytes?: number
 * }} [params]
 * @returns {{
 *   totalBytes: number,
 *   categoryBytes: { richText: number, media: number, sensitive: number },
 *   largestNotes: Array<{ id: string, name: string, bytes: number, category: "richText"|"media"|"sensitive", isSensitive: boolean, isMedia: boolean }>,
 *   compressibleEntries: Array<{ id: string, name: string, bytes: number, oversizedImageCount: number, estimatedEmbeddedBytes: number }>
 * }}
 */
export function analyzeVaultStorage({
    entries = [],
    ramNoteTexts = null,
    thresholdBytes = EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES,
} = {}) {
    const effectiveThreshold =
        typeof thresholdBytes === "number" && Number.isFinite(thresholdBytes) && thresholdBytes > 0
            ? thresholdBytes
            : EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES;

    let totalBytes = 0;
    const categoryBytes = { richText: 0, media: 0, sensitive: 0 };
    const largestNotes = [];
    const compressibleEntries = [];

    for (const entry of Array.isArray(entries) ? entries : []) {
        if (!entry || typeof entry.id !== "string" || !entry.id) continue;
        const name = typeof entry.name === "string" && entry.name ? entry.name : "Untitled";
        const isSensitive = isEntryMarkedSensitive(entry);
        const isMedia = isEntryMedia(entry);
        const ramHtml = !isSensitive && !isMedia ? getRamText(ramNoteTexts, entry.id) : null;
        const safeRamHtml =
            typeof ramHtml === "string" && !isSensitiveContent(ramHtml) && !ramHtml.trimStart().startsWith("data:")
                ? ramHtml
                : null;

        const bytes = resolveEntryBytes(entry, safeRamHtml);
        totalBytes += bytes;

        let category;
        if (isSensitive) {
            category = "sensitive";
            categoryBytes.sensitive += bytes;
        } else if (isMedia) {
            category = "media";
            categoryBytes.media += bytes;
        } else {
            category = "richText";
            categoryBytes.richText += bytes;
        }

        largestNotes.push({
            id: entry.id,
            name,
            bytes,
            category,
            isSensitive,
            isMedia,
        });

        if (safeRamHtml) {
            const imgs = findEmbeddedImagesInHtml(safeRamHtml);
            const oversized = imgs.filter((img) => img.decodedBytes >= effectiveThreshold);
            if (oversized.length > 0) {
                const estimatedEmbeddedBytes = oversized.reduce((acc, img) => acc + img.decodedBytes, 0);
                compressibleEntries.push({
                    id: entry.id,
                    name,
                    bytes,
                    oversizedImageCount: oversized.length,
                    estimatedEmbeddedBytes,
                });
            }
        }
    }

    largestNotes.sort(
        (a, b) =>
            b.bytes - a.bytes ||
            a.name.localeCompare(b.name, undefined, { sensitivity: "base" })
    );
    compressibleEntries.sort(
        (a, b) =>
            b.estimatedEmbeddedBytes - a.estimatedEmbeddedBytes ||
            a.name.localeCompare(b.name, undefined, { sensitivity: "base" })
    );

    return {
        totalBytes,
        categoryBytes,
        largestNotes,
        compressibleEntries,
    };
}

/**
 * Re-compress every embedded raster `<img>` in `html` whose decoded size is
 * `>= thresholdBytes` using `compressImageDataUrlFn(dataUrl)`. Replaces an
 * image ONLY when the returned `data:image/` URL is safe and strictly smaller.
 *
 * @param {string} html
 * @param {(dataUrl: string) => Promise<string>|string} compressImageDataUrlFn
 * @param {{ thresholdBytes?: number }} [options]
 * @returns {Promise<{
 *   html: string,
 *   beforeBytes: number,
 *   afterBytes: number,
 *   savedBytes: number,
 *   imagesCompressed: number
 * }>}
 */
export async function compressOversizedImagesInHtml(
    html,
    compressImageDataUrlFn,
    { thresholdBytes = EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES } = {}
) {
    if (typeof html !== "string") {
        return { html: "", beforeBytes: 0, afterBytes: 0, savedBytes: 0, imagesCompressed: 0 };
    }
    const beforeBytes = utf8Encoder.encode(html).byteLength;
    if (typeof compressImageDataUrlFn !== "function" || !html) {
        return { html, beforeBytes, afterBytes: beforeBytes, savedBytes: 0, imagesCompressed: 0 };
    }
    if (isSensitiveContent(html)) {
        return { html, beforeBytes, afterBytes: beforeBytes, savedBytes: 0, imagesCompressed: 0 };
    }

    const effectiveThreshold =
        typeof thresholdBytes === "number" && Number.isFinite(thresholdBytes) && thresholdBytes > 0
            ? thresholdBytes
            : EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES;

    const images = findEmbeddedImagesInHtml(html);
    if (images.length === 0) {
        return { html, beforeBytes, afterBytes: beforeBytes, savedBytes: 0, imagesCompressed: 0 };
    }

    const replacements = [];
    let imagesCompressed = 0;

    for (const img of images) {
        if (img.decodedBytes < effectiveThreshold) continue;
        let compressedUrl;
        try {
            compressedUrl = await compressImageDataUrlFn(img.dataUrl);
        } catch {
            continue;
        }
        if (!isSafeRasterImageDataUrl(compressedUrl)) continue;
        const cleanCompressed = compressedUrl.trim();
        const compressedDecoded = estimateDataUrlDecodedBytes(cleanCompressed);
        if (
            cleanCompressed.length < img.dataUrl.length &&
            compressedDecoded > 0 &&
            compressedDecoded < img.decodedBytes
        ) {
            replacements.push({
                start: img.valueStart,
                end: img.valueEnd,
                value: cleanCompressed,
            });
            imagesCompressed++;
        }
    }

    if (replacements.length === 0) {
        return { html, beforeBytes, afterBytes: beforeBytes, savedBytes: 0, imagesCompressed: 0 };
    }

    let out = "";
    let cursor = 0;
    for (const rep of replacements) {
        out += html.slice(cursor, rep.start) + rep.value;
        cursor = rep.end;
    }
    out += html.slice(cursor);

    const afterBytes = utf8Encoder.encode(out).byteLength;
    return {
        html: out,
        beforeBytes,
        afterBytes,
        savedBytes: Math.max(0, beforeBytes - afterBytes),
        imagesCompressed,
    };
}

function dataUrlToBlobSync(dataUrl) {
    if (typeof globalThis.Blob !== "function" || typeof atob !== "function") {
        throw new Error("Blob/atob APIs unavailable");
    }
    const m = /^data:([^;,]*)(;base64)?,([\s\S]*)$/i.exec(dataUrl.trim());
    if (!m) throw new Error("Invalid data URL");
    const mime = (m[1] || "application/octet-stream").trim().toLowerCase();
    if (m[2]) {
        const bin = atob(m[3].replace(/\s+/g, ""));
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return new globalThis.Blob([bytes], { type: mime });
    }
    return new globalThis.Blob([decodeURIComponent(m[3])], { type: mime });
}

/**
 * Browser Canvas compressor for embedded `data:image/` URLs.
 * Tries WebP and JPEG at `maxEdge = 1600`, `quality = 0.80` (EXIF-free, zero
 * network fetch, CSP-safe) and returns the smallest valid raster data URL.
 *
 * @param {string} dataUrl
 * @param {{ maxEdge?: number, quality?: number }} [options]
 * @returns {Promise<string>}
 */
export async function compressDataUrlWithCanvas(
    dataUrl,
    { maxEdge = 1600, quality = 0.8 } = {}
) {
    if (!isSafeRasterImageDataUrl(dataUrl)) return dataUrl;
    const blob = dataUrlToBlobSync(dataUrl);

    let bestUrl = dataUrl;
    for (const mimeType of ["image/webp", "image/jpeg"]) {
        try {
            const res = await stripAndCompressImage(blob, {
                maxEdge,
                quality,
                mimeType,
            });
            if (
                res &&
                isSafeRasterImageDataUrl(res.dataUrl) &&
                res.dataUrl.length < bestUrl.length
            ) {
                bestUrl = res.dataUrl;
            }
        } catch {
            // Fall through to next candidate MIME type.
        }
    }
    return bestUrl;
}
