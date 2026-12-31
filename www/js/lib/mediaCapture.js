// Direct camera document capture (EXIF-strip + resize/compress) and encrypted
// voice memo recorder helpers for eNotesMgr.
// Zero external dependencies; browser ESM module with guarded globals so pure
// helpers can be imported and unit-tested directly in Node.

const DEFAULT_MAX_EDGE = 1600;
// Conservative pixel ceiling (< 12M pixels) to stay well within iOS Safari's
// ~16.7M-pixel canvas allocation limit.
const MAX_CANVAS_PIXELS = 12_000_000;
const DEFAULT_JPEG_QUALITY = 0.82;
const DEFAULT_IMAGE_MIME = "image/jpeg";
const DEFAULT_AUDIO_MIME = "audio/webm";
const DEFAULT_AUDIO_BITRATE = 48_000;
const DEFAULT_MAX_DURATION_MS = 10 * 60 * 1000;
const TICK_INTERVAL_MS = 250;

const AUDIO_MIME_CANDIDATES = [
    "audio/webm;codecs=opus",
    "audio/mp4;codecs=mp4a.40.2",
    "audio/mp4",
    "audio/webm",
    "audio/ogg;codecs=opus",
];

function normalizeImageMime(mimeType) {
    if (typeof mimeType !== "string") return DEFAULT_IMAGE_MIME;
    const semiIdx = mimeType.indexOf(";");
    const base = (semiIdx === -1 ? mimeType : mimeType.slice(0, semiIdx)).trim().toLowerCase();
    // Never emit SVG or non-image MIME types (sanitize.js blocks data:image/svg).
    if (!base.startsWith("image/") || base.startsWith("image/svg")) {
        return DEFAULT_IMAGE_MIME;
    }
    return base;
}

function estimateBase64ByteLength(b64) {
    if (!b64) return 0;
    const padding = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
    return Math.max(0, Math.floor((b64.length * 3) / 4) - padding);
}

/**
 * Compute target integer dimensions preserving aspect ratio without upscaling.
 * Caps the longest edge to `maxEdge`, enforces >= 1 integer dimensions, and
 * caps total pixels strictly below 12M for iOS Safari canvas safety.
 *
 * @param {number} width
 * @param {number} height
 * @param {number} [maxEdge=1600]
 * @returns {{ width: number, height: number }}
 */
export function computeScaledDimensions(width, height, maxEdge = DEFAULT_MAX_EDGE) {
    if (
        typeof width !== "number" ||
        typeof height !== "number" ||
        !Number.isFinite(width) ||
        !Number.isFinite(height) ||
        width <= 0 ||
        height <= 0
    ) {
        return { width: 1, height: 1 };
    }

    const effectiveMaxEdge =
        maxEdge === Infinity
            ? Infinity
            : typeof maxEdge === "number" && Number.isFinite(maxEdge) && maxEdge > 0
                ? Math.max(1, Math.floor(maxEdge))
                : DEFAULT_MAX_EDGE;

    const longest = Math.max(width, height);
    let targetW;
    let targetH;

    if (longest > effectiveMaxEdge) {
        const scale = effectiveMaxEdge / longest;
        targetW = Math.min(effectiveMaxEdge, Math.max(1, Math.round(width * scale)));
        targetH = Math.min(effectiveMaxEdge, Math.max(1, Math.round(height * scale)));
    } else {
        targetW = Math.max(1, Math.round(width));
        targetH = Math.max(1, Math.round(height));
    }

    // Cap total pixels strictly below 12M for mobile Safari canvas safety.
    if (targetW * targetH >= MAX_CANVAS_PIXELS) {
        const maxPixels = MAX_CANVAS_PIXELS - 1;
        const pixelScale = Math.sqrt(maxPixels / (targetW * targetH));
        targetW = Math.max(1, Math.floor(targetW * pixelScale));
        targetH = Math.max(1, Math.floor(targetH * pixelScale));

        // Guard extreme aspect ratios where clamping the shorter edge to 1
        // could still leave targetW * targetH >= MAX_CANVAS_PIXELS.
        if (targetW * targetH >= MAX_CANVAS_PIXELS) {
            if (targetW >= targetH) {
                targetW = Math.max(1, Math.floor(maxPixels / targetH));
            } else {
                targetH = Math.max(1, Math.floor(maxPixels / targetW));
            }
        }
    }

    return { width: targetW, height: targetH };
}

/**
 * Strip `;codecs=...` (and any other MIME parameters) so resulting data URLs
 * match `noteExport.js` (`/^data:([^;,]*)(;base64)?,.../`) and `sanitize.js`
 * (`/^data:audio\//i`) cleanly.
 *
 * @param {string} mime
 * @returns {string}
 */
export function stripCodecParams(mime) {
    if (typeof mime !== "string") return DEFAULT_AUDIO_MIME;
    const semiIdx = mime.indexOf(";");
    const base = (semiIdx === -1 ? mime : mime.slice(0, semiIdx)).trim().toLowerCase();
    return base || DEFAULT_AUDIO_MIME;
}

/**
 * Select the highest-priority supported audio MIME type for MediaRecorder.
 * Returns an empty `recorderMime` if none report supported so the browser can
 * fall back to its built-in default.
 *
 * @param {typeof MediaRecorder} [mediaRecorderCtor=globalThis.MediaRecorder]
 * @returns {{ recorderMime: string, cleanMime: string }}
 */
export function pickBestAudioMime(mediaRecorderCtor = globalThis.MediaRecorder) {
    if (
        mediaRecorderCtor &&
        typeof mediaRecorderCtor.isTypeSupported === "function"
    ) {
        for (const candidate of AUDIO_MIME_CANDIDATES) {
            try {
                if (mediaRecorderCtor.isTypeSupported(candidate)) {
                    return {
                        recorderMime: candidate,
                        cleanMime: stripCodecParams(candidate),
                    };
                }
            } catch {
                // Ignore buggy isTypeSupported implementations and try next candidate.
            }
        }
    }
    return {
        recorderMime: "",
        cleanMime: DEFAULT_AUDIO_MIME,
    };
}

/**
 * Feature check for browser microphone capture + MediaRecorder support.
 *
 * @returns {boolean}
 */
export function isVoiceRecordingSupported() {
    return (
        typeof navigator !== "undefined" &&
        Boolean(
            navigator.mediaDevices &&
            typeof navigator.mediaDevices.getUserMedia === "function"
        ) &&
        typeof globalThis.MediaRecorder !== "undefined"
    );
}

/**
 * Convert a Blob to a clean `data:<mime>;base64,...` URL using FileReader
 * (avoiding `fetch(blobUrl)` so strict CSP `connect-src` policies remain intact)
 * with no `;codecs=...` parameters in the data URL header.
 *
 * @param {Blob} blob
 * @param {string} [cleanMime]
 * @returns {Promise<string>}
 */
export function blobToCleanDataUrl(blob, cleanMime) {
    if (!blob || typeof blob !== "object") {
        return Promise.reject(new TypeError("Expected a Blob to encode"));
    }
    if (
        typeof globalThis.FileReader !== "function" ||
        typeof globalThis.Blob !== "function"
    ) {
        return Promise.reject(
            new Error("FileReader/Blob APIs are not available in this environment")
        );
    }

    const normalizedMime = stripCodecParams(cleanMime || blob.type || "");
    const cleanBlob = new globalThis.Blob([blob], { type: normalizedMime });

    return new Promise((resolve, reject) => {
        const reader = new globalThis.FileReader();
        reader.onload = () => {
            const raw = typeof reader.result === "string" ? reader.result : "";
            if (raw === "data:" && cleanBlob.size === 0) {
                resolve(`data:${normalizedMime};base64,`);
                return;
            }
            const commaIdx = raw.indexOf(",");
            if (commaIdx === -1 || !raw.startsWith("data:")) {
                reject(new Error("Unexpected FileReader data URL output"));
                return;
            }
            const header = raw.slice(0, commaIdx);
            const payload = raw.slice(commaIdx + 1);
            const isBase64 = /;base64$/i.test(header);
            resolve(`data:${normalizedMime}${isBase64 ? ";base64" : ""},${payload}`);
        };
        reader.onerror = () => {
            reject(reader.error || new Error("Failed to read media Blob"));
        };
        reader.onabort = () => {
            reject(new Error("Media Blob read was aborted"));
        };
        reader.readAsDataURL(cleanBlob);
    });
}

async function decodeImageFile(file) {
    let bitmap = null;

    if (typeof globalThis.createImageBitmap === "function") {
        try {
            bitmap = await globalThis.createImageBitmap(file);
            if (bitmap && bitmap.width > 0 && bitmap.height > 0) {
                return {
                    source: bitmap,
                    width: bitmap.width,
                    height: bitmap.height,
                    bitmap,
                    objectUrl: null,
                };
            }
            if (bitmap && typeof bitmap.close === "function") {
                try { bitmap.close(); } catch { /* ignore */ }
            }
            bitmap = null;
        } catch {
            if (bitmap && typeof bitmap.close === "function") {
                try { bitmap.close(); } catch { /* ignore */ }
            }
            bitmap = null;
        }
    }

    if (
        typeof globalThis.Image !== "function" ||
        typeof globalThis.URL === "undefined" ||
        typeof globalThis.URL.createObjectURL !== "function"
    ) {
        throw new Error("Image decoding is not available in this environment");
    }

    const objectUrl = globalThis.URL.createObjectURL(file);
    try {
        const img = await new Promise((resolve, reject) => {
            const el = new globalThis.Image();
            el.decoding = "async";
            el.onload = () => resolve(el);
            el.onerror = () => reject(new Error("Failed to decode image file"));
            el.src = objectUrl;
        });
        const width = img.naturalWidth || img.width;
        const height = img.naturalHeight || img.height;
        if (!(width > 0 && height > 0)) {
            throw new Error("Decoded image has invalid dimensions");
        }
        return {
            source: img,
            width,
            height,
            bitmap: null,
            objectUrl,
        };
    } catch (err) {
        if (typeof globalThis.URL.revokeObjectURL === "function") {
            try { globalThis.URL.revokeObjectURL(objectUrl); } catch { /* ignore */ }
        }
        throw err;
    }
}

/**
 * Decode an image File/Blob, resize it without upscaling, strip all EXIF/GPS
 * metadata via canvas redraw, and compress to a clean base64 data URL.
 *
 * Uses 5-argument `ctx.drawImage(source, 0, 0, width, height)` without manual
 * EXIF rotation (modern browsers apply EXIF orientation automatically and the
 * 5-arg form avoids the WebKit 9-arg crop orientation bug).
 *
 * @param {File|Blob} file
 * @param {{ maxEdge?: number, quality?: number, mimeType?: string }} [options]
 * @returns {Promise<{ dataUrl: string, mimeType: string, width: number, height: number, originalBytes: number, compressedBytes: number }>}
 */
export async function stripAndCompressImage(
    file,
    { maxEdge = DEFAULT_MAX_EDGE, quality = DEFAULT_JPEG_QUALITY, mimeType = DEFAULT_IMAGE_MIME } = {}
) {
    if (!file || typeof file !== "object") {
        throw new TypeError("Expected an image File or Blob");
    }
    if (typeof document === "undefined" || typeof document.createElement !== "function") {
        throw new Error("Canvas image processing is not available in this environment");
    }

    const targetMime = normalizeImageMime(mimeType);
    const clampedQuality =
        typeof quality === "number" && Number.isFinite(quality)
            ? Math.min(1, Math.max(0, quality))
            : DEFAULT_JPEG_QUALITY;
    const encodeQuality = targetMime === "image/png" ? undefined : clampedQuality;
    const originalBytes = typeof file.size === "number" ? file.size : 0;

    const decoded = await decodeImageFile(file);
    let canvas = null;

    try {
        const { width, height } = computeScaledDimensions(
            decoded.width,
            decoded.height,
            maxEdge
        );

        canvas = document.createElement("canvas");
        canvas.width = width;
        canvas.height = height;

        const ctx = canvas.getContext("2d");
        if (!ctx) {
            throw new Error("Unable to acquire 2D canvas context");
        }

        ctx.imageSmoothingEnabled = true;
        if ("imageSmoothingQuality" in ctx) {
            ctx.imageSmoothingQuality = "high";
        }

        // Fill opaque white background for JPEG so transparent PNGs do not turn black.
        if (targetMime === "image/jpeg") {
            ctx.fillStyle = "#ffffff";
            ctx.fillRect(0, 0, width, height);
        }

        // Always draw full image with 5-arg drawImage (never 9-arg crop).
        ctx.drawImage(decoded.source, 0, 0, width, height);

        let blob = null;
        if (typeof canvas.toBlob === "function") {
            blob = await new Promise((resolve) => {
                try {
                    canvas.toBlob((result) => resolve(result), targetMime, encodeQuality);
                } catch {
                    resolve(null);
                }
            });
        }

        let dataUrl;
        let actualMime = targetMime;
        let compressedBytes;

        if (blob && blob.size > 0) {
            actualMime = normalizeImageMime(blob.type || targetMime);
            dataUrl = await blobToCleanDataUrl(blob, actualMime);
            compressedBytes = blob.size;
        } else {
            const rawUrl = canvas.toDataURL(targetMime, encodeQuality);
            const match = /^data:([^;,]*)(?:;[^;,]*)*;base64,([\s\S]*)$/i.exec(rawUrl || "");
            if (!match || !match[2]) {
                throw new Error("Failed to encode compressed image");
            }
            actualMime = normalizeImageMime(match[1] || targetMime);
            dataUrl = `data:${actualMime};base64,${match[2]}`;
            compressedBytes = estimateBase64ByteLength(match[2]);
        }

        return {
            dataUrl,
            mimeType: actualMime,
            width,
            height,
            originalBytes,
            compressedBytes,
        };
    } finally {
        if (decoded.bitmap && typeof decoded.bitmap.close === "function") {
            try { decoded.bitmap.close(); } catch { /* ignore */ }
        }
        if (
            decoded.objectUrl &&
            typeof globalThis.URL !== "undefined" &&
            typeof globalThis.URL.revokeObjectURL === "function"
        ) {
            try { globalThis.URL.revokeObjectURL(decoded.objectUrl); } catch { /* ignore */ }
        }
        if (canvas) {
            // Release mobile GPU backing store immediately.
            canvas.width = 0;
            canvas.height = 0;
        }
    }
}

/**
 * Start a browser microphone voice memo recording kept purely in RAM.
 * Releases microphone tracks and timers on `stop()`, `cancel()`, auto-stop,
 * or any error so the OS microphone indicator turns off immediately.
 *
 * @param {{ maxDurationMs?: number, onTick?: (elapsedMs: number) => void, onAutoStop?: (result: { dataUrl: string, mimeType: string, durationMs: number, bytes: number } | null, err?: Error) => void }} [options]
 * @returns {Promise<{ stop: () => Promise<{ dataUrl: string, mimeType: string, durationMs: number, bytes: number }>, cancel: () => void, isRecording: () => boolean }>}
 */
export async function createVoiceMemoRecorder({
    maxDurationMs = DEFAULT_MAX_DURATION_MS,
    onTick,
    onAutoStop,
} = {}) {
    if (!isVoiceRecordingSupported()) {
        throw new Error("Voice recording is not supported in this browser");
    }

    const effectiveMaxDurationMs =
        typeof maxDurationMs === "number" && Number.isFinite(maxDurationMs) && maxDurationMs > 0
            ? maxDurationMs
            : DEFAULT_MAX_DURATION_MS;

    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });

    let tickTimer = null;
    let tracksStopped = false;
    const cleanupResources = () => {
        if (tickTimer !== null) {
            clearInterval(tickTimer);
            tickTimer = null;
        }
        if (!tracksStopped) {
            tracksStopped = true;
            try {
                stream.getTracks().forEach((track) => track.stop());
            } catch {
                /* ignore */
            }
        }
    };

    const { recorderMime, cleanMime: initialCleanMime } = pickBestAudioMime();
    const MediaRecorderCtor = globalThis.MediaRecorder;
    let recorder;

    try {
        const opts = {
            ...(recorderMime ? { mimeType: recorderMime } : {}),
            audioBitsPerSecond: DEFAULT_AUDIO_BITRATE,
        };
        try {
            recorder = new MediaRecorderCtor(stream, opts);
        } catch {
            // Retry without audioBitsPerSecond (or without options if MIME is also rejected).
            if (recorderMime) {
                try {
                    recorder = new MediaRecorderCtor(stream, { mimeType: recorderMime });
                } catch {
                    recorder = new MediaRecorderCtor(stream);
                }
            } else {
                recorder = new MediaRecorderCtor(stream);
            }
        }
    } catch (err) {
        cleanupResources();
        throw err;
    }

    let chunks = [];
    let active = true;
    let canceled = false;
    let recorderError = null;
    let stopPromise = null;
    let finalizedPromise = null;
    let resolveStop = null;
    let rejectStop = null;
    let finalDurationMs = null;

    const resolveCleanAudioMime = () => {
        const chunkWithType = chunks.find((c) => c && c.type);
        let mime = stripCodecParams(
            recorder.mimeType || (chunkWithType && chunkWithType.type) || initialCleanMime
        );
        if (mime.startsWith("video/")) {
            mime = `audio/${mime.slice("video/".length)}`;
        } else if (!mime.startsWith("audio/")) {
            mime = initialCleanMime || DEFAULT_AUDIO_MIME;
        }
        return mime;
    };

    const buildResultFromChunks = () => {
        const cleanMime = resolveCleanAudioMime();
        const blob = new globalThis.Blob(chunks, { type: cleanMime });
        chunks = [];
        const durationMs = finalDurationMs === null ? 0 : finalDurationMs;
        return blobToCleanDataUrl(blob, cleanMime).then((dataUrl) => ({
            dataUrl,
            mimeType: cleanMime,
            durationMs,
            bytes: blob.size,
        }));
    };

    const settleStopFromFinalized = () => {
        if (!finalizedPromise) return;
        if (resolveStop || rejectStop) {
            const resolve = resolveStop;
            const reject = rejectStop;
            resolveStop = null;
            rejectStop = null;
            finalizedPromise.then(
                (result) => {
                    if (canceled) {
                        if (reject) reject(new Error("Voice recording was canceled"));
                    } else if (resolve) {
                        resolve(result);
                    }
                },
                (err) => {
                    if (reject) reject(err);
                }
            );
        }
    };

    recorder.addEventListener("dataavailable", (event) => {
        if (!canceled && !recorderError && event && event.data && event.data.size > 0) {
            chunks.push(event.data);
        }
    });

    recorder.addEventListener("error", (event) => {
        active = false;
        chunks = [];
        cleanupResources();
        recorderError =
            (event && event.error) || new Error("Voice recording failed");
        if (rejectStop) {
            const reject = rejectStop;
            resolveStop = null;
            rejectStop = null;
            reject(recorderError);
        }
    });

    let startedAt = Date.now();

    recorder.addEventListener("stop", () => {
        active = false;
        cleanupResources();
        if (canceled || recorderError) {
            chunks = [];
            return;
        }
        if (finalDurationMs === null) {
            finalDurationMs = Math.max(0, Date.now() - startedAt);
        }
        if (!finalizedPromise) {
            finalizedPromise = buildResultFromChunks();
        }
        settleStopFromFinalized();
    });

    try {
        recorder.start();
        startedAt = Date.now();
    } catch (err) {
        active = false;
        chunks = [];
        cleanupResources();
        throw err;
    }

    const stop = (cappedDurationMs) => {
        if (canceled) {
            return Promise.reject(new Error("Voice recording was canceled"));
        }
        if (recorderError) {
            cleanupResources();
            return Promise.reject(recorderError);
        }
        if (stopPromise) {
            return stopPromise;
        }

        active = false;
        if (tickTimer !== null) {
            clearInterval(tickTimer);
            tickTimer = null;
        }
        if (finalDurationMs === null) {
            const elapsed = Math.max(0, Date.now() - startedAt);
            finalDurationMs =
                typeof cappedDurationMs === "number" ? cappedDurationMs : elapsed;
        }

        if (finalizedPromise) {
            stopPromise = finalizedPromise;
            return stopPromise;
        }

        stopPromise = new Promise((resolve, reject) => {
            resolveStop = resolve;
            rejectStop = reject;
        });

        if (recorder.state === "inactive") {
            cleanupResources();
            finalizedPromise = buildResultFromChunks();
            settleStopFromFinalized();
        } else {
            try {
                recorder.stop();
            } catch (err) {
                chunks = [];
                cleanupResources();
                if (rejectStop) {
                    const reject = rejectStop;
                    resolveStop = null;
                    rejectStop = null;
                    reject(err);
                }
            }
        }

        return stopPromise;
    };

    const cancel = () => {
        if (canceled) return;
        canceled = true;
        active = false;
        chunks = [];
        finalizedPromise = null;
        cleanupResources();
        if (recorder.state !== "inactive") {
            try {
                recorder.stop();
            } catch {
                /* ignore */
            }
        }
        if (rejectStop) {
            const reject = rejectStop;
            resolveStop = null;
            rejectStop = null;
            reject(new Error("Voice recording was canceled"));
        }
    };

    const isRecording = () =>
        active && !canceled && recorder.state !== "inactive";

    tickTimer = setInterval(() => {
        if (!active || canceled) {
            if (tickTimer !== null) {
                clearInterval(tickTimer);
                tickTimer = null;
            }
            return;
        }
        const elapsedMs = Math.max(0, Date.now() - startedAt);
        const reportedMs = Math.min(elapsedMs, effectiveMaxDurationMs);
        if (typeof onTick === "function") {
            try {
                onTick(reportedMs);
            } catch {
                /* ignore callback errors */
            }
        }
        if (elapsedMs >= effectiveMaxDurationMs) {
            stop(effectiveMaxDurationMs).then(
                (result) => {
                    if (!canceled && typeof onAutoStop === "function") {
                        try {
                            onAutoStop(result);
                        } catch {
                            /* ignore callback errors */
                        }
                    }
                },
                (err) => {
                    if (!canceled && typeof onAutoStop === "function") {
                        try {
                            onAutoStop(null, err);
                        } catch {
                            /* ignore callback errors */
                        }
                    }
                }
            );
        }
    }, TICK_INTERVAL_MS);

    return {
        stop: () => stop(),
        cancel,
        isRecording,
    };
}

/**
 * Format a millisecond duration as `"0:00"` / `"1:23"`.
 *
 * @param {number} ms
 * @returns {string}
 */
export function formatDuration(ms) {
    const numeric = Number(ms);
    if (!Number.isFinite(numeric) || numeric <= 0) {
        return "0:00";
    }
    const totalSeconds = Math.floor(numeric / 1000);
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = totalSeconds % 60;
    return `${minutes}:${String(seconds).padStart(2, "0")}`;
}
