// Service Worker for the eNotesMgr PWA app shell.
// Network-First for same-origin GET requests with offline Cache Storage fallback.
// Handles same-origin Web Share Target (POST ./share-target -> 303 ./#share=<id>)
// and one-time GET ./share-payload?id=<id> strictly in Service Worker RAM with
// zero Cache Storage persistence and single-read purge.
// Never intercepts cross-origin requests (Google Drive, GIS).

const CACHE_NAME = "enotesmgr-shell-v28";

const SHARE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const SHARE_MAX_ITEMS = 10;
const SHARE_MAX_TOTAL_BYTES = 25 * 1024 * 1024; // 25 MB per share

// Ephemeral RAM-only Map<id, { title, text, url, files, createdAt }>.
// Never persisted to Cache Storage, IndexedDB, or any disk store.
const shareStaging = new Map();

function pruneExpiredShares(now = Date.now()) {
    for (const [id, entry] of shareStaging.entries()) {
        if (!entry || now - entry.createdAt >= SHARE_TTL_MS) {
            shareStaging.delete(id);
        }
    }
    while (shareStaging.size > SHARE_MAX_ITEMS) {
        const oldestKey = shareStaging.keys().next().value;
        if (oldestKey === undefined) break;
        shareStaging.delete(oldestKey);
    }
}

function bytesToBase64(bytes) {
    const CHUNK = 0x8000;
    let binary = "";
    for (let i = 0; i < bytes.length; i += CHUNK) {
        const slice = bytes.subarray(i, Math.min(i + CHUNK, bytes.length));
        binary += String.fromCharCode.apply(null, slice);
    }
    return btoa(binary);
}

function sanitizeMimeType(rawType) {
    const t = typeof rawType === "string" ? rawType.trim().split(";")[0].trim() : "";
    return /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i.test(t) ? t : "application/octet-stream";
}

function fileRecordToDataUrl(rec) {
    const mime = sanitizeMimeType(rec.type);
    return `data:${mime};base64,${bytesToBase64(rec.bytes)}`;
}

async function handleShareTargetPost(request) {
    pruneExpiredShares();
    try {
        const formData = await request.formData();
        const rawTitle = formData.get("title");
        const rawText = formData.get("text");
        const rawUrl = formData.get("url");

        const title = typeof rawTitle === "string" ? rawTitle.slice(0, 500) : "";
        const text = typeof rawText === "string" ? rawText.slice(0, 200000) : "";
        const sharedUrl = typeof rawUrl === "string" ? rawUrl.slice(0, 4096) : "";

        let rawFiles = formData.getAll("files").filter((v) => v && typeof v === "object" && typeof v.arrayBuffer === "function");
        if (rawFiles.length === 0) {
            rawFiles = [];
            for (const val of formData.values()) {
                if (val && typeof val === "object" && typeof val.arrayBuffer === "function") {
                    rawFiles.push(val);
                }
            }
        }

        let totalBytes = title.length + text.length + sharedUrl.length;
        const files = [];
        for (const file of rawFiles) {
            const declaredSize = typeof file.size === "number" ? file.size : 0;
            const fileName = typeof file.name === "string" ? file.name.trim() : "";
            if (declaredSize === 0 && !fileName) continue;
            if (totalBytes + declaredSize > SHARE_MAX_TOTAL_BYTES) {
                return new Response(
                    JSON.stringify({ error: "Shared payload exceeds 25 MB limit." }),
                    {
                        status: 413,
                        headers: {
                            "Content-Type": "application/json",
                            "Cache-Control": "no-store",
                            "Pragma": "no-cache",
                        },
                    }
                );
            }
            const buf = await file.arrayBuffer();
            if (totalBytes + buf.byteLength > SHARE_MAX_TOTAL_BYTES) {
                return new Response(
                    JSON.stringify({ error: "Shared payload exceeds 25 MB limit." }),
                    {
                        status: 413,
                        headers: {
                            "Content-Type": "application/json",
                            "Cache-Control": "no-store",
                            "Pragma": "no-cache",
                        },
                    }
                );
            }
            totalBytes += buf.byteLength;
            files.push({
                name: (fileName || "shared-file").slice(0, 255),
                type: sanitizeMimeType(file.type),
                size: buf.byteLength,
                bytes: new Uint8Array(buf),
            });
        }

        while (shareStaging.size >= SHARE_MAX_ITEMS) {
            const oldestKey = shareStaging.keys().next().value;
            if (oldestKey === undefined) break;
            shareStaging.delete(oldestKey);
        }

        const id = (self.crypto && typeof self.crypto.randomUUID === "function")
            ? self.crypto.randomUUID()
            : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;

        shareStaging.set(id, {
            title,
            text,
            url: sharedUrl,
            files,
            createdAt: Date.now(),
        });

        const targetUrl = new URL("./#share=" + encodeURIComponent(id), self.registration.scope).href;
        return Response.redirect(targetUrl, 303);
    } catch (_) {
        return new Response(
            JSON.stringify({ error: "Invalid share payload." }),
            {
                status: 400,
                headers: {
                    "Content-Type": "application/json",
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                },
            }
        );
    }
}

function handleSharePayloadGet(url) {
    pruneExpiredShares();
    const id = url.searchParams.get("id") || "";
    const entry = id ? shareStaging.get(id) : null;
    if (!entry) {
        return new Response(
            JSON.stringify({ error: "Share payload not found or expired." }),
            {
                status: 404,
                headers: {
                    "Content-Type": "application/json",
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                    "X-Content-Type-Options": "nosniff",
                },
            }
        );
    }

    // Single-read purge: immediately remove from Service Worker RAM.
    shareStaging.delete(id);

    const serializedFiles = entry.files.map((f) => ({
        name: f.name,
        type: f.type,
        size: f.size,
        dataUrl: fileRecordToDataUrl(f),
    }));

    return new Response(
        JSON.stringify({
            title: entry.title,
            text: entry.text,
            url: entry.url,
            files: serializedFiles,
        }),
        {
            status: 200,
            headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        }
    );
}

const PRECACHE_URLS = [
    "./",
    "./index.html",
    "./manifest.json",
    "./css/fonts.css",
    "./css/styles.css",
    "./fonts/nunito-latin.woff2",
    "./fonts/nunito-latin-ext.woff2",
    "./fonts/nunito-cyrillic.woff2",
    "./fonts/nunito-cyrillic-ext.woff2",
    "./fonts/nunito-vietnamese.woff2",
    "./icons/icon.svg",
    "./icons/icon-192.png",
    "./icons/icon-512.png",
    "./js/app.js",
    "./js/state.js",
    "./js/flow.js",
    "./js/drive.js",
    "./js/newUserLogin.js",
    "./js/recovery.js",
    "./js/recoveryReminder.js",
    "./js/sensitiveDecrypt.js",
    "./js/wipeAppData.js",
    "./js/crypto/crypto.js",
    "./js/crypto/crypto.wasm",
    "./js/crypto/wasi-shim-vendor/dist/wasi-shim.js",
    "./js/lib/driveConfig.js",
    "./js/lib/google.js",
    "./js/lib/meta.js",
    "./js/lib/fileType.js",
    "./js/lib/filetype-vendor/dist/filetype.js",
    "./js/lib/noteExport.js",
    "./js/lib/sensitiveNote.js",
    "./js/lib/noteSensitivity.js",
    "./js/lib/dialogs.js",
    "./js/lib/searchDialog.js",
    "./js/lib/totp.js",
    "./js/lib/qr.js",
    "./js/lib/localVault.js",
    "./js/lib/lockout.js",
    "./js/lib/webauthn.js",
    "./js/lib/vaultBackup.js",
    "./js/lib/csvImport.js",
    "./js/lib/clipboard.js",
    "./js/lib/sanitize.js",
    "./js/lib/wordlist.js",
    "./js/lib/pwgen.js",
    "./js/lib/templates.js",
    "./js/lib/smartNote.js",
    "./js/lib/mediaCapture.js",
    "./js/lib/diff.js",
    "./js/lib/expiry.js",
    "./js/lib/breachAudit.js",
    "./js/lib/deadDrop.js",
    "./js/lib/autoSync.js",
    "./js/lib/reconnect.js",
    "./js/lib/deviceConsole.js",
    "./js/lib/noteTools.js",
    "./js/lib/pdfViewer.js",
    "./js/lib/duplicateAudit.js",
    "./js/lib/loginParser.js",
    "./js/lib/extensionBridge.js",
    "./js/lib/androidDownload.js",
    "./js/lib/authenticatorHub.js",
    "./js/lib/noteFilters.js",
    "./js/lib/homeDashboard.js",
    "./js/lib/storageAnalyzer.js",
    "./js/lib/emergencyBinder.js",
    "./js/lib/emailAlias.js",
    "./js/lib/phishingGuard.js",
    "./js/lib/localFolderBackup.js",
    "./js/lib/passkeys.js",
    "./js/vendor/pdfjs/pdf.min.mjs",
    "./js/vendor/pdfjs/pdf.worker.min.mjs",
    "./js/vendor/pdfjs/wasm/openjpeg.wasm",
    "./js/vendor/pdfjs/wasm/jbig2.wasm",
    "./js/vendor/pdfjs/wasm/qcms_bg.wasm",
    "./js/vendor/pdfjs/iccs/CGATS001Compat-v2-micro.icc",
    "./js/pages/login.js",
    "./js/pages/setup.js",
    "./js/pages/masterPassword.js",
    "./js/pages/resetMasterPassword.js",
    "./js/pages/main.js",
    "./js/pages/menu.js",
    "./js/pages/recoveryCodes.js",
    "./js/pages/settings.js",
];

self.addEventListener("install", (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME)
            .then((cache) => cache.addAll(
                PRECACHE_URLS.map((url) => new Request(url, { cache: "reload" }))
            ))
            .then(() => self.skipWaiting())
    );
});

self.addEventListener("activate", (event) => {
    pruneExpiredShares();
    event.waitUntil(
        caches.keys()
            .then((keys) => Promise.all(
                keys
                    .filter((key) => key.startsWith("enotesmgr-shell-") && key !== CACHE_NAME)
                    .map((key) => caches.delete(key))
            ))
            .then(() => self.clients.claim())
    );
});

self.addEventListener("fetch", (event) => {
    const { request } = event;
    const url = new URL(request.url);
    if (url.origin !== self.location.origin) return;

    if (request.method === "POST" && url.pathname.endsWith("/share-target")) {
        event.respondWith(handleShareTargetPost(request));
        return;
    }

    if (request.method === "GET" && url.pathname.endsWith("/share-payload")) {
        event.respondWith(handleSharePayloadGet(url));
        return;
    }

    if (request.method !== "GET") return;

    const skipCache = Boolean(
        url.search ||
        url.pathname.endsWith("/share-payload") ||
        url.pathname.endsWith("/share-target")
    );

    event.respondWith(
        fetch(request.url, { cache: "no-cache", credentials: "same-origin" })
            .then((response) => {
                const isCacheable = Boolean(
                    !skipCache &&
                    response && response.ok && response.status === 200 && response.type === "basic"
                );
                // Browsers reject returning a redirected Response to a navigation request
                // (redirect mode is not "follow"). Reconstruct a clean non-redirected
                // Response before caching or returning it to the page.
                const cleanResponse =
                    request.mode === "navigate" && response && response.redirected
                        ? new Response(
                              response.status === 204 || response.status === 205 || response.status === 304
                                  ? null
                                  : response.body,
                              {
                                  status: response.status,
                                  statusText: response.statusText,
                                  headers: response.headers,
                              }
                          )
                        : response;

                if (isCacheable) {
                    const copy = cleanResponse.clone();
                    event.waitUntil(
                        caches.open(CACHE_NAME)
                            .then((cache) => cache.put(request, copy))
                            .catch(() => {})
                    );
                }
                return cleanResponse;
            })
            .catch(async () => {
                if (!skipCache) {
                    const cached = await caches.match(request);
                    if (cached) return cached;
                }
                if (request.mode === "navigate") {
                    const fallback = (await caches.match("./index.html")) || (await caches.match("./"));
                    if (fallback) return fallback;
                }
                throw new TypeError("Offline and resource not cached: " + request.url);
            })
    );
});
