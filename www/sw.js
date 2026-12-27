// Service Worker for the eNotesMgr PWA app shell.
// Network-First for same-origin GET requests with offline Cache Storage fallback.
// Never intercepts cross-origin requests (Google Drive, GIS) or non-GET methods.

const CACHE_NAME = "enotesmgr-shell-v7";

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
    "./js/lib/dialogs.js",
    "./js/lib/searchDialog.js",
    "./js/lib/totp.js",
    "./js/lib/qr.js",
    "./js/lib/localVault.js",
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
    if (request.method !== "GET") return;

    const url = new URL(request.url);
    if (url.origin !== self.location.origin) return;

    event.respondWith(
        fetch(request.url, { cache: "no-cache", credentials: "same-origin" })
            .then((response) => {
                const isCacheable = Boolean(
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
                const cached = await caches.match(request);
                if (cached) return cached;
                if (request.mode === "navigate") {
                    const fallback = (await caches.match("./index.html")) || (await caches.match("./"));
                    if (fallback) return fallback;
                }
                throw new TypeError("Offline and resource not cached: " + request.url);
            })
    );
});
