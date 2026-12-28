// Thin wrapper over the Google Drive REST API (v3). All content we store is
// already-encrypted base64 text, saved with mimeType text/plain.

import { state } from "./state.js";
import { DRIVE_SPACES } from "./lib/driveConfig.js";

const API = "https://www.googleapis.com/drive/v3";
const UPLOAD = "https://www.googleapis.com/upload/drive/v3";
const FOLDER_MIME = "application/vnd.google-apps.folder";
const GOOGLE_APPS_MIME_PREFIX = "application/vnd.google-apps.";
const TRANSIENT_RETRY_STATUSES = new Set([429, 500, 502, 503, 504]);
const TRANSIENT_RETRY_DELAYS_MS = [500, 1500, 3500];

let authRefreshHandler = null;
let inFlightRefresh = null;

export function setAuthRefreshHandler(fn) {
    authRefreshHandler = typeof fn === "function" ? fn : null;
}

function isIdempotentGet(fetchOptions) {
    const method = fetchOptions && fetchOptions.method;
    return !method || String(method).toUpperCase() === "GET";
}

function isGoogleAppsMime(mimeType) {
    return typeof mimeType === "string" && mimeType.toLowerCase().startsWith(GOOGLE_APPS_MIME_PREFIX);
}

function tagSyncPhase(err, phase) {
    if (err && typeof err === "object") {
        try {
            err.syncPhase = phase;
        } catch (_) {}
    }
    return err;
}

function isTransientNetworkOrStreamError(err) {
    if (!err || typeof err !== "object") return false;
    return err instanceof TypeError || err.name === "TypeError" || err.name === "AbortError";
}

function jitteredRetryDelay(baseMs) {
    return Math.max(50, Math.round(baseMs * (0.8 + Math.random() * 0.4)));
}

function sleepMs(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function authHeaders(extra = {}) {
    return { Authorization: `Bearer ${state.accessToken}`, ...extra };
}

function cloneHeadersWithAuth(headers, token) {
    if (headers instanceof Headers) {
        const next = new Headers(headers);
        next.set("Authorization", `Bearer ${token}`);
        return next;
    }
    const next = {};
    if (headers && typeof headers === "object") {
        for (const [k, v] of Object.entries(headers)) {
            if (k.toLowerCase() === "authorization") continue;
            next[k] = v;
        }
    }
    next.Authorization = `Bearer ${token}`;
    return next;
}

async function driveFetch(url, options = {}) {
    const {
        _retried = false,
        _transientAttempt = 0,
        _skipTransientRetry = false,
        ...fetchOptions
    } = options;
    const isGet = isIdempotentGet(fetchOptions);
    const requestOptions =
        isGet && fetchOptions.cache === undefined
            ? { ...fetchOptions, cache: "no-store" }
            : fetchOptions;
    const canRetryTransient =
        !_skipTransientRetry &&
        isGet &&
        _transientAttempt < TRANSIENT_RETRY_DELAYS_MS.length;

    let res;
    try {
        res = await fetch(url, requestOptions);
    } catch (fetchErr) {
        tagSyncPhase(fetchErr, "fetch");
        if (canRetryTransient && isTransientNetworkOrStreamError(fetchErr)) {
            await sleepMs(jitteredRetryDelay(TRANSIENT_RETRY_DELAYS_MS[_transientAttempt]));
            return driveFetch(url, {
                ...fetchOptions,
                _retried,
                _transientAttempt: _transientAttempt + 1,
                _skipTransientRetry,
            });
        }
        throw fetchErr;
    }

    if (
        res.status === 401 &&
        !_retried &&
        authRefreshHandler &&
        state.mode === "online"
    ) {
        if (!inFlightRefresh) {
            inFlightRefresh = Promise.resolve()
                .then(() => authRefreshHandler())
                .finally(() => { inFlightRefresh = null; });
        }
        let refreshed = false;
        try {
            refreshed = Boolean(await inFlightRefresh);
        } catch (_) {
            refreshed = false;
        }
        if (refreshed && state.accessToken) {
            const nextHeaders = cloneHeadersWithAuth(fetchOptions.headers, state.accessToken);
            return driveFetch(url, {
                ...fetchOptions,
                headers: nextHeaders,
                _retried: true,
                _transientAttempt,
                _skipTransientRetry,
            });
        }
    }

    if (canRetryTransient && TRANSIENT_RETRY_STATUSES.has(res.status)) {
        try {
            if (res.body && typeof res.body.cancel === "function") {
                await res.body.cancel();
            }
        } catch (_) {}
        await sleepMs(jitteredRetryDelay(TRANSIENT_RETRY_DELAYS_MS[_transientAttempt]));
        return driveFetch(url, {
            ...fetchOptions,
            _retried,
            _transientAttempt: _transientAttempt + 1,
            _skipTransientRetry,
        });
    }

    if (!res.ok) {
        const text = await res.text().catch(() => "");
        const err = new Error(`Drive API error ${res.status}: ${text}`);
        err.status = res.status;
        tagSyncPhase(err, "fetch");
        throw err;
    }
    return res;
}

// Executes an idempotent GET via driveFetch() AND reads the response body inside
// the same retry loop so mid-body TCP/QUIC/HTTP2 drops on mobile (where fetch()
// resolved with HTTP 200 but res.text()/res.json() later rejects with TypeError
// or AbortError) transparently retry the full request.
async function driveFetchWithBodyRetry(url, options = {}, readBodyFn) {
    const baseOptions = options && typeof options === "object" ? options : {};
    const canRetry = isIdempotentGet(baseOptions);
    let attempt = 0;

    while (true) {
        const reqHeaders = baseOptions.headers
            ? cloneHeadersWithAuth(baseOptions.headers, state.accessToken)
            : authHeaders();
        const fetchOpts = {
            ...baseOptions,
            headers: reqHeaders,
            _skipTransientRetry: canRetry,
        };

        let res;
        try {
            res = await driveFetch(url, fetchOpts);
        } catch (fetchErr) {
            tagSyncPhase(fetchErr, "fetch");
            const status =
                typeof fetchErr?.status === "number" ? fetchErr.status : null;
            const retryableStatus =
                status !== null && TRANSIENT_RETRY_STATUSES.has(status);
            const retryableNet =
                status === null && isTransientNetworkOrStreamError(fetchErr);
            if (
                canRetry &&
                attempt < TRANSIENT_RETRY_DELAYS_MS.length &&
                (retryableStatus || retryableNet)
            ) {
                await sleepMs(jitteredRetryDelay(TRANSIENT_RETRY_DELAYS_MS[attempt]));
                attempt++;
                continue;
            }
            throw fetchErr;
        }

        try {
            return await readBodyFn(res);
        } catch (bodyErr) {
            tagSyncPhase(bodyErr, "body");
            try {
                if (res && res.body && typeof res.body.cancel === "function") {
                    await res.body.cancel();
                }
            } catch (_) {}
            if (
                canRetry &&
                attempt < TRANSIENT_RETRY_DELAYS_MS.length &&
                isTransientNetworkOrStreamError(bodyErr)
            ) {
                await sleepMs(jitteredRetryDelay(TRANSIENT_RETRY_DELAYS_MS[attempt]));
                attempt++;
                continue;
            }
            throw bodyErr;
        }
    }
}

// Returns the authenticated user's info { displayName, emailAddress }.
export async function getUserInfo() {
    const data = await driveFetchWithBodyRetry(`${API}/about?fields=user`, {}, (res) => res.json());
    return data.user || {};
}

// Returns the user's info { displayName, emailAddress } for an explicit token
// without invoking driveFetch's 401 refresh hook (prevents recursion during refresh).
export async function getUserInfoWithToken(token) {
    const res = await fetch(`${API}/about?fields=user`, {
        headers: { Authorization: `Bearer ${token}` },
        cache: "no-store",
    });
    if (!res.ok) {
        const text = await res.text().catch(() => "");
        const err = new Error(`Drive API error ${res.status}: ${text}`);
        err.status = res.status;
        throw err;
    }
    const data = await res.json();
    return data.user || {};
}

function escapeQuery(name) {
    return name.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

// Find a non-trashed child of parentId by exact name. Returns {id,name,appProperties}
// or null. appProperties holds the file's metadata (see note-meta-data.md).
export async function findChild(parentId, name, folderOnly = false) {
    let q = `name='${escapeQuery(name)}' and '${parentId}' in parents and trashed=false`;
    if (folderOnly) q += ` and mimeType='${FOLDER_MIME}'`;
    const url = `${API}/files?q=${encodeURIComponent(q)}&fields=files(id,name,appProperties)&spaces=${DRIVE_SPACES}`;
    const data = await driveFetchWithBodyRetry(url, {}, (res) => res.json());
    return data.files && data.files.length ? data.files[0] : null;
}

// Find ALL non-trashed children of parentId with this exact name (Drive allows
// duplicates). Returns [{id,name,appProperties}], possibly empty.
export async function findChildren(parentId, name, folderOnly = false) {
    let q = `name='${escapeQuery(name)}' and '${parentId}' in parents and trashed=false`;
    if (folderOnly) q += ` and mimeType='${FOLDER_MIME}'`;
    const url = `${API}/files?q=${encodeURIComponent(q)}&fields=files(id,name,appProperties)&spaces=${DRIVE_SPACES}`;
    const data = await driveFetchWithBodyRetry(url, {}, (res) => res.json());
    return data.files || [];
}

// List all non-trashed children of parentId. Returns [{id,name,mimeType,appProperties}].
export async function listChildren(parentId) {
    const out = [];
    let pageToken = null;
    do {
        const q = `'${parentId}' in parents and trashed=false`;
        let url = `${API}/files?q=${encodeURIComponent(q)}&fields=nextPageToken,files(id,name,mimeType,appProperties)&pageSize=1000&spaces=${DRIVE_SPACES}`;
        if (pageToken) url += `&pageToken=${encodeURIComponent(pageToken)}`;
        const data = await driveFetchWithBodyRetry(url, {}, (res) => res.json());
        (data.files || []).forEach((f) => out.push(f));
        pageToken = data.nextPageToken;
    } while (pageToken);
    return out;
}

// List all non-trashed downloadable children of parentId with sync metadata fields.
// Excludes folders and Google Workspace native files (application/vnd.google-apps.*),
// which cannot be downloaded via alt=media.
// Returns [{id,name,mimeType,appProperties,modifiedTime,size,md5Checksum}].
export async function listChildrenForSync(parentId) {
    const out = [];
    let pageToken = null;
    do {
        const q = `'${parentId}' in parents and trashed=false and mimeType != '${FOLDER_MIME}'`;
        let url = `${API}/files?q=${encodeURIComponent(q)}&fields=nextPageToken,files(id,name,mimeType,appProperties,modifiedTime,size,md5Checksum)&pageSize=1000&spaces=${DRIVE_SPACES}`;
        if (pageToken) url += `&pageToken=${encodeURIComponent(pageToken)}`;
        const data = await driveFetchWithBodyRetry(url, {}, (res) => res.json());
        (data.files || []).forEach((f) => {
            if (!f || isGoogleAppsMime(f.mimeType)) return;
            out.push(f);
        });
        pageToken = data.nextPageToken;
    } while (pageToken);
    return out;
}

export async function createFolder(name, parentId) {
    const metadata = { name, mimeType: FOLDER_MIME };
    if (parentId) metadata.parents = [parentId];
    const res = await driveFetch(`${API}/files?fields=id,name`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(metadata),
    });
    return res.json();
}

// (Folder find-or-create lives in flow.js: it double-checks before creating and
// handles duplicates safely - see the data-safety rules there.)

// Download a file's text content by id.
export async function downloadText(fileId) {
    return driveFetchWithBodyRetry(
        `${API}/files/${encodeURIComponent(fileId)}?alt=media`,
        {},
        (res) => res.text()
    );
}

// Build a multipart/related body carrying JSON metadata + the text content.
function multipartBody(metadata, content) {
    const boundary = "enotes_boundary_" + Math.random().toString(36).slice(2);
    const body =
        `--${boundary}\r\n` +
        `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
        `${JSON.stringify(metadata)}\r\n` +
        `--${boundary}\r\n` +
        `Content-Type: text/plain\r\n\r\n` +
        `${content}\r\n` +
        `--${boundary}--`;
    return { boundary, body };
}

// Create a new text file with the given content under parentId. Returns {id,name}.
// appProperties (optional) is the file's metadata (see note-meta-data.md), stored
// clear-text as Drive custom file properties.
export async function createTextFile(name, content, parentId, appProperties = null) {
    const metadata = { name, parents: [parentId], mimeType: "text/plain" };
    if (appProperties) metadata.appProperties = appProperties;
    const { boundary, body } = multipartBody(metadata, content);
    const res = await driveFetch(`${UPLOAD}/files?uploadType=multipart&fields=id,name`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": `multipart/related; boundary=${boundary}` }),
        body,
    });
    return res.json();
}

// Replace the content of an existing file by id. When appProperties is given the
// metadata is updated in the same request (a multipart update); Drive merges the
// supplied appProperties keys, leaving other existing keys untouched.
export async function updateTextFile(fileId, content, appProperties = null) {
    if (!appProperties) {
        const res = await driveFetch(`${UPLOAD}/files/${fileId}?uploadType=media&fields=id,name`, {
            method: "PATCH",
            headers: authHeaders({ "Content-Type": "text/plain" }),
            body: content,
        });
        return res.json();
    }
    const { boundary, body } = multipartBody({ appProperties }, content);
    const res = await driveFetch(`${UPLOAD}/files/${fileId}?uploadType=multipart&fields=id,name`, {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": `multipart/related; boundary=${boundary}` }),
        body,
    });
    return res.json();
}

// Remembers the Drive file id of each (parentId, name) we've upserted this
// session. Drive allows two files with the same name in one folder, and its
// name-query index is only eventually consistent (a just-created file can be
// briefly invisible to a name lookup). Without this cache, a second upsert of
// the same logical file (e.g. config.json) could miss the first one and create a
// DUPLICATE. Caching the id and always updating it guarantees every later write
// re-writes the exact same file under the same name - never a renamed/duplicate
// copy. Keyed by parentId (a Drive-global-unique folder id, so keys never
// collide across users); cleared on logout via clearFileIdCache().
const upsertIdCache = new Map();
const upsertKey = (parentId, name) => `${parentId} ${name}`;

export function clearFileIdCache() {
    upsertIdCache.clear();
}

function invalidateCachedFileId(fileId) {
    let removed = false;
    for (const [key, cachedId] of upsertIdCache.entries()) {
        if (cachedId === fileId) {
            upsertIdCache.delete(key);
            removed = true;
        }
    }
    return removed;
}

// Create the file if absent, otherwise overwrite the SAME existing file (by id).
// Never creates a renamed/duplicate copy of a file it has already written.
// metaProps.create is the full metadata written on first creation;
// metaProps.update is the (partial) metadata merged when overwriting (see
// note-meta-data.md) - it should omit DateTimeCreated so that key is preserved.
export async function upsertTextFile(name, content, parentId, metaProps = {}) {
    const key = upsertKey(parentId, name);

    // Prefer the id we already know for this file this session; only fall back
    // to a name lookup when we haven't written it yet.
    let id = upsertIdCache.get(key);
    if (!id) {
        const existing = await findChild(parentId, name);
        if (existing) id = existing.id;
    }

    if (id) {
        await updateTextFile(id, content, metaProps.update || null);
        upsertIdCache.set(key, id);
        return { id, name };
    }

    const created = await createTextFile(name, content, parentId, metaProps.create || null);
    upsertIdCache.set(key, created.id);
    return created;
}

export async function renameFile(fileId, newName) {
    const res = await driveFetch(`${API}/files/${encodeURIComponent(fileId)}?fields=id,name`, {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ name: newName }),
    });
    invalidateCachedFileId(fileId);
    return res.json();
}

export async function deleteFile(fileId) {
    await driveFetch(`${API}/files/${encodeURIComponent(fileId)}`, { method: "DELETE", headers: authHeaders() });
    invalidateCachedFileId(fileId);
}

// --- Trash folder helpers (30-Day Encrypted Trash; outside locked flow.js) ---
export const TRASH_FOLDER_NAME = "Trash";
const inFlightTrashFolder = new Map();

// Search for an existing "Trash" subfolder under rootFolderId.
// Returns the folder id string or null; NEVER creates the folder on read.
export async function findTrashFolder(rootFolderId) {
    if (!rootFolderId) return null;
    const found = await findChildren(rootFolderId, TRASH_FOLDER_NAME, true);
    if (!found.length) return null;
    if (found.length === 1) return found[0].id;
    let best = found[0], bestCount = -1;
    for (const f of found) {
        const count = (await listChildren(f.id)).length;
        if (count > bestCount) { best = f; bestCount = count; }
    }
    return best.id;
}

// Find an existing "Trash" subfolder under rootFolderId or lazily create it.
// Concurrent callers for the same rootFolderId share a single in-flight task
// so duplicate "Trash" folders are not created.
export async function ensureTrashFolder(rootFolderId) {
    if (!rootFolderId) throw new Error("Missing rootFolderId for Trash folder");
    if (inFlightTrashFolder.has(rootFolderId)) return inFlightTrashFolder.get(rootFolderId);
    const task = (async () => {
        const existing = await findTrashFolder(rootFolderId);
        if (existing) return existing;
        const created = await createFolder(TRASH_FOLDER_NAME, rootFolderId);
        return created.id;
    })().finally(() => {
        inFlightTrashFolder.delete(rootFolderId);
    });
    inFlightTrashFolder.set(rootFolderId, task);
    return task;
}

// Move a Drive file between parent folders (e.g. Entries <-> Trash) via Drive
// REST v3 PATCH with addParents/removeParents, updating or invalidating the
// internal file-id cache cleanly. Optional metadata (e.g. { appProperties } or
// { name }) is applied atomically in the same PATCH request.
export async function moveFile(fileId, addParentId, removeParentId, metadata = null) {
    if (!fileId) throw new Error("Missing fileId for moveFile");
    const qs = [];
    if (addParentId) qs.push(`addParents=${encodeURIComponent(addParentId)}`);
    if (removeParentId) qs.push(`removeParents=${encodeURIComponent(removeParentId)}`);
    qs.push("fields=id,name,parents,modifiedTime");
    const res = await driveFetch(`${API}/files/${encodeURIComponent(fileId)}?${qs.join("&")}`, {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(metadata || {}),
    });
    const data = await res.json();
    const wasCached = invalidateCachedFileId(fileId);
    if (wasCached && addParentId && data && data.id && data.name) {
        upsertIdCache.set(upsertKey(addParentId, data.name), data.id);
    }
    return data;
}

// List non-trashed files in the Trash folder with fields needed for Trash UI
// and 30-day retention pruning. Returns [] if trashFolderId is falsy.
export async function listTrash(trashFolderId) {
    if (!trashFolderId) return [];
    const out = [];
    let pageToken = null;
    do {
        const q = `'${trashFolderId}' in parents and trashed=false`;
        let url = `${API}/files?q=${encodeURIComponent(q)}&fields=nextPageToken,files(id,name,mimeType,modifiedTime,size,appProperties)&pageSize=1000&spaces=${DRIVE_SPACES}`;
        if (pageToken) url += `&pageToken=${encodeURIComponent(pageToken)}`;
        const data = await driveFetchWithBodyRetry(url, {}, (res) => res.json());
        (data.files || []).forEach((f) => {
            if (f.mimeType !== FOLDER_MIME) out.push(f);
        });
        pageToken = data.nextPageToken;
    } while (pageToken);
    return out;
}

// List historical revisions for a Drive file, newest first.
export async function listFileRevisions(fileId, pageSize = 25) {
    const data = await driveFetchWithBodyRetry(
        `${API}/files/${encodeURIComponent(fileId)}/revisions?fields=revisions(id,modifiedTime,size)&pageSize=${pageSize}`,
        {},
        (res) => res.json()
    );
    return (data.revisions || []).slice().reverse();
}

// Download a specific historical revision's text content.
export async function downloadRevisionText(fileId, revisionId) {
    return driveFetchWithBodyRetry(
        `${API}/files/${encodeURIComponent(fileId)}/revisions/${encodeURIComponent(revisionId)}?alt=media`,
        {},
        (res) => res.text()
    );
}

// --- Auxiliary Config JSON helpers (lazy Config/lockout.json, Config/override.json) ---

// Read an optional auxiliary JSON file inside configFolderId via findChild
// (NEVER creates any file or folder) and download its text via downloadText.
// Returns { id, text } if found, or null if absent.
export async function readConfigAuxJson(configFolderId, filename) {
    if (!configFolderId || !filename) return null;
    const existing = await findChild(configFolderId, filename);
    if (!existing || !existing.id) return null;
    const text = await downloadText(existing.id);
    return { id: existing.id, text };
}

// Create or overwrite an auxiliary JSON file inside configFolderId via
// upsertTextFile, keeping upsertIdCache accurate (including recovery if a
// cached file id was deleted externally and Drive returns 404).
export async function writeConfigAuxJson(configFolderId, filename, text, metaProps = {}) {
    if (!configFolderId) throw new Error("Missing configFolderId for writeConfigAuxJson");
    if (!filename) throw new Error("Missing filename for writeConfigAuxJson");
    const content = typeof text === "string" ? text : String(text);
    const key = upsertKey(configFolderId, filename);
    const hadCachedId = upsertIdCache.has(key);
    try {
        return await upsertTextFile(filename, content, configFolderId, metaProps);
    } catch (err) {
        if (hadCachedId && err && err.status === 404) {
            upsertIdCache.delete(key);
            return upsertTextFile(filename, content, configFolderId, metaProps);
        }
        throw err;
    }
}

// Find ALL matching files named filename inside configFolderId (handling rare
// Drive duplicates cleanly), delete them via deleteFile, and invalidate
// upsertIdCache. Returns the number of files deleted.
export async function deleteConfigAuxJson(configFolderId, filename) {
    if (!configFolderId || !filename) return 0;
    const key = upsertKey(configFolderId, filename);
    const cachedId = upsertIdCache.get(key);
    const matches = await findChildren(configFolderId, filename);
    const ids = [];
    const seen = new Set();
    for (const f of matches) {
        if (f && f.id && !seen.has(f.id)) {
            seen.add(f.id);
            ids.push(f.id);
        }
    }
    if (cachedId && !seen.has(cachedId)) {
        seen.add(cachedId);
        ids.push(cachedId);
    }
    let deleted = 0;
    try {
        for (const id of ids) {
            try {
                await deleteFile(id);
                deleted++;
            } catch (err) {
                if (err && err.status === 404) {
                    invalidateCachedFileId(id);
                    continue;
                }
                throw err;
            }
        }
    } finally {
        upsertIdCache.delete(key);
    }
    return deleted;
}

