// Trusted Device Admin Console & Per-Device Revocation Engine for eNotesMgr.
// Pure ESM, zero DOM dependencies, zero external dependencies, compatible with
// modern browsers and Node 22.
//
// Security invariants:
// - Admin Console access is bound to cryptographic-identity device IDs in
//   encrypted settings.json (admin_device_ids), never to spoofable User-Agent
//   strings once at least one Admin device is designated.
// - A revoked deviceId can NEVER un-revoke itself or delete its own tombstone.
// - Prototype-pollution keys (__proto__, constructor, prototype) are stripped
//   everywhere; all mutators are strictly immutable and omit empty
//   trusted_devices / admin_device_ids keys for zero-byte settings.json parity.

export const MAX_DEVICE_LABEL_LEN = 48;
export const MAX_TRUSTED_DEVICES_REGISTRY = 30;
export const MAX_ADMIN_DEVICE_IDS = 10;
export const REVOKED_TOMBSTONE_TTL_MS = 90 * 24 * 60 * 60 * 1000;

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const CONTROL_CHAR_GLOBAL_RE = /[\x00-\x1f\x7f]+/g;
const MOBILE_UA_RE = /Android|iPhone|iPad|iPod|Mobile|webOS|BlackBerry|IEMobile|Opera Mini/i;

function hasOwn(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
}

function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeDeviceId(raw) {
    if (typeof raw !== "string") return "";
    const trimmed = raw.trim();
    if (!trimmed) return "";
    if (FORBIDDEN_KEYS.has(trimmed)) return "";
    if (CONTROL_CHAR_RE.test(trimmed)) return "";
    return trimmed;
}

function toNonNegativeInt(value, fallback = 0) {
    if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
        return Math.floor(value);
    }
    return fallback;
}

function toPositiveTimestamp(value) {
    if (typeof value === "number" && Number.isFinite(value) && value > 0) {
        return Math.floor(value);
    }
    if (typeof value === "string" && value.trim().length > 0) {
        const parsed = Date.parse(value.trim());
        if (Number.isFinite(parsed) && parsed > 0) {
            return Math.floor(parsed);
        }
    }
    if (value === true) {
        return 1;
    }
    return null;
}

function toSafeNow(now) {
    if (typeof now === "number" && Number.isFinite(now) && now > 0) {
        return Math.floor(now);
    }
    return Date.now();
}

function defineSafeProp(obj, key, value) {
    Object.defineProperty(obj, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
    });
}

function cloneBaseSettings(settingsJson) {
    const next = {};
    if (isPlainObject(settingsJson)) {
        for (const key of Object.keys(settingsJson)) {
            if (FORBIDDEN_KEYS.has(key)) continue;
            if (key === "trusted_devices" || key === "admin_device_ids") continue;
            defineSafeProp(next, key, settingsJson[key]);
        }
    }
    return next;
}

function cloneDeviceEntry(entry) {
    const out = {
        label: entry.label,
        platform: entry.platform,
        isMobile: entry.isMobile,
        trustedAt: entry.trustedAt,
        lastSyncAt: entry.lastSyncAt,
        epoch: entry.epoch,
        revokedAt: entry.revokedAt,
    };
    if (entry.browserDeviceId) {
        out.browserDeviceId = entry.browserDeviceId;
    }
    return out;
}

function finalizeSettings(settingsJson, trustedMap, adminIds) {
    const next = cloneBaseSettings(settingsJson);
    const trustedKeys = Object.keys(trustedMap);
    if (trustedKeys.length > 0) {
        const cleanMap = {};
        for (const id of trustedKeys) {
            if (FORBIDDEN_KEYS.has(id)) continue;
            defineSafeProp(cleanMap, id, cloneDeviceEntry(trustedMap[id]));
        }
        if (Object.keys(cleanMap).length > 0) {
            next.trusted_devices = cleanMap;
        }
    }
    if (Array.isArray(adminIds) && adminIds.length > 0) {
        next.admin_device_ids = adminIds.slice();
    }
    return next;
}

// ---------------------------------------------------------------------------
// 1. Platform & Label Helpers
// ---------------------------------------------------------------------------

/**
 * Sanitizes a user- or UA-derived device label:
 * normalizes line/tab whitespace, strips ASCII control characters (\x00-\x1f, \x7f),
 * collapses whitespace, trims, and caps at MAX_DEVICE_LABEL_LEN (48) UTF-16 code units.
 * Returns "" for empty or non-string inputs.
 */
export function sanitizeDeviceLabel(raw) {
    if (typeof raw !== "string") return "";
    let out = raw
        .replace(/[\t\r\n]+/g, " ")
        .replace(CONTROL_CHAR_GLOBAL_RE, "")
        .replace(/\s+/g, " ")
        .trim();
    if (!out) return "";
    if (out.length > MAX_DEVICE_LABEL_LEN) {
        out = out.slice(0, MAX_DEVICE_LABEL_LEN);
        // Avoid leaving a dangling UTF-16 high surrogate at the cut boundary.
        const lastCode = out.charCodeAt(out.length - 1);
        if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
            out = out.slice(0, -1);
        }
        out = out.trim();
    }
    return out;
}

/**
 * Best-effort mobile client detection (used only when no Admin device has been
 * designated yet; never trusted over admin_device_ids once configured).
 */
export function isMobilePlatform(env = globalThis) {
    if (!env || typeof env !== "object") return false;
    const nav = env.navigator;
    if (nav && typeof nav === "object") {
        if (nav.userAgentData && nav.userAgentData.mobile === true) {
            return true;
        }
        const ua = typeof nav.userAgent === "string" ? nav.userAgent : "";
        if (ua && MOBILE_UA_RE.test(ua)) {
            return true;
        }
        // iPadOS 13+ Safari desktop-mode UA reports Macintosh with multi-touch.
        if (ua && /Macintosh/i.test(ua) && typeof nav.maxTouchPoints === "number" && nav.maxTouchPoints > 1) {
            return true;
        }
    }
    if (typeof env.matchMedia === "function") {
        try {
            const coarse = Boolean(env.matchMedia("(pointer: coarse)")?.matches);
            const hasFine = Boolean(env.matchMedia("(any-pointer: fine)")?.matches);
            if (coarse && !hasFine) {
                return true;
            }
        } catch (_) {
            // Ignore matchMedia errors in partial test mocks.
        }
    }
    return false;
}

function detectBrowserName(ua, nav) {
    if (ua) {
        if (/Edg(?:A|iOS)?\//i.test(ua)) return "Edge";
        if (/OPR\/|Opera/i.test(ua)) return "Opera";
        if (/SamsungBrowser\//i.test(ua)) return "Samsung Internet";
        if (/Firefox\/|FxiOS\//i.test(ua)) return "Firefox";
        if (/Chrome\/|CriOS\/|Chromium\//i.test(ua)) return "Chrome";
        if (/Safari\//i.test(ua)) return "Safari";
    }
    const brands = nav?.userAgentData?.brands;
    if (Array.isArray(brands)) {
        for (const item of brands) {
            const b = typeof item?.brand === "string" ? item.brand : "";
            if (/Edge/i.test(b)) return "Edge";
            if (/Opera/i.test(b)) return "Opera";
            if (/Brave/i.test(b)) return "Brave";
            if (/Firefox/i.test(b)) return "Firefox";
            if (/Chrome|Chromium/i.test(b)) return "Chrome";
        }
    }
    return "";
}

function detectPlatformName(ua, nav) {
    const uaPlatform = typeof nav?.userAgentData?.platform === "string" ? nav.userAgentData.platform : "";
    const navPlatform = typeof nav?.platform === "string" ? nav.platform : "";
    const maxTouch = typeof nav?.maxTouchPoints === "number" ? nav.maxTouchPoints : 0;

    if (/iPad/i.test(ua) || (/Macintosh/i.test(ua) && maxTouch > 1)) return "iPad";
    if (/iPhone/i.test(ua)) return "iPhone";
    if (/iPod/i.test(ua)) return "iPod";
    if (/Android/i.test(ua) || /^Android$/i.test(uaPlatform)) return "Android";
    if (/CrOS/i.test(ua) || /Chrome\s*OS/i.test(uaPlatform)) return "ChromeOS";
    if (/Windows|Win32|Win64|WOW64/i.test(ua) || /Windows/i.test(uaPlatform) || /Win/i.test(navPlatform)) {
        return "Windows PC";
    }
    if (/Macintosh|Mac OS X|MacPPC|MacIntel/i.test(ua) || /macOS|Mac/i.test(uaPlatform) || /Mac/i.test(navPlatform)) {
        return "Mac";
    }
    if (/Linux|X11/i.test(ua) || /Linux/i.test(uaPlatform) || /Linux/i.test(navPlatform)) {
        return "Linux PC";
    }
    return "";
}

/**
 * Derives a clean default `{ label, platform, isMobile }` descriptor for the current environment.
 */
export function detectDefaultDeviceInfo(env = globalThis) {
    const isMobile = isMobilePlatform(env);
    const nav = env && typeof env === "object" ? env.navigator : null;
    const ua = typeof nav?.userAgent === "string" ? nav.userAgent : "";

    const detectedPlatform = detectPlatformName(ua, nav);
    const detectedBrowser = detectBrowserName(ua, nav);

    const platform = detectedPlatform || (isMobile ? "Mobile" : "Desktop");
    let rawLabel;
    if (detectedPlatform && detectedBrowser) {
        rawLabel = `${detectedPlatform} · ${detectedBrowser}`;
    } else if (detectedPlatform) {
        rawLabel = detectedPlatform;
    } else if (detectedBrowser) {
        rawLabel = `${platform} · ${detectedBrowser}`;
    } else {
        rawLabel = isMobile ? "Mobile Browser" : "Desktop Browser";
    }

    return {
        label: sanitizeDeviceLabel(rawLabel) || (isMobile ? "Mobile Browser" : "Desktop Browser"),
        platform,
        isMobile,
    };
}

// ---------------------------------------------------------------------------
// 2. Normalization Helpers
// ---------------------------------------------------------------------------

/**
 * Normalizes `settingsJson.admin_device_ids` into a deduplicated array of
 * non-empty trimmed device ID strings (max MAX_ADMIN_DEVICE_IDS = 10).
 */
export function normalizeAdminDeviceIds(raw) {
    if (!Array.isArray(raw)) return [];
    const seen = new Set();
    const out = [];
    for (const item of raw) {
        const id = normalizeDeviceId(item);
        if (!id || seen.has(id)) continue;
        seen.add(id);
        out.push(id);
        if (out.length >= MAX_ADMIN_DEVICE_IDS) break;
    }
    return out;
}

/**
 * Defensively sanitizes `settingsJson.trusted_devices` into a fresh plain map,
 * ignoring malformed entries, prototype-pollution keys, and non-string keys.
 */
export function normalizeTrustedDevicesMap(raw) {
    const out = {};
    if (!isPlainObject(raw)) return out;
    for (const rawKey of Object.keys(raw)) {
        if (FORBIDDEN_KEYS.has(rawKey)) continue;
        const id = normalizeDeviceId(rawKey);
        if (!id) continue;
        const entry = raw[rawKey];
        if (!isPlainObject(entry)) continue;

        const browserDeviceId = normalizeDeviceId(entry.browserDeviceId);
        const normalized = {
            label: sanitizeDeviceLabel(entry.label),
            platform: sanitizeDeviceLabel(entry.platform),
            isMobile: Boolean(entry.isMobile),
            trustedAt: toNonNegativeInt(entry.trustedAt, 0),
            lastSyncAt: toNonNegativeInt(entry.lastSyncAt, 0),
            epoch: toNonNegativeInt(entry.epoch, 0),
            revokedAt: toPositiveTimestamp(entry.revokedAt),
        };
        if (browserDeviceId) {
            normalized.browserDeviceId = browserDeviceId;
        }

        // If whitespace-trimming collides on an existing key, never drop an existing revocation.
        if (hasOwn(out, id) && out[id].revokedAt && !normalized.revokedAt) {
            normalized.revokedAt = out[id].revokedAt;
        }
        defineSafeProp(out, id, normalized);
    }
    return out;
}

// ---------------------------------------------------------------------------
// 3. Unspoofable Access & Revocation Policy
// ---------------------------------------------------------------------------

function isBrowserIdRevokedInMap(trustedMap, cleanBrowserId, cleanTrustedId) {
    if (cleanTrustedId && hasOwn(trustedMap, cleanTrustedId) && trustedMap[cleanTrustedId].revokedAt) {
        return true;
    }
    if (cleanBrowserId && hasOwn(trustedMap, cleanBrowserId) && trustedMap[cleanBrowserId].revokedAt) {
        return true;
    }
    // If cleanTrustedId is explicitly active in the registry, it supersedes older tombstones
    // from a prior trust cycle on the same browser.
    if (cleanTrustedId && hasOwn(trustedMap, cleanTrustedId) && !trustedMap[cleanTrustedId].revokedAt) {
        return false;
    }
    if (cleanBrowserId) {
        let sawRevoked = false;
        let sawActive = false;
        for (const id of Object.keys(trustedMap)) {
            const entry = trustedMap[id];
            if (entry.browserDeviceId === cleanBrowserId) {
                if (entry.revokedAt) sawRevoked = true;
                else sawActive = true;
            }
        }
        if (sawRevoked && !sawActive) {
            return true;
        }
    }
    return false;
}

/**
 * Evaluates unspoofable Admin Console access policy for the current browser.
 */
export function canAccessAdminConsole({
    settingsJson,
    browserDeviceId,
    trustedDeviceId = null,
    isMobileClient = false,
    escapeHatchVerified = false,
} = {}) {
    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids);
    const adminCount = adminIds.length;

    if (escapeHatchVerified === true) {
        return {
            allowed: true,
            mode: "escape_hatch",
            isDesignatedAdmin: false,
            canDesignateThisDevice: true,
            adminCount,
        };
    }

    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    const cleanBrowserId = normalizeDeviceId(browserDeviceId);
    const cleanTrustedId = normalizeDeviceId(trustedDeviceId);
    const adminSet = new Set(adminIds);

    if (adminCount > 0) {
        const matchesAdminId =
            (cleanBrowserId && adminSet.has(cleanBrowserId)) ||
            (cleanTrustedId && adminSet.has(cleanTrustedId));
        const isRevoked = isBrowserIdRevokedInMap(trustedMap, cleanBrowserId, cleanTrustedId);

        if (matchesAdminId && !isRevoked) {
            return {
                allowed: true,
                mode: "admin",
                isDesignatedAdmin: true,
                canDesignateThisDevice: false,
                adminCount,
            };
        }

        // Defeats mobile "Desktop site" spoofing: any non-admin browser is locked out
        // regardless of isMobileClient once admin_device_ids is populated.
        return {
            allowed: false,
            mode: "locked_to_admin",
            reason: "restricted_to_admin_devices",
            isDesignatedAdmin: false,
            canDesignateThisDevice: false,
            adminCount,
        };
    }

    if (Boolean(isMobileClient)) {
        return {
            allowed: false,
            mode: "mobile_blocked_unconfigured",
            reason: "configure_from_pc",
            isDesignatedAdmin: false,
            canDesignateThisDevice: false,
            adminCount: 0,
        };
    }

    return {
        allowed: true,
        mode: "unconfigured_desktop",
        isDesignatedAdmin: false,
        canDesignateThisDevice: true,
        adminCount: 0,
    };
}

/**
 * Evaluates whether a local trusted device has been revoked by Drive settings.json
 * via either the global device_epoch kill-switch or a per-device revokedAt tombstone.
 */
export function isDeviceRevokedBySettings(settingsJson, localMeta) {
    if (!isPlainObject(settingsJson)) {
        return { revoked: false, reason: null };
    }

    const rawRemoteEpoch = Number(settingsJson.device_epoch || 0);
    const remoteEpoch = Number.isFinite(rawRemoteEpoch) && rawRemoteEpoch > 0 ? rawRemoteEpoch : 0;
    const rawLocalEpoch = Number(localMeta?.deviceEpoch || 0);
    const localEpoch = Number.isFinite(rawLocalEpoch) && rawLocalEpoch > 0 ? rawLocalEpoch : 0;

    if (remoteEpoch > localEpoch) {
        return { revoked: true, reason: "epoch" };
    }

    const trustedMap = normalizeTrustedDevicesMap(settingsJson.trusted_devices);
    const localDeviceId = normalizeDeviceId(localMeta?.deviceId);
    const localBrowserId = normalizeDeviceId(localMeta?.browserDeviceId);

    if (localDeviceId && hasOwn(trustedMap, localDeviceId) && trustedMap[localDeviceId].revokedAt) {
        return {
            revoked: true,
            reason: "device_revoked",
            revokedAt: trustedMap[localDeviceId].revokedAt,
        };
    }

    if (localBrowserId && hasOwn(trustedMap, localBrowserId) && trustedMap[localBrowserId].revokedAt) {
        return {
            revoked: true,
            reason: "device_revoked",
            revokedAt: trustedMap[localBrowserId].revokedAt,
        };
    }

    // If localDeviceId is explicitly active in trustedMap, do not trip on a historical
    // revoked tombstone from a previous trust cycle on the same browser.
    const hasActiveLocalDevice = Boolean(
        localDeviceId && hasOwn(trustedMap, localDeviceId) && !trustedMap[localDeviceId].revokedAt
    );

    if (localBrowserId && !hasActiveLocalDevice) {
        let latestRevokedAt = null;
        let hasActiveBrowserEntry = false;
        for (const id of Object.keys(trustedMap)) {
            const entry = trustedMap[id];
            if (entry.browserDeviceId === localBrowserId) {
                if (entry.revokedAt) {
                    if (latestRevokedAt === null || entry.revokedAt > latestRevokedAt) {
                        latestRevokedAt = entry.revokedAt;
                    }
                } else {
                    hasActiveBrowserEntry = true;
                }
            }
        }
        if (latestRevokedAt !== null && !hasActiveBrowserEntry) {
            return {
                revoked: true,
                reason: "device_revoked",
                revokedAt: latestRevokedAt,
            };
        }
    }

    return { revoked: false, reason: null };
}

// ---------------------------------------------------------------------------
// 4. Immutable Registry Mutators
// ---------------------------------------------------------------------------

function isActiveAdminEntry(id, entry, adminSet) {
    if (entry.revokedAt) return false;
    if (adminSet.has(id)) return true;
    if (entry.browserDeviceId && adminSet.has(entry.browserDeviceId)) return true;
    return false;
}

function pruneAndCapRegistry(trustedMap, adminSet, nowMs, protectedDeviceId) {
    // 1. Prune revoked tombstones strictly older than REVOKED_TOMBSTONE_TTL_MS.
    for (const id of Object.keys(trustedMap)) {
        if (id === protectedDeviceId) continue;
        const entry = trustedMap[id];
        if (entry.revokedAt !== null && nowMs - entry.revokedAt > REVOKED_TOMBSTONE_TTL_MS) {
            delete trustedMap[id];
        }
    }

    // 2. Enforce MAX_TRUSTED_DEVICES_REGISTRY cap:
    //    evict oldest revoked tombstones first, then oldest inactive non-admin entries,
    //    never evicting active admin devices (or the protected current device).
    let ids = Object.keys(trustedMap);
    if (ids.length <= MAX_TRUSTED_DEVICES_REGISTRY) return;

    const evictable = ids.filter((id) => {
        if (id === protectedDeviceId) return false;
        return !isActiveAdminEntry(id, trustedMap[id], adminSet);
    });

    evictable.sort((aId, bId) => {
        const a = trustedMap[aId];
        const b = trustedMap[bId];
        const aRev = Boolean(a.revokedAt);
        const bRev = Boolean(b.revokedAt);
        if (aRev !== bRev) return aRev ? -1 : 1;
        if (aRev && bRev) {
            if (a.revokedAt !== b.revokedAt) return a.revokedAt - b.revokedAt;
            if (a.lastSyncAt !== b.lastSyncAt) return a.lastSyncAt - b.lastSyncAt;
            if (a.trustedAt !== b.trustedAt) return a.trustedAt - b.trustedAt;
            return aId.localeCompare(bId);
        }
        if (a.lastSyncAt !== b.lastSyncAt) return a.lastSyncAt - b.lastSyncAt;
        if (a.trustedAt !== b.trustedAt) return a.trustedAt - b.trustedAt;
        return aId.localeCompare(bId);
    });

    let excess = ids.length - MAX_TRUSTED_DEVICES_REGISTRY;
    for (let i = 0; i < evictable.length && excess > 0; i++) {
        delete trustedMap[evictable[i]];
        excess--;
    }
}

/**
 * Registers a new trusted device or updates lastSyncAt/metadata on an existing one.
 * - Refuses empty/invalid deviceId (returns unchanged fresh copy).
 * - Preserves an existing user-renamed label unless forceLabel === true.
 * - Preserves existing revokedAt (a revoked deviceId can NEVER un-revoke itself).
 * - Prunes tombstones older than REVOKED_TOMBSTONE_TTL_MS and caps registry at 30.
 */
export function registerOrTouchTrustedDevice(
    settingsJson,
    {
        deviceId,
        browserDeviceId = null,
        label,
        platform,
        isMobile = false,
        epoch,
        now = Date.now(),
        forceLabel = false,
    } = {}
) {
    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids);
    const cleanId = normalizeDeviceId(deviceId);

    if (!cleanId) {
        return finalizeSettings(settingsJson, trustedMap, adminIds);
    }

    const ts = toSafeNow(now);
    const existing = hasOwn(trustedMap, cleanId) ? trustedMap[cleanId] : null;
    const adminSet = new Set(adminIds);

    // Anti-tamper invariant: a revoked deviceId can NEVER clear its own revokedAt or
    // resurrect itself by syncing (even if its tombstone is older than 90 days).
    if (existing && existing.revokedAt) {
        pruneAndCapRegistry(trustedMap, adminSet, ts, cleanId);
        return finalizeSettings(settingsJson, trustedMap, adminIds);
    }

    const cleanBrowserId = normalizeDeviceId(browserDeviceId);
    const cleanLabel = sanitizeDeviceLabel(label);
    const cleanPlatform = sanitizeDeviceLabel(platform);
    const resolvedIsMobile = Boolean(isMobile);

    let finalLabel;
    if (existing && existing.label && forceLabel !== true) {
        finalLabel = existing.label;
    } else {
        finalLabel =
            cleanLabel ||
            existing?.label ||
            cleanPlatform ||
            existing?.platform ||
            (resolvedIsMobile ? "Mobile Device" : "Desktop Browser");
    }

    const resolvedEpoch =
        epoch === undefined
            ? existing
                ? existing.epoch
                : 0
            : toNonNegativeInt(epoch, existing ? existing.epoch : 0);

    const updatedEntry = {
        label: finalLabel,
        platform: cleanPlatform || existing?.platform || "",
        isMobile: resolvedIsMobile,
        trustedAt: existing && existing.trustedAt > 0 ? existing.trustedAt : ts,
        lastSyncAt: ts,
        epoch: resolvedEpoch,
        revokedAt: null,
    };

    const resolvedBrowserId = cleanBrowserId || existing?.browserDeviceId || "";
    if (resolvedBrowserId) {
        updatedEntry.browserDeviceId = resolvedBrowserId;
    }

    defineSafeProp(trustedMap, cleanId, updatedEntry);
    pruneAndCapRegistry(trustedMap, adminSet, ts, cleanId);

    return finalizeSettings(settingsJson, trustedMap, adminIds);
}

/**
 * Updates the sanitized label for a known device in trusted_devices.
 * Returns { ok: false, reason } if the label is blank or the device is unknown.
 */
export function renameTrustedDevice(settingsJson, deviceId, newLabel) {
    const cleanLabel = sanitizeDeviceLabel(newLabel);
    if (!cleanLabel) {
        return { ok: false, reason: "empty_label" };
    }
    const cleanId = normalizeDeviceId(deviceId);
    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    if (!cleanId || !hasOwn(trustedMap, cleanId)) {
        return { ok: false, reason: "unknown_device" };
    }

    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids);
    trustedMap[cleanId] = {
        ...trustedMap[cleanId],
        label: cleanLabel,
    };

    return {
        ok: true,
        label: cleanLabel,
        settingsJson: finalizeSettings(settingsJson, trustedMap, adminIds),
    };
}

/**
 * Adds browserDeviceId to admin_device_ids (or replaces the list if exclusive === true).
 * Refuses empty/invalid IDs and returns a fresh immutable settings copy.
 */
export function designateAdminDevice(settingsJson, browserDeviceId, { exclusive = false } = {}) {
    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids);
    const cleanId = normalizeDeviceId(browserDeviceId);

    if (!cleanId) {
        return finalizeSettings(settingsJson, trustedMap, adminIds);
    }

    let nextAdminIds;
    if (exclusive === true) {
        nextAdminIds = [cleanId];
    } else if (adminIds.includes(cleanId)) {
        nextAdminIds = adminIds.slice();
    } else if (adminIds.length >= MAX_ADMIN_DEVICE_IDS) {
        nextAdminIds = [...adminIds.slice(-(MAX_ADMIN_DEVICE_IDS - 1)), cleanId];
    } else {
        nextAdminIds = [...adminIds, cleanId];
    }

    return finalizeSettings(settingsJson, trustedMap, nextAdminIds);
}

/**
 * Removes browserDeviceId from admin_device_ids (omitting admin_device_ids when empty).
 */
export function removeAdminDevice(settingsJson, browserDeviceId) {
    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids);
    const cleanId = normalizeDeviceId(browserDeviceId);

    const nextAdminIds = cleanId ? adminIds.filter((id) => id !== cleanId) : adminIds;
    return finalizeSettings(settingsJson, trustedMap, nextAdminIds);
}

/**
 * Revokes a single trusted device by setting its revokedAt tombstone and stripping
 * it (and its recorded browserDeviceId) from admin_device_ids — WITHOUT bumping device_epoch.
 * Refuses self-revocation and unknown devices.
 */
export function revokeSingleDevice(
    settingsJson,
    targetDeviceId,
    { actorDeviceId = null, actorBrowserDeviceId = null, now = Date.now() } = {}
) {
    const cleanTarget = normalizeDeviceId(targetDeviceId);
    const cleanActorDevice = normalizeDeviceId(actorDeviceId);
    const cleanActorBrowser = normalizeDeviceId(actorBrowserDeviceId);

    if (
        cleanTarget &&
        ((cleanActorDevice && cleanTarget === cleanActorDevice) ||
            (cleanActorBrowser && cleanTarget === cleanActorBrowser))
    ) {
        return { ok: false, reason: "cannot_revoke_self" };
    }

    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    if (!cleanTarget || !hasOwn(trustedMap, cleanTarget)) {
        return { ok: false, reason: "unknown_device" };
    }

    const target = trustedMap[cleanTarget];
    if (cleanActorBrowser && target.browserDeviceId && target.browserDeviceId === cleanActorBrowser) {
        return { ok: false, reason: "cannot_revoke_self" };
    }

    const ts = toSafeNow(now);
    trustedMap[cleanTarget] = {
        ...target,
        revokedAt: ts,
    };

    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids).filter(
        (id) => id !== cleanTarget && (!target.browserDeviceId || id !== target.browserDeviceId)
    );

    return {
        ok: true,
        settingsJson: finalizeSettings(settingsJson, trustedMap, adminIds),
    };
}

/**
 * Global kill-switch: increments device_epoch, revokes every other trusted device,
 * optionally keeps the current actor device active at nextEpoch, and prunes all
 * non-actor IDs from admin_device_ids.
 */
export function revokeAllOtherDevices(
    settingsJson,
    {
        actorTrustedDeviceId = null,
        actorBrowserDeviceId = null,
        keepCurrentTrusted = true,
        now = Date.now(),
    } = {}
) {
    const rawEpoch = Number(settingsJson?.device_epoch || 0);
    const prevEpoch = Number.isFinite(rawEpoch) && rawEpoch > 0 ? Math.floor(rawEpoch) : 0;
    const nextEpoch = prevEpoch + 1;
    const ts = toSafeNow(now);

    const cleanActorTrusted = normalizeDeviceId(actorTrustedDeviceId);
    const cleanActorBrowser = normalizeDeviceId(actorBrowserDeviceId);
    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    const nextTrusted = {};

    for (const id of Object.keys(trustedMap)) {
        const entry = trustedMap[id];
        const isActorTrusted = Boolean(cleanActorTrusted && id === cleanActorTrusted);

        if (isActorTrusted) {
            if (keepCurrentTrusted) {
                defineSafeProp(nextTrusted, id, {
                    ...entry,
                    epoch: nextEpoch,
                    revokedAt: null,
                    lastSyncAt: ts,
                });
            } else if (entry.revokedAt) {
                defineSafeProp(nextTrusted, id, {
                    ...entry,
                    revokedAt: entry.revokedAt,
                });
            }
            // If !keepCurrentTrusted and entry was active, omit it cleanly from
            // trusted_devices (nextEpoch already invalidates any stale local cache,
            // while preserving actorBrowserDeviceId's online Admin Console access).
        } else {
            defineSafeProp(nextTrusted, id, {
                ...entry,
                revokedAt: entry.revokedAt || ts,
            });
        }
    }

    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids).filter((id) => {
        if (cleanActorBrowser && id === cleanActorBrowser) return true;
        if (keepCurrentTrusted && cleanActorTrusted && id === cleanActorTrusted) return true;
        return false;
    });

    const next = finalizeSettings(settingsJson, nextTrusted, adminIds);
    next.device_epoch = nextEpoch;

    return {
        ok: true,
        nextEpoch,
        settingsJson: next,
    };
}

/**
 * Deletes an active (non-revoked) self entry when the user explicitly forgets this device online.
 * Never removes an already-revoked tombstone. Omits trusted_devices if empty.
 */
export function removeOwnDeviceRecord(settingsJson, deviceId) {
    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    const adminIds = normalizeAdminDeviceIds(settingsJson?.admin_device_ids);
    const cleanId = normalizeDeviceId(deviceId);

    if (cleanId && hasOwn(trustedMap, cleanId) && !trustedMap[cleanId].revokedAt) {
        delete trustedMap[cleanId];
    }

    return finalizeSettings(settingsJson, trustedMap, adminIds);
}

// ---------------------------------------------------------------------------
// 5. Console Listing Helper
// ---------------------------------------------------------------------------

/**
 * Returns a cleanly sorted array of registered devices for the Admin Console UI:
 * current device first, then active devices by lastSyncAt descending,
 * then revoked devices by revokedAt descending.
 */
export function listConsoleDevices(
    settingsJson,
    { localTrustedDeviceId = null, localBrowserDeviceId = null } = {}
) {
    const trustedMap = normalizeTrustedDevicesMap(settingsJson?.trusted_devices);
    const adminSet = new Set(normalizeAdminDeviceIds(settingsJson?.admin_device_ids));
    const cleanLocalTrusted = normalizeDeviceId(localTrustedDeviceId);
    const cleanLocalBrowser = normalizeDeviceId(localBrowserDeviceId);
    const hasLocalTrustedEntry = Boolean(cleanLocalTrusted && hasOwn(trustedMap, cleanLocalTrusted));

    const list = Object.keys(trustedMap).map((deviceId) => {
        const entry = trustedMap[deviceId];
        const isRevoked = Boolean(entry.revokedAt);

        let isCurrent = false;
        if (hasLocalTrustedEntry) {
            isCurrent = deviceId === cleanLocalTrusted;
        } else if (cleanLocalTrusted && deviceId === cleanLocalTrusted) {
            isCurrent = true;
        } else if (cleanLocalBrowser) {
            isCurrent =
                deviceId === cleanLocalBrowser ||
                Boolean(!isRevoked && entry.browserDeviceId && entry.browserDeviceId === cleanLocalBrowser);
        }

        const isAdmin =
            !isRevoked &&
            (adminSet.has(deviceId) ||
                Boolean(entry.browserDeviceId && adminSet.has(entry.browserDeviceId)));

        const item = {
            deviceId,
            label: entry.label || entry.platform || "Unknown Device",
            platform: entry.platform,
            isMobile: entry.isMobile,
            trustedAt: entry.trustedAt,
            lastSyncAt: entry.lastSyncAt,
            epoch: entry.epoch,
            revokedAt: entry.revokedAt,
            isCurrent,
            isAdmin,
            isRevoked,
        };
        if (entry.browserDeviceId) {
            item.browserDeviceId = entry.browserDeviceId;
        }
        return item;
    });

    list.sort((a, b) => {
        if (a.isCurrent !== b.isCurrent) return a.isCurrent ? -1 : 1;
        if (a.isRevoked !== b.isRevoked) return a.isRevoked ? 1 : -1;
        if (!a.isRevoked) {
            if (b.lastSyncAt !== a.lastSyncAt) return b.lastSyncAt - a.lastSyncAt;
            if (b.trustedAt !== a.trustedAt) return b.trustedAt - a.trustedAt;
            return a.deviceId.localeCompare(b.deviceId);
        }
        const aRev = a.revokedAt || 0;
        const bRev = b.revokedAt || 0;
        if (bRev !== aRev) return bRev - aRev;
        if (b.lastSyncAt !== a.lastSyncAt) return b.lastSyncAt - a.lastSyncAt;
        return a.deviceId.localeCompare(b.deviceId);
    });

    return list;
}
