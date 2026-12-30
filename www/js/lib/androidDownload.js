// Mobile Web -> Native Android App APK download helpers.
// Pure ESM module compatible with both browser runtime and Node 22 unit tests.

export const ANDROID_APK_DOWNLOAD_URL =
    "https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk";
export const ANDROID_RELEASES_PAGE_URL =
    "https://github.com/ddastoor/enotesmgr/releases/latest";
export const ANDROID_APK_FILENAME = "eNotesMgr-release.apk";
export const MOBILE_VIEWPORT_QUERY = "(max-width: 768px)";

/**
 * Returns true for iOS / iPadOS user agents (including iPadOS desktop-mode Safari
 * where platform === "MacIntel" and maxTouchPoints > 1).
 * Returns false for Android Chrome, Linux/Windows/macOS desktop (maxTouchPoints <= 1),
 * and blank/generic UAs.
 */
export function isIosUserAgent(userAgent, platform, maxTouchPoints) {
    const nav = typeof navigator !== "undefined" ? navigator : null;
    const ua = userAgent !== undefined
        ? String(userAgent || "")
        : String(nav?.userAgent || "");
    if (/iPhone|iPad|iPod/i.test(ua)) return true;

    const plat = platform !== undefined
        ? String(platform || "")
        : String(nav?.platform || "");
    const touchPoints = maxTouchPoints !== undefined
        ? Number(maxTouchPoints)
        : Number(nav?.maxTouchPoints || 0);
    return plat === "MacIntel" && Number.isFinite(touchPoints) && touchPoints > 1;
}

/**
 * Returns true only on mobile-width viewports (<= 768px) that are not iOS/iPadOS.
 */
export function shouldShowAndroidAppDownload(opts = {}) {
    const { matchMediaFn, userAgent, platform, maxTouchPoints } = opts || {};
    const mm = typeof matchMediaFn === "function"
        ? matchMediaFn
        : (typeof window !== "undefined" && typeof window.matchMedia === "function"
            ? window.matchMedia.bind(window)
            : null);
    if (!mm) return false;

    let isMobileViewport = false;
    try {
        isMobileViewport = Boolean(mm(MOBILE_VIEWPORT_QUERY)?.matches);
    } catch (_) {
        isMobileViewport = false;
    }
    if (!isMobileViewport) return false;

    return !isIosUserAgent(userAgent, platform, maxTouchPoints);
}

/**
 * Returns true when either the app session is in offline mode or the browser
 * reports navigator.onLine === false.
 */
export function isOfflineForDownload(isOfflineFlag = false, nav) {
    return (
        Boolean(isOfflineFlag) ||
        ((nav ?? (typeof navigator !== "undefined" ? navigator : null))?.onLine === false)
    );
}

/**
 * Initiates a direct browser download of the signed eNotesMgr Native Android APK.
 * If offline, displays a friendly alert (when showAlertFn is provided) and returns false.
 */
export async function triggerAndroidApkDownload(opts = {}) {
    const {
        isOffline = false,
        showAlertFn = null,
        doc = null,
        nav = null,
    } = opts || {};

    if (isOfflineForDownload(isOffline, nav)) {
        if (typeof showAlertFn === "function") {
            await showAlertFn(
                "Connect to the internet to download the Native Android App (eNotesMgr-release.apk).",
                "Offline"
            );
        }
        return false;
    }

    const targetDoc = doc || (typeof document !== "undefined" ? document : null);
    if (!targetDoc || typeof targetDoc.createElement !== "function" || !targetDoc.body) {
        return false;
    }

    const a = targetDoc.createElement("a");
    a.href = ANDROID_APK_DOWNLOAD_URL;
    a.download = ANDROID_APK_FILENAME;
    a.rel = "noopener noreferrer";
    a.style.display = "none";
    targetDoc.body.appendChild(a);
    a.click();
    if (typeof a.remove === "function") {
        a.remove();
    } else if (a.parentNode && typeof a.parentNode.removeChild === "function") {
        a.parentNode.removeChild(a);
    }
    return true;
}
