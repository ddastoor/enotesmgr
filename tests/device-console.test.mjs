// Pure Node unit & adversarial security tests for www/js/lib/deviceConsole.js:
// - Platform & label helpers (sanitizeDeviceLabel, isMobilePlatform, detectDefaultDeviceInfo)
// - Defensive normalization & prototype-pollution stripping
// - Unspoofable Admin Console access control (including Chrome "Desktop site" spoofing & revoked Admin lockout)
// - Global epoch & per-device revocation kill-switch (isDeviceRevokedBySettings)
// - Immutable registry mutators, self-revocation protection, anti-resurrection, 90-day pruning, 30-device cap
// - Zero-byte fresh settings.json parity (omitting empty trusted_devices & admin_device_ids)
//
// Usage: node tests/device-console.test.mjs

import fs from "fs";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const modPath = path.join(root, "www/js/lib/deviceConsole.js");
const dc = await import(pathToFileURL(modPath).href);

let passed = 0;
let failures = 0;

function ok(cond, msg) {
    if (cond) {
        passed++;
        console.log("  PASS " + msg);
    } else {
        failures++;
        console.log("  FAIL " + msg);
    }
}

function deepFreeze(obj) {
    if (!obj || typeof obj !== "object") return obj;
    Object.freeze(obj);
    for (const key of Object.keys(obj)) {
        deepFreeze(obj[key]);
    }
    return obj;
}

function eq(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
}

console.log("\n=== 1. Constants & Static Module Hygiene ===");
{
    ok(dc.MAX_DEVICE_LABEL_LEN === 48, "MAX_DEVICE_LABEL_LEN is 48");
    ok(dc.MAX_TRUSTED_DEVICES_REGISTRY === 30, "MAX_TRUSTED_DEVICES_REGISTRY is 30");
    ok(
        dc.REVOKED_TOMBSTONE_TTL_MS === 90 * 24 * 60 * 60 * 1000,
        "REVOKED_TOMBSTONE_TTL_MS is exactly 90 days in ms"
    );

    const src = fs.readFileSync(modPath, "utf8");
    ok(!/\binnerHTML\b|\bouterHTML\b|\bdocument\b|\bwindow\b/.test(src), "deviceConsole.js has zero DOM/innerHTML sinks");
    const bareBrandRe = new RegExp("e" + "Notes(?!Mgr| Manager)");
    ok(!bareBrandRe.test(src), "deviceConsole.js has zero bare brand matches");
}

console.log("\n=== 2. sanitizeDeviceLabel ===");
{
    ok(dc.sanitizeDeviceLabel("  My   Work\tLaptop  ") === "My Work Laptop", "trims and collapses spaces/tabs");
    ok(dc.sanitizeDeviceLabel("Line1\r\nLine2\nLine3") === "Line1 Line2 Line3", "normalizes CR/LF to single spaces");
    ok(
        dc.sanitizeDeviceLabel("Safe\x00\x01\x07\x1f\x7fName") === "SafeName",
        "strips ASCII control characters (\\x00-\\x1f, \\x7f)"
    );
    ok(dc.sanitizeDeviceLabel("\x00\x07   \t\n\x7f") === "", "returns empty string for control/whitespace-only input");
    ok(dc.sanitizeDeviceLabel("") === "", "returns empty string for empty input");
    ok(dc.sanitizeDeviceLabel(null) === "", "returns empty string for null");
    ok(dc.sanitizeDeviceLabel(undefined) === "", "returns empty string for undefined");
    ok(dc.sanitizeDeviceLabel(12345) === "", "returns empty string for number");
    ok(dc.sanitizeDeviceLabel({ label: "x" }) === "", "returns empty string for object");

    const long60 = "A".repeat(60);
    const capped = dc.sanitizeDeviceLabel(long60);
    ok(capped.length === 48 && capped === "A".repeat(48), "caps labels at MAX_DEVICE_LABEL_LEN (48)");

    // Surrogate pair right across index 47-48 must not leave a broken trailing high surrogate.
    const emojiBoundary = "A".repeat(47) + "\u{1F4F1}Phone";
    const safeEmoji = dc.sanitizeDeviceLabel(emojiBoundary);
    ok(
        safeEmoji.length === 47 && safeEmoji === "A".repeat(47),
        "drops dangling high surrogate when capping across an emoji boundary"
    );

    // Trailing space right at char 48 is trimmed.
    const spaceAt48 = "A".repeat(47) + " BBBB";
    ok(dc.sanitizeDeviceLabel(spaceAt48) === "A".repeat(47), "trims trailing space created by 48-char cap");
}

console.log("\n=== 3. isMobilePlatform & detectDefaultDeviceInfo ===");
{
    const androidChrome = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
            userAgentData: { mobile: true, platform: "Android" },
        },
    };
    ok(dc.isMobilePlatform(androidChrome) === true, "detects Android Chrome as mobile");
    const androidInfo = dc.detectDefaultDeviceInfo(androidChrome);
    ok(
        androidInfo.label === "Android · Chrome" && androidInfo.platform === "Android" && androidInfo.isMobile === true,
        `detectDefaultDeviceInfo(Android Chrome) => ${JSON.stringify(androidInfo)}`
    );

    const iphoneSafari = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        },
    };
    ok(dc.isMobilePlatform(iphoneSafari) === true, "detects iPhone Safari as mobile");
    const iphoneInfo = dc.detectDefaultDeviceInfo(iphoneSafari);
    ok(
        iphoneInfo.label === "iPhone · Safari" && iphoneInfo.platform === "iPhone" && iphoneInfo.isMobile === true,
        `detectDefaultDeviceInfo(iPhone Safari) => ${JSON.stringify(iphoneInfo)}`
    );

    const ipadSafari = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        },
    };
    ok(dc.isMobilePlatform(ipadSafari) === true, "detects iPad Safari as mobile");
    const ipadInfo = dc.detectDefaultDeviceInfo(ipadSafari);
    ok(
        ipadInfo.label === "iPad · Safari" && ipadInfo.platform === "iPad" && ipadInfo.isMobile === true,
        `detectDefaultDeviceInfo(iPad Safari) => ${JSON.stringify(ipadInfo)}`
    );

    const ipadDesktopUa = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
            maxTouchPoints: 5,
        },
    };
    ok(dc.isMobilePlatform(ipadDesktopUa) === true, "detects iPadOS 13+ desktop-UA Safari via maxTouchPoints > 1");
    ok(dc.detectDefaultDeviceInfo(ipadDesktopUa).label === "iPad · Safari", "labels iPadOS desktop-UA as iPad · Safari");

    const winChrome = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            userAgentData: { mobile: false, platform: "Windows" },
        },
    };
    ok(dc.isMobilePlatform(winChrome) === false, "detects Windows Chrome as desktop");
    const winInfo = dc.detectDefaultDeviceInfo(winChrome);
    ok(
        winInfo.label === "Windows PC · Chrome" && winInfo.platform === "Windows PC" && winInfo.isMobile === false,
        `detectDefaultDeviceInfo(Windows Chrome) => ${JSON.stringify(winInfo)}`
    );

    const macChrome = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            maxTouchPoints: 0,
        },
    };
    ok(dc.isMobilePlatform(macChrome) === false, "detects macOS Chrome as desktop");
    const macInfo = dc.detectDefaultDeviceInfo(macChrome);
    ok(
        macInfo.label === "Mac · Chrome" && macInfo.platform === "Mac" && macInfo.isMobile === false,
        `detectDefaultDeviceInfo(Mac Chrome) => ${JSON.stringify(macInfo)}`
    );

    const linuxFirefox = {
        navigator: {
            userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
        },
    };
    ok(dc.isMobilePlatform(linuxFirefox) === false, "detects Linux Firefox as desktop");
    const linuxInfo = dc.detectDefaultDeviceInfo(linuxFirefox);
    ok(
        linuxInfo.label === "Linux PC · Firefox" && linuxInfo.platform === "Linux PC" && linuxInfo.isMobile === false,
        `detectDefaultDeviceInfo(Linux Firefox) => ${JSON.stringify(linuxInfo)}`
    );

    // Coarse pointer without fine pointer (e.g., phone requesting Desktop Site!)
    const coarseOnlyPhone = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            userAgentData: { mobile: false },
        },
        matchMedia: (q) => ({ matches: q === "(pointer: coarse)" }),
    };
    ok(
        dc.isMobilePlatform(coarseOnlyPhone) === true,
        "detects coarse-only pointer device as mobile even when UA claims Linux desktop"
    );

    // Touchscreen laptop has BOTH coarse and fine pointers -> desktop!
    const touchLaptop = {
        navigator: {
            userAgent:
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        },
        matchMedia: (q) => ({ matches: q === "(pointer: coarse)" || q === "(any-pointer: fine)" }),
    };
    ok(
        dc.isMobilePlatform(touchLaptop) === false,
        "treats touchscreen laptop with fine pointer as desktop, not mobile"
    );

    // Missing navigator / null env / throwing matchMedia
    ok(dc.isMobilePlatform({}) === false, "missing navigator returns false for isMobilePlatform");
    ok(dc.isMobilePlatform(null) === false, "null env returns false for isMobilePlatform");
    const fallbackInfo = dc.detectDefaultDeviceInfo({});
    ok(
        fallbackInfo.label === "Desktop Browser" && fallbackInfo.platform === "Desktop" && fallbackInfo.isMobile === false,
        `missing navigator falls back to Desktop Browser (${JSON.stringify(fallbackInfo)})`
    );
    const throwingEnv = {
        matchMedia() {
            throw new Error("matchMedia unsupported");
        },
    };
    ok(dc.isMobilePlatform(throwingEnv) === false, "throwing matchMedia is handled gracefully");

    // Legacy mobile UAs (Opera Mini, BlackBerry, webOS, IEMobile)
    for (const ua of ["Opera/9.80 (J2ME/MIDP; Opera Mini/9.80)", "BlackBerry9700/5.0", "webOS/1.4", "IEMobile/11.0"]) {
        ok(dc.isMobilePlatform({ navigator: { userAgent: ua } }) === true, `detects legacy mobile UA: ${ua}`);
    }
}

console.log("\n=== 4. Normalization & Prototype-Pollution Defense ===");
{
    ok(eq(dc.normalizeAdminDeviceIds(null), []), "normalizeAdminDeviceIds(null) => []");
    ok(eq(dc.normalizeAdminDeviceIds("pc-1"), []), "normalizeAdminDeviceIds(string) => []");
    ok(
        eq(
            dc.normalizeAdminDeviceIds([
                " pc-1 ",
                "",
                "   ",
                123,
                null,
                "__proto__",
                "constructor",
                "prototype",
                "bad\x00id",
                "pc-1",
                "pc-2",
            ]),
            ["pc-1", "pc-2"]
        ),
        "normalizeAdminDeviceIds trims, deduplicates, and strips invalid & prototype-pollution IDs"
    );

    const fifteen = Array.from({ length: 15 }, (_, i) => `admin-${i + 1}`);
    const cappedAdmins = dc.normalizeAdminDeviceIds(fifteen);
    ok(
        cappedAdmins.length === 10 && cappedAdmins[0] === "admin-1" && cappedAdmins[9] === "admin-10",
        "normalizeAdminDeviceIds caps at 10 entries"
    );

    // JSON.parse creates an actual own enumerable "__proto__" property!
    const hostileRaw = JSON.parse(
        `{
            "__proto__": {"label": "PWN1", "revokedAt": null, "polluted": true},
            "constructor": {"label": "PWN2"},
            "prototype": {"label": "PWN3"},
            "bad-null": null,
            "bad-str": "not-an-object",
            "bad-arr": [1, 2, 3],
            "bad-num": 42,
            "   ": {"label": "BlankKey"},
            "bad\\u0000key": {"label": "CtrlKey"},
            " legit-1 ": {
                "label": "  Home\\tPC\\u0007 ",
                "platform": "Windows PC",
                "isMobile": 0,
                "trustedAt": 1000.9,
                "lastSyncAt": 2000.2,
                "epoch": 2,
                "revokedAt": 0,
                "browserDeviceId": " br-1 "
            },
            "revoked-1": {
                "label": "Lost Phone",
                "platform": "Android",
                "isMobile": true,
                "trustedAt": 500,
                "lastSyncAt": 900,
                "epoch": 1,
                "revokedAt": 3000
            }
        }`
    );

    const normMap = dc.normalizeTrustedDevicesMap(hostileRaw);
    ok(Object.prototype.polluted === undefined, "Object.prototype was NOT polluted");
    ok(
        eq(Object.keys(normMap).sort(), ["legit-1", "revoked-1"]),
        "strips __proto__, constructor, prototype, malformed values, blank/control keys"
    );
    ok(
        normMap["legit-1"].label === "Home PC" &&
            normMap["legit-1"].isMobile === false &&
            normMap["legit-1"].trustedAt === 1000 &&
            normMap["legit-1"].lastSyncAt === 2000 &&
            normMap["legit-1"].epoch === 2 &&
            normMap["legit-1"].revokedAt === null &&
            normMap["legit-1"].browserDeviceId === "br-1",
        "sanitizes valid device fields cleanly"
    );
    ok(normMap["revoked-1"].revokedAt === 3000, "preserves positive revokedAt timestamp");
    ok(eq(dc.normalizeTrustedDevicesMap(null), {}), "normalizeTrustedDevicesMap(null) => {}");
    ok(eq(dc.normalizeTrustedDevicesMap([]), {}), "normalizeTrustedDevicesMap([]) => {}");
}

console.log("\n=== 5. canAccessAdminConsole (Unspoofable Access Policy) ===");
{
    const configuredSettings = deepFreeze({
        admin_device_ids: ["br-pc-admin"],
        trusted_devices: {
            "td-pc-admin": {
                browserDeviceId: "br-pc-admin",
                label: "Home PC",
                platform: "Windows PC",
                isMobile: false,
                trustedAt: 1000,
                lastSyncAt: 2000,
                epoch: 1,
                revokedAt: null,
            },
            "td-phone": {
                browserDeviceId: "br-phone",
                label: "Pixel 8",
                platform: "Android",
                isMobile: true,
                trustedAt: 1100,
                lastSyncAt: 2100,
                epoch: 1,
                revokedAt: null,
            },
        },
    });

    // Designated PC Admin allowed
    const pcRes = dc.canAccessAdminConsole({
        settingsJson: configuredSettings,
        browserDeviceId: "br-pc-admin",
        trustedDeviceId: "td-pc-admin",
        isMobileClient: false,
    });
    ok(
        pcRes.allowed === true &&
            pcRes.mode === "admin" &&
            pcRes.isDesignatedAdmin === true &&
            pcRes.canDesignateThisDevice === false &&
            pcRes.adminCount === 1,
        "designated PC Admin is allowed with mode='admin'"
    );

    // Phone blocked when Admin PC is designated
    const phoneRes = dc.canAccessAdminConsole({
        settingsJson: configuredSettings,
        browserDeviceId: "br-phone",
        trustedDeviceId: "td-phone",
        isMobileClient: true,
    });
    ok(
        phoneRes.allowed === false &&
            phoneRes.mode === "locked_to_admin" &&
            phoneRes.reason === "restricted_to_admin_devices" &&
            phoneRes.isDesignatedAdmin === false &&
            phoneRes.canDesignateThisDevice === false &&
            phoneRes.adminCount === 1,
        "phone is blocked with mode='locked_to_admin' when Admin PC is designated"
    );

    // CRITICAL: Mobile spoofing Chrome "Desktop site" (isMobileClient: false) STILL BLOCKED!
    const spoofedRes = dc.canAccessAdminConsole({
        settingsJson: configuredSettings,
        browserDeviceId: "br-phone",
        trustedDeviceId: "td-phone",
        isMobileClient: false,
    });
    ok(
        spoofedRes.allowed === false &&
            spoofedRes.mode === "locked_to_admin" &&
            spoofedRes.reason === "restricted_to_admin_devices" &&
            spoofedRes.adminCount === 1,
        "mobile spoofing 'Desktop site' (isMobileClient: false) is STILL BLOCKED when Admin PC is designated"
    );

    // Incognito / unknown desktop browser without admin ID STILL BLOCKED
    const incognitoRes = dc.canAccessAdminConsole({
        settingsJson: configuredSettings,
        browserDeviceId: null,
        isMobileClient: false,
    });
    ok(
        incognitoRes.allowed === false && incognitoRes.mode === "locked_to_admin",
        "unknown/incognito browser with isMobileClient=false is STILL BLOCKED"
    );

    // Prototype method name as browserDeviceId cannot bypass
    const protoBypass = dc.canAccessAdminConsole({
        settingsJson: configuredSettings,
        browserDeviceId: "toString",
        isMobileClient: false,
    });
    ok(protoBypass.allowed === false && protoBypass.mode === "locked_to_admin", "toString browserDeviceId cannot bypass");

    // Unconfigured mobile blocked; unconfigured desktop allowed
    const emptySettings = deepFreeze({});
    const uncfgMobile = dc.canAccessAdminConsole({
        settingsJson: emptySettings,
        browserDeviceId: "br-phone",
        isMobileClient: true,
    });
    ok(
        uncfgMobile.allowed === false &&
            uncfgMobile.mode === "mobile_blocked_unconfigured" &&
            uncfgMobile.reason === "configure_from_pc" &&
            uncfgMobile.adminCount === 0,
        "unconfigured mobile is blocked with mode='mobile_blocked_unconfigured'"
    );

    const uncfgDesktop = dc.canAccessAdminConsole({
        settingsJson: emptySettings,
        browserDeviceId: "br-pc",
        isMobileClient: false,
    });
    ok(
        uncfgDesktop.allowed === true &&
            uncfgDesktop.mode === "unconfigured_desktop" &&
            uncfgDesktop.isDesignatedAdmin === false &&
            uncfgDesktop.canDesignateThisDevice === true &&
            uncfgDesktop.adminCount === 0,
        "unconfigured desktop is allowed with mode='unconfigured_desktop' and canDesignateThisDevice=true"
    );

    // Escape Hatch unlocks access even on non-admin mobile device
    const hatchRes = dc.canAccessAdminConsole({
        settingsJson: configuredSettings,
        browserDeviceId: "br-phone",
        trustedDeviceId: "td-phone",
        isMobileClient: true,
        escapeHatchVerified: true,
    });
    ok(
        hatchRes.allowed === true &&
            hatchRes.mode === "escape_hatch" &&
            hatchRes.isDesignatedAdmin === false &&
            hatchRes.canDesignateThisDevice === true &&
            hatchRes.adminCount === 1,
        "escapeHatchVerified=true unlocks console with mode='escape_hatch' even on non-admin mobile"
    );

    // Truthy non-boolean escapeHatchVerified MUST NOT bypass!
    for (const fakeHatch of ["true", 1, {}, []]) {
        const res = dc.canAccessAdminConsole({
            settingsJson: configuredSettings,
            browserDeviceId: "br-phone",
            isMobileClient: false,
            escapeHatchVerified: fakeHatch,
        });
        ok(
            res.allowed === false && res.mode === "locked_to_admin",
            `non-boolean escapeHatchVerified (${JSON.stringify(fakeHatch)}) cannot bypass admin lock`
        );
    }

    // Revoked Admin browser CANNOT access console (direct key in trusted_devices)
    const revokedAdminDirect = deepFreeze({
        admin_device_ids: ["pc-stolen"],
        trusted_devices: {
            "pc-stolen": {
                label: "Stolen Laptop",
                platform: "Mac",
                isMobile: false,
                trustedAt: 1000,
                lastSyncAt: 2000,
                epoch: 1,
                revokedAt: 5000,
            },
        },
    });
    const revDirectRes = dc.canAccessAdminConsole({
        settingsJson: revokedAdminDirect,
        browserDeviceId: "pc-stolen",
        isMobileClient: false,
    });
    ok(
        revDirectRes.allowed === false &&
            revDirectRes.mode === "locked_to_admin" &&
            revDirectRes.reason === "restricted_to_admin_devices" &&
            revDirectRes.adminCount === 1,
        "revoked Admin browser (direct trusted_devices key) CANNOT access console and does NOT fall back to unconfigured_desktop"
    );

    // Revoked Admin browser via browserDeviceId linkage ALSO blocked
    const revokedAdminLinked = deepFreeze({
        admin_device_ids: ["br-stolen"],
        trusted_devices: {
            "td-stolen": {
                browserDeviceId: "br-stolen",
                label: "Stolen Laptop",
                platform: "Mac",
                isMobile: false,
                trustedAt: 1000,
                lastSyncAt: 2000,
                epoch: 1,
                revokedAt: 5000,
            },
        },
    });
    const revLinkedRes = dc.canAccessAdminConsole({
        settingsJson: revokedAdminLinked,
        browserDeviceId: "br-stolen",
        isMobileClient: false,
    });
    ok(
        revLinkedRes.allowed === false && revLinkedRes.mode === "locked_to_admin",
        "revoked Admin browser (linked via entry.browserDeviceId) CANNOT access console"
    );

    // Re-trusted Admin browser with active new trustedDeviceId supersedes older tombstone
    const retrustedAdmin = deepFreeze({
        admin_device_ids: ["br-pc1"],
        trusted_devices: {
            "td-old": {
                browserDeviceId: "br-pc1",
                label: "PC Old",
                platform: "Windows PC",
                isMobile: false,
                trustedAt: 1000,
                lastSyncAt: 2000,
                epoch: 1,
                revokedAt: 3000,
            },
            "td-new": {
                browserDeviceId: "br-pc1",
                label: "PC New",
                platform: "Windows PC",
                isMobile: false,
                trustedAt: 4000,
                lastSyncAt: 5000,
                epoch: 2,
                revokedAt: null,
            },
        },
    });
    const retrustedRes = dc.canAccessAdminConsole({
        settingsJson: retrustedAdmin,
        browserDeviceId: "br-pc1",
        trustedDeviceId: "td-new",
        isMobileClient: false,
    });
    ok(
        retrustedRes.allowed === true && retrustedRes.mode === "admin" && retrustedRes.isDesignatedAdmin === true,
        "re-trusted Admin browser with active new trustedDeviceId regains admin access"
    );
}

console.log("\n=== 6. isDeviceRevokedBySettings ===");
{
    // Global epoch bump
    const epochSettings = deepFreeze({ device_epoch: 3 });
    const oldDev = dc.isDeviceRevokedBySettings(epochSettings, { deviceId: "td-1", deviceEpoch: 2 });
    ok(oldDev.revoked === true && oldDev.reason === "epoch", "global device_epoch bump revokes lower-epoch device");

    // Legacy device without deviceId or deviceEpoch caught by global epoch bump
    const legacyDev = dc.isDeviceRevokedBySettings(epochSettings, { deviceEpoch: 0 });
    ok(legacyDev.revoked === true && legacyDev.reason === "epoch", "legacy device without deviceId caught by epoch bump");
    const nullMeta = dc.isDeviceRevokedBySettings(epochSettings, null);
    ok(nullMeta.revoked === true && nullMeta.reason === "epoch", "null localMeta caught by global epoch bump > 0");

    // Same epoch + active device NOT revoked
    const okEpoch = dc.isDeviceRevokedBySettings(epochSettings, { deviceId: "td-1", deviceEpoch: 3 });
    ok(okEpoch.revoked === false && okEpoch.reason === null, "current-epoch device is not revoked");

    // Per-device tombstone WITHOUT epoch bump
    const perDeviceSettings = deepFreeze({
        device_epoch: 1,
        trusted_devices: {
            "td-lost-phone": {
                browserDeviceId: "br-lost-phone",
                label: "Lost Phone",
                platform: "Android",
                isMobile: true,
                trustedAt: 1000,
                lastSyncAt: 1500,
                epoch: 1,
                revokedAt: 9999,
            },
            "td-pc": {
                browserDeviceId: "br-pc",
                label: "Home PC",
                platform: "Windows PC",
                isMobile: false,
                trustedAt: 1000,
                lastSyncAt: 2000,
                epoch: 1,
                revokedAt: null,
            },
        },
    });

    const lostPhoneCheck = dc.isDeviceRevokedBySettings(perDeviceSettings, {
        deviceId: "td-lost-phone",
        deviceEpoch: 1,
    });
    ok(
        lostPhoneCheck.revoked === true &&
            lostPhoneCheck.reason === "device_revoked" &&
            lostPhoneCheck.revokedAt === 9999,
        "per-device revokedAt tombstone revokes target without bumping device_epoch"
    );

    // Matching via browserDeviceId also triggers per-device revocation
    const byBrowserCheck = dc.isDeviceRevokedBySettings(perDeviceSettings, {
        browserDeviceId: "br-lost-phone",
        deviceEpoch: 1,
    });
    ok(
        byBrowserCheck.revoked === true &&
            byBrowserCheck.reason === "device_revoked" &&
            byBrowserCheck.revokedAt === 9999,
        "per-device revocation catches matching browserDeviceId"
    );

    // Direct key match on browserDeviceId
    const directBrowserSettings = deepFreeze({
        trusted_devices: {
            "br-revoked": { label: "Revoked", revokedAt: 7777 },
        },
    });
    const directBrowserCheck = dc.isDeviceRevokedBySettings(directBrowserSettings, {
        deviceId: "other-id",
        browserDeviceId: "br-revoked",
        deviceEpoch: 0,
    });
    ok(
        directBrowserCheck.revoked === true &&
            directBrowserCheck.reason === "device_revoked" &&
            directBrowserCheck.revokedAt === 7777,
        "direct trusted_devices[browserDeviceId] tombstone revokes device"
    );

    // Active sibling device unaffected
    const activePcCheck = dc.isDeviceRevokedBySettings(perDeviceSettings, {
        deviceId: "td-pc",
        browserDeviceId: "br-pc",
        deviceEpoch: 1,
    });
    ok(activePcCheck.revoked === false && activePcCheck.reason === null, "active sibling device is unaffected");

    // Prototype keys & missing settings never falsely revoke
    ok(
        dc.isDeviceRevokedBySettings(perDeviceSettings, { deviceId: "toString", browserDeviceId: "__proto__", deviceEpoch: 1 })
            .revoked === false,
        "prototype property names never falsely trigger revocation"
    );
    ok(dc.isDeviceRevokedBySettings(null, { deviceId: "td-1" }).revoked === false, "null settings returns not revoked");
}

console.log("\n=== 7. revokeSingleDevice (Targeted Kill-Switch & Self-Protection) ===");
{
    const base = deepFreeze({
        timeout_minutes: 15,
        device_epoch: 2,
        admin_device_ids: ["br-pc", "br-lost-tablet"],
        trusted_devices: {
            "td-pc": {
                browserDeviceId: "br-pc",
                label: "Home PC",
                platform: "Windows PC",
                isMobile: false,
                trustedAt: 1000,
                lastSyncAt: 4000,
                epoch: 2,
                revokedAt: null,
            },
            "td-laptop": {
                browserDeviceId: "br-laptop",
                label: "Work Laptop",
                platform: "Mac",
                isMobile: false,
                trustedAt: 1100,
                lastSyncAt: 3500,
                epoch: 2,
                revokedAt: null,
            },
            "td-lost-phone": {
                browserDeviceId: "br-lost-phone",
                label: "Pixel 8",
                platform: "Android",
                isMobile: true,
                trustedAt: 1200,
                lastSyncAt: 3000,
                epoch: 2,
                revokedAt: null,
            },
            "td-lost-tablet": {
                browserDeviceId: "br-lost-tablet",
                label: "iPad Pro",
                platform: "iPad",
                isMobile: true,
                trustedAt: 1300,
                lastSyncAt: 2500,
                epoch: 2,
                revokedAt: null,
            },
        },
    });

    // Self-revocation protection: actorDeviceId
    const self1 = dc.revokeSingleDevice(base, "td-pc", { actorDeviceId: "td-pc", actorBrowserDeviceId: "br-pc", now: 5000 });
    ok(self1.ok === false && self1.reason === "cannot_revoke_self", "refuses self-revocation by actorDeviceId");

    // Self-revocation protection: actorBrowserDeviceId direct match
    const self2 = dc.revokeSingleDevice(base, "br-pc", { actorDeviceId: "td-pc", actorBrowserDeviceId: "br-pc", now: 5000 });
    ok(self2.ok === false && self2.reason === "cannot_revoke_self", "refuses self-revocation by actorBrowserDeviceId");

    // Self-revocation protection: target entry's recorded browserDeviceId matches actorBrowserDeviceId
    const self3 = dc.revokeSingleDevice(base, "td-pc", { actorDeviceId: null, actorBrowserDeviceId: "br-pc", now: 5000 });
    ok(
        self3.ok === false && self3.reason === "cannot_revoke_self",
        "refuses self-revocation when target entry's browserDeviceId matches actorBrowserDeviceId"
    );

    // Unknown & prototype-pollution targets
    const unk = dc.revokeSingleDevice(base, "does-not-exist", { actorDeviceId: "td-pc", now: 5000 });
    ok(unk.ok === false && unk.reason === "unknown_device", "refuses unknown targetDeviceId");
    const protoUnk = dc.revokeSingleDevice(base, "__proto__", { actorDeviceId: "td-pc", now: 5000 });
    ok(protoUnk.ok === false && protoUnk.reason === "unknown_device", "refuses __proto__ as targetDeviceId");

    // Revoking ONLY lost phone leaves PC & laptop active AND device_epoch unchanged!
    const resPhone = dc.revokeSingleDevice(base, "td-lost-phone", {
        actorDeviceId: "td-pc",
        actorBrowserDeviceId: "br-pc",
        now: 5000,
    });
    ok(resPhone.ok === true, "revokeSingleDevice succeeds for lost phone");
    ok(resPhone.settingsJson.device_epoch === 2, "device_epoch is UNCHANGED by single-device revocation");
    ok(resPhone.settingsJson.trusted_devices["td-lost-phone"].revokedAt === 5000, "lost phone gets revokedAt=5000");
    ok(resPhone.settingsJson.trusted_devices["td-pc"].revokedAt === null, "Home PC remains active");
    ok(resPhone.settingsJson.trusted_devices["td-laptop"].revokedAt === null, "Work Laptop remains active");
    ok(base.trusted_devices["td-lost-phone"].revokedAt === null, "caller input settingsJson was NOT mutated");

    // Revoking an admin device strips its browserDeviceId from admin_device_ids too!
    const resTablet = dc.revokeSingleDevice(resPhone.settingsJson, "td-lost-tablet", {
        actorDeviceId: "td-pc",
        actorBrowserDeviceId: "br-pc",
        now: 6000,
    });
    ok(resTablet.ok === true, "revokeSingleDevice succeeds for admin tablet");
    ok(
        eq(resTablet.settingsJson.admin_device_ids, ["br-pc"]),
        "removes revoked device's browserDeviceId from admin_device_ids"
    );

    // Revoking the sole admin omits admin_device_ids completely (zero-byte parity)
    const soleAdmin = deepFreeze({
        admin_device_ids: ["td-other"],
        trusted_devices: {
            "td-other": { label: "Other PC", platform: "Mac", isMobile: false, trustedAt: 1, lastSyncAt: 1, epoch: 0, revokedAt: null },
        },
    });
    const resSole = dc.revokeSingleDevice(soleAdmin, "td-other", { actorDeviceId: "td-me", now: 7000 });
    ok(
        resSole.ok === true &&
            !("admin_device_ids" in resSole.settingsJson) &&
            !("device_epoch" in resSole.settingsJson),
        "omits admin_device_ids when last admin is revoked and does not add device_epoch when absent"
    );
}

console.log("\n=== 8. revokeAllOtherDevices (Global Epoch Kill-Switch) ===");
{
    const base = deepFreeze({
        timeout_minutes: 30,
        device_epoch: 4,
        admin_device_ids: ["br-pc", "br-laptop"],
        trusted_devices: {
            "td-pc": {
                browserDeviceId: "br-pc",
                label: "Home PC",
                platform: "Windows PC",
                isMobile: false,
                trustedAt: 1000,
                lastSyncAt: 4000,
                epoch: 4,
                revokedAt: null,
            },
            "td-laptop": {
                browserDeviceId: "br-laptop",
                label: "Work Laptop",
                platform: "Mac",
                isMobile: false,
                trustedAt: 1100,
                lastSyncAt: 3500,
                epoch: 4,
                revokedAt: null,
            },
            "td-phone": {
                browserDeviceId: "br-phone",
                label: "Phone",
                platform: "Android",
                isMobile: true,
                trustedAt: 1200,
                lastSyncAt: 3000,
                epoch: 4,
                revokedAt: null,
            },
            "td-ancient": {
                label: "Old Revoked Phone",
                platform: "iPhone",
                isMobile: true,
                trustedAt: 100,
                lastSyncAt: 200,
                epoch: 1,
                revokedAt: 500,
            },
        },
    });

    // keepCurrentTrusted: true
    const keepRes = dc.revokeAllOtherDevices(base, {
        actorTrustedDeviceId: "td-pc",
        actorBrowserDeviceId: "br-pc",
        keepCurrentTrusted: true,
        now: 9000,
    });
    ok(keepRes.ok === true && keepRes.nextEpoch === 5, "bumps device_epoch from 4 to 5");
    ok(keepRes.settingsJson.device_epoch === 5, "writes device_epoch=5 on returned settingsJson");
    ok(
        keepRes.settingsJson.trusted_devices["td-pc"].epoch === 5 &&
            keepRes.settingsJson.trusted_devices["td-pc"].revokedAt === null &&
            keepRes.settingsJson.trusted_devices["td-pc"].lastSyncAt === 9000,
        "keeps actor device active at nextEpoch with revokedAt=null and lastSyncAt=now"
    );
    ok(
        keepRes.settingsJson.trusted_devices["td-laptop"].revokedAt === 9000 &&
            keepRes.settingsJson.trusted_devices["td-phone"].revokedAt === 9000,
        "marks all other active devices with revokedAt=now"
    );
    ok(
        keepRes.settingsJson.trusted_devices["td-ancient"].revokedAt === 500,
        "preserves original revokedAt timestamp on already-revoked tombstone"
    );
    ok(
        eq(keepRes.settingsJson.admin_device_ids, ["br-pc"]),
        "prunes other admins while preserving actorBrowserDeviceId"
    );
    ok(base.device_epoch === 4 && base.admin_device_ids.length === 2, "does not mutate input settingsJson");

    // keepCurrentTrusted: false
    const dropRes = dc.revokeAllOtherDevices(base, {
        actorTrustedDeviceId: "td-pc",
        actorBrowserDeviceId: "br-pc",
        keepCurrentTrusted: false,
        now: 9500,
    });
    ok(
        dropRes.ok === true &&
            dropRes.nextEpoch === 5 &&
            !("td-pc" in dropRes.settingsJson.trusted_devices) &&
            dropRes.settingsJson.trusted_devices["td-laptop"].revokedAt === 9500 &&
            eq(dropRes.settingsJson.admin_device_ids, ["br-pc"]),
        "when keepCurrentTrusted=false, removes actor from trusted_devices cleanly while keeping actor online Admin"
    );
    const adminStillWorks = dc.canAccessAdminConsole({
        settingsJson: dropRes.settingsJson,
        browserDeviceId: "br-pc",
        isMobileClient: false,
    });
    ok(
        adminStillWorks.allowed === true && adminStillWorks.mode === "admin",
        "Admin PC still has Admin Console access after revokeAllOtherDevices with keepCurrentTrusted=false"
    );
    const droppedCacheRevoked = dc.isDeviceRevokedBySettings(dropRes.settingsJson, {
        deviceId: "td-pc",
        deviceEpoch: 4,
    });
    ok(
        droppedCacheRevoked.revoked === true && droppedCacheRevoked.reason === "epoch",
        "stale local cache for dropped actor is still killed by nextEpoch"
    );

    // Fresh settings with no trusted devices or admins -> omits empty keys
    const freshNuke = dc.revokeAllOtherDevices(deepFreeze({ timeout_minutes: 10 }), { now: 1000 });
    ok(
        freshNuke.nextEpoch === 1 &&
            freshNuke.settingsJson.device_epoch === 1 &&
            !("trusted_devices" in freshNuke.settingsJson) &&
            !("admin_device_ids" in freshNuke.settingsJson),
        "revokeAllOtherDevices on fresh settings omits empty trusted_devices and admin_device_ids"
    );
}

console.log("\n=== 9. registerOrTouchTrustedDevice, Anti-Resurrection, 90-Day Pruning & 30-Device Cap ===");
{
    const fresh = deepFreeze({ timeout_minutes: 15 });

    // Refuses empty / forbidden deviceIds
    const emptyReg = dc.registerOrTouchTrustedDevice(fresh, { deviceId: "   ", label: "Ghost" });
    ok(
        emptyReg !== fresh && !("trusted_devices" in emptyReg) && !("admin_device_ids" in emptyReg),
        "empty deviceId returns fresh unchanged copy with empty keys omitted"
    );
    const protoReg = dc.registerOrTouchTrustedDevice(fresh, { deviceId: "__proto__", label: "Evil" });
    ok(
        !("trusted_devices" in protoReg) && Object.prototype.label === undefined,
        "__proto__ deviceId is rejected without polluting Object.prototype"
    );

    // Register & touch preserving user-renamed label
    const s1 = dc.registerOrTouchTrustedDevice(fresh, {
        deviceId: "td-1",
        browserDeviceId: "br-1",
        label: "Windows PC · Chrome",
        platform: "Windows PC",
        isMobile: false,
        epoch: 1,
        now: 1000,
    });
    const renamed = dc.renameTrustedDevice(s1, "td-1", "My Custom Desk PC");
    ok(renamed.ok === true && renamed.settingsJson.trusted_devices["td-1"].label === "My Custom Desk PC", "renames device");

    const s2 = dc.registerOrTouchTrustedDevice(renamed.settingsJson, {
        deviceId: "td-1",
        label: "Windows PC · Chrome",
        platform: "Windows PC",
        isMobile: false,
        now: 5000,
    });
    ok(
        s2.trusted_devices["td-1"].label === "My Custom Desk PC" &&
            s2.trusted_devices["td-1"].trustedAt === 1000 &&
            s2.trusted_devices["td-1"].lastSyncAt === 5000 &&
            s2.trusted_devices["td-1"].epoch === 1,
        "touching existing device preserves user-renamed label, trustedAt, and omitted epoch"
    );

    // forceLabel: true overrides label
    const s3 = dc.registerOrTouchTrustedDevice(s2, {
        deviceId: "td-1",
        label: "Forced New Label",
        forceLabel: true,
        now: 6000,
    });
    ok(s3.trusted_devices["td-1"].label === "Forced New Label", "forceLabel=true updates existing label");

    // ANTI-TAMPER: Revoked deviceId CANNOT un-revoke itself by calling registerOrTouchTrustedDevice!
    const revokedSettings = deepFreeze({
        trusted_devices: {
            "td-stolen": {
                label: "Stolen Phone",
                platform: "Android",
                isMobile: true,
                trustedAt: 1000,
                lastSyncAt: 2000,
                epoch: 1,
                revokedAt: 3000,
            },
        },
    });
    const hijackAttempt = dc.registerOrTouchTrustedDevice(revokedSettings, {
        deviceId: "td-stolen",
        label: "Hijacked",
        epoch: 99,
        now: 4000,
    });
    ok(
        hijackAttempt.trusted_devices["td-stolen"].revokedAt === 3000 &&
            hijackAttempt.trusted_devices["td-stolen"].label === "Stolen Phone" &&
            hijackAttempt.trusted_devices["td-stolen"].epoch === 1,
        "ANTI-TAMPER: revoked deviceId CANNOT clear its own revokedAt or overwrite fields"
    );

    // Even 100 days later (> 90-day TTL), a revoked deviceId touching ITSELF cannot resurrect itself!
    const hijackAfter100d = dc.registerOrTouchTrustedDevice(revokedSettings, {
        deviceId: "td-stolen",
        label: "Zombie",
        now: 3000 + 100 * 24 * 60 * 60 * 1000,
    });
    ok(
        hijackAfter100d.trusted_devices["td-stolen"]?.revokedAt === 3000,
        "ANTI-TAMPER: revoked deviceId cannot exploit 90-day tombstone TTL to resurrect itself"
    );

    // 90-day tombstone pruning triggered when another device syncs
    const T0 = 1_700_000_000_000;
    const ttlSettings = deepFreeze({
        trusted_devices: {
            "rev-exact-90d": {
                label: "Boundary 90d",
                platform: "Android",
                isMobile: true,
                trustedAt: 1,
                lastSyncAt: 2,
                epoch: 0,
                revokedAt: T0 - dc.REVOKED_TOMBSTONE_TTL_MS,
            },
            "rev-expired": {
                label: "Expired 90d+1ms",
                platform: "Android",
                isMobile: true,
                trustedAt: 1,
                lastSyncAt: 2,
                epoch: 0,
                revokedAt: T0 - dc.REVOKED_TOMBSTONE_TTL_MS - 1,
            },
        },
    });
    const afterPrune = dc.registerOrTouchTrustedDevice(ttlSettings, {
        deviceId: "td-active",
        label: "Active PC",
        now: T0,
    });
    ok(
        "rev-exact-90d" in afterPrune.trusted_devices && !("rev-expired" in afterPrune.trusted_devices),
        "prunes revoked tombstones strictly older than 90 days while keeping exact 90-day boundary"
    );

    // 30-device registry cap: evicts oldest revoked first, then oldest inactive non-admin, NEVER active admins!
    const capMap = {};
    // 2 active admins with VERY old lastSyncAt (1 and 2)
    capMap["admin-old-1"] = { label: "Admin 1", platform: "Windows PC", isMobile: false, trustedAt: 1, lastSyncAt: 1, epoch: 1, revokedAt: null };
    capMap["admin-old-2"] = { browserDeviceId: "br-admin-2", label: "Admin 2", platform: "Mac", isMobile: false, trustedAt: 2, lastSyncAt: 2, epoch: 1, revokedAt: null };
    // 2 revoked tombstones (within 90d)
    capMap["rev-oldest"] = { label: "Rev 1", platform: "Android", isMobile: true, trustedAt: 10, lastSyncAt: 5000, epoch: 1, revokedAt: T0 - 5000 };
    capMap["rev-newer"] = { label: "Rev 2", platform: "Android", isMobile: true, trustedAt: 10, lastSyncAt: 6000, epoch: 1, revokedAt: T0 - 1000 };
    // 26 active non-admin devices (lastSyncAt 100..125)
    for (let i = 0; i < 26; i++) {
        capMap[`dev-${String(i).padStart(2, "0")}`] = {
            label: `Dev ${i}`,
            platform: "Android",
            isMobile: true,
            trustedAt: 50 + i,
            lastSyncAt: 100 + i,
            epoch: 1,
            revokedAt: null,
        };
    }
    const full30 = deepFreeze({
        admin_device_ids: ["admin-old-1", "br-admin-2"],
        trusted_devices: capMap,
    });

    // Adding device #31 evicts rev-oldest first
    const cap1 = dc.registerOrTouchTrustedDevice(full30, { deviceId: "new-1", label: "New 1", now: T0 });
    ok(
        Object.keys(cap1.trusted_devices).length === 30 &&
            !("rev-oldest" in cap1.trusted_devices) &&
            "rev-newer" in cap1.trusted_devices &&
            "new-1" in cap1.trusted_devices,
        "30-device cap evicts oldest revoked tombstone first"
    );

    // Adding device #32 evicts rev-newer next
    const cap2 = dc.registerOrTouchTrustedDevice(cap1, { deviceId: "new-2", label: "New 2", now: T0 + 1 });
    ok(
        Object.keys(cap2.trusted_devices).length === 30 &&
            !("rev-newer" in cap2.trusted_devices) &&
            "dev-00" in cap2.trusted_devices,
        "30-device cap evicts remaining revoked tombstone before any active device"
    );

    // Adding device #33 (now 0 revoked left!) evicts oldest active NON-ADMIN (dev-00), NEVER admin-old-1/2!
    const cap3 = dc.registerOrTouchTrustedDevice(cap2, { deviceId: "new-3", label: "New 3", now: T0 + 2 });
    ok(
        Object.keys(cap3.trusted_devices).length === 30 &&
            !("dev-00" in cap3.trusted_devices) &&
            "admin-old-1" in cap3.trusted_devices &&
            "admin-old-2" in cap3.trusted_devices &&
            "new-3" in cap3.trusted_devices,
        "30-device cap evicts oldest inactive non-admin and NEVER evicts active admin devices"
    );
}

console.log("\n=== 10. renameTrustedDevice, designateAdminDevice, removeAdminDevice & removeOwnDeviceRecord ===");
{
    const base = deepFreeze({
        timeout_minutes: 15,
        trusted_devices: {
            "td-1": { label: "PC", platform: "Windows PC", isMobile: false, trustedAt: 100, lastSyncAt: 200, epoch: 0, revokedAt: null },
            "td-rev": { label: "Revoked", platform: "Android", isMobile: true, trustedAt: 100, lastSyncAt: 200, epoch: 0, revokedAt: 300 },
        },
    });

    ok(dc.renameTrustedDevice(base, "td-1", "   \x00\t ").ok === false, "rename rejects blank/control-only label");
    ok(dc.renameTrustedDevice(base, "td-1", "").reason === "empty_label", "rename empty label reason is empty_label");
    ok(dc.renameTrustedDevice(base, "ghost", "Valid").reason === "unknown_device", "rename unknown device reason is unknown_device");
    ok(dc.renameTrustedDevice(base, "__proto__", "Valid").reason === "unknown_device", "rename rejects __proto__");

    const rn = dc.renameTrustedDevice(base, "td-1", "  My\x07  Renamed   Laptop  ");
    ok(
        rn.ok === true && rn.settingsJson.trusted_devices["td-1"].label === "My Renamed Laptop" && base.trusted_devices["td-1"].label === "PC",
        "renameTrustedDevice sanitizes label immutably"
    );

    // designateAdminDevice & removeAdminDevice
    const a0 = deepFreeze({ timeout_minutes: 15 });
    const aBlank = dc.designateAdminDevice(a0, "   ");
    ok(!("admin_device_ids" in aBlank), "designateAdminDevice refuses blank ID and omits admin_device_ids");
    const aProto = dc.designateAdminDevice(a0, "__proto__");
    ok(!("admin_device_ids" in aProto), "designateAdminDevice refuses __proto__");

    const a1 = dc.designateAdminDevice(a0, "br-1");
    const a2 = dc.designateAdminDevice(a1, "br-2");
    const a2Dup = dc.designateAdminDevice(a2, "br-1");
    ok(eq(a2Dup.admin_device_ids, ["br-1", "br-2"]), "designateAdminDevice appends and deduplicates");

    const aExcl = dc.designateAdminDevice(a2, "br-3", { exclusive: true });
    ok(eq(aExcl.admin_device_ids, ["br-3"]), "designateAdminDevice({ exclusive: true }) replaces list");

    const aRem1 = dc.removeAdminDevice(a2, "br-1");
    ok(eq(aRem1.admin_device_ids, ["br-2"]), "removeAdminDevice removes matching ID");
    const aRemEmpty = dc.removeAdminDevice(aRem1, "br-2");
    ok(
        !("admin_device_ids" in aRemEmpty) && eq(aRemEmpty, { timeout_minutes: 15 }),
        "removeAdminDevice omits admin_device_ids when empty (zero-byte fresh settings parity)"
    );

    // removeOwnDeviceRecord
    const ownDel = dc.removeOwnDeviceRecord(base, "td-1");
    ok(
        !("td-1" in ownDel.trusted_devices) && "td-rev" in ownDel.trusted_devices,
        "removeOwnDeviceRecord deletes active self record"
    );
    // ANTI-TAMPER: removeOwnDeviceRecord MUST NOT delete a revoked tombstone!
    const revDelAttempt = dc.removeOwnDeviceRecord(ownDel, "td-rev");
    ok(
        "td-rev" in revDelAttempt.trusted_devices && revDelAttempt.trusted_devices["td-rev"].revokedAt === 300,
        "ANTI-TAMPER: removeOwnDeviceRecord refuses to delete a revoked tombstone"
    );

    // Removing the sole active device omits trusted_devices completely (zero-byte parity!)
    const singleDev = dc.registerOrTouchTrustedDevice(a0, { deviceId: "td-only", label: "PC", now: 1000 });
    const backToFresh = dc.removeOwnDeviceRecord(singleDev, "td-only");
    ok(
        !("trusted_devices" in backToFresh) &&
            !("admin_device_ids" in backToFresh) &&
            JSON.stringify(backToFresh) === JSON.stringify(a0),
        "register -> removeOwnDeviceRecord yields byte-for-byte parity with fresh settings.json"
    );
}

console.log("\n=== 11. listConsoleDevices Sorting & Computed Flags ===");
{
    const listSettings = deepFreeze({
        admin_device_ids: ["br-pc", "td-rev-old"],
        trusted_devices: {
            "td-active-older": {
                label: "Older Active",
                platform: "Mac",
                isMobile: false,
                trustedAt: 100,
                lastSyncAt: 1000,
                epoch: 1,
                revokedAt: null,
            },
            "td-rev-older": {
                label: "Revoked Older",
                platform: "Android",
                isMobile: true,
                trustedAt: 50,
                lastSyncAt: 4000,
                epoch: 1,
                revokedAt: 5000,
            },
            "td-current": {
                browserDeviceId: "br-pc",
                label: "Current PC",
                platform: "Windows PC",
                isMobile: false,
                trustedAt: 200,
                lastSyncAt: 500, // deliberately older lastSyncAt to prove isCurrent always wins!
                epoch: 1,
                revokedAt: null,
            },
            "td-active-newest": {
                label: "Newest Active",
                platform: "iPhone",
                isMobile: true,
                trustedAt: 300,
                lastSyncAt: 3000,
                epoch: 1,
                revokedAt: null,
            },
            "td-rev-old": {
                label: "Revoked Newer",
                platform: "iPad",
                isMobile: true,
                trustedAt: 60,
                lastSyncAt: 500,
                epoch: 1,
                revokedAt: 8000,
            },
        },
    });

    const sorted = dc.listConsoleDevices(listSettings, {
        localTrustedDeviceId: "td-current",
        localBrowserDeviceId: "br-pc",
    });

    ok(
        eq(
            sorted.map((d) => d.deviceId),
            ["td-current", "td-active-newest", "td-active-older", "td-rev-old", "td-rev-older"]
        ),
        "sorts current first, then active by lastSyncAt desc, then revoked by revokedAt desc"
    );
    ok(
        sorted[0].isCurrent === true && sorted[0].isAdmin === true && sorted[0].isRevoked === false,
        "current Admin device has isCurrent=true, isAdmin=true, isRevoked=false"
    );
    ok(
        sorted[1].isCurrent === false && sorted[1].isAdmin === false && sorted[1].isRevoked === false,
        "other active non-admin device has correct flags"
    );
    ok(
        sorted[3].isRevoked === true && sorted[3].isAdmin === false,
        "revoked device reports isRevoked=true and isAdmin=false even if stale ID was in admin_device_ids"
    );
    ok(eq(dc.listConsoleDevices(null), []), "listConsoleDevices(null) returns []");
}

console.log("\n=== 12. Full End-to-End Multi-Device Security Lifecycle ===");
{
    let s = { timeout_minutes: 15 };
    // 1. PC registers & designates itself Admin
    s = dc.registerOrTouchTrustedDevice(s, {
        deviceId: "td-home-pc",
        browserDeviceId: "br-home-pc",
        label: "Windows PC · Chrome",
        platform: "Windows PC",
        isMobile: false,
        epoch: 0,
        now: 1000,
    });
    s = dc.designateAdminDevice(s, "br-home-pc");

    // 2. Work laptop & phone register
    s = dc.registerOrTouchTrustedDevice(s, {
        deviceId: "td-work-mac",
        browserDeviceId: "br-work-mac",
        label: "Mac · Chrome",
        platform: "Mac",
        isMobile: false,
        epoch: 0,
        now: 2000,
    });
    s = dc.registerOrTouchTrustedDevice(s, {
        deviceId: "td-pixel",
        browserDeviceId: "br-pixel",
        label: "Android · Chrome",
        platform: "Android",
        isMobile: true,
        epoch: 0,
        now: 3000,
    });

    // 3. Phone tries Chrome "Desktop site" spoofing -> blocked!
    const phoneSpoof = dc.canAccessAdminConsole({
        settingsJson: s,
        browserDeviceId: "br-pixel",
        trustedDeviceId: "td-pixel",
        isMobileClient: false,
    });
    ok(phoneSpoof.allowed === false && phoneSpoof.mode === "locked_to_admin", "E2E: phone Desktop-site spoof blocked");

    // 4. Phone is lost -> PC revokes ONLY phone without bumping device_epoch
    const singleRev = dc.revokeSingleDevice(s, "td-pixel", {
        actorDeviceId: "td-home-pc",
        actorBrowserDeviceId: "br-home-pc",
        now: 4000,
    });
    s = singleRev.settingsJson;
    ok(
        singleRev.ok &&
            !("device_epoch" in s) &&
            dc.isDeviceRevokedBySettings(s, { deviceId: "td-pixel", deviceEpoch: 0 }).revoked === true &&
            dc.isDeviceRevokedBySettings(s, { deviceId: "td-work-mac", deviceEpoch: 0 }).revoked === false &&
            dc.isDeviceRevokedBySettings(s, { deviceId: "td-home-pc", deviceEpoch: 0 }).revoked === false,
        "E2E: lost phone killed immediately while Home PC & Work Mac stay online untouched"
    );

    // 5. Lost phone tries to resurrect or erase its tombstone -> defeated!
    s = dc.registerOrTouchTrustedDevice(s, { deviceId: "td-pixel", label: "Resurrected", now: 4500 });
    s = dc.removeOwnDeviceRecord(s, "td-pixel");
    ok(
        dc.isDeviceRevokedBySettings(s, { deviceId: "td-pixel", deviceEpoch: 0 }).revoked === true,
        "E2E: lost phone cannot resurrect or delete its own tombstone"
    );

    // 6. Panic global revoke keeping Home PC trusted
    const nuke = dc.revokeAllOtherDevices(s, {
        actorTrustedDeviceId: "td-home-pc",
        actorBrowserDeviceId: "br-home-pc",
        keepCurrentTrusted: true,
        now: 5000,
    });
    s = nuke.settingsJson;
    ok(
        nuke.nextEpoch === 1 &&
            dc.isDeviceRevokedBySettings(s, { deviceId: "td-work-mac", deviceEpoch: 0 }).reason === "epoch" &&
            dc.isDeviceRevokedBySettings(s, { deviceEpoch: 0 }).reason === "epoch" &&
            dc.isDeviceRevokedBySettings(s, { deviceId: "td-home-pc", deviceEpoch: 1 }).revoked === false,
        "E2E: global revoke kills Work Mac & legacy devices while Home PC stays active at epoch 1"
    );
}

console.log(`\nSummary: ${passed} passed, ${failures} failed`);
if (failures > 0) process.exit(1);
