// Pure zero-dependency ESM module for synced Passkeys (Config/passkeys.json).
// Canonical cross-platform schema shared between Web Settings Manager, Export CLI,
// and Android 14+ CredentialProviderService.
//
// ZERO-SECRET INVARIANT:
//   - privateKeyPkcs8 and publicKeySpki are NEVER returned by toSafePasskeySummary()
//     and NEVER searched by filterPasskeys().

export const PASSKEYS_FILE_NAME = "passkeys.json";
export const PASSKEYS_SCHEMA_VERSION = 1;

function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isValidPasskeyEntry(entry) {
    return (
        isPlainObject(entry) &&
        typeof entry.credentialId === "string" &&
        entry.credentialId.trim().length > 0 &&
        typeof entry.rpId === "string" &&
        entry.rpId.trim().length > 0
    );
}

function clonePasskeyEntry(entry) {
    const copy = { ...entry };
    if (Array.isArray(entry.transports)) {
        copy.transports = entry.transports.filter((t) => typeof t === "string");
    }
    return copy;
}

export function createEmptyPasskeysStore() {
    return {
        version: PASSKEYS_SCHEMA_VERSION,
        passkeys: [],
    };
}

export function parsePasskeysJson(text) {
    if (typeof text !== "string" || text.trim().length === 0) {
        throw new Error("Invalid passkeys.json: input must be a non-empty JSON string.");
    }
    const clean = text.startsWith("\uFEFF") ? text.slice(1) : text;
    let parsed;
    try {
        parsed = JSON.parse(clean);
    } catch {
        throw new Error("Invalid passkeys.json: malformed JSON.");
    }
    if (!isPlainObject(parsed)) {
        throw new Error("Invalid passkeys.json: expected a JSON object at top level.");
    }
    if (parsed.version !== PASSKEYS_SCHEMA_VERSION) {
        throw new Error(
            `Unsupported passkeys.json schema version: ${JSON.stringify(parsed.version)} (expected ${PASSKEYS_SCHEMA_VERSION}).`
        );
    }
    if (!Array.isArray(parsed.passkeys)) {
        throw new Error("Invalid passkeys.json: 'passkeys' must be an array.");
    }

    const { version: _v, passkeys: rawList, ...extraTopLevel } = parsed;
    const passkeys = [];
    for (const item of rawList) {
        if (!isValidPasskeyEntry(item)) continue;
        passkeys.push(clonePasskeyEntry(item));
    }

    return {
        version: PASSKEYS_SCHEMA_VERSION,
        passkeys,
        ...extraTopLevel,
    };
}

export function serializePasskeysJson(store) {
    if (!isPlainObject(store)) {
        throw new Error("Invalid passkeys store: expected an object.");
    }
    if (store.version !== undefined && store.version !== PASSKEYS_SCHEMA_VERSION) {
        throw new Error(
            `Unsupported passkeys store version: ${JSON.stringify(store.version)} (expected ${PASSKEYS_SCHEMA_VERSION}).`
        );
    }
    const { version: _v, passkeys: rawList, ...extraTopLevel } = store;
    const passkeys = Array.isArray(rawList)
        ? rawList.filter(isValidPasskeyEntry).map(clonePasskeyEntry)
        : [];
    return JSON.stringify({
        version: PASSKEYS_SCHEMA_VERSION,
        passkeys,
        ...extraTopLevel,
    });
}

// Strict allowlist of non-secret UI display fields.
// Explicitly strips privateKeyPkcs8, publicKeySpki, userId, and any unknown fields.
export function toSafePasskeySummary(entry) {
    if (!isPlainObject(entry)) return null;
    return {
        credentialId: typeof entry.credentialId === "string" ? entry.credentialId : "",
        rpId: typeof entry.rpId === "string" ? entry.rpId : "",
        rpName: typeof entry.rpName === "string" ? entry.rpName : "",
        userName: typeof entry.userName === "string" ? entry.userName : "",
        userDisplayName: typeof entry.userDisplayName === "string" ? entry.userDisplayName : "",
        algorithm:
            typeof entry.algorithm === "number" && Number.isFinite(entry.algorithm)
                ? entry.algorithm
                : -7,
        signCount:
            typeof entry.signCount === "number" &&
            Number.isFinite(entry.signCount) &&
            entry.signCount >= 0
                ? Math.floor(entry.signCount)
                : 0,
        createdAt: typeof entry.createdAt === "string" ? entry.createdAt : "",
        lastUsedAt: typeof entry.lastUsedAt === "string" ? entry.lastUsedAt : "",
        transports: Array.isArray(entry.transports)
            ? entry.transports.filter((t) => typeof t === "string")
            : [],
    };
}

// Case-insensitive substring search strictly over rpId, rpName, userName, userDisplayName.
// Never inspects privateKeyPkcs8, publicKeySpki, credentialId, or other fields.
export function filterPasskeys(passkeys, query) {
    if (!Array.isArray(passkeys)) return [];
    const q = typeof query === "string" ? query.trim().toLowerCase() : "";
    if (!q) return passkeys.slice();
    return passkeys.filter((item) => {
        if (!isPlainObject(item)) return false;
        const fields = [item.rpId, item.rpName, item.userName, item.userDisplayName];
        return fields.some((val) => typeof val === "string" && val.toLowerCase().includes(q));
    });
}

// Pure non-mutating removal by credentialId.
export function deletePasskeyById(store, credentialId) {
    if (!isPlainObject(store)) {
        return { store: createEmptyPasskeysStore(), removed: false };
    }
    const { version: _v, passkeys: rawList, ...extraTopLevel } = store;
    const list = Array.isArray(rawList) ? rawList : [];
    if (typeof credentialId !== "string" || credentialId.length === 0) {
        return {
            store: {
                version: PASSKEYS_SCHEMA_VERSION,
                passkeys: list.map((item) => (isPlainObject(item) ? clonePasskeyEntry(item) : item)),
                ...extraTopLevel,
            },
            removed: false,
        };
    }
    const nextList = [];
    let removed = false;
    for (const item of list) {
        if (isPlainObject(item) && item.credentialId === credentialId) {
            removed = true;
            continue;
        }
        nextList.push(isPlainObject(item) ? clonePasskeyEntry(item) : item);
    }
    return {
        store: {
            version: PASSKEYS_SCHEMA_VERSION,
            passkeys: nextList,
            ...extraTopLevel,
        },
        removed,
    };
}

// Pure non-mutating merge by credentialId: keeps existing entries intact on collision,
// appends new valid entries from incomingStore, and returns { store, added, skipped }.
export function mergePasskeyStores(existingStore, incomingStore) {
    const existingObj = isPlainObject(existingStore) ? existingStore : createEmptyPasskeysStore();
    const incomingObj = isPlainObject(incomingStore) ? incomingStore : createEmptyPasskeysStore();

    const { version: _ev, passkeys: existingRaw, ...existingExtra } = existingObj;
    const { version: _iv, passkeys: incomingRaw, ...incomingExtra } = incomingObj;

    const merged = [];
    const seen = new Set();

    if (Array.isArray(existingRaw)) {
        for (const item of existingRaw) {
            if (!isValidPasskeyEntry(item)) continue;
            if (seen.has(item.credentialId)) continue;
            seen.add(item.credentialId);
            merged.push(clonePasskeyEntry(item));
        }
    }

    let added = 0;
    let skipped = 0;

    if (Array.isArray(incomingRaw)) {
        for (const item of incomingRaw) {
            if (!isValidPasskeyEntry(item)) continue;
            if (seen.has(item.credentialId)) {
                skipped++;
                continue;
            }
            seen.add(item.credentialId);
            merged.push(clonePasskeyEntry(item));
            added++;
        }
    }

    return {
        store: {
            version: PASSKEYS_SCHEMA_VERSION,
            passkeys: merged,
            ...incomingExtra,
            ...existingExtra,
        },
        added,
        skipped,
    };
}
