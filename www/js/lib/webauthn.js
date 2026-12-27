// WebAuthn Passkey PRF (Pseudo-Random Function) key derivation & verification
// for eNotesMgr offline vault unlock ("unlock" mode) and passkey 2FA ("2fa" mode).
//
// Security invariants:
// - Raw PRF output from the authenticator is never used directly as an AES key;
//   it is fed through HKDF-SHA256 with a random 32-byte salt and domain-separated
//   info ("enotesmgr-webauthn-prf-v1") to derive an UNEXTRACTABLE AES-GCM-256 key.
// - In "unlock" mode, the AES-GCM-256 key wraps file_password with a fresh 96-bit IV.
// - In "2fa" mode, file_password is NEVER stored or passed to the wrapper; only a
//   signed/encrypted verification sentinel is wrapped so assertions prove live
//   authenticator user verification + PRF secret possession.
// - Supports both 1-step PRF evaluation during navigator.credentials.create() and
//   2-step CTAP2 / Samsung Pass fallback via immediate navigator.credentials.get().

export const WEBAUTHN_HKDF_INFO = "enotesmgr-webauthn-prf-v1";

const WEBAUTHN_2FA_SENTINEL_PREFIX = "enotesmgr-webauthn-2fa-ok:";
const MIN_PRF_BYTES = 16;
const PRF_SALT_BYTES = 32;
const HKDF_SALT_BYTES = 32;
const CHALLENGE_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const DEFAULT_TIMEOUT_MS = 60000;

const PRF_UNSUPPORTED_MESSAGE =
    "Your passkey provider did not return a PRF encryption key. Try Google Password Manager, Apple Passwords, Windows Hello, or a FIDO2 key, or keep using your Master Password.";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

function createWebAuthnError(code, message, cause) {
    const err = new Error(message);
    err.code = code;
    if (cause !== undefined) {
        err.cause = cause;
    }
    return err;
}

function toUint8Array(value, label = "buffer") {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) {
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    throw createWebAuthnError("INVALID_INPUT", `Expected ArrayBuffer or TypedArray for ${label}`);
}

function randomBytes(length) {
    const c = globalThis.crypto;
    if (!c || typeof c.getRandomValues !== "function") {
        throw createWebAuthnError("CRYPTO_UNAVAILABLE", "WebCrypto getRandomValues is not available");
    }
    const out = new Uint8Array(length);
    c.getRandomValues(out);
    return out;
}

function bytesToBase64(bytes) {
    const arr = toUint8Array(bytes, "bytes");
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < arr.length; i += chunkSize) {
        const slice = arr.subarray(i, Math.min(i + chunkSize, arr.length));
        binary += String.fromCharCode(...slice);
    }
    return btoa(binary);
}

function base64ToBytes(b64) {
    if (typeof b64 !== "string" || !b64.length) {
        throw createWebAuthnError("INVALID_INPUT", "Expected non-empty base64 string");
    }
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        out[i] = binary.charCodeAt(i);
    }
    return out;
}

function resolveRpId(explicitRpId) {
    if (typeof explicitRpId === "string" && explicitRpId.trim()) {
        return explicitRpId.trim();
    }
    if (
        typeof globalThis.location !== "undefined" &&
        globalThis.location &&
        typeof globalThis.location.hostname === "string" &&
        globalThis.location.hostname.trim()
    ) {
        return globalThis.location.hostname.trim();
    }
    return "localhost";
}

function extractPrfFirstBytes(credential) {
    if (!credential || typeof credential.getClientExtensionResults !== "function") {
        return null;
    }
    const ext = credential.getClientExtensionResults();
    const first = ext?.prf?.results?.first;
    if (!first) return null;
    try {
        const bytes = toUint8Array(first, "prf.results.first");
        if (bytes.byteLength < MIN_PRF_BYTES) return null;
        return bytes;
    } catch (_) {
        return null;
    }
}

export function isWebAuthnSupported() {
    return (
        typeof window !== "undefined" &&
        Boolean(window.PublicKeyCredential) &&
        typeof navigator !== "undefined" &&
        Boolean(navigator?.credentials?.create) &&
        Boolean(navigator?.credentials?.get)
    );
}

export async function derivePrfAesKey(prfBytes, hkdfSaltBytes) {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle || typeof subtle.importKey !== "function" || typeof subtle.deriveKey !== "function") {
        throw createWebAuthnError("CRYPTO_UNAVAILABLE", "WebCrypto SubtleCrypto HKDF is not available");
    }
    const prf = toUint8Array(prfBytes, "prfBytes");
    if (prf.byteLength < MIN_PRF_BYTES) {
        throw createWebAuthnError(
            "PRF_UNSUPPORTED",
            "WebAuthn PRF output must be at least 16 bytes"
        );
    }
    const salt = toUint8Array(hkdfSaltBytes, "hkdfSaltBytes");
    if (salt.byteLength < MIN_PRF_BYTES) {
        throw createWebAuthnError("INVALID_INPUT", "HKDF salt must be at least 16 bytes");
    }

    const baseKey = await subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt,
            info: utf8Encoder.encode(WEBAUTHN_HKDF_INFO),
        },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}

export async function wrapSecretWithPrfKey(secretUtf8, prfBytes, hkdfSaltBytes) {
    if (typeof secretUtf8 !== "string") {
        throw createWebAuthnError("INVALID_INPUT", "wrapSecretWithPrfKey expects a UTF-8 string");
    }
    const aesKey = await derivePrfAesKey(prfBytes, hkdfSaltBytes);
    const iv = randomBytes(AES_GCM_IV_BYTES);
    const ctBuf = await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        aesKey,
        utf8Encoder.encode(secretUtf8)
    );
    return {
        v: 1,
        iv: bytesToBase64(iv),
        ct: bytesToBase64(new Uint8Array(ctBuf)),
    };
}

export async function unwrapSecretWithPrfKey(wrapped, prfBytes, hkdfSaltBytes) {
    if (
        !wrapped ||
        typeof wrapped !== "object" ||
        wrapped.v !== 1 ||
        typeof wrapped.iv !== "string" ||
        typeof wrapped.ct !== "string"
    ) {
        throw createWebAuthnError("INVALID_PAYLOAD", "Invalid PRF-wrapped payload format");
    }
    const aesKey = await derivePrfAesKey(prfBytes, hkdfSaltBytes);
    const iv = base64ToBytes(wrapped.iv);
    if (iv.byteLength !== AES_GCM_IV_BYTES) {
        throw createWebAuthnError("INVALID_PAYLOAD", "Invalid AES-GCM IV length");
    }
    const ct = base64ToBytes(wrapped.ct);
    const ptBuf = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        aesKey,
        ct
    );
    return utf8Decoder.decode(ptBuf);
}

export async function enrollWebAuthnPrf({
    email,
    userIdBytes,
    filePassword,
    mode = "unlock",
    rpName = "eNotesMgr",
    rpId,
    label,
    credentialsApi = globalThis.navigator?.credentials,
} = {}) {
    if (mode !== "unlock" && mode !== "2fa") {
        throw createWebAuthnError("INVALID_MODE", `Unsupported WebAuthn mode: ${mode}`);
    }
    if (mode === "unlock" && (typeof filePassword !== "string" || filePassword.length === 0)) {
        throw createWebAuthnError("INVALID_INPUT", "filePassword is required when mode is 'unlock'");
    }
    if (
        !credentialsApi ||
        typeof credentialsApi.create !== "function" ||
        typeof credentialsApi.get !== "function"
    ) {
        throw createWebAuthnError(
            "WEBAUTHN_UNSUPPORTED",
            "WebAuthn Credentials API is not supported in this browser."
        );
    }

    const resolvedRpId = resolveRpId(rpId);
    const prfSalt = randomBytes(PRF_SALT_BYTES);
    const hkdfSalt = randomBytes(HKDF_SALT_BYTES);
    const challenge = randomBytes(CHALLENGE_BYTES);
    const resolvedUserId = userIdBytes ? toUint8Array(userIdBytes, "userIdBytes") : randomBytes(32);

    // Step 1: Create discoverable credential requesting PRF evaluation immediately.
    const cred = await credentialsApi.create({
        publicKey: {
            rp: { id: resolvedRpId, name: rpName },
            user: {
                id: resolvedUserId,
                name: email || "vault",
                displayName: email || "eNotesMgr Vault",
            },
            challenge,
            pubKeyCredParams: [
                { type: "public-key", alg: -8 },
                { type: "public-key", alg: -7 },
                { type: "public-key", alg: -257 },
            ],
            authenticatorSelection: {
                residentKey: "required",
                requireResidentKey: true,
                userVerification: "required",
            },
            extensions: {
                prf: { eval: { first: prfSalt } },
            },
            timeout: DEFAULT_TIMEOUT_MS,
        },
    });

    if (!cred || !cred.rawId) {
        throw createWebAuthnError("WEBAUTHN_CANCELLED", "Passkey registration did not return a credential.");
    }

    const rawIdBytes = toUint8Array(cred.rawId, "cred.rawId");
    let prfBytes = extractPrfFirstBytes(cred);

    // Step 2: Fallback assertion for providers (e.g. Samsung Pass, CTAP2 security keys)
    // that only return PRF output on get() rather than during create().
    if (!prfBytes) {
        const challenge2 = randomBytes(CHALLENGE_BYTES);
        const assertion = await credentialsApi.get({
            publicKey: {
                rpId: resolvedRpId,
                challenge: challenge2,
                allowCredentials: [{ type: "public-key", id: rawIdBytes }],
                userVerification: "required",
                extensions: {
                    prf: { eval: { first: prfSalt } },
                },
                timeout: DEFAULT_TIMEOUT_MS,
            },
        });
        prfBytes = extractPrfFirstBytes(assertion);
    }

    if (!prfBytes) {
        throw createWebAuthnError("PRF_UNSUPPORTED", PRF_UNSUPPORTED_MESSAGE);
    }

    let wrappedPayload;
    if (mode === "unlock") {
        wrappedPayload = await wrapSecretWithPrfKey(filePassword, prfBytes, hkdfSalt);
    } else {
        // 2FA-only mode NEVER stores filePassword; wrap a verification sentinel instead.
        const sentinel = WEBAUTHN_2FA_SENTINEL_PREFIX + (typeof email === "string" ? email : "");
        wrappedPayload = await wrapSecretWithPrfKey(sentinel, prfBytes, hkdfSalt);
    }

    const resolvedLabel =
        typeof label === "string" && label.trim()
            ? label.trim()
            : mode === "2fa"
                ? "Passkey 2FA"
                : "Passkey Unlock";

    return {
        credentialIdB64: bytesToBase64(rawIdBytes),
        prfSaltB64: bytesToBase64(prfSalt),
        hkdfSaltB64: bytesToBase64(hkdfSalt),
        mode,
        wrappedPayload,
        label: resolvedLabel,
        createdAt: Date.now(),
    };
}

export async function assertWebAuthnPrf(
    record,
    {
        rpId,
        expectedEmail,
        credentialsApi = globalThis.navigator?.credentials,
    } = {}
) {
    if (!record || typeof record !== "object") {
        throw createWebAuthnError("INVALID_RECORD", "Missing WebAuthn passkey record");
    }
    if (record.mode !== "unlock" && record.mode !== "2fa") {
        throw createWebAuthnError("INVALID_MODE", `Unsupported WebAuthn record mode: ${record.mode}`);
    }
    if (!credentialsApi || typeof credentialsApi.get !== "function") {
        throw createWebAuthnError(
            "WEBAUTHN_UNSUPPORTED",
            "WebAuthn Credentials API is not supported in this browser."
        );
    }

    const rawId = base64ToBytes(record.credentialIdB64);
    const prfSalt = base64ToBytes(record.prfSaltB64);
    const hkdfSalt = base64ToBytes(record.hkdfSaltB64);
    const challenge = randomBytes(CHALLENGE_BYTES);
    const resolvedRpId = resolveRpId(rpId);

    const assertion = await credentialsApi.get({
        publicKey: {
            rpId: resolvedRpId,
            challenge,
            allowCredentials: [{ type: "public-key", id: rawId }],
            userVerification: "required",
            extensions: {
                prf: { eval: { first: prfSalt } },
            },
            timeout: DEFAULT_TIMEOUT_MS,
        },
    });

    if (!assertion) {
        throw createWebAuthnError("WEBAUTHN_CANCELLED", "Passkey verification was cancelled.");
    }

    const prfBytes = extractPrfFirstBytes(assertion);
    if (!prfBytes) {
        throw createWebAuthnError("PRF_UNSUPPORTED", PRF_UNSUPPORTED_MESSAGE);
    }

    const plaintext = await unwrapSecretWithPrfKey(record.wrappedPayload, prfBytes, hkdfSalt);

    if (record.mode === "unlock") {
        return { mode: "unlock", filePassword: plaintext };
    }

    if (typeof plaintext !== "string" || !plaintext.startsWith(WEBAUTHN_2FA_SENTINEL_PREFIX)) {
        throw createWebAuthnError("VERIFICATION_FAILED", "WebAuthn 2FA sentinel verification failed");
    }
    if (typeof expectedEmail === "string" && expectedEmail.trim()) {
        const embedded = plaintext.slice(WEBAUTHN_2FA_SENTINEL_PREFIX.length);
        if (embedded.trim().toLowerCase() !== expectedEmail.trim().toLowerCase()) {
            throw createWebAuthnError("VERIFICATION_FAILED", "WebAuthn 2FA account mismatch");
        }
    }
    return { mode: "2fa", verified: true };
}
