package com.ddastoor.enotesmgr.core.passkeys

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.util.Base64

data class CreatePasskeyResult(
    val record: PasskeyRecord,
    val registrationResponseJson: String,
)

data class SignAssertionResult(
    val updatedRecord: PasskeyRecord,
    val authenticationResponseJson: String,
)

data class ParsedCreatePasskeyRequest(
    val rpId: String,
    val rpName: String,
    val userIdBase64Url: String,
    val userName: String,
    val userDisplayName: String,
    val challengeBase64Url: String,
    val allowedAlgorithms: List<Int>,
    val excludeCredentialIds: Set<String>,
)

data class ParsedGetPasskeyRequest(
    val rpId: String,
    val challengeBase64Url: String,
    val allowCredentialIds: Set<String>,
)

/**
 * Compact RFC 8949 / CTAP2 canonical CBOR encoder supporting unsigned ints, negative ints,
 * byte strings, text strings, arrays, and canonical key-sorted maps.
 */
object CborEncoder {
    private const val MAJOR_UINT = 0 shl 5
    private const val MAJOR_NINT = 1 shl 5
    private const val MAJOR_BYTES = 2 shl 5
    private const val MAJOR_TEXT = 3 shl 5
    private const val MAJOR_ARRAY = 4 shl 5
    private const val MAJOR_MAP = 5 shl 5

    fun encodeUInt(value: Long): ByteArray {
        require(value >= 0L) { "Unsigned CBOR integer must be >= 0: $value" }
        val out = ByteArrayOutputStream()
        writeHead(out, MAJOR_UINT, value)
        return out.toByteArray()
    }

    fun encodeNInt(value: Long): ByteArray {
        require(value < 0L) { "Negative CBOR integer must be < 0: $value" }
        val out = ByteArrayOutputStream()
        writeHead(out, MAJOR_NINT, -1L - value)
        return out.toByteArray()
    }

    fun encodeInt(value: Long): ByteArray =
        if (value >= 0L) encodeUInt(value) else encodeNInt(value)

    fun encodeBytes(bytes: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(bytes.size + 9)
        writeHead(out, MAJOR_BYTES, bytes.size.toLong())
        out.write(bytes)
        return out.toByteArray()
    }

    fun encodeText(text: String): ByteArray {
        val utf8 = text.toByteArray(StandardCharsets.UTF_8)
        val out = ByteArrayOutputStream(utf8.size + 9)
        writeHead(out, MAJOR_TEXT, utf8.size.toLong())
        out.write(utf8)
        return out.toByteArray()
    }

    fun encodeArray(encodedItems: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        writeHead(out, MAJOR_ARRAY, encodedItems.size.toLong())
        for (item in encodedItems) {
            out.write(item)
        }
        return out.toByteArray()
    }

    /**
     * Encodes a CBOR map using CTAP2 / RFC 8949 canonical key ordering:
     * shorter encoded keys sort first; equal-length keys sort unsigned byte-wise.
     */
    fun encodeMap(entries: List<Pair<ByteArray, ByteArray>>): ByteArray {
        val sorted = entries.sortedWith { a, b -> compareCanonicalKeys(a.first, b.first) }
        val out = ByteArrayOutputStream()
        writeHead(out, MAJOR_MAP, sorted.size.toLong())
        for ((k, v) in sorted) {
            out.write(k)
            out.write(v)
        }
        return out.toByteArray()
    }

    fun encodeEmptyMap(): ByteArray = encodeMap(emptyList())

    private fun compareCanonicalKeys(a: ByteArray, b: ByteArray): Int {
        if (a.size != b.size) return a.size.compareTo(b.size)
        for (i in a.indices) {
            val ai = a[i].toInt() and 0xFF
            val bi = b[i].toInt() and 0xFF
            if (ai != bi) return ai.compareTo(bi)
        }
        return 0
    }

    private fun writeHead(out: ByteArrayOutputStream, majorBits: Int, value: Long) {
        when {
            value < 24L -> out.write(majorBits or value.toInt())
            value <= 0xFFL -> {
                out.write(majorBits or 24)
                out.write(value.toInt() and 0xFF)
            }
            value <= 0xFFFFL -> {
                out.write(majorBits or 25)
                out.write(((value ushr 8) and 0xFFL).toInt())
                out.write((value and 0xFFL).toInt())
            }
            value <= 0xFFFF_FFFFL -> {
                out.write(majorBits or 26)
                out.write(((value ushr 24) and 0xFFL).toInt())
                out.write(((value ushr 16) and 0xFFL).toInt())
                out.write(((value ushr 8) and 0xFFL).toInt())
                out.write((value and 0xFFL).toInt())
            }
            else -> {
                out.write(majorBits or 27)
                for (shift in 56 downTo 0 step 8) {
                    out.write(((value ushr shift) and 0xFFL).toInt())
                }
            }
        }
    }
}

/**
 * Pure-JVM WebAuthn / FIDO2 ES256 (ECDSA P-256, COSE algorithm `-7`) cryptographic engine.
 *
 * Security invariants:
 * - Zero Android runtime dependencies so full cryptographic round-trip tests execute on JVM.
 * - Strictly enforces exact RP ID matching (prevents cross-domain spoofing).
 * - Zeroes decoded PKCS#8 private key byte arrays immediately in `finally`.
 * - Produces WebAuthn Level 2/3 compliant `authenticatorData`, `"fmt":"none"` CBOR `attestationObject`,
 *   canonical COSE EC2 P-256 public key, and standard ASN.1 DER `SHA256withECDSA` assertion signatures.
 */
object WebAuthnCryptoEngine {
    const val COSE_ALG_ES256: Int = -7
    const val FLAGS_REGISTRATION: Byte = 0x5D // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40)
    const val FLAGS_ASSERTION: Byte = 0x1D // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10)
    const val CREDENTIAL_ID_BYTES: Int = 32
    const val AAGUID_BYTES: Int = 16
    const val P256_COORDINATE_BYTES: Int = 32

    private val json = Json {
        ignoreUnknownKeys = true
    }

    private val secureRandom: SecureRandom = SecureRandom()
    private val INVALID_RP_CHARS_RE = Regex("[\\s/:?#\\[\\]@!$&'()*+,;=\\u0000-\\u001F\\u007F]")

    /**
     * Generates a new P-256 passkey and returns the encrypted-vault [PasskeyRecord] along with
     * the WebAuthn `RegistrationResponseJSON` string to return to Android Credential Manager.
     */
    fun createPasskey(
        rpId: String,
        rpName: String = "",
        userIdBase64Url: String,
        userName: String = "",
        userDisplayName: String = "",
        challengeBase64Url: String,
        origin: String,
        clientDataHashOverride: ByteArray? = null,
        nowIso: String = Instant.now().toString(),
    ): CreatePasskeyResult {
        val normRpId = normalizeRpId(rpId)
            ?: throw IllegalArgumentException("Invalid rpId")
        val cleanChallenge = challengeBase64Url.trim()
        require(cleanChallenge.isNotEmpty()) { "Missing challenge" }
        val cleanUserId = userIdBase64Url.trim()
        require(cleanUserId.isNotEmpty()) { "Missing userId" }
        val cleanOrigin = origin.trim()
        require(cleanOrigin.isNotEmpty()) { "Missing origin" }
        if (clientDataHashOverride != null) {
            require(clientDataHashOverride.size == 32) { "clientDataHashOverride must be 32 bytes" }
        }

        val keyPairGen = KeyPairGenerator.getInstance("EC")
        keyPairGen.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        val keyPair = keyPairGen.generateKeyPair()

        val ecPublicKey = keyPair.public as ECPublicKey
        val xBytes = bigIntToFixedUnsignedBytes(ecPublicKey.w.affineX, P256_COORDINATE_BYTES)
        val yBytes = bigIntToFixedUnsignedBytes(ecPublicKey.w.affineY, P256_COORDINATE_BYTES)

        val credIdBytes = ByteArray(CREDENTIAL_ID_BYTES).also { secureRandom.nextBytes(it) }
        val credIdBase64Url = base64UrlEncode(credIdBytes)

        // COSE EC2 P-256 public key map: {1: 2, 3: -7, -1: 1, -2: x32, -3: y32}
        val cosePublicKeyBytes = CborEncoder.encodeMap(
            listOf(
                CborEncoder.encodeInt(1L) to CborEncoder.encodeInt(2L),
                CborEncoder.encodeInt(3L) to CborEncoder.encodeInt(COSE_ALG_ES256.toLong()),
                CborEncoder.encodeInt(-1L) to CborEncoder.encodeInt(1L),
                CborEncoder.encodeInt(-2L) to CborEncoder.encodeBytes(xBytes),
                CborEncoder.encodeInt(-3L) to CborEncoder.encodeBytes(yBytes),
            ),
        )

        val rpIdHash = sha256(normRpId.toByteArray(StandardCharsets.UTF_8))
        val authDataOut = ByteArrayOutputStream(
            32 + 1 + 4 + AAGUID_BYTES + 2 + credIdBytes.size + cosePublicKeyBytes.size,
        )
        authDataOut.write(rpIdHash)
        authDataOut.write(FLAGS_REGISTRATION.toInt() and 0xFF)
        writeUInt32BigEndian(authDataOut, 0L)
        authDataOut.write(ByteArray(AAGUID_BYTES)) // 16 zero-byte AAGUID
        authDataOut.write((credIdBytes.size ushr 8) and 0xFF)
        authDataOut.write(credIdBytes.size and 0xFF)
        authDataOut.write(credIdBytes)
        authDataOut.write(cosePublicKeyBytes)
        val authenticatorData = authDataOut.toByteArray()

        val attestationObject = CborEncoder.encodeMap(
            listOf(
                CborEncoder.encodeText("fmt") to CborEncoder.encodeText("none"),
                CborEncoder.encodeText("attStmt") to CborEncoder.encodeEmptyMap(),
                CborEncoder.encodeText("authData") to CborEncoder.encodeBytes(authenticatorData),
            ),
        )

        val clientDataJsonStr = buildClientDataJson(
            type = "webauthn.create",
            challengeBase64Url = cleanChallenge,
            origin = cleanOrigin,
        )
        val clientDataJsonBytes = clientDataJsonStr.toByteArray(StandardCharsets.UTF_8)

        val spkiBytes = keyPair.public.encoded
        val pkcs8Bytes = keyPair.private.encoded
        val privateKeyPkcs8Base64: String
        val publicKeySpkiBase64: String
        try {
            privateKeyPkcs8Base64 = Base64.getEncoder().encodeToString(pkcs8Bytes)
            publicKeySpkiBase64 = Base64.getEncoder().encodeToString(spkiBytes)
        } finally {
            pkcs8Bytes.fill(0)
        }

        val transports = listOf("internal", "hybrid")
        val responseJsonObj = buildJsonObject {
            put("id", credIdBase64Url)
            put("rawId", credIdBase64Url)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            putJsonObject("response") {
                put("clientDataJSON", base64UrlEncode(clientDataJsonBytes))
                put("attestationObject", base64UrlEncode(attestationObject))
                putJsonArray("transports") {
                    transports.forEach { add(it) }
                }
                put("authenticatorData", base64UrlEncode(authenticatorData))
                put("publicKey", base64UrlEncode(spkiBytes))
                put("publicKeyAlgorithm", COSE_ALG_ES256)
            }
            putJsonObject("clientExtensionResults") { }
        }

        val resolvedRpName = rpName.trim().ifEmpty { normRpId }
        val resolvedUserName = userName.trim()
        val resolvedDisplayName = userDisplayName.trim().ifEmpty { resolvedUserName }

        val record = PasskeyRecord(
            credentialId = credIdBase64Url,
            rpId = normRpId,
            rpName = resolvedRpName,
            userId = cleanUserId,
            userName = resolvedUserName,
            userDisplayName = resolvedDisplayName,
            privateKeyPkcs8 = privateKeyPkcs8Base64,
            publicKeySpki = publicKeySpkiBase64,
            algorithm = COSE_ALG_ES256,
            signCount = 0L,
            createdAt = nowIso,
            lastUsedAt = nowIso,
            transports = transports,
        )

        return CreatePasskeyResult(
            record = record,
            registrationResponseJson = json.encodeToString(JsonObject.serializer(), responseJsonObj),
        )
    }

    /**
     * Signs a WebAuthn `webauthn.get` assertion for [record], incrementing `signCount` monotonically
     * and rejecting any RP ID mismatch.
     */
    fun signAssertion(
        record: PasskeyRecord,
        challengeBase64Url: String,
        origin: String,
        requestedRpId: String = record.rpId,
        clientDataHashOverride: ByteArray? = null,
        nowIso: String = Instant.now().toString(),
    ): SignAssertionResult {
        require(matchesRpId(record.rpId, requestedRpId)) {
            "RP ID mismatch for passkey assertion"
        }
        require(record.algorithm == COSE_ALG_ES256) {
            "Unsupported passkey algorithm: ${record.algorithm}"
        }
        val cleanChallenge = challengeBase64Url.trim()
        require(cleanChallenge.isNotEmpty()) { "Missing challenge" }
        val cleanOrigin = origin.trim()
        require(cleanOrigin.isNotEmpty()) { "Missing origin" }
        if (clientDataHashOverride != null) {
            require(clientDataHashOverride.size == 32) { "clientDataHashOverride must be 32 bytes" }
        }

        val normRpId = normalizeRpId(record.rpId)
            ?: throw IllegalArgumentException("Stored passkey has invalid rpId")
        val nextSignCount = record.signCount.coerceAtLeast(0L) + 1L

        val rpIdHash = sha256(normRpId.toByteArray(StandardCharsets.UTF_8))
        val authDataOut = ByteArrayOutputStream(32 + 1 + 4)
        authDataOut.write(rpIdHash)
        authDataOut.write(FLAGS_ASSERTION.toInt() and 0xFF)
        writeUInt32BigEndian(authDataOut, nextSignCount)
        val authenticatorData = authDataOut.toByteArray()

        val clientDataJsonStr = buildClientDataJson(
            type = "webauthn.get",
            challengeBase64Url = cleanChallenge,
            origin = cleanOrigin,
        )
        val clientDataJsonBytes = clientDataJsonStr.toByteArray(StandardCharsets.UTF_8)
        val clientDataHash = clientDataHashOverride ?: sha256(clientDataJsonBytes)

        val pkcs8Bytes = Base64.getDecoder().decode(record.privateKeyPkcs8.trim())
        val signatureDer: ByteArray = try {
            val privateKey = KeyFactory.getInstance("EC")
                .generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))
            Signature.getInstance("SHA256withECDSA").run {
                initSign(privateKey, secureRandom)
                update(authenticatorData)
                update(clientDataHash)
                sign()
            }
        } finally {
            pkcs8Bytes.fill(0)
        }

        val responseJsonObj = buildJsonObject {
            put("id", record.credentialId)
            put("rawId", record.credentialId)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            putJsonObject("response") {
                put("clientDataJSON", base64UrlEncode(clientDataJsonBytes))
                put("authenticatorData", base64UrlEncode(authenticatorData))
                put("signature", base64UrlEncode(signatureDer))
                put("userHandle", record.userId)
            }
            putJsonObject("clientExtensionResults") { }
        }

        val updatedRecord = record.copy(
            signCount = nextSignCount,
            lastUsedAt = nowIso,
        )

        return SignAssertionResult(
            updatedRecord = updatedRecord,
            authenticationResponseJson = json.encodeToString(JsonObject.serializer(), responseJsonObj),
        )
    }

    /**
     * Exact normalized RP ID hostname check preventing cross-domain spoofing
     * (e.g., `evil-example.com` or `sub.example.com` never matches `example.com`).
     */
    fun matchesRpId(storedRpId: String, requestedRpId: String): Boolean {
        val normStored = normalizeRpId(storedRpId) ?: return false
        val normRequested = normalizeRpId(requestedRpId) ?: return false
        return normStored == normRequested
    }

    fun normalizeRpId(rawRpId: String?): String? {
        val trimmed = rawRpId?.trim()?.lowercase()?.removeSuffix(".").orEmpty()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith(".") || trimmed.contains("..")) return null
        if (INVALID_RP_CHARS_RE.containsMatchIn(trimmed)) return null
        return trimmed
    }

    fun parseCreateRequestJson(requestJson: String): ParsedCreatePasskeyRequest {
        val obj = json.parseToJsonElement(requestJson) as? JsonObject
            ?: throw IllegalArgumentException("Invalid create passkey request JSON")
        val rpObj = obj["rp"] as? JsonObject
            ?: throw IllegalArgumentException("Missing rp object in create passkey request")
        val userObj = obj["user"] as? JsonObject
            ?: throw IllegalArgumentException("Missing user object in create passkey request")

        val rpId = normalizeRpId(rpObj.optString("id"))
            ?: throw IllegalArgumentException("Missing or invalid rp.id")
        val rpName = rpObj.optString("name")?.trim().orEmpty().ifEmpty { rpId }
        val userId = userObj.optString("id")?.trim().orEmpty()
        require(userId.isNotEmpty()) { "Missing user.id" }
        val userName = userObj.optString("name")?.trim().orEmpty()
        val userDisplayName = userObj.optString("displayName")?.trim().orEmpty().ifEmpty { userName }
        val challenge = obj.optString("challenge")?.trim().orEmpty()
        require(challenge.isNotEmpty()) { "Missing challenge" }

        val allowedAlgs = (obj["pubKeyCredParams"] as? JsonArray)?.mapNotNull { elem ->
            (elem as? JsonObject)?.get("alg")?.let { (it as? JsonPrimitive)?.intOrNull }
        }.orEmpty()

        val excludeIds = (obj["excludeCredentials"] as? JsonArray)?.mapNotNull { elem ->
            (elem as? JsonObject)?.optString("id")?.trim()?.takeIf { it.isNotEmpty() }
        }?.toSet().orEmpty()

        return ParsedCreatePasskeyRequest(
            rpId = rpId,
            rpName = rpName,
            userIdBase64Url = userId,
            userName = userName,
            userDisplayName = userDisplayName,
            challengeBase64Url = challenge,
            allowedAlgorithms = allowedAlgs,
            excludeCredentialIds = excludeIds,
        )
    }

    fun parseGetRequestJson(requestJson: String): ParsedGetPasskeyRequest {
        val obj = json.parseToJsonElement(requestJson) as? JsonObject
            ?: throw IllegalArgumentException("Invalid get passkey request JSON")
        val rpId = normalizeRpId(obj.optString("rpId"))
            ?: throw IllegalArgumentException("Missing or invalid rpId")
        val challenge = obj.optString("challenge")?.trim().orEmpty()
        require(challenge.isNotEmpty()) { "Missing challenge" }

        val allowIds = (obj["allowCredentials"] as? JsonArray)?.mapNotNull { elem ->
            (elem as? JsonObject)?.optString("id")?.trim()?.takeIf { it.isNotEmpty() }
        }?.toSet().orEmpty()

        return ParsedGetPasskeyRequest(
            rpId = rpId,
            challengeBase64Url = challenge,
            allowCredentialIds = allowIds,
        )
    }

    fun buildAndroidApkKeyHashOrigin(signingCertSha256: ByteArray): String =
        "android:apk-key-hash:${base64UrlEncode(signingCertSha256)}"

    fun base64UrlEncode(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun base64UrlDecode(input: String): ByteArray =
        Base64.getUrlDecoder().decode(input.trim())

    fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun buildClientDataJson(
        type: String,
        challengeBase64Url: String,
        origin: String,
    ): String {
        val obj = buildJsonObject {
            put("type", type)
            put("challenge", challengeBase64Url)
            put("origin", origin)
            put("crossOrigin", false)
        }
        return json.encodeToString(JsonObject.serializer(), obj)
    }

    internal fun bigIntToFixedUnsignedBytes(value: BigInteger, length: Int): ByteArray {
        require(value.signum() >= 0) { "Coordinate must be non-negative" }
        val raw = value.toByteArray()
        return when {
            raw.size == length -> raw
            raw.size == length + 1 && raw[0] == 0.toByte() -> raw.copyOfRange(1, raw.size)
            raw.size < length -> ByteArray(length).also { dest ->
                System.arraycopy(raw, 0, dest, length - raw.size, raw.size)
            }
            else -> throw IllegalArgumentException("EC coordinate exceeds $length bytes (${raw.size})")
        }
    }

    private fun writeUInt32BigEndian(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFFL).toInt())
        out.write(((value ushr 16) and 0xFFL).toInt())
        out.write(((value ushr 8) and 0xFFL).toInt())
        out.write((value and 0xFFL).toInt())
    }

    private fun JsonObject.optString(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.content else null
    }
}
