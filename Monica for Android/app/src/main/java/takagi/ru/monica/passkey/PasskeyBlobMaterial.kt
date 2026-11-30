package takagi.ru.monica.passkey

import kotlinx.serialization.json.*
import java.util.Base64
import java.util.zip.Inflater

/** CXF §3.3.12.5 stores raw RFC 1951 DEFLATE bytes, not a zlib stream. */
class PasskeyBlobs private constructor(val fields: JsonObject) {
    override fun toString() = "PasskeyBlobs(<redacted>)"
    fun credentialBytes(): ByteArray? = fields["credBlob"]?.let { runCatching { decode(it, 1024) }.getOrNull() }
    /** CXF allows the object form; some exporters (Google) send the compressed bytes
     *  as a bare base64url string. Accept both without guessing at the wrong one. */
    fun largeBytes(): ByteArray? = fields["largeBlob"]?.let {
        when (it) {
            is JsonObject -> runCatching { inflate(it) }.getOrNull()
            is JsonPrimitive -> if (it.isString) runCatching { inflateUnknown(it.content) }.getOrNull() else null
            else -> null
        }
    }

    /** hmac-secret seed used for user-verified PRF evaluations (credWithUV). */
    fun hmacSecretWithUV(): ByteArray? = runCatching {
        val obj = fields["hmacCredentials"] as? JsonObject ?: return null
        decode(obj.getValue("credWithUV"), 64).takeIf { it.size == 32 }
    }.getOrNull()

    companion object {
        private const val LIMIT = 65536
        /** Shape-only description for diagnostics: types and lengths, never values. */
        fun describe(value: JsonElement?): String = when (value) {
            null, is JsonNull -> "null"
            is JsonObject -> value.entries.joinToString(",", "{", "}") { (k, v) -> "$k=${describe(v)}" }
            is JsonArray -> "Array(${value.size})"
            is JsonPrimitive -> if (value.isString) {
                val bytes = runCatching { decode(value, LIMIT) }.getOrNull()?.also { it.fill(0) }
                "String(chars=${value.content.length},bytes=${bytes?.size ?: -1})"
            } else "Number(${value.content})"
        }
        private fun validateHmac(value: JsonElement) {
            val obj = value as? JsonObject ?: throw IllegalArgumentException("hmacCredentials not object")
            // PRF only answers when both seeds decode; anything else is preserved verbatim.
            val uv = (obj["credWithUV"] as? JsonPrimitive)?.takeIf { it.isString }
                ?: throw IllegalArgumentException("credWithUV missing")
            val noUv = (obj["credWithoutUV"] as? JsonPrimitive)?.takeIf { it.isString }
                ?: throw IllegalArgumentException("credWithoutUV missing")
            decode(uv, 64).fill(0)
            decode(noUv, 64).fill(0)
        }
        private fun decode(value: JsonElement, limit: Int): ByteArray {
            val s = (value as? JsonPrimitive)?.takeIf { it.isString }?.content
            require(s != null && s.length <= ((limit + 2) / 3) * 4)
            val trimmed = s.trimEnd('=')
            // Exporters differ on the alphabet; accept either but require a canonical encoding.
            val urlSafe = runCatching { Base64.getUrlDecoder().decode(s) }.getOrNull()
            if (urlSafe != null && urlSafe.size <= limit &&
                Base64.getUrlEncoder().withoutPadding().encodeToString(urlSafe) == trimmed) return urlSafe
            val standard = runCatching { Base64.getDecoder().decode(s) }.getOrNull()
            require(standard != null && standard.size <= limit &&
                Base64.getEncoder().withoutPadding().encodeToString(standard).trimEnd('=') == trimmed)
            return standard
        }
        private fun inflate(obj: JsonObject): ByteArray {
            // Extra keys are tolerated: they cannot change the compressed bytes.
            require(obj.keys.containsAll(setOf("data", "uncompressedSize")))
            val length = (obj["uncompressedSize"] as? JsonPrimitive)?.takeUnless { it.isString }?.intOrNull
            require(length != null && length in 0..LIMIT)
            return inflateExact(decode(obj.getValue("data"), LIMIT + 128), length)
        }
        /** Bare-string form carries no declared size: inflate defensively up to LIMIT. */
        private fun inflateUnknown(value: String): ByteArray {
            val compressed = decode(JsonPrimitive(value), LIMIT + 128)
            val inflater = Inflater(true)
            try {
                inflater.setInput(compressed)
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (!inflater.finished()) {
                    val n = inflater.inflate(buffer)
                    require(n != 0 || inflater.finished()) { "Truncated DEFLATE stream" }
                    out.write(buffer, 0, n)
                    require(out.size() <= LIMIT) { "largeBlob exceeds limit" }
                }
                require(inflater.remaining == 0) { "Trailing bytes after DEFLATE stream" }
                return out.toByteArray()
            } finally { inflater.end() }
        }
        private fun inflateExact(compressed: ByteArray, length: Int): ByteArray {
            val inflater = Inflater(true)
            try {
                inflater.setInput(compressed)
                // One extra byte distinguishes exact size from truncated output.
                val result = ByteArray(length + 1)
                var size = 0
                while (!inflater.finished()) {
                    val n = inflater.inflate(result, size, result.size - size)
                    size += n
                    require(size <= length && (n != 0 || inflater.finished()))
                }
                require(size == length && inflater.remaining == 0)
                return result.copyOf(length)
            } finally { inflater.end() }
        }
        fun parse(fields: JsonObject): PasskeyBlobs {
            require(fields.isNotEmpty() && fields.keys.all { it == "credBlob" || it == "largeBlob" || it == "hmacCredentials" })
            fields["hmacCredentials"]?.let { validateHmac(it) }
            // Blob payloads are kept verbatim. Validation below is best effort: a payload we
            // cannot decode is still preserved so the credential itself is not lost.
            fields["credBlob"]?.let { value ->
                require(value is JsonPrimitive && value.isString) { "Invalid credBlob" }
                runCatching { decode(value, 1024).fill(0) }
            }
            fields["largeBlob"]?.let { value ->
                when (value) {
                    is JsonObject -> runCatching { inflate(value).fill(0) }
                    is JsonPrimitive -> {
                        require(value.isString)
                        runCatching { inflateUnknown(value.content).fill(0) }
                            .onFailure { runCatching { decode(value, LIMIT + 128).fill(0) } }
                    }
                    else -> throw IllegalArgumentException("Invalid largeBlob")
                }
            }
            return PasskeyBlobs(fields)
        }
    }
}

/** Only blob-aware boundaries unwrap this material. Legacy key-only exporters cannot
 * accidentally transfer a signing key stripped of its extensions. Room stores only
 * the existing protected reference; portable backups carry the whole validated value. */
internal object PasskeyBlobMaterial {
    private const val PREFIX = "monica-passkey-blobs-v1:"
    fun isBundle(value: String?) = value?.startsWith(PREFIX) == true
    class Parts(val key: String, val blobs: PasskeyBlobs) {
        override fun toString() = "Passkey material (<redacted>)"
    }
    fun pack(key: String, blobs: PasskeyBlobs): String {
        require(key.isNotEmpty() && key.length <= 24000 && key.none { it == ':' })
        return PREFIX + key + ":" + blobs.fields
    }
    fun unpack(value: String?): Parts? {
        if (value == null || !isBundle(value)) return null
        require(value.length <= 120000)
        val separator = value.indexOf(':', PREFIX.length)
        require(separator in (PREFIX.length + 1)..(PREFIX.length + 24000))
        val fields = runCatching { Json.parseToJsonElement(value.substring(separator + 1)).jsonObject }.getOrNull()
        requireNotNull(fields) { "Invalid stored Passkey extensions" }
        return Parts(value.substring(PREFIX.length, separator), PasskeyBlobs.parse(fields))
    }
    fun signingKey(value: String?) = unpack(value)?.key ?: value

    fun normalizeForBackup(value: String?, normalize: (String?) -> String?): String? {
        val parts = unpack(value) ?: return normalize(value)
        return normalize(parts.key)?.let { pack(it, parts.blobs) }
    }
}
