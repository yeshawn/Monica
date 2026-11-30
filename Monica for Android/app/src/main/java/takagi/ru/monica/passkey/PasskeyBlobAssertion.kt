package takagi.ru.monica.passkey

import org.json.JSONObject
import takagi.ru.monica.passkey.hardware.cbor
import java.util.Base64

/** Inputs from the selected platform option, after user verification and RP origin authorization. */
internal class PasskeyBlobAssertion private constructor(
    val signedExtensions: ByteArray,
    val clientResults: JSONObject,
) {
    companion object {
        val empty get() = PasskeyBlobAssertion(byteArrayOf(), JSONObject())

        fun requested(extensions: JSONObject?) = extensions?.let {
            it.opt("getCredBlob") == true || it.has("largeBlob") || it.has("prf")
        } == true

        /** WebAuthn PRF: the browser has already applied domain separation to the salt,
         * so the authenticator HMACs the supplied bytes directly. Never re-hash. */
        private fun prfOutput(seed: ByteArray, salt: String): String? {
            val saltBytes = Base64.getUrlDecoder().decode(salt)
            val mac = javax.crypto.Mac.getInstance("HmacSHA256")
            mac.init(javax.crypto.spec.SecretKeySpec(seed, "HmacSHA256"))
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(saltBytes))
        }

        fun read(extensions: JSONObject, blobs: PasskeyBlobs): PasskeyBlobAssertion {
            val results = JSONObject()
            extensions.optJSONObject("prf")?.optJSONObject("eval")?.let { eval ->
                val seed = blobs.hmacSecretWithUV()
                if (seed != null) {
                    val prf = JSONObject()
                    // Salts arrive as base64url strings; a malformed salt fails the assertion.
                    eval.optString("first").takeIf { it.isNotEmpty() }?.let { prf.put("first", prfOutput(seed, it)) }
                    eval.optString("second").takeIf { it.isNotEmpty() }?.let { prf.put("second", prfOutput(seed, it)) }
                    if (prf.length() > 0) results.put("prf", JSONObject().put("results", prf))
                    seed.fill(0)
                }
            }
            val credential = if (extensions.opt("getCredBlob") == true) blobs.credentialBytes() else null
            // CTAP authenticator extension output belongs in the signed CBOR map.
            val signed = credential?.let { cbor { map { "credBlob" to it } } } ?: byteArrayOf()
            credential?.let { results.put("getCredBlob", Base64.getUrlEncoder().withoutPadding().encodeToString(it)) }
            extensions.optJSONObject("largeBlob")?.let { request ->
                require(!request.has("support") && !(request.has("write") && request.has("read"))) {
                    "Invalid largeBlob assertion request"
                }
                if (request.has("write")) {
                    // Imported state is read-only; never acknowledge a write that did not persist.
                    results.put("largeBlob", JSONObject().put("written", false))
                } else if (request.opt("read") == true) {
                    val bytes = blobs.largeBytes()
                    results.put("largeBlob", JSONObject().apply {
                        if (bytes != null) put("blob", Base64.getUrlEncoder().withoutPadding().encodeToString(bytes))
                    })
                }
            }
            return PasskeyBlobAssertion(signed, results)
        }
    }
}
