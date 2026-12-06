package android.ai.mobilesecurity.data

import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Pure AES-256-GCM cryptographic engine supporting Associated Authenticated Data (AAD).
 *
 * Payload layout: `[1-byte ivLength][IV (12 bytes)][Ciphertext + 16-byte GCM Auth Tag]`.
 * Binding [associatedData] (e.g., a record ID) prevents ciphertext-swapping attacks across records.
 */
object AesGcmCryptoEngine {

    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128

    fun encrypt(
        secretKey: SecretKey,
        plaintext: ByteArray,
        associatedData: ByteArray? = null
    ): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        if (associatedData != null) {
            cipher.updateAAD(associatedData)
        }
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)

        val payload = ByteArray(1 + iv.size + ciphertext.size)
        payload[0] = iv.size.toByte()
        System.arraycopy(iv, 0, payload, 1, iv.size)
        System.arraycopy(ciphertext, 0, payload, 1 + iv.size, ciphertext.size)
        return payload
    }

    fun decrypt(
        secretKey: SecretKey,
        payload: ByteArray,
        associatedData: ByteArray? = null
    ): ByteArray {
        require(payload.size > 2) { "Encrypted payload is too short." }
        val ivLength = payload[0].toInt() and 0xFF
        require(payload.size > 1 + ivLength) { "Corrupted IV length in payload." }

        val iv = payload.copyOfRange(1, 1 + ivLength)
        val ciphertext = payload.copyOfRange(1 + ivLength, payload.size)

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        if (associatedData != null) {
            cipher.updateAAD(associatedData)
        }
        return cipher.doFinal(ciphertext)
    }
}
