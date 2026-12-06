package android.ai.mobilesecurity.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.spec.SecretKeySpec

class DataSecurityUnitTest {

    private fun randomAes256Key(): SecretKeySpec {
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return SecretKeySpec(raw, "AES")
    }

    @Test
    fun `AesGcmCryptoEngine round-trip succeeds with matching AAD`() {
        val key = randomAes256Key()
        val aad = "user_101".toByteArray()
        val plaintext = "SensitiveAccountPayload".toByteArray()

        val encrypted = AesGcmCryptoEngine.encrypt(key, plaintext, aad)
        val decrypted = AesGcmCryptoEngine.decrypt(key, encrypted, aad)

        assertEquals("SensitiveAccountPayload", String(decrypted))
    }

    @Test
    fun `AesGcmCryptoEngine rejects tampered ciphertext`() {
        val key = randomAes256Key()
        val encrypted = AesGcmCryptoEngine.encrypt(key, "Secret123".toByteArray())
        encrypted[encrypted.lastIndex] = (encrypted.last().toInt() xor 0xFF).toByte()

        assertThrows(AEADBadTagException::class.java) {
            AesGcmCryptoEngine.decrypt(key, encrypted)
        }
    }

    @Test
    fun `AesGcmCryptoEngine rejects AAD mismatch (ciphertext swap attack)`() {
        val key = randomAes256Key()
        val encrypted = AesGcmCryptoEngine.encrypt(
            secretKey = key,
            plaintext = "Balance: $10,000".toByteArray(),
            associatedData = "user_101".toByteArray()
        )

        assertThrows(AEADBadTagException::class.java) {
            AesGcmCryptoEngine.decrypt(
                secretKey = key,
                payload = encrypted,
                associatedData = "user_102".toByteArray()
            )
        }
    }

    @Test
    fun `PiiMasker masks email, phone, and card numbers`() {
        assertEquals("v********v@example.com", PiiMasker.maskEmail("varsha.dev@example.com"))
        assertEquals("********3210", PiiMasker.maskPhone("+91 9876543210"))
        assertEquals("**** **** **** 9999", PiiMasker.maskCardNumber("4111 1111 1111 9999"))
    }

    @Test
    fun `EphemeralSecret wipes CharArray even if block throws`() {
        val buffer = "MySecretPIN".toCharArray()

        runCatching {
            EphemeralSecret.useAndZero(buffer) {
                throw IllegalStateException("Simulated failure")
            }
        }

        assertTrue(buffer.all { it == '\u0000' })
    }

    @Test
    fun `TtlEphemeralCache expires entries after TTL`() {
        var now = 1_000L
        val cache = TtlEphemeralCache<String>(defaultTtlMs = 5_000L, clock = { now })

        cache.put("otp", "482910")
        assertEquals("482910", cache.get("otp"))

        now = 6_000L
        assertNull(cache.get("otp"))
        assertEquals(0, cache.size())
    }
}
