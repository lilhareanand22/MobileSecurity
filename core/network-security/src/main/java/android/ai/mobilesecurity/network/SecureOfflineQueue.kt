package android.ai.mobilesecurity.network

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Represents a pending API operation queued while the device is offline.
 * Note: Auth tokens are NEVER stored inside queued items; fresh tokens are
 * injected at replay time.
 */
data class QueuedNetworkAction(
    val id: String,
    val endpointPath: String,
    val payloadJson: String,
    val createdAtMs: Long,
    val ttlMs: Long
)

data class OfflineReplaySummary(
    val replayedCount: Int,
    val expiredPurgedCount: Int,
    val blockedReason: String?,
    val details: String
)

/**
 * Encrypted, TTL-aware offline operation queue backed by [AndroidKeyStore] (AES-256-GCM).
 */
class SecureOfflineQueue(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun enqueue(
        endpointPath: String,
        payloadJson: String,
        ttlMs: Long = DEFAULT_TTL_MS,
        nowMs: Long = System.currentTimeMillis()
    ): QueuedNetworkAction {
        val action = QueuedNetworkAction(
            id = UUID.randomUUID().toString().take(8),
            endpointPath = endpointPath,
            payloadJson = payloadJson,
            createdAtMs = nowMs,
            ttlMs = ttlMs
        )
        val current = readAllDecrypted().toMutableList()
        current.add(action)
        saveAllEncrypted(current)
        return action
    }

    fun getPendingCount(): Int = readAllDecrypted().size

    fun readRawEncryptedBlob(): String? = prefs.getString(KEY_QUEUE_BLOB, null)

    /**
     * Replays non-expired queued actions if [hasFreshAuthToken] is true.
     * Expired items are purged automatically to prevent stale-action replay.
     */
    fun replayAll(
        hasFreshAuthToken: Boolean,
        nowMs: Long = System.currentTimeMillis(),
        sender: (QueuedNetworkAction) -> Boolean = { true }
    ): OfflineReplaySummary {
        val all = readAllDecrypted()
        if (all.isEmpty()) {
            return OfflineReplaySummary(0, 0, null, "Offline queue is empty.")
        }

        if (!hasFreshAuthToken) {
            return OfflineReplaySummary(
                replayedCount = 0,
                expiredPurgedCount = 0,
                blockedReason = "Auth token expired or missing — user must re-authenticate before replay.",
                details = "${all.size} encrypted item(s) kept safely in queue until session is refreshed."
            )
        }

        val (valid, expired) = all.partition { (nowMs - it.createdAtMs) <= it.ttlMs }
        val remaining = mutableListOf<QueuedNetworkAction>()
        var replayed = 0

        for (item in valid) {
            if (sender(item)) {
                replayed++
            } else {
                remaining.add(item)
            }
        }

        saveAllEncrypted(remaining)

        return OfflineReplaySummary(
            replayedCount = replayed,
            expiredPurgedCount = expired.size,
            blockedReason = null,
            details = "Replayed $replayed item(s) with fresh token; purged ${expired.size} expired item(s)."
        )
    }

    fun clear() {
        prefs.edit().remove(KEY_QUEUE_BLOB).apply()
    }

    private fun readAllDecrypted(): List<QueuedNetworkAction> {
        val encoded = prefs.getString(KEY_QUEUE_BLOB, null) ?: return emptyList()
        return runCatching {
            val payload = Base64.decode(encoded, Base64.NO_WRAP)
            val ivLen = payload[0].toInt() and 0xFF
            val iv = payload.copyOfRange(1, 1 + ivLen)
            val ciphertext = payload.copyOfRange(1 + ivLen, payload.size)

            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            val json = String(cipher.doFinal(ciphertext), Charsets.UTF_8)
            val array = JSONArray(json)

            List(array.length()) { index ->
                val obj = array.getJSONObject(index)
                QueuedNetworkAction(
                    id = obj.getString("id"),
                    endpointPath = obj.getString("endpointPath"),
                    payloadJson = obj.getString("payloadJson"),
                    createdAtMs = obj.getLong("createdAtMs"),
                    ttlMs = obj.getLong("ttlMs")
                )
            }
        }.getOrDefault(emptyList())
    }

    private fun saveAllEncrypted(items: List<QueuedNetworkAction>) {
        if (items.isEmpty()) {
            clear()
            return
        }
        val array = JSONArray()
        items.forEach { item ->
            array.put(
                JSONObject().apply {
                    put("id", item.id)
                    put("endpointPath", item.endpointPath)
                    put("payloadJson", item.payloadJson)
                    put("createdAtMs", item.createdAtMs)
                    put("ttlMs", item.ttlMs)
                }
            )
        }
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(array.toString().toByteArray(Charsets.UTF_8))

        val payload = ByteArray(1 + iv.size + ciphertext.size)
        payload[0] = iv.size.toByte()
        System.arraycopy(iv, 0, payload, 1, iv.size)
        System.arraycopy(ciphertext, 0, payload, 1 + iv.size, ciphertext.size)

        prefs.edit().putString(KEY_QUEUE_BLOB, Base64.encodeToString(payload, Base64.NO_WRAP)).apply()
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = (keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "network_offline_queue_aes_key"
        private const val PREFS_NAME = "secure_offline_queue_prefs"
        private const val KEY_QUEUE_BLOB = "encrypted_queue_v1"
        private const val AES_GCM = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        const val DEFAULT_TTL_MS = 15 * 60 * 1000L // 15 minutes
    }
}
