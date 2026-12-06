package android.ai.mobilesecurity.data

/**
 * Utilities for Data Minimization in memory:
 * - Prefer mutable [CharArray] / [ByteArray] over immutable [String] for secrets
 *   (passwords, PINs, passphrases) so they can be wiped immediately after use
 *   instead of lingering in heap until garbage collection.
 */
object EphemeralSecret {

    inline fun <T> useAndZero(secret: CharArray, block: (CharArray) -> T): T {
        return try {
            block(secret)
        } finally {
            secret.fill('\u0000')
        }
    }

    inline fun <T> useAndZeroBytes(secret: ByteArray, block: (ByteArray) -> T): T {
        return try {
            block(secret)
        } finally {
            secret.fill(0)
        }
    }
}

/**
 * In-memory cache with strict Time-To-Live (TTL) expiration to enforce
 * data minimization (never retaining sensitive data longer than needed).
 */
class TtlEphemeralCache<V>(
    private val defaultTtlMs: Long = 5_000L,
    private val clock: () -> Long = { System.currentTimeMillis() }
) {

    private data class Entry<V>(val value: V, val expiresAtMs: Long)

    private val entries = LinkedHashMap<String, Entry<V>>()

    @Synchronized
    fun put(key: String, value: V, ttlMs: Long = defaultTtlMs) {
        purgeExpired()
        entries[key] = Entry(value, clock() + ttlMs)
    }

    @Synchronized
    fun get(key: String): V? {
        purgeExpired()
        return entries[key]?.value
    }

    @Synchronized
    fun purgeExpired(): Int {
        val now = clock()
        var purged = 0
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (now >= entry.value.expiresAtMs) {
                wipeIfMutable(entry.value.value)
                iterator.remove()
                purged++
            }
        }
        return purged
    }

    @Synchronized
    fun size(): Int {
        purgeExpired()
        return entries.size
    }

    @Synchronized
    fun clear() {
        entries.values.forEach { wipeIfMutable(it.value) }
        entries.clear()
    }

    private fun wipeIfMutable(value: V) {
        when (value) {
            is CharArray -> value.fill('\u0000')
            is ByteArray -> value.fill(0)
        }
    }
}
