package android.ai.mobilesecurity.data

import android.content.Context
import android.util.Base64
import java.io.File

/**
 * Snapshot of an encrypted file stored in app-private internal storage.
 */
data class EncryptedFileSnapshot(
    val filePath: String,
    val byteCount: Int,
    val rawCiphertextBase64: String
)

/**
 * Stores sensitive records encrypted at rest inside app-private `filesDir/secure_vault/`.
 *
 * Uses [KeystoreManager]'s hardware-backed AES-256-GCM key and binds each file's
 * `recordId` as Associated Authenticated Data (AAD) so files cannot be swapped or tampered with.
 */
class EncryptedDataRepository(
    context: Context,
    private val keystoreManager: KeystoreManager = KeystoreManager(context.applicationContext)
) {

    private val vaultDir = File(context.applicationContext.filesDir, VAULT_DIR_NAME).apply {
        if (!exists()) mkdirs()
    }

    fun writeEncryptedRecord(recordId: String, plaintext: String): EncryptedFileSnapshot {
        val safeFile = recordFile(recordId)
        val key = keystoreManager.getOrCreateStandardKey()
        val encryptedBytes = AesGcmCryptoEngine.encrypt(
            secretKey = key,
            plaintext = plaintext.toByteArray(Charsets.UTF_8),
            associatedData = recordId.toByteArray(Charsets.UTF_8)
        )
        safeFile.writeBytes(encryptedBytes)

        return EncryptedFileSnapshot(
            filePath = safeFile.absolutePath,
            byteCount = encryptedBytes.size,
            rawCiphertextBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)
        )
    }

    fun readDecryptedRecord(recordId: String): Result<String> {
        val safeFile = recordFile(recordId)
        if (!safeFile.exists()) {
            return Result.failure(IllegalStateException("No encrypted file found for '$recordId'."))
        }
        return runCatching {
            val encryptedBytes = safeFile.readBytes()
            val key = keystoreManager.getOrCreateStandardKey()
            val plaintextBytes = AesGcmCryptoEngine.decrypt(
                secretKey = key,
                payload = encryptedBytes,
                associatedData = recordId.toByteArray(Charsets.UTF_8)
            )
            String(plaintextBytes, Charsets.UTF_8)
        }
    }

    fun readRawCiphertextBase64(recordId: String): String? {
        val safeFile = recordFile(recordId)
        if (!safeFile.exists()) return null
        return runCatching {
            Base64.encodeToString(safeFile.readBytes(), Base64.NO_WRAP)
        }.getOrNull()
    }

    fun deleteRecord(recordId: String): Boolean {
        val safeFile = recordFile(recordId)
        return safeFile.exists() && safeFile.delete()
    }

    private fun recordFile(recordId: String): File {
        val sanitized = recordId.replace(Regex("[^A-Za-z0-9_-]"), "_")
        return File(vaultDir, "$sanitized.enc")
    }

    companion object {
        private const val VAULT_DIR_NAME = "secure_vault"
    }
}
