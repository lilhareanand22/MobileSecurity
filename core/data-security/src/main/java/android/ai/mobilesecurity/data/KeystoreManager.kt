package android.ai.mobilesecurity.data

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Metadata describing an AES-256-GCM key managed by [AndroidKeyStore].
 */
data class KeyMetadata(
    val alias: String,
    val securityLevel: String,
    val requiresBiometricAuth: Boolean,
    val invalidatedOnNewEnrollment: Boolean,
    val deviceHasStrongBox: Boolean
)

sealed class BiometricAuthResult {
    data class Unlocked(val details: String) : BiometricAuthResult()
    data class UnavailableOrFailed(val reason: String) : BiometricAuthResult()
}

/**
 * Manages symmetric AES-256-GCM keys inside the hardware-backed [AndroidKeyStore]
 * and provides cryptographic [BiometricPrompt.CryptoObject] step-up authentication.
 */
class KeystoreManager(private val context: Context) {

    fun getOrCreateStandardKey(): SecretKey {
        return getOrCreateAesGcmKey(
            alias = STANDARD_KEY_ALIAS,
            requireUserAuth = false
        )
    }

    fun getOrCreateBiometricKey(): SecretKey {
        return getOrCreateAesGcmKey(
            alias = BIOMETRIC_KEY_ALIAS,
            requireUserAuth = true
        )
    }

    fun inspectStandardKey(): KeyMetadata = inspectKey(STANDARD_KEY_ALIAS, requireUserAuth = false)

    fun getBiometricCapabilityStatus(): String {
        val manager = BiometricManager.from(context.applicationContext)
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> "BIOMETRIC_STRONG ready"
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "No biometric hardware on device"
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "Biometric hardware currently unavailable"
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "No strong biometric enrolled in Settings"
            else -> "Biometric status unknown"
        }
    }

    /**
     * Launches a hardware-bound [BiometricPrompt] using a [BiometricPrompt.CryptoObject]
     * wrapping an [AndroidKeyStore] [Cipher].
     *
     * Because the key requires `AUTH_BIOMETRIC_STRONG`, the TEE/StrongBox will physically
     * refuse to encrypt/decrypt until the biometric sensor verifies the user.
     */
    fun authenticateWithCryptoObject(
        activity: FragmentActivity,
        onResult: (BiometricAuthResult) -> Unit
    ) {
        val capability = BiometricManager.from(activity)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (capability != BiometricManager.BIOMETRIC_SUCCESS) {
            onResult(
                BiometricAuthResult.UnavailableOrFailed(
                    "Cannot launch CryptoObject prompt: ${getBiometricCapabilityStatus()}"
                )
            )
            return
        }

        val cipher = runCatching {
            val key = getOrCreateBiometricKey()
            Cipher.getInstance(AES_GCM).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        }.getOrElse { error ->
            if (error is KeyPermanentlyInvalidatedException) {
                deleteKey(BIOMETRIC_KEY_ALIAS)
                onResult(
                    BiometricAuthResult.UnavailableOrFailed(
                        "Key permanently invalidated because a new biometric was enrolled. Key rotated — tap again."
                    )
                )
            } else {
                onResult(
                    BiometricAuthResult.UnavailableOrFailed(
                        "Failed to initialize Keystore cipher: ${error.message}"
                    )
                )
            }
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val unlockedCipher = result.cryptoObject?.cipher
                    if (unlockedCipher != null) {
                        val proofBytes = unlockedCipher.doFinal("biometric-verified".toByteArray())
                        onResult(
                            BiometricAuthResult.Unlocked(
                                "Hardware CryptoObject unlocked! Encrypted ${proofBytes.size} bytes inside TEE/Keystore."
                            )
                        )
                    } else {
                        onResult(BiometricAuthResult.UnavailableOrFailed("CryptoObject cipher missing."))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onResult(BiometricAuthResult.UnavailableOrFailed("Auth cancelled/error ($errorCode): $errString"))
                }

                override fun onAuthenticationFailed() {
                    // User can retry; BiometricPrompt handles UI feedback.
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("High-Risk Operation Step-Up")
            .setSubtitle("Authenticate to unlock AndroidKeyStore AES-256-GCM key")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }

    private fun inspectKey(alias: String, requireUserAuth: Boolean): KeyMetadata {
        val deviceHasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

        val securityLevel = runCatching {
            val key = getOrCreateAesGcmKey(alias, requireUserAuth)
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox (Dedicated HSM)"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE (Trusted Execution Environment)"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "Software-backed (Emulator/Legacy)"
                    else -> "Unknown (${info.securityLevel})"
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "Hardware-backed (TEE)" else "Software-backed"
            }
        }.getOrElse { "Unavailable (${it.javaClass.simpleName})" }

        return KeyMetadata(
            alias = alias,
            securityLevel = securityLevel,
            requiresBiometricAuth = requireUserAuth,
            invalidatedOnNewEnrollment = requireUserAuth,
            deviceHasStrongBox = deviceHasStrongBox
        )
    }

    private fun getOrCreateAesGcmKey(alias: String, requireUserAuth: Boolean): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = (keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.secretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (requireUserAuth) {
            builder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                builder.setInvalidatedByBiometricEnrollment(true)
            }
        }

        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    private fun deleteKey(alias: String) {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val STANDARD_KEY_ALIAS = "data_security_standard_key"
        private const val BIOMETRIC_KEY_ALIAS = "data_security_biometric_key"
        private const val AES_GCM = "AES/GCM/NoPadding"
    }
}
