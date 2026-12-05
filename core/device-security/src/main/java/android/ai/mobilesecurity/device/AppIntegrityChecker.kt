package android.ai.mobilesecurity.device

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.coroutines.resume

/**
 * Result of a Google Play Integrity API token request.
 */
sealed class PlayIntegrityResult {
    data class Success(
        val tokenPreview: String,
        val tokenLength: Int,
        val nonceUsed: String
    ) : PlayIntegrityResult()

    data class Failed(
        val message: String,
        val hint: String
    ) : PlayIntegrityResult()
}

/**
 * Verifies application authenticity and tamper status using:
 * 1. APK Signing Certificate SHA-256 verification (anti-repackaging)
 * 2. Installer package verification (Play Store vs sideloaded/ADB)
 * 3. Google Play Integrity API token request (server-verifiable attestation)
 */
class AppIntegrityChecker(private val context: Context) {

    /**
     * Runs local synchronous integrity checks (signing certificate & installer source).
     *
     * @param expectedSigningSha256 Optional colon-separated uppercase SHA-256 fingerprint
     * of your release signing key. If null, the check reports the active signature for inspection.
     */
    fun analyzeLocalIntegrity(expectedSigningSha256: String? = null): List<SecurityCheckResult> {
        return listOf(
            checkSigningCertificate(expectedSigningSha256),
            checkInstallerSource()
        )
    }

    internal fun checkSigningCertificate(expectedSha256: String?): SecurityCheckResult {
        val fingerprints = getSigningCertSha256Fingerprints()
        if (fingerprints.isEmpty()) {
            return SecurityCheckResult(
                id = "signing_cert",
                title = "APK Signing Certificate (SHA-256)",
                category = CheckCategory.INTEGRITY,
                passed = false,
                riskLevel = RiskLevel.HIGH,
                details = "Unable to read signing certificate from PackageManager."
            )
        }

        val normalizedExpected = expectedSha256?.trim()?.uppercase()
        val matchesExpected = normalizedExpected == null ||
            fingerprints.any { it.equals(normalizedExpected, ignoreCase = true) }

        val details = buildString {
            append("Active SHA-256: ${fingerprints.first()}")
            if (normalizedExpected != null) {
                append(if (matchesExpected) " (matches expected)" else " (MISMATCH! Expected $normalizedExpected)")
            } else {
                append(" (no release pin configured; inspect value above)")
            }
        }

        return SecurityCheckResult(
            id = "signing_cert",
            title = "APK Signing Certificate (SHA-256)",
            category = CheckCategory.INTEGRITY,
            passed = matchesExpected,
            riskLevel = if (matchesExpected) RiskLevel.LOW else RiskLevel.HIGH,
            details = details
        )
    }

    internal fun checkInstallerSource(): SecurityCheckResult {
        val installer = getInstallerPackageName()
        val isPlayStore = installer == PLAY_STORE_PACKAGE
        val label = when (installer) {
            PLAY_STORE_PACKAGE -> "Google Play Store ($installer)"
            null -> "null (sideloaded / ADB install)"
            else -> installer
        }

        return SecurityCheckResult(
            id = "installer_source",
            title = "App Installer Source",
            category = CheckCategory.INTEGRITY,
            passed = isPlayStore,
            riskLevel = if (isPlayStore) RiskLevel.LOW else RiskLevel.MEDIUM,
            details = "Installer: $label"
        )
    }

    /**
     * Requests a signed, encrypted integrity token from Google Play Integrity API.
     *
     * In production:
     * 1. Your backend generates a cryptographically random [nonce] (min 16 bytes, Base64 URL-safe).
     * 2. The app passes that [nonce] here and receives an encrypted JWE token.
     * 3. The app sends the token to your backend, which calls Google's Play Integrity server API
     *    to decrypt and verify `appIntegrity`, `deviceIntegrity`, and `accountDetails`.
     */
    suspend fun requestPlayIntegrityToken(
        nonce: String = generateNonce(),
        cloudProjectNumber: Long? = null
    ): PlayIntegrityResult = suspendCancellableCoroutine { continuation ->
        val integrityManager = IntegrityManagerFactory.create(context.applicationContext)
        val requestBuilder = IntegrityTokenRequest.builder().setNonce(nonce)
        if (cloudProjectNumber != null && cloudProjectNumber > 0L) {
            requestBuilder.setCloudProjectNumber(cloudProjectNumber)
        }

        integrityManager.requestIntegrityToken(requestBuilder.build())
            .addOnSuccessListener { response ->
                val token = response.token()
                val preview = if (token.length > 48) "${token.take(48)}..." else token
                if (continuation.isActive) {
                    continuation.resume(
                        PlayIntegrityResult.Success(
                            tokenPreview = preview,
                            tokenLength = token.length,
                            nonceUsed = nonce
                        )
                    )
                }
            }
            .addOnFailureListener { exception ->
                if (continuation.isActive) {
                    continuation.resume(
                        PlayIntegrityResult.Failed(
                            message = exception.message ?: exception.javaClass.simpleName,
                            hint = "Play Integrity requires Google Play Services and a Google Cloud project linked in Play Console (or setCloudProjectNumber)."
                        )
                    )
                }
            }
    }

    internal fun getSigningCertSha256Fingerprints(): List<String> {
        return runCatching {
            val pm = context.packageManager
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
                val signingInfo = info.signingInfo ?: return emptyList()
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
            }

            signatures.orEmpty().map { sig ->
                val digest = MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
                digest.joinToString(":") { byte -> "%02X".format(byte) }
            }
        }.getOrDefault(emptyList())
    }

    private fun getInstallerPackageName(): String? {
        return runCatching {
            val pm = context.packageManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(context.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(context.packageName)
            }
        }.getOrNull()
    }

    companion object {
        const val PLAY_STORE_PACKAGE = "com.android.vending"

        /**
         * Generates a 32-byte URL-safe Base64 nonce for Play Integrity API requests.
         * In production, this nonce should come from your backend server.
         */
        fun generateNonce(): String {
            val bytes = ByteArray(32)
            SecureRandom().nextBytes(bytes)
            return if (Build.VERSION.SDK_INT == 0 || Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
            } else {
                Base64.encodeToString(
                    bytes,
                    Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
                )
            }
        }
    }
}
