package android.ai.mobilesecurity.network

import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import okhttp3.Request
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * Result of an OkHttp Certificate Pinning test.
 */
data class PinningTestResult(
    val title: String,
    val passed: Boolean,
    val pinUsed: String,
    val details: String
)

/**
 * Demonstrates HTTP Public Key Pinning (SPKI SHA-256) using OkHttp [CertificatePinner].
 *
 * Pinning validates the server's public key hash (SubjectPublicKeyInfo) rather than
 * trusting all ~150+ system Certificate Authorities, blocking MITM attacks even if a
 * rogue CA certificate is trusted by the device.
 */
class CertificatePinningTester {

    /**
     * Connects to [hostname] using a standard TLS client to read the server's
     * current SPKI SHA-256 pin (format: `sha256/...`).
     */
    fun fetchLiveSpkiPin(hostname: String = DEFAULT_HOST): String? {
        val client = TlsSecurityTester.createTlsClient()
        val request = Request.Builder().url("https://$hostname").head().build()
        return runCatching {
            client.newCall(request).execute().use { response ->
                val peerCert = response.handshake?.peerCertificates?.firstOrNull()
                    ?: return@use null
                CertificatePinner.pin(peerCert)
            }
        }.getOrNull()
    }

    /**
     * Executes an HTTPS call with a matching SPKI SHA-256 pin.
     * Expected outcome: succeeds with HTTP 2xx.
     */
    fun testValidPin(hostname: String = DEFAULT_HOST): PinningTestResult {
        val livePin = fetchLiveSpkiPin(hostname)
            ?: return PinningTestResult(
                title = "Valid Certificate Pin",
                passed = false,
                pinUsed = "unavailable",
                details = "Could not fetch live certificate from https://$hostname (check internet connection)."
            )

        val pinner = CertificatePinner.Builder()
            .add(hostname, livePin)
            .build()

        val pinnedClient = TlsSecurityTester.createTlsClient()
            .newBuilder()
            .certificatePinner(pinner)
            .build()

        val request = Request.Builder().url("https://$hostname").get().build()
        return try {
            pinnedClient.newCall(request).execute().use { response ->
                PinningTestResult(
                    title = "Valid Certificate Pin",
                    passed = response.isSuccessful,
                    pinUsed = livePin,
                    details = "HTTP ${response.code} — Certificate matched pin:\n$livePin"
                )
            }
        } catch (e: Exception) {
            PinningTestResult(
                title = "Valid Certificate Pin",
                passed = false,
                pinUsed = livePin,
                details = "Unexpected failure (${e.javaClass.simpleName}): ${e.message}"
            )
        }
    }

    /**
     * Executes an HTTPS call with an intentionally wrong SPKI SHA-256 pin
     * to simulate a Man-in-the-Middle (MITM) proxy or rogue certificate.
     * Expected outcome: rejected with [SSLPeerUnverifiedException].
     */
    fun testMismatchedPin(hostname: String = DEFAULT_HOST): PinningTestResult {
        val pinner = CertificatePinner.Builder()
            .add(hostname, WRONG_PIN_SHA256)
            .build()

        val pinnedClient = TlsSecurityTester.createTlsClient()
            .newBuilder()
            .certificatePinner(pinner)
            .build()

        val request = Request.Builder().url("https://$hostname").get().build()
        return try {
            pinnedClient.newCall(request).execute().use { response ->
                PinningTestResult(
                    title = "Mismatched Pin (MITM Simulation)",
                    passed = false,
                    pinUsed = WRONG_PIN_SHA256,
                    details = "WARNING: Request succeeded (${response.code}) despite wrong pin!"
                )
            }
        } catch (e: SSLPeerUnverifiedException) {
            PinningTestResult(
                title = "Mismatched Pin (MITM Simulation)",
                passed = true,
                pinUsed = WRONG_PIN_SHA256,
                details = "Blocked as expected (SSLPeerUnverifiedException):\nCertificate pinning failure — rogue/mismatched cert rejected."
            )
        } catch (e: Exception) {
            PinningTestResult(
                title = "Mismatched Pin (MITM Simulation)",
                passed = false,
                pinUsed = WRONG_PIN_SHA256,
                details = "Failed with ${e.javaClass.simpleName}: ${e.message}"
            )
        }
    }

    companion object {
        const val DEFAULT_HOST = "example.com"
        const val WRONG_PIN_SHA256 = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }
}
