package android.ai.mobilesecurity.network

import android.security.NetworkSecurityPolicy
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.UnknownServiceException
import java.util.concurrent.TimeUnit

/**
 * Result of a TLS or cleartext policy diagnostic check.
 */
data class TlsTestResult(
    val title: String,
    val passed: Boolean,
    val tlsVersion: String?,
    val cipherSuite: String?,
    val details: String
)

/**
 * Demonstrates Transport Layer Security (TLS) enforcement and cleartext HTTP blocking:
 * 1. Android OS Network Security Config (`cleartextTrafficPermitted="false"`).
 * 2. OkHttp `ConnectionSpec.RESTRICTED_TLS` / `MODERN_TLS` (TLS 1.2 & 1.3 only, no CLEARTEXT).
 */
class TlsSecurityTester {

    private val client: OkHttpClient = createTlsClient()

    /**
     * Checks the runtime Android OS policy set by `network_security_config.xml`.
     */
    fun isCleartextBlockedByOs(): Boolean {
        return !NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted
    }

    /**
     * Attempts an unencrypted HTTP request.
     * Expected outcome: blocked with [UnknownServiceException] by both OkHttp and Android OS.
     */
    fun testCleartextBlocked(url: String = "http://example.com"): TlsTestResult {
        val request = Request.Builder().url(url).get().build()
        return try {
            client.newCall(request).execute().use { response ->
                TlsTestResult(
                    title = "Cleartext HTTP Blocking",
                    passed = false,
                    tlsVersion = null,
                    cipherSuite = null,
                    details = "WARNING: HTTP $url succeeded with status ${response.code} (cleartext was NOT blocked!)."
                )
            }
        } catch (e: UnknownServiceException) {
            TlsTestResult(
                title = "Cleartext HTTP Blocking",
                passed = true,
                tlsVersion = null,
                cipherSuite = null,
                details = "Blocked as expected: ${e.message ?: "Cleartext traffic not permitted"}"
            )
        } catch (e: Exception) {
            TlsTestResult(
                title = "Cleartext HTTP Blocking",
                passed = false,
                tlsVersion = null,
                cipherSuite = null,
                details = "Unexpected error (${e.javaClass.simpleName}): ${e.message}"
            )
        }
    }

    /**
     * Performs an HTTPS request and inspects the negotiated TLS version and cipher suite.
     */
    fun testHttpsTlsConnection(url: String = "https://example.com"): TlsTestResult {
        val request = Request.Builder().url(url).get().build()
        return try {
            client.newCall(request).execute().use { response ->
                val handshake = response.handshake
                val tlsVersion = handshake?.tlsVersion?.javaName ?: "Unknown"
                val cipherSuite = handshake?.cipherSuite?.javaName ?: "Unknown"
                TlsTestResult(
                    title = "HTTPS TLS Handshake",
                    passed = response.isSuccessful && handshake != null,
                    tlsVersion = tlsVersion,
                    cipherSuite = cipherSuite,
                    details = "HTTP ${response.code} over $tlsVersion\nCipher: $cipherSuite"
                )
            }
        } catch (e: Exception) {
            TlsTestResult(
                title = "HTTPS TLS Handshake",
                passed = false,
                tlsVersion = null,
                cipherSuite = null,
                details = "Connection failed (${e.javaClass.simpleName}): ${e.message}"
            )
        }
    }

    companion object {
        /**
         * Creates an [OkHttpClient] restricted to TLS 1.2+ / 1.3 with strong cipher suites.
         * Omitting [ConnectionSpec.CLEARTEXT] ensures OkHttp itself rejects plain `http://` URLs.
         */
        fun createTlsClient(): OkHttpClient {
            return OkHttpClient.Builder()
                .connectionSpecs(
                    listOf(
                        ConnectionSpec.RESTRICTED_TLS,
                        ConnectionSpec.MODERN_TLS
                    )
                )
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(10, TimeUnit.SECONDS)
                .build()
        }
    }
}
