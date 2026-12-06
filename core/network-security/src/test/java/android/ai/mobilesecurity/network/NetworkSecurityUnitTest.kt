package android.ai.mobilesecurity.network

import okhttp3.ConnectionSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkSecurityUnitTest {

    @Test
    fun `validateIdentifier accepts safe alphanumeric and rejects injection payloads`() {
        assertTrue(ApiInputSanitizer.validateIdentifier("user_42-prod").isSuccess)
        assertTrue(ApiInputSanitizer.validateIdentifier("../admin").isFailure)
        assertTrue(ApiInputSanitizer.validateIdentifier("alice' OR '1'='1").isFailure)
        assertTrue(ApiInputSanitizer.validateIdentifier("id\r\nInjected: header").isFailure)
        assertTrue(ApiInputSanitizer.validateIdentifier("   ").isFailure)
    }

    @Test
    fun `buildSafeHttpsUrl builds parameterized HTTPS URL and blocks HTTP or traversal`() {
        val valid = ApiInputSanitizer.buildSafeHttpsUrl(
            baseHttpsUrl = "https://api.example.com/v1/users",
            pathSegment = "user_42",
            queryParams = mapOf("filter" to "active")
        )
        assertTrue(valid is SanitizedUrlResult.Valid)
        assertEquals(
            "https://api.example.com/v1/users/user_42?filter=active",
            (valid as SanitizedUrlResult.Valid).safeUrl
        )

        val cleartext = ApiInputSanitizer.buildSafeHttpsUrl(
            baseHttpsUrl = "http://api.example.com/v1/users",
            pathSegment = "user_42"
        )
        assertTrue(cleartext is SanitizedUrlResult.Rejected)

        val traversal = ApiInputSanitizer.buildSafeHttpsUrl(
            baseHttpsUrl = "https://api.example.com/v1/users",
            pathSegment = "../secrets"
        )
        assertTrue(traversal is SanitizedUrlResult.Rejected)
    }

    @Test
    fun `HeaderLogRedactor masks sensitive headers case-insensitively`() {
        val formatted = HeaderLogRedactor.formatRedactedMap(
            mapOf(
                "Accept" to "application/json",
                "Authorization" to "Bearer secret-jwt",
                "x-api-key" to "super-secret-key",
                "Cookie" to "session=abc"
            )
        )

        assertTrue(formatted.contains("Accept: application/json"))
        assertTrue(formatted.contains("Authorization: [REDACTED]"))
        assertTrue(formatted.contains("x-api-key: [REDACTED]"))
        assertTrue(formatted.contains("Cookie: [REDACTED]"))
        assertFalse(formatted.contains("secret-jwt"))
        assertFalse(formatted.contains("super-secret-key"))
    }

    @Test
    fun `createTlsClient omits CLEARTEXT connection spec`() {
        val client = TlsSecurityTester.createTlsClient()
        assertFalse(client.connectionSpecs.contains(ConnectionSpec.CLEARTEXT))
        assertTrue(client.connectionSpecs.contains(ConnectionSpec.RESTRICTED_TLS))
    }
}
