package android.ai.mobilesecurity.network

import okhttp3.Headers
import okhttp3.Interceptor
import okhttp3.Response

/**
 * OkHttp interceptor that attaches an `Authorization: Bearer <token>` header
 * ONLY for HTTPS requests (refusing to send credentials over cleartext HTTP).
 */
class AuthHeaderInterceptor(
    private val tokenProvider: () -> String?
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val builder = original.newBuilder()
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store")

        val token = tokenProvider()?.takeIf { it.isNotBlank() }
        if (token != null && original.url.isHttps) {
            builder.header("Authorization", "Bearer $token")
        }

        return chain.proceed(builder.build())
    }
}

/**
 * Produces a redacted summary of HTTP request headers so sensitive credentials
 * (`Authorization`, `Cookie`, `X-Api-Key`) never leak into Logcat or crash reports.
 */
object HeaderLogRedactor {

    private val SENSITIVE_HEADERS = setOf(
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token"
    )

    fun redact(headers: Headers): Map<String, String> {
        return headers.names().associateWith { name ->
            if (name.lowercase() in SENSITIVE_HEADERS) {
                "[REDACTED]"
            } else {
                headers.values(name).joinToString(", ")
            }
        }
    }

    fun formatRedactedHeaders(headers: Headers): String {
        return redact(headers).entries.joinToString("\n") { (k, v) -> "$k: $v" }
    }

    fun formatRedactedMap(headers: Map<String, String>): String {
        return headers.entries.joinToString("\n") { (name, value) ->
            val safeValue = if (name.lowercase() in SENSITIVE_HEADERS) "[REDACTED]" else value
            "$name: $safeValue"
        }
    }
}
