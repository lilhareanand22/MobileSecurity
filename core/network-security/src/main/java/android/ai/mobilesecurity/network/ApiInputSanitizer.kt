package android.ai.mobilesecurity.network

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * Result of validating and parameterizing user input for an API call.
 */
sealed class SanitizedUrlResult {
    data class Valid(val safeUrl: String) : SanitizedUrlResult()
    data class Rejected(val reason: String) : SanitizedUrlResult()
}

/**
 * Defends against injection attacks (Path Traversal, Query Parameter Pollution,
 * CRLF header injection, and SQL-like metacharacters) before making API requests.
 */
object ApiInputSanitizer {

    private val SAFE_IDENTIFIER_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")
    private val DANGEROUS_SEQUENCES = listOf("..", "\r", "\n", "\u0000", "'", "\"", ";", "--")

    /**
     * Validates an identifier (e.g., userId, accountId) against a strict allowlist.
     */
    fun validateIdentifier(input: String): Result<String> {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Input must not be empty."))
        }
        if (DANGEROUS_SEQUENCES.any { trimmed.contains(it) }) {
            return Result.failure(
                IllegalArgumentException("Rejected dangerous characters/sequences (path traversal, CRLF, or SQL metacharacters).")
            )
        }
        if (!SAFE_IDENTIFIER_REGEX.matches(trimmed)) {
            return Result.failure(
                IllegalArgumentException("Only alphanumeric, '-', and '_' (1..64 chars) are allowed.")
            )
        }
        return Result.success(trimmed)
    }

    /**
     * Builds an HTTPS [HttpUrl] using OkHttp's parameterized [HttpUrl.Builder]
     * instead of raw string concatenation, ensuring safe URL encoding.
     */
    fun buildSafeHttpsUrl(
        baseHttpsUrl: String,
        pathSegment: String,
        queryParams: Map<String, String> = emptyMap()
    ): SanitizedUrlResult {
        val base = baseHttpsUrl.toHttpUrlOrNull()
            ?: return SanitizedUrlResult.Rejected("Invalid base URL.")

        if (!base.isHttps) {
            return SanitizedUrlResult.Rejected("Only HTTPS base URLs are permitted.")
        }

        val validatedSegment = validateIdentifier(pathSegment).getOrElse { error ->
            return SanitizedUrlResult.Rejected(error.message ?: "Invalid path segment.")
        }

        val builder = base.newBuilder()
            .addPathSegment(validatedSegment)

        for ((key, value) in queryParams) {
            if (DANGEROUS_SEQUENCES.any { value.contains(it) }) {
                return SanitizedUrlResult.Rejected("Rejected unsafe query value for '$key'.")
            }
            builder.addQueryParameter(key, value.trim())
        }

        return SanitizedUrlResult.Valid(builder.build().toString())
    }
}
