package android.ai.mobilesecurity.device

/**
 * Sample security class intentionally NOT annotated with @Keep.
 * In `debug` builds, its full class and method names are visible at runtime.
 * In `release` builds with R8 enabled, R8 scrambles/renames them.
 */
class SensitiveSecurityAlgorithm {
    fun evaluateInternalRiskScore(baseScore: Int): Int {
        return (baseScore * 31) xor 0x5A
    }
}

/**
 * Runtime snapshot of R8 obfuscation status.
 */
data class ObfuscationStatus(
    val isObfuscated: Boolean,
    val observedClassName: String,
    val observedMethodNames: List<String>,
    val summary: String
)

/**
 * Inspects runtime class & method names via reflection to demonstrate
 * R8 code shrinking and obfuscation between `debug` and `release` builds.
 */
object R8ObfuscationInspector {

    private const val EXPECTED_UNOBFUSCATED_SIMPLE_NAME = "SensitiveSecurityAlgorithm"

    fun inspect(): ObfuscationStatus {
        val clazz = SensitiveSecurityAlgorithm::class.java
        val observedName = clazz.name
        val observedSimpleName = clazz.simpleName
        val methods = clazz.declaredMethods
            .map { it.name }
            .filterNot { it.startsWith("$") }
            .sorted()

        val isObfuscated = observedSimpleName != EXPECTED_UNOBFUSCATED_SIMPLE_NAME
        val summary = if (isObfuscated) {
            "R8 obfuscation is ACTIVE — class and method names are scrambled."
        } else {
            "R8 obfuscation is INACTIVE (Debug build) — original class & method names are exposed."
        }

        return ObfuscationStatus(
            isObfuscated = isObfuscated,
            observedClassName = observedName,
            observedMethodNames = methods,
            summary = summary
        )
    }
}
