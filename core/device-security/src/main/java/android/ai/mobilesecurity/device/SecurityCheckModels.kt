package android.ai.mobilesecurity.device

/**
 * Risk severity for an individual security check or the overall device posture.
 */
enum class RiskLevel {
    LOW,
    MEDIUM,
    HIGH
}

/**
 * Domain category for a device security check.
 */
enum class CheckCategory {
    ROOT,
    DEBUG_TAMPER,
    EMULATOR,
    INTEGRITY
}

/**
 * Outcome of a single runtime security check.
 *
 * @property id Stable identifier for the check (useful for analytics/testing).
 * @property title Human-readable check name.
 * @property category Security category this check belongs to.
 * @property passed True if no threat/anomaly was detected; false if a risk indicator was found.
 * @property riskLevel Severity if this check fails (or informational level).
 * @property details Technical evidence explaining what was inspected and observed.
 */
data class SecurityCheckResult(
    val id: String,
    val title: String,
    val category: CheckCategory,
    val passed: Boolean,
    val riskLevel: RiskLevel,
    val details: String
)

/**
 * Aggregated result of all device security checks.
 */
data class DeviceSecurityReport(
    val checks: List<SecurityCheckResult>,
    val overallRisk: RiskLevel,
    val isDeviceCompromised: Boolean,
    val summary: String
)
