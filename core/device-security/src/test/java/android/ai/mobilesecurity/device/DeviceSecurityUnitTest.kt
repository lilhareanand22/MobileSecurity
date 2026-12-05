package android.ai.mobilesecurity.device

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceSecurityUnitTest {

    @Test
    fun `aggregateReport returns LOW risk when all checks pass`() {
        val checks = listOf(
            SecurityCheckResult("su", "SU", CheckCategory.ROOT, passed = true, RiskLevel.LOW, "ok"),
            SecurityCheckResult("adb", "ADB", CheckCategory.DEBUG_TAMPER, passed = true, RiskLevel.LOW, "ok")
        )

        val report = RootDetector.aggregateReport(checks)

        assertEquals(RiskLevel.LOW, report.overallRisk)
        assertFalse(report.isDeviceCompromised)
    }

    @Test
    fun `aggregateReport returns MEDIUM risk and not compromised for emulator or ADB warning`() {
        val checks = listOf(
            SecurityCheckResult("su", "SU", CheckCategory.ROOT, passed = true, RiskLevel.LOW, "ok"),
            SecurityCheckResult("emu", "Emulator", CheckCategory.EMULATOR, passed = false, RiskLevel.MEDIUM, "emu")
        )

        val report = RootDetector.aggregateReport(checks)

        assertEquals(RiskLevel.MEDIUM, report.overallRisk)
        assertFalse(report.isDeviceCompromised)
    }

    @Test
    fun `aggregateReport returns HIGH risk and compromised when ROOT check fails`() {
        val checks = listOf(
            SecurityCheckResult("su", "SU", CheckCategory.ROOT, passed = false, RiskLevel.HIGH, "found"),
            SecurityCheckResult("emu", "Emulator", CheckCategory.EMULATOR, passed = true, RiskLevel.LOW, "ok")
        )

        val report = RootDetector.aggregateReport(checks)

        assertEquals(RiskLevel.HIGH, report.overallRisk)
        assertTrue(report.isDeviceCompromised)
    }

    @Test
    fun `generateNonce returns unique URL-safe Base64 strings`() {
        val nonce1 = AppIntegrityChecker.generateNonce()
        val nonce2 = AppIntegrityChecker.generateNonce()

        assertTrue(nonce1.length >= 32)
        assertNotEquals(nonce1, nonce2)
        assertFalse(nonce1.contains("+"))
        assertFalse(nonce1.contains("/"))
        assertFalse(nonce1.contains("="))
    }

    @Test
    fun `R8ObfuscationInspector reports unobfuscated in unit test JVM`() {
        val status = R8ObfuscationInspector.inspect()

        assertFalse(status.isObfuscated)
        assertTrue(status.observedClassName.endsWith("SensitiveSecurityAlgorithm"))
    }
}
