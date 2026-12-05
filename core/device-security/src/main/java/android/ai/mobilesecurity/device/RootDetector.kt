package android.ai.mobilesecurity.device

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.provider.Settings
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Performs runtime device-environment checks to detect rooted devices,
 * attached debuggers, writable system partitions, and emulator environments.
 *
 * Note: Client-side root detection is a defense-in-depth signal, not an
 * unbreakable boundary. Pair it with Play Integrity API (Sub-task 1.2) and
 * backend enforcement for high-risk operations.
 */
class RootDetector(private val context: Context) {

    fun analyze(): DeviceSecurityReport {
        val checks = listOf(
            checkSuBinaries(),
            checkBuildTags(),
            checkSystemProperties(),
            checkRootPackages(),
            checkWritablePaths(),
            checkDebuggerAndDebuggable(),
            checkDeveloperOptionsAndAdb(),
            checkEmulatorEnvironment()
        )
        return aggregateReport(checks)
    }

    internal fun checkSuBinaries(): SecurityCheckResult {
        val foundPaths = SU_BINARY_PATHS.filter { path ->
            runCatching { File(path).exists() }.getOrDefault(false)
        }
        val passed = foundPaths.isEmpty()
        return SecurityCheckResult(
            id = "su_binaries",
            title = "SU / Magisk Binary Check",
            category = CheckCategory.ROOT,
            passed = passed,
            riskLevel = if (passed) RiskLevel.LOW else RiskLevel.HIGH,
            details = if (passed) {
                "Scanned ${SU_BINARY_PATHS.size} common su/Magisk paths; none found."
            } else {
                "Detected su/Magisk binary at: ${foundPaths.joinToString()}"
            }
        )
    }

    internal fun checkBuildTags(): SecurityCheckResult {
        val tags = Build.TAGS.orEmpty()
        val hasTestKeys = tags.contains("test-keys", ignoreCase = true)
        return SecurityCheckResult(
            id = "build_tags",
            title = "OS Build Tags (release-keys vs test-keys)",
            category = CheckCategory.ROOT,
            passed = !hasTestKeys,
            riskLevel = if (hasTestKeys) RiskLevel.HIGH else RiskLevel.LOW,
            details = "Build.TAGS = \"${tags.ifBlank { "unknown" }}\""
        )
    }

    internal fun checkSystemProperties(): SecurityCheckResult {
        val debuggableProp = readSystemProperty("ro.debuggable")
        val secureProp = readSystemProperty("ro.secure")
        val isSuspicious = debuggableProp == "1" || secureProp == "0"
        return SecurityCheckResult(
            id = "system_props",
            title = "Kernel System Properties",
            category = CheckCategory.ROOT,
            passed = !isSuspicious,
            riskLevel = if (isSuspicious) RiskLevel.HIGH else RiskLevel.LOW,
            details = "ro.debuggable=${debuggableProp ?: "unreadable"}, ro.secure=${secureProp ?: "unreadable"}"
        )
    }

    internal fun checkRootPackages(): SecurityCheckResult {
        val pm = context.packageManager
        val detected = KNOWN_ROOT_PACKAGES.filter { pkg -> isPackageInstalled(pm, pkg) }
        val passed = detected.isEmpty()
        return SecurityCheckResult(
            id = "root_packages",
            title = "Known Root / Hooking Packages",
            category = CheckCategory.ROOT,
            passed = passed,
            riskLevel = if (passed) RiskLevel.LOW else RiskLevel.HIGH,
            details = if (passed) {
                "Checked ${KNOWN_ROOT_PACKAGES.size} known root/Xposed packages; none visible."
            } else {
                "Detected packages: ${detected.joinToString()}"
            }
        )
    }

    internal fun checkWritablePaths(): SecurityCheckResult {
        val writable = READ_ONLY_PATHS.filter { path ->
            runCatching { File(path).canWrite() }.getOrDefault(false)
        }
        val passed = writable.isEmpty()
        return SecurityCheckResult(
            id = "writable_paths",
            title = "System Partition Write Check",
            category = CheckCategory.ROOT,
            passed = passed,
            riskLevel = if (passed) RiskLevel.LOW else RiskLevel.HIGH,
            details = if (passed) {
                "System directories are read-only to app process."
            } else {
                "Writable system paths detected: ${writable.joinToString()}"
            }
        )
    }

    internal fun checkDebuggerAndDebuggable(): SecurityCheckResult {
        val debuggerAttached = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        val isAppDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val passed = !debuggerAttached && !isAppDebuggable
        val risk = when {
            debuggerAttached -> RiskLevel.HIGH
            isAppDebuggable -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }
        return SecurityCheckResult(
            id = "debugger_check",
            title = "Debugger & Debuggable Flag",
            category = CheckCategory.DEBUG_TAMPER,
            passed = passed,
            riskLevel = risk,
            details = "debuggerAttached=$debuggerAttached, FLAG_DEBUGGABLE=$isAppDebuggable"
        )
    }

    internal fun checkDeveloperOptionsAndAdb(): SecurityCheckResult {
        val resolver = context.contentResolver
        val devOptionsOn = runCatching {
            Settings.Global.getInt(resolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        }.getOrDefault(false)
        val adbEnabled = runCatching {
            Settings.Global.getInt(resolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)

        val passed = !devOptionsOn && !adbEnabled
        return SecurityCheckResult(
            id = "dev_options_adb",
            title = "Developer Options & USB Debugging (ADB)",
            category = CheckCategory.DEBUG_TAMPER,
            passed = passed,
            riskLevel = if (passed) RiskLevel.LOW else RiskLevel.MEDIUM,
            details = "developerOptions=$devOptionsOn, usbDebuggingAdb=$adbEnabled"
        )
    }

    internal fun checkEmulatorEnvironment(): SecurityCheckResult {
        val indicators = buildList {
            if (Build.FINGERPRINT.startsWith("generic") ||
                Build.FINGERPRINT.startsWith("unknown") ||
                Build.FINGERPRINT.contains("emu", ignoreCase = true)
            ) add("fingerprint=${Build.FINGERPRINT}")
            if (Build.MODEL.contains("google_sdk") ||
                Build.MODEL.contains("Emulator", ignoreCase = true) ||
                Build.MODEL.contains("Android SDK built for", ignoreCase = true)
            ) add("model=${Build.MODEL}")
            if (Build.HARDWARE.contains("goldfish") ||
                Build.HARDWARE.contains("ranchu") ||
                Build.HARDWARE.contains("vbox86")
            ) add("hardware=${Build.HARDWARE}")
            if (Build.MANUFACTURER.contains("Genymotion", ignoreCase = true)) {
                add("manufacturer=${Build.MANUFACTURER}")
            }
            if (Build.PRODUCT.contains("sdk", ignoreCase = true) ||
                Build.PRODUCT.contains("emulator", ignoreCase = true)
            ) add("product=${Build.PRODUCT}")
        }
        val isEmulator = indicators.isNotEmpty()
        return SecurityCheckResult(
            id = "emulator_check",
            title = "Emulator Environment Heuristics",
            category = CheckCategory.EMULATOR,
            passed = !isEmulator,
            riskLevel = if (isEmulator) RiskLevel.MEDIUM else RiskLevel.LOW,
            details = if (isEmulator) {
                "Emulator indicators: ${indicators.joinToString("; ")}"
            } else {
                "Physical device indicators (${Build.MANUFACTURER} ${Build.MODEL})."
            }
        )
    }

    private fun isPackageInstalled(pm: PackageManager, packageName: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, 0)
            }
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    private fun readSystemProperty(key: String): String? {
        return runCatching {
            val process = Runtime.getRuntime().exec(arrayOf("getprop", key))
            BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                reader.readLine()?.trim()?.takeIf { it.isNotEmpty() }
            }
        }.getOrNull()
    }

    companion object {
        internal val SU_BINARY_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/su/bin/su",
            "/magisk/.core/bin/su"
        )

        internal val KNOWN_ROOT_PACKAGES = listOf(
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "de.robv.android.xposed.installer",
            "org.meowcat.edxposed.manager"
        )

        internal val READ_ONLY_PATHS = listOf(
            "/system",
            "/system/bin",
            "/system/sbin",
            "/system/xbin",
            "/vendor/bin",
            "/sbin"
        )

        /**
         * Aggregates individual check outcomes into an overall [DeviceSecurityReport].
         */
        fun aggregateReport(checks: List<SecurityCheckResult>): DeviceSecurityReport {
            val failedChecks = checks.filter { !it.passed }
            val highRiskFailed = failedChecks.any { it.riskLevel == RiskLevel.HIGH }
            val mediumRiskFailed = failedChecks.any { it.riskLevel == RiskLevel.MEDIUM }

            val overallRisk = when {
                highRiskFailed -> RiskLevel.HIGH
                mediumRiskFailed -> RiskLevel.MEDIUM
                else -> RiskLevel.LOW
            }

            val isCompromised = failedChecks.any {
                it.category == CheckCategory.ROOT && it.riskLevel == RiskLevel.HIGH
            }

            val summary = when {
                failedChecks.isEmpty() -> "All ${checks.size} device checks passed."
                isCompromised -> "${failedChecks.size} check(s) flagged — device shows root/tamper indicators."
                else -> "${failedChecks.size} informational/medium warning(s) (e.g., debug build or emulator)."
            }

            return DeviceSecurityReport(
                checks = checks,
                overallRisk = overallRisk,
                isDeviceCompromised = isCompromised,
                summary = summary
            )
        }
    }
}
