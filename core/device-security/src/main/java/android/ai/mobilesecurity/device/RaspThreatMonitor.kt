package android.ai.mobilesecurity.device

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import app.talsec.rasp.security.api.Talsec
import app.talsec.rasp.security.api.TalsecConfig
import app.talsec.rasp.security.api.ThreatListener
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Threat categories reported by freeRASP (Talsec).
 */
enum class RaspThreatType(val label: String, val description: String) {
    PRIVILEGED_ACCESS("Root / Privileged Access", "su, Magisk, or KernelSU indicators detected"),
    DEBUGGER("Debugger Attached", "JDWP or native debugger detected"),
    SIMULATOR("Emulator / Simulator", "Running inside an Android emulator or virtualized environment"),
    HOOKS("Hooking Framework", "Frida, Xposed, or runtime hooking detected"),
    APP_INTEGRITY("App Integrity / Tamper", "APK signature mismatch or repackaging detected"),
    UNOFFICIAL_STORE("Unofficial Store", "App not installed from Google Play or an allowed store"),
    OBFUSCATION("Obfuscation Issue", "Missing or weakened R8/ProGuard obfuscation"),
    DEVICE_BINDING("Device Binding", "Device binding check failed"),
    BOOTLOADER("Unlocked Bootloader", "Device bootloader appears unlocked"),
    AUTOMATION("UI Automation", "Automated framework or clicker detected")
}

/**
 * Snapshot of live freeRASP monitoring state for UI and policy enforcement.
 */
data class RaspReport(
    val isInitialized: Boolean = false,
    val allChecksFinished: Boolean = false,
    val detectedThreats: Set<RaspThreatType> = emptySet(),
    val signingCertBase64: String = "",
    val initError: String? = null
)

/**
 * Integrates Talsec freeRASP into the Device Security module.
 *
 * Call [start] once from [android.app.Application.onCreate] so runtime protection
 * begins before any UI or sensitive operation runs.
 */
object RaspThreatMonitor {

    private val started = AtomicBoolean(false)
    private val _report = MutableStateFlow(RaspReport())
    val report: StateFlow<RaspReport> = _report.asStateFlow()

    private var registeredListener: ThreatListener? = null

    /**
     * Initializes freeRASP with [TalsecConfig] and registers [ThreatListener].
     *
     * Note for production: pass your hardcoded release keystore SHA-256 Base64 hash in
     * [expectedSigningHashesBase64] instead of reading it dynamically at runtime.
     */
    fun start(
        context: Context,
        isProd: Boolean,
        expectedSigningHashesBase64: Array<String>? = null,
        watcherMail: String = "security@example.com"
    ) {
        if (!started.compareAndSet(false, true)) return

        val appContext = context.applicationContext
        val signingHashes = expectedSigningHashesBase64?.takeIf { it.isNotEmpty() }
            ?: readSigningCertSha256Base64(appContext)

        _report.update {
            it.copy(
                isInitialized = true,
                signingCertBase64 = signingHashes.firstOrNull().orEmpty()
            )
        }

        val threatDetected = object : ThreatListener.ThreatDetected() {
            override fun onPrivilegedAccess() = recordThreat(RaspThreatType.PRIVILEGED_ACCESS)
            override fun onDebug() = recordThreat(RaspThreatType.DEBUGGER)
            override fun onSimulator() = recordThreat(RaspThreatType.SIMULATOR)
            override fun onHooks() = recordThreat(RaspThreatType.HOOKS)
            override fun onAppIntegrity() = recordThreat(RaspThreatType.APP_INTEGRITY)
            override fun onUnofficialStore() = recordThreat(RaspThreatType.UNOFFICIAL_STORE)
            override fun onObfuscationIssues() = recordThreat(RaspThreatType.OBFUSCATION)
            override fun onDeviceBinding() = recordThreat(RaspThreatType.DEVICE_BINDING)
            override fun onBootloader() = recordThreat(RaspThreatType.BOOTLOADER)
            override fun onAutomation() = recordThreat(RaspThreatType.AUTOMATION)
        }

        val executionState = object : ThreatListener.RaspExecutionState() {
            override fun onAllChecksFinished() {
                _report.update { it.copy(allChecksFinished = true) }
            }
        }

        try {
            val listener = ThreatListener(threatDetected, null, executionState)
            listener.registerListener(appContext)
            registeredListener = listener

            val config = TalsecConfig.Builder(appContext.packageName, signingHashes)
                .watcherMail(watcherMail)
                .prod(isProd)
                .killOnBypass(false)
                .build()

            Talsec.start(appContext, config)
        } catch (e: Exception) {
            _report.update {
                it.copy(initError = e.message ?: "Failed to initialize freeRASP")
            }
        }
    }

    private fun recordThreat(threat: RaspThreatType) {
        _report.update { current ->
            current.copy(detectedThreats = current.detectedThreats + threat)
        }
    }

    @Suppress("DEPRECATION")
    private fun readSigningCertSha256Base64(context: Context): Array<String> {
        return try {
            val pm = context.packageManager
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pkgInfo = pm.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
                val signingInfo = pkgInfo.signingInfo ?: return emptyArray()
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
            } ?: return emptyArray()

            val digest = MessageDigest.getInstance("SHA-256")
            signatures.map { sig ->
                val hash = digest.digest(sig.toByteArray())
                Base64.encodeToString(hash, Base64.NO_WRAP)
            }.toTypedArray()
        } catch (_: Exception) {
            emptyArray()
        }
    }
}
