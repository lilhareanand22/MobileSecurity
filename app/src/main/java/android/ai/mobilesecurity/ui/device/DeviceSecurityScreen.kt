package android.ai.mobilesecurity.ui.device

import android.ai.mobilesecurity.device.AppIntegrityChecker
import android.ai.mobilesecurity.device.DeviceSecureStorage
import android.ai.mobilesecurity.device.DeviceSecurityReport
import android.ai.mobilesecurity.device.ObfuscationStatus
import android.ai.mobilesecurity.device.PlayIntegrityResult
import android.ai.mobilesecurity.device.R8ObfuscationInspector
import android.ai.mobilesecurity.device.RaspReport
import android.ai.mobilesecurity.device.RaspThreatMonitor
import android.ai.mobilesecurity.device.RiskLevel
import android.ai.mobilesecurity.device.RootDetector
import android.ai.mobilesecurity.device.SecurityCheckResult
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun DeviceSecurityScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val detector = remember(context) { RootDetector(context.applicationContext) }
    val integrityChecker = remember(context) { AppIntegrityChecker(context.applicationContext) }
    val secureStorage = remember(context) { DeviceSecureStorage(context.applicationContext) }
    var report by remember { mutableStateOf<DeviceSecurityReport?>(null) }
    var integrityChecks by remember { mutableStateOf<List<SecurityCheckResult>>(emptyList()) }
    var playIntegrityResult by remember { mutableStateOf<PlayIntegrityResult?>(null) }
    var isRequestingPlayIntegrity by remember { mutableStateOf(false) }

    var secretInput by remember { mutableStateOf("device-binding-token-9f8a") }
    var hardwareLevel by remember { mutableStateOf("Checking...") }
    var rawStoredCiphertext by remember { mutableStateOf<String?>(null) }
    var decryptedSecret by remember { mutableStateOf<String?>(null) }
    val obfuscationStatus = remember { R8ObfuscationInspector.inspect() }
    val raspReport by RaspThreatMonitor.report.collectAsState()

    fun runScan() {
        scope.launch {
            val (rootReport, localIntegrity) = withContext(Dispatchers.IO) {
                detector.analyze() to integrityChecker.analyzeLocalIntegrity()
            }
            report = rootReport
            integrityChecks = localIntegrity
        }
    }

    fun requestPlayIntegrity() {
        if (isRequestingPlayIntegrity) return
        scope.launch {
            isRequestingPlayIntegrity = true
            playIntegrityResult = integrityChecker.requestPlayIntegrityToken()
            isRequestingPlayIntegrity = false
        }
    }

    LaunchedEffect(Unit) {
        runScan()
        withContext(Dispatchers.IO) {
            hardwareLevel = secureStorage.getKeySecurityLevel()
            rawStoredCiphertext = secureStorage.readRawCiphertext(DEMO_SECRET_KEY)
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            RiskSummaryCard(
                report = report,
                onRescan = { runScan() }
            )
        }

        item {
            Text(
                text = "1.1 Root & Environment Checks",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        report?.let { currentReport ->
            items(currentReport.checks, key = { it.id }) { check ->
                SecurityCheckCard(check = check)
            }
        }

        item {
            Text(
                text = "1.2 App Integrity & Tamper Checks",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        items(integrityChecks, key = { it.id }) { check ->
            SecurityCheckCard(check = check)
        }

        item {
            PlayIntegrityCard(
                isLoading = isRequestingPlayIntegrity,
                result = playIntegrityResult,
                onRequestToken = { requestPlayIntegrity() }
            )
        }

        item {
            Text(
                text = "1.3 Device-Bound Secure Local Storage",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            DeviceSecureStorageCard(
                hardwareLevel = hardwareLevel,
                secretInput = secretInput,
                onSecretInputChange = { secretInput = it },
                rawCiphertext = rawStoredCiphertext,
                decryptedText = decryptedSecret,
                onEncryptSave = {
                    scope.launch {
                        val snapshot = withContext(Dispatchers.IO) {
                            secureStorage.saveSecret(DEMO_SECRET_KEY, secretInput)
                        }
                        hardwareLevel = snapshot.hardwareBackedLevel
                        rawStoredCiphertext = snapshot.rawCiphertextBase64
                        decryptedSecret = null
                    }
                },
                onDecryptRead = {
                    scope.launch {
                        decryptedSecret = withContext(Dispatchers.IO) {
                            secureStorage.readSecret(DEMO_SECRET_KEY) ?: "(none stored)"
                        }
                    }
                },
                onClear = {
                    scope.launch {
                        withContext(Dispatchers.IO) { secureStorage.clearSecret(DEMO_SECRET_KEY) }
                        rawStoredCiphertext = null
                        decryptedSecret = null
                    }
                }
            )
        }

        item {
            Text(
                text = "1.4 Code Obfuscation (R8)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            R8ObfuscationCard(status = obfuscationStatus)
        }

        item {
            Text(
                text = "1.5 Runtime Protection (freeRASP)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            FreeRaspCard(report = raspReport)
        }
    }
}

@Composable
private fun RiskSummaryCard(
    report: DeviceSecurityReport?,
    onRescan: () -> Unit
) {
    val containerColor = when (report?.overallRisk) {
        RiskLevel.HIGH -> MaterialTheme.colorScheme.errorContainer
        RiskLevel.MEDIUM -> MaterialTheme.colorScheme.tertiaryContainer
        RiskLevel.LOW, null -> MaterialTheme.colorScheme.primaryContainer
    }
    val contentColor = when (report?.overallRisk) {
        RiskLevel.HIGH -> MaterialTheme.colorScheme.onErrorContainer
        RiskLevel.MEDIUM -> MaterialTheme.colorScheme.onTertiaryContainer
        RiskLevel.LOW, null -> MaterialTheme.colorScheme.onPrimaryContainer
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = containerColor,
            contentColor = contentColor
        )
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Device Posture: ${report?.overallRisk?.name ?: "SCANNING"}",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold
                )
                Button(onClick = onRescan) {
                    Icon(
                        imageVector = Icons.Filled.Refresh,
                        contentDescription = "Rescan",
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.size(6.dp))
                    Text("Scan")
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = report?.summary ?: "Running runtime device checks...",
                style = MaterialTheme.typography.bodyMedium
            )
        }
    }
}

@Composable
private fun SecurityCheckCard(check: SecurityCheckResult) {
    val icon = when {
        check.passed -> Icons.Filled.CheckCircle
        check.riskLevel == RiskLevel.HIGH -> Icons.Filled.Error
        else -> Icons.Filled.Warning
    }
    val iconTint = when {
        check.passed -> MaterialTheme.colorScheme.primary
        check.riskLevel == RiskLevel.HIGH -> MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.tertiary
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = if (check.passed) "Passed" else "Flagged",
                tint = iconTint,
                modifier = Modifier.padding(top = 2.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = check.title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f)
                    )
                    Surface(
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.secondaryContainer
                    ) {
                        Text(
                            text = "${check.category.name} • ${check.riskLevel.name}",
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = check.details,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun PlayIntegrityCard(
    isLoading: Boolean,
    result: PlayIntegrityResult?,
    onRequestToken: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Filled.VerifiedUser,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "Google Play Integrity API",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                OutlinedButton(
                    onClick = onRequestToken,
                    enabled = !isLoading
                ) {
                    if (isLoading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Text("Request Token")
                    }
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            when (result) {
                null -> Text(
                    text = "Tap 'Request Token' to request a signed Play Integrity JWE token using a cryptographic nonce.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                is PlayIntegrityResult.Success -> Text(
                    text = "Token received (${result.tokenLength} chars): ${result.tokenPreview}\nNonce: ${result.nonceUsed.take(16)}...\nSend this token to your backend to decrypt & verify verdict.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
                is PlayIntegrityResult.Failed -> Text(
                    text = "Play Integrity response: ${result.message}\nNote: ${result.hint}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

private const val DEMO_SECRET_KEY = "demo_device_bound_secret"

@Composable
private fun DeviceSecureStorageCard(
    hardwareLevel: String,
    secretInput: String,
    onSecretInputChange: (String) -> Unit,
    rawCiphertext: String?,
    decryptedText: String?,
    onEncryptSave: () -> Unit,
    onDecryptRead: () -> Unit,
    onClear: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Key,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Android Keystore (AES-256-GCM)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Key Backing: $hardwareLevel",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = secretInput,
                onValueChange = onSecretInputChange,
                label = { Text("Device-bound secret") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onEncryptSave, enabled = secretInput.isNotBlank()) {
                    Text("Encrypt & Save")
                }
                OutlinedButton(onClick = onDecryptRead) {
                    Text("Decrypt")
                }
                TextButton(onClick = onClear) {
                    Text("Clear")
                }
            }
            if (rawCiphertext != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Stored in SharedPreferences (IV + Ciphertext + GCM Tag):\n$rawCiphertext",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (decryptedText != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Decrypted output: $decryptedText",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}

@Composable
private fun R8ObfuscationCard(status: ObfuscationStatus) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Code,
                    contentDescription = null,
                    tint = if (status.isObfuscated) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.tertiary
                    }
                )
                Text(
                    text = if (status.isObfuscated) "R8 Obfuscation: ACTIVE" else "R8 Obfuscation: INACTIVE (Debug)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = status.summary,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Runtime class: ${status.observedClassName}\nMethods: ${status.observedMethodNames.joinToString()}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun FreeRaspCard(report: RaspReport) {
    val hasThreats = report.detectedThreats.isNotEmpty()
    val statusText = when {
        report.initError != null -> "freeRASP Error: ${report.initError}"
        !report.isInitialized -> "freeRASP: Not Initialized"
        hasThreats -> "freeRASP: ${report.detectedThreats.size} Threat(s) Detected"
        report.allChecksFinished -> "freeRASP: Protected (0 Threats)"
        else -> "freeRASP: Running Initial Checks..."
    }
    val statusIcon = when {
        report.initError != null || hasThreats -> Icons.Filled.Warning
        else -> Icons.Filled.VerifiedUser
    }
    val iconTint = when {
        report.initError != null || hasThreats -> MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.primary
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = statusIcon,
                    contentDescription = null,
                    tint = iconTint
                )
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            if (hasThreats) {
                report.detectedThreats.forEach { threat ->
                    Text(
                        text = "• ${threat.label}: ${threat.description}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            } else {
                Text(
                    text = "Monitors root, Frida/Xposed hooks, debuggers, emulators, and APK repackaging in real time via ThreatListener.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (report.signingCertBase64.isNotEmpty()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Signing SHA-256 (Base64): ${report.signingCertBase64}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
