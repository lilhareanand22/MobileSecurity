package android.ai.mobilesecurity.ui.network

import android.ai.mobilesecurity.network.ApiInputSanitizer
import android.ai.mobilesecurity.network.CertificatePinningTester
import android.ai.mobilesecurity.network.HeaderLogRedactor
import android.ai.mobilesecurity.network.OfflineReplaySummary
import android.ai.mobilesecurity.network.PinningTestResult
import android.ai.mobilesecurity.network.SanitizedUrlResult
import android.ai.mobilesecurity.network.SecureOfflineQueue
import android.ai.mobilesecurity.network.TlsSecurityTester
import android.ai.mobilesecurity.network.TlsTestResult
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Https
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
fun NetworkSecurityScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val tlsTester = remember { TlsSecurityTester() }
    val pinningTester = remember { CertificatePinningTester() }
    val offlineQueue = remember(context) { SecureOfflineQueue(context.applicationContext) }
    val cleartextBlockedByOs = remember { tlsTester.isCleartextBlockedByOs() }

    var cleartextResult by remember { mutableStateOf<TlsTestResult?>(null) }
    var httpsResult by remember { mutableStateOf<TlsTestResult?>(null) }
    var isTestingCleartext by remember { mutableStateOf(false) }
    var isTestingHttps by remember { mutableStateOf(false) }

    var validPinResult by remember { mutableStateOf<PinningTestResult?>(null) }
    var mismatchedPinResult by remember { mutableStateOf<PinningTestResult?>(null) }
    var isTestingValidPin by remember { mutableStateOf(false) }
    var isTestingMismatchedPin by remember { mutableStateOf(false) }

    var apiInput by remember { mutableStateOf("user_42") }
    var sanitizedUrlResult by remember { mutableStateOf<SanitizedUrlResult?>(null) }
    var redactedHeadersPreview by remember { mutableStateOf<String?>(null) }

    var pendingOfflineCount by remember { mutableIntStateOf(0) }
    var rawQueuePreview by remember { mutableStateOf<String?>(null) }
    var replaySummary by remember { mutableStateOf<OfflineReplaySummary?>(null) }

    fun refreshOfflineState() {
        scope.launch {
            val (count, raw) = withContext(Dispatchers.IO) {
                offlineQueue.getPendingCount() to offlineQueue.readRawEncryptedBlob()
            }
            pendingOfflineCount = count
            rawQueuePreview = raw?.let { if (it.length > 72) "${it.take(72)}..." else it }
        }
    }

    LaunchedEffect(Unit) {
        refreshOfflineState()
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                )
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(imageVector = Icons.Filled.Https, contentDescription = null)
                        Text(
                            text = "Network Security Policy",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "OS Cleartext Blocked: $cleartextBlockedByOs\nTrust Anchors: System CAs only\nOkHttp: RESTRICTED_TLS / MODERN_TLS (TLS 1.2+)",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }

        item {
            Text(
                text = "2.1 Transport Layer Security (TLS)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item {
            TlsActionCard(
                title = "Test Cleartext HTTP (Should Be Blocked)",
                description = "Attempts http://example.com. Both Android Network Security Config and OkHttp should reject it with UnknownServiceException.",
                buttonLabel = "Test HTTP",
                isLoading = isTestingCleartext,
                result = cleartextResult,
                isOutlined = true,
                onClick = {
                    if (isTestingCleartext) return@TlsActionCard
                    scope.launch {
                        isTestingCleartext = true
                        cleartextResult = withContext(Dispatchers.IO) {
                            tlsTester.testCleartextBlocked()
                        }
                        isTestingCleartext = false
                    }
                }
            )
        }

        item {
            TlsActionCard(
                title = "Test HTTPS (TLS 1.2 / 1.3 Handshake)",
                description = "Connects to https://example.com and inspects the negotiated TLS version and AEAD cipher suite.",
                buttonLabel = "Test HTTPS",
                isLoading = isTestingHttps,
                result = httpsResult,
                isOutlined = false,
                onClick = {
                    if (isTestingHttps) return@TlsActionCard
                    scope.launch {
                        isTestingHttps = true
                        httpsResult = withContext(Dispatchers.IO) {
                            tlsTester.testHttpsTlsConnection()
                        }
                        isTestingHttps = false
                    }
                }
            )
        }

        item {
            Text(
                text = "2.2 Certificate Pinning (MITM Defense)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            PinningActionCard(
                title = "Valid SPKI Pin (Should Succeed)",
                description = "Extracts example.com's live SPKI SHA-256 hash and enforces it via OkHttp CertificatePinner.",
                buttonLabel = "Valid Pin",
                isLoading = isTestingValidPin,
                result = validPinResult,
                isOutlined = false,
                onClick = {
                    if (isTestingValidPin) return@PinningActionCard
                    scope.launch {
                        isTestingValidPin = true
                        validPinResult = withContext(Dispatchers.IO) {
                            pinningTester.testValidPin()
                        }
                        isTestingValidPin = false
                    }
                }
            )
        }

        item {
            PinningActionCard(
                title = "Mismatched Pin (Simulates MITM)",
                description = "Configures an invalid SHA-256 pin to simulate a rogue/proxy cert. Expects SSLPeerUnverifiedException.",
                buttonLabel = "Wrong Pin",
                isLoading = isTestingMismatchedPin,
                result = mismatchedPinResult,
                isOutlined = true,
                onClick = {
                    if (isTestingMismatchedPin) return@PinningActionCard
                    scope.launch {
                        isTestingMismatchedPin = true
                        mismatchedPinResult = withContext(Dispatchers.IO) {
                            pinningTester.testMismatchedPin()
                        }
                        isTestingMismatchedPin = false
                    }
                }
            )
        }

        item {
            Text(
                text = "2.3 API Security (Sanitization & Log Redaction)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            ApiSecurityCard(
                input = apiInput,
                onInputChange = { apiInput = it },
                urlResult = sanitizedUrlResult,
                redactedHeaders = redactedHeadersPreview,
                onValidateAndBuild = {
                    val result = ApiInputSanitizer.buildSafeHttpsUrl(
                        baseHttpsUrl = "https://api.example.com/v1/users",
                        pathSegment = apiInput,
                        queryParams = mapOf("filter" to "active")
                    )
                    sanitizedUrlResult = result
                    redactedHeadersPreview = if (result is SanitizedUrlResult.Valid) {
                        HeaderLogRedactor.formatRedactedMap(
                            mapOf(
                                "Accept" to "application/json",
                                "Cache-Control" to "no-store",
                                "Authorization" to "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.demo"
                            )
                        )
                    } else {
                        null
                    }
                }
            )
        }

        item {
            Text(
                text = "2.4 Secure Offline Operations",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            OfflineQueueCard(
                pendingCount = pendingOfflineCount,
                rawEncryptedPreview = rawQueuePreview,
                replaySummary = replaySummary,
                onEnqueue = {
                    scope.launch {
                        withContext(Dispatchers.IO) {
                            offlineQueue.enqueue(
                                endpointPath = "/v1/notes/sync",
                                payloadJson = "{\"note\":\"encrypted-offline-item\"}"
                            )
                        }
                        replaySummary = null
                        refreshOfflineState()
                    }
                },
                onReplay = {
                    scope.launch {
                        replaySummary = withContext(Dispatchers.IO) {
                            offlineQueue.replayAll(hasFreshAuthToken = true)
                        }
                        refreshOfflineState()
                    }
                },
                onClear = {
                    scope.launch {
                        withContext(Dispatchers.IO) { offlineQueue.clear() }
                        replaySummary = null
                        refreshOfflineState()
                    }
                }
            )
        }
    }
}

@Composable
private fun TlsActionCard(
    title: String,
    description: String,
    buttonLabel: String,
    isLoading: Boolean,
    result: TlsTestResult?,
    isOutlined: Boolean,
    onClick: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.size(8.dp))
                if (isOutlined) {
                    OutlinedButton(onClick = onClick, enabled = !isLoading) {
                        if (isLoading) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Text(buttonLabel)
                        }
                    }
                } else {
                    Button(onClick = onClick, enabled = !isLoading) {
                        if (isLoading) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Text(buttonLabel)
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (result != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = if (result.passed) Icons.Filled.CheckCircle else Icons.Filled.Error,
                        contentDescription = null,
                        tint = if (result.passed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = result.details,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (result.passed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                    )
                }
            }
        }
    }
}

@Composable
private fun PinningActionCard(
    title: String,
    description: String,
    buttonLabel: String,
    isLoading: Boolean,
    result: PinningTestResult?,
    isOutlined: Boolean,
    onClick: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.size(8.dp))
                if (isOutlined) {
                    OutlinedButton(onClick = onClick, enabled = !isLoading) {
                        if (isLoading) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Text(buttonLabel)
                        }
                    }
                } else {
                    Button(onClick = onClick, enabled = !isLoading) {
                        if (isLoading) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Text(buttonLabel)
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (result != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = if (result.passed) Icons.Filled.CheckCircle else Icons.Filled.Error,
                        contentDescription = null,
                        tint = if (result.passed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = result.details,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (result.passed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                    )
                }
            }
        }
    }
}

@Composable
private fun ApiSecurityCard(
    input: String,
    onInputChange: (String) -> Unit,
    urlResult: SanitizedUrlResult?,
    redactedHeaders: String?,
    onValidateAndBuild: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = "Input Validation & Header Redaction",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Try a valid ID (user_42) or an injection payload (../admin or user' OR '1'='1).",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = input,
                onValueChange = onInputChange,
                label = { Text("User ID path segment") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onValidateAndBuild) {
                    Text("Validate & Build")
                }
                TextButton(onClick = { onInputChange("../admin;drop") }) {
                    Text("Try Injection")
                }
                TextButton(onClick = { onInputChange("user_42") }) {
                    Text("Reset")
                }
            }
            when (urlResult) {
                is SanitizedUrlResult.Valid -> {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Safe URL: ${urlResult.safeUrl}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    if (redactedHeaders != null) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Redacted Log Headers:\n$redactedHeaders",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                is SanitizedUrlResult.Rejected -> {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Blocked: ${urlResult.reason}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                null -> Unit
            }
        }
    }
}

@Composable
private fun OfflineQueueCard(
    pendingCount: Int,
    rawEncryptedPreview: String?,
    replaySummary: OfflineReplaySummary?,
    onEnqueue: () -> Unit,
    onReplay: () -> Unit,
    onClear: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = "Encrypted Offline Queue (Pending: $pendingCount)",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Queues pending API payloads encrypted with AES-256-GCM (Keystore) + 15m TTL, without storing auth tokens on disk.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onEnqueue) {
                    Text("Queue Offline")
                }
                OutlinedButton(onClick = onReplay, enabled = pendingCount > 0) {
                    Text("Replay Online")
                }
                TextButton(onClick = onClear, enabled = pendingCount > 0) {
                    Text("Clear")
                }
            }
            if (rawEncryptedPreview != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Encrypted on disk:\n$rawEncryptedPreview",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (replaySummary != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = replaySummary.blockedReason ?: replaySummary.details,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (replaySummary.blockedReason != null) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.primary
                    }
                )
            }
        }
    }
}
