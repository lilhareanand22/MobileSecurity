package android.ai.mobilesecurity.ui.data

import android.ai.mobilesecurity.data.BiometricAuthResult
import android.ai.mobilesecurity.data.EncryptedDataRepository
import android.ai.mobilesecurity.data.EphemeralSecret
import android.ai.mobilesecurity.data.KeyMetadata
import android.ai.mobilesecurity.data.KeystoreManager
import android.ai.mobilesecurity.data.PiiMasker
import android.ai.mobilesecurity.data.SensitiveDataHelper
import android.ai.mobilesecurity.data.TtlEphemeralCache
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.ScreenshotMonitor
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun DataSecurityScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()
    val keystoreManager = remember(context) { KeystoreManager(context.applicationContext) }
    val encryptedRepo = remember(context) { EncryptedDataRepository(context.applicationContext, keystoreManager) }

    var keyMetadata by remember { mutableStateOf<KeyMetadata?>(null) }
    var biometricStatus by remember { mutableStateOf("Checking...") }
    var biometricResult by remember { mutableStateOf<BiometricAuthResult?>(null) }

    var vaultInput by remember { mutableStateOf("Account: 4111-XXXX-9999 | PIN: 8421") }
    var vaultCiphertext by remember { mutableStateOf<String?>(null) }
    var vaultDecrypted by remember { mutableStateOf<String?>(null) }

    var flagSecureEnabled by remember {
        mutableStateOf(activity?.let { SensitiveDataHelper.isScreenCaptureBlocked(it) } ?: false)
    }
    var clipboardMessage by remember { mutableStateOf<String?>(null) }

    val ttlCache = remember { TtlEphemeralCache<String>(defaultTtlMs = 5_000L) }
    var zeroingResult by remember { mutableStateOf<String?>(null) }
    var ttlStatus by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            keyMetadata = keystoreManager.inspectStandardKey()
            biometricStatus = keystoreManager.getBiometricCapabilityStatus()
            vaultCiphertext = encryptedRepo.readRawCiphertextBase64(DEMO_VAULT_RECORD_ID)
        }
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
                        Icon(imageVector = Icons.Filled.Lock, contentDescription = null)
                        Text(
                            text = "Data Security Controls",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Keystore Backing: ${keyMetadata?.securityLevel ?: "Inspecting..."}\nStrongBox Feature: ${keyMetadata?.deviceHasStrongBox ?: false}",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }

        item {
            Text(
                text = "3.1 Secure Key Management & Biometric Step-Up",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Fingerprint,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "Biometric CryptoObject Step-Up",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Status: $biometricStatus\nUses AUTH_BIOMETRIC_STRONG + invalidatedByBiometricEnrollment(true) so TEE physically gates cipher access.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Button(
                        onClick = {
                            if (activity != null) {
                                keystoreManager.authenticateWithCryptoObject(activity) { result ->
                                    biometricResult = result
                                }
                            } else {
                                biometricResult = BiometricAuthResult.UnavailableOrFailed(
                                    "Host context is not a FragmentActivity."
                                )
                            }
                        }
                    ) {
                        Text("Authenticate & Unlock Key")
                    }

                    when (val result = biometricResult) {
                        is BiometricAuthResult.Unlocked -> {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = result.details,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        is BiometricAuthResult.UnavailableOrFailed -> {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = result.reason,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                        null -> Unit
                    }
                }
            }
        }

        item {
            Text(
                text = "3.2 Encryption at Rest (Private File Vault)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            EncryptedVaultCard(
                input = vaultInput,
                onInputChange = { vaultInput = it },
                rawCiphertext = vaultCiphertext,
                decryptedText = vaultDecrypted,
                onEncryptFile = {
                    scope.launch {
                        val snapshot = withContext(Dispatchers.IO) {
                            encryptedRepo.writeEncryptedRecord(DEMO_VAULT_RECORD_ID, vaultInput)
                        }
                        vaultCiphertext = snapshot.rawCiphertextBase64
                        vaultDecrypted = null
                    }
                },
                onDecryptFile = {
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            encryptedRepo.readDecryptedRecord(DEMO_VAULT_RECORD_ID)
                        }
                        vaultDecrypted = res.getOrElse { "Error: ${it.message}" }
                    }
                },
                onDeleteFile = {
                    scope.launch {
                        withContext(Dispatchers.IO) { encryptedRepo.deleteRecord(DEMO_VAULT_RECORD_ID) }
                        vaultCiphertext = null
                        vaultDecrypted = null
                    }
                }
            )
        }

        item {
            Text(
                text = "3.3 Sensitive Data Handling",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            SensitiveDataCard(
                flagSecureEnabled = flagSecureEnabled,
                onFlagSecureToggle = { enabled ->
                    if (activity != null) {
                        SensitiveDataHelper.setScreenCaptureBlocked(activity, enabled)
                        flagSecureEnabled = SensitiveDataHelper.isScreenCaptureBlocked(activity)
                    }
                },
                clipboardMessage = clipboardMessage,
                onCopySensitive = {
                    clipboardMessage = SensitiveDataHelper.copySensitiveToClipboard(
                        context = context,
                        label = "One-Time Secret",
                        secretValue = "OTP-482910"
                    )
                }
            )
        }

        item {
            Text(
                text = "3.4 Data Minimization (Zeroing & TTL)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 8.dp)
            )
        }

        item {
            DataMinimizationCard(
                zeroingResult = zeroingResult,
                ttlStatus = ttlStatus,
                onTestZeroing = {
                    val buffer = "S3cr3tPIN".toCharArray()
                    val lengthUsed = EphemeralSecret.useAndZero(buffer) { chars -> chars.size }
                    val allZeroed = buffer.all { it == '\u0000' }
                    zeroingResult = "Processed $lengthUsed chars; buffer wiped in RAM: allZeroed=$allZeroed"
                },
                onStoreTtl = {
                    ttlCache.put("ephemeral_otp", "OTP-9912")
                    ttlStatus = "Stored 'OTP-9912' with 5s TTL. Tap 'Read Cache' now vs after 5s."
                },
                onReadTtl = {
                    val value = ttlCache.get("ephemeral_otp")
                    ttlStatus = if (value != null) {
                        "Cache HIT: $value (still within 5s TTL)"
                    } else {
                        "Cache MISS: Expired & auto-purged!"
                    }
                }
            )
        }
    }
}

private const val DEMO_VAULT_RECORD_ID = "vault_record"

@Composable
private fun EncryptedVaultCard(
    input: String,
    onInputChange: (String) -> Unit,
    rawCiphertext: String?,
    decryptedText: String?,
    onEncryptFile: () -> Unit,
    onDecryptFile: () -> Unit,
    onDeleteFile: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Storage,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "AES-256-GCM + AAD File Vault",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Encrypts to filesDir/secure_vault/vault_record.enc with recordId bound as AAD.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = input,
                onValueChange = onInputChange,
                label = { Text("Sensitive record") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onEncryptFile, enabled = input.isNotBlank()) {
                    Text("Encrypt File")
                }
                OutlinedButton(onClick = onDecryptFile, enabled = rawCiphertext != null) {
                    Text("Decrypt File")
                }
                TextButton(onClick = onDeleteFile, enabled = rawCiphertext != null) {
                    Text("Delete")
                }
            }
            if (rawCiphertext != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "On-disk Base64 ciphertext:\n$rawCiphertext",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (decryptedText != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Decrypted record: $decryptedText",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}

@Composable
private fun SensitiveDataCard(
    flagSecureEnabled: Boolean,
    onFlagSecureToggle: (Boolean) -> Unit,
    clipboardMessage: String?,
    onCopySensitive: () -> Unit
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
                        imageVector = Icons.Filled.ScreenshotMonitor,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Column {
                        Text(
                            text = "FLAG_SECURE (Screenshot & Recents)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Blocks screenshots & hides Recents preview",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Switch(
                    checked = flagSecureEnabled,
                    onCheckedChange = onFlagSecureToggle
                )
            }

            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "PII Masking Examples:\n" +
                    "• Email: ${PiiMasker.maskEmail("varsha.dev@example.com")}\n" +
                    "• Phone: ${PiiMasker.maskPhone("+91 9876543210")}\n" +
                    "• Card: ${PiiMasker.maskCardNumber("4111 1111 1111 9999")}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(10.dp))
            OutlinedButton(onClick = onCopySensitive) {
                Icon(
                    imageVector = Icons.Filled.ContentCopy,
                    contentDescription = null
                )
                Spacer(modifier = Modifier.height(0.dp).padding(start = 6.dp))
                Text("Copy Sensitive OTP")
            }
            if (clipboardMessage != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = clipboardMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}

@Composable
private fun DataMinimizationCard(
    zeroingResult: String?,
    ttlStatus: String?,
    onTestZeroing: () -> Unit,
    onStoreTtl: () -> Unit,
    onReadTtl: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = "Ephemeral CharArray Zeroing & 5s TTL Cache",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Wipes mutable CharArray buffers immediately after use and auto-purges cached secrets after 5 seconds.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onTestZeroing) {
                    Text("Zero CharArray")
                }
                OutlinedButton(onClick = onStoreTtl) {
                    Text("Put 5s TTL")
                }
                TextButton(onClick = onReadTtl) {
                    Text("Read Cache")
                }
            }
            if (zeroingResult != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = zeroingResult,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            if (ttlStatus != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = ttlStatus,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
