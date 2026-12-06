package android.ai.mobilesecurity.ui.data

import android.ai.mobilesecurity.data.BiometricAuthResult
import android.ai.mobilesecurity.data.KeyMetadata
import android.ai.mobilesecurity.data.KeystoreManager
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
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun DataSecurityScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val keystoreManager = remember(context) { KeystoreManager(context.applicationContext) }

    var keyMetadata by remember { mutableStateOf<KeyMetadata?>(null) }
    var biometricStatus by remember { mutableStateOf("Checking...") }
    var biometricResult by remember { mutableStateOf<BiometricAuthResult?>(null) }

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            keyMetadata = keystoreManager.inspectStandardKey()
            biometricStatus = keystoreManager.getBiometricCapabilityStatus()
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
    }
}
