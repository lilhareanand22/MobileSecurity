package android.ai.mobilesecurity

import android.ai.mobilesecurity.data.DataSecurityModule
import android.ai.mobilesecurity.device.DeviceSecurityModule
import android.ai.mobilesecurity.network.NetworkSecurityModule
import android.ai.mobilesecurity.ui.device.DeviceSecurityScreen
import android.ai.mobilesecurity.ui.network.NetworkSecurityScreen
import android.ai.mobilesecurity.ui.theme.MobileSecurityTheme
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.WifiLock
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp

enum class SecurityTab(
    val label: String,
    val title: String,
    val icon: ImageVector
) {
    DEVICE("Device", DeviceSecurityModule.MODULE_NAME, Icons.Filled.Security),
    NETWORK("Network", NetworkSecurityModule.MODULE_NAME, Icons.Filled.WifiLock),
    DATA("Data", DataSecurityModule.MODULE_NAME, Icons.Filled.Lock)
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MobileSecurityTheme {
                MobileSecurityApp()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MobileSecurityApp() {
    var selectedTab by rememberSaveable { mutableStateOf(SecurityTab.DEVICE) }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(selectedTab.title) }
            )
        },
        bottomBar = {
            NavigationBar {
                SecurityTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = selectedTab == tab,
                        onClick = { selectedTab = tab },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        when (selectedTab) {
            SecurityTab.DEVICE -> DeviceSecurityScreen(
                modifier = Modifier.padding(innerPadding)
            )
            SecurityTab.NETWORK -> NetworkSecurityScreen(
                modifier = Modifier.padding(innerPadding)
            )
            SecurityTab.DATA -> ModulePlaceholderScreen(
                tab = selectedTab,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            )
        }
    }
}

@Composable
private fun ModulePlaceholderScreen(
    tab: SecurityTab,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier.padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = tab.title,
            style = MaterialTheme.typography.headlineMedium
        )
        Text(
            text = "Module wired and ready for implementation.",
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(top = 8.dp)
        )
    }
}

@Preview(showBackground = true)
@Composable
fun MobileSecurityAppPreview() {
    MobileSecurityTheme {
        MobileSecurityApp()
    }
}
