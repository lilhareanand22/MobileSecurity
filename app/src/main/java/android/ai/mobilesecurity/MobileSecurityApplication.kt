package android.ai.mobilesecurity

import android.ai.mobilesecurity.device.RaspThreatMonitor
import android.app.Application
import android.content.pm.ApplicationInfo

/**
 * Application entry point that starts freeRASP runtime protection immediately at launch.
 */
class MobileSecurityApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        val isProd = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0
        RaspThreatMonitor.start(
            context = this,
            isProd = isProd
        )
    }
}
