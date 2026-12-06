# RASP Integration Guide (`freeRASP` / Talsec)

This guide explains **what RASP is** and documents how **RASP (Runtime Application Self-Protection)** is integrated into the `MobileSecurity` project using **Talsec freeRASP** (`TalsecSecurity-Community`), along with production hardening notes and interview talking points.

---

## 1. What Is RASP?

**RASP (Runtime Application Self-Protection)** is a security mechanism embedded directly inside a mobile application so the app can **detect, block, and respond to tampering or attacks while it is running**—even on compromised or untrusted devices.

Unlike **static protections** (such as R8/ProGuard obfuscation, which only make reverse engineering harder before runtime) or **server-side defenses** (like a WAF), RASP operates **from inside the app's own process** at runtime.

### Core Threats RASP Protects Against in Android
- **Rooted Devices:** Presence of `su` binaries, Magisk, KernelSU, custom ROMs, or writable `/system` partitions.
- **Dynamic Instrumentation & Hooking:** Frameworks like **Frida**, **Xposed / LSPosed**, or Substrate that inject code into the running process to bypass SSL pinning, tamper with logic, or dump decrypted data.
- **Debuggers & Emulators:** Attached JDWP (Java) or `ptrace`/GDB/LLDB native debuggers, `android:debuggable="true"`, and analysis emulators/sandboxes.
- **App Tampering & Repackaging:** Modified DEX bytecode, altered `.so` libraries, or APKs re-signed with an attacker's certificate.
- **Memory & Environment Attacks:** Reading process memory (`/proc/<pid>/mem`), unofficial store sideloading, unlocked bootloaders, or screen-capture/automation abuse.

> **Defense-in-Depth:** RASP complements—but does not replace—server-side validation, secure storage (`AndroidKeyStore`), TLS/certificate pinning, and Google Play Integrity API.

---

## 2. What RASP Adds Beyond Static Checks

| Control | When It Runs | What It Catches |
| :--- | :--- | :--- |
| **R8 / ProGuard** | Build time | Makes static reverse engineering harder |
| **RootDetector / AppIntegrityChecker** | On-demand in Kotlin | Basic `su` paths, `Build.TAGS`, signing cert, Play Integrity |
| **freeRASP (`libts.so` + `Talsec`)** | **Continuous at runtime** | Root/Magisk/KernelSU, Frida/Xposed hooks, JDWP/native debuggers, emulators, APK tampering, unofficial stores |

---

## 3. Step-by-Step Integration

### Step 1: Add the Talsec Maven Repository (`settings.gradle.kts`)
Add Talsec's artifact repository inside `dependencyResolutionManagement.repositories`:

```kotlin
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
        maven { url = uri("https://europe-west3-maven.pkg.dev/talsec-artifact-repository/freerasp") }
    }
}
```

### Step 2: Add the Dependency (`gradle/libs.versions.toml` & `:core:device-security`)
In `gradle/libs.versions.toml`:
```toml
[versions]
freerasp = "19.2.1"

[libraries]
freerasp = { group = "com.aheaditec.talsec.security", name = "TalsecSecurity-Community", version.ref = "freerasp" }
```

In `core/device-security/build.gradle.kts`:
```kotlin
dependencies {
    implementation(libs.freerasp)
}
```

### Step 3: Create `RaspThreatMonitor` (`:core:device-security`)
`core/device-security/src/main/java/android/ai/mobilesecurity/device/RaspThreatMonitor.kt` wraps freeRASP initialization and exposes a `StateFlow<RaspReport>` for Compose UI or policy checks:

1. **Register `ThreatListener`**:
   - `ThreatListener.ThreatDetected` receives callbacks such as `onPrivilegedAccess()`, `onDebug()`, `onSimulator()`, `onHooks()`, `onAppIntegrity()`, `onUnofficialStore()`, `onObfuscationIssues()`, `onDeviceBinding()`, `onBootloader()`, and `onAutomation()`.
   - `ThreatListener.RaspExecutionState` notifies `onAllChecksFinished()` once the initial scan completes.
2. **Build `TalsecConfig`**:
   ```kotlin
   val config = TalsecConfig.Builder(appContext.packageName, signingHashes)
       .watcherMail(watcherMail)
       .prod(isProd)
       .killOnBypass(false)
       .build()

   Talsec.start(appContext, config)
   ```

### Step 4: Initialize at App Launch (`MobileSecurityApplication` + `AndroidManifest.xml`)
Start `RaspThreatMonitor` in `Application.onCreate()` so runtime protection is active before any activity, network call, or keystore operation runs:

```kotlin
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
```

Register it in `app/src/main/AndroidManifest.xml`:
```xml
<application
    android:name=".MobileSecurityApplication"
    ...>
```

### Step 5: Observe Live Status in Compose UI (`DeviceSecurityScreen.kt`)
Collect `RaspThreatMonitor.report.collectAsState()` in `DeviceSecurityScreen` and render `FreeRaspCard` under **1.5 Runtime Protection (freeRASP)** to inspect detected threats and the active Base64 SHA-256 signing certificate hash.

---

## 4. Production Hardening Checklist

- **Hardcode your release signing certificate hash:** In this practice project, `RaspThreatMonitor` reads the active APK signing hash dynamically so debug builds don't falsely trigger `onAppIntegrity()`. In production, pass your **hardcoded release keystore SHA-256 Base64 hash** into `expectedSigningHashesBase64` so repackaged APKs are caught immediately.
- **Set `isProd = true` for release builds:** Keeps debug workflows (attached IDE debugger, emulators) usable during development while enforcing full RASP checks in release builds.
- **Decide on tamper reactions:** Instead of only logging to UI, production apps typically revoke local session tokens, block sensitive flows (e.g., biometrics/payments), or report telemetry to the backend.
- **Enable R8 in release builds:** freeRASP checks `onObfuscationIssues()` when `isProd = true`.

---

## 5. Build & Verify

```powershell
# Run unit tests in :core:device-security
.\gradlew.bat :core:device-security:testDebugUnitTest

# Build Debug APK (packages freeRASP native libts.so)
.\gradlew.bat :app:assembleDebug
```

---

## 6. Quick Interview Q&As

1. **Why initialize RASP in `Application.onCreate()` instead of `MainActivity`?**  
   Starting in `Application.onCreate()` ensures runtime protection is active before any Activity, deep link, background service, or network/keystore call executes.
2. **Why does freeRASP package a native `.so` library (`libts.so`)?**  
   Java/Kotlin checks are easy to inspect in JADX and hook with Frida. Running core checks in native C/C++ (`.so`) makes static analysis and runtime hooking significantly harder.
3. **How does freeRASP compare to commercial RASP like Arxan (Digital.ai) or Appdome?**  
   - **freeRASP** is an SDK you integrate via `TalsecConfig` and `ThreatListener`—great for standard runtime threat detection.  
   - **Arxan / Appdome** perform **post-compile binary instrumentation** (injecting distributed, obfuscated, self-checking Guard Networks across DEX and `.so` files) so patching one check trips other Guards.
