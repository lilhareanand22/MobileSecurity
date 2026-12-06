# `:core:device-security` — Integration Guide & Interview Q&A

This module implements Android **Device Security** controls in a clean, testable library:
1. **Root & Environment Detection** (`RootDetector`)
2. **App Integrity & Tamper Verification** (`AppIntegrityChecker` + Google Play Integrity API)
3. **Device-Bound Secure Local Storage** (`DeviceSecureStorage` with `AndroidKeyStore` + AES-256-GCM)
4. **Code Obfuscation** (R8 configuration + `R8ObfuscationInspector`)

---

## 1. Gradle Integration

In `settings.gradle.kts`:
```kotlin
include(":core:device-security")
```

In `app/build.gradle.kts`:
```kotlin
dependencies {
    implementation(project(":core:device-security"))
}
```

In `core/device-security/build.gradle.kts`:
- `implementation(libs.play.integrity)` (`com.google.android.play:integrity:1.4.0`)
- `consumerProguardFiles("consumer-rules.pro")`

---

## 2. Component Integration Details

### A. Root & Environment Detection (`RootDetector`)
```kotlin
val detector = RootDetector(context.applicationContext)
val report: DeviceSecurityReport = withContext(Dispatchers.IO) {
    detector.analyze()
}
```
Checks performed:
- **SU / Magisk binaries:** Scans standard paths (`/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/magisk/.core/bin/su`, etc.).
- **Build tags:** Flags `test-keys` in `Build.TAGS` (unofficial/custom ROMs).
- **System properties:** Reads `ro.debuggable` (`1` = insecure) and `ro.secure` (`0` = insecure) via `getprop`.
- **Root/hooking packages:** Checks `PackageManager` for Magisk, SuperSU, Xposed.
- **Writable system partitions:** Checks `File.canWrite()` on `/system`, `/vendor/bin`, `/sbin`.
- **Debugger & APK flag:** Checks `Debug.isDebuggerConnected()` and `ApplicationInfo.FLAG_DEBUGGABLE`.
- **Developer Options & USB Debugging (ADB):** Reads `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` and `Settings.Global.ADB_ENABLED`.
- **Emulator heuristics:** Inspects `Build.FINGERPRINT`, `Build.MODEL`, `Build.HARDWARE`, `Build.PRODUCT`.

### B. App Integrity & Play Integrity API (`AppIntegrityChecker`)
```kotlin
val checker = AppIntegrityChecker(context.applicationContext)

// 1. Local checks (run on background thread)
val localChecks = checker.analyzeLocalIntegrity(
    expectedSigningSha256 = "AA:BB:CC:..." // your release cert SHA-256
)

// 2. Server-verifiable Play Integrity token (suspend)
val result = checker.requestPlayIntegrityToken(
    nonce = serverGeneratedNonce,
    cloudProjectNumber = 1234567890L
)
```
**Production flow:**
1. Backend generates a cryptographic `nonce` (prevents replay attacks).
2. App requests an encrypted JWE token from Google Play Services via `IntegrityManager`.
3. App sends the token to your backend; your backend calls Google's Play Integrity API to decrypt and verify `appIntegrity`, `deviceIntegrity`, and `accountDetails`.

### C. Device-Bound Secure Local Storage (`DeviceSecureStorage`)
```kotlin
val storage = DeviceSecureStorage(context.applicationContext)
storage.saveSecret("session_binding", "secret-value")
val decrypted = storage.readSecret("session_binding")
val backingLevel = storage.getKeySecurityLevel() // StrongBox / TEE / Software
```
- Uses `AndroidKeyStore` (`AES/GCM/NoPadding`, 256-bit key, `setRandomizedEncryptionRequired(true)`).
- Stores `[1-byte ivLen][12-byte IV][Ciphertext + 16-byte GCM Tag]` as Base64 in `MODE_PRIVATE` `SharedPreferences`.

#### Step-by-Step AES-GCM Implementation (Example: Encrypting `"Secret123"`)
AES-GCM is an **AEAD** (Authenticated Encryption with Associated Data) algorithm providing both **confidentiality** and **integrity/authenticity** (via a 16-byte GCM tag).

1. **Generate/Retrieve the 256-bit AES Key in `AndroidKeyStore`:**
   ```kotlin
   val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
   val spec = KeyGenParameterSpec.Builder(
       "device_security_bound_aes_key",
       KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
   )
       .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
       .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
       .setKeySize(256)
       .setRandomizedEncryptionRequired(true) // Forces a fresh random 12-byte IV
       .build()
   keyGen.init(spec)
   val secretKey: SecretKey = keyGen.generateKey()
   ```
2. **Initialize `Cipher` for Encryption (Keystore generates a 12-byte random IV):**
   ```kotlin
   val cipher = Cipher.getInstance("AES/GCM/NoPadding")
   cipher.init(Cipher.ENCRYPT_MODE, secretKey)
   val iv: ByteArray = cipher.iv // 12 random bytes
   ```
3. **Encrypt (`doFinal`):**
   ```kotlin
   val plaintext = "Secret123".toByteArray(Charsets.UTF_8) // 9 bytes
   val cipherOutput = cipher.doFinal(plaintext)          // 9-byte ciphertext + 16-byte GCM tag = 25 bytes
   ```
4. **Package `[ivLength | IV | Ciphertext + Tag]` as Base64:**
   ```text
   [ 0x0C ] [ 12-byte IV ] [ 9-byte Ciphertext ] [ 16-byte GCM Tag ]
     1 byte    12 bytes          9 bytes              16 bytes  ──▶ Base64 in SharedPreferences
   ```
5. **Decrypt & Verify Tag:**
   ```kotlin
   val payload = Base64.decode(storedBase64, Base64.NO_WRAP)
   val ivLen = payload[0].toInt() and 0xFF
   val iv = payload.copyOfRange(1, 1 + ivLen)
   val cipherOutput = payload.copyOfRange(1 + ivLen, payload.size)

   val cipher = Cipher.getInstance("AES/GCM/NoPadding")
   cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
   val decrypted = String(cipher.doFinal(cipherOutput), Charsets.UTF_8) // Throws AEADBadTagException if tampered
   ```

> **3 Golden Rules:** (1) Never reuse `(Key, IV)` with AES-GCM. (2) Always use a 12-byte IV and 128-bit tag. (3) Never use `AES/ECB`.

### D. Code Obfuscation with R8 (`R8ObfuscationInspector`)
In `app/build.gradle.kts`:
```kotlin
buildTypes {
    release {
        optimization {
            enable = true
            packageScope = setOf("android.ai.mobilesecurity.**", "androidx.**", "kotlin.**", "kotlinx.**")
        }
    }
}
```
In `app/src/main/keepRules/rules.keep`:
```proguard
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
}
```

---

## 3. Top 10 Device Security Interview Questions & Answers

1. **Why isn't client-side root detection enough on its own?**  
   Client-side checks (`File.exists()`, `Build.TAGS`, `getprop`) run on a device the attacker controls and can be bypassed with **Magisk DenyList/Zygisk** or **Frida** runtime hooking. Always pair them with **server-verified Play Integrity API** verdicts and backend enforcement.

2. **What is the difference between Root Detection and App Integrity Verification?**  
   - **Root Detection** checks whether the **OS/device environment** is compromised (root binaries, writable `/system`, attached debugger).  
   - **App Integrity** checks whether **your APK binary** has been modified, re-signed, or sideloaded (APK signing cert SHA-256, installer source, Play Integrity `appIntegrity`).

3. **Why does turning on Developer Options / USB Debugging not trigger `Debug.isDebuggerConnected()` or `ro.debuggable`?**  
   - `Debug.isDebuggerConnected()` is `true` only when a **JDWP debugger** is actively attached to the app's process.  
   - `ro.debuggable` is a **kernel boot property** (`0` on retail ROMs).  
   - `FLAG_DEBUGGABLE` reflects the APK's `android:debuggable` manifest attribute.  
   - Phone **Developer Options** and **USB Debugging (ADB)** are read from `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` and `Settings.Global.ADB_ENABLED`.

4. **How does the Google Play Integrity API prevent replay attacks?**  
   The backend generates a fresh, single-use, cryptographically random **nonce** and binds it to the request. Google signs the nonce inside the encrypted JWE verdict token, and the backend verifies the returned nonce matches the one it issued.

5. **Why should the Play Integrity token never be decrypted on the Android client?**  
   If decryption keys or verdict checks lived on the client, an attacker could hook the verification method or forge a "passed" result. Only your backend should call Google's servers to decrypt and enforce the verdict.

6. **How do you detect APK repackaging / cloning at runtime?**  
   Read the active signing certificate via `PackageManager` (`GET_SIGNING_CERTIFICATES` on API 28+), compute its **SHA-256** digest, and compare it with your known release signing certificate hash (and enforce Play Integrity on the backend).

7. **Why does `DeviceSecureStorage` use `AndroidKeyStore` with `AES/GCM/NoPadding` instead of storing an AES key in `BuildConfig` or `SharedPreferences`?**  
   Keys in `BuildConfig` or `SharedPreferences` can be extracted by decompiling the APK or reading app data on a rooted phone. `AndroidKeyStore` generates and stores the key inside **TEE / StrongBox** hardware; the raw key bytes never enter app memory.

8. **What happens if you reuse an IV with the same AES-GCM key?**  
   Reusing `(Key, IV)` in GCM is catastrophic — an attacker can XOR two ciphertexts to recover plaintext and even forge authentication tags. Always set `setRandomizedEncryptionRequired(true)` so Keystore generates a fresh 12-byte IV per encryption.

9. **What are R8's three main phases, and what should you NEVER put `@Keep` on?**  
   R8 performs **Shrinking** (dead code removal), **Optimization** (inlining, log stripping), and **Obfuscation** (renaming classes/methods). **Never** put `@Keep` on security/root-detection classes; only use `@Keep` where runtime reflection, JSON serialization without compile-time adapters, or JNI requires exact names.

10. **How should an app balance Device Security with User Experience?**  
    Apply **contextual (proportional) security**: don't crash the app on launch for low/medium signals like an emulator or Developer Options; instead, log/warn or require step-up authentication (e.g., `BiometricPrompt`) for high-risk actions (transfers, revealing secrets), and enforce strict blocks only on confirmed high-risk compromise on sensitive endpoints.
