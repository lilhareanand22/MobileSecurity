# `:core:data-security` — Integration Guide & Interview Q&A

This module implements Android **Data Security** controls across four pillars:
1. **Secure Key Management** (`KeystoreManager` + `BiometricPrompt.CryptoObject`)
2. **Encryption at Rest** (`AesGcmCryptoEngine` + `EncryptedDataRepository` with AAD)
3. **Sensitive Data Handling** (`SensitiveDataHelper` for `FLAG_SECURE`, `EXTRA_IS_SENSITIVE` clipboard, & `PiiMasker`)
4. **Data Minimization** (`EphemeralSecret` memory zeroing + `TtlEphemeralCache`)

---

## 1. Gradle & Activity Integration

In `settings.gradle.kts`:
```kotlin
include(":core:data-security")
```

In `app/build.gradle.kts`:
```kotlin
dependencies {
    implementation(project(":core:data-security"))
    implementation(libs.androidx.biometric)
}
```

In `MainActivity.kt` (required for `BiometricPrompt`):
```kotlin
class MainActivity : FragmentActivity() { ... }
```

---

## 2. Component Integration Details

### A. Secure Key Management & Biometric Step-Up (`KeystoreManager`)
```kotlin
val keystoreManager = KeystoreManager(context.applicationContext)
val metadata = keystoreManager.inspectStandardKey()

// High-risk step-up using hardware-backed CryptoObject:
keystoreManager.authenticateWithCryptoObject(activity) { result ->
    when (result) {
        is BiometricAuthResult.Unlocked -> { /* TEE unlocked cipher */ }
        is BiometricAuthResult.UnavailableOrFailed -> { /* Fallback or block */ }
    }
}
```
- **Standard key:** AES-256-GCM inside `AndroidKeyStore` (TEE / StrongBox).
- **Biometric key:** `setUserAuthenticationRequired(true)` + `AUTH_BIOMETRIC_STRONG` + `setInvalidatedByBiometricEnrollment(true)`.

### B. Encryption at Rest with AAD (`EncryptedDataRepository`)
```kotlin
val repo = EncryptedDataRepository(context.applicationContext, keystoreManager)
repo.writeEncryptedRecord("vault_record", "Sensitive PII")
val decrypted = repo.readDecryptedRecord("vault_record")
```
- Encrypts to `filesDir/secure_vault/<recordId>.enc` using `AesGcmCryptoEngine` (`AES/GCM/NoPadding`, 12-byte random IV, 128-bit GCM tag).
- Passes `recordId` as **AAD (Associated Authenticated Data)** via `cipher.updateAAD(...)` to prevent ciphertext-swapping attacks.

### C. Sensitive Data Handling (`SensitiveDataHelper` & `PiiMasker`)
```kotlin
// Block screenshots & Recents preview:
SensitiveDataHelper.setScreenCaptureBlocked(activity, blocked = true)

// Mask PII in UI/logs:
val safeEmail = PiiMasker.maskEmail("varsha.dev@example.com") // v********v@example.com

// Copy secret with Android 13+ EXTRA_IS_SENSITIVE:
SensitiveDataHelper.copySensitiveToClipboard(context, "OTP", "482910")
```

### D. Data Minimization (`EphemeralSecret` & `TtlEphemeralCache`)
```kotlin
val pinChars = userInput.toCharArray()
EphemeralSecret.useAndZero(pinChars) { chars ->
    verifyPin(chars)
} // pinChars is immediately wiped to '\u0000' in finally

val cache = TtlEphemeralCache<String>(defaultTtlMs = 5_000L)
cache.put("otp", "482910")
```

---

## 3. Top 10 Data Security Interview Questions & Answers

1. **Is `AndroidKeyStore` a database or internal storage for app data?**  
   **No.** `AndroidKeyStore` stores **only cryptographic keys** inside isolated hardware (TEE / StrongBox). Your app's encrypted data lives in app-private internal storage (`filesDir` / `SharedPreferences` / encrypted SQLite).

2. **Why is `BiometricPrompt` with `CryptoObject` much stronger than without `CryptoObject`?**  
   Without `CryptoObject`, `BiometricPrompt` is just a UI callback (`onAuthenticationSucceeded`) that Frida can hook on a rooted phone. With `CryptoObject(cipher)`, the **TEE hardware** refuses to unlock the `Cipher` until the biometric sensor cryptographically verifies the user.

3. **What does `setInvalidatedByBiometricEnrollment(true)` do?**  
   If a new fingerprint or face is enrolled in Android Settings, Keystore permanently invalidates the key (`KeyPermanentlyInvalidatedException`), preventing an attacker who temporarily unlocked the phone and enrolled their own finger from decrypting existing secrets.

4. **What is AAD (Associated Authenticated Data) in AES-GCM and why use it?**  
   AAD is unencrypted context metadata (like `recordId` or `userId`) folded into the 16-byte GCM authentication tag via `cipher.updateAAD(...)`. If an attacker swaps `user_101.enc` with `user_102.enc`, decryption fails with `AEADBadTagException`.

5. **Why prefer `CharArray` over `String` for passwords/PINs in memory?**  
   `String` is immutable and lingers in heap memory (or string pools) until GC runs, exposing it in memory dumps. `CharArray` is mutable and can be zeroed immediately (`fill('\u0000')`) in a `finally` block.

6. **How does `WindowManager.LayoutParams.FLAG_SECURE` protect sensitive screens?**  
   It instructs SurfaceFlinger to block screenshots, screen recording, and external display casting, and replaces the app's Recent Apps switcher thumbnail with a blank card.

7. **How do you copy an OTP or password to the clipboard safely on Android 13+ (API 33+)?**  
   Attach `ClipDescription.EXTRA_IS_SENSITIVE = true` to `clip.description.extras` so the system clipboard preview popup hides the copied text instead of displaying it on screen.

8. **What is the difference between `TEE` and `StrongBox` in `AndroidKeyStore`?**  
   **TEE** (Trusted Execution Environment) is an isolated secure world on the main CPU/SoC. **StrongBox** is a physically separate, tamper-resistant hardware security module (HSM) with its own CPU, RAM, and secure storage (e.g., Titan M2).

9. **Why should `android:allowBackup="false"` (or strict `data_extraction_rules.xml`) be considered for sensitive apps?**  
   If cloud/ADB backup is enabled without exclusions, unencrypted files in `filesDir` or `SharedPreferences` can be backed up off-device; even with Keystore encryption, Keystore keys don't transfer across devices, so backed-up ciphertext wouldn't decrypt anyway.

10. **What does "Data Minimization" mean in Mobile System Design?**  
    Collect, store, and retain **only the minimum PII strictly required**, for the **shortest possible duration** (TTL auto-purge, ephemeral memory buffers, masked UI/logs, and minimal permissions).
