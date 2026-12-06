# MobileSecurity — 10-Minute Team Presentation Guide

Use this guide to walk the team through what we built, why each control matters, what to demo live in the app, and the security standards every feature team must follow.

---

## Quick Demo Flow (Optional Live Walkthrough)
1. **Device Tab:** Show the live **Device Posture** scan (`RootDetector` + `Developer Options / ADB`), **APK Signing SHA-256**, **Play Integrity API** button, **Device-Bound Storage** (`TEE / StrongBox` + raw ciphertext), and **R8 Obfuscation** status.
2. **Network Tab:** Tap **Test HTTP** (blocked by OS/OkHttp), **Test HTTPS** (TLS 1.3 + cipher suite), **Valid Pin** vs **Wrong Pin** (`SSLPeerUnverifiedException`), **Try Injection** (`../admin;drop` blocked + `[REDACTED]` headers), and **Queue Offline** → **Replay Online**.
3. **Data Tab:** Show **Keystore Backing**, **Biometric `CryptoObject`**, **Encrypt File** (AES-256-GCM + AAD ciphertext), toggle **FLAG_SECURE** (try taking a screenshot!), **Copy Sensitive OTP**, and **Zero CharArray** / **5s TTL Cache**.

---

## 10-Minute Presentation Script

### 1. Opening & Goal (1 min)
> "Hi everyone. Today I want to walk through **MobileSecurity**, a practical Android reference app we built to demonstrate how to implement mobile security end-to-end — not just theory, but runnable, testable code. We structured it into three dedicated library modules — **Device Security**, **Network Security**, and **Data Security** — wired into a Jetpack Compose app where we can test every control live."

### 2. Multi-Module Architecture (1 min)
> "We separated security into `:core:device-security`, `:core:network-security`, and `:core:data-security` instead of mixing security logic into UI or feature code. That gives us clean separation of concerns, independent unit tests, and reusable wrappers that any feature team can plug in without reinventing crypto or network rules."

```text
MobileSecurity/
├── app/                          # Jetpack Compose 3-tab showcase (Device, Network, Data)
└── core/
    ├── device-security/          # Root/ADB, App Integrity & Play Integrity, Keystore storage, R8
    ├── network-security/         # TLS config, Cert Pinning, API security, Encrypted offline queue
    └── data-security/            # Keystore & Biometric CryptoObject, AES-GCM + AAD, FLAG_SECURE, Minimization
```

### 3. Device Security — Root & Environment Detection (1 min)
> "In **Device Security**, `RootDetector` checks the runtime environment: `su`/Magisk binaries, `test-keys` in `Build.TAGS`, kernel properties (`ro.debuggable`, `ro.secure`), writable `/system` paths, attached JDWP debuggers, emulator heuristics, and `Settings.Global` for Developer Options and USB Debugging (ADB).
> **Key takeaway for the team:** Client-side root checks are fast (~10–30 ms) and run on cold launch and `onResume()`, but they can be hooked by Frida or Magisk — so we treat them as Layer 1 signals, never our only defense."

### 4. Device Security — App Integrity & R8 Obfuscation (1 min)
> "To verify the APK itself hasn't been tampered with or repackaged, `AppIntegrityChecker` checks the runtime **SHA-256 signing certificate**, the **installer source** (Play Store vs. sideloaded), and integrates the **Google Play Integrity API** using a cryptographic nonce for server-side verification.
> On top of that, we enabled **R8** in release builds to shrink and obfuscate our security classes (for example, `AppIntegrityChecker` compiles down to `u9` in `mapping.txt`) and added `-assumenosideeffects` rules to strip `Log.d` and `Log.v` from production APKs."

### 5. Network Security — TLS & Cleartext Blocking (1 min)
> "Moving to **Network Security**, we enforce transport encryption at two layers:
> First, at the OS level via `network_security_config.xml` with `cleartextTrafficPermitted="false"` and `<certificates src="system" />`, which blocks all `http://` traffic and rejects user-installed proxy CAs like Charles or Burp in release builds.
> Second, at the OkHttp level using `ConnectionSpec.RESTRICTED_TLS` (TLS 1.2 and 1.3 only, no cleartext)."

### 6. Network Security — Certificate Pinning & API Security (1 min)
> "For high-sensitivity endpoints, we implemented **SPKI SHA-256 Certificate Pinning** with OkHttp `CertificatePinner` — and in production we always include a **backup pin** and an **expiration date** so certificate rotation never bricks older app versions.
> For **API Security**, `AuthHeaderInterceptor` attaches `Authorization: Bearer` tokens **only over HTTPS** with `Cache-Control: no-store`, `HeaderLogRedactor` masks auth headers in logs, and `ApiInputSanitizer` validates inputs against an allowlist and builds URLs via `HttpUrl.Builder` to prevent path traversal and injection."

### 7. Network Security — Secure Offline Operations (1 min)
> "When a user performs actions offline, `SecureOfflineQueue` encrypts queued payloads with `AndroidKeyStore` AES-256-GCM and tags each item with a 15-minute **TTL**. Crucially, we **never** store auth tokens inside queued requests — on reconnect, expired items are purged and valid items only replay after verifying a fresh session token."

### 8. Data Security — Keystore & Biometric `CryptoObject` (1 min)
> "In **Data Security**, `KeystoreManager` generates non-exportable 256-bit AES-GCM keys inside hardware (**TEE / StrongBox**). For high-risk actions, we use `BiometricPrompt` with a **`CryptoObject`** and `setInvalidatedByBiometricEnrollment(true)`.
> **Why `CryptoObject` matters:** Without it, biometrics is just a UI callback that Frida can hook. With `CryptoObject`, the hardware Keystore physically refuses to unlock the cipher until the biometric sensor verifies the user."

### 9. Data Security — Encryption at Rest, Sensitive Data & Minimization (1 min)
> "For local files, `EncryptedDataRepository` encrypts records to app-private `filesDir` using **AES-256-GCM with AAD** (binding the `recordId` to the GCM tag so encrypted files can't be swapped).
> For UI & memory protection, we use `FLAG_SECURE` to block screenshots and Recents previews, `PiiMasker` for display/logging, `EXTRA_IS_SENSITIVE` for Android 13+ clipboard copies, `CharArray` zeroing (`fill('\u0000')`) instead of immutable `String`s for secrets, and a TTL cache so sensitive data is purged as soon as it's no longer needed."

### 10. Team Standards & Wrap-Up ("What Every Team Must Follow") (1 min)
> "To wrap up, here are the **5 rules every feature team should follow** going forward:
> 1. **Never store raw keys or secrets** in code, `BuildConfig`, or plain `SharedPreferences` — always use `AndroidKeyStore` + AES-256-GCM.
> 2. **Never trust client-only checks** for high-risk decisions — pair them with server-verified Play Integrity and backend validation.
> 3. **Never allow cleartext HTTP or unredacted auth logs** — keep `network_security_config.xml` strict and redact `Authorization` headers.
> 4. **Never put `@Keep` on security classes** — only keep reflection/serialization/JNI targets.
> 5. **Minimize PII everywhere** — mask in UI/logs, enable `FLAG_SECURE` on sensitive screens, and wipe in-memory secrets immediately.
>
> All three modules have unit tests passing and compile cleanly under Release R8. Happy to take any questions or show a live demo on the app!"

---

## Reference Links
- Main Project Overview & Top 10 Interview Q&As + Acronyms Glossary: [`README.md`](README.md)
- Device Security Deep Dive: [`core/device-security/README.md`](core/device-security/README.md)
- Network Security Deep Dive: [`core/network-security/README.md`](core/network-security/README.md)
- Data Security Deep Dive: [`core/data-security/README.md`](core/data-security/README.md)
