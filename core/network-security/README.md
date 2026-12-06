# `:core:network-security` — Integration Guide & Interview Q&A

This module implements Android **Network Security** controls across four layers:
1. **Transport Layer Security (TLS) & Cleartext Blocking** (`network_security_config.xml` + `TlsSecurityTester`)
2. **Certificate Pinning** (`CertificatePinningTester` with OkHttp `CertificatePinner` + `<pin-set>`)
3. **API Security** (`AuthHeaderInterceptor`, `HeaderLogRedactor`, `ApiInputSanitizer`)
4. **Secure Offline Operations** (`SecureOfflineQueue` with `AndroidKeyStore` AES-256-GCM + TTL)

---

## 1. Gradle & Manifest Integration

In `settings.gradle.kts`:
```kotlin
include(":core:network-security")
```

In `app/build.gradle.kts`:
```kotlin
dependencies {
    implementation(project(":core:network-security"))
}
```

In `app/src/main/AndroidManifest.xml`:
```xml
<uses-permission android:name="android.permission.INTERNET" />

<application
    android:usesCleartextTraffic="false"
    android:networkSecurityConfig="@xml/network_security_config"
    ...>
```

In `app/src/main/res/xml/network_security_config.xml`:
```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
```

---

## 2. Component Integration Details

### A. TLS Enforcement (`TlsSecurityTester`)
```kotlin
val client = TlsSecurityTester.createTlsClient() // RESTRICTED_TLS + MODERN_TLS (no CLEARTEXT)
```
- Blocks plain `http://` at both the OS (`NetworkSecurityPolicy`) and OkHttp (`UnknownServiceException`) layers.
- Restricts handshakes to **TLS 1.2 / 1.3** with strong AEAD cipher suites.

### B. Certificate Pinning (`CertificatePinningTester`)
```kotlin
val pinner = CertificatePinner.Builder()
    .add("api.yourdomain.com", "sha256/PRIMARY_SPKI_PIN==")
    .add("api.yourdomain.com", "sha256/BACKUP_SPKI_PIN==")
    .build()

val pinnedClient = TlsSecurityTester.createTlsClient()
    .newBuilder()
    .certificatePinner(pinner)
    .build()
```
- Validates the server's **SPKI (Subject Public Key Info) SHA-256** hash.
- Rejects mismatched/MITM certificates with `SSLPeerUnverifiedException`.

### C. API Security (`AuthHeaderInterceptor`, `HeaderLogRedactor`, `ApiInputSanitizer`)
```kotlin
val apiClient = TlsSecurityTester.createTlsClient()
    .newBuilder()
    .addInterceptor(AuthHeaderInterceptor { tokenStore.getAccessToken() })
    .build()

// Safe parameterized URL building:
val urlResult = ApiInputSanitizer.buildSafeHttpsUrl(
    baseHttpsUrl = "https://api.example.com/v1/users",
    pathSegment = userInput,
    queryParams = mapOf("filter" to "active")
)
```
- `AuthHeaderInterceptor` attaches `Authorization: Bearer <token>` **only over HTTPS** and sets `Cache-Control: no-store`.
- `HeaderLogRedactor` masks `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token` as `[REDACTED]`.
- `ApiInputSanitizer` rejects path traversal (`../`), CRLF (`\r\n`), and SQL metacharacters, and builds URLs with `HttpUrl.Builder`.

### D. Secure Offline Operations (`SecureOfflineQueue`)
```kotlin
val queue = SecureOfflineQueue(context.applicationContext)
queue.enqueue(endpointPath = "/v1/notes/sync", payloadJson = """{"note":"data"}""")

// When connectivity returns:
val summary = queue.replayAll(hasFreshAuthToken = sessionManager.isTokenValid()) { action ->
    sendOverPinnedHttps(action)
}
```
- Encrypts queued payloads at rest using `AndroidKeyStore` (`AES/GCM/NoPadding`, 256-bit).
- Never stores auth tokens inside queued items; requires fresh auth + non-expired TTL on replay.

---

## 3. Top 10 Network Security Interview Questions & Answers

1. **What does `network_security_config.xml` do on Android, and why is `<certificates src="system" />` important?**  
   It enforces declarative network policies at the OS level: `cleartextTrafficPermitted="false"` blocks all `http://` traffic across `OkHttp`, `HttpURLConnection`, and `WebView`, while `<certificates src="system" />` ensures the app trusts only pre-installed system CAs and ignores user-installed proxy CAs (like Charles/Burp) in production.

2. **What is Certificate Pinning, and how does SPKI pinning differ from leaf certificate pinning?**  
   Certificate pinning restricts trust to specific server public keys/certificates instead of all ~150+ system CAs. **SPKI pinning** hashes the certificate's **Subject Public Key Info** (`sha256/...`); if the server renews its leaf certificate with the same keypair, the SPKI pin remains valid, reducing accidental outages.

3. **Why must you always include a backup pin and an expiration date in pinning configs?**  
   If your primary key is compromised or rotated urgently, a single pin bricks existing app installs until users update. A **backup pin** provides a safe rotation path, and an **expiration date** (in `<pin-set>`) prevents old app versions from failing permanently after cert rotation.

4. **Can Certificate Pinning be bypassed on a rooted device?**  
   Yes — tools like **Frida** or **Xposed (JustTrustMe)** can hook `CertificatePinner.check()` or `TrustManager`. Pinning is still valuable defense-in-depth and should be paired with **Play Integrity API** and **R8 obfuscation**.

5. **Why is `ConnectionSpec.RESTRICTED_TLS` preferred over default TLS settings?**  
   It enforces **TLS 1.2 / 1.3** and modern AEAD cipher suites (like `AES-GCM` and `ChaCha20-Poly1305`), protecting against downgrade attacks to weak protocols (SSLv3, TLS 1.0/1.1) or weak ciphers.

6. **Why should Bearer tokens / API keys never be passed in URL query parameters?**  
   URLs (including query strings) are routinely logged in plaintext by web servers, CDNs, proxies, and crash/analytics tools. Always pass tokens in the `Authorization: Bearer ...` header over HTTPS, and redact that header in client logs.

7. **How does `Cache-Control: no-store` protect sensitive API responses?**  
   Without `no-store`, HTTP clients like OkHttp may write response bodies (containing PII or financial data) to an unencrypted disk cache directory. `no-store` instructs the client not to persist the response to disk.

8. **How do you prevent Path Traversal and Query Parameter Pollution on Android API clients?**  
   Never concatenate raw user input into URLs (`"$baseUrl/$userId"`). Validate inputs against a strict allowlist (rejecting `..`, `\r`, `\n`, `;`, `'`) and construct URLs with parameterized builders like OkHttp's `HttpUrl.Builder` or Retrofit `@Path` / `@Query`.

9. **What security risks exist in an offline-first mobile app's sync queue?**  
   (a) Plaintext PII/payloads sitting in SQLite/SharedPreferences, (b) tampering with queued amounts/IDs on rooted devices, (c) storing expired/stolen auth tokens inside queued requests, and (d) replaying stale actions hours/days later. Solve these with **AES-GCM encryption at rest**, **TTL expiration**, **fresh token injection on replay**, and **server-side idempotency keys**.

10. **What is Mutual TLS (mTLS), and when would you use it in addition to standard TLS?**  
    In standard TLS, only the **server** proves its identity to the client. In **mTLS**, the **client** also presents a client certificate (e.g., stored in `AndroidKeyStore`) to prove its identity to the server — commonly used in Open Banking, enterprise MDM, and high-security B2B APIs.
