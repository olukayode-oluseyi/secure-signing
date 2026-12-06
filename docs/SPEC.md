# secure-signing — Specification v2

Status: **Draft for review** · Packages: `@secure-signing/react-native` + `@secure-signing/server` · Target: Expo SDK 58+ (React Native 0.88)

## 1. Purpose

A small, auditable Expo native module that lets a user **approve server-created requests with a hardware-bound, biometric-gated signature**.

- The private key is generated inside the Secure Enclave (iOS) or Android Keystore (TEE or StrongBox) and never leaves it.
- Every single signature requires a fresh biometric authentication. There is no validity window and no "remember me".
- The server creates the bytes to be signed. The device signs exactly those bytes. The server verifies them against a public key it registered at enrollment.

The reference use case is a generic approval request: the server describes an action, the user confirms it on their enrolled device. This covers step-up authentication, sign-in confirmation from a new device, account and security changes, destructive or admin actions, and device binding.

### Non-goals

Encryption, key agreement, passkeys/WebAuthn, JWT signing, HMAC, generic crypto APIs, payload construction, JavaScript crypto fallbacks, web support (v1 returns `NOT_AVAILABLE`), Expo Go support.

## 2. Changes from the v1 brief

| v1 brief | v2 decision | Why |
|---|---|---|
| `requireBiometrics?: boolean` | `authPolicy: "biometry-current-set" \| "biometry-any"` (default `biometry-current-set`) | A boolean `false` would create an unprotected key, which contradicts "no caller can disable authentication". |
| `preferStrongBox?: boolean` | `hardware: "strongbox-required" \| "strongbox-preferred" \| "secure-hardware"` (default `strongbox-preferred`) | Make the fallback explicit; always report what was obtained. |
| `hardwareBacked: boolean \| "unknown"` (client claim) | Kept, plus `securityLevel` and **Android key attestation** (`attestation.certificateChain`), verified server-side | A client-reported flag is not evidence. Attestation is. |
| iOS "biometric set **and** user presence" | `[.privateKeyUsage, .biometryCurrentSet]` (or `.biometryAny`) | `.userPresence` means biometry **or** passcode; combining is ambiguous. |
| iOS invalidation detection unspecified | Store a hash of `LAContext.evaluatedPolicyDomainState` at creation; mismatch ⇒ `KEY_INVALIDATED` before prompting | iOS reports invalidated keys inconsistently; this makes the error deterministic. |
| Errors | Added `PASSCODE_NOT_SET`, `DEVICE_LOCKED`, `AUTHENTICATION_IN_PROGRESS`, `PAYLOAD_TOO_LARGE`, `ACTIVITY_UNAVAILABLE` | Distinct, actionable states. |
| Fixed signature test vectors | Device-captured `(publicKey, payload, signature)` triples + negative vectors | ECDSA is randomized; no private keys need to be committed. |
| Free-form payload | Reference payload format with **domain separation** (`secure-signing/approval/v1`) shipped in the server package; app displays fields **parsed from the signed bytes** | Prevents cross-protocol signature reuse and "display differs from signed" bugs. |
| — | `@secure-signing/server`: strict verifier, payload format, Android attestation verifier, reference approval flow | Most real-world failures are on the verifier side. |

## 3. Cryptographic contract (stable, semver-major to change)

| Item | Value |
|---|---|
| Algorithm | `ECDSA-P256-SHA256` (secp256r1 / prime256v1, SHA-256) |
| Public key | `spki-der-base64` — DER `SubjectPublicKeyInfo`, standard base64 with padding |
| Signature | `ecdsa-der-base64` — DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`, standard base64 |
| Payload | Exact bytes. `string` ⇒ UTF-8 (no normalization, no BOM, no trimming). `Uint8Array` ⇒ as-is. Max 16 KiB. |
| Hashing | Performed by the platform (`ecdsaSignatureMessageX962SHA256` / `SHA256withECDSA`). Callers pass the message, never a digest. |

The package never adds timestamps, nonces, prefixes or canonicalization.

Verifiers **must** accept only strict DER (minimal integers, no trailing bytes, `0 < r,s < n`). ECDSA signatures are malleable (`(r, n−s)` is also valid), so **a signature must never be used as a uniqueness / replay key**.

## 4. Public API

```ts
type AuthPolicy = "biometry-current-set" | "biometry-any";
type HardwarePreference = "strongbox-required" | "strongbox-preferred" | "secure-hardware";
type SecurityLevel = "secure-enclave" | "strongbox" | "tee" | "software" | "unknown";

type CreateKeyOptions = {
  keyId: string;                       // /^[A-Za-z0-9._-]{1,64}$/
  authPolicy?: AuthPolicy;             // default "biometry-current-set"
  hardware?: HardwarePreference;       // default "strongbox-preferred"
  attestationChallenge?: string | Uint8Array; // server nonce; Android key attestation
  allowNonHardwareKey?: boolean;       // default false. Testing only (emulators/simulators).
};

type KeyInfo = {
  keyId: string;
  publicKey: string;                   // spki-der-base64
  algorithm: "ECDSA-P256-SHA256";
  publicKeyEncoding: "spki-der-base64";
  signatureEncoding: "ecdsa-der-base64";
  authPolicy: AuthPolicy;
  hardwareBacked: boolean | "unknown";
  securityLevel: SecurityLevel;
  attestation: { format: "android-key"; certificateChain: string[] } | null; // createKey only
};

type SignOptions = { keyId: string; payload: string | Uint8Array; promptMessage: string; promptTitle?: string; cancelLabel?: string };
type SignatureResult = { keyId: string; signature: string; algorithm: "ECDSA-P256-SHA256"; signatureEncoding: "ecdsa-der-base64" };

isAvailable(): Promise<boolean>;
getCapabilities(): Promise<Capabilities>;
createKey(o: CreateKeyOptions): Promise<KeyInfo>;      // fails KEY_ALREADY_EXISTS; never overwrites
getKeyInfo(keyId: string): Promise<KeyInfo | null>;    // attestation is always null here
hasKey(keyId: string): Promise<boolean>;
sign(o: SignOptions): Promise<SignatureResult>;        // always prompts; one at a time
deleteKey(keyId: string): Promise<void>;               // idempotent
```

Rules: explicit `keyId` everywhere; no default key; no `listKeys` in v1; no private-key fields anywhere in results; no option to skip authentication.

## 5. Error contract

All failures reject with `SecureSignerError { code, message, platformCode? }`. `code` is the machine contract; `message` is for humans and may change.

| Code | Meaning | Typical app action |
|---|---|---|
| `NOT_AVAILABLE` | Native module missing (Expo Go, web) or platform unsupported | Show "unsupported"; use a development build |
| `BIOMETRICS_UNAVAILABLE` | No biometric hardware / hardware unavailable / security update required | Offer other approval channel |
| `BIOMETRICS_NOT_ENROLLED` | No biometrics enrolled | Ask user to enroll in Settings |
| `PASSCODE_NOT_SET` | Device has no passcode/screen lock | Ask user to set one |
| `AUTHENTICATION_CANCELLED` | User, app or system cancelled the prompt | Do nothing; allow retry |
| `AUTHENTICATION_FAILED` | Biometric did not match (terminal failure) | Allow retry |
| `AUTHENTICATION_LOCKED_OUT` | Too many attempts (`platformCode` tells temporary vs permanent) | Wait / unlock device with passcode |
| `AUTHENTICATION_IN_PROGRESS` | Another `sign` is already prompting | Serialize calls |
| `KEY_NOT_FOUND` | No key for `keyId` | Re-enroll (server-driven) |
| `KEY_ALREADY_EXISTS` | `createKey` on existing `keyId` | Delete explicitly or use a new id |
| `KEY_INVALIDATED` | Biometric enrollment changed (current-set policy) or key otherwise permanently unusable | Delete, re-enroll with server step-up |
| `SECURE_HARDWARE_UNAVAILABLE` | Could not get a hardware-backed key (and `allowNonHardwareKey` is false) | Unsupported device |
| `STRONGBOX_UNAVAILABLE` | `strongbox-required` on a device without StrongBox | Retry with `strongbox-preferred` if policy allows |
| `DEVICE_LOCKED` | Key not accessible because device is locked | Retry when unlocked |
| `ACTIVITY_UNAVAILABLE` | Android: no foreground `FragmentActivity` to host the prompt | Retry when app is foregrounded |
| `INVALID_ARGUMENT` | Bad keyId / payload / prompt | Fix caller |
| `PAYLOAD_TOO_LARGE` | Payload > 16 KiB | Fix server payload |
| `SIGNING_FAILED` | Internal signing failure | Report |
| `UNKNOWN` | Unmapped | Report |

## 6. iOS design

- iOS 15.1+ (Expo SDK minimum). Secure Enclave detection: `CryptoKit.SecureEnclave.isAvailable`.
- Key: `SecKeyCreateRandomKey` with `kSecAttrKeyTypeECSECPrimeRandom`, 256 bits, `kSecAttrTokenIDSecureEnclave`, permanent, tag `<bundleId>.secure-signing.<keyId>`.
- Access control: `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `[.privateKeyUsage, .biometryCurrentSet | .biometryAny]`. Never synced to iCloud, never in backups; destroyed if passcode is removed.
- Software fallback (`allowNonHardwareKey: true` only, e.g. Simulator): same access control minus `.privateKeyUsage`, reported as `securityLevel: "software"`, `hardwareBacked: false`.
- Signing: fresh `LAContext` (`touchIDAuthenticationAllowableReuseDuration = 0`, empty fallback title) → `evaluateAccessControl(.useKeySign)` → `SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256)` with that context → `invalidate()`.
- Public key: `SecKeyCopyExternalRepresentation` (65-byte X9.63 point) prefixed with the fixed P-256 SPKI header `3059301306072a8648ce3d020106082a8648ce3d030107034200`.
- Metadata (policy, security level, domain-state hash) in a `ThisDeviceOnly` generic-password Keychain item next to the key. Not secret.
- Face ID usage string `NSFaceIDUsageDescription` set by the config plugin.
- **Attestation:** none for Secure Enclave keys. Roadmap: App Attest binding (`clientDataHash = SHA256(spki ‖ challenge)`).

## 7. Android design

- minSdk 24 (Expo SDK minimum). `androidx.biometric:biometric:1.1.0`.
- `KeyPairGenerator("EC", "AndroidKeyStore")`, `ECGenParameterSpec("secp256r1")`, `PURPOSE_SIGN`, `DIGEST_SHA256`, `setUserAuthenticationRequired(true)`.
  - API 30+: `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` (per-use, strong biometrics only).
  - API 24–29: validity duration `-1` (per-use; biometric-only by definition).
  - `setInvalidatedByBiometricEnrollment(policy == "biometry-current-set")`.
  - API 28+: `setUnlockedDeviceRequired(true)`, `setIsStrongBoxBacked(...)`.
  - `setAttestationChallenge(challenge)` when provided.
- StrongBox: `strongbox-preferred` → try StrongBox, on `StrongBoxUnavailableException` retry TEE. `strongbox-required` → fail `STRONGBOX_UNAVAILABLE`. Below API 28 → no StrongBox.
- Post-generation check via `KeyInfo` (`securityLevel` on 31+, `isInsideSecureHardware` before). Software key and `allowNonHardwareKey == false` → key deleted, `SECURE_HARDWARE_UNAVAILABLE`. Hardware reported but unknown level → `"unknown"`.
- Signing: `Signature("SHA256withECDSA").initSign(privateKey)` (→ `KeyPermanentlyInvalidatedException` ⇒ `KEY_INVALIDATED`), then `BiometricPrompt` with `CryptoObject(signature)`, `BIOMETRIC_STRONG`, `setConfirmationRequired(true)`. Signature produced only in `onAuthenticationSucceeded`.
- Public key: `certificate.publicKey.encoded` (already SPKI DER).

## 8. Payload format (reference, server package)

```
secure-signing/approval/v1
request_id:req_123
action:change-email
summary:Change your email to ada@example.com
nonce:7Kq…
expires_at:2026-12-04T23:00:00Z
```

UTF-8, `\n` line endings, fixed key order, no trailing newline, `request_id` and `nonce` are printable ASCII; `action` is a lowercase token; `summary` is NFC text of at most 200 characters with no control, format (bidi, zero-width) or line-separator characters, so what the app shows is exactly what was signed. The server stores the exact bytes; the app parses the same bytes for display.

## 9. Server verification (reference flow)

1. Session valid. 2. `keyId` belongs to the user and an active device record. 3. The approval request is pending. 4. Submitted payload bytes equal the stored server-created bytes (constant-time compare). 5. Nonce unused and unexpired, consumed atomically. 6. Strict-DER signature verifies against the stored SPKI. 7. Request not already approved (conditional update). Store payload + signature + keyId + verification time for audit.

## 10. Testing tiers

| Tier | Runs where | Covers |
|---|---|---|
| JS unit (Jest) | CI | argument validation, payload conversion, error mapping, result shape, no private fields |
| Server (Jest/Node crypto) | CI | strict DER, SPKI parsing, cross-platform SPKI form, negative vectors, attestation parsing, approval flow |
| Native pure-logic (XCTest / JUnit) | CI (macOS / JVM) | SPKI header, keyId rules, error mapping, StrongBox decision |
| Android instrumented | Emulator in CI, device for StrongBox | key generation params, SPKI export, auth enforcement (sign without auth must fail), invalidation, attestation chain |
| Device E2E (Maestro) | Physical devices / simulator with simulated biometrics | prompt success/cancel/fail/lockout, enrollment change, capture of compatibility vectors |

## 11. Decisions

Resolved (2026-12-05):

- **Names:** `@secure-signing/react-native` and `@secure-signing/server` under the `@secure-signing` npm scope. Storage and protocol identifiers use `secure-signing` (payload header `secure-signing/approval/v1`, Keystore alias / Keychain tag prefix `secure-signing.`).
- **No passcode fallback, and no setting to enable one.** Any control that weakens the per-signature biometric guarantee is out of scope. The only policies are `biometry-current-set` (default) and `biometry-any`.
- **Biometrics are always required to sign** (reconfirmed 2026-12-06). No option for keys that sign without biometrics; apps that need a silent device-identity key should use a different tool (e.g. App Attest).
- **StrongBox is not required.** Default stays `strongbox-preferred`; servers that need StrongBox can require it through the attestation policy.
- **Maintainership:** single maintainer for now. Mitigations: 2FA on GitHub and npm, publishing only from CI with npm provenance, branch protection once public, external review before 1.0.
- **Vulnerability reports:** GitHub Private Vulnerability Reporting (enabled when the repo goes public), plus `security@deepstacked.dev` as fallback (forwarded to the maintainer; general contact `hello@deepstacked.dev`).
- **License:** MIT.

Still open:

1. iOS App Attest binding (v1.1).
2. Android Protected Confirmation (trusted UI) — research item only.
