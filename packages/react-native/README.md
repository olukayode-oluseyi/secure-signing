# secure-signing

Hardware-backed, biometric-gated **signing** of user approvals for Expo and React Native apps.

| Package | Use |
|---|---|
| [`@secure-signing/react-native`](https://github.com/olukayode-oluseyi/secure-signing/tree/main/packages/react-native) | The app side: an Expo module (works in Expo development builds, EAS Build, and bare React Native with `npx install-expo-modules`) |
| [`@secure-signing/server`](https://github.com/olukayode-oluseyi/secure-signing/tree/main/packages/server) | The server side: verifier, payload format, Android attestation check, approval flow (Node 22.6+) |

- P-256 keys generated inside the **Secure Enclave** (iOS) or **Android Keystore** (TEE, StrongBox when available). The private key never leaves the hardware.
- **Every** signature requires a fresh biometric match. There is no reuse window and no way to turn authentication off.
- You sign server-created bytes and get back a DER ECDSA signature. Your server verifies it with the companion `@secure-signing/server` package.
- **Android key attestation**, so your server can verify that a key really is hardware-backed instead of trusting the client.

Use it whenever a user must confirm an action on a trusted device: approving a sign-in from a new device, changing an email or password, deleting data, confirming an admin or production action, or binding an account to a device.

> ⚠️ **Android status:** the Android code passes unit tests in CI and the full flow on an Android emulator (fingerprint approval, cancel, key invalidation; see [device results](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/TESTING.md#device-results)), but has **not yet been run on a real device**, so TEE/StrongBox keys and attestation against Google's roots are untested. Test on your own Android devices before relying on it, and please [report](https://github.com/olukayode-oluseyi/secure-signing/issues) what you find.

> ⚠️ **Does not run in Expo Go.** Use a [development build](https://docs.expo.dev/develop/development-builds/introduction/) (`npx expo run:ios` / `run:android`) or EAS Build.

| | |
|---|---|
| Algorithm | `ECDSA-P256-SHA256` |
| Public key | `spki-der-base64` (DER SubjectPublicKeyInfo) |
| Signature | `ecdsa-der-base64` (DER `SEQUENCE { r, s }`) |
| Payload | exact bytes; strings are UTF-8, not normalized; ≤ 16 KiB |
| iOS | 16.4+ (Expo SDK 58 minimum), Secure Enclave devices |
| Android | API 24+; StrongBox on API 28+ devices that have it; strong-biometric key binding on API 30+. **Not yet verified on a device** (see the note above) |
| Expo | SDK 58+ (React Native 0.88), New Architecture |

- [Specification](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/SPEC.md)
- [Threat model](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/THREAT_MODEL.md)
- [Server verification and key lifecycle](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/SERVER.md)
- [Testing tiers](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/TESTING.md)
- [Changelog](https://github.com/olukayode-oluseyi/secure-signing/blob/main/CHANGELOG.md) · [Contributing](https://github.com/olukayode-oluseyi/secure-signing/blob/main/CONTRIBUTING.md)

## Install

```sh
npx expo install @secure-signing/react-native
```

`app.json`:

```json
{
  "expo": {
    "plugins": [["@secure-signing/react-native", { "faceIDPermission": "Use Face ID to confirm sensitive actions." }]]
  }
}
```

Then rebuild: `npx expo prebuild` (or `npx expo run:ios|android`, or `eas build`). The plugin:

- sets iOS `NSFaceIDUsageDescription`. Pass `faceIDPermission: false` if another plugin sets it.
- adds Android `USE_BIOMETRIC`.

It is idempotent and safe to run repeatedly.

## API

```ts
import * as Signer from '@secure-signing/react-native';

await Signer.isAvailable();      // false in Expo Go, on web, and on devices without secure hardware + biometrics
await Signer.getCapabilities();  // { platform, secureEnclaveAvailable, strongBoxAvailable, biometricAuthenticationAvailable, biometricAuthenticationEnrolled, deviceSecure }

const info = await Signer.createKey({
  keyId: 'approval-key-v1',          // /^[A-Za-z0-9._-]{1,64}$/, required
  authPolicy: 'biometry-current-set',   // default; or 'biometry-any'
  hardware: 'strongbox-preferred',      // default; or 'strongbox-required' | 'secure-hardware'
  attestationChallenge: serverNonce,    // Android: embeds the nonce in the attestation certificate
  // allowNonHardwareKey: true,         // emulators/simulators ONLY
});
// info: { keyId, publicKey, algorithm, publicKeyEncoding, signatureEncoding,
//         authPolicy, hardwareBacked: boolean | 'unknown', securityLevel, attestation }

const { signature } = await Signer.sign({
  keyId: 'approval-key-v1',
  payload: serverPayloadText,            // string (UTF-8) or Uint8Array; never an object
  promptMessage: 'Change your email to ada@example.com',
  promptTitle: 'Confirm it is you',      // optional (Android)
  cancelLabel: 'Cancel',                 // optional
});

await Signer.getKeyInfo(keyId);  // KeyInfo | null (attestation is always null here)
await Signer.hasKey(keyId);
await Signer.deleteKey(keyId);   // idempotent
```

There is no default key, no "list keys", no private-key export, no generic crypto API, and no software fallback unless you opt in with `allowNonHardwareKey`.

### Errors

Every failure is a `SecureSignerError` with a stable `code`. `platformCode` and `message` are informational only.

```ts
try { await Signer.sign(...) } catch (e) {
  if (Signer.isSecureSignerError(e)) switch (e.code) {
    case 'AUTHENTICATION_CANCELLED':  /* user backed out */ break;
    case 'AUTHENTICATION_FAILED':     /* no match */ break;
    case 'AUTHENTICATION_LOCKED_OUT': /* too many attempts */ break;
    case 'KEY_INVALIDATED':           /* biometrics changed → delete + re-enroll via server step-up */ break;
    case 'KEY_NOT_FOUND':             /* reinstall / reset → re-enroll */ break;
  }
}
```

Full list: `NOT_AVAILABLE, BIOMETRICS_UNAVAILABLE, BIOMETRICS_NOT_ENROLLED, PASSCODE_NOT_SET, AUTHENTICATION_CANCELLED, AUTHENTICATION_FAILED, AUTHENTICATION_LOCKED_OUT, AUTHENTICATION_IN_PROGRESS, KEY_NOT_FOUND, KEY_ALREADY_EXISTS, KEY_INVALIDATED, SECURE_HARDWARE_UNAVAILABLE, STRONGBOX_UNAVAILABLE, DEVICE_LOCKED, ACTIVITY_UNAVAILABLE, INVALID_ARGUMENT, PAYLOAD_TOO_LARGE, SIGNING_FAILED, UNKNOWN`. See [SPEC §5](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/SPEC.md#5-error-contract).

Platform notes:

- **Android:** a single non-matching fingerprint does not end the prompt. The user can retry until success, cancel or lockout.
- **iOS:** `AUTHENTICATION_FAILED` is terminal after the system's retry limit.

## Enrollment flow

1. The user authenticates to your server with step-up (password + OTP, or approval from an existing device).
2. The server issues a single-use `challenge`.
3. The app calls `createKey({ keyId, attestationChallenge: challenge })`.
4. The app sends `publicKey`, `keyId` and `attestation` to the server.
5. The server checks the key is P-256 (`parsePublicKey`). On Android it runs `verifyAndroidKeyAttestation` against Google's roots. It then binds `keyId` to the user and device.

## Approval flow

1. When a user starts a sensitive action, the server creates an approval request as **pending** and builds the payload with `buildApprovalPayload` (an `action` such as `change-email` and a one-line `summary` to show the user) (domain-separated, nonce, 5-minute expiry). It stores the exact bytes.
2. The app receives the payload text and **parses it** (`@secure-signing/server/payload`) to show the summary. Never display separate API fields.
3. The app calls `sign({ keyId, payload, promptMessage })`.
4. The server runs `approveRequest`, which checks:
   - session
   - key ownership
   - pending status
   - exact bytes
   - expiry
   - signature
   - single-use nonce
   - atomic approval

   It then stores the payload and signature for audit, and the server carries out the action.

A full runnable flow is in [`example/`](https://github.com/olukayode-oluseyi/secure-signing/tree/main/example).

## What a signature does and does not prove

It proves that someone passed a biometric check on the enrolled device and that its secure hardware signed **these bytes**.

It does **not** prove the user saw the right details. The UI is drawn by your app, and a rooted or jailbroken device can change what is shown. See the [threat model](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/THREAT_MODEL.md).

## Security

Report vulnerabilities privately: see [SECURITY.md](https://github.com/olukayode-oluseyi/secure-signing/blob/main/SECURITY.md) (GitHub private vulnerability reporting, or `security@deepstacked.dev`).

## License

MIT. See [LICENSE](https://github.com/olukayode-oluseyi/secure-signing/blob/main/LICENSE).
