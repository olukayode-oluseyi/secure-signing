# Server verification and key lifecycle

`@secure-signing/server` (Node 22.6+, no dependencies, Node's built-in `crypto` only).

## Verify a signature

```ts
import { verifySignature, parsePublicKey } from '@secure-signing/server';

parsePublicKey(spkiBase64);      // at enrollment: throws unless canonical EC P-256 SPKI
verifySignature({ publicKey: spkiBase64, payload: storedBytes, signature }); // true / false; throws VerificationError on malformed input
```

The verifier is strict:

- Standard padded base64 only.
- P-256 only.
- Strict DER with minimal integers and no trailing bytes.
- `0 < r,s < n`.
- Raw `r‖s` is rejected.

The same verifier handles iOS and Android keys. Both produce identical SPKI and DER formats, and tests in `packages/server/test/verify.test.ts` check this.

Other languages: any standard ECDSA verifier works. Examples: Go `ecdsa.VerifyASN1`, Java `Signature("SHA256withECDSA")`, Python `cryptography` `ec.ECDSA(hashes.SHA256())`, and the `openssl dgst -sha256 -verify` CLI. Use the fixed vectors in `packages/server/test/fixtures/vectors.json` to check your implementation.

## Approve a request

`approveRequest(store, request)` performs these checks, in order:

1. The session is valid.
2. `keyId` belongs to that user and an **active** device.
3. The approval request belongs to the user and is `pending`.
4. The submitted payload bytes **equal** the stored server-created bytes (constant-time comparison).
5. The approval has not expired.
6. The signature verifies against the stored public key.
7. The nonce is consumed atomically. It is single-use, and only a valid signature consumes it.
8. The request moves from pending to approved with an atomic conditional update, and the audit record (payload, signature, keyId, deviceId, time) is written in the same database write.

Your `ApprovalStore` must implement `consumeNonce` and `markApproved` atomically, for example with `UPDATE ... WHERE status = 'pending'` or `INSERT` into a unique nonce table.

### Replay protection

- Short expiry (≤ 5 minutes) and a random nonce of at least 128 bits, both inside the signed bytes.
- Request state machine: approval succeeds only from `pending`.
- **Never** deduplicate on signature bytes. ECDSA is malleable: `(r, n−s)` is also valid. The approval tests cover this.
- The domain-separation header (`secure-signing/approval/v1`) stops signatures from this format being accepted by another protocol, and the signed `action` field stops an approval for one kind of action being used for another. Check `action` before carrying out the request.

## Android key attestation

```ts
import { verifyAndroidKeyAttestation } from '@secure-signing/server';

await verifyAndroidKeyAttestation({
  certificateChain: info.attestation.certificateChain,
  challenge,                       // the enrollment challenge you issued
  expectedPublicKey: info.publicKey,
  trustedRootsPem: GOOGLE_ROOTS,   // from developer.android.com key-attestation docs; not bundled on purpose
  isRevoked: (serialHex) => revokedSerials.has(serialHex), // from https://android.googleapis.com/attestation/status
  policy: { requireStrongBox: false, requireVerifiedBoot: true },
});
```

It enforces all of the following:

- The chain is valid up to your trusted roots.
- The leaf key equals the enrolled key.
- The challenge matches.
- Security level is TEE or StrongBox, never Software.
- EC P-256, sign-only, SHA-256.
- User authentication is required, bound to biometrics, with no validity window.
- Verified boot is required by default.

iOS has no equivalent for Secure Enclave keys. App Attest binding is on the roadmap. Until then, treat iOS `hardwareBacked` as a client claim.

## Key lifecycle

| Event | iOS | Android | What to do |
|---|---|---|---|
| Biometric added/removed (`biometry-current-set`) | Key unusable → `KEY_INVALIDATED` | Key permanently invalidated → `KEY_INVALIDATED` | App: `deleteKey`. Server: revoke the old key. Re-enroll with step-up auth. |
| Passcode removed | Key **destroyed** (`WhenPasscodeSetThisDeviceOnly`) → `KEY_NOT_FOUND` | Keys requiring auth become unusable | Same as above |
| App reinstalled | Keychain items can **survive** reinstall | Keys are deleted | On first launch, check `hasKey` against server state. If the server has no active record for this device, `deleteKey` and enroll again. |
| Device backup/restore | Not restored (`ThisDeviceOnly`) | Not restored | Re-enroll |
| New phone | Old key stays on old phone | Same | Enroll the new device with step-up. Optionally approve it from the old device. |
| Lost/stolen phone | — | — | User or support revokes the device key on the server. Server-side revocation is the only control that works without the device. |
| Biometric lockout | `AUTHENTICATION_LOCKED_OUT` | Same (`platformCode` shows temporary vs permanent) | User unlocks the device with the passcode, then retries |

Never generate replacement keys automatically. A new key must always go through server-side step-up enrollment.

## Hardware levels

- **iOS:** `secure-enclave` on every supported device. Simulators have no Secure Enclave and need `allowNonHardwareKey` (reported as `software`).
- **Android:** `strongbox` (dedicated secure element; API 28+, some devices), `tee` (most devices), `software` (emulators; rejected unless opted in). Below API 31, `securityLevel` may be `unknown` even when the key is hardware-backed. Use attestation for a verifiable answer.
- StrongBox is slower (hundreds of ms per signature) and is not present on many devices. `strongbox-preferred` is the default. Require StrongBox server-side through the attestation policy if your risk model needs it.
