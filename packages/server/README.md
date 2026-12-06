# @secure-signing/server

Server-side verification for [`@secure-signing/react-native`](https://www.npmjs.com/package/@secure-signing/react-native): hardware-backed, biometric-gated signing of user approvals for Expo and React Native apps.

- **Strict ECDSA-P256-SHA256 verifier.** Canonical base64, P-256 SPKI only, strict DER signatures (minimal integers, `0 < r,s < n`, no trailing bytes).
- **Payload format** with a domain-separation header, so the app can display fields parsed from the exact bytes it signs.
- **Android key attestation checks.** The key must be hardware-backed, sign-only, and require a biometric for every use, and it must be bound to your challenge and to the enrolled public key.
- **Reference approval flow** covering session, key ownership, exact-bytes match, expiry, signature, single-use nonce and an atomic state change.

Node 22.6+. No dependencies: it uses only Node's built-in `crypto`.

```sh
npm install @secure-signing/server
```

## Verify a signature

```ts
import { parsePublicKey, verifySignature } from '@secure-signing/server';

// At enrollment: throws VerificationError unless this is a canonical EC P-256 SPKI.
parsePublicKey(publicKeyFromDevice);

// At approval: verify against the bytes YOUR server created and stored.
const ok = verifySignature({
  publicKey: storedPublicKey,     // spki-der-base64
  payload: storedPayloadBytes,    // Uint8Array, or a string (UTF-8 encoded)
  signature: signatureFromDevice, // ecdsa-der-base64
});
```

`verifySignature` returns `false` for a well-formed signature that doesn't match. It throws `VerificationError` (with a `reason`) for malformed input, so you can tell a bad request apart from a wrong signature. iOS and Android keys use the same formats and the same verifier.

## Build the payload

```ts
import { randomBytes } from 'node:crypto';
import { buildApprovalPayload } from '@secure-signing/server';

const text = buildApprovalPayload({
  requestId: 'req_123',
  action: 'change-email',                          // what is being approved; check it before acting
  summary: 'Change your email to ada@example.com',  // one line the app shows the user
  nonce: randomBytes(16).toString('base64url'),
  expiresAt: '2026-12-04T23:00:00Z', // keep it short: 5 minutes or less
});
// Store Buffer.from(text, 'utf8') verbatim, then send the same bytes to the app.
```

Apps can import `@secure-signing/server/payload` (pure, no Node APIs) and call `parseApprovalPayload` to show the user what they are about to sign.

## Approve a request

```ts
import { approveRequest, type ApprovalStore } from '@secure-signing/server';

const result = await approveRequest(store, { sessionToken, requestId, keyId, payload, signature });
if (!result.ok) return reject(result.reason); // UNAUTHENTICATED, PAYLOAD_MISMATCH, EXPIRED, NONCE_REUSED, BAD_SIGNATURE, ...
```

Your `ApprovalStore` **must** make `consumeNonce` and `markApproved` atomic (for example `UPDATE ... WHERE status = 'pending'`, or an insert into a table with a unique nonce column).

Never deduplicate on signature bytes. ECDSA signatures are malleable: `(r, n−s)` is also valid.

## Android key attestation

```ts
import { verifyAndroidKeyAttestation } from '@secure-signing/server';

const { securityLevel } = await verifyAndroidKeyAttestation({
  certificateChain: keyInfo.attestation.certificateChain,
  challenge,                         // the enrollment challenge you issued
  expectedPublicKey: keyInfo.publicKey,
  trustedRootsPem: GOOGLE_ROOTS,     // Google's hardware attestation roots; deliberately not bundled
  isRevoked: (serialHex) => revoked.has(serialHex),
});
```

iOS has no attestation for Secure Enclave keys. App Attest binding is on the roadmap.

## Documentation

- [Server guide: verification, approval, attestation, key lifecycle](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/SERVER.md)
- [Threat model](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/THREAT_MODEL.md)
- [Specification](https://github.com/olukayode-oluseyi/secure-signing/blob/main/docs/SPEC.md)

## Security

Report vulnerabilities privately. See [SECURITY.md](https://github.com/olukayode-oluseyi/secure-signing/blob/main/SECURITY.md) (GitHub private vulnerability reporting, or `security@deepstacked.dev`).

## License

MIT
