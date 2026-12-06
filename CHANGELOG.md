# Changelog

All notable changes to `@secure-signing/react-native` and `@secure-signing/server`. The two packages are released together with the same version number.

This project follows [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may contain breaking changes; they are always listed here. The cryptographic contract (algorithm, key and signature encodings, payload bytes) changes only in a major version.

## [Unreleased]

## [0.2.0] — 2026-12-06

The packages are no longer tied to payments. The reference payload and approval flow now describe any action a user confirms (a sign-in from a new device, an email change, deleting data, and so on).

### Breaking: `@secure-signing/server`

- Payload format `secure-signing/payout-approval/v1` is replaced by `secure-signing/approval/v1` with fields `request_id`, `action`, `summary`, `nonce`, `expires_at`. `summary` is the one line the app shows; it must be NFC text of at most 200 characters with no control, bidi, zero-width or line-separator characters.
- Renamed: `buildPayoutApprovalPayload` → `buildApprovalPayload`, `parsePayoutApprovalPayload` → `parseApprovalPayload`, `PAYOUT_APPROVAL_HEADER` → `APPROVAL_HEADER`, `PayoutApprovalFields` / `ParsedPayoutApproval` → `ApprovalFields`, `approvePayout` → `approveRequest`, `PendingPayout` → `PendingApproval`.
- `ApprovalStore.getPayout(payoutId)` → `getPendingApproval(requestId)`. `payoutId` → `requestId` in `ApprovalRequest`, `ApprovalAuditRecord` and `markApproved`. Reason `PAYOUT_NOT_PENDING` → `REQUEST_NOT_PENDING`.

### `@secure-signing/react-native`

- Android tested end to end on an emulator (see `docs/TESTING.md`). Not yet on a real device.
- Default Face ID usage text is now "Allow $(PRODUCT_NAME) to use Face ID to confirm sensitive actions."

## [0.1.1-rc.0] — 2026-12-06

Pre-release, published under the `next` dist-tag (`latest` stays 0.1.0). No code changes: it verifies that releases publish through npm trusted publishing with no stored token.

## [0.1.0] — 2026-12-06

First release.

**Platform status:** iOS is verified on a real device (iPhone 13 mini: Secure Enclave key, Face ID approvals, cancel, concurrent-call handling, device test vector). Android compiles and passes unit tests in CI but has **not yet been run on a device or emulator**. Requires Expo SDK 58+.

### `@secure-signing/react-native`

- P-256 signing keys generated in the Secure Enclave (iOS 16.4+) or Android Keystore (API 24+, StrongBox when available). Private keys are never exported.
- A fresh biometric match is required for every signature. There is no reuse window, no passcode fallback, and no option to turn authentication off.
- `authPolicy`: `biometry-current-set` (default; key invalidated when biometrics change) or `biometry-any`.
- `hardware`: `strongbox-preferred` (default), `strongbox-required` or `secure-hardware`. Every key reports its actual `securityLevel`.
- Android key attestation chain returned at key creation when an `attestationChallenge` is given.
- API: `isAvailable`, `getCapabilities`, `createKey`, `getKeyInfo`, `hasKey`, `sign`, `deleteKey`.
- 19 stable error codes, including `KEY_INVALIDATED`, `PASSCODE_NOT_SET`, `AUTHENTICATION_IN_PROGRESS` and `PAYLOAD_TOO_LARGE`.
- Config plugin: sets `NSFaceIDUsageDescription` and adds Android `USE_BIOMETRIC`.
- Returns `NOT_AVAILABLE` in Expo Go and on web.

### `@secure-signing/server`

- Strict ECDSA-P256-SHA256 verifier: canonical base64, P-256 SPKI only, strict DER signatures.
- Payout-approval payload format (`secure-signing/payout-approval/v1`) with a domain-separation header and a strict parser.
- `verifyAndroidKeyAttestation`: checks the chain, challenge, enrolled key, hardware level, key purpose, biometric binding and verified boot.
- `approvePayout`: reference approval flow with exact-bytes match, expiry, single-use nonce and atomic state change.

[Unreleased]: https://github.com/olukayode-oluseyi/secure-signing/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/olukayode-oluseyi/secure-signing/releases/tag/v0.2.0
[0.1.1-rc.0]: https://github.com/olukayode-oluseyi/secure-signing/releases/tag/v0.1.1-rc.0
[0.1.0]: https://github.com/olukayode-oluseyi/secure-signing/releases/tag/v0.1.0
