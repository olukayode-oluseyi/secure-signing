# Threat model

## What a signature proves

A valid signature proves that **someone passed a biometric check on the enrolled device, at signing time, and the device's secure hardware then signed exactly these bytes with the enrolled key.**

It does **not** prove:

- that the user saw or understood the transaction details. The prompt and the transaction details are drawn by the app, not by trusted hardware UI.
- that the app was unmodified. On a rooted or jailbroken device, or one running an instrumented app, an attacker can change what is displayed and still ask the secure hardware to sign. The biometric gate still applies, so a live user must authenticate, but they can be tricked about what they are approving.
- that the key is hardware-backed, unless the server verified attestation (Android) or accepts the client's claim as a risk.

## Assets

| Asset | Where it lives | Protection |
|---|---|---|
| Private key | Secure Enclave / Android Keystore (TEE or StrongBox) | Non-exportable; per-use biometric auth enforced by hardware |
| Public key | Server device registry | Integrity: bound to user and device at enrollment (step-up auth) |
| Approval payload | Server (source of truth) | Server-created; stored verbatim; nonce + expiry |
| Signature | Server audit log | Append-only storage recommended |

## Attacker capabilities and mitigations

| Attacker | Can | Mitigation |
|---|---|---|
| Stolen session token / API credential | Call approval endpoint | No private key ⇒ cannot sign |
| Network MITM (no TLS break) | — | TLS; signature covers server-created bytes |
| Malicious server-side insider altering payout after approval | Change amount/destination | Server compares stored bytes; audit log keeps signed bytes |
| Replay of an old signature | Resubmit | Single-use nonce, expiry, payout state machine. Never key replay on signature bytes (ECDSA malleability) |
| Cross-protocol reuse (signature from another flow) | Submit elsewhere | Domain-separation header in payload format |
| Thief with unlocked phone | Open app | Biometric required for every signature |
| Thief who adds own fingerprint (knows passcode) | Enroll new biometric | `biometry-current-set` invalidates key ⇒ `KEY_INVALIDATED`; re-enrollment requires server step-up |
| Rooted/jailbroken device with malware | Alter UI, trigger signing when user authenticates for something else | Out of scope for full mitigation. Short nonce expiry, server-side risk signals, per-transaction prompts, attestation, limits |
| Software emulator posing as device | Generate software key | Android attestation verification; refuse `securityLevel: software` server-side |
| Malicious JS dependency in the app | Call `sign` with arbitrary bytes | Still needs user biometric; server only accepts bytes it created |

## Explicit limitations

1. No trusted display (WYSIWYS is best-effort in app UI).
2. iOS has no key attestation for Secure Enclave keys. `hardwareBacked` on iOS is a client claim (App Attest binding is on the roadmap).
3. Android devices below API 28 have no StrongBox; below API 30 "strong biometric" cannot be enforced at key level, only by the prompt.
4. Biometric quality (spoofing resistance) depends on the device and OEM.
5. Key loss is expected: reinstall (Android), device reset, passcode removal (iOS) and biometric changes all destroy or invalidate keys. Recovery must go through the server.
