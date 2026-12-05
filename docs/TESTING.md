# Testing

Tests are split by what they can actually prove. Mocks are used only above the security boundary (the JS layer). Anything that claims hardware or biometric behaviour runs against real Keystore, Secure Enclave or devices.

| Tier | Command | Needs | Proves |
|---|---|---|---|
| JS unit | `cd packages/react-native && npx jest` | Node | Argument validation, UTF-8/base64 conversion, no JSON serialization, error mapping, result whitelisting, one-prompt-at-a-time, config plugin idempotency |
| Server | `cd packages/server && npm test` | Node 22.6+ | Strict verifier, fixed vectors, iOS/Android SPKI equivalence, payload format, attestation policy (fake chain), approval flow incl. replay/malleability/concurrency |
| Swift core | `scripts/test-swift-core.sh` (or the podspec `test_spec`) | macOS + Xcode | SPKI conversion against Security.framework, DER output, LAError/OSStatus mapping, keyId rules |
| Kotlin unit | `cd example/android && ./gradlew :secure-signing-react-native:testDebugUnitTest` | JDK 17+, Android SDK | StrongBox decision table, security-level classification (never over-claims), prompt/canAuthenticate error mapping |
| Android instrumented | `./gradlew :secure-signing-react-native:connectedDebugAndroidTest` | Emulator/device **with screen lock + enrolled fingerprint** | Real Keystore: P-256 + SPKI export, sign-only + per-use auth + invalidation flags, **sign() without biometric is refused**, duplicate/missing key, StrongBox-required failure, software-key rejection, attestation chain/leaf match |
| Device E2E | example app, manually or with Maestro | Physical iPhone + Android (StrongBox device recommended) | See checklist below |

## Device-only checklist (cannot run in CI without real hardware)

For each platform:

- [ ] Enroll succeeds; `securityLevel` is `secure-enclave` / `strongbox` / `tee` as expected
- [ ] Approve: successful biometric → server returns `ok`
- [ ] Cancel the prompt → `AUTHENTICATION_CANCELLED`
- [ ] Wrong finger/face until the system gives up → `AUTHENTICATION_FAILED` (iOS) / prompt stays open (Android)
- [ ] Repeated failures → `AUTHENTICATION_LOCKED_OUT`
- [ ] Add a new fingerprint/face → `KEY_INVALIDATED` (current-set policy), and `biometry-any` key still works
- [ ] Remove passcode (iOS) → `KEY_NOT_FOUND`
- [ ] Reinstall app: iOS `hasKey` may be true; Android false
- [ ] Two quick taps on Approve → second gets `AUTHENTICATION_IN_PROGRESS`
- [ ] Background the app during the prompt → `AUTHENTICATION_CANCELLED`
- [ ] Android with StrongBox: `strongbox-required` works; on a device without it → `STRONGBOX_UNAVAILABLE`
- [ ] Android attestation verifies against real Google roots
- [ ] **Export test vector** and append to `packages/server/test/fixtures/device-vectors.json` (public data only), then run server tests

Simulators: the iOS Simulator has no Secure Enclave (`SECURE_HARDWARE_UNAVAILABLE` unless `allowNonHardwareKey`). Face ID match and non-match can be triggered from Features → Face ID. Android emulator: enroll a fingerprint in Settings and use `adb -e emu finger touch 1`. Emulator keys are usually `software`.

## CI (`.github/workflows/ci.yml`)

| Job | Runs on | Trigger |
|---|---|---|
| JS + server: typecheck, Jest, node:test, build, no-private-keys check | ubuntu | every push / PR |
| iOS core logic (XCTest via `scripts/test-swift-core.sh`) | macOS | every push / PR |
| Android: prebuild example, compile module, JVM unit tests, compile instrumented tests | ubuntu | every push / PR |
| iOS: prebuild example, pod install, simulator build | macOS | push to `main` and manual (macOS minutes are expensive) |

Not in CI: instrumented tests on an emulator (they need a screen lock and an enrolled fingerprint, which is hard to automate) and everything in the device checklist above.
