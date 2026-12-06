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

## Device results

### iPhone 13 mini, iOS (Face ID), 2026-12-06, example app debug build

| Check | Result |
|---|---|
| Enroll | ✅ `secure-enclave`, `hardwareBacked=true`, accepted by the server |
| Approve with Face ID | ✅ one prompt per signature; server verified every approval |
| Cancel prompt | ✅ `AUTHENTICATION_CANCELLED` (`LAError.-2`) |
| Double-tap Approve | ✅ second call `AUTHENTICATION_IN_PROGRESS`; one prompt, one approval |
| Background during prompt | ⚠️ not reproducible: Face ID matched before the app could be backgrounded |
| Device vector | ✅ `ios-secure-enclave: compat-hello` in `device-vectors.json`, plus a tampered-payload negative |
| Biometric enrollment change, lockout, reinstall | pending |

Bugs found on device and fixed:

1. Secure Enclave rejects `kSecAttrCanDerive: false` with `OSStatus -50` ("sepkey: drve requires '1' value when present"). Key attributes now live in `SecureSignerCore.keyGenerationAttributes`, tested against a real Secure Enclave on Apple-silicon Macs.
2. Native `sign` resolved a bare string instead of `{ signature }` on iOS and Android. The JS layer rejected it (fail closed).

### Android emulator (Pixel 9 Pro AVD, API 37, emulated fingerprint), 2026-12-06, example app debug build

The emulator has no secure hardware, so keys are `software` (allowed only because the example sets `allowNonHardwareKey` in debug builds). This checks the Kotlin code, BiometricPrompt and error mapping, not StrongBox or TEE behaviour.

| Check | Result |
|---|---|
| Capabilities | ✅ `biometricAuthenticationEnrolled: true`, `deviceSecure: true`, no StrongBox |
| Enroll | ✅ `software`, `hardwareBacked=false`, attestation chain sent, accepted by the server |
| Approve with fingerprint | ✅ prompt shows the parsed `summary`; server verified the approval |
| Unrecognised finger | ✅ prompt stays open for a retry |
| Cancel prompt | ✅ `AUTHENTICATION_CANCELLED` (`BiometricPrompt.13`) |
| Second fingerprint added (`biometry-current-set`) | ✅ `KEY_INVALIDATED` (`KeyPermanentlyInvalidatedException`) before any prompt; delete, re-enroll and approve work |
| Device vector | ✅ `android-software: compat-hello` in `device-vectors.json` |
| Real device (TEE / StrongBox, attestation against Google roots) | pending |

To repeat it: set a PIN (`adb shell locksettings set-pin 1111`), enroll a fingerprint in Settings while sending `adb emu finger touch 1`, then use `adb emu finger touch <id>` whenever the prompt is up. Forward ports with `adb reverse tcp:8081 tcp:8081` and `adb reverse tcp:8787 tcp:8787`, and start Metro with `EXPO_PUBLIC_SERVER_URL=http://localhost:8787`. Several unrecognised touches in a row lock biometrics and need the PIN.

### Rebuilding the example after native changes

The example installs the package with `install-links`, which copies it. npm does not recopy when the version is unchanged, so after editing native code run `rm -rf example/node_modules/@secure-signing/react-native && (cd example && npm install --install-links)` before rebuilding.

## CI (`.github/workflows/ci.yml`)

| Job | Runs on | Trigger |
|---|---|---|
| JS + server: typecheck, Jest, node:test, build, no-private-keys check | ubuntu | every push / PR |
| iOS core logic (XCTest via `scripts/test-swift-core.sh`) | macOS | every push / PR |
| Android: prebuild example, compile module, JVM unit tests, compile instrumented tests | ubuntu | every push / PR |
| iOS: prebuild example, pod install, simulator build | macOS | push to `main` and manual (macOS minutes are expensive) |

Not in CI: instrumented tests on an emulator (they need a screen lock and an enrolled fingerprint, which is hard to automate) and everything in the device checklist above.
