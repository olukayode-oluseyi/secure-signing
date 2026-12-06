# Contributing

Thanks for helping. This is a security library, so changes are reviewed for what they could weaken as well as for what they add.

**Found a vulnerability?** Don't open an issue or pull request. Follow [SECURITY.md](SECURITY.md).

## Ground rules

- **No option that weakens authentication.** No passcode fallback, no reuse window, no way to skip the biometric prompt, no software-key fallback outside the explicit test opt-in. Proposals like this will be closed. See the decisions in [docs/SPEC.md](docs/SPEC.md#11-decisions).
- **The cryptographic contract is frozen.** The algorithm, the SPKI and DER encodings, and the exact payload bytes change only in a major version.
- **No new runtime dependencies** in `@secure-signing/server`. It uses Node's built-in `crypto` only.
- **Never commit private keys**, even test keys. Test fixtures contain public data only, and CI checks this.
- Keep native code small and readable. Reviewers have to be able to audit every line that touches a key.

## Setup

Node 24, plus Xcode for iOS work and JDK 17 with the Android SDK for Android work.

```sh
npm ci
cd example && npm ci
```

## Tests

| What | Command |
|---|---|
| JS (React Native package) | `cd packages/react-native && npx jest` |
| Server | `cd packages/server && npm test` |
| Typecheck and build | `npm run typecheck && npm run build` |
| Swift core logic | `scripts/test-swift-core.sh` |
| Kotlin unit tests | see [docs/TESTING.md](docs/TESTING.md) |
| Real devices | the checklist in [docs/TESTING.md](docs/TESTING.md) |

A change to native signing code needs a run on a real device. Say in the pull request which devices and OS versions you used.

## Docs

`README.md` at the repo root is the source. The npm copies (`packages/react-native/README.md` and each package's `LICENSE`) are generated: after editing the root README or LICENSE, run

```sh
node scripts/sync-readme.mjs
```

CI fails if they are out of sync.

Add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.

## Pull requests

- One change per pull request, with tests.
- CI must pass.
- Explain any security impact in the description, even if you think there is none.

By contributing, you agree that your work is licensed under the [MIT License](LICENSE).

## Releases

Maintainers: see [docs/RELEASING.md](docs/RELEASING.md).
