# Security policy

`@secure-signing/react-native` and `@secure-signing/server` are security libraries. Please report vulnerabilities **privately**.

## How to report

1. **Preferred:** GitHub private vulnerability reporting: the **Security** tab of this repository → **Report a vulnerability**.
2. **Fallback:** email **security@deepstacked.dev**. Keep the subject line generic and put the details in the body.

Please include the affected versions, platform and OS version, and a proof of concept if you have one.

Do not open public issues, discussions or pull requests for vulnerabilities.

## What to expect

- Acknowledgement within 3 business days.
- A fix and coordinated disclosure date agreed with you (default 90 days, sooner for actively exploited issues).
- Credit in the advisory unless you prefer otherwise.

## Supported versions

Only the latest minor release receives security fixes until 1.0.

## Release integrity

Releases are built and staged only by GitHub Actions, through npm trusted publishing with provenance; no npm token exists. Each version goes public only after a maintainer approves it on npm with 2FA, so publishing needs both the GitHub and the npm account. Maintainer accounts use 2FA on both.
