# Releasing

Both packages are released together, with the same version, from GitHub Actions only (`.github/workflows/release.yml`). Nothing is ever published from a personal machine.

## Every release

1. On a branch, bump `version` in `packages/server/package.json` and `packages/react-native/package.json` to the same value, and move the **Unreleased** notes in `CHANGELOG.md` under that version with today's date.
2. Merge to `main` once CI is green.
3. Tag the merge commit and push the tag:

   ```sh
   git tag -s v0.1.0 -m "v0.1.0"   # -s signs the tag if you have a signing key; otherwise use -a
   git push origin v0.1.0
   ```

4. The **Release** workflow waits for approval in the `npm` environment. Approve it in the Actions tab.
5. It checks the tag matches both versions and is on `main`, runs typecheck, tests and build, then publishes both packages with provenance. A version that is already on npm is skipped, so a failed run can be re-run safely.
6. Check both npm pages show the **Provenance** badge, then create a GitHub release from the tag with the changelog notes.

Versions with a pre-release suffix (`0.2.0-rc.1`) are published under the `next` dist-tag, not `latest`.

## One-time setup

Done once, before the first release:

1. **Make the repository public.** npm provenance requires a public source repository.
2. **Turn on** Settings → Code security → **Private vulnerability reporting**.
3. **Protect `main`**: Settings → Rules → new branch ruleset for `main`. Require a pull request and the CI checks to pass, and block force pushes and deletion.
4. **Create the `npm` environment**: Settings → Environments → New environment `npm`. Add yourself as a **required reviewer**, and under deployment branches and tags allow only tags matching `v*`.
5. **First publish only** (the packages don't exist on npm yet, so trusted publishing can't be configured):
   - On npmjs.com create a **granular access token**: packages and scopes, read and write, limited to the `@secure-signing` scope, expiring in 7 days.
   - Save it as the secret `NPM_TOKEN` in the `npm` environment (not as a repository secret).
6. **After the first publish**, for each package on npmjs.com: Settings → **Trusted publishing** → GitHub Actions, repository `olukayode-oluseyi/secure-signing`, workflow `release.yml`, environment `npm`. Then set publishing access to **require two-factor authentication and disallow tokens**, delete the `NPM_TOKEN` secret, and revoke the token on npm.

From then on, releases need no stored secret: npm trusts the workflow through OIDC.
