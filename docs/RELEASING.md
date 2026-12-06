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
5. It checks the tag matches both versions and is on `main`, runs typecheck, tests and build, then **stages** both packages on npm with provenance (`npm stage publish`). Nothing is public yet. The run summary lists what was staged.
6. **Approve on npm:** npmjs.com → your account → **Staged Packages** → review each version → **Approve**, with 2FA. Only now is each version public.
7. Check both npm pages show the new version with the **Provenance** badge, then create a GitHub release from the tag with the changelog notes.

Re-running a failed run: versions already **published** are skipped. A version already **staged** makes staging fail with a message saying so; approve it on npmjs.com instead (or reject it there to stage again). The job tries both packages before failing, so a re-run finishes the one that didn't stage.

Versions with a pre-release suffix (`0.2.0-rc.1`) are staged under the `next` dist-tag, not `latest`. The dist-tag is fixed when a version is staged.

## One-time setup

Done once, before the first release:

1. **Make the repository public.** npm provenance requires a public source repository.
2. **Turn on** Settings → Code security → **Private vulnerability reporting**.
3. **Protect `main`**: Settings → Rules → new branch ruleset for `main`. Require a pull request and the CI checks to pass, and block force pushes and deletion.
4. **Create the `npm` environment**: Settings → Environments → New environment `npm`. Add yourself as a **required reviewer**, and under deployment branches and tags allow only tags matching `v*`.
5. **Trusted publishing** (done 2026-12-06, after v0.1.0 was published with a temporary token): each package on npmjs.com → Settings → Trusted Publisher → GitHub Actions, user `olukayode-oluseyi`, repository `secure-signing`, workflow `release.yml`, environment `npm`. **Allowed actions: `npm stage publish` only** (leave `npm publish` and `npm dist-tag` unticked). Publishing access is set to **require two-factor authentication and disallow tokens**. There is no `NPM_TOKEN` secret.

   Why stage-only: a release needs two separate approvals, the `npm` environment on GitHub and 2FA on npm. Someone who takes over the GitHub account alone still cannot publish.

   If a release fails with an authentication error, check the connection on both packages. npm does not validate it when saved, and a new connection that is not used for a successful publish within 2 days expires; delete and re-add it, then re-run the job.

Releases need no stored secret: npm trusts the workflow through OIDC to stage, and a maintainer's 2FA to publish.
