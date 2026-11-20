# OpenSpec workflow

After completing each OpenSpec task and passing its required checks, mark the task as complete and create a local Git commit containing the task's changes and completion checkbox. Include the OpenSpec change name and task ID in the commit message. Exclude unrelated changes, secrets, and generated runtime state. Do not push commits unless the user explicitly requests it.

# Changes to the CLI and managed servers

- Exercise changes through the public CLI or the generated configuration that the service actually loads. Add a regression test for a bug when the existing suite would miss it.
- Check upgrades against existing TOML files, saved state and issued subscriptions. For changes to activation or persistence, also verify a retry after failure and recovery of the previous working configuration.
- Use synthetic addresses and credentials in fixtures and documentation. Keep private keys, access URLs, deployment state and user-specific paths out of Git and CI logs.
- Update the relevant user instructions when a command, default or upgrade step changes. Describe the operator action, migration and expected interruption.
- Write documentation, CLI messages, tests, examples and commit messages in English. Leave the existing OpenSpec material in place until its separate review.

# Commit messages and releases

Use Conventional Commits for new commits and squash-merge titles: `type(scope): imperative summary`. The scope is optional. Describe user impact and upgrade steps in the body. For an OpenSpec task, keep the required change name and task ID in the subject or body.

- `fix(dns): return an empty answer for blocked IPv6` produces a patch release. Commitizen also treats `perf` and `refactor` as patch changes.
- `feat(cli): add a subscription status command` produces a minor release.
- A `!` before the colon or a `BREAKING CHANGE:` footer produces a major release. Include migration instructions.
- Use `docs`, `test`, `build`, `ci`, `style` or `chore` for maintenance. These changes alone do not trigger a release.

Check a branch with `uv run --locked cz check --rev-range origin/master..HEAD`. Run `uv run --locked python -m unittest discover -s tests`, setting `VPNCTL_XRAY` to the absolute path of the pinned engine for Xray coverage.

After checks pass on `master`, GitHub Actions uses the highest applicable increment since the previous version. Commitizen updates package metadata, the lockfile, the CLI version and the changelog. The workflow builds and installs the wheel, pushes the version commit and tag together, and publishes the wheel and source archive to GitHub Releases. The first automated increment starts at the existing 0.1.1 build. Use the workflow's manual rerun on master to retry a failed publication. Release automation requires the Actions token to write repository contents and the branch and tag rules to permit that push.

Leave version bumps, tags and release notes to automation. Obtain user authorization before pushing local commits. Pushing a release-triggering change to master also authorizes the configured release workflow.
