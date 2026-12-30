# Writing at every stage

Use the repository's [`no-ai-slop` skill](.agents/skills/no-ai-slop/SKILL.md) at every stage of development. Start with research, requirements, plans and design decisions. During implementation and testing, apply it to comments, CLI help, errors, test descriptions and documentation. Use it again for reviews, commit messages, pull requests, release notes and handoffs. Include this instruction when delegating work.

Read the full text before editing. Keep the author's voice and technical details. Preserve commands, identifiers, quoted output and machine-readable formats. Check edits against [`eval.md`](.agents/skills/no-ai-slop/eval.md) before handing them off. For a review without edits, quote each problem and suggest a specific fix.

Write documentation, CLI messages, tests, examples and commit messages in English. Leave the existing OpenSpec material in place until its separate review.

# OpenSpec workflow

Once an OpenSpec task passes its required checks, mark it complete and commit the task's changes and checkbox together locally. Include the change name and task ID in the commit subject or body. Exclude unrelated changes, secrets and generated runtime state.

# Changes to the CLI and managed servers

- Test changes through the public CLI or the generated configuration the service loads. Add a regression test for any bug the existing suite would miss.
- Check upgrades against existing TOML files, saved state and issued subscriptions. For changes to activation or persistence, also verify a retry after failure and recovery of the previous working configuration.
- Use synthetic addresses and credentials in fixtures and documentation. Keep private keys, access URLs, deployment state and user-specific paths out of Git and CI logs.
- Update the relevant user instructions when a command, default or upgrade step changes. Describe the operator action, migration and expected interruption.

Run `uv run --locked python -m unittest discover -s tests`. Set `VPNCTL_XRAY` to the absolute path of the pinned Xray binary for engine checks. When a change affects Happ, report which builds and devices you tested and which checks you skipped.

# Commit messages and releases

Use Conventional Commits for commits and squash-merge titles. Write the subject as `type(scope): imperative summary`. The scope is optional. Describe user impact and upgrade steps in the body.

- `fix(dns): return an empty answer for blocked IPv6` produces a patch release. Commitizen also treats `perf` and `refactor` as patch changes.
- `feat(cli): add a subscription status command` produces a minor release.
- A `!` before the colon or a `BREAKING CHANGE:` footer produces a major release. Include migration instructions.
- Use `docs`, `test`, `build`, `ci`, `style` or `chore` for maintenance. These changes alone do not trigger a release.

When the branch has commits ahead of `origin/master`, check them with `uv run --locked cz check --rev-range origin/master..HEAD`.

After checks pass on `master`, GitHub Actions uses the highest applicable increment since the previous release. Commitizen updates package metadata, the lockfile, the CLI version and the changelog. The workflow builds and tests the wheel, pushes the version commit and tag together, then publishes the wheel and source archive to GitHub Releases.

To retry a failed publication, rerun the workflow on `master`. The Actions token needs write access to repository contents, and the branch and tag rules must allow the push.

Leave version bumps, tags and release notes to automation. Obtain user authorization before pushing local commits. Pushing a release-triggering change to master also authorizes the configured release workflow.
