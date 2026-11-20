# OpenSpec workflow

After completing each OpenSpec task and passing its required checks, mark the task as complete and create a local Git commit containing the task's changes and completion checkbox. Include the OpenSpec change name and task ID in the commit message. Exclude unrelated changes, secrets, and generated runtime state. Do not push commits unless the user explicitly requests it.

# Changes to the CLI and managed servers

- Exercise changes through the public CLI or the generated configuration that the service actually loads. Add a regression test for a bug when the existing suite would miss it.
- Check upgrades against existing TOML files, saved state and issued subscriptions. For changes to activation or persistence, also verify a retry after failure and recovery of the previous working configuration.
- Use synthetic addresses and credentials in fixtures and documentation. Keep private keys, access URLs, deployment state and user-specific paths out of Git and CI logs.
- Update the relevant user instructions when a command, default or upgrade step changes. Record user-visible changes under `В разработке` in `CHANGELOG.md` in the same change. Include who needs to act, the command to run, and any expected interruption or migration.

# Preparing a CLI release

1. Group the pending changelog entries under `## [X.Y.Z] - YYYY-MM-DD` and keep the pending section for the next change. Use a patch version for compatible fixes. Keep `pyproject.toml`, `src/vpnctl/__init__.py`, `uv.lock` and versioned installation examples in sync.
2. Run `uv sync --locked` and `uv run --locked python -m unittest discover -s tests`. For Xray changes, set `VPNCTL_XRAY` to the absolute path of the project's pinned executable so the engine checks run. Build the wheel and source archive with `uv build` and verify the installed wheel outside the checkout.
3. Use the matching changelog entry for the GitHub Release notes and `vX.Y.Z` for the tag. A local build is ready for testing. Report the release as published after the release workflow attaches the wheel and source archive. Obtain explicit user authorization before pushing or publishing.
