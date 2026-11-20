"""Prepare the tested revision for publication, including retries after a push."""

import os
from pathlib import Path
import subprocess
import tomllib

from commitizen.exceptions import ExitCode


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def prepare():
    version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
    current = f"v{version}"
    if not git("tag", "--list", current):
        if current != "v0.1.1":
            raise SystemExit(f"Missing baseline tag {current}")
        # The last manually versioned build predates release automation.
        git("tag", current, "cbfb84e337875ba052fad91bcc1f56b3e4921f14")

    head = git("rev-parse", "HEAD")
    if git("rev-parse", f"{current}^{{commit}}") == head:
        return current if current != "v0.1.1" else None

    result = subprocess.run(["cz", "bump", "--get-next"], text=True, stdout=subprocess.PIPE)
    if result.returncode in (ExitCode.NO_COMMITS_FOUND, ExitCode.NO_INCREMENT):
        return None
    result.check_returncode()
    tag = "v" + result.stdout.strip()
    if git("tag", "--list", tag):
        if git("rev-parse", tag + "^") != head:
            raise SystemExit(f"{tag} already belongs to another revision")
        git("checkout", "--detach", tag)
    else:
        subprocess.run(["cz", "bump", "--yes", "--check-consistency"], check=True)
    if git("rev-parse", f"{tag}^{{commit}}") != git("rev-parse", "HEAD"):
        raise SystemExit(f"Expected {tag} at HEAD")
    return tag


if __name__ == "__main__":
    tag = prepare()
    if tag:
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            print(f"tag={tag}", file=output)
