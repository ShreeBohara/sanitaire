"""The parts of a release that need checking: one version everywhere, the tag, and the files.

release.py version              prints the version in Cargo.toml
release.py set-version 0.1.0    changes every copy of it (`just release-version`)
release.py check COMMIT [TAG]   says why they may not be released, if they may not
release.py package FOLDER JOBS  adds the installer and the checksums to the archives in FOLDER, if
                                each has the checksum that its build job put out

release.yml and the justfile run this. docs/releasing.md has the steps; test_release.py tests it.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "ShreeBohara/sanitaire"

# What release.yml builds. `package` refuses a folder that holds anything more or less.
TARGETS = (
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-musl",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-musl",
)


def current_version() -> str:
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    return manifest["workspace"]["package"]["version"]


def set_version(new: str) -> None:
    """Changes the workspace's version and every copy that has to match it."""
    number = r"(0|[1-9]\d*)"  # Cargo refuses 01.2.3
    if not re.fullmatch(rf"{number}\.{number}\.{number}(-rc\.{number})?", new):
        sys.exit(f"{new} is not a version such as 0.1.0 or 0.1.0-rc.1")
    old = re.escape(current_version())
    replace(ROOT / "Cargo.toml", rf'^(version = |sanitaire-[a-z-]+ = .* version = )"{old}"', new)
    for fixture in sorted((ROOT / "crates/scan/tests/fixtures").glob("*.expected.json")):
        replace(fixture, rf'^(  "version": )"{old}"', new)
    # The fuzz targets have a lock file of their own, which Dependabot leaves behind. This brings it
    # up to date as well, so it may need crates that this machine does not have yet.
    for manifest in ("Cargo.toml", "fuzz/Cargo.toml"):
        update = ["cargo", "update", "--workspace", "--manifest-path", manifest]
        subprocess.run(update, cwd=ROOT, check=True)  # noqa: S603 - fixed arguments


def replace(file: Path, pattern: str, new: str) -> None:
    """Puts `new` between the quotes that follow the pattern's first group, on every such line."""
    text, count = re.subn(pattern, rf'\g<1>"{new}"', file.read_text(), flags=re.MULTILINE)
    if count == 0:
        sys.exit(f"{file}: found no version to change")
    file.write_text(text)


def ask_github(path: str) -> dict:
    command = ["gh", "api", f"repos/{REPOSITORY}/{path}"]
    answer = subprocess.run(command, check=True, stdout=subprocess.PIPE)  # noqa: S603 - as above
    return json.loads(answer.stdout)


def problems(
    version: str, commit: str, tag: str | None, ask: Callable[[str], dict] = ask_github
) -> list[str]:
    """Why this commit, and this tag if there is one yet, may not be released. Empty if they may."""
    found = []
    if version == "0.0.0":
        found.append("the version is still 0.0.0. Change it with `just release-version`")
    if ask(f"compare/main...{commit}")["status"] not in ("identical", "behind"):
        found.append(f"{commit} is not on main")
    # Only main's own runs count: a pull request's run may leave out tests on a Mac. So this asks
    # only for events that nobody can start from a fork, even if its branch is called main, too.
    ci = f"actions/workflows/ci.yml/runs?branch=main&head_sha={commit}"
    runs = [
        run
        for event in ("push", "workflow_dispatch")
        for run in ask(f"{ci}&event={event}")["workflow_runs"]
    ]
    result = "it never ran"
    for run in sorted(runs, key=lambda run: run["run_number"]):
        result = run["conclusion"] or run["status"]
    if result != "success":
        found.append(f"CI has not passed on main for {commit}: {result}")
    # A number is used once. What was signed stays public, so a second build must not get the same
    # one. GitHub keeps the runs of a tag even after somebody has deleted the tag and the draft.
    # Once there is a tag, the run that asks is one of them, so only signing counts. A job that
    # failed may have signed before that, and one that never started has no steps.
    releases = f"actions/workflows/release.yml/runs?event=push&branch=v{version}"
    for run in ask(releases)["workflow_runs"]:
        jobs = ask(f"actions/runs/{run['id']}/jobs?filter=all&per_page=100")["jobs"]
        if tag is None or any(job["name"] == "Attest" and job["steps"] for job in jobs):
            found.append(f"{version} was used already: {run['html_url']}. Take a new number")
    if tag is None:
        return found
    if tag != f"v{version}":
        return [*found, f"the tag is {tag}, but Cargo.toml says {version}"]
    pointer = ask(f"git/ref/tags/{tag}")["object"]
    if pointer["type"] != "tag":
        return [*found, f"{tag} is not a signed tag. `just release-tag` makes one"]
    signed = ask(f"git/tags/{pointer['sha']}")
    if signed["object"]["sha"] != commit:
        found.append(f"{tag} is for {signed['object']['sha']}, not {commit}")
    if signed["verification"]["verified"] is not True:
        reason = signed["verification"]["reason"]
        found.append(f"GitHub could not verify the signature on {tag}: {reason}")
    return found


def package(folder: Path, version: str, built: dict[str, str] | None = None) -> None:
    """Writes install.sh, which holds each archive's SHA-256, and SHA256SUMS."""
    archives = {f"sanitaire-{target}.tar.gz": target for target in TARGETS}
    present = {file.name for file in folder.iterdir()}
    if present != set(archives):
        missing = ", ".join(sorted(set(archives) - present)) or "nothing"
        extra = ", ".join(sorted(present - set(archives))) or "nothing"
        sys.exit(f"{folder} is not a complete release. Missing: {missing}. Unexpected: {extra}")
    sums = {name: sha256(folder / name) for name in sorted(archives)}
    for name, digest in sums.items():
        if built is not None and built.get(archives[name]) != digest:
            sys.exit(f"{name} is not the archive that its build job made")
    cases = "\n".join(f"    {archives[name]}) echo {digest} ;;" for name, digest in sums.items())
    template = (ROOT / ".github/scripts/install.sh").read_text()
    installer = template.replace("@VERSION@", version).replace("    # @CHECKSUMS@", cases)
    (folder / "install.sh").write_text(installer, newline="\n")
    sums["install.sh"] = sha256(folder / "install.sh")
    lines = "".join(f"{digest}  {name}\n" for name, digest in sums.items())
    (folder / "SHA256SUMS").write_text(lines, newline="\n")


def sha256(file: Path) -> str:
    return hashlib.sha256(file.read_bytes()).hexdigest()


def main(arguments: list[str]) -> int:
    match arguments:
        case ["version"]:
            print(current_version())
        case ["set-version", version]:
            set_version(version)
        case ["check", commit, *rest] if len(rest) <= 1:
            found = problems(current_version(), commit, rest[0] if rest else None)
            for problem in found:
                print(f"Not ready: {problem}", file=sys.stderr)
            return 1 if found else 0
        case ["package", folder, jobs]:
            built = {name: job["outputs"].get("sha256") for name, job in json.loads(jobs).items()}
            package(Path(folder), current_version(), built)
        case _:
            sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
