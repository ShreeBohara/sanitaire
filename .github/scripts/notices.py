"""Collects the licenses of the libraries inside a program, for the archive that people download.

notices.py TARGET FOLDER   writes NOTICES.txt and RUST-NOTICES.html for this target into FOLDER
notices.py check           stops if a library is missing its text, for any of our targets

Most libraries ask that their license and copyright notice go along with every copy. The machine
that builds the program has these texts already: cargo keeps them with each library, and Rust's
toolchain and Ubuntu's musl package bring their own.

release.yml writes the files. ci.yml runs the check on every pull request, so that a library without
a text is noticed when it comes in, not at the next release. The check proves that some license text
is there, not that it is the right one. When a new library comes in, a person has to look at that.
test_notices.py tests both.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from release import ROOT, TARGETS

# What libraries call these files. Some keep them in a folder, as in .licenses/Somebody-MIT.
FILE = re.compile(r"(?i)((un)?licen[cs]es?|copying|copyright|notices?|third[-_]party)([-._].*)?")
FOLDER = re.compile(r"(?i)\.?licen[cs]es")
# Microsoft's terms for the C runtime inside the Windows program ask for a notice of our own:
# https://learn.microsoft.com/en-us/legal/windows-sdk/license, "Distribution Requirements"
OURS = "Sanitaire, Copyright 2026 Sanitaire contributors, under the Apache License 2.0 in LICENSE."
# Cargo does not know of this part: `+crt-static` in release.yml puts it into the Windows program.
MICROSOFT = """\
The Windows program also contains parts of Microsoft's C runtime. They stay under
Microsoft's license terms, and the Apache License does not cover them."""
# The C library inside the programs for Linux. Rust brings its own copy, but without a notice.
MUSL = Path("/usr/share/doc/musl/copyright")


def output(*command: str) -> str:
    done = subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE)  # noqa: S603
    return done.stdout.decode()


def libraries(target: str) -> list[dict]:
    """What cargo knows of each library in the program that is not ours, macros included."""
    metadata = json.loads(output("cargo", "metadata", "--locked", "--format-version", "1"))
    packages = {(package["name"], package["version"]): package for package in metadata["packages"]}
    only = ("-p", "sanitaire-cli", "-e", "normal", "--target", target)
    tree = output("cargo", "tree", "--locked", *only, "--prefix", "none", "-f", "{p}")
    names = sorted({tuple(line.replace(" v", " ", 1).split()[:2]) for line in tree.splitlines()})
    return [packages[name] for name in names if packages[name]["source"]]


def licenses(library: Path) -> list[bytes]:
    """The licenses and notices in a library's folder, as they are, except for the line ends."""
    files = []
    for file in sorted(library.rglob("*")):
        folders = file.relative_to(library).parts[:-1]
        named = FILE.fullmatch(file.name) or any(FOLDER.fullmatch(folder) for folder in folders)
        if named and file.is_file() and file.suffix != ".rs":
            files.append(file.read_bytes().replace(b"\r\n", b"\n").strip(b"\n"))
    return files


def notices(packages: list[dict], others: dict[str, bytes], remark: str = "") -> bytes:
    """One file with every text once. Stops if a library has none, unless LICENSE holds it."""
    texts = {text.strip(b"\n"): [name] for name, text in others.items()}
    names, without = [], []
    for package in packages:
        name = f"{package['name']} {package['version']}"
        names.append(f"  {name} ({package['license']})")
        found = licenses(Path(package["manifest_path"]).parent)
        if not found:
            if "Apache-2.0" not in re.split(r" OR | ?/ ?", package["license"] or ""):
                sys.exit(f"{name} ({package['license']}) comes without the text of its license")
            without.append(name)
        for text in found:
            if name not in texts.setdefault(text, []):
                texts[text].append(name)
    head = [OURS, ""]
    head.append("This program contains the libraries below. Their licenses follow, each text once.")
    head.append("RUST-NOTICES.html has those of Rust's standard library, which is in it as well.")
    if remark:
        head.append(remark)
    if without:
        applies = "These have no text of their own, and the Apache License 2.0 in LICENSE applies: "
        head.append(applies + ", ".join(without))
    parts = ["\n".join([*head, "", *names]).encode()]
    parts += [f"From {', '.join(names)}:\n\n".encode() + text for text, names in texts.items()]
    return (b"\n\n" + b"=" * 80 + b"\n\n").join(parts) + b"\n"


def main(arguments: list[str]) -> None:
    if arguments == ["check"]:
        for target in TARGETS:
            packages = libraries(target)
            notices(packages, {})
            print(f"{target}: {len(packages)} libraries, and the text of every license is there")
        return
    if len(arguments) != 2:
        sys.exit(__doc__)
    target, folder = arguments[0], Path(arguments[1])
    others = {"musl": MUSL.read_bytes()} if target.endswith("-musl") else {}
    remark = MICROSOFT if target.endswith("-msvc") else ""
    (folder / "NOTICES.txt").write_bytes(notices(libraries(target), others, remark))
    rust = Path(output("rustc", "--print", "sysroot").strip())
    shutil.copyfile(rust / "share/doc/rust/COPYRIGHT-library.html", folder / "RUST-NOTICES.html")


if __name__ == "__main__":
    main(sys.argv[1:])
