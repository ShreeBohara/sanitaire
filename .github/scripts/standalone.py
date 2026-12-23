"""Checks that a program needs nothing that its system does not bring along.

standalone.py TARGET FOLDER   lists the libraries that the program in FOLDER asks its system for,
                              and stops if one of them has to be installed first

People download one file and run it. Trying it on GitHub's machines does not show that this works
everywhere: their Windows has Visual Studio's DLLs, and a new computer does not. So this looks into
the program, with the tool that each system's compiler brings for that.

release.yml runs this after each build, and test_standalone.py tests it.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from notices import output

# Visual Studio keeps this one at a fixed place, and it finds the others:
# https://github.com/microsoft/vswhere/wiki/Installing
VSWHERE = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
DUMPBIN = r"VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe"

# The parts of Windows that our libraries use. Microsoft's documentation of a Windows function names
# its DLL, so look there before you add one. VCRUNTIME140.dll is not a part of Windows, for example.
WINDOWS = {
    "advapi32.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "crypt32.dll",
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "userenv.dll",
    "ws2_32.dll",
}
MACOS = ("/System/Library/", "/usr/lib/")


def libraries(target: str, program: Path) -> list[str]:
    """What the program asks its system for when it starts."""
    if target.endswith("-msvc"):
        dumpbin = output(VSWHERE, "-latest", "-products", "*", "-find", DUMPBIN).splitlines()[0]
        listing, library = output(dumpbin, "-dependents", str(program)), r" {4}(\S.*)"
    elif target.endswith("-darwin"):
        listing, library = output("otool", "-L", str(program)), r"\t(.+) \(.+\)"
    else:
        listing, library = output("readelf", "--dynamic", str(program)), r".+\(NEEDED\).+\[(.+)\]"
    return [found[1] for line in listing.splitlines() if (found := re.fullmatch(library, line))]


def missing(target: str, names: list[str]) -> list[str]:
    """Those that a new computer may lack. The programs for Linux get along with none at all."""
    if target.endswith("-msvc"):
        return [name for name in names if name.lower() not in WINDOWS]
    if target.endswith("-darwin"):
        return [name for name in names if not name.startswith(MACOS)]
    return names


def main(arguments: list[str]) -> None:
    if len(arguments) != 2:
        sys.exit(__doc__)
    target, folder = arguments[0], Path(arguments[1]).resolve()
    program = folder / ("sanitaire.exe" if target.endswith("-msvc") else "sanitaire")
    # On Linux, finding nothing is the good answer. So see first that this can find something.
    if not libraries(target, Path(sys.executable)):
        sys.exit("This finds no library that Python needs, so it would miss ours as well.")
    names = libraries(target, program)
    print(f"{program.name} asks its system for:", *(names or ["nothing"]), sep="\n  ")
    if unknown := missing(target, names):
        sys.exit(f"Not on the list of what every system has: {', '.join(unknown)}")


if __name__ == "__main__":
    main(sys.argv[1:])
