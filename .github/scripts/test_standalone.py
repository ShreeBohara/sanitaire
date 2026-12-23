"""Tests for what a program may need: python3 -m unittest discover -s .github/scripts"""
# ruff: noqa: PT009, PT027 - unittest, so that CI can run these with nothing installed

from __future__ import annotations

import contextlib
import io
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import standalone
from release import TARGETS

LINUX = "x86_64-unknown-linux-musl"
MACOS = "aarch64-apple-darwin"
WINDOWS = "x86_64-pc-windows-msvc"

# What each system's tool prints, with OTHER for the name that a test puts in. For Windows, this is
# the form in https://learn.microsoft.com/en-us/cpp/build/reference/dependents
LISTINGS = {
    WINDOWS: """
Dump of file D:\\sanitaire\\target\\release\\sanitaire.exe

File Type: EXECUTABLE IMAGE

  Image has the following dependencies:

    KERNEL32.dll
    OTHER

  Summary

        5000 .data
      6E4000 .text
""",
    MACOS: """/sanitaire/target/release/sanitaire:
\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1359.40.3)
\tOTHER (compatibility version 1.0.0, current version 1.0.0)
""",
    LINUX: """
Dynamic section at offset 0x5a3b30 contains 24 entries:
  Tag        Type                         Name/Value
 0x0000000000000001 (NEEDED)             Shared library: [OTHER]
 0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE
""",
}
LISTINGS[WINDOWS] = LISTINGS[WINDOWS].replace("\n", "\r\n")
STATIC = re.sub(r".+NEEDED.+\n", "", LISTINGS[LINUX])

# What `dumpbin` really said about Python on GitHub's Windows machine, on 2026-12-23. Python needs
# the C runtime as DLLs. Our program would too, without `+crt-static` in release.yml.
RECORDED = """\
Microsoft (R) COFF/PE Dumper Version 14.29.30159.0
Copyright (C) Microsoft Corporation.  All rights reserved.


Dump of file C:\\hostedtoolcache\\windows\\Python\\3.12.10\\x64\\python3.exe

File Type: EXECUTABLE IMAGE

  Image has the following dependencies:

    python312.dll
    VCRUNTIME140.dll
    api-ms-win-crt-runtime-l1-1-0.dll
    api-ms-win-crt-math-l1-1-0.dll
    api-ms-win-crt-stdio-l1-1-0.dll
    api-ms-win-crt-locale-l1-1-0.dll
    api-ms-win-crt-heap-l1-1-0.dll
    KERNEL32.dll

  Summary

        1000 .data
        1000 .pdata
        1000 .rdata
        1000 .reloc
       14000 .rsrc
        1000 .text
""".replace("\n", "\r\n")


class Standalone(unittest.TestCase):
    def run_it(self, target: str, ours: str, python: str) -> str:
        """What the script prints, if the system's tool says this of our program and of Python."""

        def output(*command: str) -> str:
            if command[0] == standalone.VSWHERE:
                return "C:\\14.51\\dumpbin.exe\r\nC:\\14.52\\dumpbin.exe\r\n"
            self.assertIn(command[0], ("C:\\14.51\\dumpbin.exe", "otool", "readelf"))
            return ours if Path(command[-1]).stem == "sanitaire" else python

        printed = io.StringIO()
        with patch.object(standalone, "output", output), contextlib.redirect_stdout(printed):
            standalone.main([target, "target/release"])
        return printed.getvalue()

    def refusal(self, target: str, listing: str) -> str:
        with self.assertRaises(SystemExit) as stop:
            self.run_it(target, listing, python=listing)
        return str(stop.exception.code)

    def test_accepts_what_the_system_brings(self) -> None:
        security = "/System/Library/Frameworks/Security.framework/Versions/A/Security"
        for target, name in ((WINDOWS, "bcryptprimitives.dll"), (MACOS, security)):
            listing = LISTINGS[target].replace("OTHER", name)
            self.assertEqual(self.run_it(target, listing, python=listing).split()[-1], name)
        printed = self.run_it(LINUX, STATIC, python=LISTINGS[LINUX])
        self.assertEqual(printed.split()[-1], "nothing")

    def test_refuses_what_has_to_be_installed_first(self) -> None:
        for target, names in {
            WINDOWS: (
                "VCRUNTIME140.dll",
                "api-ms-win-crt-runtime-l1-1-0.dll",
                "OTHER.DRV",
                "a b.dll",
            ),
            MACOS: ("/opt/homebrew/opt/pcre2/lib/libpcre2-8.0.dylib", "@rpath/libssl.3.dylib"),
            LINUX: ("libc.so.6", "libgcc_s.so.1"),
        }.items():
            for name in names:
                with self.subTest(name):
                    said = self.refusal(target, LISTINGS[target].replace("OTHER", name))
                    self.assertTrue(said.endswith(f": {name}"), said)

    def test_refuses_a_real_program_that_needs_the_c_runtime(self) -> None:
        said = self.refusal(WINDOWS, RECORDED)
        windows = r"(, api-ms-win-crt-\w+-l1-1-0\.dll){5}"
        self.assertRegex(said, rf": python312\.dll, VCRUNTIME140\.dll{windows}$")

    def test_stops_if_it_finds_nothing_anywhere(self) -> None:
        for target in TARGETS:
            with self.subTest(target):
                self.assertIn("Python", self.refusal(target, "The tool prints something new."))

    def test_the_tool_of_this_machine_finds_something(self) -> None:
        target = {"darwin": MACOS, "win32": WINDOWS}.get(sys.platform, LINUX)
        self.assertTrue(standalone.libraries(target, Path(sys.executable)))


if __name__ == "__main__":
    unittest.main()
