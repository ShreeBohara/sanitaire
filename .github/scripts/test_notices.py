"""Tests for the notices in the archives: python3 -m unittest discover -s .github/scripts"""
# ruff: noqa: PT009, PT027 - unittest, so that CI can run these with nothing installed

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from notices import main, notices
from release import TARGETS


class Notices(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def library(self, name: str, license: str | None, **files: str) -> dict:
        """What cargo says about a library with these files. `__` stands for `/`, `_` for `.`."""
        folder = self.folder / name
        for file, text in {"Cargo_toml": "", **files}.items():
            path = folder / file.replace("__", "/").replace("_", ".")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        manifest = str(folder / "Cargo.toml")
        return {"name": name, "version": "1.0.0", "license": license, "manifest_path": manifest}

    def test_every_text_appears_once_with_all_its_libraries(self) -> None:
        both = {"LICENSE": "The same text, by Ä\n"}
        text = notices(
            [
                self.library("one", "MIT", **both),
                self.library("two", "ISC", LICENSE="Another text\n"),
                self.library("three", "MIT", LICENSE=both["LICENSE"].replace("\n", "\r\n")),
            ],
            {"musl": b"A C library\n"},
        ).decode()
        self.assertRegex(text, r"\ASanitaire, Copyright 20\d\d ")
        for once in ("The same text, by Ä", "Another text", "A C library"):
            self.assertEqual(text.count(once), 1, once)
        self.assertIn("From one 1.0.0, three 1.0.0:\n\nThe same text, by Ä\n", text)
        self.assertIn("From two 1.0.0:\n\nAnother text\n", text)
        self.assertIn("From musl:\n\nA C library\n", text)
        self.assertIn("  two 1.0.0 (ISC)\n", text)

    def test_finds_the_files_however_they_are_named(self) -> None:
        names = {
            "LICENSE": True,
            "LICENCE-MIT": True,
            "license.txt": True,
            "UNLICENSE": True,
            "COPYING.md": True,
            "Copyright": True,
            "NOTICES.md": True,
            "THIRD_PARTY": True,
            "src/deep/inside/LICENSE-UNICODE": True,
            ".licenses/Somebody-MIT": True,
            "README.md": False,
            "src/license.rs": False,
            "src/third_party.rs": False,
            "src/third_party/code.h": False,
            "src/noticeable.txt": False,
        }
        package = self.library("one", "MIT")
        for name in names:
            path = Path(package["manifest_path"]).parent / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"This is {name}.")
        text = notices([package], {}).decode()
        self.assertEqual({name: f"This is {name}." in text for name in names}, names)

    def test_a_library_without_a_text_has_to_offer_the_license_we_ship(self) -> None:
        for license in ("Apache-2.0", "MIT OR Apache-2.0", "MIT/Apache-2.0", "Apache-2.0 / MIT"):
            with self.subTest(license=license):
                text = notices([self.library("one", license)], {}).decode()
                self.assertIn("the Apache License 2.0 in LICENSE applies: one 1.0.0\n", text)
        for license in (
            None,
            "MIT",
            "Apache-2.0 AND ISC",
            "MIT OR Apache-2.0 AND ISC",
            "(MIT OR Apache-2.0) AND Unicode-3.0",
            "Apache-2.0 WITH LLVM-exception",
        ):
            with self.subTest(license=license):
                with self.assertRaises(SystemExit) as stopped:
                    notices([self.library("one", license)], {})
                self.assertIn("one 1.0.0", str(stopped.exception))

    def test_each_archive_names_the_c_library_of_its_system(self) -> None:
        one = self.library("one", "MIT", LICENSE="A text")
        musl, rust = self.folder / "musl", self.folder / "share/doc/rust/COPYRIGHT-library.html"
        rust.parent.mkdir(parents=True)
        rust.write_text("Rust's own texts")
        musl.write_text("The text of musl")
        with (
            patch("notices.libraries", return_value=[one]),
            patch("notices.output", return_value=f"{self.folder}\n"),
            patch("notices.MUSL", musl),
        ):
            for target in TARGETS:
                with self.subTest(target=target):
                    main([target, str(self.folder)])
                    text = (self.folder / "NOTICES.txt").read_text()
                    self.assertEqual("Microsoft's C runtime" in text, "windows" in target)
                    self.assertEqual("The text of musl" in text, "linux" in target)

    def test_the_check_covers_every_target(self) -> None:
        good, bad = self.library("one", "MIT", LICENSE="A text"), self.library("two", "MIT")
        with patch("notices.print", create=True), patch("notices.libraries") as libraries:
            libraries.return_value = [good]
            main(["check"])
            for target in TARGETS:
                with self.subTest(target=target):
                    libraries.side_effect = lambda asked, only=target: (
                        [good, bad] if asked == only else [good]
                    )
                    with self.assertRaises(SystemExit) as stopped:
                        main(["check"])
                    self.assertIn("two 1.0.0", str(stopped.exception))


if __name__ == "__main__":
    unittest.main()
