"""Tests for the release script and installer: python3 -m unittest discover -s .github/scripts"""
# ruff: noqa: PT009, PT027, S603, S607 - unittest, so that CI can run these with nothing installed

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path

from release import (
    ROOT,
    TARGETS,
    current_version,
    package,
    problems,
    replace,
    set_version,
    sha256,
)

COMMIT = "c" * 40
SIGNED = {
    f"compare/main...{COMMIT}": {"status": "behind"},
    f"actions/workflows/ci.yml/runs?branch=main&head_sha={COMMIT}": {
        "workflow_runs": [
            {"run_number": 7, "event": "push", "status": "completed", "conclusion": "success"}
        ]
    },
    # The run that is asking: its own Attest comes later.
    "actions/workflows/release.yml/runs?event=push&branch=v0.1.0": {
        "workflow_runs": [{"id": 1, "html_url": "https://github.com/run/1"}]
    },
    "actions/runs/1/jobs?filter=all&per_page=100": {
        "jobs": [{"name": "Add the checksums and the installer", "steps": [{}]}]
    },
    "git/ref/tags/v0.1.0": {"object": {"type": "tag", "sha": "t"}},
    "git/tags/t": {
        "object": {"sha": COMMIT},
        "verification": {"verified": True, "reason": "valid"},
    },
}


def checked(tag: str | None = "v0.1.0", version: str = "0.1.0", **changes: dict) -> list[str]:
    """What the check says when GitHub's answers are those above, except for `changes`."""
    paths = {"main": 0, "ci": 1, "runs": 2, "jobs": 3, "ref": 4, "signature": 5}
    answers = {path.replace("v0.1.0", f"v{version}"): answer for path, answer in SIGNED.items()}
    if tag is None:
        changes = {"runs": {"workflow_runs": []}, **changes}
    for name, answer in changes.items():
        answers[list(answers)[paths[name]]] = answer

    def ask(path: str) -> dict:
        """Lists CI's runs as GitHub does: only those of the event it is asked for, 30 at most."""
        path, _, event = path.partition("&event=")
        if "ci.yml" not in path:
            return answers[path]
        runs = [run for run in answers[path]["workflow_runs"] if event in ("", run["event"])]
        return {"workflow_runs": runs[:30]}

    return problems(version, COMMIT, tag, ask)


class Check(unittest.TestCase):
    def assert_refused(self, found: list[str], reason: str) -> None:
        self.assertEqual(len(found), 1, found)
        self.assertRegex(found[0], reason)

    def test_a_signed_tag_on_main_that_passed_ci(self) -> None:
        self.assertEqual(checked(), [])
        self.assertEqual(checked(tag=None), [])
        self.assertEqual(checked(main={"status": "identical"}), [])

    def test_a_commit_that_is_not_on_main(self) -> None:
        for status in ("ahead", "diverged"):
            self.assert_refused(checked(main={"status": status}), "not on main")

    def test_ci_has_to_have_passed(self) -> None:
        def run(number: int, conclusion: str | None, event: str = "push") -> dict:
            return {
                "run_number": number,
                "event": event,
                "status": "queued",
                "conclusion": conclusion,
            }

        for why, runs in {
            "it never ran": [],
            "cancelled": [run(1, "cancelled")],
            "queued": [run(1, None)],
            # The newest run counts, in whatever order GitHub lists them.
            "failure": [run(2, "failure"), run(1, "success")],
        }.items():
            self.assert_refused(checked(ci={"workflow_runs": runs}), f"passed on main .*: {why}")
        passed_later = [run(1, "failure"), run(2, "success", "workflow_dispatch")]
        self.assertEqual(checked(ci={"workflow_runs": passed_later}), [])
        # A pull request's run tests less, even if its branch is called main, as in some forks.
        theirs = [run(number, "success", "pull_request") for number in range(40, 1, -1)]
        self.assert_refused(checked(ci={"workflow_runs": theirs}), "it never ran")
        # However many there are, they don't hide our own.
        self.assertEqual(checked(ci={"workflow_runs": [*theirs, run(1, "success")]}), [])

    def test_a_number_is_used_once(self) -> None:
        used = "0.1.0 was used already: https://github.com/run/1. Take a new number"
        # Before there is a tag, every earlier run counts, whatever came of it.
        earlier = SIGNED["actions/workflows/release.yml/runs?event=push&branch=v0.1.0"]
        self.assert_refused(checked(tag=None, runs=earlier), used)
        # Afterwards only one that signed does, be it an earlier attempt of the run that asks.
        skipped = {"name": "Attest", "conclusion": "skipped", "steps": []}
        self.assertEqual(checked(jobs={"jobs": [skipped]}), [])
        for conclusion in ("success", "failure", "cancelled", None):
            tried = {"name": "Attest", "conclusion": conclusion, "steps": [{}]}
            self.assert_refused(checked(jobs={"jobs": [tried, skipped]}), used)

    def test_looks_for_the_job_that_signs(self) -> None:
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        [signs] = [
            job
            for job in re.split(r"^  (?=[\w-]+:$)", workflow, flags=re.M)
            if "actions/attest@" in job
        ]
        self.assertRegex(signs, r"^attest:\n    name: Attest( #.*)?\n")

    def test_the_tag_has_to_match_and_be_signed(self) -> None:
        self.assert_refused(checked(version="0.2.0"), "tag is v0.1.0, but Cargo.toml says 0.2.0")
        self.assert_refused(
            checked(ref={"object": {"type": "commit", "sha": COMMIT}}), "not a signed tag"
        )
        signature = {"object": {"sha": COMMIT}}
        unsigned = {**signature, "verification": {"verified": False, "reason": "unsigned"}}
        self.assert_refused(checked(signature=unsigned), "could not verify .* unsigned")
        moved = {**SIGNED["git/tags/t"], "object": {"sha": "d" * 40}}
        self.assert_refused(checked(signature=moved), "v0.1.0 is for ddd")

    def test_the_placeholder_version(self) -> None:
        self.assert_refused(checked(tag=None, version="0.0.0"), "still 0.0.0")


class Files(unittest.TestCase):
    """The installer runs for real here, on a program that only prints its version."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()
        self.dist = self.folder / "dist"
        self.dist.mkdir()
        self.version = current_version()
        for target in TARGETS:
            self.pack(target, f'echo "sanitaire {self.version}"')

    def release(self, version: str) -> None:
        """Makes `version` the release that `install` gets."""
        self.dist = self.folder / version
        self.dist.mkdir(exist_ok=True)
        for file in self.dist.iterdir():
            file.unlink()
        for target in TARGETS:
            self.pack(target, f'echo "sanitaire {version}"')
        package(self.dist, version)

    def pack(self, target: str, script: str) -> None:
        program = self.folder / ("sanitaire.exe" if "windows" in target else "sanitaire")
        program.write_text(f"#!/bin/sh\n{script}\n")
        program.chmod(0o755)
        with tarfile.open(self.dist / f"sanitaire-{target}.tar.gz", "w:gz") as tar:
            tar.add(program, program.name)

    def install(
        self,
        system: str = "Linux x86_64",
        path: str = "",
        version: str = "",
        to: str = "",
        source: str = "",
        **environment: str,
    ) -> tuple[int, str]:
        """Runs the installer as if on `system`. The program would go to self.folder/home."""
        commands = self.folder / "commands"
        commands.mkdir(exist_ok=True)
        kernel, processor = system.split()
        (commands / "uname").write_text(
            f"#!/bin/sh\ncase $1 in -s) echo {kernel} ;; -m) echo {processor} ;; esac\n"
        )
        (commands / "sysctl").write_text("#!/bin/sh\nexit 1\n")
        for command in commands.iterdir():
            command.chmod(0o755)
        done = subprocess.run(
            ["sh", self.dist / "install.sh", "--from", source or self.dist.as_uri()]
            + (["--version", version] if version else [])
            + (["--to", to] if to else []),
            # Only the system's own commands: this machine may have a sanitaire of its own.
            env={
                "HOME": str(self.folder / "home"),
                "PATH": f"{path}{commands}:/usr/bin:/bin:/usr/sbin:/sbin",
            }
            | environment,
            cwd=self.folder,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        return done.returncode, done.stdout + done.stderr

    def installed(self) -> list[str]:
        """Everything in the home folder, except for the two folders that the program lies in."""
        home = self.folder / "home"
        found = [str(path.relative_to(home)) for path in home.rglob("*")]
        return [path for path in found if path not in (".local", ".local/bin")]

    def test_installs_the_right_archive_on_each_system(self) -> None:
        systems = {
            "aarch64-apple-darwin": "Darwin arm64",
            "aarch64-unknown-linux-musl": "Linux aarch64",
            "x86_64-pc-windows-msvc": "MINGW64_NT-10.0-26100 x86_64",
            "x86_64-unknown-linux-musl": "Linux x86_64",
        }
        self.assertEqual(sorted(systems), sorted(TARGETS))
        for target in TARGETS:
            self.pack(target, f'echo "sanitaire {self.version}" # {target}')
        package(self.dist, self.version)
        for target, system in systems.items():
            with self.subTest(system):
                code, said = self.install(system)
                self.assertEqual(code, 0, said)
                name = "sanitaire.exe" if "windows" in target else "sanitaire"
                program = self.folder / "home/.local/bin" / name
                self.assertIn(target, program.read_text())

    def test_says_when_the_shell_would_not_find_the_program(self) -> None:
        package(self.dist, self.version)
        self.assertIn("is not on your PATH yet", self.install()[1])
        folder = self.folder / "home/.local/bin"
        self.assertNotIn("PATH", self.install(path=f"{folder}:")[1])
        other = self.folder / "other"
        other.mkdir()
        (folder / "sanitaire").rename(other / "sanitaire")
        said = self.install(path=f"{other}:{folder}:")[1]
        self.assertIn(f"Another one comes first on your PATH: {other}/sanitaire", said)

    def test_to_may_be_relative_or_end_in_a_slash(self) -> None:
        package(self.dist, self.version)
        # `cd bin` would go here, for people who use CDPATH.
        (self.folder / "elsewhere/bin").mkdir(parents=True)
        for to in ("bin", "./bin", f"{self.folder}/bin/", "-x", "-"):
            with self.subTest(to):
                folder = self.folder / to
                elsewhere = str(self.folder / "elsewhere")
                code, said = self.install(to=to, path=f"{folder}:", CDPATH=elsewhere)
                self.assertEqual(code, 0, said)
                self.assertIn(f"as {folder}/sanitaire.", said)
                self.assertNotIn("PATH", said)

    def test_checks_the_folder_that_it_installs_into(self) -> None:
        # Behind a link, `..` can lead the system to `real` and the shell to `work`.
        (self.folder / "real/inner").mkdir(parents=True)
        (self.folder / "work").mkdir()
        (self.folder / "work/link").symlink_to(self.folder / "real/inner")
        odd = "work/link/../bin"
        program = self.folder / "work/bin/sanitaire"
        for both_exist in (False, True):
            with self.subTest(both_exist=both_exist):
                if both_exist:
                    (self.folder / "real/bin").mkdir()
                self.release("0.2.0")
                self.assertEqual(self.install(to="work/bin")[0], 0)
                self.release("0.1.0")
                code, said = self.install(to=odd)
                self.assertEqual(code, 1, said)
                self.assertIn("0.2.0 is installed, and 0.1.0 is older", said)
                self.assertIn('"sanitaire 0.2.0"', program.read_text())
                program.unlink()
                program.mkdir()
                code, said = self.install(to=odd)
                self.assertEqual(code, 1, said)
                self.assertIn("work/bin/sanitaire is a folder", said)
                self.assertEqual(list(program.iterdir()), [])
                program.rmdir()

    def test_refuses_a_changed_archive_and_keeps_the_old_program(self) -> None:
        package(self.dist, self.version)
        self.assertEqual(self.install()[0], 0)
        self.pack("x86_64-unknown-linux-musl", "echo changed")
        code, said = self.install()
        self.assertEqual(code, 1)
        self.assertIn("not the file this installer was made for", said)
        self.assertEqual(self.installed(), [".local/bin/sanitaire"])
        program = self.folder / "home/.local/bin/sanitaire"
        self.assertNotIn("changed", program.read_text())

    def test_replaces_the_program_in_one_step(self) -> None:
        """Whoever starts it during an update has to find a complete one, old or new."""
        self.release("0.1.0")
        self.assertEqual(self.install()[0], 0)
        self.release("0.2.0")
        seen = self.folder / "seen"
        (self.folder / "commands/mv").write_text(
            "#!/bin/sh\n"
            f'exec 3>>"{seen}"\n'
            'ls -i "$2" >&3; "$2" --version >&3; "$3" --version >&3\n'
            'command -p mv "$@"\n'
            'ls -i "$3" >&3; "$3" --version >&3\n'
        )
        code, said = self.install()
        self.assertEqual(code, 0, said)
        ready, new, old, placed, after = seen.read_text().splitlines()
        self.assertEqual((old, new, after), ("sanitaire 0.1.0", "sanitaire 0.2.0", new))
        # The same file under two names: a rename, which is one step. A copy would be another file,
        # and `mv` makes one if the new program does not lie next to the old one, on the same disk.
        self.assertEqual(ready.split()[0], placed.split()[0])
        self.assertEqual(Path(ready.split()[1]).parents[1], self.folder / "home/.local/bin")
        self.assertEqual(self.installed(), [".local/bin/sanitaire"])

    def test_two_installers_at_once_do_not_mix_their_programs(self) -> None:
        self.release("0.1.0")
        other = f"sh '{self.dist}/install.sh' --from '{self.dist.as_uri()}'"
        started, other_said = self.folder / "started", self.folder / "other-said"
        self.dist = self.folder / "0.2.0"
        self.dist.mkdir()
        # The first installer tries its new program, and that is when the other one runs.
        script = f"[ -e '{started}' ] || {{ : >'{started}'; {other} >'{other_said}' 2>&1; }}"
        for target in TARGETS:
            self.pack(target, f'{script}\necho "sanitaire 0.2.0"')
        package(self.dist, "0.2.0")
        code, said = self.install()
        self.assertEqual(code, 0, said)
        self.assertIn("Installed sanitaire 0.1.0", other_said.read_text())
        self.assertIn("Installed sanitaire 0.2.0", said)
        program = self.folder / "home/.local/bin/sanitaire"
        self.assertIn('"sanitaire 0.2.0"', program.read_text())
        self.assertEqual(self.installed(), [".local/bin/sanitaire"])

    def test_replaces_a_newer_version_only_if_told_which(self) -> None:
        program = self.folder / "home/.local/bin/sanitaire"
        for newer, older in (
            ("0.2.0", "0.1.9"),
            ("0.10.0", "0.9.0"),
            ("1.0.0", "0.10.10"),
            ("0.1.0", "0.1.0-rc.2"),
            ("0.1.0-rc.10", "0.1.0-rc.9"),
        ):
            with self.subTest(newer=newer, older=older):
                self.release(newer)
                self.assertEqual(self.install(version=newer)[0], 0)
                self.release(older)
                code, said = self.install()
                self.assertEqual(code, 1)
                self.assertIn(f"{newer} is installed, and {older} is older", said)
                self.assertIn(f'"sanitaire {newer}"', program.read_text())
                code, said = self.install(version=newer)
                self.assertEqual(code, 1)
                self.assertIn(f"this one installs {older}, not {newer}", said)
                self.assertEqual(self.install(version=older)[0], 0)
                self.assertIn(f'"sanitaire {older}"', program.read_text())
                # The same version again, then the newer one: neither needs a word.
                self.assertEqual(self.install()[0], 0)
                self.release(newer)
                self.assertEqual(self.install()[0], 0)

    def test_replaces_a_program_that_names_no_version(self) -> None:
        program = self.folder / "home/.local/bin/sanitaire"
        for script in ("exit 1", "echo sanitaire", "echo 'sanitaire 9.9.9 or so'"):
            with self.subTest(script):
                program.parent.mkdir(parents=True, exist_ok=True)
                program.write_text(f"#!/bin/sh\n{script}\n")
                program.chmod(0o755)
                self.release("0.1.0")
                self.assertEqual(self.install()[0], 0)
                self.assertIn('"sanitaire 0.1.0"', program.read_text())

    def test_installs_nothing_that_does_not_run(self) -> None:
        self.pack("x86_64-unknown-linux-musl", "exit 1")
        package(self.dist, self.version)
        code, said = self.install()
        self.assertEqual(code, 1)
        self.assertIn("does not run on this system", said)
        self.assertEqual(self.installed(), [])

    def test_a_folder_in_the_way_stops_it(self) -> None:
        package(self.dist, self.version)
        (self.folder / "home/.local/bin/sanitaire").mkdir(parents=True)
        code, said = self.install()
        self.assertEqual(code, 1)
        self.assertIn("is a folder", said)
        self.assertEqual(self.installed(), [".local/bin/sanitaire"])

    def test_says_what_to_do_on_other_systems(self) -> None:
        package(self.dist, self.version)
        for system in ("Darwin x86_64", "Linux riscv64", "FreeBSD amd64"):
            code, said = self.install(system)
            self.assertEqual(code, 1)
            self.assertIn(f"no ready-made program for {system}", said)
            self.assertIn("cargo install", said)

    def test_a_missing_file_stops_it(self) -> None:
        package(self.dist, self.version)
        (self.dist / "sanitaire-x86_64-unknown-linux-musl.tar.gz").unlink()
        code, said = self.install()
        self.assertEqual(code, 1)
        self.assertIn("could not download", said)

    def test_gives_up_on_a_server_that_sends_nothing(self) -> None:
        package(self.dist, self.version)
        installer = self.dist / "install.sh"
        patient = installer.read_text()
        installer.write_text(patient.replace(" --speed-time 30 ", " --speed-time 1 "))
        self.assertNotEqual(installer.read_text(), patient)
        # It takes connections, but nobody ever answers.
        with socket.create_server(("127.0.0.1", 0)) as server:
            code, said = self.install(source=f"http://127.0.0.1:{server.getsockname()[1]}")
        self.assertEqual(code, 1)
        self.assertIn("could not download", said)
        self.assertEqual(self.installed(), [])

    def test_says_that_it_needs_curl(self) -> None:
        package(self.dist, self.version)
        tools = self.folder / "tools"
        tools.mkdir()
        for tool in ("sh", "mktemp", "rm"):
            (tools / tool).symlink_to(shutil.which(tool, path="/bin:/usr/bin") or tool)
        code, said = self.install(PATH=f"{self.folder}/commands:{tools}")
        self.assertEqual(code, 1)
        self.assertIn("needs curl", said)
        self.assertEqual(self.installed(), [])

    def test_the_template_alone_installs_nothing(self) -> None:
        self.dist.joinpath("install.sh").write_text(
            (ROOT / ".github/scripts/install.sh").read_text()
        )
        self.assertNotEqual(self.install()[0], 0)
        self.assertEqual(self.installed(), [])

    def test_a_release_needs_every_archive_and_nothing_else(self) -> None:
        extra = self.dist / "notes.txt"
        extra.write_text("")
        with self.assertRaisesRegex(SystemExit, "Missing: nothing. Unexpected: notes.txt"):
            package(self.dist, self.version)
        extra.unlink()
        gone = "sanitaire-aarch64-apple-darwin.tar.gz"
        (self.dist / gone).unlink()
        with self.assertRaisesRegex(SystemExit, f"Missing: {re.escape(gone)}. Unexpected: nothing"):
            package(self.dist, self.version)

    def test_an_archive_has_to_be_the_one_that_was_built(self) -> None:
        built = {target: sha256(self.dist / f"sanitaire-{target}.tar.gz") for target in TARGETS}
        lost = {target: "" for target in TARGETS}
        for wrong in ({**built, TARGETS[3]: built[TARGETS[0]]}, lost, {}):
            with self.assertRaisesRegex(SystemExit, "not the archive that its build job made"):
                package(self.dist, self.version, wrong)
        package(self.dist, self.version, built)

    @unittest.skipUnless(shutil.which("sha256sum"), "older Macs have no sha256sum")
    def test_later_jobs_refuse_other_files(self) -> None:
        """Runs the step of release.yml that comes before trying, signing and drafting."""
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        for job in ("try", "attest", "draft"):
            steps = re.search(
                rf"^  {job}:\n(?:(?:    .*)?\n)*?    steps:\n((?: {{6}}.*\n)+)", workflow, re.M
            )
            names = re.findall(r"^      - (?:&|\*|name: )(.*)$", steps[1], re.M)
            self.assertEqual(names[:2], ["get-files", "refuse-other-files"], job)
        step = r"- &refuse-other-files\n(?: {8}.*\n)*? {8}run: \|\n((?: {10}.*\n)+)"
        [script] = re.findall(step, workflow)

        def refuses(packaged: str) -> bool:
            done = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", textwrap.dedent(script)],
                cwd=self.folder,
                env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "PACKAGED": packaged},
                capture_output=True,
                check=False,
            )
            return done.returncode != 0

        package(self.dist, self.version)
        names = sorted(file.name for file in self.dist.iterdir())
        packaged = "\n".join(f"{sha256(self.dist / name)} *{name}" for name in names)
        self.assertFalse(refuses(packaged))
        self.assertTrue(refuses(""))
        good = self.folder / "good"
        self.dist.rename(good)
        for what, change in {
            "changed": lambda: (self.dist / "install.sh").write_text("changed"),
            "missing": lambda: (self.dist / "install.sh").unlink(),
            "extra": lambda: (self.dist / "notes.txt").write_text(""),
            "hidden": lambda: (self.dist / ".notes").write_text(""),
            "folder": lambda: shutil.copytree(good, self.dist / "more"),
            "swapped": lambda: shutil.copy(good / names[-1], self.dist / names[-2]),
        }.items():
            with self.subTest(what):
                shutil.copytree(good, self.dist)
                self.assertFalse(refuses(packaged))
                change()
                self.assertTrue(refuses(packaged))
                shutil.rmtree(self.dist)
        self.dist.mkdir()
        self.assertTrue(refuses(packaged))
        self.assertTrue(refuses(""))

    def test_the_checksums_cover_every_file(self) -> None:
        package(self.dist, self.version)
        listed = dict(
            reversed(line.split("  "))
            for line in (self.dist / "SHA256SUMS").read_text().splitlines()
        )
        files = {file.name: sha256(file) for file in self.dist.iterdir()}
        del files["SHA256SUMS"]
        self.assertEqual(listed, files)


class Version(unittest.TestCase):
    def test_refuses_what_is_not_a_version(self) -> None:
        for wrong in ("v0.1.0", "0.1", "01.2.3", "0.1.0-beta", "0.1.0-rc.01", "0.1.0\n", ""):
            with self.assertRaisesRegex(SystemExit, "is not a version"):
                set_version(wrong)

    def test_changes_only_what_the_pattern_names(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "Cargo.toml"
            file.write_text('version = "0.0.0"\nother = "0.0.0"\n')
            replace(file, r'^(version = )"0\.0\.0"', "0.1.0")
            self.assertEqual(file.read_text(), 'version = "0.1.0"\nother = "0.0.0"\n')
            with self.assertRaisesRegex(SystemExit, "found no version to change"):
                replace(file, r'^(version = )"0\.0\.0"', "0.1.0")


if __name__ == "__main__":
    unittest.main()
