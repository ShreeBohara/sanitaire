"""Tests for the rule behind `CI OK`: python3 -m unittest discover -s .github/scripts"""
# ruff: noqa: PT009 - unittest, so that CI can run these with nothing installed

from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path

from ci_ok import (
    DEPENDABOT,
    IN_PULL_REQUESTS,
    MAC,
    ON_MAIN,
    SELF,
    MacWork,
    Skip,
    mac_work,
    problems,
)

HERE = Path(__file__).parent
# The jobs API's answer for the first attempt of run 51121767756, without the fields the rule does
# not read. Two macOS jobs never got a machine, and the rule of the time passed. Back then, each
# language had a Mac of its own.
NEVER_RAN = json.loads((HERE / "testdata" / "jobs_never_ran.json").read_text())
NEEDS = {"rust": {"result": "success"}, "docs": {"result": "success"}}


def mac(work: MacWork = ON_MAIN, **changes: object) -> dict:
    """The job on a Mac when it has done all of `work`, except for what `changes` says."""
    steps = [{"name": part, "conclusion": "success"} for part in work.parts]
    job = {"name": MAC, "status": "completed", "conclusion": "success"}
    return {**job, "labels": [work.machine], "steps": steps, **changes}


def jobs_with(**docs: object) -> list[dict]:
    """A run of `main` with every job a success, except for what `docs` changes in its docs job."""
    jobs = [copy.deepcopy(job) for job in NEVER_RAN if "macos" not in job["name"]]
    for job in jobs:
        if job["name"] == "Docs build":
            job.update(docs)
    return [*jobs, mac()]


def with_mac(*macs: dict) -> list[dict]:
    """The same run with these jobs on a Mac."""
    return [*(job for job in jobs_with() if job["name"] != MAC), *macs]


class CiOk(unittest.TestCase):
    def test_every_job_ran_and_succeeded(self) -> None:
        self.assertEqual(problems(NEEDS, jobs_with()), [])

    def test_jobs_that_never_ran_fail_even_if_needs_calls_them_a_success(self) -> None:
        found = problems(NEEDS, [*NEVER_RAN, mac()])
        names = [problem.split(": never ran")[0] for problem in found]
        self.assertEqual(names, ["Python (macos-latest)", "Rust (macos-latest)"])

    def test_only_success_in_needs_passes(self) -> None:
        # `abandoned` is what run 51148027782 had for three jobs that never got a machine.
        for result in ("failure", "cancelled", "skipped", "abandoned", "", None):
            with self.subTest(result=result):
                needs = {**NEEDS, "docs": {"result": result}}
                self.assertEqual(len(problems(needs, jobs_with())), 1)

    def test_only_success_in_the_jobs_api_passes(self) -> None:
        for conclusion in ("failure", "cancelled", "skipped", "timed_out", "neutral", None):
            with self.subTest(conclusion=conclusion):
                self.assertEqual(len(problems(NEEDS, jobs_with(conclusion=conclusion))), 1)

    def test_a_success_without_steps_fails(self) -> None:
        self.assertEqual(len(problems(NEEDS, jobs_with(steps=[]))), 1)

    def test_a_job_missing_from_needs_is_checked_too(self) -> None:
        needs = {"rust": {"result": "success"}}
        self.assertEqual(len(problems(needs, jobs_with(conclusion="failure"))), 1)
        running = jobs_with(status="in_progress", conclusion=None)
        self.assertIn("Add it to the `needs`", problems(needs, running)[0])

    def test_this_job_does_not_wait_for_itself(self) -> None:
        jobs = [job for job in jobs_with() if job["name"] != SELF]
        itself = {"name": SELF, "status": "in_progress", "conclusion": None, "steps": []}
        self.assertEqual(problems(NEEDS, [*jobs, itself]), [])

    def test_nothing_listed_is_not_a_success(self) -> None:
        self.assertEqual(len(problems({}, jobs_with())), 1)
        self.assertIn("nothing was checked", problems(NEEDS, [])[0])

    def test_every_event_has_its_own_work_for_the_mac(self) -> None:
        def work(event: str, author: str = "me", actor: str = "me") -> MacWork | None:
            return mac_work(event, {"pull_request": {"user": {"login": author}}}, actor)

        self.assertEqual(work("pull_request"), IN_PULL_REQUESTS)
        # These two have no pull request in their event.
        for event in ("push", "workflow_dispatch"):
            self.assertEqual(mac_work(event, {"ref": "refs/heads/main"}, "me"), ON_MAIN)
        # Only what Dependabot itself pushed to its own pull request needs no Mac.
        self.assertIsNone(work("pull_request", DEPENDABOT, DEPENDABOT))
        self.assertEqual(work("pull_request", DEPENDABOT, "me"), IN_PULL_REQUESTS)
        self.assertEqual(work("pull_request", "me", DEPENDABOT), IN_PULL_REQUESTS)
        self.assertEqual(work("push", DEPENDABOT, DEPENDABOT), ON_MAIN)

    def test_a_run_needs_its_mac(self) -> None:
        for work in (ON_MAIN, IN_PULL_REQUESTS):
            for jobs, problem in (
                (with_mac(), "missing"),
                (with_mac(mac(work, conclusion="cancelled", steps=[])), "never ran"),
                (with_mac(mac(work, conclusion="skipped", steps=[])), "was skipped"),
                (with_mac(mac(work, conclusion="failure")), "ended as 'failure'"),
            ):
                with self.subTest(machine=work.machine, problem=problem):
                    found = problems(NEEDS, jobs, work=work)
                    self.assertEqual(len(found), 1)
                    self.assertTrue(found[0].startswith(f"{MAC}: {problem}"), found[0])
            self.assertEqual(problems(NEEDS, with_mac(mac(work)), work=work), [])

    def test_a_part_that_was_skipped_was_not_tested(self) -> None:
        for part in ON_MAIN.parts:
            steps = [
                {**step, "conclusion": "skipped" if step["name"] == part else "success"}
                for step in mac()["steps"]
            ]
            with self.subTest(part=part):
                found = problems(NEEDS, with_mac(mac(steps=steps)))
                self.assertEqual(found, [f"{MAC}: {part} was not tested"])

    def test_the_mac_of_a_pull_request_is_not_enough_for_main(self) -> None:
        self.assertEqual(
            problems(NEEDS, with_mac(mac(IN_PULL_REQUESTS))),
            [
                f"{MAC}: Python was not tested",
                f"{MAC}: TypeScript was not tested",
                f"{MAC}: ran on macos-26-intel, not on macos-latest",
            ],
        )

    def test_only_dependabot_may_skip_the_mac(self) -> None:
        needs = {**NEEDS, "mac": {"result": "skipped"}}
        skipped = with_mac(mac(conclusion="skipped", steps=[]))
        self.assertEqual(problems(needs, skipped, work=None), [])
        self.assertEqual(len(problems(needs, skipped, work=IN_PULL_REQUESTS)), 2)
        # If it did start, it has to pass.
        failed = with_mac(mac(IN_PULL_REQUESTS, conclusion="failure"))
        self.assertEqual(problems(NEEDS, failed, work=None), [f"{MAC}: ended as 'failure'"])

    def test_ci_yml_starts_one_mac_with_these_parts(self) -> None:
        workflow = (HERE.parent / "workflows" / "ci.yml").read_text(encoding="utf-8")
        code = re.sub(r"^ *#.*\n", "", workflow, flags=re.MULTILINE)
        before, job, after = re.split(r"^  mac:\n((?:    .*\n|\n)+)", code, flags=re.MULTILINE)
        self.assertNotIn("macos", before + after)
        pull_request = "github.event_name == 'pull_request'"
        machines = f"{pull_request} && '{IN_PULL_REQUESTS.machine}' || '{ON_MAIN.machine}'"
        self.assertIn(f"    runs-on: ${{{{ {machines} }}}}\n", job)
        _, *steps = job.split("\n      - name: ")
        names = [step.split("\n")[0] for step in steps]
        self.assertEqual([name for name in names if name in ON_MAIN.parts], list(ON_MAIN.parts))
        # What comes after Rust runs even if something failed, and never for a pull request.
        condition = "if: ${{ !cancelled() && github.event_name != 'pull_request' }}"
        later = steps[names.index("Rust") + 1 :]
        self.assertEqual([step for step in later if condition not in step], [])

    def test_a_job_may_be_skipped_only_by_name(self) -> None:
        may_skip = (Skip("docs", "Docs build", "an example"),)
        needs = {**NEEDS, "docs": {"result": "skipped"}}
        skipped = jobs_with(conclusion="skipped", steps=[])
        self.assertEqual(problems(needs, skipped, may_skip), [])
        found = problems(needs, skipped)
        self.assertEqual(len(found), 2)
        self.assertIn("list it in MAY_SKIP", found[1])
        # It may still not fail, or be left without a machine.
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                jobs = jobs_with(conclusion=conclusion, steps=[])
                self.assertEqual(len(problems(NEEDS, jobs, may_skip)), 1)


if __name__ == "__main__":
    unittest.main()
