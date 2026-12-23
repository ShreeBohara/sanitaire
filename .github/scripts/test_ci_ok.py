"""Tests for the rule behind `CI OK`: python3 -m unittest discover -s .github/scripts"""
# ruff: noqa: PT009 - unittest, so that CI can run these with nothing installed

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from ci_ok import DEPENDABOT, MACS, SELF, Skip, macs_for, problems

# The jobs API's answer for the first attempt of run 51121767756, without the fields the rule does
# not read. Two macOS jobs never got a machine, and the rule of the time passed.
NEVER_RAN = json.loads((Path(__file__).parent / "testdata" / "jobs_never_ran.json").read_text())
NEEDS = {"rust": {"result": "success"}, "docs": {"result": "success"}}
INTEL = "Rust (macos-26-intel)"


def jobs_with(**docs: object) -> list[dict]:
    """That run with every job a success, except for what `docs` changes in its docs job."""
    jobs = copy.deepcopy(NEVER_RAN)
    for job in jobs:
        job["conclusion"] = "success"
        job["steps"] = job["steps"] or [{"name": "Set up job", "conclusion": "success"}]
        if job["name"] == "Docs build":
            job.update(docs)
    return jobs


class CiOk(unittest.TestCase):
    def test_every_job_ran_and_succeeded(self) -> None:
        self.assertEqual(problems(NEEDS, jobs_with()), [])

    def test_jobs_that_never_ran_fail_even_if_needs_calls_them_a_success(self) -> None:
        names = [problem.split(": never ran")[0] for problem in problems(NEEDS, NEVER_RAN)]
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

    def test_every_event_has_its_own_macs(self) -> None:
        def missing(jobs: list[dict], event: str, author: str = "me", actor: str = "me") -> list:
            macs = macs_for(event, {"pull_request": {"user": {"login": author}}}, actor)
            return [found.split(": missing")[0] for found in problems(NEEDS, jobs, macs=macs)]

        others = [job for job in jobs_with() if job["name"] not in MACS]
        with_intel = [*others, {**others[0], "name": INTEL}]
        self.assertEqual(missing(with_intel, "pull_request"), [])
        self.assertEqual(missing(others, "pull_request"), [INTEL])
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertEqual(missing(jobs_with(), event), [])
                # The Mac of a pull request does not stand in for the others.
                self.assertEqual(missing(with_intel, event), list(MACS))
        # Only what Dependabot itself pushed to its own pull request needs no Mac.
        self.assertEqual(missing(others, "pull_request", DEPENDABOT, DEPENDABOT), [])
        self.assertEqual(missing(others, "pull_request", DEPENDABOT, "me"), [INTEL])
        self.assertEqual(missing(others, "pull_request", "me", DEPENDABOT), [INTEL])
        self.assertEqual(missing(others, "push", DEPENDABOT, DEPENDABOT), list(MACS))

    def test_a_mac_that_dependabot_did_start_still_has_to_pass(self) -> None:
        others = [job for job in jobs_with() if job["name"] not in MACS]
        failed = [*others, {**others[0], "name": INTEL, "conclusion": "failure"}]
        self.assertEqual(problems(NEEDS, failed, macs=()), [f"{INTEL}: ended as 'failure'"])

    def test_a_push_has_no_pull_request_in_its_event(self) -> None:
        self.assertEqual(macs_for("push", {"ref": "refs/heads/main"}, "me"), MACS)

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
