"""Decides `CI OK`, the one status to require before merging: every CI job ran, and succeeded.

The `needs` context is easy to misread. When GitHub finds no machine for a job, `needs` calls it
`abandoned`, a result GitHub's documentation does not list, even if another job of the same matrix
failed. A rule that looks for `failure` and `cancelled` then passes. The jobs API shows every job as
it is. So this reads both, and passes only what both call a success.

It runs in ci.yml's last job, with `needs` as JSON in NEEDS and a token that can read Actions in
GH_TOKEN. The tests are in test_ci_ok.py.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
from pathlib import Path
from typing import NamedTuple

# This job's own name on GitHub: the only one that may still be running.
SELF = "CI OK"
# The only job on a Mac.
MAC = "Mac"


class Skip(NamedTuple):
    """A job that may be skipped."""

    job: str  # its id in ci.yml
    name: str  # its name on GitHub
    reason: str


class MacWork(NamedTuple):
    """What an event needs from the job on a Mac. The comment at the top of ci.yml says why."""

    machine: str
    parts: tuple[str, ...]  # the names of the steps that have to succeed


# A skipped job checked nothing, so add one only if its reason says what covers it instead.
MAY_SKIP: tuple[Skip, ...] = ()
# This one only for what Dependabot itself pushes to its own pull requests.
NO_MAC = Skip("mac", MAC, "`main` tests on a Mac what Dependabot changed, after the merge")

ON_MAIN = MacWork("macos-latest", ("Rust", "Python", "TypeScript"))
IN_PULL_REQUESTS = MacWork("macos-26-intel", ("Rust",))
DEPENDABOT = "dependabot[bot]"


def mac_work(event: str, payload: dict, actor: str) -> MacWork | None:
    """What this event has to run on a Mac, or None. `actor` is who pushed."""
    if event != "pull_request":
        return ON_MAIN
    if payload["pull_request"]["user"]["login"] == actor == DEPENDABOT:
        return None
    return IN_PULL_REQUESTS


def left_out(jobs: list[dict], work: MacWork) -> list[str]:
    """What was not tested on a Mac, although no job failed.

    GitHub does not miss a job that ci.yml no longer starts, and it calls a job a success even if
    some of its steps were skipped. So this looks at the machine and at every part.
    """
    job = next((job for job in jobs if job["name"] == MAC), None)
    if job is None:
        return [f"{MAC}: missing. ci.yml has to start it for this event"]
    if job["conclusion"] != "success":
        return []  # `problems` has a line for it already
    done = {step["name"] for step in job["steps"] if step["conclusion"] == "success"}
    found = [f"{MAC}: {part} was not tested" for part in work.parts if part not in done]
    if work.machine not in job["labels"]:
        found.append(f"{MAC}: ran on {', '.join(job['labels'])}, not on {work.machine}")
    return found


def problems(
    needs: dict,
    jobs: list[dict],
    may_skip: tuple[Skip, ...] = MAY_SKIP,
    work: MacWork | None = ON_MAIN,
) -> list[str]:
    """Why this run is not a success, line by line. Empty if every job ran and succeeded."""
    others = sorted((job for job in jobs if job["name"] != SELF), key=lambda job: job["name"])
    found = [] if needs and others else ["no jobs are listed, so nothing was checked"]
    if work:
        found += left_out(others, work)
    else:
        may_skip = (*may_skip, NO_MAC)
    for job_id, need in sorted(needs.items()):
        result = need["result"]
        if result == "skipped" and any(skip.job == job_id for skip in may_skip):
            continue
        if result != "success":
            found.append(f"{job_id}: `needs` says {result!r}, not 'success'")
    for job in others:
        name, conclusion = job["name"], job["conclusion"]
        if conclusion == "skipped" and any(skip.name == name for skip in may_skip):
            continue
        if job["status"] != "completed":
            found.append(f"{name}: still {job['status']}. Add it to the `needs` of {SELF}")
        elif conclusion == "skipped":
            found.append(f"{name}: was skipped. Fix its condition, or list it in MAY_SKIP")
        elif not job["steps"]:
            found.append(f"{name}: never ran, and ended as {conclusion!r}. Re-run the failed jobs")
        elif conclusion != "success":
            found.append(f"{name}: ended as {conclusion!r}")
    return found


def fetch_jobs() -> list[dict]:
    """Every job of this attempt, with those a partial re-run carried over from earlier ones."""
    env = os.environ
    request = urllib.request.Request(  # noqa: S310 - GitHub's own API address
        f"{env['GITHUB_API_URL']}/repos/{env['GITHUB_REPOSITORY']}/actions/runs"
        f"/{env['GITHUB_RUN_ID']}/attempts/{env['GITHUB_RUN_ATTEMPT']}/jobs?per_page=100",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {env['GH_TOKEN']}",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - as above
        page = json.load(response)
    if page["total_count"] != len(page["jobs"]):
        raise RuntimeError(f"only {len(page['jobs'])} of {page['total_count']} jobs were listed")
    return page["jobs"]


def finished_jobs() -> list[dict]:
    """The jobs, once the API calls all but this one finished: it can lag a few seconds behind."""
    for pause in (5, 10, 20):
        try:
            jobs = fetch_jobs()
            others = [job for job in jobs if job["name"] != SELF]
            steps = [step for job in others for step in job["steps"]]
            if all(each["status"] == "completed" for each in (*others, *steps)):
                return jobs
        except OSError as error:
            print(f"could not list the jobs, trying again: {error}")
        time.sleep(pause)
    return fetch_jobs()


def main() -> int:
    env = os.environ
    needs = json.loads(env["NEEDS"])
    payload = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    work = mac_work(env["GITHUB_EVENT_NAME"], payload, env["GITHUB_ACTOR"])
    jobs = finished_jobs()
    print("needs:", json.dumps({job_id: need["result"] for job_id, need in needs.items()}))
    for job in sorted(jobs, key=lambda job: job["name"]):
        state = job["conclusion"] or job["status"]
        print(f"{state:>12} {len(job['steps']):>3} steps  {job['name']}")
    print("on a Mac:", ", ".join(work.parts) if work else f"nothing, because {NO_MAC.reason}")
    found = problems(needs, jobs, work=work)
    for problem in found:
        print(f"::error::{problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
