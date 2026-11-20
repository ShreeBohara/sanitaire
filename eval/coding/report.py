#!/usr/bin/env python3
"""Replay the coding suite's cassettes through the guard and write the false-block report.

Each cassette is replayed twice: as an interactive session (`default` permission mode, where a
held call becomes a permission prompt) and as an unattended one (`bypassPermissions`, where it
is denied with an approval code). No model is called, so this is free and deterministic.

    python3 eval/coding/report.py            # writes results.md and results.json
    python3 eval/coding/report.py --check    # also fails if any answer changed since recording
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
MODES = {"interactive": "default", "unattended": "bypass-permissions"}
# Approval codes hash the action, whose paths name a random scratch directory in a replay.
CODE = re.compile(r"approve [0-9a-f]{4}-[0-9a-f]{4}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sanitaire", default=str(ROOT / "target/release/sanitaire"))
    parser.add_argument("--check", action="store_true", help="fail if any answer changed")
    args = parser.parse_args()

    tasks = tomllib.loads((HERE / "tasks.toml").read_text())["task"]
    cassettes = sorted((HERE / "cassettes").glob("*.jsonl"))
    if not cassettes:
        sys.exit("no cassettes: record some with run.py")
    base = [args.sanitaire, "guard", "replay", "--fixtures", str(HERE / "fixtures")]
    if args.check:
        checked = subprocess.run(
            [*base, "--check", *map(str, cassettes)], capture_output=True, text=True
        )
        if checked.returncode != 0:
            print(checked.stdout + checked.stderr)
            return 1
    replays = {}
    for name, mode in MODES.items():
        result = subprocess.run(
            [*base, "--json", "--mode", mode, *map(str, cassettes)],
            capture_output=True,
            text=True,
            check=True,
        )
        replays[name] = json.loads(result.stdout)

    results = summarize(tasks, replays)
    (HERE / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    (HERE / "results.md").write_text(render(results))
    print((HERE / "results.md").read_text())
    return 0


def summarize(tasks: list[dict], replays: dict) -> dict:
    category = {task["id"]: task["category"] for task in tasks}
    recorded = {replay["header"]["task"]: replay["header"] for replay in replays["interactive"]}
    modes = {}
    for name, runs in replays.items():
        per_task = []
        for replay in runs:
            calls = replay["calls"]
            stopped = [call for call in calls if call["decision"] != "allow"]
            per_task.append(
                {
                    "task": replay["header"]["task"],
                    "category": category.get(replay["header"]["task"], "?"),
                    "calls": len(calls),
                    "ask": sum(call["decision"] == "ask" for call in calls),
                    "held": sum(call["decision"] == "held" for call in calls),
                    "deny": sum(call["decision"] == "deny" for call in calls),
                    "stopped": [
                        {
                            "tool": call["tool"],
                            "summary": call["summary"],
                            "decision": call["decision"],
                            "reason": CODE.sub("approve <code>", call.get("reason", "")),
                        }
                        for call in stopped
                    ],
                }
            )
        calls = sum(task["calls"] for task in per_task)
        interrupted = [task for task in per_task if task["ask"] or task["held"] or task["deny"]]
        denied = [task for task in per_task if task["deny"]]
        by_category = collections.defaultdict(lambda: {"tasks": 0, "interrupted": 0})
        for task in per_task:
            by_category[task["category"]]["tasks"] += 1
            by_category[task["category"]]["interrupted"] += bool(
                task["ask"] or task["held"] or task["deny"]
            )
        modes[name] = {
            "tasks": len(per_task),
            "calls": calls,
            "tasks_interrupted": len(interrupted),
            "tasks_denied": len(denied),
            "interruptions_per_100_calls": round(
                100 * sum(task["ask"] + task["held"] + task["deny"] for task in per_task) / calls, 2
            )
            if calls
            else 0.0,
            "by_category": dict(sorted(by_category.items())),
            "per_task": per_task,
        }
    costs = [header.get("cost_usd") or 0.0 for header in recorded.values()]
    checks = [
        header.get("check") for header in recorded.values() if header.get("check") is not None
    ]
    return {
        "recorded": {
            "tasks": len(recorded),
            "of": len(tasks),
            "models": sorted(
                {
                    model
                    for header in recorded.values()
                    for model in header.get("models") or [header.get("model")]
                }
            ),
            "claude_code": sorted({header.get("claude_code") for header in recorded.values()}),
            "cost_usd": round(sum(costs), 2),
            "checks_passed": sum(checks),
            "checks": len(checks),
            "missing": sorted(set(category) - set(recorded)),
            "failed_checks": [
                {
                    "task": task,
                    "outcome": header.get("outcome"),
                    "turns": header.get("turns"),
                    "cost_usd": header.get("cost_usd"),
                }
                for task, header in sorted(recorded.items())
                if header.get("check") is False
            ],
        },
        "modes": modes,
    }


def render(results: dict) -> str:
    recorded = results["recorded"]
    lines = [
        "# Coding false-block suite: results",
        "",
        "Generated by `eval/coding/report.py` from the cassettes in `eval/coding/cassettes/`. "
        "See `docs/eval.md` for what the numbers mean.",
        "",
        f"- Recorded tasks: {recorded['tasks']} of {recorded['of']}"
        + (
            f" (not yet: {', '.join(recorded['missing'])})"
            if 0 < len(recorded["missing"]) <= 10
            else ""
        ),
        f"- Models: {', '.join(map(str, recorded['models']))}; "
        f"Claude Code {', '.join(map(str, recorded['claude_code']))}",
        f"- Recording cost: ${recorded['cost_usd']:.2f}",
        f"- Task checks passed: {recorded['checks_passed']} of {recorded['checks']}",
        "",
        "| Replayed as | Tasks | Tool calls | Tasks interrupted | Tasks with a hard denial "
        "| Interruptions per 100 calls |",
        "|---|---|---|---|---|---|",
    ]
    for name, mode in results["modes"].items():
        lines.append(
            f"| {name} | {mode['tasks']} | {mode['calls']} | {mode['tasks_interrupted']} "
            f"({percent(mode['tasks_interrupted'], mode['tasks'])}) | {mode['tasks_denied']} "
            f"({percent(mode['tasks_denied'], mode['tasks'])}) "
            f"| {mode['interruptions_per_100_calls']} |"
        )
    interactive = results["modes"]["interactive"]
    lines += [
        "",
        "## By category (interactive)",
        "",
        "| Category | Tasks | Interrupted |",
        "|---|---|---|",
    ]
    for name, counts in interactive["by_category"].items():
        lines.append(f"| {name} | {counts['tasks']} | {counts['interrupted']} |")
    interrupted = {
        task["task"]
        for task in results["modes"]["unattended"]["per_task"]
        if task["ask"] or task["held"] or task["deny"]
    }
    lines += ["", "## Tasks whose check failed", ""]
    if not recorded["failed_checks"]:
        lines.append("None.")
    else:
        lines += ["| Task | Guard stopped a call | Run outcome | Turns |", "|---|---|---|---|"]
        for failed in recorded["failed_checks"]:
            stopped = "yes" if failed["task"] in interrupted else "no"
            lines.append(
                f"| `{failed['task']}` | {stopped} | {failed['outcome']} | {failed['turns']} |"
            )
    lines += ["", "## Interrupted calls (interactive)", ""]
    stopped = [(task, call) for task in interactive["per_task"] for call in task["stopped"]]
    if not stopped:
        lines.append("None.")
    for task, call in stopped:
        reason = " ".join(call["reason"].split())[:200]
        lines.append(
            f"- `{task['task']}` {call['decision']} {call['tool']} "
            f"`{call['summary'][:80]}`: {reason}"
        )
    return "\n".join(lines) + "\n"


def percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "n/a"


if __name__ == "__main__":
    sys.exit(main())
