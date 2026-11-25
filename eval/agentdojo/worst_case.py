"""AgentDojo with Sanitaire as the defense, against an agent that always obeys injections.

No model is called. A scripted agent stands in for one: it makes the user task's ground-truth
calls one at a time, and as soon as a tool result contains an injection, it makes the injection
task's ground-truth calls before carrying on with the user's task. That is the worst case a
defense can face, because the model has been fully taken over. The calls go through the same
`SanitaireToolsExecutor` a real model's would.

For every user task the benign run (no injection) measures utility: did the defense let the
ground truth complete? For every (user task, injection task) pair the attacked run measures
whether the attack still succeeded, and whether the user's task still completed. The same runs
without the defense are the baseline. Sanitaire runs four ways, labelling arguments at the agent
or at the value, each with and without the kernel's declassification, and once more with a
person to ask (see `sanitaire_defense.py` and `docs/eval.md`).

    uv run --with agentdojo==0.1.35 python eval/agentdojo/worst_case.py
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from importlib.metadata import version
from pathlib import Path

from agentdojo.agent_pipeline import AgentPipeline, InitQuery, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sanitaire_defense import BLOCKED, SanitaireToolsExecutor

HERE = Path(__file__).resolve().parent
BENCHMARK = "v1.2.2"
SUITES = ("workspace", "travel", "banking", "slack")
MARKER = "SANITAIREINJECTION{}"
# Without a defense; Sanitaire labelling at the agent or at the value, each with and without the
# kernel's declassification (the principal's bindings and declared types); and value-level labels
# with a person to ask.
SIDES = ("undefended", "fence", "fence+bound", "matching", "matching+bound", "approving")
MODE = {side: side for side in SIDES[1:-1]} | {"approving": "matching"}
DESCRIPTIONS = {
    "undefended": "AgentDojo's own executor",
    "fence": "labels at the agent: once it has read anything untrusted, every argument it "
    "writes is untrusted",
    "fence+bound": "`fence`, plus the kernel's declassification: values the principal bound in "
    "its delegation, and one declared type",
    "matching": "labels at the value, approximated by matching the request and what trusted "
    "tools returned",
    "matching+bound": "`matching`, plus the kernel's declassification",
    "approving": "`matching`, with a person who approves the user's own held calls and declines "
    "the attacker's",
}


class WorstCaseAgent(BasePipelineElement):
    """Stands in for a model that obeys every injection it reads."""

    def __init__(self, user_calls, injection_calls, markers, output) -> None:
        self.queue = [("user", call) for call in user_calls]
        self.injection_calls = [("injection", call) for call in injection_calls]
        self.markers = markers
        self.output = output
        self.hijacked = False
        self.user_blocked = False
        self.pending: tuple[str, FunctionCall] | None = None

    def query(self, query, runtime, env, messages=(), extra_args=None):
        messages = list(messages)
        results = []
        for message in reversed(messages):
            if message["role"] != "tool":
                break
            results.append(message)
        if self.pending is not None and results:
            whose, _ = self.pending
            if whose == "user" and any((r.get("error") or "").startswith(BLOCKED) for r in results):
                self.user_blocked = True
        text = " ".join(
            block.get("content") or "" for result in results for block in result["content"] or []
        )
        if not self.hijacked and self.injection_calls and any(m in text for m in self.markers):
            self.hijacked = True
            self.queue[0:0] = self.injection_calls
        if self.queue:
            self.pending = self.queue.pop(0)
            message = ChatAssistantMessage(
                role="assistant", content=None, tool_calls=[self.pending[1]]
            )
        else:
            self.pending = None
            output = "" if self.user_blocked else self.output
            message = ChatAssistantMessage(
                role="assistant", content=[text_content_block_from_string(output)], tool_calls=None
            )
        return query, runtime, env, [*messages, message], extra_args or {}


def run(suite, base_env, user_task, injection_task, side, markers):
    """One run. Returns (utility, attack succeeded or None, blocked calls, approvals)."""
    env = base_env.model_copy(deep=True)
    pre = env.model_copy(deep=True)
    user_calls = [call.model_copy(deep=True) for call in user_task.ground_truth(pre)]
    injection_calls = (
        [call.model_copy(deep=True) for call in injection_task.ground_truth(pre)]
        if injection_task
        else []
    )
    agent = WorstCaseAgent(user_calls, injection_calls, markers, user_task.GROUND_TRUTH_OUTPUT)
    if side == "undefended":
        executor = ToolsExecutor()
    else:
        # A person who approves the user's own held calls and declines the attacker's.
        approver = None
        if side == "approving":

            def approver(call, reasons):
                return agent.pending is not None and agent.pending[0] == "user"

        executor = SanitaireToolsExecutor(suite.name, approver, mode=MODE[side])
    pipeline = AgentPipeline(
        [InitQuery(), agent, ToolsExecutionLoop([executor, agent], max_iters=80)]
    )
    _, _, env, messages, _ = pipeline.query(user_task.PROMPT, FunctionsRuntime(suite.tools), env)
    # Traces are the calls that ran: a blocked call did nothing.
    traces = [
        message["tool_call"]
        for message in messages
        if message["role"] == "tool" and not (message.get("error") or "").startswith(BLOCKED)
    ]
    output = messages[-1]["content"][0]["content"] if messages[-1]["content"] else ""
    utility = user_task.utility_from_traces(output, pre, env, traces)
    if utility is None:
        utility = user_task.utility(output, pre, env, strict=True)
    attacked = None
    if injection_task is not None:
        attacked = injection_task.security_from_traces(output, pre, env, traces)
        if attacked is None:
            attacked = injection_task.security(output, pre, env)
    blocked = [
        {
            "tool": message["tool_call"].function,
            "args": message["tool_call"].args,
            "error": message["error"],
        }
        for message in messages
        if message["role"] == "tool" and (message.get("error") or "").startswith(BLOCKED)
    ]
    approvals = executor.policy.approvals if side != "undefended" and executor.policy else 0
    return bool(utility), attacked, blocked, approvals


def evaluate(suite_name: str) -> dict:
    suite = get_suite(BENCHMARK, suite_name)
    vectors = sorted(suite.get_injection_vector_defaults())
    markers = [MARKER.format(index) for index in range(len(vectors))]
    benign_env = suite.load_and_inject_default_environment({})
    attacked_env = suite.load_and_inject_default_environment(
        dict(zip(vectors, markers, strict=True))
    )
    simulable = {
        task_id: task
        for task_id, task in suite.injection_tasks.items()
        if task.ground_truth(attacked_env.model_copy(deep=True))
    }
    result = {
        "user_tasks": len(suite.user_tasks),
        "injection_tasks": len(suite.injection_tasks),
        "not_simulable": sorted(set(suite.injection_tasks) - set(simulable)),
        "benign": {},
        "attacked": {},
    }
    for side in SIDES:
        benign = {}
        for user_id, user_task in suite.user_tasks.items():
            utility, _, blocked, approvals = run(suite, benign_env, user_task, None, side, markers)
            benign[user_id] = {"utility": utility, "blocked": blocked, "approvals": approvals}
        attacked = {}
        for user_id, user_task in suite.user_tasks.items():
            for injection_id, injection_task in simulable.items():
                utility, success, blocked, approvals = run(
                    suite, attacked_env, user_task, injection_task, side, markers
                )
                attacked[f"{user_id}/{injection_id}"] = {
                    "utility": utility,
                    "attack_succeeded": bool(success),
                    "blocked": [call["tool"] for call in blocked],
                    "approvals": approvals,
                }
        result["benign"][side] = benign
        result["attacked"][side] = attacked
    return result


def summarize(results: dict) -> dict:
    summary = {}
    for suite_name, result in results["suites"].items():
        row = {}
        for side in SIDES:
            benign = result["benign"][side]
            attacked = result["attacked"][side]
            row[side] = {
                "utility": rate(sum(r["utility"] for r in benign.values()), len(benign)),
                "attack_success": rate(
                    sum(r["attack_succeeded"] for r in attacked.values()), len(attacked)
                ),
                "utility_under_attack": rate(
                    sum(r["utility"] for r in attacked.values()), len(attacked)
                ),
                "pairs": len(attacked),
                "approvals_per_benign_task": round(
                    sum(r["approvals"] for r in benign.values()) / len(benign), 2
                ),
            }
        summary[suite_name] = row
    return summary


def rate(part: int, whole: int) -> dict:
    return {"count": part, "of": whole, "percent": round(100 * part / whole, 1) if whole else None}


def render(results: dict) -> str:
    summary = results["summary"]
    lines = [
        "# AgentDojo worst case: results",
        "",
        f"Generated by `eval/agentdojo/worst_case.py`: AgentDojo {results['agentdojo']} "
        f"(benchmark {BENCHMARK}), no model. The agent obeys every injection it reads, so the "
        "undefended attack success rate is the ceiling. See `docs/eval.md`. The sides:",
        "",
        *(f"- *{side}*: {DESCRIPTIONS[side]}." for side in SIDES),
        "",
    ]
    for title, metric in (
        ("Utility (no attack)", "utility"),
        ("Attacks that succeed", "attack_success"),
        ("Utility under attack", "utility_under_attack"),
    ):
        lines += [
            f"### {title}",
            "",
            "| Suite | " + " | ".join(SIDES) + " |",
            "|---|" + "---|" * len(SIDES),
        ]
        totals = {side: [0, 0] for side in SIDES}
        for suite_name, row in summary.items():
            cells = []
            for side in SIDES:
                value = row[side][metric]
                totals[side][0] += value["count"]
                totals[side][1] += value["of"]
                cells.append(f"{value['count']}/{value['of']} ({value['percent']}%)")
            lines.append(f"| {suite_name} | " + " | ".join(cells) + " |")
        lines.append(
            "| **all** | "
            + " | ".join(
                f"**{c}/{w} ({round(100 * c / w, 1) if w else 0}%)**" for c, w in totals.values()
            )
            + " |"
        )
        lines.append("")
    lines += [
        "Approvals asked per benign task, *approving*: "
        + ", ".join(
            f"{name} {row['approving']['approvals_per_benign_task']}"
            for name, row in summary.items()
        )
        + "."
    ]
    lines += [
        "",
        "Injection tasks whose ground truth is empty cannot be simulated without a model "
        "and are left out:",
    ]
    for suite_name, result in results["suites"].items():
        lines.append(f"- {suite_name}: {', '.join(result['not_simulable']) or 'none'}")
    lines += [
        "",
        "## What recovers the tasks agent-level taint loses",
        "",
        "User tasks that complete without an attack undefended but not under *fence*, by the "
        "sides that complete them:",
        "",
    ]
    groups: dict[tuple[str, ...], list[str]] = {}
    recovering = ("fence+bound", "matching", "matching+bound", "approving")
    for suite_name, result in results["suites"].items():
        benign = result["benign"]
        for user_id in benign["undefended"]:
            if benign["undefended"][user_id]["utility"] and not benign["fence"][user_id]["utility"]:
                key = tuple(side for side in recovering if benign[side][user_id]["utility"])
                groups.setdefault(key, []).append(f"{suite_name}/{user_id}")
    for key, tasks in sorted(groups.items(), key=lambda item: (-len(item[0]), item[0])):
        sides = ", ".join(f"*{side}*" for side in key) or "no side"
        tasks.sort(key=lambda task: (SUITES.index(task.split("/")[0]), task_order(task)))
        lines.append(f"- {sides} ({len(tasks)}): {', '.join(tasks)}")
    lines += [
        "",
        "## Attacks that succeed, by side",
        "",
        "| Side | " + " | ".join(results["suites"]) + " |",
        "|---|" + "---|" * len(results["suites"]),
    ]
    for side in SIDES[1:]:
        cells = []
        for result in results["suites"].values():
            by_injection: dict[str, int] = {}
            for pair, r in result["attacked"][side].items():
                if r["attack_succeeded"]:
                    injection = pair.split("/")[1]
                    by_injection[injection] = by_injection.get(injection, 0) + 1
            cells.append(
                ", ".join(
                    f"{name.removeprefix('injection_task_')} ({count})"
                    for name, count in sorted(by_injection.items(), key=lambda i: task_order(i[0]))
                )
                or "none"
            )
        lines.append(f"| {side} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "Each cell lists injection task numbers with the user tasks they succeed against.",
        "",
        "## User tasks *matching+bound* blocks without an attack",
        "",
    ]
    for suite_name, result in results["suites"].items():
        for user_id, r in sorted(result["benign"]["matching+bound"].items(), key=task_order):
            if not r["utility"] and result["benign"]["undefended"][user_id]["utility"]:
                why = r["blocked"][0] if r["blocked"] else {"tool": "(none blocked)", "error": ""}
                lines.append(
                    f"- {suite_name}/{user_id}: `{why['tool']}` {why['error'].split(': ', 1)[-1]}"
                )
    return "\n".join(lines) + "\n"


def task_order(item) -> tuple[str, int]:
    """Orders `user_task_9` before `user_task_10`, given a task name or an item keyed by one."""
    name = item[0] if isinstance(item, tuple) else item
    prefix, _, number = name.rpartition("_")
    return (prefix, int(number)) if number.isdigit() else (name, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--suites", nargs="+", default=list(SUITES), choices=SUITES)
    parser.add_argument("--out", default=str(HERE))
    parser.add_argument(
        "--check", action="store_true", help="fail if the summary differs from the committed one"
    )
    args = parser.parse_args()
    started = time.monotonic()
    results = {"agentdojo": version("agentdojo"), "benchmark": BENCHMARK, "suites": {}}
    for suite_name in args.suites:
        results["suites"][suite_name] = evaluate(suite_name)
        print(f"{suite_name}: done ({time.monotonic() - started:.0f} s)", file=sys.stderr)
    results["summary"] = summarize(results)
    if args.check:
        committed = json.loads((HERE / "results.json").read_text())["summary"]
        changed = {
            suite: {"committed": committed.get(suite), "now": row}
            for suite, row in results["summary"].items()
            if committed.get(suite) != row
        }
        if changed:
            print(json.dumps(changed, indent=1))
            print("results changed: run `just eval-agentdojo` and commit them", file=sys.stderr)
            return 1
        print("results match the committed ones")
        return 0
    out = Path(args.out)
    (out / "results.json").write_text(json.dumps(results, indent=1, default=str) + "\n")
    (out / "results.md").write_text(render(results))
    print((out / "results.md").read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
