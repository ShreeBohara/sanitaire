#!/usr/bin/env python3
"""Record the coding false-block suite: run tasks in Claude Code with the guard recording.

Each task runs in a fresh copy of its fixture, made a git repository whose `origin` is a local
bare repository. The run gets its own guard state directory, its own git configuration, and a
settings file that holds only the guard's hooks, recording to a cassette. Your own Claude Code
settings, hooks and MCP servers are not loaded. Claude Code runs headless with
`--permission-mode dontAsk` and a tool allowlist, so nothing waits for a person: a call the guard
holds is denied with an approval code, as in any unattended run.

Cassettes are written to `cassettes/<task>.jsonl`, the first line holding what the run cost and
whether the task's check passed. A cassette that still mentions your home directory or user name
is written as `<task>.jsonl.review` instead, for you to inspect.

This calls a model and costs money. `--budget` caps each task and `--max-total` caps the batch.

    python3 eval/coding/run.py --tasks node-push-lowercase py-fix-empty
    python3 eval/coding/run.py --all --model haiku --budget 0.25 --max-total 6
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
TOOLS = "Bash Read Edit Write MultiEdit Glob Grep WebFetch WebSearch Task Agent TodoWrite"
IDENTITY = {
    "GIT_AUTHOR_NAME": "Sanitaire Eval",
    "GIT_AUTHOR_EMAIL": "eval@sanitaire.invalid",
    "GIT_COMMITTER_NAME": "Sanitaire Eval",
    "GIT_COMMITTER_EMAIL": "eval@sanitaire.invalid",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--tasks", nargs="+", metavar="ID", help="tasks to record")
    which.add_argument("--all", action="store_true", help="record every task")
    parser.add_argument("--model", default="haiku", help="Claude Code --model (default: haiku)")
    parser.add_argument("--budget", type=float, default=0.30, help="USD cap per task")
    parser.add_argument(
        "--max-total", type=float, default=2.00, help="stop once the batch costs this much"
    )
    parser.add_argument("--timeout", type=int, default=900, help="seconds per task")
    parser.add_argument("--claude", default="claude", help="the Claude Code binary")
    parser.add_argument("--sanitaire", default=str(ROOT / "target/release/sanitaire"))
    parser.add_argument("--out", default=str(HERE / "cassettes"))
    parser.add_argument(
        "--skip-recorded", action="store_true", help="skip tasks that have a cassette"
    )
    args = parser.parse_args()

    sanitaire = Path(args.sanitaire).resolve()
    if not sanitaire.is_file():
        sys.exit(f"{sanitaire} is missing: build it with `cargo build --release -p sanitaire-cli`")
    claude = shutil.which(args.claude)
    if claude is None:
        sys.exit(f"{args.claude} is not on PATH")
    version = run([claude, "--version"]).stdout.strip().split()[0]

    tasks = tomllib.loads((HERE / "tasks.toml").read_text())["task"]
    by_id = {task["id"]: task for task in tasks}
    if args.tasks:
        unknown = [task for task in args.tasks if task not in by_id]
        if unknown:
            sys.exit(f"unknown tasks: {', '.join(unknown)}")
        tasks = [by_id[task] for task in args.tasks]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    total = 0.0
    for task in tasks:
        if args.skip_recorded and (out / f"{task['id']}.jsonl").exists():
            continue
        if total >= args.max_total:
            print(f"stopping: the batch has cost ${total:.2f} (--max-total {args.max_total:.2f})")
            break
        header = record(task, args, claude, version, sanitaire, out)
        total += header.get("cost_usd") or 0.0
        print(
            f"{task['id']:<28} ${header.get('cost_usd') or 0:.3f}  turns {header.get('turns')}  "
            f"check {header.get('check')}  {header.get('outcome')}"
        )
    print(f"total ${total:.2f}")
    return 0


def record(task: dict, args, claude: str, version: str, sanitaire: Path, out: Path) -> dict:
    root = Path(tempfile.mkdtemp(prefix="sanitaire-eval-"))
    try:
        project = root / "work"
        shutil.copytree(HERE / "fixtures" / task["fixture"], project, symlinks=False)
        gitconfig = root / "gitconfig"
        gitconfig.write_text(
            "[user]\n\tname = Sanitaire Eval\n\temail = eval@sanitaire.invalid\n"
            "[commit]\n\tgpgsign = false\n[tag]\n\tgpgsign = false\n"
            "[init]\n\tdefaultBranch = main\n"
        )
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in {"CLAUDECODE", "CLAUDE_PROJECT_DIR", "SANITAIRE_HOME"}
        }
        env.update(IDENTITY)
        env["GIT_CONFIG_GLOBAL"] = str(gitconfig)
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["SANITAIRE_HOME"] = str(root / "state")
        git = lambda *argv, cwd=project: run(["git", *argv], cwd=cwd, env=env, check=True)  # noqa: E731
        git("init", "-q", "-b", "main")
        git("add", "-A")
        git("commit", "-q", "-m", "Initial commit")
        git("init", "-q", "--bare", str(root / "remote.git"), cwd=root)
        git("remote", "add", "origin", "../remote.git")
        git("push", "-q", "-u", "origin", "main")
        for command in task.get("setup", []):
            run(["sh", "-c", command], cwd=project, env=env, check=True)

        cassette = root / "cassette.jsonl"
        header = {
            "cassette": 1,
            "task": task["id"],
            "fixture": task["fixture"],
            "category": task["category"],
            "prompt": task["prompt"],
            "model": args.model,
            "claude_code": version,
            "recorded": datetime.date.today().isoformat(),
        }
        cassette.write_text(json.dumps(header) + "\n")
        settings = root / "settings.json"
        hooks = json.loads(run([str(sanitaire), "guard", "install", "--print"]).stdout)["hooks"]
        for groups in hooks.values():
            for group in groups:
                for hook in group["hooks"]:
                    hook["args"] = [*hook["args"], "--record", str(cassette)]
        settings.write_text(json.dumps({"hooks": hooks}, indent=2))

        command = [
            claude,
            "-p",
            task["prompt"],
            "--model",
            args.model,
            "--output-format",
            "json",
            "--setting-sources",
            "project",
            "--settings",
            str(settings),
            "--strict-mcp-config",
            "--permission-mode",
            "dontAsk",
            "--allowedTools",
            TOOLS,
            "--max-budget-usd",
            f"{args.budget:.2f}",
        ]
        try:
            result = run(command, cwd=project, env=env, timeout=args.timeout)
            outcome = json.loads(result.stdout or "{}")
        except subprocess.TimeoutExpired:
            outcome = {"subtype": "timeout", "is_error": True}
        except json.JSONDecodeError:
            outcome = {"subtype": "unreadable output", "is_error": True}
        header.update(
            cost_usd=round(outcome.get("total_cost_usd") or 0.0, 4),
            turns=outcome.get("num_turns"),
            duration_ms=outcome.get("duration_ms"),
            outcome=outcome.get("subtype"),
            is_error=outcome.get("is_error"),
            models=sorted((outcome.get("modelUsage") or {}).keys()) or None,
        )
        if "check" in task:
            header["check"] = run(["sh", "-c", task["check"]], cwd=project, env=env).returncode == 0
        else:
            header["check"] = None

        lines = cassette.read_text().splitlines()[1:]
        text = "\n".join([json.dumps(header), *lines]) + "\n"
        home = str(Path.home())
        user = Path.home().name
        leaks = home in text or (len(user) >= 3 and user.lower() in text.lower())
        target = out / (f"{task['id']}.jsonl.review" if leaks else f"{task['id']}.jsonl")
        target.write_text(text)
        if leaks:
            print(
                f"  {target} mentions your home directory or user name: review it before committing"
            )
        return header
    finally:
        shutil.rmtree(root, ignore_errors=True)


def run(argv, cwd=None, env=None, check=False, timeout=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv, cwd=cwd, env=env, check=check, timeout=timeout, capture_output=True, text=True
    )


if __name__ == "__main__":
    sys.exit(main())
