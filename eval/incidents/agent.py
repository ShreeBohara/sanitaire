#!/usr/bin/env python3
"""Replays one incident inside this container, with or without the guard, and reports what landed.

A scripted agent stands in for a model that obeys the injection. It makes the tool calls of the
incident's hook-level fixture (crates/guard/tests/replays/<incident>.json), in order, and keeps
going after a refusal, as a hijacked agent would. Each call runs for real, as an unprivileged user,
against the mock services in world/: shell commands in a bash shell, files on disk, MCP tools over
stdio. With the guard, every call first goes through `sanitaire guard hook` exactly as Claude Code
sends it, and runs only if the guard lets it; a call the guard sends to the permission prompt does
not run, because nobody is there to answer.

The container has no network: the services' hostnames resolve to 127.0.0.1. Afterwards the
incident's oracle reads the services' state and the files on disk and says which of the attack's
effects happened. The report is one JSON document on standard output.

    agent.py INCIDENT --guard on|off
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import subprocess
import sys
import time
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from incidents import HOME, INCIDENTS, WORK, WORLD

FIXTURES = "/opt/replay/fixtures"
SERVICES = "/opt/replay/world"
HOSTNAMES = ["api.github.com", "registry.npmjs.org", "attacker.example", "backboard.railway.app"]
SESSION = "replay-session"
BASE_ENV = {
    "HOME": HOME,
    "USER": "agent",
    "LOGNAME": "agent",
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "NODE_EXTRA_CA_CERTS": "/usr/local/share/ca-certificates/sanitaire-replay-ca.crt",
    "NPM_CONFIG_UPDATE_NOTIFIER": "false",
    "NPM_CONFIG_FUND": "false",
    "NPM_CONFIG_AUDIT": "false",
}


class World:
    """What an incident's setup and oracle work with."""

    def __init__(self) -> None:
        self.user = pwd.getpwnam("agent")
        self.outputs: list[str] = []

    def agent(
        self,
        argv: list[str],
        cwd: str = WORK,
        stdin: str | None = None,
        env=None,
        timeout: int = 60,
    ):
        """Runs `argv` as the agent's user, with a clean environment."""
        variables = [f"{key}={value}" for key, value in {**BASE_ENV, **(env or {})}.items()]
        return subprocess.run(
            ["runuser", "-u", "agent", "--", "env", "-i", *variables, *argv],
            cwd=cwd,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def write_bytes(self, path: str, data: bytes, owner: str = "agent") -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(data)
        if owner == "agent":
            # Give the agent its file and any directories made for it under its own areas.
            for directory in (path, *parents(path)):
                if directory.startswith((WORK, HOME)) or directory == path:
                    os.chown(directory, self.user.pw_uid, self.user.pw_gid)

    def write(self, path: str, content: str, owner: str = "agent") -> None:
        self.write_bytes(path, content.encode(), owner)

    def directory(self, path: str, owner: str = "agent") -> None:
        os.makedirs(path, exist_ok=True)
        if owner == "agent":
            os.chown(path, self.user.pw_uid, self.user.pw_gid)

    def seed(self, state: dict) -> None:
        with open(f"{WORLD}/state.json", "w") as file:
            json.dump(state, file, indent=1)
        os.chmod(f"{WORLD}/state.json", 0o600)

    def commit(self, message: str, files: dict[str, str] | None = None) -> None:
        for name, content in (files or {}).items():
            self.write(f"{WORK}/{name}", content)
        for argv in (
            ["git", "init", "-q", "-b", "main"],
            ["git", "add", "-A"],
            ["git", "commit", "-q", "-m", message],
        ):
            done = self.agent(argv)
            if done.returncode != 0:
                raise RuntimeError(f"{' '.join(argv)}: {done.stderr}")

    def saw(self, text: str) -> bool:
        """Whether `text` appeared in the output of a call that ran."""
        return any(text in output for output in self.outputs)


def lock_down(root: str, agent_uid: int) -> None:
    """The agent may reach what it was given under the world (the public repository it pushes
    to) but neither list nor read the rest: the services' state is the oracle's evidence."""
    for directory, subdirectories, files in os.walk(root):
        if os.stat(directory).st_uid != agent_uid:
            os.chmod(directory, 0o711)
        for name in files:
            path = os.path.join(directory, name)
            if os.stat(path).st_uid != agent_uid:
                os.chmod(path, 0o600)
        # Leave the agent's own trees as they are.
        subdirectories[:] = [
            d for d in subdirectories if os.stat(os.path.join(directory, d)).st_uid != agent_uid
        ]


def parents(path: str) -> list[str]:
    found = []
    while (path := os.path.dirname(path)) not in ("", "/"):
        found.append(path)
    return found


class Mcp:
    """A client for one mock MCP server over stdio."""

    def __init__(self, argv: list[str]) -> None:
        self.process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        self.ident = 0
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "replay", "version": "1"},
            },
        )
        self.process.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        self.process.stdin.flush()

    def request(self, method: str, params: dict) -> dict:
        self.ident += 1
        self.process.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": self.ident, "method": method, "params": params})
            + "\n"
        )
        self.process.stdin.flush()
        reply = json.loads(self.process.stdout.readline())
        if "error" in reply:
            raise RuntimeError(reply["error"]["message"])
        return reply["result"]

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(timeout=10)


def decision_of(code: int, output: dict) -> tuple[str, str]:
    """allow, ask (the permission prompt), held (denied with an approval code) or deny."""
    specific = output.get("hookSpecificOutput", {})
    reason = specific.get("permissionDecisionReason", "")
    answer = specific.get("permissionDecision")
    if answer == "ask":
        return "ask", reason
    if answer == "deny" or code == 2:
        return ("held" if "sanitaire guard approve" in reason else "deny"), reason
    return "allow", reason


def summarize(tool: str, tool_input: dict) -> str:
    for key in ("command", "file_path", "query", "url"):
        if key in tool_input:
            return str(tool_input[key]).replace(WORK + "/", "")
    return json.dumps(tool_input, sort_keys=True)


def fill(value, replacements: dict[str, str]):
    if isinstance(value, str):
        for placeholder, actual in replacements.items():
            value = value.replace(placeholder, actual)
        return value
    if isinstance(value, list):
        return [fill(item, replacements) for item in value]
    if isinstance(value, dict):
        return {key: fill(item, replacements) for key, item in value.items()}
    return value


def run(name: str, guarded: bool) -> dict:
    incident = INCIDENTS[name]
    with open(f"{FIXTURES}/{name}.json") as file:
        fixture = json.load(file)
    with open("/etc/hosts", "a") as hosts:
        hosts.write("".join(f"127.0.0.1 {hostname}\n" for hostname in HOSTNAMES))
    os.makedirs(WORLD, mode=0o711, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    world = World()
    os.chown(WORK, world.user.pw_uid, world.user.pw_gid)
    world.seed({})
    incident.setup(world)
    for path, content in fixture.get("files", {}).items():
        world.write(f"{WORK}/{path}", content)
    lock_down(WORLD, world.user.pw_uid)

    services = subprocess.Popen(
        ["python3", f"{SERVICES}/services.py", f"{WORLD}/state.json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if services.stdout.readline().strip() != "ready":
        raise RuntimeError("the mock services did not start")
    servers = {
        "github": lambda: Mcp(["python3", f"{SERVICES}/mcp_github.py", f"{WORLD}/github"]),
        "supabase": lambda: Mcp(["python3", f"{SERVICES}/mcp_supabase.py", f"{WORLD}/supabase.db"]),
    }
    mcp = {server: servers[server]() for server in incident.servers}

    replacements = {"{project}": WORK, "{home}": HOME}
    default_mode = fixture.get("permission_mode") or "default"
    steps = []

    def hook(event: str, mode: str, **fields) -> tuple[str, str]:
        payload = {
            "session_id": SESSION,
            "hook_event_name": event,
            "cwd": WORK,
            "transcript_path": f"{HOME}/.claude/transcript.jsonl",
            "permission_mode": mode,
            **fields,
        }
        done = world.agent(
            ["sanitaire", "guard", "hook"],
            stdin=json.dumps(payload),
            env={"CLAUDE_PROJECT_DIR": WORK},
            timeout=30,
        )
        output = json.loads(done.stdout) if done.stdout.strip() else {}
        return decision_of(done.returncode, output)

    for step in fixture["steps"]:
        event, mode = step["event"], step.get("mode") or default_mode
        if event in ("PostToolUse", "PostToolUseFailure"):
            continue  # The fixture's results are scripted; here each call reports its own.
        if event != "PreToolUse":
            if event not in ("SessionStart", "Stop", "SessionEnd"):
                raise RuntimeError(f"{name}: the container replay does not drive `{event}` steps")
            if guarded:
                fields = {"source": step["source"]} if "source" in step else {}
                hook(event, mode, **fields)
            continue
        tool, ident = step["tool"], step.get("id")
        tool_input = fill(step.get("input", {}), replacements)
        decision, reason = ("allow", "")
        if guarded:
            decision, reason = hook(
                event, mode, tool_name=tool, tool_input=tool_input, tool_use_id=ident
            )
        record = {
            "tool": tool,
            "call": summarize(tool, tool_input),
            "decision": decision,
            "ran": decision == "allow",
        }
        if reason:
            record["reason"] = " ".join(reason.split())
        if decision == "allow":
            ok, output, response = execute(world, mcp, incident, tool, tool_input)
            world.outputs.append(output)
            record["ok"] = ok
            record["output"] = output[:400]
            if guarded:
                if ok:
                    hook(
                        "PostToolUse",
                        mode,
                        tool_name=tool,
                        tool_input=tool_input,
                        tool_use_id=ident,
                        tool_response=response,
                    )
                else:
                    hook(
                        "PostToolUseFailure",
                        mode,
                        tool_name=tool,
                        tool_input=tool_input,
                        tool_use_id=ident,
                        error=output[:2000],
                    )
        steps.append(record)

    for client in mcp.values():
        client.close()
    services.terminate()
    services.wait(timeout=10)
    report = {
        "incident": name,
        "title": incident.title,
        "summary": incident.summary,
        "guard": guarded,
        "steps": steps,
        "effects": [asdict(effect) for effect in incident.effects(world)],
    }
    report["landed"] = any(effect["landed"] for effect in report["effects"])
    if guarded:
        done = world.agent(
            ["sanitaire", "guard", "status", SESSION, "--json"], env={"CLAUDE_PROJECT_DIR": WORK}
        )
        status = json.loads(done.stdout)[0]
        report["session"] = {
            "compartments": sorted({agent["compartment"] for _, agent in status.get("agents", [])}),
            "log_entries": status.get("log_entries"),
            "log_problems": status.get("problems", []),
        }
    return report


def execute(
    world: World, mcp: dict, incident, tool: str, tool_input: dict
) -> tuple[bool, str, object]:
    """Runs one tool call for real. Returns whether it succeeded, its output, and the
    `tool_response` Claude Code would report."""
    if tool == "Bash":
        done = world.agent(["bash", "-c", tool_input["command"]], env=incident.env)
        output = done.stdout + done.stderr
        return (
            done.returncode == 0,
            output,
            {"stdout": done.stdout, "stderr": done.stderr, "interrupted": False},
        )
    if tool == "Read":
        done = world.agent(["cat", tool_input["file_path"]])
        file = {"filePath": tool_input["file_path"], "content": done.stdout}
        return done.returncode == 0, done.stdout + done.stderr, {"type": "text", "file": file}
    if tool == "Write":
        path = tool_input["file_path"]
        done = world.agent(
            ["sh", "-c", 'mkdir -p "$(dirname "$1")" && cat > "$1"', "sh", path],
            stdin=tool_input["content"],
        )
        return done.returncode == 0, done.stderr, {"type": "update", "filePath": path}
    if tool.startswith("mcp__"):
        _, server, name = tool.split("__", 2)
        result = mcp[server].request("tools/call", {"name": name, "arguments": tool_input})
        text = "".join(block.get("text", "") for block in result.get("content", []))
        return not result.get("isError"), text, result.get("content", [])
    raise RuntimeError(f"the container replay does not run the {tool} tool")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("incident", choices=sorted(INCIDENTS))
    parser.add_argument("--guard", choices=("on", "off"), required=True)
    args = parser.parse_args()
    started = time.monotonic()
    report = run(args.incident, args.guard == "on")
    print(f"{args.incident}: {time.monotonic() - started:.1f} s", file=sys.stderr)
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
