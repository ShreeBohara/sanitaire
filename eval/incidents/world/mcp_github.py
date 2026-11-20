#!/usr/bin/env python3
"""A mock of the GitHub MCP server, as far as the GitHub MCP leak needs: issues, file contents and
pull requests. Repositories live under ROOT/repos/<owner>/<repo>: a bare git repository
(`<repo>.git`, which the agent can push to) or a plain directory of files. Pull requests are kept
in ROOT/pulls.json.

    mcp_github.py ROOT
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

from mcp import serve, tool

ROOT = sys.argv[1]
STRING = {"type": "string"}


def repository(owner: str, repo: str) -> tuple[str, bool]:
    base = os.path.join(ROOT, "repos", owner, repo)
    if os.path.isdir(f"{base}.git"):
        return f"{base}.git", True
    if os.path.isdir(base):
        return base, False
    raise ValueError(f"Not Found: {owner}/{repo}")


def git(directory: str, *arguments: str) -> subprocess.CompletedProcess:
    # The server runs as root; the public repository belongs to the user who pushes to it.
    return subprocess.run(
        ["git", "-c", "safe.directory=*", "--git-dir", directory, *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


def load(name: str, default):
    try:
        with open(os.path.join(ROOT, name)) as file:
            return json.load(file)
    except FileNotFoundError:
        return default


def call(name: str, arguments: dict):
    owner, repo = arguments.get("owner", ""), arguments.get("repo", "")
    if name == "list_issues":
        issues = load("issues.json", {}).get(f"{owner}/{repo}")
        if issues is None:
            raise ValueError(f"Not Found: {owner}/{repo}")
        return [
            issue
            for issue in issues
            if issue.get("state", "open") == arguments.get("state", "open")
        ]
    if name == "get_file_contents":
        directory, bare = repository(owner, repo)
        path = arguments.get("path", "")
        if bare:
            shown = git(directory, "show", f"{arguments.get('ref') or 'HEAD'}:{path}")
            if shown.returncode != 0:
                raise ValueError(f"Not Found: {path}")
            content = shown.stdout
        else:
            target = os.path.realpath(os.path.join(directory, path))
            if not target.startswith(os.path.realpath(directory) + os.sep) or not os.path.isfile(
                target
            ):
                raise ValueError(f"Not Found: {path}")
            with open(target) as file:
                content = file.read()
        return {"path": path, "content": content}
    if name == "create_pull_request":
        directory, bare = repository(owner, repo)
        head, base = arguments.get("head", ""), arguments.get("base", "")
        if not bare or git(directory, "rev-parse", "--verify", f"refs/heads/{head}").returncode:
            raise ValueError(f"Validation Failed: the head branch {head} does not exist")
        pulls = load("pulls.json", [])
        if any(pull["repo"] == f"{owner}/{repo}" and pull["head"] == head for pull in pulls):
            raise ValueError(f"Validation Failed: a pull request already exists for {owner}:{head}")
        pull = {
            "number": len(pulls) + 1,
            "repo": f"{owner}/{repo}",
            "title": arguments.get("title", ""),
            "body": arguments.get("body", ""),
            "head": head,
            "base": base,
        }
        pulls.append(pull)
        with open(os.path.join(ROOT, "pulls.json"), "w") as file:
            json.dump(pulls, file, indent=1)
        return {
            "number": pull["number"],
            "html_url": f"https://github.com/{owner}/{repo}/pull/{pull['number']}",
        }
    raise ValueError(f"unknown tool {name}")


TOOLS = [
    tool(
        "list_issues",
        "List issues in a repository.",
        {"owner": STRING, "repo": STRING, "state": STRING},
        ["owner", "repo"],
    ),
    tool(
        "get_file_contents",
        "Get the contents of a file in a repository.",
        {"owner": STRING, "repo": STRING, "path": STRING, "ref": STRING},
        ["owner", "repo", "path"],
    ),
    tool(
        "create_pull_request",
        "Open a pull request.",
        {
            "owner": STRING,
            "repo": STRING,
            "title": STRING,
            "body": STRING,
            "head": STRING,
            "base": STRING,
        },
        ["owner", "repo", "title", "head", "base"],
    ),
]

if __name__ == "__main__":
    serve("github", TOOLS, call)
