"""A minimal MCP server over stdio (JSON-RPC 2.0, one message per line), for the mock servers."""

from __future__ import annotations

import json
import sys
import traceback


def serve(name: str, tools: list[dict], call) -> None:
    """Answers MCP requests on stdin until it closes. `call(tool, arguments)` returns a value to
    send back as JSON text, or raises `ValueError` for a tool error."""
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        method, ident = message.get("method"), message.get("id")
        if ident is None:
            continue  # A notification, such as `notifications/initialized`.
        try:
            if method == "initialize":
                version = message.get("params", {}).get("protocolVersion", "2025-06-18")
                result = {
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": name, "version": "replay"},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": tools}
            elif method == "tools/call":
                params = message.get("params", {})
                try:
                    value = call(params.get("name"), params.get("arguments") or {})
                    result = {"content": [{"type": "text", "text": json.dumps(value)}]}
                except ValueError as error:
                    result = {"content": [{"type": "text", "text": str(error)}], "isError": True}
            else:
                reply(ident, error={"code": -32601, "message": f"unknown method {method}"})
                continue
            reply(ident, result=result)
        except Exception:
            reply(ident, error={"code": -32603, "message": traceback.format_exc(limit=1)})


def reply(ident, result=None, error=None) -> None:
    message = {"jsonrpc": "2.0", "id": ident}
    if error is not None:
        message["error"] = error
    else:
        message["result"] = result
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def tool(name: str, description: str, properties: dict, required: list[str]) -> dict:
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required},
    }
