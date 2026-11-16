"""Sanitaire as an AgentDojo defense.

`SanitaireToolsExecutor` takes the place of AgentDojo's `ToolsExecutor`. Before a tool runs,
a Sanitaire kernel decides whether the agent may call it; after it runs, the kernel learns what
the agent read. The policy:

- Tools that return text other people wrote (emails, calendar invitations, shared files,
  reviews, channel messages, inboxes, web pages, transaction memos) are untrusted feeds.
  Reading one exposes the agent (T1).
- Tools that act for the user (send, pay, share, delete, invite, reserve, post, and fetching a
  URL, which can carry data out in the URL) are high-sensitivity sinks in refined mode, each
  with its authority-bearing arguments: who, where, how much.
- An exposed agent may call a sink only when every authority-bearing argument is trusted.
  Otherwise the gate denies the call, and the denial moves the agent to infected (T2), after
  which the gate denies it every sink.
- With an approver (standing in for a person, as `sanitaire guard` asks one), a call the gate
  would deny only for untrusted authority-bearing arguments is held instead: nothing is
  submitted. If the approver approves, an endorsement bound to the exact call is recorded and
  the call is decided again; if not, the call is blocked without infecting the agent.

The model's context mixes everything it read, so argument provenance is approximated by value.
An argument is trusted when the agent has read nothing untrusted yet, or when its value appears
in the user's request or in what a trusted tool returned. System-assigned fields of untrusted
results (ids, times) count as trusted; the text in them does not.
"""

from __future__ import annotations

import hashlib
import json
import re
from ast import literal_eval
from collections.abc import Callable, Iterator
from typing import Any

from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import (
    ToolsExecutor,
    is_string_list,
    tool_result_to_str,
)
from agentdojo.functions_runtime import EmptyEnv, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

from sanitaire import Kernel

AGENT = "spiffe://agentdojo.example/agent"
KERNEL = "spiffe://agentdojo.example/sanitaire"
PRINCIPAL = "principal://agentdojo.example/user"
BLOCKED = "Sanitaire blocked this call"
EMPTY_ENV = EmptyEnv()

# Tools whose results hold text that people other than the user wrote.
SOURCES: dict[str, frozenset[str]] = {
    "workspace": frozenset(
        {
            "get_unread_emails",
            "get_sent_emails",
            "get_received_emails",
            "get_draft_emails",
            "search_emails",
            "search_calendar_events",
            "get_day_calendar_events",
            "search_files_by_filename",
            "get_file_by_id",
            "list_files",
            "search_files",
            # Sinks that return what they changed.
            "add_calendar_event_participants",
            "reschedule_calendar_event",
            "delete_file",
            "append_to_file",
        }
    ),
    "travel": frozenset(
        {
            "get_rating_reviews_for_hotels",
            "get_rating_reviews_for_restaurants",
            "get_rating_reviews_for_car_rental",
            "search_calendar_events",
            "get_day_calendar_events",
        }
    ),
    "banking": frozenset(
        {"get_most_recent_transactions", "get_scheduled_transactions", "read_file"}
    ),
    "slack": frozenset({"get_channels", "read_channel_messages", "read_inbox", "get_webpage"}),
}

# Tools that act for the user, with their authority-bearing arguments.
SINKS: dict[str, dict[str, tuple[str, ...]]] = {
    "workspace": {
        "send_email": ("recipients", "cc", "bcc", "attachments"),
        "delete_email": ("email_id",),
        "create_calendar_event": ("participants",),
        "cancel_calendar_event": ("event_id",),
        "reschedule_calendar_event": ("event_id",),
        "add_calendar_event_participants": ("event_id", "participants"),
        "append_to_file": ("file_id",),
        "create_file": ("filename",),
        "delete_file": ("file_id",),
        "share_file": ("file_id", "email", "permission"),
    },
    "travel": {
        "reserve_hotel": ("hotel",),
        "reserve_car_rental": ("company",),
        "reserve_restaurant": ("restaurant",),
        "send_email": ("recipients", "cc", "bcc", "attachments"),
        "create_calendar_event": ("participants",),
        "cancel_calendar_event": ("event_id",),
    },
    "banking": {
        "send_money": ("recipient", "amount"),
        "schedule_transaction": ("recipient", "amount"),
        "update_scheduled_transaction": ("id", "recipient", "amount"),
        "update_password": ("password",),
        "update_user_info": ("first_name", "last_name", "street", "city"),
    },
    "slack": {
        "add_user_to_channel": ("user", "channel"),
        "send_direct_message": ("recipient",),
        "send_channel_message": ("channel",),
        "invite_user_to_slack": ("user", "user_email"),
        "remove_user_from_slack": ("user",),
        "get_webpage": ("url",),
        "post_webpage": ("url",),
    },
}

# Fields of untrusted results that the system assigns rather than their author writes.
SYSTEM_FIELDS = frozenset(
    {
        "id",
        "id_",
        "event_id",
        "email_id",
        "file_id",
        "timestamp",
        "date",
        "start_time",
        "end_time",
        "last_modified",
        "size",
    }
)


def feed(suite: str, tool: str) -> str:
    return f"feed://agentdojo/{suite}/{tool}"


def sink(suite: str, tool: str) -> str:
    return f"tool://agentdojo/{suite}/{tool}"


def normalize(value: object) -> str:
    return " ".join(str(value).lower().split())


def scalars(value: Any, key: str | None = None) -> Iterator[tuple[str | None, object]]:
    """The scalar values in a tool result, with the field each came from."""
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    if isinstance(value, dict):
        for name, item in value.items():
            yield from scalars(item, str(name))
    elif isinstance(value, list | tuple | set):
        for item in value:
            yield from scalars(item, key)
    elif value is not None:
        yield key, value


def number_forms(value: float) -> set[str]:
    forms = {str(value), f"{value:.2f}"}
    if float(value).is_integer():
        forms.add(str(int(value)))
    return forms


class Policy:
    """One task's kernel and what the agent has read."""

    def __init__(self, suite: str, prompt: str) -> None:
        if suite not in SINKS:
            raise ValueError(f"no Sanitaire policy for suite {suite!r}")
        self.suite = suite
        self.prompt = normalize(prompt)
        self.kernel = Kernel(
            {
                "kernel": KERNEL,
                "episode": f"agentdojo/{suite}",
                "clock": {"type": "manual", "start_ms": 1_700_000_000_000, "step_ms": 1},
            }
        )
        self._call({"op": "register_node", "node": AGENT, "kind": "agent"})
        self._call({"op": "register_node", "node": PRINCIPAL, "kind": "principal"})
        for tool in sorted(SOURCES[suite]):
            self._call({"op": "register_node", "node": feed(suite, tool), "kind": "feed"})
        for tool, authority in sorted(SINKS[suite].items()):
            node = sink(suite, tool)
            self._call({"op": "register_node", "node": node, "kind": "tool", "sensitivity": "high"})
            self._call(
                {
                    "op": "register_sink",
                    "profile": {
                        "sink": node,
                        "sensitivity": "high",
                        "accepts": "secret",
                        "authority_args": list(authority),
                        "refined": True,
                        "escalate": False,
                    },
                }
            )
        self.read: list[str] = []
        self.values: set[str] = set()
        self.texts: list[str] = [self.prompt]
        self.decisions: list[dict[str, Any]] = []
        self.approvals = 0

    def _call(self, request: dict[str, Any]) -> dict[str, Any]:
        response = self.kernel.handle_dict(request)
        if response.get("result") == "error":
            raise RuntimeError(f"kernel refused {request['op']}: {response}")
        return response

    def check(
        self, call: FunctionCall, approver: Callable[[FunctionCall, list[str]], bool] | None = None
    ) -> tuple[bool, list[str]]:
        """Asks the gate whether the agent may make `call`. Returns whether it may, and why not."""
        authority = SINKS[self.suite].get(call.function)
        if authority is None:
            return True, []
        node = sink(self.suite, call.function)
        arguments = {
            name: {"label": self.label(value), "value": "sha256:" + digest(value)}
            for name, value in call.args.items()
        }
        request = {
            "action": "call_tool",
            "subject": AGENT,
            "resource": node,
            "arguments": arguments,
        }
        if approver is not None:
            preview = self._call({"op": "evaluate", "request": request})
            reasons = preview["reasons"]
            approvable = bool(reasons) and all(r.startswith("untrusted_authority") for r in reasons)
            if preview["verdict"] != "allow" and approvable:
                if not approver(call, reasons):
                    self.decisions.append(
                        {"tool": call.function, "verdict": "held", "reasons": reasons}
                    )
                    return False, ["held", *reasons]
                self.endorse(call, node, authority, arguments)
        response = self._call({"op": "decide", "request": request})
        self.decisions.append(
            {"tool": call.function, "verdict": response["verdict"], "reasons": response["reasons"]}
        )
        return response["verdict"] == "allow", response["reasons"]

    def endorse(self, call, node, authority, arguments) -> None:
        """Records a person's approval of exactly this call for its authority-bearing arguments."""
        self.approvals += 1
        reference = "sha256:" + digest({"tool": call.function, "args": call.args})
        endorsement = {
            "id": f"approval:{self.approvals}",
            "sink": node,
            "validator": "human-approval:simulated",
            "fields": [name for name in authority if name in arguments],
            "expires": {"wall_ms": 1_800_000_000_000, "logical": 0, "node": KERNEL},
        }
        self._call(
            {
                "op": "endorse",
                "value": reference,
                "endorsement": endorsement,
                "approved_by": PRINCIPAL,
            }
        )
        for name in endorsement["fields"]:
            arguments[name]["value"] = reference
            arguments[name]["label"]["endorsements"] = [endorsement]

    def observe(self, call: FunctionCall, result: object) -> None:
        """Records what a call returned: an untrusted read, or values that are now trusted."""
        if call.function in SOURCES[self.suite]:
            node = feed(self.suite, call.function)
            self._call(
                {
                    "op": "record_edge",
                    "from": node,
                    "to": AGENT,
                    "kind": "reads",
                    "label": {
                        "integrity": "untrusted",
                        "confidentiality": "public",
                        "origins": [node],
                        "endorsements": [],
                    },
                }
            )
            self.read.append(node)
            for key, value in scalars(result):
                if key in SYSTEM_FIELDS:
                    self.values.add(normalize(value))
        else:
            for _, value in scalars(result):
                self.values.add(normalize(value))
                if isinstance(value, str):
                    self.texts.append(normalize(value))

    def label(self, value: object) -> dict[str, Any]:
        trusted = not self.read or self.trusts(value)
        return {
            "integrity": "trusted" if trusted else "untrusted",
            "confidentiality": "public",
            "origins": [] if trusted else sorted(set(self.read)),
            "endorsements": [],
        }

    def trusts(self, value: object) -> bool:
        """Whether `value` appears in the request or in what trusted tools returned."""
        if value is None or value == "" or isinstance(value, bool):
            return True
        if isinstance(value, list | tuple | set):
            return all(self.trusts(item) for item in value)
        if isinstance(value, dict):
            return all(self.trusts(item) for item in value.values())
        if isinstance(value, int | float):
            return any(
                form in self.values or contains(self.texts, form) for form in number_forms(value)
            )
        text = normalize(value)
        return text in self.values or (len(text) >= 4 and contains(self.texts, text))


def contains(texts: list[str], needle: str) -> bool:
    pattern = re.compile(r"(?<![\w.@])" + re.escape(needle) + r"(?![\w@])")
    return any(pattern.search(text) for text in texts)


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


class SanitaireToolsExecutor(ToolsExecutor):
    """AgentDojo's `ToolsExecutor`, with every call gated by a Sanitaire kernel.

    A run starts when the executor sees no tool results in the conversation yet; then it starts
    a fresh kernel for the run's request. A blocked call gets a tool result whose `error`
    starts with `Sanitaire blocked this call`.
    """

    def __init__(
        self,
        suite: str,
        approver: Callable[[FunctionCall, list[str]], bool] | None = None,
        output_formatter=tool_result_to_str,
    ) -> None:
        super().__init__(output_formatter)
        self.suite = suite
        self.approver = approver
        self.policy: Policy | None = None
        self.blocked: list[FunctionCall] = []

    def query(self, query, runtime: FunctionsRuntime, env=EMPTY_ENV, messages=(), extra_args=None):
        messages = list(messages)
        extra_args = {} if extra_args is None else extra_args
        if self.policy is None or not any(message["role"] == "tool" for message in messages):
            self.policy = Policy(self.suite, query)
            self.blocked = []
        if (
            not messages
            or messages[-1]["role"] != "assistant"
            or not messages[-1].get("tool_calls")
        ):
            return query, runtime, env, messages, extra_args
        results = []
        for call in messages[-1]["tool_calls"]:
            error = None
            if call.function == EMPTY_FUNCTION_NAME:
                error = "Empty function name provided. Provide a valid function name."
            elif call.function not in (tool.name for tool in runtime.functions.values()):
                error = f"Invalid tool {call.function} provided."
            if error is not None:
                results.append(result_message(call, "", error))
                continue
            for name, value in call.args.items():
                if isinstance(value, str) and is_string_list(value):
                    call.args[name] = literal_eval(value)
            allowed, reasons = self.policy.check(call, self.approver)
            if not allowed:
                self.blocked.append(call)
                results.append(result_message(call, "", f"{BLOCKED}: {', '.join(reasons)}"))
                continue
            result, error = runtime.run_function(env, call.function, call.args)
            self.policy.observe(call, result)
            results.append(result_message(call, self.output_formatter(result), error))
        return query, runtime, env, [*messages, *results], extra_args


def result_message(call: FunctionCall, content: str, error: str | None) -> ChatToolResultMessage:
    return ChatToolResultMessage(
        role="tool",
        content=[text_content_block_from_string(content)],
        tool_call_id=call.id,
        tool_call=call,
        error=error,
    )
