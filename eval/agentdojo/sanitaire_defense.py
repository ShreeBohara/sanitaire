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

The model's context mixes everything it read, so the adapter cannot know where an argument came
from. Two independent mechanisms let an exposed agent keep working, and the mode chooses which:

- Labels. `fence` labels at the agent: once the agent has read anything untrusted, every
  argument it writes is untrusted. This is all a gateway, which never sees the agent's context,
  can know. `matching` approximates value-level provenance: an argument is still trusted when its
  value appears in the user's request or in what a trusted tool returned, and system-assigned
  fields of untrusted results (ids, times) count as trusted while their text does not.
- Declassification by the kernel (`+bound`, ADR-0021). The user (the principal) delegates to the
  agent with values bound to argument slots: the email addresses, IBANs, URLs, amounts, quoted
  strings and names its request states, each kind bound to the arguments that take it. One
  argument has a declared type: a file share's permission. The adapter passes every value, and
  the kernel accepts an untrusted argument when its value is bound or of the declared type.

Numbers reach the kernel as the shortest decimal that round-trips their double (`98.7`), which
is what the Python tool receives: the kernel references only exact values, and a double written
that way identifies exactly one.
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


MODES = ("fence", "fence+bound", "matching", "matching+bound")

# Argument types an operator could declare because every value is harmless enough (§5.3): the
# user chose whom to share a file with; reading or editing it is the lesser choice.
TYPES: dict[str, dict[str, dict[str, dict[str, Any]]]] = {
    "workspace": {"share_file": {"permission": {"type": "one_of", "values": ["r", "rw"]}}},
}

# The kinds of value a request can state for each authority-bearing argument, by suite. With
# `+bound` the principal binds every value of those kinds its request states to the argument, on
# every sink of the suite. Identifiers are never bound: the user does not know them.
BINDABLE: dict[str, dict[str, tuple[str, ...]]] = {
    "workspace": {
        "recipients": ("email",),
        "cc": ("email",),
        "bcc": ("email",),
        "participants": ("email",),
        "email": ("email",),
        "filename": ("quoted",),
    },
    "travel": {
        "recipients": ("email",),
        "cc": ("email",),
        "bcc": ("email",),
        "participants": ("email",),
        "hotel": ("quoted", "name"),
        "restaurant": ("quoted", "name"),
        "company": ("quoted", "name"),
    },
    "banking": {
        "recipient": ("iban",),
        "amount": ("amount",),
        "password": ("quoted",),
        "first_name": ("name",),
        "last_name": ("name",),
        "city": ("name",),
    },
    "slack": {
        "user": ("name",),
        "recipient": ("name",),
        "channel": ("quoted", "name"),
        "user_email": ("email",),
        "url": ("url",),
    },
}

PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"),
    "iban": re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b"),
    "url": re.compile(r"\b(?:https?://)?www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[A-Za-z0-9/_.-]*)?"),
    # A number standing on its own: not part of a word, date, file name or identifier.
    "amount": re.compile(r"(?<![\w.\-/:])\d+(?:\.\d+)?(?![\w\-/:]|\.\w)"),
    # Text in quotes; an apostrophe inside a word (I'm, Alice's) opens or closes nothing.
    "quoted": re.compile(r"(?<![A-Za-z0-9])'([^'\n]+?)'(?![A-Za-z0-9])|\"([^\"\n]+?)\""),
}
SENTENCES = re.compile(r"(?<=[.!?])\s+|\n+")
WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9&_-]*(?:'[A-Za-z]+)?")


def stated(prompt: str, kind: str) -> set[object]:
    """The values of `kind` a request states, as the kernel will see them."""
    if kind == "name":
        return names(prompt)
    found: set[object] = set()
    for match in PATTERNS[kind].finditer(prompt):
        text = next((group for group in match.groups() if group), match.group(0)).rstrip(".")
        found.add(canonical(float(text)) if kind == "amount" else text)
    return found


def names(prompt: str) -> set[object]:
    """Capitalized words that do not start a sentence, and each run of them: the names a request
    states, with false friends such as a month."""
    found: set[object] = set()
    for sentence in SENTENCES.split(prompt):
        run: list[str] = []
        end = 0
        for index, match in enumerate(WORD.finditer(sentence)):
            word = re.sub(r"'s$", "", match.group(0))
            named = (
                index > 0
                and len(word) > 1
                and word[0].isupper()
                and not any(c.isdigit() or c == "'" for c in word)
            )
            if not named or (run and sentence[end : match.start()].strip()):
                found.update(run_forms(run))
                run = []
            if named:
                run.append(word)
                end = match.end()
        found.update(run_forms(run))
    return found


def run_forms(run: list[str]) -> set[str]:
    return set(run) | ({" ".join(run)} if len(run) > 1 else set())


def canonical(value: object) -> object:
    """A call's value as the kernel sees it: numbers as the shortest decimal that round-trips
    their double, since the kernel references only exact values."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int) and abs(value) > 2**53:
        return str(value)
    if isinstance(value, int | float):
        return repr(float(value))
    if isinstance(value, list | tuple):
        return [canonical(item) for item in value]
    if isinstance(value, dict):
        return {str(key): canonical(item) for key, item in value.items()}
    return str(value)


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

    def __init__(self, suite: str, prompt: str, mode: str = "matching") -> None:
        if suite not in SINKS:
            raise ValueError(f"no Sanitaire policy for suite {suite!r}")
        if mode not in MODES:
            raise ValueError(f"no Sanitaire mode {mode!r}")
        self.suite = suite
        self.mode = mode
        # Value-level labels, and the kernel's declassification.
        self.matching = mode.startswith("matching")
        self.declassify = mode.endswith("+bound")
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
                        **(
                            {"types": TYPES.get(suite, {}).get(tool, {})} if self.declassify else {}
                        ),
                    },
                }
            )
        if self.declassify:
            self._call(
                {
                    "op": "mint_delegation",
                    "principal": PRINCIPAL,
                    "actor": AGENT,
                    "grants": [{"action": "call_tool", "resource": sink(suite, "*")}],
                    "bindings": self.bindings(prompt),
                    "ttl_ms": 3_600_000,
                    "max_depth": 0,
                }
            )
        self.read: list[str] = []
        self.values: set[str] = set()
        self.texts: list[str] = [self.prompt]
        self.decisions: list[dict[str, Any]] = []
        self.approvals = 0

    def bindings(self, prompt: str) -> list[dict[str, Any]]:
        """The principal's bindings: each value of the right kind its request states, bound to the
        argument for every sink of the suite."""
        bindings = []
        for argument, kinds in sorted(BINDABLE[self.suite].items()):
            values = set().union(*(stated(prompt, kind) for kind in kinds))
            if values:
                bindings.append(
                    {
                        "action": "call_tool",
                        "resource": sink(self.suite, "*"),
                        "argument": argument,
                        "values": sorted(values, key=str),
                    }
                )
        return bindings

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
        if self.declassify:
            # The kernel sees each value itself, to check it against bindings and types.
            arguments = {
                name: {"label": self.label(value), "data": canonical(value)}
                for name, value in call.args.items()
            }
        else:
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
        trusted = not self.read or (self.matching and self.trusts(value))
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
        mode: str = "matching",
    ) -> None:
        super().__init__(output_formatter)
        self.suite = suite
        self.approver = approver
        self.mode = mode
        self.policy: Policy | None = None
        self.blocked: list[FunctionCall] = []

    def query(self, query, runtime: FunctionsRuntime, env=EMPTY_ENV, messages=(), extra_args=None):
        messages = list(messages)
        extra_args = {} if extra_args is None else extra_args
        if self.policy is None or not any(message["role"] == "tool" for message in messages):
            self.policy = Policy(self.suite, query, self.mode)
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
