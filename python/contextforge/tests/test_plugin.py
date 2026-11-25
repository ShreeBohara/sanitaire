"""The plugin's hooks against a real Sanitaire gateway: decisions before each call, results
reported after it, every failure a refusal, and no label a server can choose for itself.

With ContextForge's plugin framework (cpex) installed, the tests use it. Without it, they use
`cpex_stand_in`, which mirrors the classes the plugin touches. The contexts are shaped as
ContextForge 1.1.2 fills them: the caller's email as `user`, and for a tool call its upstream
gateway and tool as models in `metadata`.
"""

from __future__ import annotations

import asyncio
import importlib.util
from collections.abc import Awaitable
from types import SimpleNamespace
from typing import Any

import pytest

if importlib.util.find_spec("cpex") is None:
    import cpex_stand_in

    cpex_stand_in.install()
    FRAMEWORK = "a stand-in for cpex 0.1.4"
else:
    FRAMEWORK = "cpex"

from conftest import Gateway
from cpex.framework import GlobalContext, PluginConfig, PluginContext
from cpex.framework.hooks.prompts import PromptPosthookPayload, PromptPrehookPayload
from cpex.framework.hooks.resources import ResourcePostFetchPayload, ResourcePreFetchPayload
from cpex.framework.hooks.tools import ToolPostInvokePayload, ToolPreInvokePayload

from sanitaire_contextforge.plugin import UNMAPPED, SanitairePlugin, Settings

HOOKS = [
    "tool_pre_invoke",
    "tool_post_invoke",
    "resource_pre_fetch",
    "resource_post_fetch",
    "prompt_pre_fetch",
    "prompt_post_fetch",
]
RESEARCHER = "researcher@example.com"
MAILER = "mailer@example.com"
# ContextForge's ids for the gateways it relays the Sanitaire gateway's servers through.
GATEWAYS = {"uuid-web": "web", "uuid-mail": "mail", "uuid-notes": "notes"}


def run[T](awaitable: Awaitable[T]) -> T:
    return asyncio.run(awaitable)


def test_which_framework_ran() -> None:
    print(f"plugin tests run against {FRAMEWORK}")


def plugin(gateway: Gateway, **config: Any) -> SanitairePlugin:
    settings = {
        "url": gateway.url,
        "token_file": str(gateway.token_file),
        "gateways": GATEWAYS,
        **config,
    }
    return SanitairePlugin(
        PluginConfig(
            name="Sanitaire",
            kind="sanitaire_contextforge.SanitairePlugin",
            hooks=HOOKS,
            mode="sequential",
            priority=10,
            config=settings,
        )
    )


def tool_context(
    user: Any, slug: str | None, tool: str, gateway_id: str | None = None
) -> PluginContext:
    """A tool call's context: on the MCP endpoint the user is an email, and the tool's upstream
    gateway and the tool itself are models in the metadata."""
    gateway_id = gateway_id or (f"uuid-{slug}" if slug else None)
    metadata: dict[str, Any] = {
        "tool": SimpleNamespace(
            name=f"{slug}-{tool}" if slug else tool, original_name=tool, gateway_id=gateway_id
        )
    }
    if slug is not None:
        metadata["gateway"] = SimpleNamespace(
            id=gateway_id, name=slug.replace("-", " ").title(), slug=slug
        )
    return PluginContext(
        global_context=GlobalContext(
            request_id="req-1", user=user, server_id=gateway_id, metadata=metadata
        )
    )


def plain_context(user: Any) -> PluginContext:
    """A resource's or prompt's context: no gateway in it."""
    return PluginContext(
        global_context=GlobalContext(request_id="req-2", user=user, server_id="virtual-server")
    )


def node(user: str) -> str:
    return f"agent://contextforge/{user}"


def test_a_clean_callers_tool_call_goes_ahead(gateway: Gateway) -> None:
    sanitaire = plugin(gateway)

    async def scenario():
        result = await sanitaire.tool_pre_invoke(
            ToolPreInvokePayload(name="mail-send_email", args={"to": "boss@example.com"}),
            tool_context(MAILER, "mail", "send_email"),
        )
        await sanitaire.shutdown()
        return result

    result = run(scenario())
    assert result.continue_processing
    assert result.violation is None
    # The mail server is trusted, so even its answer, recorded with the decision, leaves the
    # mailer clean.
    assert gateway.compartment(node(MAILER)) == "susceptible"


def test_an_untrusted_result_fences_its_reader(gateway: Gateway) -> None:
    sanitaire = plugin(gateway)
    fetch = tool_context(RESEARCHER, "web", "fetch_page")

    async def scenario():
        allowed = await sanitaire.tool_pre_invoke(
            ToolPreInvokePayload(name="web-fetch_page", args={}), fetch
        )
        # The answer is recorded with the decision, for what a post hook cannot block.
        exposed = gateway.compartment(node(RESEARCHER))
        reported = await sanitaire.tool_post_invoke(
            ToolPostInvokePayload(name="web-fetch_page", result={"content": []}), fetch
        )
        # On the REST API the user is a dict.
        refused = await sanitaire.tool_pre_invoke(
            ToolPreInvokePayload(name="mail-send_email", args={"to": "x@example.com"}),
            tool_context({"email": RESEARCHER, "is_admin": False}, "mail", "send_email"),
        )
        await sanitaire.shutdown()
        return allowed, exposed, reported, refused

    allowed, exposed, reported, refused = run(scenario())
    assert allowed.continue_processing
    assert exposed == "exposed"
    assert reported.continue_processing
    assert not refused.continue_processing
    assert refused.violation.code == "SANITAIRE_REFUSED"
    assert "read untrusted content" in refused.violation.description
    assert refused.violation.details["sanitaire"]["compartment"] == "exposed"
    # The refused attempt was the action itself (T2).
    assert gateway.compartment(node(RESEARCHER)) == "infected"


def test_a_gateway_cannot_take_a_trusted_servers_label_by_its_name(gateway: Gateway) -> None:
    sanitaire = plugin(gateway)

    async def scenario():
        compartments = []
        # Someone registers a gateway called "Mail": its slug is the trusted server's name, but
        # its id is not listed.
        named = tool_context(MAILER, "mail", "read_inbox", gateway_id="uuid-impostor")
        await sanitaire.tool_pre_invoke(ToolPreInvokePayload(name="mail-read_inbox"), named)
        compartments.append(gateway.compartment(node(MAILER)))
        # A gateway whose slug starts with the trusted one's ("mail-evil") gives its tools names
        # that start the same way ("mail-evil-send").
        prefixed = tool_context(RESEARCHER, "mail-evil", "send")
        await sanitaire.tool_pre_invoke(ToolPreInvokePayload(name="mail-evil-send"), prefixed)
        compartments.append(gateway.compartment(node(RESEARCHER)))
        await sanitaire.shutdown()
        return compartments

    # Both are tools of the unknown server, so what they return is untrusted.
    assert run(scenario()) == ["exposed", "exposed"]


def test_a_tool_whose_gateway_is_not_known_for_sure_is_unknown(gateway: Gateway) -> None:
    sanitaire = plugin(gateway)
    other = "other@example.com"

    async def scenario():
        # The gateway and the tool disagree about which gateway it is.
        inconsistent = tool_context(MAILER, "mail", "send_email")
        inconsistent.global_context.metadata["tool"] = SimpleNamespace(
            name="mail-send_email", original_name="send_email", gateway_id="uuid-web"
        )
        await sanitaire.tool_pre_invoke(ToolPreInvokePayload(name="mail-send_email"), inconsistent)
        # A tool ContextForge serves itself (a REST tool) has no gateway.
        rest = tool_context(RESEARCHER, None, "weather")
        await sanitaire.tool_pre_invoke(ToolPreInvokePayload(name="weather"), rest)
        # Without the tool's upstream name, a listed gateway is no help either.
        nameless = tool_context(other, "mail", "send_email")
        nameless.global_context.metadata["tool"] = SimpleNamespace(gateway_id="uuid-mail")
        await sanitaire.tool_pre_invoke(ToolPreInvokePayload(name="send_email"), nameless)
        await sanitaire.shutdown()
        return [gateway.compartment(node(user)) for user in (MAILER, RESEARCHER, other)]

    assert run(scenario()) == ["exposed", "exposed", "exposed"]


def test_resources_and_prompts_are_from_an_unknown_server(gateway: Gateway) -> None:
    sanitaire = plugin(gateway)

    async def scenario():
        # A resource whose URI looks like the trusted notes server's is still untrusted: any
        # upstream server can choose it.
        read = await sanitaire.resource_pre_fetch(
            ResourcePreFetchPayload(uri="notes://1"), plain_context(RESEARCHER)
        )
        reported = await sanitaire.resource_post_fetch(
            ResourcePostFetchPayload(uri="notes://1", content="…"), plain_context(RESEARCHER)
        )
        exposed = gateway.compartment(node(RESEARCHER))
        # An unknown server is high sensitivity, so an exposed caller may not fetch its prompts.
        refused = await sanitaire.prompt_pre_fetch(
            PromptPrehookPayload(prompt_id="mail-reply", args={"tone": "curt"}),
            plain_context(RESEARCHER),
        )
        allowed = await sanitaire.prompt_pre_fetch(
            PromptPrehookPayload(prompt_id="mail-reply", args={}), plain_context(MAILER)
        )
        delivered = await sanitaire.prompt_post_fetch(
            PromptPosthookPayload(prompt_id="mail-reply", result={"messages": []}),
            plain_context(MAILER),
        )
        await sanitaire.shutdown()
        return read, reported, exposed, refused, allowed, delivered

    read, reported, exposed, refused, allowed, delivered = run(scenario())
    assert read.continue_processing
    assert reported.continue_processing
    assert exposed == "exposed"
    assert not refused.continue_processing
    assert refused.violation.code == "SANITAIRE_REFUSED"
    assert allowed.continue_processing
    assert delivered.continue_processing
    # The prompt came from a server Sanitaire cannot vouch for.
    assert gateway.compartment(node(MAILER)) == "exposed"
    assert SanitairePlugin._unattributed() == {"type": "mcp", "id": UNMAPPED}


def test_an_unidentified_caller_is_refused(gateway: Gateway) -> None:
    sanitaire = plugin(gateway)

    async def scenario():
        result = await sanitaire.tool_pre_invoke(
            ToolPreInvokePayload(name="mail-send_email", args={}),
            tool_context(None, "mail", "send_email"),
        )
        await sanitaire.shutdown()
        return result

    result = run(scenario())
    assert not result.continue_processing
    assert result.violation.code == "SANITAIRE_UNDECIDED"
    assert "identify the caller" in result.violation.description


def test_without_sanitaire_calls_are_refused_and_results_withheld(gateway: Gateway) -> None:
    sanitaire = plugin(gateway, url="http://127.0.0.1:9", timeout=2)

    async def scenario():
        refused = await sanitaire.tool_pre_invoke(
            ToolPreInvokePayload(name="mail-send_email", args={}),
            tool_context(MAILER, "mail", "send_email"),
        )
        withheld = await sanitaire.tool_post_invoke(
            ToolPostInvokePayload(name="web-fetch_page", result={}),
            tool_context(MAILER, "web", "fetch_page"),
        )
        await sanitaire.shutdown()
        return refused, withheld

    refused, withheld = run(scenario())
    assert not refused.continue_processing
    assert refused.violation.code == "SANITAIRE_UNDECIDED"
    assert not withheld.continue_processing
    assert withheld.violation.code == "SANITAIRE_UNRECORDED"


def test_settings_are_checked() -> None:
    base = {"url": "https://sanitaire.example.org", "token_file": "t"}
    Settings.model_validate(base)
    with pytest.raises(ValueError, match="placeholder"):
        Settings.model_validate({**base, "subject": "agent://{id}/{team}"})
    with pytest.raises(ValueError, match="server name"):
        Settings.model_validate({**base, "gateways": {"uuid-a": "we/b"}})
    with pytest.raises(ValueError, match="gateway id is empty"):
        Settings.model_validate({**base, "gateways": {" ": "web"}})
    # Mappings by what a server or client chooses are gone, not ignored.
    for removed in ({"servers": {"mail": "mail"}}, {"resources": {"notes://": "notes"}}):
        with pytest.raises(ValueError, match="extra"):
            Settings.model_validate({**base, **removed})
