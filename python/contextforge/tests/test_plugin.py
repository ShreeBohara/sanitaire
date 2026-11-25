"""The plugin's hooks against a real Sanitaire gateway: decisions before each call, results
reported after it, and every failure a refusal.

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


def run[T](awaitable: Awaitable[T]) -> T:
    return asyncio.run(awaitable)


def test_which_framework_ran() -> None:
    print(f"plugin tests run against {FRAMEWORK}")


def plugin(gateway: Gateway, **config: Any) -> SanitairePlugin:
    settings = {"url": gateway.url, "token_file": str(gateway.token_file), **config}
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


def tool_context(user: Any, slug: str | None, tool: str) -> PluginContext:
    """A tool call's context: on the MCP endpoint the user is an email, and the tool's upstream
    gateway and the tool itself are models in the metadata."""
    metadata: dict[str, Any] = {
        "tool": SimpleNamespace(
            name=f"{slug}-{tool}" if slug else tool,
            original_name=tool,
            gateway_id=f"uuid-{slug}" if slug else None,
        )
    }
    if slug is not None:
        metadata["gateway"] = SimpleNamespace(
            id=f"uuid-{slug}", name=slug.replace("-", " ").title(), slug=slug
        )
    return PluginContext(
        global_context=GlobalContext(
            request_id="req-1",
            user=user,
            server_id=f"uuid-{slug}" if slug else None,
            metadata=metadata,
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


def test_gateways_are_mapped_and_otherwise_keep_their_slug(gateway: Gateway) -> None:
    mapped = plugin(gateway, servers={"Public Web": "web"})
    unmapped = plugin(gateway)

    async def scenario():
        # Mapped by the gateway's display name.
        await mapped.tool_pre_invoke(
            ToolPreInvokePayload(name="public-web-fetch_page", args={}),
            tool_context(RESEARCHER, "public-web", "fetch_page"),
        )
        first = gateway.compartment(node(RESEARCHER))
        # Not mapped: the slug "web" is Sanitaire's name for the server already.
        await unmapped.tool_pre_invoke(
            ToolPreInvokePayload(name="web-fetch_page", args={}),
            tool_context(MAILER, "web", "fetch_page"),
        )
        second = gateway.compartment(node(MAILER))
        await mapped.shutdown()
        await unmapped.shutdown()
        return first, second

    assert run(scenario()) == ("exposed", "exposed")


def test_a_tool_without_its_gateway_is_found_by_its_prefix(gateway: Gateway) -> None:
    sanitaire = plugin(gateway, servers={"mail": "mail"})

    async def scenario():
        # The REST API's tool calls carry the tool, but not its gateway.
        context = tool_context(MAILER, None, "send_email")
        context.global_context.metadata["tool"] = SimpleNamespace(
            name="mail-send_email", original_name="send_email"
        )
        result = await sanitaire.tool_pre_invoke(
            ToolPreInvokePayload(name="mail-send_email", args={"to": "x"}), context
        )
        await sanitaire.shutdown()
        return result

    assert run(scenario()).continue_processing


def test_resources_and_prompts_are_decisions_on_their_server(gateway: Gateway) -> None:
    sanitaire = plugin(gateway, servers={"mail": "mail"}, resources={"page://": "web"})

    async def scenario():
        read = await sanitaire.resource_pre_fetch(
            ResourcePreFetchPayload(uri="page://1"), plain_context(RESEARCHER)
        )
        reported = await sanitaire.resource_post_fetch(
            ResourcePostFetchPayload(uri="page://1", content="…"), plain_context(RESEARCHER)
        )
        exposed = gateway.compartment(node(RESEARCHER))
        # The mail server is high sensitivity, so an exposed caller may not fetch its prompts.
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
    # The mail server is trusted, so its prompt leaves the mailer clean.
    assert gateway.compartment(node(MAILER)) == "susceptible"


def test_what_it_cannot_attribute_is_treated_as_unknown(gateway: Gateway) -> None:
    sanitaire = plugin(gateway, separator="--")

    async def scenario():
        read = await sanitaire.resource_pre_fetch(
            ResourcePreFetchPayload(uri="file:///etc/motd"), plain_context(MAILER)
        )
        await sanitaire.resource_post_fetch(
            ResourcePostFetchPayload(uri="file:///etc/motd", content="…"), plain_context(MAILER)
        )
        await sanitaire.shutdown()
        return read

    read = run(scenario())
    # A clean caller may read it, and what it read is untrusted.
    assert read.continue_processing
    assert gateway.compartment(node(MAILER)) == "exposed"
    # With a separator slugs cannot contain, a prompt's slug is its server's name.
    assert sanitaire._prompt_server("web--summarize") == {"type": "mcp", "id": "web"}
    assert sanitaire._prompt_server("summarize") == {"type": "mcp", "id": UNMAPPED}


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
        Settings.model_validate({**base, "servers": {"a": "we/b"}})
    with pytest.raises(ValueError, match="server name"):
        Settings.model_validate({**base, "resources": {"notes://": ""}})
    with pytest.raises(ValueError, match="extra"):
        Settings.model_validate({**base, "fail_open": True})
