"""The ContextForge plugin: every tool call, resource read and prompt fetch is a Sanitaire decision,
and whatever comes back is reported to Sanitaire before the caller sees it.

Configuration, in ContextForge's ``plugins/config.yaml``::

    plugins:
      - name: "Sanitaire"
        kind: "sanitaire_contextforge.SanitairePlugin"
        hooks: ["tool_pre_invoke", "tool_post_invoke", "resource_pre_fetch",
                "resource_post_fetch", "prompt_pre_fetch", "prompt_post_fetch"]
        mode: "sequential"      # it must be able to block
        on_error: "fail"
        priority: 10            # after any plugin that rewrites a call, before the rest
        config:
          url: "https://sanitaire.example.org"
          token_file: "/run/spire/contextforge.jwt"   # or cert and key, for mutual TLS
          subject: "agent://contextforge/{id}"
          servers:              # ContextForge's upstream gateways -> Sanitaire's servers
            notes-server: "notes"
          resources:            # resource URI prefixes -> Sanitaire's servers
            "notes://": "notes"

Each caller is the user ContextForge authenticated (its email), named in Sanitaire's contact graph
by the ``subject`` template. Give each agent an identity of its own: agents that share one share
exposure.

What ContextForge 1.1 tells a hook about the upstream server differs by hook:
- a tool call carries its upstream gateway (``metadata["gateway"]``: its slug, name and id) and the
  tool's upstream name (``metadata["tool"].original_name``);
- a prompt's name starts with its gateway's slug and ContextForge's separator;
- a resource carries only its URI.

So servers are found by the gateway's slug, name or id, then by a configured slug that prefixes
the name, then (for resources) by a configured URI prefix. A gateway not listed keeps its own slug.
Anything else goes to ``contextforge-unmapped``, which Sanitaire treats as it treats every server
it does not know (untrusted, its tools high sensitivity) unless it is given a profile by that name.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable
from typing import Any

from cpex.framework import Plugin, PluginConfig, PluginContext, PluginViolation
from cpex.framework.hooks.prompts import (
    PromptPosthookPayload,
    PromptPosthookResult,
    PromptPrehookPayload,
    PromptPrehookResult,
)
from cpex.framework.hooks.resources import (
    ResourcePostFetchPayload,
    ResourcePostFetchResult,
    ResourcePreFetchPayload,
    ResourcePreFetchResult,
)
from cpex.framework.hooks.tools import (
    ToolPostInvokePayload,
    ToolPostInvokeResult,
    ToolPreInvokePayload,
    ToolPreInvokeResult,
)
from pydantic import BaseModel, ConfigDict, Field, field_validator

from sanitaire_contextforge.client import Sanitaire, entity

logger = logging.getLogger(__name__)

#: Sanitaire's server names: path segments.
SERVER_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

#: Where what the plugin cannot attribute to a server goes.
UNMAPPED = "contextforge-unmapped"


class Settings(BaseModel):
    """The plugin's ``config`` block."""

    model_config = ConfigDict(extra="forbid")

    #: The Sanitaire gateway's base URL.
    url: str
    #: A file holding this ContextForge's JWT-SVID, whose audience is the Sanitaire gateway.
    token_file: str | None = None
    #: Its X.509-SVID chain and key, PEM, for mutual TLS instead.
    cert: str | None = None
    key: str | None = None
    #: Authorities for the gateway's certificate, PEM, instead of the system's.
    ca: str | None = None
    #: Seconds to wait for Sanitaire.
    timeout: float = 5.0
    #: The node that names a caller in Sanitaire's contact graph; ``{id}`` is the user
    #: ContextForge authenticated.
    subject: str = "agent://contextforge/{id}"
    #: ContextForge's upstream gateways, by slug, name or id, mapped to Sanitaire's server names.
    servers: dict[str, str] = Field(default_factory=dict)
    #: Resource URI prefixes mapped to Sanitaire's server names; the longest match wins.
    resources: dict[str, str] = Field(default_factory=dict)
    #: ContextForge's separator between a gateway's slug and a tool's or prompt's name
    #: (``GATEWAY_TOOL_NAME_SEPARATOR``).
    separator: str = "-"

    @field_validator("subject")
    @classmethod
    def _one_placeholder(cls, value: str) -> str:
        if value.count("{id}") != 1 or value.replace("{id}", "").count("{") > 0:
            raise ValueError("subject must contain {id} once, and no other placeholder")
        return value

    @field_validator("servers", "resources")
    @classmethod
    def _server_names(cls, value: dict[str, str]) -> dict[str, str]:
        for key, name in value.items():
            if not key:
                raise ValueError("a mapping's key is empty")
            if not SERVER_NAME.match(name):
                raise ValueError(f"{name!r} is not a Sanitaire server name")
        return value

    @field_validator("separator")
    @classmethod
    def _separator(cls, value: str) -> str:
        if not value:
            raise ValueError("the separator is empty")
        return value


class Unidentified(Exception):
    """ContextForge did not say who is calling."""


def _field(source: Any, *names: str) -> Any:
    """The first of `names` that `source` has, as an attribute (ContextForge's models) or a key."""
    for name in names:
        value = source.get(name) if isinstance(source, dict) else getattr(source, name, None)
        if value not in (None, ""):
            return value
    return None


def _strings(*values: Any) -> Iterable[str]:
    return (value for value in values if isinstance(value, str) and value)


def _denied(result: type, payload: Any, violation: PluginViolation) -> Any:
    return result(continue_processing=False, modified_payload=payload, violation=violation)


class SanitairePlugin(Plugin):
    """Gates ContextForge through a Sanitaire gateway's decision API (an AuthZEN enforcement
    point), and reports what reaches each caller before it does."""

    def __init__(self, config: PluginConfig) -> None:
        super().__init__(config)
        self._settings = Settings.model_validate(self._config.config or {})
        self._sanitaire = Sanitaire(
            self._settings.url,
            token_file=self._settings.token_file,
            cert=self._settings.cert,
            key=self._settings.key,
            ca=self._settings.ca,
            timeout=self._settings.timeout,
        )

    async def shutdown(self) -> None:
        """Closes the connection to Sanitaire."""
        await self._sanitaire.close()

    # Who is calling, and what.

    def _subject(self, context: PluginContext) -> str:
        """The caller's node: the user ContextForge authenticated. Its email is a string on the
        MCP endpoints, and a field of a dict on the REST API."""
        user = context.global_context.user
        identity = user if isinstance(user, str) else _field(user or {}, "email")
        if identity is None and context.global_context.user_context is not None:
            identity = _field(context.global_context.user_context, "email", "user_id")
        if not isinstance(identity, str) or not identity or any(c.isspace() for c in identity):
            raise Unidentified("ContextForge did not identify the caller")
        return self._settings.subject.replace("{id}", identity)

    def _prefixed(self, *names: Any) -> str | None:
        """The server whose configured slug, with the separator, starts one of `names`."""
        best: tuple[int, str] | None = None
        for name in _strings(*names):
            for slug, server in self._settings.servers.items():
                if name.startswith(slug + self._settings.separator) and (
                    best is None or len(slug) > best[0]
                ):
                    best = (len(slug), server)
        return best[1] if best else None

    def _tool(self, name: str, context: PluginContext) -> dict[str, str]:
        metadata = context.global_context.metadata
        gateway, tool = metadata.get("gateway"), metadata.get("tool")
        keys = list(
            _strings(
                _field(gateway, "slug"),
                _field(gateway, "name"),
                _field(gateway, "id"),
                # For a tool call this is the upstream gateway's id.
                context.global_context.server_id,
                _field(tool, "gateway_id"),
            )
        )
        server = next(
            (self._settings.servers[key] for key in keys if key in self._settings.servers), None
        )
        server = server or self._prefixed(name, _field(tool, "name"))
        if server is None:
            slug = _field(gateway, "slug")
            server = slug if isinstance(slug, str) and SERVER_NAME.match(slug) else UNMAPPED
        upstream = _field(tool, "original_name")
        return entity("tool", f"mcp/{server}/{upstream if isinstance(upstream, str) else name}")

    def _prompt_server(self, name: str) -> dict[str, str]:
        server = self._prefixed(name)
        if server is None and self._settings.separator != "-" and self._settings.separator in name:
            # With a separator that slugs cannot contain, the slug is unambiguous.
            slug = name.split(self._settings.separator, 1)[0]
            server = slug if SERVER_NAME.match(slug) else None
        return entity("mcp", server or UNMAPPED)

    def _resource_server(self, uri: str) -> dict[str, str]:
        matches = [prefix for prefix in self._settings.resources if uri.startswith(prefix)]
        server = self._settings.resources[max(matches, key=len)] if matches else UNMAPPED
        return entity("mcp", server)

    # Hooks.

    async def _decide(
        self,
        result: type,
        payload: Any,
        context: PluginContext,
        action: str,
        resource: Callable[[], dict[str, str]],
        arguments: dict[str, Any],
    ) -> Any:
        try:
            subject = self._subject(context)
            target = resource()
            # What the call returns is recorded with the decision too: a post hook cannot block
            # what a timeout returns, and it sees no notification. The post hook records it again,
            # which keeps a read of a stateful server's data in time with the writes before it.
            decision = await self._sanitaire.evaluate(
                subject,
                action,
                target,
                arguments=arguments,
                record_result=True,
                request_id=context.global_context.request_id,
            )
        # Every failure refuses, whatever ContextForge's fail_on_plugin_error says.
        except Exception as error:
            logger.warning("Sanitaire refused %s: %s", action, error)
            return _denied(
                result,
                payload,
                PluginViolation(
                    reason="Sanitaire refused this action",
                    description=f"Sanitaire could not decide, so it refused: {error}",
                    code="SANITAIRE_UNDECIDED",
                    details={},
                ),
            )
        if decision.allowed:
            return result(continue_processing=True)
        logger.info(
            "Sanitaire refused %s on %s for %s: %s", action, target, subject, decision.detail
        )
        return _denied(
            result,
            payload,
            PluginViolation(
                reason=decision.reason or "Sanitaire refused this action.",
                description=decision.detail or "Sanitaire refused this action.",
                code="SANITAIRE_REFUSED",
                details={"sanitaire": decision.sanitaire},
            ),
        )

    async def _report(
        self,
        result: type,
        payload: Any,
        context: PluginContext,
        resource: Callable[[], dict[str, str]],
    ) -> Any:
        try:
            await self._sanitaire.report(
                self._subject(context), resource(), request_id=context.global_context.request_id
            )
        # Every failure withholds, whatever ContextForge's fail_on_plugin_error says.
        except Exception as error:
            logger.warning("Sanitaire withheld a result: %s", error)
            return _denied(
                result,
                payload,
                PluginViolation(
                    reason="Sanitaire withheld this result",
                    description=(
                        f"Sanitaire could not record what was returned ({error}), "
                        "so it withheld it."
                    ),
                    code="SANITAIRE_UNRECORDED",
                    details={},
                ),
            )
        return result(continue_processing=True)

    async def tool_pre_invoke(
        self, payload: ToolPreInvokePayload, context: PluginContext
    ) -> ToolPreInvokeResult:
        """Asks Sanitaire before every tool call, with its arguments."""
        return await self._decide(
            ToolPreInvokeResult,
            payload,
            context,
            "tools/call",
            lambda: self._tool(payload.name, context),
            dict(payload.args or {}),
        )

    async def tool_post_invoke(
        self, payload: ToolPostInvokePayload, context: PluginContext
    ) -> ToolPostInvokeResult:
        """Reports the result (an upstream error included) before the caller sees it, or
        withholds it."""
        return await self._report(
            ToolPostInvokeResult, payload, context, lambda: self._tool(payload.name, context)
        )

    async def resource_pre_fetch(
        self, payload: ResourcePreFetchPayload, context: PluginContext
    ) -> ResourcePreFetchResult:
        """Asks Sanitaire before every resource read: a decision on the server."""
        return await self._decide(
            ResourcePreFetchResult,
            payload,
            context,
            "resources/read",
            lambda: self._resource_server(payload.uri),
            # As Sanitaire's relay labels a read: what the request sends, and its method.
            {"uri": payload.uri, "#method": "resources/read"},
        )

    async def resource_post_fetch(
        self, payload: ResourcePostFetchPayload, context: PluginContext
    ) -> ResourcePostFetchResult:
        """Reports the resource before the caller sees it, or withholds it."""
        return await self._report(
            ResourcePostFetchResult, payload, context, lambda: self._resource_server(payload.uri)
        )

    async def prompt_pre_fetch(
        self, payload: PromptPrehookPayload, context: PluginContext
    ) -> PromptPrehookResult:
        """Asks Sanitaire before every prompt fetch: a decision on the server."""
        return await self._decide(
            PromptPrehookResult,
            payload,
            context,
            "prompts/get",
            lambda: self._prompt_server(payload.prompt_id),
            {
                "name": payload.prompt_id,
                "arguments": dict(payload.args or {}),
                "#method": "prompts/get",
            },
        )

    async def prompt_post_fetch(
        self, payload: PromptPosthookPayload, context: PluginContext
    ) -> PromptPosthookResult:
        """Reports the prompt before the caller sees it, or withholds it."""
        return await self._report(
            PromptPosthookResult,
            payload,
            context,
            lambda: self._prompt_server(payload.prompt_id),
        )
