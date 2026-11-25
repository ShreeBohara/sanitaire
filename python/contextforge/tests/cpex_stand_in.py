"""A stand-in for the classes of ContextForge's plugin framework (cpex 0.1.4) that the plugin
uses, for running its tests where cpex is not installed. Field names and defaults are cpex's own
(cpex/framework/models.py and cpex/framework/hooks/*.py at 0.1.4). Where cpex is installed, the
tests use it instead, and this module is not loaded.
"""

from __future__ import annotations

import sys
import types
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class PluginConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    kind: str
    description: str | None = None
    hooks: list[str] = Field(default_factory=list)
    mode: str = "sequential"
    on_error: str = "fail"
    priority: int = 100
    config: dict[str, Any] | None = None


class Plugin:
    def __init__(self, config: PluginConfig, hook_payloads=None, hook_results=None) -> None:
        self._config = config

    @property
    def name(self) -> str:
        return self._config.name

    async def initialize(self) -> None:
        return None

    async def shutdown(self) -> None:
        return None


class UserContext(BaseModel):
    user_id: str
    email: str | None = None
    full_name: str | None = None
    is_admin: bool = False
    groups: list[str] = Field(default_factory=list)


class GlobalContext(BaseModel):
    request_id: str
    user: str | dict[str, Any] | None = None
    user_context: UserContext | None = None
    tenant_id: str | None = None
    server_id: str | None = None
    content_type: str | None = None
    state: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PluginContext(BaseModel):
    state: dict[str, Any] = Field(default_factory=dict)
    global_context: GlobalContext
    metadata: dict[str, Any] = Field(default_factory=dict)


class PluginViolation(BaseModel):
    reason: str
    description: str
    code: str
    details: dict[str, Any] | None = Field(default_factory=dict)
    mcp_error_code: int | None = None
    http_status_code: int | None = None
    http_headers: dict[str, str] | None = None


class PluginPayload(BaseModel):
    model_config = ConfigDict(frozen=True)


class PluginResult(BaseModel, Generic[T]):  # noqa: UP046 - declared as cpex declares it
    continue_processing: bool = True
    modified_payload: T | None = None
    violation: PluginViolation | None = None
    metadata: dict[str, Any] | None = Field(default_factory=dict)


class ToolPreInvokePayload(PluginPayload):
    name: str
    args: dict[str, Any] | None = Field(default_factory=dict)


class ToolPostInvokePayload(PluginPayload):
    name: str
    result: Any


class ResourcePreFetchPayload(PluginPayload):
    uri: str
    metadata: dict[str, Any] | None = Field(default_factory=dict)


class ResourcePostFetchPayload(PluginPayload):
    uri: str
    content: Any


class PromptPrehookPayload(PluginPayload):
    prompt_id: str
    args: dict[str, str] | None = Field(default_factory=dict)


class PromptPosthookPayload(PluginPayload):
    prompt_id: str
    result: Any


def install() -> None:
    """Registers the stand-in as `cpex`."""
    framework = types.ModuleType("cpex.framework")
    for item in (Plugin, PluginConfig, PluginContext, PluginViolation, GlobalContext, PluginResult):
        setattr(framework, item.__name__, item)
    framework.UserContext = UserContext
    tools = types.ModuleType("cpex.framework.hooks.tools")
    tools.ToolPreInvokePayload = ToolPreInvokePayload
    tools.ToolPostInvokePayload = ToolPostInvokePayload
    tools.ToolPreInvokeResult = PluginResult[ToolPreInvokePayload]
    tools.ToolPostInvokeResult = PluginResult[ToolPostInvokePayload]
    resources = types.ModuleType("cpex.framework.hooks.resources")
    resources.ResourcePreFetchPayload = ResourcePreFetchPayload
    resources.ResourcePostFetchPayload = ResourcePostFetchPayload
    resources.ResourcePreFetchResult = PluginResult[ResourcePreFetchPayload]
    resources.ResourcePostFetchResult = PluginResult[ResourcePostFetchPayload]
    prompts = types.ModuleType("cpex.framework.hooks.prompts")
    prompts.PromptPrehookPayload = PromptPrehookPayload
    prompts.PromptPosthookPayload = PromptPosthookPayload
    prompts.PromptPrehookResult = PluginResult[PromptPrehookPayload]
    prompts.PromptPosthookResult = PluginResult[PromptPosthookPayload]
    sys.modules.update(
        {
            "cpex": types.ModuleType("cpex"),
            "cpex.framework": framework,
            "cpex.framework.hooks": types.ModuleType("cpex.framework.hooks"),
            "cpex.framework.hooks.tools": tools,
            "cpex.framework.hooks.resources": resources,
            "cpex.framework.hooks.prompts": prompts,
        }
    )
