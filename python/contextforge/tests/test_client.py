"""The client against a real Sanitaire gateway: decisions, reported flows, the enforcement point's
identity and its rotation, and failures that must read as refusals."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable

import pytest
from conftest import PEP, Gateway

from sanitaire_contextforge.client import Sanitaire, SanitaireError, entity

RESEARCHER = "agent://contextforge/researcher@example.com"
MAILER = "agent://contextforge/mailer@example.com"
SEND = entity("tool", "mcp/mail/send_email")
FETCH = entity("tool", "mcp/web/fetch_page")


def run[T](awaitable: Awaitable[T]) -> T:
    return asyncio.run(awaitable)


def client(gateway: Gateway) -> Sanitaire:
    return Sanitaire(gateway.url, token_file=str(gateway.token_file))


def test_a_clean_caller_is_allowed(gateway: Gateway) -> None:
    async def scenario():
        sanitaire = client(gateway)
        try:
            return await sanitaire.evaluate(MAILER, "tools/call", SEND, arguments={"to": "boss"})
        finally:
            await sanitaire.close()

    decision = run(scenario())
    assert decision.allowed
    assert decision.sanitaire["verdict"] == "allow"
    assert gateway.compartment(MAILER) == "susceptible"


def test_an_untrusted_result_exposes_its_reader_and_fences_it(gateway: Gateway) -> None:
    async def scenario():
        sanitaire = client(gateway)
        try:
            compartment = await sanitaire.report(RESEARCHER, FETCH)
            denied = await sanitaire.evaluate(RESEARCHER, "tools/call", SEND, arguments={"to": "x"})
            # The other caller is untouched.
            allowed = await sanitaire.evaluate(MAILER, "tools/call", SEND, arguments={"to": "x"})
            return compartment, denied, allowed
        finally:
            await sanitaire.close()

    compartment, denied, allowed = run(scenario())
    assert compartment == "exposed"
    assert not denied.allowed
    assert denied.reason == "Sanitaire refused this action."
    assert "read untrusted content" in denied.detail
    assert denied.sanitaire["compartment"] == "exposed"
    assert allowed.allowed
    # Enforced, the refused attempt was the action itself: the exposed caller is now infected.
    assert gateway.compartment(RESEARCHER) == "infected"


def test_a_resource_of_an_untrusted_server_exposes_its_reader(gateway: Gateway) -> None:
    async def scenario():
        sanitaire = client(gateway)
        try:
            read = await sanitaire.evaluate(
                RESEARCHER, "resources/read", entity("mcp", "web"), arguments={"uri": "page://1"}
            )
            return read, await sanitaire.report(RESEARCHER, entity("mcp", "web"))
        finally:
            await sanitaire.close()

    read, compartment = run(scenario())
    assert read.allowed
    assert compartment == "exposed"


def test_the_plugin_may_speak_only_for_its_own_callers(gateway: Gateway) -> None:
    async def scenario():
        sanitaire = client(gateway)
        try:
            await sanitaire.evaluate("spiffe://example.org/agent/payroll", "tools/call", SEND)
        finally:
            await sanitaire.close()

    with pytest.raises(SanitaireError, match="403"):
        run(scenario())


def test_a_rotated_token_is_read_again(gateway: Gateway) -> None:
    async def scenario():
        sanitaire = client(gateway)
        try:
            first = await sanitaire.evaluate(MAILER, "tools/call", SEND)
            gateway.token_file.write_text(gateway.trust.token(PEP, audience="someone-else"))
            with pytest.raises(SanitaireError, match="401"):
                await sanitaire.evaluate(MAILER, "tools/call", SEND)
            gateway.token_file.write_text(gateway.trust.token(PEP) + "\n")
            return first, await sanitaire.evaluate(MAILER, "tools/call", SEND)
        finally:
            await sanitaire.close()

    first, again = run(scenario())
    assert first.allowed
    assert again.allowed


def test_an_unreachable_gateway_is_an_error_not_an_answer(gateway: Gateway) -> None:
    async def scenario():
        sanitaire = Sanitaire("http://127.0.0.1:9", token_file=str(gateway.token_file), timeout=2)
        try:
            await sanitaire.evaluate(MAILER, "tools/call", SEND)
        finally:
            await sanitaire.close()

    with pytest.raises(SanitaireError, match="could not be reached"):
        run(scenario())


def test_the_client_needs_a_url_and_an_identity() -> None:
    with pytest.raises(ValueError, match="http"):
        Sanitaire("ftp://sanitaire", token_file="t")  # noqa: S106 - a file name
    with pytest.raises(ValueError, match="together"):
        Sanitaire("https://sanitaire", cert="c.pem")
    with pytest.raises(ValueError, match="token_file"):
        Sanitaire("https://sanitaire")


def test_record_result_exposes_the_caller_with_the_decision(gateway: Gateway) -> None:
    async def scenario():
        sanitaire = client(gateway)
        try:
            return await sanitaire.evaluate(RESEARCHER, "tools/call", FETCH, record_result=True)
        finally:
            await sanitaire.close()

    decision = run(scenario())
    assert decision.allowed
    assert decision.sanitaire["compartment"] == "susceptible"
    assert gateway.compartment(RESEARCHER) == "exposed"
