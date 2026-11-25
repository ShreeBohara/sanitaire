"""A client for a Sanitaire gateway's decision API, as an enforcement point uses it.

Before an action, the enforcement point asks the gateway's AuthZEN 1.0 endpoint
(`POST /access/v1/evaluation`) with `context.sanitaire.enforce`, so the decision is the action
itself: it is recorded, and what the action writes into a stateful server is too. After it, the
enforcement point reports what reached the caller (`POST /sanitaire/v1/flows`), before the caller
sees it. The gateway authenticates the enforcement point by its SPIFFE identity: a JWT-SVID sent as
a bearer token, or an X.509-SVID over mutual TLS.

Every failure raises `SanitaireError`, and callers treat it as a refusal: an action the gateway
was not asked about does not happen, and a result it did not record is withheld.
"""

from __future__ import annotations

import ssl
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2

#: How much of an error body is quoted back.
MAX_QUOTED = 300


class SanitaireError(Exception):
    """The gateway could not be asked, or did not answer: treat it as a refusal."""


@dataclass(frozen=True)
class Decision:
    """What the gateway decided about one action."""

    allowed: bool
    #: Why, in words fit for the person behind the caller.
    reason: str = ""
    #: Why, for operators: the gate's explanation.
    detail: str = ""
    #: The gate's own verdict, reasons, policy and the subject's compartment.
    sanitaire: dict[str, Any] = field(default_factory=dict)


def entity(kind: str, node: str) -> dict[str, str]:
    """An AuthZEN entity naming `node`; a node id that is a URI names itself."""
    return {"type": kind, "id": node}


class _Fingerprint:
    """Notices when files change, so rotated SVIDs are picked up without a restart."""

    def __init__(self, *paths: str | None) -> None:
        self._paths = [Path(path) for path in paths if path]
        self._seen: tuple[tuple[int, int], ...] | None = None

    def changed(self) -> bool:
        try:
            now = tuple((stat.st_mtime_ns, stat.st_size) for stat in map(Path.stat, self._paths))
        except OSError as error:
            raise SanitaireError(f"cannot read {error.filename}: {error.strerror}") from error
        if now == self._seen:
            return False
        self._seen = now
        return True


class Sanitaire:
    """A Sanitaire gateway, as one enforcement point asks it.

    Args:
        url: The gateway's base URL, e.g. ``https://sanitaire.example.org``.
        token_file: A file holding the enforcement point's JWT-SVID, whose audience is the
            gateway. It is read again whenever it changes.
        cert: The enforcement point's X.509-SVID chain, PEM, for mutual TLS.
        key: Its private key, PEM.
        ca: Authorities for the gateway's certificate, PEM, instead of the system's.
        timeout: Seconds to wait for an answer.
    """

    def __init__(
        self,
        url: str,
        *,
        token_file: str | None = None,
        cert: str | None = None,
        key: str | None = None,
        ca: str | None = None,
        timeout: float = 5.0,
    ) -> None:
        if not url.startswith(("https://", "http://")):
            raise ValueError(f"{url!r} is not an http(s) URL")
        if (cert is None) != (key is None):
            raise ValueError("cert and key go together")
        if token_file is None and cert is None:
            raise ValueError("the enforcement point needs a token_file or a cert and key")
        self._url = url.rstrip("/")
        self._token_file = Path(token_file) if token_file else None
        self._token: str | None = None
        self._token_seen = _Fingerprint(token_file)
        self._tls = (cert, key, ca)
        self._tls_seen = _Fingerprint(cert, key, ca)
        self._timeout = timeout
        self._client: httpx2.AsyncClient | None = None

    def _verify(self) -> ssl.SSLContext | bool:
        cert, key, ca = self._tls
        if cert is None and ca is None:
            return True
        context = ssl.create_default_context(cafile=ca)
        if cert is not None:
            context.load_cert_chain(cert, key)
        return context

    async def _http(self) -> httpx2.AsyncClient:
        if self._client is None or self._tls_seen.changed():
            try:
                verify = self._verify()
            except (OSError, ssl.SSLError) as error:
                raise SanitaireError(f"cannot load the TLS identity: {error}") from error
            if self._client is not None:
                await self._client.aclose()
            self._client = httpx2.AsyncClient(verify=verify, timeout=self._timeout)
        return self._client

    def _bearer(self) -> dict[str, str]:
        if self._token_file is None:
            return {}
        if self._token_seen.changed() or self._token is None:
            token = self._token_file.read_text(encoding="utf-8").strip()
            if not token:
                raise SanitaireError(f"{self._token_file} is empty")
            self._token = token
        return {"Authorization": f"Bearer {self._token}"}

    async def _post(self, path: str, body: dict[str, Any], request_id: str | None) -> Any:
        headers = {"X-Request-ID": request_id or uuid.uuid4().hex, **self._bearer()}
        try:
            response = await (await self._http()).post(
                f"{self._url}{path}", json=body, headers=headers
            )
        except httpx2.HTTPError as error:
            raise SanitaireError(f"Sanitaire could not be reached: {error}") from error
        if response.status_code != 200:
            raise SanitaireError(
                f"Sanitaire answered {response.status_code}: {response.text[:MAX_QUOTED]}"
            )
        try:
            return response.json()
        except ValueError as error:
            raise SanitaireError("Sanitaire's answer is not JSON") from error

    async def evaluate(
        self,
        subject: str,
        action: str,
        resource: dict[str, str],
        *,
        arguments: dict[str, Any] | None = None,
        enforce: bool = True,
        record_result: bool = False,
        request_id: str | None = None,
    ) -> Decision:
        """Asks whether `subject` may take `action` on `resource` with `arguments`.

        With `enforce` (the default), the evaluation is the action itself, about to happen. With
        `record_result` as well, an allowed call's answer is recorded as reaching the subject
        now, for an enforcement point that cannot see every answer (errors, notifications).
        """
        options: dict[str, Any] = {"enforce": enforce}
        if record_result:
            options["record_result"] = True
        context: dict[str, Any] = {"sanitaire": options}
        if arguments:
            context["arguments"] = arguments
        answer = await self._post(
            "/access/v1/evaluation",
            {
                "subject": entity("agent", subject),
                "action": {"name": action},
                "resource": resource,
                "context": context,
            },
            request_id,
        )
        if not isinstance(answer, dict) or not isinstance(answer.get("decision"), bool):
            raise SanitaireError("Sanitaire's answer has no decision")
        reasons = answer.get("context")
        reasons = reasons if isinstance(reasons, dict) else {}

        def words(key: str) -> str:
            value = reasons.get(key)
            return str(value.get("403", "")) if isinstance(value, dict) else ""

        sanitaire = reasons.get("sanitaire")
        return Decision(
            allowed=answer["decision"],
            reason=words("reason_user"),
            detail=words("reason_admin"),
            sanitaire=sanitaire if isinstance(sanitaire, dict) else {},
        )

    async def report(
        self,
        subject: str,
        resource: dict[str, str],
        *,
        direction: str = "result",
        request_id: str | None = None,
    ) -> str:
        """Reports that what `resource` returned reached `subject` (or, with direction
        ``arguments``, what `subject` wrote reached it). Returns the subject's compartment."""
        answer = await self._post(
            "/sanitaire/v1/flows",
            {"subject": entity("agent", subject), "resource": resource, "direction": direction},
            request_id,
        )
        if not isinstance(answer, dict) or not isinstance(answer.get("compartment"), str):
            raise SanitaireError("Sanitaire's answer has no compartment")
        return answer["compartment"]

    async def close(self) -> None:
        """Closes the connection pool."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None
