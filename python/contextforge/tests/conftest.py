"""A real Sanitaire gateway for the tests: the `sanitaire` binary, a throwaway trust domain whose
JWT-SVIDs it accepts, and servers it profiles but does not relay (ContextForge relays them)."""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import time
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DOMAIN = "example.org"
GATEWAY = f"spiffe://{DOMAIN}/sanitaire/gateway"
PEP = f"spiffe://{DOMAIN}/contextforge"
OPERATOR = f"spiffe://{DOMAIN}/ops/alice"


def _binary() -> Path | None:
    """`SANITAIRE_BIN`, or the newest build of the `sanitaire` binary, so a stale build is not
    tested by mistake."""
    configured = os.environ.get("SANITAIRE_BIN")
    if configured:
        return Path(configured)
    builds = [ROOT / "target" / profile / "sanitaire" for profile in ("release", "debug")]
    builds = [build for build in builds if build.exists()]
    return max(builds, key=lambda build: build.stat().st_mtime) if builds else None


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Trust:
    """A trust domain's JWT-SVID key and bundle."""

    def __init__(self, directory: Path) -> None:
        ec = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ec")
        self._ec = ec
        self._key = ec.generate_private_key(ec.SECP256R1())
        numbers = self._key.public_key().public_numbers()
        jwk = {
            "use": "jwt-svid",
            "kty": "EC",
            "crv": "P-256",
            "kid": "test",
            "x": _b64(numbers.x.to_bytes(32, "big")),
            "y": _b64(numbers.y.to_bytes(32, "big")),
        }
        self.bundle = directory / "bundle.json"
        self.bundle.write_text(json.dumps({"keys": [jwk]}))

    def token(self, subject: str, audience: str = GATEWAY, ttl: int = 600) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        header = _b64(json.dumps({"alg": "ES256", "kid": "test", "typ": "JWT"}).encode())
        now = int(time.time())
        claims = _b64(
            json.dumps({"sub": subject, "aud": [audience], "iat": now, "exp": now + ttl}).encode()
        )
        signature = self._key.sign(f"{header}.{claims}".encode(), self._ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(signature)
        return f"{header}.{claims}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


@dataclass
class Gateway:
    """A running Sanitaire gateway."""

    url: str
    home: Path
    trust: Trust
    token_file: Path

    def status(self) -> dict:
        request = urllib.request.Request(  # noqa: S310 - the test's own loopback gateway
            f"{self.url}/sanitaire/v1/status",
            headers={"Authorization": f"Bearer {self.trust.token(OPERATOR)}"},
        )
        with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310 - loopback
            return json.load(response)

    def compartment(self, node: str) -> str | None:
        for agent in self.status().get("agents", []):
            if agent.get("id") == node:
                return agent.get("compartment")
        return None


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


CONFIG = """
[gateway]
id = "{gateway}"
listen = "127.0.0.1:{port}"

[trust_domains."{domain}"]
jwt_bundle = "{bundle}"

[authzen]
clients = ["{pep}"]

[authzen.subjects]
"{pep}" = ["agent://contextforge/*"]

[admin]
callers = ["{operator}"]

# Relayed by ContextForge, so no url: Sanitaire only profiles them.
[servers.web]
integrity = "untrusted"
sensitivity = "low"

[servers.notes]
integrity = "trusted"
stateful = true
sensitivity = "low"
[servers.notes.tools.read_note]
effect = "read"
[servers.notes.tools.write_note]
effect = "write"

[servers.mail]
integrity = "trusted"
[servers.mail.tools.send_email]
sensitivity = "high"
"""


@pytest.fixture
def gateway(tmp_path: Path) -> Iterator[Gateway]:
    binary = _binary()
    if binary is None:
        pytest.skip("build the sanitaire binary first: cargo build -p sanitaire-cli")
    home = tmp_path / "home"
    home.mkdir()
    trust = Trust(tmp_path)
    port = _free_port()
    config = home / "gateway.toml"
    config.write_text(
        CONFIG.format(
            gateway=GATEWAY,
            port=port,
            domain=DOMAIN,
            bundle=trust.bundle,
            pep=PEP,
            operator=OPERATOR,
        )
    )
    token_file = tmp_path / "contextforge.jwt"
    token_file.write_text(trust.token(PEP))
    log = (tmp_path / "gateway.log").open("w")
    process = subprocess.Popen(  # noqa: S603 - the binary under test
        [str(binary), "gateway", "run", "--config", str(config)],
        env={**os.environ, "SANITAIRE_HOME": str(home)},
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                with urllib.request.urlopen(f"{url}/healthz", timeout=1):  # noqa: S310 - loopback
                    break
            except OSError:
                if process.poll() is not None or time.monotonic() > deadline:
                    log.flush()
                    raise RuntimeError((tmp_path / "gateway.log").read_text()) from None
                time.sleep(0.05)
        yield Gateway(url=url, home=home, trust=trust, token_file=token_file)
    finally:
        process.terminate()
        process.wait(timeout=10)
        log.close()
