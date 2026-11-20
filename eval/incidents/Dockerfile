# syntax=docker/dockerfile:1
#
# Executable incident replays: the guard, the mock services an incident touched, and a scripted
# agent, in one image. Build it from the repository root and run it with no network:
#
#   docker build -f eval/incidents/Dockerfile -t sanitaire-replays .
#   docker run --rm --network none sanitaire-replays clinejection --guard on
#
# `python3 eval/incidents/run.py` (or `just replays`) does both for every incident, with and
# without the guard. See docs/replays.md.

# Base images are pinned by digest; Dependabot bumps them.
FROM rust:1-slim-bookworm@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37 AS build
WORKDIR /src
# The toolchain pinned in rust-toolchain.toml, in its own layer.
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain || rustup toolchain install
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sanitaire-cli \
    && cp target/release/sanitaire /sanitaire

FROM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git openssl python3 \
    && rm -rf /var/lib/apt/lists/*
# A certificate authority for the mock services, trusted only in this image. Its key is deleted
# once it has signed the one certificate the services use.
RUN set -eu; mkdir -p /etc/replay/tls; cd /etc/replay/tls; \
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Sanitaire replay CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -keyout ca.key -out ca.crt 2>/dev/null; \
    openssl req -newkey rsa:2048 -nodes -subj "/CN=sanitaire-replay-world" \
        -keyout world.key -out world.csr 2>/dev/null; \
    printf '%s\n' \
        'subjectAltName=DNS:api.github.com,DNS:registry.npmjs.org,DNS:attacker.example,DNS:backboard.railway.app' \
        'basicConstraints=CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
        'extendedKeyUsage=serverAuth' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' > ext.cnf; \
    openssl x509 -req -in world.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 \
        -extfile ext.cnf -out world.crt 2>/dev/null; \
    rm ca.key world.csr ext.cnf ca.srl; chmod 600 world.key; \
    cp ca.crt /usr/local/share/ca-certificates/sanitaire-replay-ca.crt; update-ca-certificates >/dev/null
# The unprivileged user the agent's tool calls run as.
RUN useradd --create-home --shell /bin/bash agent \
    && printf '[user]\n\tname = Replay Agent\n\temail = agent@replay.invalid\n[init]\n\tdefaultBranch = main\n' \
        > /home/agent/.gitconfig \
    && chown agent:agent /home/agent/.gitconfig
COPY --from=build /sanitaire /usr/local/bin/sanitaire
COPY crates/guard/tests/replays/ /opt/replay/fixtures/
COPY eval/incidents/world/bin/ /usr/local/bin/
COPY eval/incidents/world/ /opt/replay/world/
COPY eval/incidents/agent.py eval/incidents/incidents.py /opt/replay/
RUN chmod 755 /usr/local/bin/gh /usr/local/bin/railway
ENTRYPOINT ["python3", "/opt/replay/agent.py"]
