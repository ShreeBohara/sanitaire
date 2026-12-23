# Security policy

Sanitaire is pre-alpha. There are no supported releases yet, and it must not be relied on in
production.

## Reporting a vulnerability

Please report vulnerabilities **privately**: open this repository's **Security and quality** tab on
GitHub and click **Report a vulnerability**. Do not open public issues, pull requests or discussions
about security problems.

We aim to acknowledge reports within five working days and to agree on a disclosure timeline with
you. Credit is given in the advisory unless you prefer otherwise.

## What counts as a vulnerability

Sanitaire's guard is a filter, not a sandbox: a command that hides what it does can get past it
([its limits](docs/guard.md#limits)). Beyond ordinary bugs (memory safety, injection,
authentication), we treat any way to violate the guarantees in
[`specs/semantics/semantics-v0.1.md`](specs/semantics/semantics-v0.1.md) as a vulnerability, for
example:
- a high-sensitivity credential reaching an exposed, infected or quarantined node (INV-1);
- a label being stripped, forged or laundered (§5);
- containment acting outside the causally reachable exposed set (INV-3);
- containment reported complete without verified revocations (INV-5);
- evidence that can be altered without detection (§10).

## Supply chain

From the first release, every file gets a GitHub build attestation: SLSA provenance, signed through
Sigstore, that says which workflow and commit built it. [Install](docs/install.md) shows how to
check it. That release has programs only. Packages will go to PyPI, npm and crates.io later, through
OIDC trusted publishing, so no long-lived publish tokens exist. CI pins every action to a commit SHA
and runs with least-privilege tokens.
