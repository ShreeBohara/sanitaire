# Scanner fixtures

Small repositories that reproduce the configuration patterns behind public incidents. They are
modeled on the published write-ups, not copied from the affected repositories, and every
credential in them is fake.

| Fixture | Pattern | Source |
|---|---|---|
| `clinejection` | Issue title in an agent prompt, agent with Bash, cache poisoning toward a publish workflow | [Adnan Khan](https://adnanthekhan.com/posts/clinejection/), [GHSA-9ppg-jx86-fqw7](https://github.com/cline/cline/security/advisories/GHSA-9ppg-jx86-fqw7) |
| `adk` | A triage agent's comment, posted with a bot PAT, triggers a privileged agent workflow | [Pillar Security](https://www.pillar.security/blog/ill-just-call-you-agent-to-agent-privilege-boundary-failures-in-ci-cd-on-googles-adk-repository) |
| `workspace` | Secrets saved by "don't ask again", permission bypasses, plaintext and unpinned MCP servers | [The Hacker News](https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html) |
| `safe` | An agent that only a maintainer can start, with read-only tools and token | — |

`<name>.expected.json` is the scanner's report for each fixture. To refresh them after an
intended change, run `SANITAIRE_BLESS=1 cargo test -p sanitaire-scan`.
