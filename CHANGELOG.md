# Changelog

## 1.0.0 (2026-11-30)


### Features

* agentgateway and ContextForge as enforcement points of the gateway ([4c98248](https://github.com/ShreeBohara/sanitaire/commit/4c982483defaf2aad8f4ba1f80bca5d9f48f7c72))
* an MCP gateway and AuthZEN decision point for SPIFFE callers ([522eb5c](https://github.com/ShreeBohara/sanitaire/commit/522eb5c127628ac6dc061e61b084926e7dfaee95))
* **broker:** issue credentials through the gate and prove every revocation ([2d7f845](https://github.com/ShreeBohara/sanitaire/commit/2d7f845c049c18817ff0137f355c19fb44e6cdb9))
* **cli:** sanitaire guard commands ([bb3cd4a](https://github.com/ShreeBohara/sanitaire/commit/bb3cd4ac1d059854e3cc135c0a872f7ac03b9303))
* credentials per caller through the gateway, and RFC 8693 over HTTP ([2dfd19b](https://github.com/ShreeBohara/sanitaire/commit/2dfd19b9b305b655a7eea4740df904e8bbcd9a50))
* delegation chains, SPIFFE trust domains and RFC 8693 token exchange ([96fb5e1](https://github.com/ShreeBohara/sanitaire/commit/96fb5e1d0ef5e05c203615684811a2d8ae51d5d8))
* **eval:** a 50-task benign coding suite recorded and replayed through the guard ([f89460a](https://github.com/ShreeBohara/sanitaire/commit/f89460a66957995a994ddf16c9ceeaef567514c0))
* **eval:** AgentDojo with Sanitaire as the defense ([e03de28](https://github.com/ShreeBohara/sanitaire/commit/e03de286edc933b815d987e9f03b8dcf0c1a8b62))
* **eval:** all fifty coding tasks recorded, and the false-block rate ([f3424df](https://github.com/ShreeBohara/sanitaire/commit/f3424dfdb61a036f98475968029661c9e538659d))
* **eval:** executable incident replays in containers ([319123d](https://github.com/ShreeBohara/sanitaire/commit/319123da7424adbe4942b348d598ee0af1f91cb6))
* **guard:** a provenance guard for Claude Code ([d24b03f](https://github.com/ShreeBohara/sanitaire/commit/d24b03f3f8513bf4cd89f52cb25db6d4ad0b2ddf))
* **guard:** journal what a stopped call was and why, and keep agents out of the TUI ([17f7471](https://github.com/ShreeBohara/sanitaire/commit/17f7471a4290a37b8ba3c0a349b721eb03860081))
* **guard:** record hook calls to cassettes and replay them ([5baf5a5](https://github.com/ShreeBohara/sanitaire/commit/5baf5a5046303a4d5e0bfec4a8f0c4ade79b4112))
* **kernel:** add the provenance kernel ([d3b0e2f](https://github.com/ShreeBohara/sanitaire/commit/d3b0e2f09ae97e3456dcb1c3a8fcb8e19af23d13))
* **kernel:** evaluate without recording, and resume from the evidence log ([dbe53e2](https://github.com/ShreeBohara/sanitaire/commit/dbe53e27bf51612da116cb54275c5c730dbd2bc1))
* **mcp:** launch MCP servers with a withheld environment and session-bound credentials ([967b01d](https://github.com/ShreeBohara/sanitaire/commit/967b01d1459018b625628de34929535ab92132b8))
* **node:** run the kernel in Node through napi-rs ([fd2bb07](https://github.com/ShreeBohara/sanitaire/commit/fd2bb070b3e38dae8d1e5a5308fbbeca88f3b3cf))
* **py:** run the kernel in Python through PyO3 ([b489cf6](https://github.com/ShreeBohara/sanitaire/commit/b489cf655f98e24a3fc7366370ad6352292ae8f3))
* **scan:** add sanitaire scan for agent attack paths ([073c463](https://github.com/ShreeBohara/sanitaire/commit/073c46381f2d034e785a7ead136ab097e7bd5408))
* **schema:** add the kernel API to the wire format ([bbecbaf](https://github.com/ShreeBohara/sanitaire/commit/bbecbafd8b28a0c4f37dfe21948688ba771534a3))
* **schema:** define the wire format in Rust and generate bindings ([82f4d86](https://github.com/ShreeBohara/sanitaire/commit/82f4d8626dcf7a84081d07a47df131cbc6fb51aa))
* **tla:** model-check the containment cascade with TLC ([886b49f](https://github.com/ShreeBohara/sanitaire/commit/886b49f1dc51728d22bc60dec46c595fa321af8d))
* **tui:** sanitaire tui, a live view of guard sessions ([6bebd8e](https://github.com/ShreeBohara/sanitaire/commit/6bebd8e77234527f2a19e7c0b0bd2adb0b3c32c1))
* typed declassification and value-level authority binding ([398e33f](https://github.com/ShreeBohara/sanitaire/commit/398e33f6796f70dc000b5ec50d8ddca04df7aadd))


### Bug Fixes

* **contextforge:** attribute answers to a server only by gateway id ([651dc06](https://github.com/ShreeBohara/sanitaire/commit/651dc067f663a60935725cd86d80e448ea4acd7d))
* findings from automated security review of the MCP launcher ([e467f1c](https://github.com/ShreeBohara/sanitaire/commit/e467f1c4834fda2800ce23a2e4a8c41a5ec0003a))
* **gateway:** explicit outgoing headers, issued ids only, exact decimals ([8db2c2c](https://github.com/ShreeBohara/sanitaire/commit/8db2c2cc78eb4dfb3c3d6b7675dc31bedf878b45))
* **gateway:** findings from automated security review ([aa7c7b8](https://github.com/ShreeBohara/sanitaire/commit/aa7c7b8f621d85035f08a6117ae92d51b0fd70bf))
* **gateway:** notifications rebuilt from protocol fields; exact header numbers ([79de28d](https://github.com/ShreeBohara/sanitaire/commit/79de28dc8df13c375e2dee030a786fe37bec2bf9))
* **guard:** any group that could run code is opaque outside assignments ([4189e35](https://github.com/ShreeBohara/sanitaire/commit/4189e35edb17794c6030e882a5cf8e2b02e1b340))
* **guard:** approvals need a terminal Claude did not start, and MCP-run commands get shell rules ([b0b3d83](https://github.com/ShreeBohara/sanitaire/commit/b0b3d83862503e2e7ca4c8e130ffa70a03e9cfdb))
* **guard:** close the bypasses an automated security review found ([95fc894](https://github.com/ShreeBohara/sanitaire/commit/95fc8944de63cf065f380021c7447a89a3836dd0))
* **guard:** close three more gaps from a security review ([50beca7](https://github.com/ShreeBohara/sanitaire/commit/50beca7e4c82401215ae52494becfb39168c55f2))
* **guard:** decide prose per subcommand, and keep the older checks on every word ([8febb6e](https://github.com/ShreeBohara/sanitaire/commit/8febb6e37092e585c9e0ca7de4d6eb557580ddcd))
* **guard:** exempt only a real case header, and only unquoted alternations ([8e118b9](https://github.com/ShreeBohara/sanitaire/commit/8e118b929031ba36e02f4e5538c7859aafc9d90b))
* **guard:** here-document bodies inside a substitution are literal text ([6378274](https://github.com/ShreeBohara/sanitaire/commit/63782747a8f35b8528218dd38d87d62b8ff07024))
* **guard:** no assignments inside glob groups, and argument groups are globs ([c3987e6](https://github.com/ShreeBohara/sanitaire/commit/c3987e696d23eb502663667e61cb73efc3440a97))
* **guard:** read here-documents and comments only in command lists ([db70d07](https://github.com/ShreeBohara/sanitaire/commit/db70d07355ae816aee62acadca15369588179896))
* **guard:** scrub Claude Code's own paths from cassettes ([f8eafb1](https://github.com/ShreeBohara/sanitaire/commit/f8eafb1bd58a57ee70b2e3555bd5d2daa26294ae))
* **guard:** see through shell expansions, case-insensitive paths and find options ([5b80435](https://github.com/ShreeBohara/sanitaire/commit/5b8043506b548215afbffd82546140f9e7836bd0))
* **guard:** spare only unquoted NAME=(…) assignments from the qualifier check ([be17414](https://github.com/ShreeBohara/sanitaire/commit/be17414d2c1da3aefef6035d3aa976e826eed4fb))
* **guard:** stop treating anything as prose at a git or gh option the guard does not know ([76a454b](https://github.com/ShreeBohara/sanitaire/commit/76a454bf8a1ea02aa8f7449b08910df14bafae3f))
* **guard:** treat a message as prose only for the subcommand git or gh will run ([f1c489d](https://github.com/ShreeBohara/sanitaire/commit/f1c489d36554e7f7ff6dc41794a7a775cc99c350))
* **guard:** treat hosts that URL parsers disagree about as unknown ([f562289](https://github.com/ShreeBohara/sanitaire/commit/f5622894fa5942d2b14100e0812d966987040c65))
* **kernel:** only integers within 2^53 count as exact in referenced values ([64b0b26](https://github.com/ShreeBohara/sanitaire/commit/64b0b2639336f37200a219a79380abcbfb690a09))
* **kernel:** read token blocks from their encoding, not printed Datalog ([4d94078](https://github.com/ShreeBohara/sanitaire/commit/4d940780192afa4016d672dc95a56352c03e96d2))
* **kernel:** widen the token verification backstop to 250 ms ([e913d48](https://github.com/ShreeBohara/sanitaire/commit/e913d485b4a3517334fb24f0908921f74554797e))
* **mcp:** tick by the clock, and judge the session Claude is running now ([d5b67a5](https://github.com/ShreeBohara/sanitaire/commit/d5b67a5416b2a8527a0c68bf7018be261db6d96e))
* **scan:** harden the scanner against hostile repositories ([15672ee](https://github.com/ShreeBohara/sanitaire/commit/15672eeec16f27226a5559123b5b1a2f8525c096))
* three findings from automated security review of the broker milestone ([9235d1c](https://github.com/ShreeBohara/sanitaire/commit/9235d1c45e8453dcd65a258f025bb452b8210eb9))


### Performance Improvements

* **guard:** resume long sessions from snapshots, and keep bookkeeping small ([a272118](https://github.com/ShreeBohara/sanitaire/commit/a272118b9c186781c883dfcf9bcb31d88646c5b0))
* **kernel:** load the Cedar schema in JSON form ([db3c271](https://github.com/ShreeBohara/sanitaire/commit/db3c271f3277d43e7f80091904421926d8d36877))
* **kernel:** snapshots that are only a cache, and cached policy validation ([3f7ab61](https://github.com/ShreeBohara/sanitaire/commit/3f7ab61270467c510f8d2fe4a60c6a0384fc9957))
* **scan:** skip the secret detectors when no marker is present ([728a8be](https://github.com/ShreeBohara/sanitaire/commit/728a8be3c4acf0b116ade20c37571a0ee10661b2))
