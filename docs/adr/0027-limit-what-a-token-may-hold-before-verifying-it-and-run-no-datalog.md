---
title: "ADR-0027: Limit what a token may hold before verifying it, and run no Datalog"
description: A kernel checks a token's length, blocks, keys, facts, strings and text before any signature, reads its facts itself instead of through Biscuit's engine, and issues no token that it would refuse to read.
---

**Status:** accepted · 2026-12-23

## Context
A Biscuit carries the key that signs its next block. So whoever holds a token can append blocks to it,
and the longer token still verifies. Signatures say who wrote a block. They do not say how much there
is to read.

Until now the semantics named one limit, 64 blocks. The kernel had more: 900 facts in a block, 250 ms for
the Datalog queries that read a provenance token, and for a delegation the number of its hops, grants and
bound values. We want three things from its limits:
- **They hold whoever wrote the token,** so they come before its signatures.
- **They are counts, not time.** Whether a token is read must not depend on how busy the machine is.
- **Every kernel has the same ones,** so none issues a token that another refuses.

## Decision
- **Check the limits first,** in this order, and only then the signatures:

  | Limit | Value |
  | --- | --- |
  | Length of the token as text | 524,288 characters |
  | Blocks | 64, and 17 in a delegation: the authority block and 16 hops |
  | Keys that the blocks name | Ed25519 only |
  | Facts in one block, which holds nothing else | 900 |
  | Strings in one symbol table | 4,096 |
  | Text that the facts name | 4 MiB |

  A symbol table lists a string once, and any number of facts can name it. So the text is counted as the
  facts name it, inside lists and maps too, and the length alone would not bound it.
- **Leave room for honest tokens.** The fullest label a kernel can write has 895 endorsements that share no
  string. In our test that token is 144,832 characters long, and two forwarding kernels can each add as much
  again. The delegations that our evaluations and vectors issue are far smaller. The longest of those 1,579
  has 2,808 characters. None has more than three blocks, or 33 facts in one.
- **Only Ed25519 keys.** Kernels sign with nothing else, so this refuses no token of theirs. With one kind of
  key, the number of blocks also bounds the work that the signatures take.
- **At most 512 grants left after a hop,** eight blocks' worth. Every later hop is compared with all of them,
  so this number, not the token's length, decides what a chain costs.
- **A delegation names its signers.** Every hop must come from a trusted kernel. So a block that names no
  trusted co-signer is refused before any signature is checked.
- **Read facts; do not query them.** The verifier takes a provenance token's facts from its decoded
  blocks, as it already did for delegations. No Datalog engine runs, and there is no time budget. A
  property test compares the answers with those of Datalog queries over the same facts.
- **Tokens are binary, in both directions.** The kernel builds facts from their terms and reads them from
  their encoding (§5.4).
- **An endorsement stays within its block.** It covers the fields that its own block lists under its
  identifier, and a block gives an identifier to one endorsement only. If many endorsements could share
  many fields, a label could be far larger than its token.
- **Drop what adds nothing.** At each hop, grants that another grant covers are left out: first of the hop's
  own, then of what remains. Bindings are narrowed to the grants that remain, up to 4 MiB of text.
- **A kernel holds its own tokens to the same limits** when it mints one or adds a block. It reads a
  delegation back before it returns it, because two of the limits are on grants and bindings combined.

## Consequences
- **What a token can cost is bounded.** We measured CPU time on an Apple M3 Pro that was busy with other
  work. A token over a limit was refused within 13 ms, and so was a delegation that its holder had added to.
  To find the costliest tokens within the limits, we tried about 4,000 random mixtures of blocks, strings
  and facts, and 90 kinds of chains. The costliest provenance token took 23 ms, and so did the costliest
  chain. Handing that chain on took 48 ms, because it is read before and after. Labels with 3 to 890 origins
  took 0.1 to 1.2 ms.
- **A token may briefly need far more memory than its length:** up to 55 MiB before it was refused, in our
  measurements.
- **Some delegations cannot be narrowed any way one likes.** A hop is refused if it would leave more than 512
  grants, or more than 4 MiB of text in the bindings. A delegation that binds 256 values can keep at most
  about 230 grants that overlap them.
- **Endorsements read as they were written.** One that several blocks repeat reads as one. It used to be
  listed once for each block, with the fields that all of them gave its identifier. A label with two
  different endorsements under one identifier cannot be minted.
- **The kernel decodes base64 and the outer message itself,** with the versions of `base64` and `prost` that
  Biscuit uses. They have to be updated together.

## Alternatives considered
- **The limits in `biscuit-auth` 7,** released on 2026-12-10. They are not the same as ours, and version 7
  also changes the interfaces we read blocks through. Moving to it is a change of its own, and could then
  replace some of these checks.
- **A length limit alone.** Simpler, but see above: it does not bound the text.
- **A shorter token.** Half the length would save about a third of the time for a provenance token, and
  nothing for a chain. But a label with 890 web addresses of 200 characters takes 249 KiB, and forwarding it
  takes as much again. Stopping a real session is worse than a token that takes 20 ms.
- **A limit on the strings of all tables together.** We tried one. The costliest tokens then hold more facts
  instead, and take about as long.
- **A time budget for the whole check.** The same token would be read on one machine and refused on
  another.
- **Sealed tokens.** Nobody can append to one. But a forwarding kernel has to, and so does every hop.
