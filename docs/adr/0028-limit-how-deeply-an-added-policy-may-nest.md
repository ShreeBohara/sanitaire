---
title: "ADR-0028: Limit how deeply an added policy may nest"
description: A kernel checks the length, the brackets and the operators of added policies before Cedar reads them, and Cedar reads them on a thread whose stack fits any policy within the limits.
---

**Status:** accepted · 2026-12-23

## Context
Policies can be added to the kernel's baseline: by whoever runs it, through its API, and by a repository
in `.sanitaire/guard.toml`. Cedar works through a policy recursively. How deep a policy may nest before
Cedar gives up depends on the stack of the calling thread, and the kernel runs in many places: in the
`sanitaire` program, in the gateway's workers, and in the threads of Python and Node.

The same policies should be accepted everywhere, and refused for a reason that their author understands.

## Decision
- **Three limits,** checked in one pass over the text, before Cedar reads it:

  | Limit | Value |
  | --- | --- |
  | Length of all added policies together | 32,768 bytes |
  | Brackets open at once | 32 |
  | Operators, opening brackets and `if`s in one policy | 200 |

  Operators count because they nest as well: `a + b + c` is `(a + b) + c`.
- **They leave room.** We counted in 1,185 texts from Cedar's own samples and tests, and in our policies.
  At most 9 brackets are open at once, and one policy holds at most 45 operators, brackets and `if`s. The
  longest text has 10,511 bytes.
- **Text is split as Cedar splits it,** so strings and comments do not count. The check does not judge the
  policy itself: what is not Cedar, Cedar reports.
- **Cedar parses and validates on a thread of its own,** with 16 MiB of stack. The costliest policy we
  found within the limits needs 1 MiB in an optimized build, and 4 MiB in an unoptimized one. So the
  caller's stack makes no difference.
- **Decisions stay on the caller's thread.** They take microseconds; starting a thread takes longer.
- **A refusal names the limit and the line,** and what to do. It does not quote the policy, because the
  text may come from a repository, and the message reaches the agent.

## Consequences
- **What loads can be decided.** An optimized build decides every policy we tried at the limits with
  1.6 MiB of stack, and the gateway's workers have 2 MiB. Where there is less, the kernel may return an
  error instead of a decision, and nothing is allowed. An unoptimized build needs up to 14 MiB.
- **Without a thread, no policies are added.** If the system has none to give, the kernel refuses the
  added policies. The guard has policies of its own, so it then blocks every action that needs a
  decision.
- **A long chain has to be split.** Two `forbid` policies mean the same as one with `||`. A set can also
  replace the chain: `resource in [a, b, c]`.
- **Reading stays quick.** The costliest text we found within the limits is full of type errors, and took
  0.52 s of CPU time in an optimized build on an Apple M3 Pro. Policies without errors took up to 0.05 s.
- **The line counts through all added policies.** A caller that joins several files has to say which one
  is meant.

## Alternatives considered
- **A larger stack and no limits.** It moves the point where Cedar gives up, but it does not remove it.
- **A limit on brackets alone.** Operators in a row nest without any.
- **Evaluate on a larger stack too,** and allow more operators. `stacker`, which Cedar already uses to
  measure the stack, could switch to one within the calling thread. At 200 operators it is not needed.
- **100 operators,** so that 1 MiB would do for a decision. That is little more than twice the largest
  policy we counted.
