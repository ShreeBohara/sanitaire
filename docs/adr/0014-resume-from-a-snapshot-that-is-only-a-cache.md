---
title: "ADR-0014: Resume from a snapshot that is only a cache"
description: The guard resumes long sessions from an authenticated snapshot checked against the log entry it follows, and caches policy validation by hash. The log stays the only record.
---

**Status:** accepted · 2026-11-19

## Context
[ADR-0013](/docs/adr/0013-guard-coding-agents-through-hooks-that-fail-closed) rebuilds each
session's kernel from its evidence log on every hook call. It rejected a snapshot of the kernel's
internals on two grounds: it would couple a file format to the graph's internal layout, and a
crash between writing the snapshot and the log would leave two disagreeing records.

Profiling a fresh hook process showed where the time went:
- **Building the Cedar gate** takes about 1.1 ms. Parsing the schema from JSON takes 0.46 ms and
  validating the policies against it 0.12 ms, both to re-check policies that rarely change. Parsing
  the policies themselves takes about 0.45 ms. Warm, the same work takes 0.39 ms; the rest is
  first use in a new process.
- **Replaying the log is cheap.** 210 entries replay in about 0.05 ms, but reading and parsing
  them costs about 2 µs an entry. A session with 1,800 entries paid about 4 ms for that on every
  call.

## Decision
- **Cache policy validation by key.** `Kernel::policy_key(policies)` hashes the kernel build (its
  sources and policies) and the extra policies. The guard stores the key after a build validates
  the policies. `KernelBuilder::validated_policies(key)` then skips the schema and validation when
  the key matches exactly, and validates as usual when it does not.
- **Snapshots are a cache, never a record.** `Kernel::snapshot` serializes the state after the
  log's latest entry: the graph, endorsements, holdings and requested revocations.
  `KernelBuilder::resume_from_snapshot` accepts one only if all of these hold:
  - The kernel build that wrote it reads it. A build is named by a hash of the kernel's sources and
    policies, so the format follows the internals without migrations.
  - Its HMAC-SHA256 verifies under a key derived from the session's key seed.
  - It names the same kernel and episode.
  - It follows the given log entry: the same sequence number and hash.
  - The tail continues that entry, and replaying the tail passes the checks a full resume makes.

  If any check fails, the guard replays the whole log.
- **The log is written first.** The guard appends entries, then writes a snapshot once 32 or more
  entries have accumulated since the last one, recording the byte span of the entry it follows.
  On the next call it seeks there and parses only that line and the tail. A crash between the two
  writes leaves an older snapshot and a longer tail. A snapshot that got ahead of a lost log write
  does not apply, so the log decides.
- **The full check covers the snapshot.** `sanitaire guard status` replays the whole log as before.
  It then requires the snapshot to rebuild exactly the same state, and reports a log that ends
  before its snapshot's entry.

## Consequences
- **Gated calls get cheaper.** They drop from about 3.6 ms to 3.1–3.3 ms at p50. A push in a
  session with 1,803 entries drops from 7.5 ms to about 3.2 ms (p99 from 12.1 ms to 4.4–4.7 ms),
  so long sessions now cost what short ones do.
- **The hot path no longer reads the log before the snapshot.** An edit there gains nothing,
  because the snapshot holds the history it saw. Only the full check finds the edit, as with
  in-place edits since ADR-0013.
- **Status sees truncation.** A log cut back to an early prefix still links. The hot path replays
  it, as it would without a snapshot: only the sandbox stops an agent rewriting its own state. But
  the snapshot's authenticated entry is gone, and status reports that entries may have been
  removed.
- **The key seed authenticates snapshots too.** An agent that can read the seed can forge one, as it
  can forge checkpoints. The sandbox remains the boundary for the state directory.
- **Bookkeeping stays small.** Expired approvals are dropped from `session.json`, so its size no
  longer grows with every distinct held action.

## Alternatives considered
- **Snapshot every call.** It would keep the tail empty, but at the cost of serializing the graph on
  every call that appends. Replaying fewer than 32 entries is cheaper than that.
- **Build the gate lazily**, only for calls that consult it. Untrusted reads finishing would save
  about 0.45 ms, but a gated call still needs it. Kept for later.
- **Fail closed when the log ends before an authenticated snapshot.** It would stop a naive
  truncation, but it would also brick a session after a power failure that persisted the snapshot's
  rename and not the log's append, since neither is synced. An agent able to truncate the log can
  delete the snapshot too.
