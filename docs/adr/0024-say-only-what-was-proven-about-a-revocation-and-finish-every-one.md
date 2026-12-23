---
title: "ADR-0024: Say only what was proven about a revocation, and finish every one"
description: A receipt separates credentials a probe saw dead from ones that only expired, names the incident that caused it, and never counts a probe that did not run. The launcher renews through the gate, the log decides what is owed, and later sessions finish what an ended one left open.
---

**Status:** accepted · 2026-12-22

## Context
ADR-0015 counts a revocation only when a calibrated probe shows the credential dead. Reading the code
against that rule, we found places where it does not hold:
- **Expiry is recorded as a probe.** When a GitHub token's secret has been erased after its expiry,
  the broker writes a verified probe that never ran. The receipt then counts as complete.
- **A revocation can stay open for good.** If GitHub accepted the revocation but no probe settled it
  before expiry, the secret needed to probe is erased.
- **A receipt can name the wrong cause.** It names the first agent the session ever fenced.
- **Requests can be lost.** The hook writes the log, then the queue. Killed in between, it leaves a
  request nobody works on. An unreadable grant record is skipped, then taken off the queue.
- **Nobody retries after the session ends,** though the notice promises it.
- **The launcher never renews.** Its server keeps an expired credential until the session changes.
- **The launcher does not revoke on the way out.** On macOS and Linux, Claude Code's documentation
  says it stops a stdio server with `SIGINT`, then `SIGTERM` 100 ms later, then `SIGKILL` 400 ms after
  that. The launcher handles no signal, so the first one ends it before it revokes.

## Decision

### What a receipt may claim
- **Each revoked credential has one outcome.**

  | Outcome | Meaning | Closed | Counts as proof |
  | --- | --- | --- | --- |
  | proven dead | a calibrated probe ran and saw it dead | yes | yes |
  | expired | its issuer's expiry passed, and no probe saw it dead | yes | no |
  | cannot be revoked | the backend has no revocation: rotate it | yes | no |
  | open | none of these yet | no | no |

  Only the first makes a receipt complete. The others leave it valid but incomplete, and the verifier
  says which credentials and why. Nothing records a probe that did not run: closing without proof is
  its own event, `revocation_closed`. It changes no kernel state and no decision. A reader that meets
  an event kind it does not know refuses the log; it never skips the entry.
- **Keep the sealed secret until there is proof.** A GitHub token's secret is erased when a probe sees
  it dead, or 24 hours after it expires, whichever is first. So a real probe can still settle it after
  expiry. The secret of an expired token is worth nothing to a thief.
- **One last probe before erasing, however late.** If it does not see the credential live, the
  revocation closes as expired. The same happens if that probe cannot run, because the backend, its key
  or the secret is gone. A live probe from before the expiry does not prevent that; the receipt
  reports it. If any probe sees the credential live after its expiry, the broker keeps the secret,
  keeps probing and warns the user.
- **A late probe proves less, and says so.** A credential first seen dead after its expiry may have
  died of old age. The receipt says that the revocation itself was not shown to work.
- **Only the issuer's own answer counts.** The grant records which server issued the credential: the
  GitHub API's address, or OpenBao's address and namespace. If `broker.toml` names another one later,
  the broker neither revokes nor probes there, and says so. The revocation stays open until a day
  after the expiry, and then closes as expired. A "dead" answer must also be in the server's own
  words, and the same server must then grant a control request: the App's own installation for GitHub,
  the broker's own token for OpenBao. Otherwise a proxy that refuses everything would be proof. The
  broker makes the control request at issue too, and refuses a credential it could never prove dead.
- **State the window, from the log.** The credential may have worked from the request until the first
  dead probe, or until its expiry if there was none. The request's time is the log's, not the time the
  broker picked it up. A live probe after the request is reported as a fact: it did still work then.
  The first request counts: if the log took one only later, the broker writes the time of the first,
  from its own record, into the log with the outcome. If the clock was set back, or that time cannot
  be right, the receipt says that the window cannot be measured.
- **One receipt per incident.** An incident is one fence, or one operator's request. The kernel writes
  the state change that caused a request on the request itself, as `cause`; nothing is inferred from
  the order of the log. The receipt follows it back to the untrusted source. An operator's request has
  no cause and no patient zero, so both fields are optional. Completeness covers that incident, and
  other open revocations are listed apart. The bundle still carries the whole log, because a cut log
  cannot show that nothing relevant was left out.
- **The whole receipt is signed,** with the key that signs the log's checkpoints. The checkpoint covers
  only the log, so an incomplete receipt could take the claims of a complete one from the same session
  and pass. The broker can read that key wherever it writes receipts, for the guard and the gateway.
- **Old receipts are refused.** The format becomes `sanitaire.receipt/v2`. The verifier refuses v1 and
  says why: its probes may not have run. Nothing was released, so there is no second reader.
- **Say it is still working as soon as a probe sees it.** Notices and `status` say so after the first
  live probe, not the twelfth. The twelfth adds the advice to rotate what minted it.
- **Exit codes follow what is recorded,** not what this run did. For one session, `broker revoke` and
  `broker verify` exit 0 only if every revocation in its log is proven dead, whoever did the work. For
  all sessions, `broker verify` exits 0 only if none is open; one closed without proof is listed but
  does not fail, or a single expired token would fail the command for good. An error exits 1.

### How a launched server gets a fresh credential
- **Renewing is issuing.** The launcher asks the session's gate again, so an exposed session gets
  nothing and its call is refused. It renews when a call needs it, never while idle.
- **When.** With under a quarter of the lifetime left (at most five minutes), it renews if no call is
  in flight. In the last minute, or the last quarter if that is shorter, new calls wait, and calls in
  flight get until just before the old credential expires.
- **Calls cut off are not called safe to retry.** The answer says the call may or may not have
  completed. A write must be checked before it is repeated.
- **A restart loses what the server kept in memory.** The launcher replays the handshake and nothing
  else. `--no-renew` keeps the server running; calls are then refused, with the reason, once its
  credential expires. If no fresh credential is issued, the server keeps the old one until then. But
  the old server is stopped before the new one starts, as both may need the same port or file. If
  the new one fails twice, the launcher leaves, and nothing is left to keep.
- **The old credential stays accountable.** It is tracked until it expires, and revoked if the session
  is exposed first. A renewal is not derived from what it replaces. The launcher revokes it as it
  replaces it. That is housekeeping, not an incident: no receipt, and no notice unless it stays open.
  A fence before the restart is done revokes both, and a call is not let through on the old one.
- **An operator's revocation is final, also during a renewal.** The kernel requests each credential
  once, and the log keeps that first request. So the launcher asks the log who came first, and the
  broker's record of a request the log could not take. If an operator revoked the credential being
  replaced, its replacement is revoked too, and calls are refused. If a fence did, and the session was
  released since, the server gets fresh credentials. While the log cannot be read, calls are refused.
- **A server loses all its credentials with one.** If an operator revokes one of two credentials a
  server was given, the launcher revokes the other as well. Its calls are refused from then on, so
  nothing uses that one any more.
- **No request is left without an answer.** If the server dies or does not start again, each call in
  flight is told that it may have completed, and each one held back that no server saw it. One that
  was held back and then passed on to a server that had just died is told that it may have completed,
  though no server saw it: the launcher cannot tell, and this is the careful answer. A server's own
  question that the launcher cannot read whole, such as one with half an emoji, is answered with an
  error, as the client's answer could not be led back to it. So is a request of the client's that
  cannot be read whole, if its id can be. A line that is not JSON has no id to answer.
- **A restart can start different code,** as with `npx some-server@latest`. The launcher compares the
  server's name, version and capabilities with the first handshake, and says so on standard error,
  which Claude Code keeps in the server's log, if they differ. A handshake that it cannot read whole
  is compared as it stands.
- **Leaving.** On `SIGHUP`, `SIGINT`, `SIGTERM` or a closed input, or when the server exits, the
  launcher first records the revocation requests, then revokes for as long as it is allowed to live. Claude Code allows half a second
  ([MCP documentation](https://code.claude.com/docs/en/mcp)). Killed before it can record them, it
  leaves credentials nobody asked to revoke: they work until they expire.

### Who finishes a revocation
- **The log says what is owed.** The broker works on every request in the log that has no outcome,
  whether or not it is in the queue. The gateway did this at start; both now share the code. A grant
  record that cannot be read is an error and stays open. A failed write after minting keeps
  the grant record, so the credential can still be revoked.
- **How a lost request is found.** A small file per session that holds an unsettled grant says how far
  its log was checked. A session's own hooks read what its log gained since. Once per session, a hook
  also does this for the other sessions that have such a file. With 200 of them it took 45 ms at best,
  460 ms at the median and 1.2 s at worst, in a debug build on a Mac under heavy load. Other calls took
  under 1 ms.
- **Any later session on the machine finishes it.** A hook call in any session retries what other
  sessions left open, when a retry is due, and tells the user the outcome. So does `broker verify`.
  `broker status` only reads files. Nothing runs in the background. If no session runs, nobody
  retries, and the credential works until it expires. The notice says so, and that `broker verify`
  waits longer for a slow server.
- **Retries wait and are bounded.** A failed revocation waits as long as a failed probe does, and the
  wait is on disk, so sessions share it. Other sessions' work gets about one second per hook, and each
  request may take no longer than what is left of the budget. When that second runs out, all of it
  waits, however many sessions it is for. Against a backend that never answers, 50 hook calls of two
  sessions made 5 attempts and lost 9 to 16 s in all, with a budget of 3 s (6 is the default).
- **A clean session waits a second for what the launcher replaced, or gave back as it left.**
  Nothing uses such a credential any more, and a silent server would otherwise hold up the session's
  hooks for the whole budget. What a fence or a person asked for gets the whole budget, also after a
  release, when a try at it is due; what the launcher itself revoked because of a fence gets a
  second then, too. If the broker cannot save when the next try is due, a clean session waits only a
  second for those as well, or every call would wait. Every call while the session is exposed gets
  the whole budget. Waiting for a session's lock that another process holds counts against the
  budget. The price: a proof takes two answers, so such a credential at a server that needs more
  than about half a second for each is only waited for by `broker verify`, and so is what other
  sessions left open. The launcher does not get that far as it leaves: Claude Code gives it half a
  second.
- **A session whose `session.json` is gone still ends.** Nothing can be added to its log, so the
  broker's own record says what became of its credentials. If the file comes back, the log gets it.
  So it is if the log was lost and made anew: a new log does not know the credential.
- **Whoever asks for a revocation gets it, even if the log cannot take the request.** The broker then
  keeps the request in its own record, with who asked, and requests what was derived from the
  credential as well. The price is evidence: unless the log can take the request by the time it is
  finished, the log does not show it, and no receipt is written. Refusing would keep the evidence
  whole and leave the credential working. If only `session.json` is gone, nothing can be repaired, so
  that is no error. Anything else is one.
- **A request is on the broker's record before it waits for the session's log.** Another process may
  hold the session's lock for longer than Claude Code lets a launcher live. The note is a file of
  its own, so it waits for no lock. Once the log has the request, the note is removed, unless it is
  older than the log's request by a tenth of a second or more. Then whoever made it had to wait, or
  was stopped, and the broker keeps its time as that of the first request. If the process is killed
  between the notes for a credential and for what is derived from it, the broker adds the rest. Whoever
  finishes a request that was cut off puts it into the log first, if the log can take it by then. Not
  one that the broker made itself because a part of the log was lost: a receipt over the rest would
  not show why.
- **An all-clear needs a log that shows the issue.** The broker knows what it issued. If a session's
  log does not show that the gate allowed one of its credentials, the log was lost or cut back, and a
  request may have gone with it. The credential's name elsewhere in the log, such as a subagent's, does
  not count. The same holds if `session.json` says that the holder read untrusted content and the log
  shows no request: the guard writes that file after the log. `broker verify` then names the
  credential and fails. If the session is exposed, the broker revokes the credential, and what was
  derived from it. A fence leaves a credential of low sensitivity alone, so for one of those no request
  is missing if the log shows the issue. If it does not, which agent held the credential is lost with
  it, so a subagent's exposure counts as well. What stays open: a log cut back to just after the issue
  looks whole if `session.json` was made anew too, or if only an operator had asked.
- **A credential that is being issued is left alone.** The broker has it on file before the log shows
  the issue, so the issuer holds a lock on a file until one of the two says how it ended. Whoever finds
  that lock taken does not call the request lost. If the issuer is killed, the lock is free, and the
  credential counts like any other.
- **What still works goes first.** Credentials that are still valid are revoked before expired ones.

### Where credentials really derive from one another
- **In what we ship, only `broker issue --from` links two issued credentials.** We looked for others:
  - *Token exchange* trades a delegation token for a credential minted from the configured root. No
    credential is handed over, so none is derived.
  - *A subagent's MCP server* that the parent already runs shares the parent's launcher and its one
    credential. One defined for the subagent alone has its own launcher, and its own credential.
  - *OpenBao tokens* are all minted by the broker's own token, so they are siblings there.
    `--from` is a link we record, not one OpenBao knows.
  - *A renewal* replaces a credential.
- **So we record no new links, and do not claim cascades are common.** What holds for every session is
  that each credential the broker issued to it is revoked, each with its own outcome. Parents go first
  when an operator chained them. What a holder mints with its own OpenBao token is OpenBao's to revoke: we neither see
  nor probe it.

## Consequences
- **Fewer receipts are complete,** and the ones that are mean it.
- **A sealed GitHub secret stays on disk for up to 25 hours,** 24 of them after its expiry, and longer
  if a probe saw it live after that, or if the broker does not run to erase it. Only a gateway can
  erase its own, as only it can read its queue: it looks when it starts, after it issues a caller a
  credential, and once an hour.
- **A receipt tells its reader about the whole session:** file paths, hosts, issue addresses and every
  decision. Commands that hand the user a receipt say so.
- **Hooks do a little more.** A session with nothing owed still pays only for a few file checks: 14 to
  35 µs in the same debug build. One that holds a credential also reads its `session.json`. While one of
  its agents is exposed, it reads its own grants and its log, but only if an exposure or a credential
  is new, or if the log was cut back or made anew. A list per session names its credentials, so what
  other sessions left on file costs a hook nothing. In a release build this takes 0.25 ms with 3,000 old
  credentials on file and 1,000 log entries, 0.13 ms with neither, and 2 ms when the log is read again.
- **Issuing does not lock the session while it waits for a server.** A renewal happens in the middle of
  the work, and would block its hooks. As in the gateway (ADR-0019), the gate is asked before minting,
  and again when the grant is recorded. A credential refused then is never handed out.
  Its revocation stays open until a probe shows it dead, like any other. The log never named it, so
  only the broker's own record can say so: it is in no log and no receipt.
- **A stateful server restarts about once per credential lifetime,** unless `--no-renew` is set.
- **A server is known by its address.** Another one put behind the same address, which also accepts the
  broker's own token or key, would still be believed.
- **Losing the broker's own access costs proof.** If the App's key or the broker's OpenBao token stops
  working, no probe counts until it is replaced.
- **GitHub behavior is tested against a fake only.** CI tests OpenBao against a real server.
- **Not fixed here:** a credential rotated by hand and read again after `guard release` raises no
  second alarm, because the kernel revokes each credential id once. The guard will give the credential
  a new id after each release, which needs no kernel change. The gateway does not revoke a credential
  it replaces when it renews; that is listed too.

## Alternatives considered
- **Count expiry as proof.** Expiry is the issuer's promise. The threat model does not take a
  backend's word, so a receipt should not either.
- **Erase the secret at expiry, as today,** and close as expired. Simpler, but it gives up proof that
  one more probe would provide.
- **Recompute every field of a receipt instead of signing it.** The log does not hold the policy's hash,
  and a genuine claim about another incident would still pass.
- **Infer the cause from the event just before the request.** It is wrong after a release followed by an
  operator's request, and when two agents are fenced together.
- **Ask OpenBao to extend the token in place.** It avoids restarts, but the gate would have to approve
  the extension, GitHub has nothing like it, and a leaked token would live longer. Worth revisiting.
- **Give the server its credential in a file it rereads.** Few MCP servers reread one, and any process
  of the user could read it.
- **A background process or scheduled job for retries.** It would close the gap when no session runs.
  ADR-0013 chose hooks over a daemon, and a process that outlives Claude Code needs its own install,
  update and removal. Not for 0.1.0.
- **Record a link from each exchanged credential to the delegator's.** It would make cascades common
  and untrue: revoking one does not follow from revoking the other.
