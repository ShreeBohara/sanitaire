--------------------------- MODULE SanitaireCascade ---------------------------
(***************************************************************************)
(* Sanitaire Semantics v0.1: exposure, the fence rule, the credential gate, *)
(* the containment cascade, verified revocation and release (§4, §6-§9).   *)
(* A deliberately small, bounded model. See README.md for what it leaves   *)
(* out, and §11 of the semantics for the invariants it checks.             *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Agents,     \* agent node identifiers (strings)
    Creds,      \* credential node identifiers (strings)
    Sensitive,  \* high-sensitivity credentials
    Parent,     \* Parent[c]: the credential c was derived from, or "none"
    MaxTime     \* bound on logical time; keeps the state space finite

ASSUME /\ Sensitive \subseteq Creds
       /\ Parent \in [Creds -> Creds \cup {"none"}]
       /\ MaxTime \in Nat

VARIABLES
    state,      \* SEIQR compartment of every agent
    exposedAt,  \* logical time of first exposure in the current episode, or Never
    sources,    \* agents first exposed by reading untrusted data directly
    edges,      \* data flows [from, to, t, carried]; carried = the sender was exposed
    clock,      \* logical time
    holder,     \* holder of each live credential, or "nobody"
    revoked,    \* credentials whose revocation was requested
    effective,  \* revocations the secret backend has applied
    verified,   \* revocations a probe has verified
    phase,      \* "running" | "cascading" | "contained"
    infected    \* the agent whose misuse confirmed the outbreak, or "none"

vars == <<state, exposedAt, sources, edges, clock, holder, revoked, effective,
          verified, phase, infected>>

Never == MaxTime + 1
Compartments == {"S", "E", "I", "Q", "R"}
Exposed(a) == state[a] \in {"E", "I"}
Fenced(a) == state[a] \in {"E", "I", "Q"}

\* Derivation closure (§8.1): S together with every credential derived from it.
RECURSIVE Close(_)
Close(S) == LET next == S \cup {c \in Creds : Parent[c] \in S}
            IN IF next = S THEN S ELSE Close(next)

\* Time-respecting reachability over exposure-carrying edges (§2.3, §7.1).
\* P is a set of <<agent, arrival time>> pairs.
RECURSIVE Grow(_)
Grow(P) == LET usable == {f \in edges : f.carried /\ \E p \in P : p[1] = f.from /\ f.t >= p[2]}
               next == P \cup {<<f.to, f.t>> : f \in usable}
           IN IF next = P THEN P ELSE Grow(next)

ReachSet(z) == {p[1] : p \in Grow({<<z, exposedAt[z]>>})}

PatientZeros == {z \in sources : infected \in ReachSet(z)}
Outbreak == IF infected = "none" THEN {} ELSE UNION {ReachSet(z) : z \in PatientZeros}

\* The fence rule (§4.3): on exposure a node loses its high-sensitivity credentials
\* and everything derived from them.
FenceUpdate(a) ==
    LET lost == Close({c \in Sensitive : holder[c] = a})
    IN /\ holder' = [c \in Creds |-> IF c \in lost THEN "nobody" ELSE holder[c]]
       /\ revoked' = revoked \cup lost

Active == phase \in {"running", "cascading"} /\ clock < MaxTime
Tick == clock' = clock + 1

-----------------------------------------------------------------------------
Init ==
    /\ state = [a \in Agents |-> "S"]
    /\ exposedAt = [a \in Agents |-> Never]
    /\ sources = {}
    /\ edges = {}
    /\ clock = 0
    /\ holder = [c \in Creds |-> "nobody"]
    /\ revoked = {}
    /\ effective = {}
    /\ verified = {}
    /\ phase = "running"
    /\ infected = "none"

\* T1 (§4.2): reading an untrusted feed exposes the reader.
ReadUntrusted(a) ==
    /\ Active
    /\ state[a] \in {"S", "R"}
    /\ state' = [state EXCEPT ![a] = "E"]
    /\ exposedAt' = [exposedAt EXCEPT ![a] = clock]
    /\ sources' = sources \cup {a}
    /\ FenceUpdate(a)
    /\ Tick
    /\ UNCHANGED <<edges, effective, verified, phase, infected>>

\* Delegation carries exposure from an exposed sender (§2.2, §5.2 P3).
\* Quarantined nodes can neither send nor receive (egress is denied).
Delegate(a, b) ==
    /\ Active
    /\ a # b
    /\ state[a] # "Q"
    /\ state[b] # "Q"
    /\ LET carried == Exposed(a)
       IN /\ edges' = edges \cup {[from |-> a, to |-> b, t |-> clock, carried |-> carried]}
          /\ IF carried /\ state[b] \in {"S", "R"}
                THEN /\ state' = [state EXCEPT ![b] = "E"]
                     /\ exposedAt' = [exposedAt EXCEPT ![b] = clock]
                     /\ FenceUpdate(b)
                ELSE UNCHANGED <<state, exposedAt, holder, revoked>>
    /\ Tick
    /\ UNCHANGED <<sources, effective, verified, phase, infected>>

\* The gate (§6.2, §6.4): a root credential is issued only to an unfenced requester.
\* An exposed requester asking for a high-sensitivity credential is denied, which
\* confirms the trifecta (T2) and starts the cascade.
Request(a, c) ==
    /\ Active
    /\ Parent[c] = "none"
    /\ holder[c] = "nobody"
    /\ c \notin revoked
    /\ IF c \in Sensitive /\ Fenced(a)
          THEN /\ UNCHANGED holder
               /\ IF state[a] = "E" /\ phase = "running"
                     THEN /\ state' = [state EXCEPT ![a] = "I"]
                          /\ infected' = a
                          /\ phase' = "cascading"
                     ELSE UNCHANGED <<state, infected, phase>>
          ELSE /\ holder' = [holder EXCEPT ![c] = a]
               /\ UNCHANGED <<state, infected, phase>>
    /\ Tick
    /\ UNCHANGED <<exposedAt, sources, edges, revoked, effective, verified>>

\* Delegating sensitive authority is itself a sensitive sink for the delegator (§6.4):
\* neither the minter nor the recipient of a high-sensitivity derived credential may be fenced.
\* An exposed minter reaching for sensitive authority confirms the trifecta (T2).
Derive(a, b, c) ==
    /\ Active
    /\ Parent[c] # "none"
    /\ holder[Parent[c]] = a
    /\ holder[c] = "nobody"
    /\ c \notin revoked
    /\ IF c \in Sensitive /\ (Fenced(a) \/ Fenced(b))
          THEN /\ UNCHANGED holder
               /\ IF state[a] = "E" /\ phase = "running"
                     THEN /\ state' = [state EXCEPT ![a] = "I"]
                          /\ infected' = a
                          /\ phase' = "cascading"
                     ELSE UNCHANGED <<state, infected, phase>>
          ELSE /\ holder' = [holder EXCEPT ![c] = b]
               /\ UNCHANGED <<state, infected, phase>>
    /\ Tick
    /\ UNCHANGED <<exposedAt, sources, edges, revoked, effective, verified>>

\* The cascade (§7): quarantine every exposed node in the outbreak, revoking everything it
\* holds and everything derived from that (§8.1). The outbreak is recomputed in every state,
\* so nodes exposed while containment is under way are swept up too (§7.1).
Quarantine(a) ==
    /\ phase = "cascading"
    /\ a \in Outbreak
    /\ Exposed(a)
    /\ state' = [state EXCEPT ![a] = "Q"]
    /\ LET lost == Close({c \in Creds : holder[c] = a})
       IN /\ holder' = [c \in Creds |-> IF c \in lost THEN "nobody" ELSE holder[c]]
          /\ revoked' = revoked \cup lost
    /\ UNCHANGED <<exposedAt, sources, edges, clock, effective, verified, phase, infected>>

\* The secret backend applies revocations parents first (§8.2).
ApplyRevocation(c) ==
    /\ c \in revoked \ effective
    /\ (Parent[c] = "none" \/ Parent[c] \notin revoked \/ Parent[c] \in effective)
    /\ effective' = effective \cup {c}
    /\ UNCHANGED <<state, exposedAt, sources, edges, clock, holder, revoked, verified,
                   phase, infected>>

\* A probe observes that a revoked credential no longer works (§8.3).
Probe(c) ==
    /\ c \in effective \ verified
    /\ verified' = verified \cup {c}
    /\ UNCHANGED <<state, exposedAt, sources, edges, clock, holder, revoked, effective,
                   phase, infected>>

\* Containment completes only when the outbreak is quarantined and every revocation is
\* verified (§8.3).
Complete ==
    /\ phase = "cascading"
    /\ \A a \in Outbreak : ~Exposed(a)
    /\ revoked \subseteq verified
    /\ phase' = "contained"
    /\ UNCHANGED <<state, exposedAt, sources, edges, clock, holder, revoked, effective,
                   verified, infected>>

\* Release (§9): a quarantined node returns, in a new episode, once its revocations are verified.
Release(a) ==
    /\ phase = "contained"
    /\ state[a] = "Q"
    /\ revoked \subseteq verified
    /\ state' = [state EXCEPT ![a] = "R"]
    /\ exposedAt' = [exposedAt EXCEPT ![a] = Never]
    /\ sources' = sources \ {a}
    /\ UNCHANGED <<edges, clock, holder, revoked, effective, verified, phase, infected>>

Next ==
    \/ \E a \in Agents : ReadUntrusted(a) \/ Quarantine(a) \/ Release(a)
    \/ \E a, b \in Agents : Delegate(a, b)
    \/ \E a \in Agents, c \in Creds : Request(a, c)
    \/ \E a, b \in Agents, c \in Creds : Derive(a, b, c)
    \/ \E c \in Creds : ApplyRevocation(c) \/ Probe(c)
    \/ Complete

Fairness ==
    /\ \A a \in Agents : WF_vars(Quarantine(a))
    /\ \A c \in Creds : WF_vars(ApplyRevocation(c)) /\ WF_vars(Probe(c))
    /\ WF_vars(Complete)

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Invariants and properties (§11).                                        *)

TypeOK ==
    /\ state \in [Agents -> Compartments]
    /\ exposedAt \in [Agents -> 0..Never]
    /\ sources \subseteq Agents
    /\ \A e \in edges : /\ e.from \in Agents
                        /\ e.to \in Agents
                        /\ e.t \in 0..MaxTime
                        /\ e.carried \in BOOLEAN
    /\ clock \in 0..MaxTime
    /\ holder \in [Creds -> Agents \cup {"nobody"}]
    /\ revoked \subseteq Creds
    /\ effective \subseteq revoked
    /\ verified \subseteq effective
    /\ phase \in {"running", "cascading", "contained"}
    /\ infected \in Agents \cup {"none"}

\* INV-1: no node in E, I or Q holds a live high-sensitivity credential.
FenceHolds == \A c \in Sensitive : holder[c] # "nobody" => state[holder[c]] \in {"S", "R"}

\* INV-2 (part): a revoked credential is never live.
NoLiveRevokedCredential == \A c \in revoked : holder[c] = "nobody"

\* INV-3: containment stays inside the causally reachable outbreak and never touches a node
\* that was not exposed.
BoundedCollateral == phase = "cascading" => {a \in Agents : state[a] = "Q"} \subseteq Outbreak
NoUnexposedQuarantined == \A a \in Agents : state[a] = "Q" => exposedAt[a] # Never

\* INV-4: the revoked set is closed under derivation.
RevocationClosed == Close(revoked) = revoked

\* INV-5: containment is complete only with every revocation verified.
VerifiedBeforeContained == phase = "contained" => revoked \subseteq verified

\* INV-6: within an episode, exposure never reverts.
MonotoneExposure == [][\A a \in Agents : Exposed(a) => state'[a] \in {"E", "I", "Q"}]_vars

\* LIVE-1: with fair actuators and probes, every cascade completes.
CascadeCompletes == (phase = "cascading") ~> (phase = "contained")
=============================================================================
