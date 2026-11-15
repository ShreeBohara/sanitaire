------------------------------ MODULE MCWitnesses ------------------------------
(* Non-vacuity witnesses. TLC must find a VIOLATION of each predicate below.   *)
(* A violation is a concrete trace reaching the named situation, which proves  *)
(* the invariants in MCSanitaireCascade.cfg are not passing vacuously.         *)
(* Run with `just tla-witnesses`.                                              *)
EXTENDS MCSanitaireCascade

\* A cascade starts and completes.
NotReachesContainment == phase # "contained"

\* A quarantined agent is released after verification.
NotReachesRelease == \A a \in Agents : state[a] # "R"

\* A derived high-sensitivity token's revocation is verified by a probe.
NotVerifiesDerivedRevocation == "publish_token" \notin verified

\* An exposed agent outside the outbreak survives containment untouched (bounded collateral
\* is not achieved by quarantining everyone).
NotSparesUnrelatedExposedAgent == ~(phase = "contained" /\ \E a \in Agents : Exposed(a))

\* Forward tracing works: an agent exposed only through delegation (never a direct reader)
\* ends up quarantined.
NotQuarantinesDelegatedExposure == ~(phase = "contained"
                                     /\ \E a \in Agents : state[a] = "Q" /\ a \notin sources)
=============================================================================
