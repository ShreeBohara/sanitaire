-------------------------- MODULE MCSanitaireCascade --------------------------
(* Concrete model for TLC: three agents; a low-sensitivity CI grant with a     *)
(* high-sensitivity publish token derived from it; and a high-sensitivity root *)
(* deploy key. Both ways of reaching for authority (requesting a root          *)
(* credential, minting a derived one) are therefore exercised.                 *)
EXTENDS SanitaireCascade

MCAgents == {"triage", "release", "summarizer"}
MCCreds == {"ci_grant", "publish_token", "deploy_key"}
MCSensitive == {"publish_token", "deploy_key"}
MCParent == ("ci_grant" :> "none") @@ ("publish_token" :> "ci_grant") @@ ("deploy_key" :> "none")
MCMaxTime == 5
=============================================================================
