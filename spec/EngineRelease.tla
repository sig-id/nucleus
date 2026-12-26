--------------------------- MODULE EngineRelease ---------------------------
\* Two tasks reuse the same full container ID. Each uses either a
\* compact network list or one with a hole. Hook operations serialize
\* on the CNI lock. The final DEL succeeds whenever it is needed.
EXTENDS Naturals
Lists == {"compact", "gap"}
VARIABLES rootless, phase, task, slots, proof, leased, skipped, fresh
vars == <<rootless, phase, task, slots, proof, leased, skipped, fresh>>
Init ==
    /\ rootless \in BOOLEAN /\ phase = "idle" /\ task = 0
    /\ slots = "compact" /\ proof = "absent"
    /\ leased = FALSE /\ skipped = FALSE
    /\ fresh \in IF rootless THEN {FALSE} ELSE BOOLEAN

\* Missing, invalid or old-boot markers start with fresh = FALSE.
\* Consume proof before ADD. An interrupted ADD may leave a stale lease.
Begin ==
    /\ phase \in {"idle", "stale"} /\ task < 2
    /\ phase' = "adding" /\ proof' = "absent"
    /\ leased' = IF fresh THEN leased ELSE FALSE
    /\ fresh' = FALSE /\ skipped' = FALSE
    /\ UNCHANGED <<rootless, task, slots>>
Interrupt ==
    /\ phase = "adding" /\ phase' = "stale"
    /\ leased' = TRUE
    /\ UNCHANGED <<rootless, task, slots, proof, skipped, fresh>>
Start ==
    /\ phase = "adding"
    /\ phase' = "running" /\ task' = task + 1
    /\ slots' \in Lists /\ proof' = "absent"
    /\ leased' = TRUE /\ skipped' = FALSE
    /\ UNCHANGED <<rootless, fresh>>
Exit ==
    /\ phase = "running" /\ phase' = "exited"
    /\ UNCHANGED <<rootless, task, slots, proof, leased, skipped, fresh>>
\* A failed or missing explicit release can go straight to PostStop.
Release ==
    /\ phase = "exited" /\ phase' = "released"
    /\ leased' = FALSE
    /\ proof' \in IF rootless THEN {"absent"} ELSE {"absent", slots}
    /\ UNCHANGED <<rootless, task, slots, skipped, fresh>>
\* Missing, unreadable or mismatched evidence forces a normal DEL.
LoseProof ==
    /\ phase = "released" /\ proof = slots
    /\ proof' \in {"absent", "mismatch"}
    /\ UNCHANGED <<rootless, phase, task, slots, leased, skipped, fresh>>
PostStop ==
    /\ phase \in {"exited", "released"} /\ phase' = "idle"
    /\ skipped' = (~rootless /\ proof = slots)
    /\ leased' = IF skipped' THEN leased ELSE FALSE
    /\ UNCHANGED <<rootless, task, slots, proof, fresh>>
Done == phase = "idle" /\ task = 2
Next == Begin \/ Interrupt \/ Start \/ Exit \/ Release \/ LoseProof \/ PostStop \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next) /\ SF_vars(Start)
TypeOK ==
    /\ {rootless, leased, skipped, fresh} \subseteq BOOLEAN /\ task \in 0..2
    /\ phase \in {"idle", "adding", "stale", "running", "exited", "released"}
    /\ slots \in Lists /\ proof \in Lists \cup {"absent", "mismatch"}
FreshOnlyOnce == fresh => (~rootless /\ phase = "idle" /\ task = 0)
ReadyToAdd == phase = "adding" => (~leased /\ ~fresh /\ proof = "absent")
NoLeak == phase = "idle" => ~leased
RetainLive == phase = "running" => leased
ExactMatch == skipped => (~rootless /\ proof = slots)
Progress == <>Done
=============================================================================
