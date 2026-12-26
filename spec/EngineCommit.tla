----------------------------- MODULE EngineCommit ---------------------------
\* One named workload. A writer pins its identity while a tagged commit
\* is pending. The HTTP caller can leave independently of the worker.
EXTENDS Naturals
Ids == {1,2}
Modes == {"running","paused","exited"}
VARIABLES owner, mode, pinned, original, stage, client, image, previous
vars == <<owner,mode,pinned,original,stage,client,image,previous>>
Idle == "idle"
Init ==
    /\ owner = 1 /\ mode \in Modes /\ original = mode
    /\ pinned = 0 /\ stage = Idle /\ client = FALSE
    /\ image = 0 /\ previous = 0
Begin(pause) ==
    /\ stage = Idle /\ stage' = "capturing"
    /\ pinned' = owner /\ previous' = image /\ original' = mode
    /\ mode' = IF mode = "running" /\ pause THEN "paused" ELSE mode
    /\ client' = TRUE /\ UNCHANGED <<owner,image>>
Cancel ==
    /\ stage # Idle /\ client /\ client' = FALSE
    /\ UNCHANGED <<owner,mode,pinned,original,stage,image,previous>>
Capture ==
    /\ stage = "capturing"
    /\ stage' \in {"written","failed"}
    /\ image' = IF stage' = "written" THEN pinned ELSE previous
    /\ UNCHANGED <<owner,mode,pinned,original,client,previous>>
Finish ==
    /\ stage \in {"written","failed"} /\ stage' = Idle
    /\ pinned' = 0 /\ mode' = original /\ client' = FALSE
    /\ UNCHANGED <<owner,original,image,previous>>
Replace ==
    /\ stage = Idle /\ owner' \in Ids /\ mode' \in Modes
    /\ original' = mode'
    /\ UNCHANGED <<pinned,stage,client,image,previous>>
Next == (\E pause \in BOOLEAN: Begin(pause)) \/ Cancel \/ Capture \/ Finish \/ Replace
Spec == Init /\ [][Next]_vars /\ WF_vars(Capture) /\ WF_vars(Finish)
TypeOK ==
    /\ owner \in Ids /\ pinned \in Ids \cup {0} /\ client \in BOOLEAN
    /\ mode \in Modes /\ original \in Modes
    /\ stage \in {Idle,"capturing","failed","written"}
    /\ image \in Ids \cup {0} /\ previous \in Ids \cup {0}
Pinned == stage # Idle => pinned = owner
PreserveMode ==
    /\ stage = Idle => mode = original
    /\ original # "running" => mode = original
Publication ==
    /\ stage = "written" => image = owner
    /\ stage \in {"capturing","failed"} => image = previous
Drain == stage # Idle ~> stage = Idle
=============================================================================
