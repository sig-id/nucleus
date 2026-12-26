---------------------------- MODULE EngineArchive ----------------------------
\* One container name, two successive full IDs, one stopped PUT.
\* The target is either a selected mount or the snapshot root. Its write
\* permission is fixed for the life of that ID. Data abstracts file changes.
EXTENDS Naturals
Ids == {1, 2}
Stopped == {"created", "exited"}
VARIABLES id, state, writable, phase, target, data
vars == <<id, state, writable, phase, target, data>>
Free == phase # "mounted"

Init ==
    /\ id = 1 /\ state = "created" /\ writable \in BOOLEAN
    /\ phase = "idle" /\ target = 0
    /\ data = [i \in Ids |-> FALSE]

Start ==
    /\ Free /\ state \in Stopped /\ state' = "running"
    /\ UNCHANGED <<id, writable, phase, target, data>>
Exit ==
    /\ state = "running" /\ state' = "exited"
    /\ UNCHANGED <<id, writable, phase, target, data>>
Remove ==
    /\ Free /\ state \in Stopped /\ state' = "absent"
    /\ UNCHANGED <<id, writable, phase, target, data>>
Replace ==
    /\ Free /\ state = "absent" /\ id = 1
    /\ state' = "created" /\ id' = 2 /\ writable' \in BOOLEAN
    /\ UNCHANGED <<phase, target, data>>

BeginUpload ==
    /\ phase = "idle" /\ state \in Stopped
    /\ target' = id /\ phase' = "receiving"
    /\ UNCHANGED <<id, state, writable, data>>
FinishUpload ==
    /\ phase = "receiving" /\ phase' = "staged"
    /\ UNCHANGED <<id, state, writable, target, data>>
Acquire ==
    /\ phase = "staged" /\ id = target /\ state \in Stopped /\ writable
    /\ phase' = "mounted"
    /\ UNCHANGED <<id, state, writable, target, data>>
Write ==
    /\ phase = "mounted"
    /\ data' = [data EXCEPT ![id] = ~@]
    /\ UNCHANGED <<id, state, writable, phase, target>>
\* Failure, cancellation before dispatch, or completion after zero or more
\* writes. Releasing the mount does not roll back a partial extraction.
Release ==
    /\ phase # "idle" /\ phase' = "idle" /\ target' = 0
    /\ UNCHANGED <<id, state, writable, data>>

Next ==
    \/ Start \/ Exit \/ Remove \/ Replace
    \/ BeginUpload \/ FinishUpload \/ Acquire \/ Write \/ Release
    \/ (state = "absent" /\ id = 2 /\ phase = "idle" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
TypeOK ==
    /\ id \in Ids /\ writable \in BOOLEAN /\ state \in Stopped \cup {"running","absent"}
    /\ target \in Ids \cup {0} /\ data \in [Ids -> BOOLEAN]
    /\ phase \in {"idle","receiving","staged","mounted"}
    /\ (phase = "idle") = (target = 0)
Pinned == phase = "mounted" => (id = target /\ state \in Stopped /\ writable)
NoUploadLock == (phase = "receiving" /\ state \in Stopped) =>
    ((ENABLED Start) /\ (ENABLED Remove))
SafeWrite == [][
    \A i \in Ids: data'[i] # data[i] =>
        /\ i = target /\ i = id /\ writable /\ state \in Stopped
        /\ phase = "mounted"
]_vars
=============================================================================
