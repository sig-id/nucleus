--------------------------- MODULE EngineOwnership ---------------------------
\* A finite model of the Engine writer lock, durable containerd names and
\* supplemental SQLite rows. Each client attempts to acquire the same name.
\* A full ID is never recycled, even when a client is retried.
EXTENDS Naturals, FiniteSets
CONSTANTS Clients, IDs, Nil
VARIABLES writer, phase, pending, owners, rows, retired, acknowledged
vars == <<writer, phase, pending, owners, rows, retired, acknowledged>>
Live == {i \in IDs : owners[i] # Nil}
Visible == [i \in Live |-> IF rows[i] = Nil THEN owners[i] ELSE rows[i]]
Init ==
    /\ writer = Nil /\ phase = "idle" /\ pending = Nil
    /\ owners = [i \in IDs |-> Nil] /\ rows = owners
    /\ retired = {} /\ acknowledged = {}

\* Hold the writer lock across the availability check and creation.
Claim(c,i) ==
    /\ writer = Nil /\ Live = {} /\ i \notin retired
    /\ writer' = c /\ phase' = "checked" /\ pending' = i
    /\ UNCHANGED <<owners, rows, retired, acknowledged>>
Create ==
    /\ phase = "checked"
    /\ owners' = [owners EXCEPT ![pending] = writer]
    /\ phase' = "created"
    /\ UNCHANGED <<writer, pending, rows, retired, acknowledged>>
Release == writer' = Nil /\ phase' = "idle" /\ pending' = Nil
Commit ==
    /\ phase = "created"
    /\ rows' = [rows EXCEPT ![pending] = writer]
    /\ acknowledged' = acknowledged \cup {pending}
    /\ Release
    /\ UNCHANGED <<owners, retired>>
\* A failed insert can be compensated. A subsequent DELETE can also
\* reclaim an unacknowledged container after a crash.
Remove(i) ==
    /\ i \in Live
    /\ (writer = Nil \/ (phase = "created" /\ pending = i))
    /\ writer' = owners[i] /\ phase' = "removed" /\ pending' = i
    /\ owners' = [owners EXCEPT ![i] = Nil]
    /\ retired' = retired \cup {i}
    /\ UNCHANGED <<rows, acknowledged>>
Forget ==
    /\ phase = "removed"
    /\ rows' = [rows EXCEPT ![pending] = Nil]
    /\ Release
    /\ UNCHANGED <<owners, retired, acknowledged>>
Crash ==
    /\ Release
    /\ UNCHANGED <<owners, rows, retired, acknowledged>>

Next ==
    \/ \E c \in Clients, i \in IDs : Claim(c,i)
    \/ Create \/ Commit
    \/ \E i \in IDs : Remove(i)
    \/ Forget \/ Crash
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ writer \in Clients \cup {Nil} /\ pending \in IDs \cup {Nil}
    /\ phase \in {"idle","checked","created","removed"}
    /\ ((phase = "idle") <=> (writer = Nil /\ pending = Nil))
    /\ owners \in [IDs -> Clients \cup {Nil}]
    /\ rows \in [IDs -> Clients \cup {Nil}]
    /\ retired \subseteq IDs /\ acknowledged \subseteq IDs
Exclusive == Cardinality(Live) <= 1
NoResurrection == Live \cap retired = {}
NoStaleOwner == \A i \in Live : Visible[i] = owners[i]
DurableAck == \A i \in acknowledged \ retired : i \in Live /\ rows[i] # Nil
=============================================================================
