--------------------------- MODULE EngineAliases ---------------------------
\* Two containers sharing "shop" on blue. Each can independently attach
\* to green with either "stock" or "fresh". Records represent a peer
\* reading the managed hosts entries on a single network, by container.
EXTENDS Naturals
Ids == {1,2}
Names == {"stock","fresh"}
Missing == ""
VARIABLES desired, running, blue, green, pending
vars == <<desired,running,blue,green,pending>>
Empty == [i \in Ids |-> Missing]
Init ==
    /\ desired = Empty /\ blue = Empty /\ green = Empty
    /\ running = {} /\ pending = {}

\* Startup reads the current spec. A waiter for the old task can still
\* run afterwards. A stopped edit changes the spec only.
Start(i) ==
    /\ i \notin running /\ running' = running \cup {i}
    /\ blue' = [blue EXCEPT ![i] = "shop"]
    /\ green' = [green EXCEPT ![i] = desired[i]]
    /\ UNCHANGED <<desired,pending>>
Exit(i) ==
    /\ i \in running /\ running' = running \ {i}
    /\ pending' = pending \cup {i}
    /\ UNCHANGED <<desired,blue,green>>
Withdraw(i) ==
    /\ i \in pending /\ pending' = pending \ {i}
    /\ IF i \in running THEN UNCHANGED <<blue,green>>
       ELSE /\ blue' = [blue EXCEPT ![i] = Missing]
            /\ green' = [green EXCEPT ![i] = Missing]
    /\ UNCHANGED <<desired,running>>
Change(i,a) ==
    /\ (desired[i] = Missing) # (a = Missing)
    /\ desired' = [desired EXCEPT ![i] = a]
    /\ green' = IF i \in running THEN [green EXCEPT ![i] = a] ELSE green
    /\ UNCHANGED <<blue,running,pending>>
Next ==
    \E i \in Ids:
        \/ Start(i) \/ Exit(i) \/ Withdraw(i)
        \/ \E a \in Names \cup {Missing}: Change(i,a)
Spec == Init /\ [][Next]_vars
TypeOK ==
    /\ desired \in [Ids -> Names \cup {Missing}]
    /\ running \subseteq Ids /\ pending \subseteq Ids
Scoped ==
    /\ blue \in [Ids -> {"shop",Missing}]
    /\ green \in [Ids -> Names \cup {Missing}]
LiveBindings ==
    \A i \in running: blue[i] = "shop" /\ green[i] = desired[i]
Withdrawn ==
    \A i \in Ids \ (running \cup pending): blue[i] = Missing /\ green[i] = Missing
\* An endpoint edit or withdrawal for one replica must leave every
\* other replica's configured and published names untouched.
Independent == [][
    \E i \in Ids: \A j \in Ids \ {i}:
        /\ blue'[j] = blue[j] /\ green'[j] = green[j]
        /\ desired'[j] = desired[j]
]_vars
=============================================================================
