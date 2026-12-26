---------------------------- MODULE EnginePrune ----------------------------
\* Two aliases can refer to the same image. One container retains both the
\* name it used and the digest it started with. BuildKit can move either tag
\* outside the Engine writer lock, even while a deletion is in flight.
EXTENDS Naturals
Names == {3, 4}
Digests == {1, 2}
None == 0
VARIABLES tags, owner, digest, state, pending, selected
vars == <<tags, owner, digest, state, pending, selected>>
Free == pending = None

Init ==
    /\ tags \in [Names -> Digests]
    /\ owner = None /\ digest = None /\ state = "absent"
    /\ pending = None /\ selected = None

Create(n) ==
    /\ Free /\ state = "absent" /\ tags[n] # None
    /\ owner' = n /\ digest' = tags[n] /\ state' = "created"
    /\ UNCHANGED <<tags,pending,selected>>
Start ==
    /\ Free /\ state \in {"created", "exited"}
    /\ state' = "running"
    /\ UNCHANGED <<tags,owner,digest,pending,selected>>
Exit ==
    /\ state = "running" /\ state' = "exited"
    /\ UNCHANGED <<tags,owner,digest,pending,selected>>
Remove ==
    /\ Free /\ state \in {"created", "exited"}
    /\ owner' = None /\ digest' = None /\ state' = "absent"
    /\ UNCHANGED <<tags,pending,selected>>

Publish(n,d) ==
    /\ tags' = [tags EXCEPT ![n] = d]
    /\ UNCHANGED <<owner,digest,state,pending,selected>>
Select(n) ==
    /\ Free /\ tags[n] # None
    /\ tags[n] # digest
    /\ \A alias \in Names: tags[alias] = tags[n] => alias # owner
    /\ pending' = n /\ selected' = tags[n]
    /\ UNCHANGED <<tags,owner,digest,state>>
Commit ==
    /\ ~Free
    /\ tags' = IF tags[pending] = selected
               THEN [tags EXCEPT ![pending] = None] ELSE tags
    /\ pending' = None /\ selected' = None
    /\ UNCHANGED <<owner,digest,state>>
Abort ==
    /\ ~Free /\ pending' = None /\ selected' = None
    /\ UNCHANGED <<tags,owner,digest,state>>

Next ==
    \/ Start \/ Exit \/ Remove \/ Commit \/ Abort
    \/ \E n \in Names: Create(n) \/ Select(n) \/ \E d \in Digests: Publish(n,d)
Spec == Init /\ [][Next]_vars
TypeOK ==
    /\ tags \in [Names -> Digests \cup {None}]
    /\ owner \in Names \cup {None} /\ digest \in Digests \cup {None}
    /\ state \in {"absent","created","running","exited"}
    /\ (state = "absent") = (owner = None)
    /\ (owner = None) = (digest = None)
    /\ pending \in Names \cup {None} /\ selected \in Digests \cup {None}
    /\ Free = (selected = None)
PreserveName == state # "absent" => tags[owner] # None
SafeDelete == [][
    \A n \in Names: (tags[n] # None /\ tags'[n] = None) =>
        /\ n = pending /\ tags[n] = selected
        /\ n # owner /\ tags[n] # digest
]_vars
=============================================================================
