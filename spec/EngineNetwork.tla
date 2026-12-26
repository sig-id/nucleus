--------------------------- MODULE EngineNetwork ---------------------------
\* One container with a fixed primary (eth0), two optional bridges and a
\* single writer shared by lifecycle, endpoint mutation and network prune.
EXTENDS Naturals, Sequences
Bridges == {1,2}
Slots == [1..2 -> Bridges \cup {0}]
Empty == <<0,0>>
Members(s) == {s[1],s[2]} \ {0}
Compact(s) == IF s[1] = 0 THEN <<s[2],0>> ELSE s
Edit(s,n) ==
    IF n \in Members(s) THEN [i \in 1..2 |-> IF s[i] = n THEN 0 ELSE s[i]]
    ELSE IF s[1] = 0 THEN <<n,s[2]>> ELSE <<s[1],n>>

VARIABLES networks, desired, live, cleanup, phase, target
vars == <<networks, desired, live, cleanup, phase, target>>
Idle == phase \in {"stopped","running"}
Init ==
    /\ networks = Bridges /\ desired = Empty /\ live = Empty
    /\ phase = "stopped" /\ cleanup = Empty /\ target = 0

Offline(n) ==
    /\ phase = "stopped" /\ n \in networks
    /\ desired' = Compact(Edit(desired,n))
    /\ UNCHANGED <<networks,live,cleanup,phase,target>>
Start ==
    /\ phase = "stopped" /\ phase' = "running"
    /\ live' = desired /\ cleanup' = desired
    /\ UNCHANGED <<networks,desired,target>>
Stop ==
    /\ phase = "running" /\ phase' = "stopped"
    /\ live' = Empty /\ cleanup' = Empty
    /\ UNCHANGED <<networks,desired,target>>
Prune(n) ==
    /\ Idle /\ n \in networks \ Members(desired)
    /\ networks' = networks \ {n}
    /\ UNCHANGED <<desired,live,cleanup,phase,target>>

\* Claim cleanup before ADD. Retain the old claim until after DEL.
Begin(n) ==
    /\ phase = "running" /\ n \in networks
    /\ target' = n /\ phase' = "pending"
    /\ cleanup' = IF n \in Members(live) THEN live ELSE Edit(live,n)
    /\ UNCHANGED <<networks,desired,live>>
Apply ==
    /\ phase = "pending" /\ phase' = "applied"
    /\ live' = Edit(live,target)
    /\ UNCHANGED <<networks,desired,cleanup,target>>
Commit ==
    /\ phase = "applied" /\ phase' = "running"
    /\ desired' = Compact(live) /\ cleanup' = live /\ target' = 0
    /\ UNCHANGED <<networks,live>>
\* Abstract successful compensation only. A failed inverse CNI operation
\* is not a successful endpoint change.
Abort ==
    /\ ~Idle /\ phase' = "running" /\ target' = 0
    /\ live' = IF phase = "applied" THEN
          IF target \in Members(live) THEN Edit(live,target) ELSE cleanup
       ELSE live
    /\ cleanup' = live'
    /\ UNCHANGED <<networks,desired>>

Next ==
    \/ Start \/ Stop \/ Apply \/ Commit \/ Abort
    \/ \E n \in Bridges: Offline(n) \/ Prune(n) \/ Begin(n)
Spec == Init /\ [][Next]_vars
TypeOK ==
    /\ phase \in {"running","stopped","pending","applied"}
    /\ networks \subseteq Bridges /\ target \in Bridges \cup {0}
    /\ Idle = (target = 0)
    /\ \A s \in {desired, live, cleanup}:
        /\ s \in Slots /\ (s[1] # 0 => s[1] # s[2])
        /\ Members(s) \subseteq networks
Consistent ==
    /\ desired = Compact(desired)
    /\ (phase = "running" => desired = Compact(live))
    /\ (phase = "stopped" => live = Empty)
    /\ (Idle => live = cleanup)
CleanupCoversLive == \A i \in 1..2: live[i] # 0 => cleanup[i] = live[i]
StableInterfaces == [][
    (phase # "stopped" /\ phase' # "stopped") =>
        \A i \in 1..2: live[i] \in Members(live') => live'[i] = live[i]
]_vars
=============================================================================
