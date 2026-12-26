-------------------------- MODULE EngineAddresses --------------------------
\* Two tasks can each request one of two addresses on each bridge.
\* The same number denotes different addresses on different bridges.
\* Zero denotes absence. Primary is always configured.
EXTENDS Naturals
Tasks == {1,2}
IPs == {1,2}
None == 0
VARIABLES primary, secondary, first, second, running, starting, pending
vars == <<primary,secondary,first,second,running,starting,pending>>
Empty == [i \in Tasks |-> None]
Init ==
    /\ primary \in [Tasks -> IPs]
    /\ secondary = Empty /\ first = Empty /\ second = Empty
    /\ pending = {} /\ running = {} /\ starting = None
Available(leases,ip) ==
    ip = None \/ \A j \in Tasks: leases[j] # ip

\* A CNI ADD may have allocated the primary lease before discovering
\* that the secondary is unavailable. The writer serializes operations.
Begin(i) ==
    /\ i \notin pending /\ UNCHANGED pending
    /\ i \notin running /\ Available(first,primary[i])
    /\ first' = [first EXCEPT ![i] = primary[i]]
    /\ starting' = i
    /\ UNCHANGED <<primary,secondary,second,running>>
Finish(i) ==
    /\ starting = i /\ starting' = None
    /\ UNCHANGED <<primary,secondary,pending>>
    /\ IF Available(second,secondary[i]) THEN
           /\ second' = [second EXCEPT ![i] = secondary[i]]
           /\ running' = running \cup {i}
           /\ UNCHANGED first
       ELSE
           /\ first' = [first EXCEPT ![i] = None]
           /\ UNCHANGED <<second,running>>
Exit(i) ==
    /\ i \in running /\ running' = running \ {i}
    /\ pending' = pending \cup {i}
    /\ UNCHANGED <<primary,secondary,first,second,starting>>
\* The exit monitor, explicit stop, startup scan, or a stopped edit
\* can observe a stopped task with outstanding cleanup. Release its
\* old leases before another operation changes the configured bridges.
Release(i) ==
    /\ i \in pending /\ pending' = pending \ {i}
    /\ UNCHANGED running
    /\ first' = [first EXCEPT ![i] = None]
    /\ second' = [second EXCEPT ![i] = None]
    /\ UNCHANGED <<primary,secondary,starting>>
Edit(i,ip) ==
    /\ i \notin pending /\ UNCHANGED pending
    /\ (secondary[i] = None) # (ip = None)
    /\ UNCHANGED <<primary,running,first,starting>>
    /\ IF i \notin running THEN
           /\ secondary' = [secondary EXCEPT ![i] = ip]
           /\ UNCHANGED second
       ELSE IF Available(second,ip) THEN
           /\ secondary' = [secondary EXCEPT ![i] = ip]
           /\ second' = [second EXCEPT ![i] = ip]
       ELSE UNCHANGED <<secondary,second>>
Next ==
    \E i \in Tasks:
        \/ Finish(i)
        \/ /\ starting = None
           /\ (Begin(i) \/ Exit(i) \/ Release(i) \/ \E ip \in IPs \cup {None}: Edit(i,ip))
Spec == Init /\ [][Next]_vars
TypeOK ==
    /\ primary \in [Tasks -> IPs] /\ secondary \in [Tasks -> IPs \cup {None}]
    /\ running \subseteq Tasks /\ pending \subseteq (Tasks \ running)
    /\ starting \in (Tasks \ (running \cup pending)) \cup {None}
Exclusive ==
    \A i,j \in Tasks: i # j =>
        /\ (first[i] = None \/ first[i] # first[j])
        /\ (second[i] = None \/ second[i] # second[j])
Consistent ==
    \A i \in Tasks:
        /\ first[i] = (IF i \in (running \cup pending) \/ i = starting THEN primary[i] ELSE None)
        /\ second[i] = (IF i \in (running \cup pending) THEN secondary[i] ELSE None)
Independent == [][
    \E i \in Tasks: \A j \in Tasks \ {i}:
        /\ primary'[j] = primary[j] /\ secondary'[j] = secondary[j]
        /\ first'[j] = first[j] /\ second'[j] = second[j]
        /\ (j \in pending') = (j \in pending)
        /\ (j \in running') = (j \in running)
]_vars
=============================================================================
