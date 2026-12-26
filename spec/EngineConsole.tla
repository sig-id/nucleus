-------------------------- MODULE EngineConsole --------------------------
\* A single container ID, repeated starts and delayed backend completions.
\* Generations abstract fresh FIFO paths and reader-group identities.
EXTENDS Naturals, FiniteSets
CONSTANTS Limit, Clients
VARIABLES generation, state, readers, closing, retired, closed, stale, pending
vars == <<generation, state, readers, closing, retired, closed, stale, pending>>
Streams == {"stdout","stderr"}
Live == IF state = "running" THEN {generation} ELSE {}
Init ==
    /\ generation = 0 /\ state = "stopped" /\ readers = {}
    /\ closing = {} /\ retired = {} /\ closed = {} /\ stale = FALSE
    /\ pending = {}

Attach(c) ==
    /\ c \notin readers
    /\ readers' = readers \cup {c}
    /\ UNCHANGED <<generation,state,closing,retired,closed,stale,pending>>
Detach(c) ==
    /\ c \in readers
    /\ readers' = readers \ {c}
    /\ UNCHANGED <<generation,state,closing,retired,closed,stale,pending>>
Start ==
    /\ state = "stopped" /\ generation < Limit
    /\ generation' = generation + 1
    /\ state' = "running"
    /\ UNCHANGED <<readers,closing,retired,closed,stale,pending>>
EOF ==
    /\ state = "running" /\ readers # {}
    /\ generation \notin closed
    /\ closing' = closing \cup {generation}
    /\ UNCHANGED <<generation,state,readers,retired,closed,stale,pending>>
\* The generation check and CloseIO are serialized with restart.
Close(g) ==
    /\ g \in closing
    /\ closing' = closing \ {g}
    /\ LET send == state = "running" /\ g = generation IN
       /\ closed' = IF send THEN closed \cup {generation} ELSE closed
       /\ stale' = stale \/ (send /\ g # generation)
    /\ UNCHANGED <<generation,state,readers,retired,pending>>
\* Represent an arbitrary unread tail per stream. The task can exit before
\* its output has been copied, or immediately after the copy completes.
Write(s) ==
    /\ state = "running"
    /\ pending' = pending \cup {<<generation,s>>}
    /\ UNCHANGED <<generation,state,readers,closing,retired,closed,stale>>
Drain(p) ==
    /\ p \in pending
    /\ pending' = pending \ {p}
    /\ UNCHANGED <<generation,state,readers,closing,retired,closed,stale>>
Exit ==
    /\ state = "running"
    /\ state' = "stopped"
    /\ retired' = retired \cup {generation}
    /\ readers' = {}
    /\ UNCHANGED <<generation,closing,closed,stale,pending>>
\* Finishing a retired backend may only release its own reader group.
Finish(g) ==
    /\ g \in retired
    /\ \A s \in Streams: <<g,s>> \notin pending
    /\ retired' = retired \ {g}
    /\ readers' = IF g = generation /\ state = "running" THEN {} ELSE readers
    /\ UNCHANGED <<state,generation,closing,closed,stale,pending>>
Next ==
    \/ \E c \in Clients: Attach(c) \/ Detach(c)
    \/ \E s \in Streams: Write(s)
    \/ \E p \in pending: Drain(p)
    \/ Start \/ EOF \/ Exit
    \/ \E g \in 1..Limit: Close(g) \/ Finish(g)
Spec == Init /\ [][Next]_vars
TypeOK ==
    /\ generation \in 0..Limit /\ readers \subseteq Clients
    /\ state \in {"stopped","running"}
    /\ retired \subseteq 1..generation
    /\ closing \subseteq 1..generation /\ closed \subseteq 1..generation
    /\ stale \in BOOLEAN
    /\ pending \subseteq ((1..Limit) \X Streams)
NoTruncation == pending \subseteq ((Live \cup retired) \X Streams)
Isolated == ~stale /\ closing \cap closed = {}
NoRetiredOwner == state = "running" => generation \notin retired
PreserveReaders == [][(\E g \in 1..Limit: Finish(g)) => readers' = readers]_vars
=============================================================================
