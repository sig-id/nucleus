---------------------------- MODULE EngineExec ----------------------------
\* One attached, non-terminal exec with an uninterrupted connection.
\* Each stream has one final chunk. The child may exit before either EOF.
EXTENDS Naturals
Streams == {"out","err"}
Codes == {0,1,37,255}
Absent == 256
VARIABLES selected, phase, pending, queued, delivered, exited, reported
vars == <<selected,phase,pending,queued,delivered,exited,reported>>
Init ==
    /\ selected \in SUBSET Streams
    /\ phase = "active"
    /\ pending = Streams /\ queued = {} /\ delivered = {}
    /\ exited = Absent /\ reported = Absent
Drain(s) ==
    /\ phase = "active" /\ s \in pending
    /\ pending' = pending \ {s}
    /\ queued' = IF s \in selected THEN queued \cup {s} ELSE queued
    /\ UNCHANGED <<selected,phase,delivered,exited,reported>>
Write(s) ==
    /\ phase = "active" /\ s \in queued
    /\ queued' = queued \ {s}
    /\ delivered' = delivered \cup {s}
    /\ UNCHANGED <<selected,phase,pending,exited,reported>>
Exit ==
    /\ phase = "active" /\ exited = Absent
    /\ exited' \in Codes
    /\ UNCHANGED <<selected,phase,pending,queued,delivered,reported>>
Publish ==
    /\ phase = "active" /\ exited \in Codes
    /\ pending = {} /\ queued = {}
    /\ reported' = exited /\ phase' = "published"
    /\ UNCHANGED <<selected,pending,queued,delivered,exited>>
Close ==
    /\ phase = "published"
    /\ phase' = "closed"
    /\ UNCHANGED <<selected,pending,queued,delivered,exited,reported>>
Next ==
    \/ \E s \in Streams: Drain(s) \/ Write(s)
    \/ Exit \/ Publish \/ Close
    \/ phase = "closed" /\ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
TypeOK ==
    /\ selected \subseteq Streams
    /\ phase \in {"active","published","closed"}
    /\ pending \subseteq Streams /\ queued \subseteq Streams
    /\ delivered \subseteq Streams
    /\ exited \in Codes \cup {Absent} /\ reported \in Codes \cup {Absent}
SelectedOnly == queued \cup delivered \subseteq selected
Complete ==
    phase # "active" =>
        /\ pending = {} /\ queued = {} /\ delivered = selected
        /\ reported = exited /\ reported \in Codes
Progress == <>(phase = "closed")
=============================================================================
