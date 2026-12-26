--------------------------- MODULE EngineEvents ---------------------------
\* One subscriber and an ordered sequence of publications. Each subset of
\* publications models a different combination of time and label filters.
EXTENDS Naturals, Sequences
CONSTANTS Limit, Capacity
VARIABLES last, recent, wanted, cut, listening, queued, delivered
vars == <<last,recent,wanted,cut,listening,queued,delivered>>
None == Limit + 1
First(n) == IF n > Capacity THEN n - Capacity + 1 ELSE 1
Range(lo,hi) == [i \in 1..(hi + 1 - lo) |-> lo + i - 1]
Selected(s) == SelectSeq(s, LAMBDA id: id \in wanted)
Init ==
    /\ last = 0 /\ recent = <<>> /\ wanted \in SUBSET (1..Limit)
    /\ cut = None /\ listening = FALSE /\ queued = <<>> /\ delivered = <<>>
Publish ==
    /\ last < Limit
    /\ last' = last + 1
    /\ recent' = Append(IF Len(recent) = Capacity THEN Tail(recent) ELSE recent, last')
    /\ queued' = IF listening /\ last' \in wanted THEN Append(queued,last') ELSE queued
    /\ UNCHANGED <<wanted,cut,listening,delivered>>
Snapshot ==
    /\ cut = None
    /\ cut' = last /\ queued' = Selected(recent)
    /\ listening' = TRUE
    /\ UNCHANGED <<last,recent,wanted,delivered>>
Deliver ==
    /\ queued # <<>>
    /\ delivered' = Append(delivered,Head(queued))
    /\ queued' = Tail(queued)
    /\ UNCHANGED <<last,recent,wanted,cut,listening>>
Next ==
    \/ Publish \/ Snapshot \/ Deliver
    \/ last = Limit /\ cut # None /\ queued = <<>> /\ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
BoundedHistory == recent = Range(First(last),last)
Ordered ==
    IF cut = None THEN queued = <<>> /\ delivered = <<>>
    ELSE delivered \o queued = Selected(Range(First(cut),last))
Complete == <>(last = Limit /\ cut # None /\ queued = <<>>)
=============================================================================
