------------------------- MODULE EngineShortJob -------------------------
\* One successfully started --rm job with one pre-start subscriber
\* per stream. A late task wait can still observe the retained exit.
EXTENDS Naturals
Streams == {"out", "err"}
VARIABLES exited, watching, unlocked, saved, sent, dropped, readers,
          cleanup, expired, named
logState == <<watching, unlocked, saved>>
clients == <<sent, dropped, readers>>
removal == <<cleanup, expired, named>>
vars == <<exited, logState, clients, removal>>
Init ==
    /\ exited = FALSE /\ watching = FALSE /\ unlocked = FALSE
    /\ saved = {} /\ sent = {} /\ dropped = {} /\ readers = Streams
    /\ cleanup = "waiting" /\ expired = FALSE /\ named = TRUE
Exit ==
    /\ ~exited /\ exited' = TRUE
    /\ UNCHANGED <<logState, clients, removal>>
ObserveTask ==
    /\ ~watching /\ watching' = TRUE
    /\ UNCHANGED <<exited, unlocked, saved, clients, removal>>
Log(s) ==
    /\ s \notin saved /\ saved' = saved \cup {s}
    /\ UNCHANGED <<exited, watching, unlocked, clients, removal>>
Unlock ==
    /\ watching /\ exited /\ saved = Streams
    /\ ~unlocked /\ unlocked' = TRUE
    /\ UNCHANGED <<exited, watching, saved, clients, removal>>
Send(s) ==
    /\ s \in readers /\ s \in saved /\ s \notin sent
    /\ sent' = sent \cup {s}
    /\ UNCHANGED <<exited, logState, dropped, readers, removal>>
Close(s) ==
    /\ s \in readers /\ unlocked /\ s \in sent
    /\ readers' = readers \ {s}
    /\ UNCHANGED <<exited, logState, sent, dropped, removal>>
Disconnect(s) ==
    /\ s \in readers
    /\ readers' = readers \ {s} /\ dropped' = dropped \cup {s}
    /\ UNCHANGED <<exited, logState, sent, removal>>
Monitor ==
    /\ exited /\ cleanup = "waiting" /\ cleanup' = "draining"
    /\ UNCHANGED <<exited, logState, clients, expired, named>>
Deadline ==
    /\ cleanup = "draining" /\ readers # {} /\ ~expired /\ expired' = TRUE
    /\ UNCHANGED <<exited, logState, clients, cleanup, named>>
Remove ==
    /\ cleanup = "draining" /\ (readers = {} \/ expired)
    /\ cleanup' = "removed" /\ named' = FALSE
    /\ UNCHANGED <<exited, logState, clients, expired>>
Next ==
    \/ /\ cleanup # "removed"
       /\ \/ Exit \/ ObserveTask \/ Unlock \/ Monitor \/ Deadline \/ Remove
          \/ \E s \in Streams : Log(s) \/ Send(s) \/ Close(s) \/ Disconnect(s)
    \/ cleanup = "removed" /\ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
TypeOK ==
    /\ {exited, watching, unlocked, expired, named} \subseteq BOOLEAN
    /\ {saved, sent, dropped, readers} \subseteq SUBSET Streams
    /\ cleanup \in {"waiting", "draining", "removed"}
LogComplete == unlocked => (watching /\ exited /\ saved = Streams)
HoldName == named <=> cleanup # "removed"
DrainBeforeRemove ==
    cleanup = "removed" =>
        /\ exited
        /\ (expired \/ (readers = {} /\ sent \cup dropped = Streams))
Progress == <>(cleanup = "removed")
=========================================================================
