----------------------------- MODULE EngineDNS -----------------------------
\* Two publishers share the same alias. Unique (network, owner) pairs
\* stand for distinct endpoint addresses. One observer can join either
\* or both custom bridges, or use its original upstream configuration.
EXTENDS Naturals
Bridges == {"blue","green"}
Owners == {1,2}
Endpoints == Bridges \X Owners
VARIABLES members, attached, resolver, zone, loaded, dirty, engine
vars == <<members,attached,resolver,zone,loaded,dirty,engine>>
View(all, nets) == {e \in all: e[1] \in nets}
Init ==
    /\ members = {} /\ attached = {} /\ resolver = FALSE
    /\ zone = {} /\ loaded = {} /\ dirty = FALSE /\ engine = TRUE

\* File publication is atomic for one observer. The listener can serve
\* the last snapshot until it reloads. Removing the last custom bridge
\* tears down the listener and its redirects synchronously.
Publish(next, nets) ==
    /\ engine /\ UNCHANGED engine
    /\ members' = next /\ attached' = nets
    /\ resolver' = (nets # {})
    /\ zone' = View(next,nets)
    /\ loaded' = IF ~resolver \/ ~resolver' THEN zone' ELSE loaded
    /\ dirty' = (loaded' # zone')
Reload ==
    /\ dirty /\ loaded' = zone /\ dirty' = FALSE
    /\ UNCHANGED <<members,attached,resolver,zone,engine>>
Bounce ==
    /\ engine' = ~engine
    /\ UNCHANGED <<members,attached,resolver,zone,loaded,dirty>>
Toggle(s,x) == IF x \in s THEN s \ {x} ELSE s \cup {x}
Next ==
    \/ \E e \in Endpoints: Publish(Toggle(members,e),attached)
    \/ \E n \in Bridges: Publish(members,Toggle(attached,n))
    \/ Reload \/ Bounce
Spec == Init /\ [][Next]_vars /\ WF_vars(Reload)
TypeOK ==
    /\ members \subseteq Endpoints /\ attached \subseteq Bridges
    /\ zone \subseteq Endpoints /\ loaded \subseteq Endpoints
    /\ resolver \in BOOLEAN /\ dirty \in BOOLEAN /\ engine \in BOOLEAN
Lifetime ==
    /\ resolver = (attached # {})
    /\ ~resolver => loaded = {}
Scoped ==
    \A n \in Bridges, i \in Owners:
        (<<n,i>> \in zone) = (n \in attached /\ <<n,i>> \in members)
Fresh == ~dirty => loaded = zone
Converges == dirty ~> ~dirty
=============================================================================
