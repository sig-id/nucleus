--------------------------- MODULE EngineRegistry ---------------------------
\* One login or transfer lease per client. Credentials carry both origin
\* client and registry. Nil is an anonymous operation. No client selects
\* another client's scratch directory. A service crash loses all leases.
EXTENDS FiniteSets
CONSTANTS Clients, Registries, Slots, Nil
VARIABLES phase, slot, destination, configs, credentials
vars == <<phase, slot, destination, configs, credentials>>

Secrets == [user : Clients, server : Registries]
Used == {slot[c] : c \in Clients} \ {Nil}
Empty ==
    /\ phase = [c \in Clients |-> "idle"]
    /\ slot = [c \in Clients |-> Nil]
    /\ destination = [c \in Clients |-> Nil]
    /\ credentials = [c \in Clients |-> Nil]
    /\ configs = [s \in Slots |-> Nil]
Start(c, s, r, key) ==
    /\ phase[c] = "idle" /\ s \notin Used
    /\ key = Nil \/ key = [user |-> c, server |-> r]
    /\ phase' = [phase EXCEPT ![c] = "ready"]
    /\ slot' = [slot EXCEPT ![c] = s]
    /\ destination' = [destination EXCEPT ![c] = r]
    /\ credentials' = [credentials EXCEPT ![c] = key]
    /\ configs' = [configs EXCEPT ![s] = key]
Send(c) ==
    /\ phase[c] = "ready"
    /\ phase' = [phase EXCEPT ![c] = "running"]
    /\ UNCHANGED <<slot, destination, credentials, configs>>
Release(c) ==
    /\ phase[c] # "idle"
    /\ phase' = [phase EXCEPT ![c] = "idle"]
    /\ configs' = [configs EXCEPT ![slot[c]] = Nil]
    /\ slot' = [slot EXCEPT ![c] = Nil]
    /\ destination' = [destination EXCEPT ![c] = Nil]
    /\ credentials' = [credentials EXCEPT ![c] = Nil]
Reset ==
    /\ phase' = [c \in Clients |-> "idle"]
    /\ slot' = [c \in Clients |-> Nil]
    /\ destination' = [c \in Clients |-> Nil]
    /\ credentials' = [c \in Clients |-> Nil]
    /\ configs' = [s \in Slots |-> Nil]
Next ==
    \/ \E c \in Clients, s \in Slots, r \in Registries, k \in Secrets \cup {Nil} :
           Start(c, s, r, k)
    \/ \E c \in Clients : Send(c) \/ Release(c)
    \/ Reset
Spec == Empty /\ [][Next]_vars
Exclusive == \A a,b \in Clients :
    (slot[a] # Nil /\ slot[a] = slot[b]) => a = b
Bound == \A c \in Clients :
    phase[c] # "idle" =>
        /\ slot[c] \in Slots
        /\ configs[slot[c]] = credentials[c]
        /\ configs[slot[c]] \in {Nil, [user |-> c, server |-> destination[c]]}
Clean == \A s \in Slots \ Used : configs[s] = Nil
=============================================================================
