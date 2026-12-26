-------------------------- MODULE EngineAuthority --------------------------
\* A fixed daemon owner and one container. Grant means a privileged
\* capability set in the owning user namespace, not the caller's UID.
EXTENDS Naturals
VARIABLES owner, policy, runtime, phase, elevated, devices, scope, grant, frozen
vars == <<owner,policy,runtime,phase,elevated,devices,scope,grant,frozen>>
Owners == {"host","user"}
Init ==
    /\ owner \in Owners /\ policy \in BOOLEAN /\ runtime \in BOOLEAN
    /\ phase = "new" /\ elevated = FALSE /\ devices = FALSE
    /\ scope = "normal" /\ grant = "normal" /\ frozen = FALSE
Create(p,d) ==
    /\ phase = "new"
    /\ (policy \/ runtime) => ~(p \/ d)
    /\ d => owner = "host"
    /\ phase' = "running" /\ elevated' = p /\ devices' = d
    /\ scope' = IF p THEN owner ELSE "normal"
    /\ frozen' = (policy \/ runtime)
    /\ UNCHANGED <<owner,policy,runtime,grant>>
\* A changed default cannot revoke a live task's existing privileges
\* or permit privileged exec on a task created with the hardened profile.
Restart ==
    /\ phase = "running"
    /\ policy' = ~policy
    /\ UNCHANGED <<owner,runtime,phase,elevated,devices,scope,grant,frozen>>
Exec(p) ==
    /\ phase = "running"
    /\ p => ~(policy \/ frozen)
    /\ grant' = IF p THEN owner ELSE scope
    /\ phase' = "exec"
    /\ UNCHANGED <<owner,policy,runtime,elevated,devices,scope,frozen>>
Return ==
    /\ phase = "exec"
    /\ grant' = "normal" /\ phase' = "running"
    /\ UNCHANGED <<owner,policy,runtime,elevated,devices,scope,frozen>>
Next ==
    \/ \E p,d \in BOOLEAN: Create(p,d)
    \/ Restart \/ Return
    \/ \E p \in BOOLEAN: Exec(p)
Spec == Init /\ [][Next]_vars
LocalOnly == owner = "user" => (~devices /\ scope # "host" /\ grant # "host")
Hardened == frozen => (~elevated /\ ~devices /\ scope = "normal" /\ grant = "normal")
NoLeak == /\ (~elevated => scope = "normal")
          /\ (phase # "exec" => grant = "normal")
          /\ (policy /\ ~elevated => grant = "normal")
=============================================================================
