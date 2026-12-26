# Shared by the Nucleus and stock Docker guests. The disk exists only in the VM.
with subtest("E60 - privileged container and exec capability sets"):
    machine.succeed("modprobe brd", "test -b /dev/ram0")
    machine.succeed("docker run -d --name ordinary --network none test sleep 600",
                    "docker run -d --name full --network none --privileged test sleep 600")
    def caps(command: str) -> int:
        return int(machine.succeed(command + " awk '/CapEff:/ {print $2}' /proc/self/status").strip(), 16)
    admin = 1 << 21
    assert not (caps("docker exec ordinary") & admin)
    assert caps("docker exec --privileged ordinary") & admin
    assert not (caps("docker exec ordinary") & admin)
    assert caps("docker exec full") & admin
    machine.succeed("docker exec full test -b /dev/ram0", "docker inspect -f '{{.HostConfig.Privileged}}' full | grep -x true",
                    "docker restart -t 1 full", "docker exec full test -b /dev/ram0")
    machine.fail("docker exec ordinary test -e /dev/ram0")
    machine.succeed("docker rm -f ordinary full")
with subtest("E61 - mapped devices and independent cgroup grants"):
    machine.succeed("docker run --rm --network none --device /dev/ram0:/dev/disk-test:r test sh -c 'test -b /dev/disk-test && head -c 16 /dev/disk-test >/dev/null && ! ( : >/dev/disk-test )'",
                    "docker run --rm --network none --device /dev/zero:/dev/source:r test sh -c 'test -c /dev/source && head -c 64 /dev/source | wc -c' | grep -x 64")
    machine.fail("docker run --rm --network none -v /dev/ram0:/disk test head -c 1 /disk >/dev/null")
    machine.succeed("docker run --rm --network none -v /dev/ram0:/disk --device-cgroup-rule 'b 1:0 r' test head -c 1 /disk >/dev/null")
    machine.fail("docker run --rm --network none --device /dev/missing test true",
                 "docker run --rm --network none --device /etc/passwd test true")
