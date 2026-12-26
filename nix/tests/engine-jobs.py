with subtest("E57 - Compose profiles, file inputs and one-off jobs"):
    project = "docker compose -p jobs -f /tmp/jobs/compose.json"
    fixture = {
        "services": {
            "api": {
                "image": "test", "command": ["sh", "-c", "echo ready; exec sleep 600"],
                "configs": [{"source": "settings", "target": "/etc/job.conf"}],
                "secrets": ["token"],
                "healthcheck": {"test": ["CMD", "test", "-f", "/etc/job.conf"], "interval": "1s", "retries": 10},
            },
            "job": {
                "profiles": ["maintenance"], "image": "test",
                "depends_on": {"api": {"condition": "service_healthy"}},
                "command": ["sh", "-c", "cat; echo $$MODE; exit 18"],
            },
        },
        "configs": {"settings": {"file": "./settings"}},
        "secrets": {"token": {"file": "./token"}},
    }
    machine.succeed("mkdir /tmp/jobs", "echo config >/tmp/jobs/settings", "echo fixture >/tmp/jobs/token",
                    f"echo '{json.dumps(fixture)}' >/tmp/jobs/compose.json",
                    project + " up --wait --wait-timeout 30", timeout=50)
    identity = machine.succeed(project + " ps -q").strip()
    assert len(identity) == 64, identity
    assert machine.succeed(project + " exec -T api cat /etc/job.conf /run/secrets/token </dev/null") == "config\nfixture\n"
    machine.fail(project + " exec -T api sh -c 'echo replaced >/run/secrets/token' </dev/null",
                 project + " exec -T api sh -c 'echo replaced >/etc/job.conf' </dev/null")
    status, out = machine.execute(f"echo data | {project} run -T --rm -e MODE=once job 2>/tmp/run-errors", timeout=40)
    assert (status, out) == (18, "data\nonce\n"), (status, out)
    machine.wait_until_succeeds("test -z \"$(docker ps -aq --filter label=com.docker.compose.service=job)\"", timeout=15)
    machine.succeed(project + " logs --no-log-prefix api | grep -x ready", project + " stop -t 1", project + " start")
    assert machine.succeed(project + " ps -q api").strip() == identity
    machine.succeed(project + " down -t 1")
with subtest("E58 - Compose foreground exit and Docker event replay"):
    foreground = {"services": {"check": {"image": "test", "command": ["sh", "-c", "echo foreground; exit 23"]}}}
    machine.succeed(f"echo '{json.dumps(foreground)}' >/tmp/jobs/check.json")
    check = "docker compose -p task -f /tmp/jobs/check.json"
    begin = machine.succeed("docker info --format '{{.SystemTime}}'").strip()
    status, out = machine.execute(check + " up --exit-code-from check --abort-on-container-exit 2>/tmp/compose-foreground", timeout=45)
    assert status == 23 and "foreground" in out, (status, out)
    machine.succeed(check + " down -t 1")
    end = machine.succeed("docker info --format '{{.SystemTime}}'").strip()
    sample = f"docker events --since '{begin}' --until '{end}' --filter type=container --filter label=com.docker.compose.project=task --format '{{{{.Action}}}}'"
    actions = machine.succeed(sample, timeout=15).splitlines()
    assert [a for a in actions if a in {"create", "start", "die", "destroy"}] == ["create", "start", "die", "destroy"], actions
    assert machine.succeed(sample + " --filter event=die --filter container=task-check-1", timeout=15) == "die\n"
    assert machine.succeed(sample + " --filter label=nonexistent", timeout=15) == ""
