"""Exercise the packaged daemon's Unix listener without a privileged backend."""

from contextlib import contextmanager
from datetime import datetime
from base64 import urlsafe_b64encode
from http.client import HTTPConnection
from pathlib import Path
from shutil import which
from socket import AF_UNIX, socket
from subprocess import DEVNULL, PIPE, Popen, run
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.parse import quote
import json
import sys


class Local(HTTPConnection):
    def connect(self):
        self.sock = socket(AF_UNIX)
        self.sock.settimeout(5)
        self.sock.connect(self.host)


def command(path, data, backend=None):
    # An empty ps response is sufficient for startup. None of these requests
    # need a real containerd or access to the host's container state.
    return [
        sys.argv[1], "--socket", str(path), "--data-root", str(data),
        "--nerdctl", backend or which("true"),
    ]


def refuse(path, data):
    result = run(command(path, data), stderr=PIPE, timeout=5)
    assert result.returncode == 1, result


def request(path, endpoint, status, method="GET", headers=None, body=None):
    conn = Local(str(path))
    try:
        conn.request(method, endpoint, body=body, headers=headers or {})
        res = conn.getresponse()
        assert res.status == status, res.status
        return res.read()
    finally:
        conn.close()


@contextmanager
def serve(path, data, backend=None, *flags):
    proc = Popen([*command(path, data, backend), *flags], stdout=DEVNULL)
    try:
        deadline = monotonic() + 30
        while True:
            try:
                assert request(path, "/_ping", 200) == b"OK"
                break
            except (FileNotFoundError, ConnectionRefusedError):
                assert proc.poll() is None and monotonic() < deadline
                sleep(0.02)
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=30)


# Keep SQLite journal flushes independent of other builds on the host disk.
with TemporaryDirectory(dir="/dev/shm" if Path("/dev/shm").is_dir() else None) as tmp:
    root = Path(tmp)
    path, data = root / "docker.sock", root / "state"
    path.write_text("preserve")
    refuse(path, data)
    assert path.read_text() == "preserve"
    path.unlink()
    path.symlink_to(root / "missing")
    refuse(path, data)
    assert path.is_symlink()
    path.unlink()
    with socket(AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen()
        inode = path.stat().st_ino
        refuse(path, data)
        assert path.stat().st_ino == inode

    # The closed listener leaves a stale socket. Reclaim it, then exercise
    # both locks independently and verify that the winner keeps serving.
    with serve(path, data):
        assert path.stat().st_mode & 0o777 == 0o600
        refuse(path, root / "other-state")
        refuse(root / "other.sock", data)
        assert not (root / "other.sock").exists()
        assert json.loads(request(path, "/v1.53/info", 400))["message"]
        assert json.loads(request(path, "/unsupported", 501))["message"]
        version = json.loads(request(path, "/version", 200))
        assert version["ApiVersion"] == "1.52"
        for doc in [version, json.loads(request(path, "/info", 200))]:
            assert datetime.fromisoformat(doc["SystemTime"]).tzinfo is not None
        for query in ["since=invalid", "until=1.9999999999", "since=1e10"]:
            request(path, "/events?" + query, 400)
        assert request(path, "/events?since=0&until=1", 200) == b""
        # The empty backend always succeeds. A rejection therefore must
        # occur in the API adapter before launching a registry transfer.
        credentials = json.dumps({
            "username": "alice", "password": "fixture-password",
            "serveraddress": "private.example:5000",
        }).encode()
        encoded = urlsafe_b64encode(credentials)
        for value in [encoded, b"invalid!"]:
            headers = {"X-Registry-Auth": value}
            for endpoint in ["/images/create?fromImage=other.example/app",
                             "/images/other.example/app/push?tag=v1"]:
                error = request(path, endpoint, 400, "POST", headers)
                assert json.loads(error)["message"]
                assert b"fixture-password" not in error and value not in error
        request(path, "/containers/missing/update", 501, "POST",
                body=b'{"MemorySwap":-1}')
        request(path, "/containers/missing/update", 400, "POST",
                body=b'{"Memory":-2}')
        request(path, "/containers/missing/stats?stream=true&one-shot=true", 400)
        for host_config, code in [
            ({"Privileged": "true"}, 400),
            ({"DeviceCgroupRules": "c 1:3 r"}, 400),
            ({"Devices": {}}, 400),
            ({"DeviceRequests": "all"}, 400),
            ({"Runtime": "nucleus-hardened", "Privileged": True}, 501),
            ({"Runtime": "nucleus-hardened", "DeviceRequests": [
                {"Count": -1, "Capabilities": [["gpu"]]},
            ]}, 501),
            ({"SecurityOpt": ["seccomp=unconfined"]}, 501),
        ]:
            payload = json.dumps({"Image": "test", "HostConfig": host_config})
            error = request(path, "/v1.52/containers/create", code, "POST", body=payload)
            assert json.loads(error)["message"]
        # A source path or URL must never become a backend import argument.
        for endpoint, code in [
            ("/commit?repo=example", 400),
            ("/commit?container=node&repo=example&pause=maybe", 400),
            ("/commit?container=node", 501),
            ("/images/create?fromSrc=/tmp/anything&repo=example", 501),
            ("/images/create?fromSrc=https://example.invalid/fs&repo=example", 501),
            ("/images/create?fromSrc=-&repo=example&changes=RUN%20false", 501),
            ("/images/create?fromSrc=-&repo=example&changes=CMD%20%5B0%5D", 400),
        ]:
            assert json.loads(request(path, endpoint, code, "POST"))["message"]
        # Reject malformed or unsupported endpoint options before looking
        # up either resource. The empty backend cannot return inspect JSON.
        for action, payload, code in [
            ("connect", {}, 400),
            ("connect", {"Container": "node", "EndpointConfig": []}, 400),
            ("connect", {"Container": "node", "EndpointConfig": {"Aliases": "db"}}, 400),
            ("connect", {"Container": "node", "EndpointConfig": {"Aliases": ["bad name"]}}, 400),
            ("connect", {"Container": "node", "EndpointConfig": {"IPAMConfig": []}}, 400),
            ("connect", {"Container": "node", "EndpointConfig": {
                "IPAMConfig": {"IPv4Address": "192.0.2.3/24"}}}, 400),
            ("connect", {"Container": "node", "EndpointConfig": {
                "IPAMConfig": {"IPv6Address": "2001:db8::4"}}}, 501),
            ("connect", {"Container": "node", "EndpointConfig": {"GwPriority": 1}}, 501),
            ("disconnect", {"Container": "node", "Force": "false"}, 400),
        ]:
            endpoint = f"/v1.52/networks/lan/{action}"
            error = request(path, endpoint, code, "POST", body=json.dumps(payload))
            assert json.loads(error)["message"]
        for args in ["type=typo", "verbose=invalid", "type=image&type=unknown"]:
            error = request(path, "/v1.52/system/df?" + args, 400)
            assert json.loads(error)["message"]
        # No real containerd is available. Invalid prune restrictions must
        # be rejected before even attempting to enumerate resources.
        for group, filters in [
            ("containers", '{"label":["a"],"label":["b"]}'),
            ("containers", '{"until":["-12h"]}'),
            ("networks", '{"typo":["project"]}'),
            ("images", '{"dangling":["true","false"]}'),
            ("volumes", '{"all":{"true":false}}'),
            ("build", '{"label":["keep"]}'),
        ]:
            endpoint = f"/{group}/prune?filters={quote(filters)}"
            assert json.loads(request(path, endpoint, 400, "POST"))["message"]
        request(path, "/volumes/prune?filters=%7B%7D&filters=%7B%7D", 400, "POST")
    with serve(path, data):
        assert request(path, "/_ping", 200) == b"OK"

    # Restart with a relaxed default. The runtime recorded at creation
    # still decides whether this task can receive a privileged exec.
    with TemporaryDirectory() as tmp_backend:
        backend = Path(tmp_backend) / "fixture"
        backend.write_text(f"#!{sys.executable}\n" + """
import json, sys
args = sys.argv[1:]
if "create" in args:
    assert ("--annotation=dev.nucleus.hardened=true" in args) == ("ordinary" not in args)
    print("a" * 64)
elif "inspect" in args:
    print(json.dumps([{"Id": "a" * 64, "State": {"Running": True, "Status": "running"}}]))
else:
    assert "ps" in args
""")
        backend.chmod(0o700)
        with serve(path, data, backend, "--hardened"):
            result = request(path, "/containers/create", 201, "POST", body=b'{"Image":"test"}')
            ident = json.loads(result)["Id"]
        with serve(path, data, backend):
            endpoint = f"/containers/{ident}"
            info = json.loads(request(path, endpoint + "/json", 200))
            assert info["HostConfig"]["Runtime"] == "nucleus-hardened"
            request(path, endpoint + "/exec", 501, "POST", body=b'{"Cmd":["id"],"Privileged":true}')
            request(path, endpoint + "/exec", 201, "POST", body=b'{"Cmd":["id"]}')
        with serve(path, root / "ordinary", backend):
            # The fixture reports a live task even before create. Without
            # metadata its runtime is unknown, so elevation must fail.
            request(path, endpoint + "/exec", 501, "POST", body=b'{"Cmd":["id"],"Privileged":true}')
            request(path, "/containers/create", 201, "POST", body=b'{"Image":"ordinary"}')
            request(path, endpoint + "/exec", 400, "POST", body=b'{"Cmd":["id"],"Privileged":"true"}')
            for privileged in [True, False]:
                body = json.dumps({"Cmd": ["id"], "Privileged": privileged})
                handle = json.loads(request(path, endpoint + "/exec", 201, "POST", body=body))["Id"]
                info = json.loads(request(path, f"/exec/{handle}/json", 200))
                assert info["ProcessConfig"]["privileged"] is privileged
