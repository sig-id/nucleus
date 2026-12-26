"""Check the boundary between replayed records and a live subscription."""

import json
import socket
import subprocess
import time
from http.client import HTTPConnection
from urllib.parse import urlencode


class Engine(HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(15)
        self.sock.connect("/run/nucleus/docker.sock")


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=20).strip()


def events(**query):
    client = Engine("localhost")
    client.request("GET", "/v1.52/events?" + urlencode(query))
    response = client.getresponse()
    assert response.status == 200, response.status
    return client, response


since = docker("info", "--format", "{{.SystemTime}}")
ident = docker("create", "--network", "none", "--name", "timeline", "test", "sh", "-c", "exit 13")
filters = json.dumps({"type": ["container"], "container": [ident]})
client, response = events(since=since, filters=filters)
try:
    timestamp = 0
    for action in ("create", "start", "die", "destroy"):
        event = json.loads(response.readline())
        assert event["Action"] == action and event["Actor"]["ID"] == ident, event
        assert event["timeNano"] >= timestamp
        timestamp = event["timeNano"]
        if action == "create":
            docker("start", ident)
        if action == "die":
            assert event["Actor"]["Attributes"]["exitCode"] == "13"
            docker("rm", ident)
finally:
    response.close()
    client.close()

# A boundary record is inclusive, even with a fractional Unix timestamp.
seconds, nanos = divmod(timestamp, 10**9)
at = f"{seconds}.{nanos:09}"
client, response = events(since=at, until=at, filters=filters)
with response:
    assert [json.loads(line)["Action"] for line in response] == ["destroy"]
client.close()

# A live-only subscription must terminate without another publication.
end = time.time_ns() + 300_000_000
seconds, nanos = divmod(end, 10**9)
client, response = events(until=f"{seconds}.{nanos:09}", filters=filters)
with response:
    assert response.read() == b""
    assert time.time_ns() >= end
client.close()
