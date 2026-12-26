"""Exercise stream masks directly since the stock exec client requests both."""

import http.client
import json
import socket


def request(method, path, body=None, expected=200):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(25)
        client.connect("/run/nucleus/docker.sock")
        payload = b"" if body is None else json.dumps(body).encode()
        headers = (
            f"{method} /v1.52/{path} HTTP/1.1\r\nHost: localhost\r\n"
            "Connection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        )
        client.sendall(headers.encode() + payload)
        with http.client.HTTPResponse(client) as response:
            response.begin()
            assert response.status == expected, (path, response.status, response.read())
            if expected == 101:
                # Read through the same buffer that parsed the HTTP headers.
                return response.fp.read()
            return response.read()


def payload(kind, data):
    result = bytearray()
    while data:
        assert len(data) >= 8 and data[:4] == bytes([kind, 0, 0, 0]), data[:16]
        length = int.from_bytes(data[4:8], "big")
        assert 0 < length <= len(data) - 8
        result.extend(data[8 : 8 + length])
        data = data[8 + length :]
    return result


for kind in (1, 2):
    selected = "stdout" if kind == 1 else "stderr"
    other = 3 - kind
    result = request("GET", f"containers/stream/logs?{selected}=1")
    assert payload(kind, result) == selected.encode() + b"\n", result
    # The discarded output must still be drained, even with a full pipe.
    script = f"head -c 1048576 /dev/zero >&{other}; echo $VALUE >&{kind}; exit 37"
    spec = {
        "Cmd": ["sh", "-c", script],
        "Env": ["VALUE=first", "VALUE=second", "VALUE=first"],
        "AttachStdout": kind == 1,
        "AttachStderr": kind == 2,
    }
    ident = json.loads(request("POST", "containers/stream/exec", spec, 201))["Id"]
    run = f"exec/{ident}/start"
    output = request("POST", run, {}, 101)
    assert payload(kind, output) == b"first\n", output[:100]
    info = json.loads(request("GET", f"exec/{ident}/json"))
    assert info["ExitCode"] == 37 and not info["Running"], info
    assert info["OpenStdout"] == (kind == 1) and info["OpenStderr"] == (kind == 2)
    assert info["ProcessConfig"]["arguments"] == ["-c", script]
    request("POST", run, {}, 409)

request("GET", "containers/stream/logs?stdout=0&stderr=0", expected=400)
for invalid in ({"Env": ["=empty"]}, {"WorkingDir": "relative"}, {"Cmd": []}):
    request("POST", "containers/stream/exec", {"Cmd": ["true"], **invalid}, 400)
