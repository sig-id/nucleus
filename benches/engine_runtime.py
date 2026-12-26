"""Timed inside the running container, excluding exec and Python startup."""

import hashlib
import json
import os
import time

block = bytes(1024 * 1024)
digest = hashlib.sha256()
start = time.perf_counter_ns()
for _ in range(512):
    digest.update(block)
hash_ns = time.perf_counter_ns() - start

source = os.open("/dev/zero", os.O_RDONLY)
sink = os.open("/dev/null", os.O_WRONLY)
total = 0
start = time.perf_counter_ns()
for _ in range(250_000):
    total += os.write(sink, os.read(source, 1))
io_ns = time.perf_counter_ns() - start
assert total == 250_000
print(json.dumps({"sha256_ms": hash_ns / 1e6, "syscalls_ms": io_ns / 1e6,
                  "digest": digest.hexdigest()}))
