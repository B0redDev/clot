#!/usr/bin/env python3
"""Impolite clients of every kind, next to polite ones whose every byte is checked.

python3 tests/soak.py [SECONDS] [WORKERS]
"""

import random
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

import e2e
from e2e import FRESH, H2, Client, Clot, admin, cpu_seconds, eq, make_certificate, noise, request, url
from origin import Origin

SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 30
WORKERS = sys.argv[2] if len(sys.argv) > 2 else "4"
PRIVATE = "Cache-Control: private"
HELD = 25

done, slowest, wrong = Counter(), Counter(), Counter()


def over():
    return time.monotonic() > end


def descriptors():
    return len(list(Path(f"/proc/{clot.proc.pid}/fd").iterdir()))


def memory_mb():
    status = Path(f"/proc/{clot.proc.pid}/status").read_text()
    return int(status.split("VmRSS:")[1].split()[0]) // 1024


def polite(seed):
    rng = random.Random(seed)
    protocol = ("HTTP", "HTTPS", "HTTP/2")[seed % 3]
    client = None
    while not over():
        size = rng.choice((200, 20_000, 60_000))
        target = url(f"/p{rng.randrange(300)}-{size}", size=size, noise=1, h=FRESH if rng.random() < 0.8 else PRIVATE)
        begin = time.monotonic()
        try:
            if protocol == "HTTP/2":
                with H2() as h2:
                    h2.get(1, target)
                    body = h2.data(1, size)
            else:
                client = client or (Client() if protocol == "HTTPS" else Client(clot.port))
                client.send(request(target))
                status, _, body = client.response()
                eq(status, 200, "status")
            assert body == noise(0, size), "wrong bytes"
            done[protocol] += 1
            slowest[protocol] = max(slowest[protocol], time.monotonic() - begin)
        except Exception as e:
            wrong[f"{protocol}: {type(e).__name__} {e}"[:150]] += 1
            client = None


def impolite(seed):
    rng = random.Random(seed)
    held = []

    def big():
        return url(f"/big{rng.randrange(4)}", size=5_000_000, noise=1, h=FRESH)

    def garbage(c):
        c.send(rng.randbytes(rng.randrange(1, 300)))
        c.reset()

    def silent(c):
        held.append(c)

    def half_a_request(c):
        c.send(request("/half")[: rng.randrange(1, 30)])
        held.append(c)

    def half_an_upload(c):
        c.send(request("/echo", "POST", ["Content-Length: 500000"]) + bytes(rng.randrange(400_000)))
        held.append(c)

    def stalled_reader(c):
        c.send(request(big()))
        c.fill()
        held.append(c)

    def gone_from_a_range(c):
        c.send(request(big(), headers=["Range: bytes=1000-4000000"]))
        c.fill()
        c.sock.close()

    def gone_from_a_private_page(c):
        c.send(request(url(f"/drop{rng.randrange(10**9)}", size=3_000_000, h=PRIVATE)))
        c.fill()
        c.sock.close()

    def gone_after_a_pipeline(c):
        c.send(request(url("/pipe", h=FRESH)) * 50)
        c.sock.close()

    kinds = [garbage, silent, half_a_request, half_an_upload, stalled_reader, gone_from_a_range,
             gone_from_a_private_page, gone_after_a_pipeline, None]
    while not over():
        try:
            if kind := rng.choice(kinds):
                kind(Client() if rng.random() < 0.5 else Client(clot.port))
            else:
                h2 = H2()
                held.append(h2.client)
                for stream in range(1, 60, 2):
                    h2.get(stream, big())
                for stream in range(1, 60, 2):
                    if rng.random() < 0.8:
                        h2.reset(stream)
        except (OSError, EOFError):
            pass
        while len(held) > HELD:
            held.pop(rng.randrange(len(held))).sock.close()
    for client in held:
        client.sock.close()


with tempfile.TemporaryDirectory() as folder:
    e2e.cert, e2e.key = make_certificate(folder)
    origin = Origin()
    origin.start()
    e2e.clot = clot = Clot(origin.port, "--workers", WORKERS, "--memory-mb", "256", "--origin-timeout", "5", tls=True)
    try:
        clot.start()
        before, peak = descriptors(), 0
        end = time.monotonic() + SECONDS
        threads = [threading.Thread(target=polite, args=(i,), daemon=True) for i in range(6)]
        threads += [threading.Thread(target=impolite, args=(i,), daemon=True) for i in range(12)]
        for t in threads:
            t.start()
        while not over():
            assert clot.proc.poll() is None, f"clot stopped: {clot.tail()}"
            peak = max(peak, memory_mb())
            time.sleep(0.2)
        for t in threads:
            t.join(20)
        time.sleep(8)
        spent = cpu_seconds(clot.proc.pid)
        time.sleep(3)
        idle = (cpu_seconds(clot.proc.pid) - spent) / 3
        after = descriptors()
        print("replies checked:", dict(done))
        print("slowest, in seconds:", {name: round(s, 2) for name, s in slowest.items()})
        print(f"peak memory {peak} MB; descriptors {before} before, {after} after; CPU at rest {idle:.1%}")
        print(admin("/stats", "GET").body.decode().strip())
        assert not wrong, dict(wrong)
        assert len(done) == 3, "a protocol got no reply"
        assert idle < 0.05, "busy at rest"
        # up to 32 kept origin connections for each worker
        assert after <= before + 32 * int(WORKERS), "descriptors were not given back"
    finally:
        clot.stop()
print("ok")
