#!/usr/bin/env python3
"""Impolite clients of every kind, next to polite ones whose every byte is checked.

python3 tests/soak.py [SECONDS] [WORKERS]
"""

import json
import random
import signal
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

import e2e
from e2e import FRESH, H2, Client, Clot, admin, cpu_seconds, eq, has, make_certificate, noise, request, undiff, url
from origin import Origin

SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 30
WORKERS = sys.argv[2] if len(sys.argv) > 2 else "4"
PRIVATE = "Cache-Control: private"
HELD = 25
RULES = """
refresh-ahead 1s
advisor on
early-hints on
if cookie member* then set X-Member yes
if path /echo then pass
unset Cookie
drop-query utm_*
if status 404 then ttl 1
"""

FRAME = "".join(f"<li>{n * 104_729 % 1_299_709:x}" for n in range(9_000))
BROWSED = {f"/browse/{n}": f"{FRAME}<p>{str(n) * 100}</p>".encode() for n in range(40)}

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


def reader(seed):
    """Pages that differ for members, while the rules change."""
    rng = random.Random(seed)
    while not over():
        member = rng.random() < 0.5
        headers = [rng.choice(("Cookie: a=1; member=1", "Cookie: member_id=2"))] if member else \
            [rng.choice(("Cookie: a=1", "X-Member: yes", "X_Member: yes", "Connection: X-Member"))]
        target = url(f"/who{rng.randrange(20)}", echo=1, h="Cache-Control: max-age=1")
        try:
            with Client(clot.port) as client:
                client.send(request(target + rng.choice(("", "&utm_a=1")), headers=headers))
                status, _, body = client.response()
            eq(status, 200, "status")
            eq(b'"x-member": "yes"' in body.lower(), member, "a member's page")
            done["rules"] += 1
        except Exception as e:
            wrong[f"rules: {type(e).__name__} {e}"[:150]] += 1


def browser(seed):
    """Goes from page to page with the last one as a dictionary, while pages change, are purged and forgotten."""
    rng = random.Random(seed)
    old = b"none"
    while not over():
        path = f"/browse/{rng.randrange(40)}"
        try:
            with Client(clot.port) as client:
                client.send(request(path, headers=has(old)))
                status, headers, body = client.response()
            eq(status, 200, "status")
            if headers.get("content-encoding") == "dcz":
                body = undiff(body, old)
                done["dictionaries"] += 1
            start, _, turn = body.partition(b"<b>")
            assert start == BROWSED[path] and turn.strip(b"0123456789") == b"</b>", "wrong bytes"
            done["browser"] += 1
            old = body
            if rng.random() < 0.02:
                e2e.purge_method(path)
        except Exception as e:
            wrong[f"browser: {type(e).__name__} {e}"[:150]] += 1


def rereader(path):
    turn = 0
    while not over():
        turn += 1
        # every other time a header more or less is set, which empties the cache
        path.write_text(RULES + f"set X-Turn{turn // 2 % 2} on\ngrace {turn % 3}\n")
        clot.proc.send_signal(signal.SIGHUP)
        time.sleep(0.3)


def impolite(seed):
    rng = random.Random(seed)
    held = []

    def big():
        return url(f"/big{rng.randrange(4)}", size=5_000_000, noise=1, h=FRESH)

    def garbage(c):
        c.send(rng.randbytes(rng.randrange(1, 300)))
        c.reset()

    def odd_head(c):
        words = ["Cookie", "Connection", "X-Member", "x_member", "Host", "member", ":", ": ", ";", "=", ",", " ", "\t", "\r\n", "\n", "\r",
                 "?utm_a", "&", "?", "\xff", "a" * 3000, "Content-Length: 3", "HTTP/1.1"]
        head = "".join(rng.choices(words, k=rng.randrange(1, 30)))
        c.send(f"GET /odd?utm_{head[:rng.randrange(20)].split()[0:1]} HTTP/1.1\r\nHost: a\r\n{head}\r\n\r\n".encode("latin-1"))
        c.sock.settimeout(0.05)
        c.fill()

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

    kinds = [garbage, odd_head, odd_head, silent, half_a_request, half_an_upload, stalled_reader, gone_from_a_range,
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
    for path, page in BROWSED.items():
        origin.overrides[path] = {"page": [page.decode() + "<b>{n}</b>"], "h": ["Content-Type: text/html", "Cache-Control: max-age=2"]}
    rules = Path(folder, "rules")
    rules.write_text(RULES)
    e2e.clot = clot = Clot(origin.port, "--workers", WORKERS, "--memory-mb", "256", "--origin-timeout", "5", "--config", str(rules),
                          "--access-log", f"{folder}/access.log", "--cache-dir", folder, "--self-check", "1", "--dictionary-mb", "4", tls=True)
    try:
        clot.start()
        before, peak = descriptors(), 0
        end = time.monotonic() + SECONDS
        threads = [threading.Thread(target=polite, args=(i,), daemon=True) for i in range(6)]
        threads += [threading.Thread(target=impolite, args=(i,), daemon=True) for i in range(12)]
        threads += [threading.Thread(target=reader, args=(i,), daemon=True) for i in range(4)]
        threads += [threading.Thread(target=browser, args=(i,), daemon=True) for i in range(3)]
        threads += [threading.Thread(target=rereader, args=(rules,), daemon=True)]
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
        lines = [json.loads(line) for line in Path(folder, "access.log").read_text().splitlines()]
        print(f"access log: {len(lines)} lines, {sum('cut' in line for line in lines)} of them cut")
        assert len(lines) >= sum(done.values()) - done["dictionaries"], "answers are missing from the access log"
        assert not wrong, dict(wrong)
        assert len(done) == 6, "a protocol, the rules or the dictionaries got no reply"
        assert idle < 0.05, "busy at rest"
        # up to 32 kept origin connections for each worker
        assert after <= before + 32 * int(WORKERS), "descriptors were not given back"
    finally:
        clot.stop()
print("ok")
