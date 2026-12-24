#!/usr/bin/env python3
"""End-to-end checks of the built binary (CLOT_BIN, default ./clot) against tests/origin.py."""

import json
import os
import resource
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import namedtuple
from pathlib import Path
from urllib.parse import quote, urlencode

from origin import Origin

BIN = os.environ.get("CLOT_BIN") or str(Path(__file__).resolve().parent.parent / "clot")
HOST = "clot.test"
FRESH = "Cache-Control: max-age=60"

Response = namedtuple("Response", "status headers body")


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def url(path, **params):
    return f"{path}?{urlencode(params, doseq=True)}" if params else path


def request(target, method="GET", headers=(), body=None, host=HOST):
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}", *headers]
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b"")


class Client:
    def __init__(self, port, rcvbuf=None):
        self.sock = socket.socket()
        if rcvbuf:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(5)
        self.sock.connect(("127.0.0.1", port))
        self.buf = bytearray()
        self.pause = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, data):
        self.sock.sendall(data)

    def fill(self):
        time.sleep(self.pause)
        data = self.sock.recv(65536)
        if not data:
            raise EOFError(f"connection closed after {len(self.buf)} bytes")
        self.buf += data

    def take(self, n):
        while len(self.buf) < n:
            self.fill()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def response(self, method="GET"):
        while (end := self.buf.find(b"\r\n\r\n")) < 0:
            self.fill()
        status_line, *lines = self.take(end + 4)[:-4].decode("latin-1").split("\r\n")
        status = int(status_line.split()[1])
        headers = {}
        for line in lines:
            name, _, value = line.partition(":")
            name, value = name.lower(), value.strip()
            headers[name] = f"{headers[name]}, {value}" if name in headers else value
        assert "transfer-encoding" not in headers, "Clot sent a Transfer-Encoding"
        if method == "HEAD" or status in (204, 304):
            body = b""
        elif "content-length" in headers:
            body = self.take(int(headers["content-length"]))
        else:
            assert headers.get("connection") == "close", "response with no framing"
            try:
                while True:
                    self.fill()
            except EOFError:
                body = self.take(len(self.buf))
        return Response(status, headers, body)


class Clot:
    def __init__(self, origin_port, *extra, **popen):
        self.popen = popen
        self.port, self.admin = free_port(), free_port()
        self.args = [BIN, "--origin", f"127.0.0.1:{origin_port}", "--listen", f"127.0.0.1:{self.port}",
                     "--admin", f"127.0.0.1:{self.admin}", *extra]
        self.log = tempfile.TemporaryFile()
        self.proc = None

    def start(self):
        self.proc = subprocess.Popen(self.args, stdout=self.log, stderr=subprocess.STDOUT, **self.popen)
        deadline = time.monotonic() + 3
        for port in (self.port, self.admin):
            while True:
                assert self.proc.poll() is None, f"clot exited with {self.proc.returncode}: {self.tail()}"
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except ConnectionRefusedError:
                    assert time.monotonic() < deadline, f"clot does not listen on {port}: {self.tail()}"
                    time.sleep(0.02)

    def tail(self):
        self.log.seek(0)
        return self.log.read()[-500:].decode(errors="replace").strip()

    def stop(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()


def eq(got, want, what):
    assert got == want, f"{what}: got {got!r}, want {want!r}"


def get(target, headers=(), method="GET", body=None, port=None):
    with Client(port or clot.port) as c:
        c.send(request(target, method, headers, body))
        return c.response(method)


def cached(response, state, what):
    eq((response.status, response.headers.get("x-cache")), (200, state), what)


def burst(target, n, port=None):
    """n requests in flight at the same time, each on its own connection."""
    clients = [Client(port or clot.port) for _ in range(n)]
    try:
        for c in clients:
            c.send(request(target))
        return [c.response() for c in clients]
    finally:
        for c in clients:
            c.sock.close()


def count(path):
    with Client(origin.port) as c:
        c.send(request("/_count?path=" + quote(path)))
        return int(c.response().body)


def admin(target, method="POST", headers=()):
    return get(target, headers, method, b"" if method == "POST" else None, port=clot.admin)


def miss_then_hit():
    t = url("/hit", size=2000, h=FRESH)
    first, second = get(t), get(t)
    cached(first, "MISS", "first")
    cached(second, "HIT", "second")
    assert 0 <= int(second.headers["age"]) <= 2, second.headers["age"]
    eq(len(first.body), 2000, "body size")
    eq(second.body, first.body, "body")
    eq(count("/hit"), 1, "origin requests")


def origin_framings():
    for mode in ("chunked", "close"):
        t = url(f"/framing-{mode}", mode=mode, size=100_000, h=FRESH)
        first, second = get(t), get(t)
        cached(first, "MISS", mode)
        cached(second, "HIT", mode)
        eq((len(first.body), first.body == second.body), (100_000, True), f"{mode} body")


def cut_body():
    t = url("/cut", size=1000, cut=1, h=FRESH)
    eq(get(t).status, 502, "first")
    eq(get(t).status, 502, "second")
    eq(count("/cut"), 2, "origin requests")


def coalescing():
    replies = burst(url("/coalesce", delay=500, size=5000, h=FRESH), 200)
    eq({r.status for r in replies}, {200}, "statuses")
    eq(len({r.body for r in replies}), 1, "distinct bodies")
    eq(count("/coalesce"), 1, "origin requests")


def stale_while_refreshing():
    t = url("/stale", h="Cache-Control: max-age=1, stale-while-revalidate=30")
    first = get(t)
    origin.overrides["/stale"] = {"delay": ["1000"]}
    time.sleep(1.2)
    start = time.monotonic()
    replies = burst(t, 20)
    took = time.monotonic() - start
    assert took < 0.5, f"stale replies took {took:.2f}s"
    for r in replies:
        cached(r, "STALE", "during the refresh")
        eq(r.body, first.body, "stale body")
    time.sleep(1.3)
    eq(count("/stale"), 2, "origin requests")
    after = get(t)
    cached(after, "HIT", "after the refresh")
    assert after.body != first.body, "the refreshed body was not stored"


def failed_refresh_keeps_stale():
    failures = {"/refresh-500": {"status": ["500"]}, "/refresh-cut": {"cut": ["1"]}}
    targets = {p: url(p, size=100, h="Cache-Control: max-age=1, stale-while-revalidate=30") for p in failures}
    first = {p: get(t) for p, t in targets.items()}
    origin.overrides.update(failures)
    time.sleep(1.2)
    for attempt in (1, 2):
        for path, t in targets.items():
            r = get(t)
            cached(r, "STALE", f"{path} request {attempt}")
            eq(r.body, first[path].body, f"{path} body")
        time.sleep(0.3)
    for path in targets:
        assert count(path) >= 2, f"{path}: no refresh reached the origin"


def expiry_after_grace():
    t = url("/expire", h="Cache-Control: max-age=1, stale-while-revalidate=1")
    first = get(t)
    time.sleep(2.3)
    second = get(t)
    cached(second, "MISS", "after grace")
    assert second.body != first.body, "served the expired body"
    eq(count("/expire"), 2, "origin requests")


def credentials_bypass():
    t = url("/bypass", h=FRESH)
    public = get(t)
    for header in ("Cookie: session=1", "Authorization: Basic eDp5"):
        one, two = get(t, [header]), get(t, [header])
        cached(one, "PASS", header)
        cached(two, "PASS", header)
        eq(len({public.body, one.body, two.body}), 3, f"distinct bodies with {header}")
    again = get(t)
    cached(again, "HIT", "without credentials")
    eq(again.body, public.body, "cached body")
    private = url("/bypass-first", echo=1, h=FRESH)
    echoed = json.loads(get(private, ["Cookie: session=1"]).body)["headers"]
    eq(echoed.get("cookie"), "session=1", "Cookie forwarded to the origin")
    cached(get(private), "MISS", "after an authenticated request")


def unshareable_never_shared():
    cases = {
        "/set-cookie": [FRESH, "Set-Cookie: id={n}"],
        "/private": [FRESH, "Cache-Control: private"],
    }
    for path, fields in cases.items():
        t = url(path, delay=200, h=fields)
        replies = burst(t, 5) + [get(t), get(t)]
        eq({r.status for r in replies}, {200}, f"{path} statuses")
        eq(len({r.body for r in replies}), 7, f"{path} distinct bodies")
        eq(count(path), 7, f"{path} origin requests")
        if path == "/set-cookie":
            for r in replies:
                eq(r.headers.get("set-cookie"), "id=" + r.body.split()[1].decode(), "own cookie")


def ignored_cookie():
    t = url("/tracked", echo=1, h=FRESH)
    first = get(t, ["Cookie: _ga=1; _ga_X=2"])
    cached(first, "MISS", "first")
    assert "cookie" not in json.loads(first.body)["headers"], "cookie sent upstream on a cacheable fetch"
    cached(get(t, ["Cookie: _ga=3"]), "HIT", "other ignored cookie")
    cached(get(t), "HIT", "no cookie")
    eq(count("/tracked"), 1, "origin requests")
    cached(get(t, ["Cookie: _ga=1; session=2"]), "PASS", "ignored plus real cookie")


def vary_on_accept_encoding():
    t = url("/vary", echo=1, h=[FRESH, "Vary: Accept-Encoding"])
    gzip = get(t, ["Accept-Encoding: gzip"])
    cached(gzip, "MISS", "gzip")
    cached(get(t, ["Accept-Encoding: br, gzip"]), "HIT", "br, gzip")
    plain = get(t)
    cached(plain, "MISS", "no Accept-Encoding")
    for header in ("Accept-Encoding: identity", "Accept-Encoding: gzip;q=0"):
        r = get(t, [header])
        cached(r, "HIT", header)
        eq(r.body, plain.body, f"body for {header}")
    eq(json.loads(gzip.body)["headers"].get("accept-encoding"), "gzip", "upstream Accept-Encoding")
    assert "accept-encoding" not in json.loads(plain.body)["headers"], "Accept-Encoding sent upstream"
    eq(count("/vary"), 2, "origin requests")


def head_from_get_object():
    for path, warm in (("/head-warm", True), ("/head-cold", False)):
        t = url(path, size=3000, h=FRESH)
        if warm:
            get(t)
        with Client(clot.port) as c:
            c.send(request(t, "HEAD") + request(t))
            head, full = c.response("HEAD"), c.response()
        eq((head.status, head.headers.get("content-length")), (200, "3000"), f"{path} HEAD")
        eq(head.headers.get("x-cache"), "HIT" if warm else "MISS", f"{path} HEAD X-Cache")
        cached(full, "HIT", f"{path} GET after HEAD")
        eq(len(full.body), 3000, f"{path} body")
        eq(count(path), 1, f"{path} origin requests")


def conditional_requests():
    t = url("/etag", size=500, h=[FRESH, 'ETag: "v1"'])
    get(t)
    with Client(clot.port) as c:
        for match in ('"v1"', 'W/"v1"', '"x", "v1"'):
            c.send(request(t, headers=[f"If-None-Match: {match}"]))
            r = c.response()
            eq((r.status, r.headers.get("etag"), r.headers.get("x-cache")), (304, '"v1"', "HIT"), match)
        c.send(request(t, headers=['If-None-Match: "x"']))
        r = c.response()
        eq((r.status, len(r.body)), (200, 500), "non-matching tag")
    eq(count("/etag"), 1, "origin requests")


def pipelining():
    targets = [url(f"/pipe{i}", delay=300 if i == 0 else 0, h=FRESH) for i in range(6)]
    get(targets[3])
    with Client(clot.port) as c:
        for state in ("first", "second"):
            c.send(b"".join(request(t) for t in targets))
            for i in range(6):
                eq(c.response().body.split()[0], f"/pipe{i}".encode(), f"{state} round, reply {i}")


def byte_by_byte():
    data = request(url("/bytes", size=300, h=FRESH), headers=["X-Pad: abc"])
    with Client(clot.port) as c:
        for state in ("MISS", "HIT"):
            for i in range(len(data)):
                c.send(data[i : i + 1])
                time.sleep(0.001)
            r = c.response()
            cached(r, state, state)
            eq(len(r.body), 300, "body size")


def post_bodies():
    t = url("/post", echo=1)
    payload = bytes(range(97, 123)) * 4000
    pieces = [b"hello ", b"chunked " * 2000, b"world"]
    chunked = request(t, "POST", ["Transfer-Encoding: chunked"])
    chunked += b"".join(b"%x;ext=1\r\n%s\r\n" % (len(p), p) for p in pieces) + b"0\r\nX-Trailer: 1\r\n\r\n"
    with Client(clot.port) as c:
        for name, data, sent in (
            ("Content-Length", request(t, "POST", body=payload), payload),
            ("chunked", chunked, b"".join(pieces)),
        ):
            c.send(data)
            r = c.response()
            cached(r, "PASS", name)
            echoed = json.loads(r.body)
            eq(echoed["method"], "POST", "method")
            assert echoed["body"].encode("latin-1") == sent, f"{name}: origin got {len(echoed['body'])} bytes"
            eq(echoed["headers"].get("content-length"), str(len(sent)), f"{name}: upstream Content-Length")
    eq(count("/post"), 2, "origin requests")


def leader_disconnects():
    t = url("/abandon", delay=500, size=4000, h=FRESH)
    leader = Client(clot.port)
    leader.send(request(t))
    time.sleep(0.1)
    others = [Client(clot.port) for _ in range(5)]
    for c in others:
        c.send(request(t))
    time.sleep(0.1)
    # reset rather than close, so the server sees an error, not a half-close
    leader.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    leader.sock.close()
    for c in others:
        with c:
            r = c.response()
            eq((r.status, len(r.body)), (200, 4000), "waiter")
    cached(get(t), "HIT", "afterwards")
    eq(count("/abandon"), 1, "origin requests")


def origin_down():
    start = time.monotonic()
    replies = burst("/down", 10, port=down.port)
    eq({r.status for r in replies}, {502}, "statuses")
    assert time.monotonic() - start < 3, "waiters were slow to get the error"
    eq(get("/down", port=down.port).status, 502, "next request")
    assert down.proc.poll() is None, f"clot died: {down.tail()}"


def origin_silent():
    start = time.monotonic()
    replies = burst(url("/silent", hang=1), 10)
    took = time.monotonic() - start
    eq({r.status for r in replies}, {504}, "statuses")
    assert took < 4, f"504 after {took:.1f}s"
    eq(count("/silent"), 1, "origin requests")


def kept_alive_connection_closed():
    before = origin.drops
    for i in range(20):
        eq(get(url(f"/retry{i}", drop=1)).status, 200, f"request {i}")
    assert origin.drops > before, "no origin connection was ever reused"


def large_body_slow_reader():
    size = 7_000_000
    t = url("/large", size=size, h=FRESH)
    line = b"/large 1\n"
    want = (line * (size // len(line) + 1))[:size]
    for state in ("MISS", "HIT"):
        # smaller than the body plus the server's send buffer, so its writes come up short
        with Client(clot.port, rcvbuf=262_144) as c:
            c.send(request(t))
            time.sleep(0.3)
            eq(get(url("/meanwhile")).status, 200, "another client during the slow read")
            c.pause = 0.001
            r = c.response()
            cached(r, state, state)
            assert r.body == want, f"{state}: body of {len(r.body)} bytes differs"


def purging():
    a, b = url("/purge-a", h=FRESH), url("/purge-b", h=FRESH)
    old = get(a)
    get(b)
    cached(get(a), "HIT", "before the purge")
    status = admin("/purge", headers=[f"X-Host: {HOST}", f"X-Target: {a}"]).status
    assert 200 <= status < 300, f"purge answered {status}"
    new = get(a)
    cached(new, "MISS", "purged key")
    assert new.body != old.body, "purged body came back"
    cached(get(b), "HIT", "other key")
    status = admin("/purge-all").status
    assert 200 <= status < 300, f"purge-all answered {status}"
    cached(get(a), "MISS", "a after purge-all")
    cached(get(b), "MISS", "b after purge-all")
    stats = json.loads(admin("/stats", "GET").body)
    missing = {"hits", "stale", "misses", "passes", "errors", "objects", "bytes", "evicted"} - set(stats)
    eq(missing, set(), "keys missing from /stats")
    assert stats["hits"] > 0 and stats["misses"] > 0 and stats["objects"] >= 2, stats


def refused(data):
    def check():
        with Client(clot.port) as c:
            c.send(data)
            status = c.response().status
        assert 400 <= status < 500, f"answered {status}"
        eq(get(url("/survive", h=FRESH)).status, 200, "next request")
        eq(count("/refused"), 0, "requests forwarded to the origin")

    return check


def bad_requests():
    def post(*headers, body):
        lines = ["POST /refused HTTP/1.1", f"Host: {HOST}", *headers]
        return ("\r\n".join(lines) + "\r\n\r\n").encode() + body

    chunked = "Transfer-Encoding: chunked"
    return {
        "Content-Length with Transfer-Encoding": post("Content-Length: 5", chunked, body=b"0\r\n\r\n"),
        "conflicting Content-Length": post("Content-Length: 3", "Content-Length: 5", body=b"abcde"),
        "bad chunk size": post(chunked, body=b"zz\r\nabc\r\n0\r\n\r\n"),
        "huge header": request("/refused", headers=["X-Big: " + "a" * 20_000]),
        "garbage request line": b"NONSENSE\r\n\r\n",
        "missing Host": b"GET /refused HTTP/1.1\r\n\r\n",
    }


def momentary_failure_is_not_remembered():
    for status in (503, 429):
        path = f"/flaky-{status}"
        t = url(path, h=FRESH)
        origin.overrides[path] = {"status": [str(status)]}
        eq(get(t).status, status, "the failing request")
        del origin.overrides[path]
        cached(get(t), "MISS", f"after the {status}")
        cached(get(t), "HIT", f"second request after the {status}")
        eq(count(path), 2, f"{path} origin requests")


def redirected_variant_keeps_the_page():
    t = url("/proto", h=FRESH)
    https, http = ["X-Forwarded-Proto: https"], ["X-Forwarded-Proto: http"]
    page = get(t, https)
    cached(page, "MISS", "https")
    origin.overrides["/proto"] = {"status": ["302"], "h": ["Location: https://clot.test/proto"]}
    eq(get(t, http).status, 302, "http")
    again = get(t, https)
    cached(again, "HIT", "https after the redirect")
    eq(again.body, page.body, "body")
    eq(count("/proto"), 2, "origin requests")


def refusal_of_one_request():
    t = url("/forbidden", h=FRESH)
    origin.overrides["/forbidden"] = {"status": ["403"]}
    eq(get(t, ["User-Agent: blocked"]).status, 403, "the refused request")
    del origin.overrides["/forbidden"]
    cached(get(t), "MISS", "another client")
    cached(get(t), "HIT", "a third client")


def made_up_protocols():
    t = url("/junk-proto", h=FRESH)
    https = ["X-Forwarded-Proto: https"]
    page = get(t, https)
    for i in range(1, 21):
        eq(get(t, [f"X-Forwarded-Proto: junk{i}"]).status, 200, f"junk{i}")
    again = get(t, https)
    cached(again, "HIT", "https after 20 junk values")
    eq(again.body, page.body, "body")


def forwarded_host_not_cached():
    t = url("/forwarded", echo=1, h=FRESH)
    get(t, ["X-Forwarded-Host: evil.example"])
    other = get(t)
    cached(other, "HIT", "another client")
    assert b"evil.example" not in other.body, "the stored body has the other client's X-Forwarded-Host"


def slow_readers_of_private_bodies():
    server = Clot(origin.port, "--workers", "1", "--memory-mb", "16")
    readers = []
    try:
        server.start()
        # 100 MB of answers: more than the 64 MiB (max_body) a worker may hold in flight
        for i in range(20):
            c = Client(server.port, rcvbuf=4096)
            readers.append(c)
            c.send(request(url(f"/slow{i}", size=5_000_000), headers=["Cookie: session=1"]))
            try:
                c.sock.recv(64)  # its answer is under way before the next one is asked for
            except ConnectionError:
                pass
        # as big as the others: the room left by the readers must not be enough for it
        size = 5_000_000
        cached(get(url("/slow-miss", h=FRESH, size=size), port=server.port), "MISS", "another client's miss")
        cached(get(url("/slow-cookie", size=size), ["Cookie: session=2"], port=server.port), "PASS", "a cookie request")
        assert server.proc.poll() is None, f"clot exited with {server.proc.returncode}: {server.tail()}"
    finally:
        for c in readers:
            c.sock.close()
        server.stop()


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def more_clients_than_descriptors():
    def limit():
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))

    server = Clot(origin.port, "--workers", "1", preexec_fn=limit)
    idle = []
    try:
        server.start()
        # close-delimited, so that no pooled origin connection is left for the miss below
        warm = url("/fd-warm", mode="close", h=FRESH)
        with Client(server.port) as first:
            first.send(request(warm))
            first.response()
            for _ in range(300):
                c = Client(server.port)
                idle.append(c)
                c.send(request(warm))
            time.sleep(0.3)
            start, spent = time.monotonic(), cpu_seconds(server.proc.pid)
            time.sleep(0.5)
            busy = (cpu_seconds(server.proc.pid) - spent) / (time.monotonic() - start)
            assert busy < 0.5, f"{busy:.0%} of a CPU used while idle"
            miss = url("/fd-miss", h=FRESH)
            try:
                first.send(request(miss))
                reply = first.response()
            except (ConnectionError, EOFError):
                # closed to make room: then a new client must get in
                reply = get(miss, port=server.port)
            cached(reply, "MISS", "a miss with every client slot taken")
    finally:
        for c in idle:
            c.sock.close()
        server.stop()


def options_on_a_closing_connection():
    before = origin.drops
    for i in range(3):
        # one client connection, so both requests use the same worker's pool
        with Client(clot.port) as c:
            c.send(request(url(f"/options-warm{i}", drop=1)))
            eq(c.response().status, 200, "warm-up")
            c.send(request(url(f"/options{i}"), "OPTIONS"))
            eq(c.response("OPTIONS").status, 200, f"OPTIONS {i}")
    assert origin.drops > before, "no origin connection was ever reused"


def sigterm():
    with Client(clot.port) as idle, Client(clot.port) as waiting:
        idle.send(request(url("/idle")))
        idle.response()
        waiting.send(request(url("/in-flight", delay=5000)))
        time.sleep(0.1)
        clot.proc.send_signal(signal.SIGTERM)
        try:
            code = clot.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            raise AssertionError("still running 2s after SIGTERM") from None
    eq(code, 0, "exit code")


class Deadline(BaseException):
    pass


def out_of_time(*_):
    raise Deadline


def main():
    global origin, clot, down
    signal.signal(signal.SIGALRM, out_of_time)
    signal.alarm(55)
    origin = Origin()
    origin.start()
    servers = []
    failed = 0
    name = "start"
    try:
        clot = Clot(origin.port, "--workers", "4", "--ignore-cookie", "_ga", "--origin-timeout", "2")
        servers.append(clot)
        clot.start()
        down = Clot(free_port(), "--workers", "2")
        servers.append(down)
        down.start()
        checks = [
            ("miss then hit", miss_then_hit),
            ("chunked and close-delimited origin replies", origin_framings),
            ("a body cut short gives 502 and is not stored", cut_body),
            ("200 parallel requests reach the origin once", coalescing),
            ("stale served at once during one refresh", stale_while_refreshing),
            ("failed refresh keeps the stale object", failed_refresh_keeps_stale),
            ("expiry after grace", expiry_after_grace),
            ("Cookie and Authorization bypass", credentials_bypass),
            ("Set-Cookie and private are never shared", unshareable_never_shared),
            ("ignored cookie still hits", ignored_cookie),
            ("Vary on Accept-Encoding", vary_on_accept_encoding),
            ("HEAD from a GET object", head_from_get_object),
            ("If-None-Match gives 304", conditional_requests),
            ("pipelined requests answered in order", pipelining),
            ("request split into single bytes", byte_by_byte),
            ("POST bodies forwarded", post_bodies),
            ("leader disconnects, waiters are served", leader_disconnects),
            ("origin down gives 502", origin_down),
            ("silent origin gives 504", origin_silent),
            ("closed kept-alive connection is retried", kept_alive_connection_closed),
            ("large body to a slow reader", large_body_slow_reader),
            ("purge and purge-all", purging),
            *[(f"{what} gets 4xx", refused(data)) for what, data in bad_requests().items()],
            ("a 503 or 429 does not turn caching off", momentary_failure_is_not_remembered),
            ("a redirected variant leaves the https page", redirected_variant_keeps_the_page),
            ("a 403 for one request does not turn caching off", refusal_of_one_request),
            ("made-up protocols do not push out the page", made_up_protocols),
            ("forwarded host does not reach a cached body", forwarded_host_not_cached),
            ("slow readers do not starve other requests", slow_readers_of_private_bodies),
            ("more clients than descriptors", more_clients_than_descriptors),
            ("OPTIONS on a closed pooled connection is retried", options_on_a_closing_connection),
            ("SIGTERM stops the server", sigterm),
        ]
        for name, check in checks:
            try:
                if clot.proc.poll() is not None:
                    clot.start()
                check()
                if check is not sigterm:
                    assert clot.proc.poll() is None, f"clot exited with {clot.proc.returncode}: {clot.tail()}"
                print(f"ok   {name}", flush=True)
            except Exception as error:
                failed += 1
                died = ""
                if check is not sigterm and clot.proc.poll() is not None:
                    died = f" [clot exited with {clot.proc.returncode}: {clot.tail()}]"
                print(f"FAIL {name}: {type(error).__name__}: {error}{died}", flush=True)
    except Deadline:
        failed += 1
        print(f"FAIL {name}: the whole run exceeded its 55s", flush=True)
    except (OSError, AssertionError) as error:
        failed += 1
        print(f"FAIL {name}: {error}", flush=True)
    finally:
        signal.alarm(0)
        for server in servers:
            server.stop()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
