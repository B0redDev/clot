#!/usr/bin/env python3
"""Clot (CLOT_BIN, default ./clot) against Varnish, nginx and Vinyl Cache on this machine, one at a time.

Varnish and nginx run from varnish:latest and nginx:alpine, the rest from images made here:
  printf 'FROM alpine\\nRUN apk add --no-cache wrk\\nENTRYPOINT ["wrk"]\\n' | docker build -t clot-wrk -
  printf 'FROM alpine\\nRUN apk add --no-cache nghttp2\\nENTRYPOINT ["h2load"]\\n' | docker build -t clot-h2load -
  printf 'FROM debian:testing-slim\\nRUN apt-get update && apt-get install -y --no-install-recommends vinyl-cache\\n' \\
    | docker build -t clot-vinyl -
"""

import argparse
import http.client
import json
import os
import platform
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from itertools import count
from pathlib import Path

BENCH = Path(__file__).resolve().parent
CLOT_BIN = os.environ.get("CLOT_BIN") or str(BENCH.parent / "clot")
# The configuration files name some of these too.
ORIGIN_PORT, VARNISH_PORT, CLOT_PORT, CLOT_ADMIN_PORT = 18081, 18082, 18083, 18084
VARNISH_TLS_PORT, CLOT_TLS_PORT = 18085, 18086
NGINX_PORT, NGINX_TLS_PORT, VINYL_PORT = 18087, 18088, 18089

# What favours (+) or hurts (-) a rival. Everything not listed is its default.
#
# All rivals
#   + seccomp=unconfined: Docker's filter costs time on every system call, and Clot runs without one.
#   - they run in a container with the host's network, Clot does not: the kernel still counts their
#     memory and CPU per container. Clot gets the same CPUs through taskset.
#   = the clients offer one cipher suite and one group, so TLS costs everyone the same cryptography.
# Varnish and Vinyl Cache
#   + vsl_mask=none: no log records. Clot keeps no log and nginx's is off.
#   + thread_pool_min=500: threads for every connection exist before the load starts.
#   + the working directory is on tmpfs, as their manual asks.
#   = the cache is malloc,1G, as large as Clot's.
#   - Vinyl Cache comes from Debian testing and Varnish from its makers' image on Debian 13: the same
#     version number, but other compiler and library versions.
#   - Vinyl Cache has no TLS of its own, so it is not in those scenarios.
# nginx (nginx-cache.conf)
#   + the cache files are on tmpfs, so no disk is involved, with sendfile and tcp_nopush.
#   + open_file_cache holds every file of the largest scenario open, and does not check it again
#     during a run.
#   + reuseport, one listener per worker: Clot has it too.
#   + keepalive_requests is out of reach: the default closes a connection after 1,000 requests.
#   - no kernel TLS, which would let sendfile work over HTTPS: it needs a kernel module loaded by root.
#   - the official Alpine image: musl instead of glibc.
#   = a stale page has no time limit: `updating` does not know one. No page expires during a run.
# Few CPUs for the server, so that wrk can saturate it.
SERVER_THREADS, SERVER_CPUS, WRK_CPUS = 4, "0-3", range(4, 16)
TTL, GRACE = "3600", "10"

# name, path, body size, distinct keys, connections, new connection per request, protocol
SCENARIOS = [
    ("200 B hit", "/200b", 200, 1, 256, False, "http"),
    ("20 KB hit", "/20k", 20 * 1024, 1, 256, False, "http"),
    ("200 KB hit", "/200k", 200 * 1024, 1, 256, False, "http"),
    ("20 KB, 10k keys", "/20k", 20 * 1024, 10_000, 256, False, "http"),
    ("20 KB, new connection", "/20k", 20 * 1024, 1, 256, True, "http"),
    ("20 KB, latency at 16 connections", "/20k", 20 * 1024, 1, 16, False, "http"),
    ("20 KB, HTTPS", "/20k", 20 * 1024, 1, 256, False, "https"),
    ("20 KB, HTTP/2, 16 streams each", "/20k", 20 * 1024, 1, 64, False, "h2"),
]

# The clients offer nothing else, so both servers do the same cryptography.
SUITE, GROUP = "TLS_AES_128_GCM_SHA256", "X25519"
CLIENT_TLS = f"""
openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = tls
[tls]
MinProtocol = TLSv1.3
Ciphersuites = {SUITE}
Groups = {GROUP}
"""
VARNISH_TLS = f"""
frontend = {{
    host = "127.0.0.1"
    port = "{VARNISH_TLS_PORT}"
}}
pem-file = "/bench/both.pem"
tls-protos = TLSv1.3
"""

WRK_SCRIPT = """
local threads = 0

function setup(thread)
    thread:set("id", threads)
    threads = threads + 1
    if threads == 1 then
        print("GO")
        io.flush()
    end
end

function init()
    local keys = tonumber(os.getenv("KEYS"))
    if keys == 1 then return end
    local reqs = {}
    for i = 1, keys do reqs[i] = wrk.format(nil, wrk.path .. "?k=" .. i) end
    local at = math.floor(id * keys / 8)
    request = function()
        at = at % keys + 1
        return reqs[at]
    end
end

function done(summary, latency)
    local e = summary.errors
    io.write(string.format(
        'RESULT {"requests":%d,"duration_us":%d,"bytes":%d,"p50_us":%d,"p99_us":%d,"errors":%d}\\n',
        summary.requests, summary.duration, summary.bytes, latency:percentile(50), latency:percentile(99),
        e.connect + e.read + e.write + e.status + e.timeout))
end
"""

PREFIX = f"clotbench-{os.getpid()}"
serial = count()
containers = []
processes = []


def container_name(role):
    name = f"{PREFIX}-{role}-{next(serial)}"
    containers.append(name)
    return name


def docker(*args):
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"docker {args[0]}: {done.stderr.strip()}")
    return done.stdout.strip()


def start_container(role, image, mounts, options=(), command=()):
    name = container_name(role)
    docker("run", "-d", "--name", name, "--network", "host", "--cpuset-cpus", SERVER_CPUS,
           "--security-opt", "seccomp=unconfined",
           "--ulimit", "nofile=65536:65536", *[a for m in mounts for a in ("-v", m)], *options, image, *command)
    return name


def status_kb(pid, field):
    return next((int(line.split()[1]) for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                 if line.startswith(field + ":")), 0)


class Clot:
    name, tls = "clot", True

    def start(self, tls, scripts):
        self.port = CLOT_TLS_PORT if tls else CLOT_PORT
        extra = ["--tls-listen", f"127.0.0.1:{CLOT_TLS_PORT}", "--cert", str(scripts / "cert.pem"),
                 "--key", str(scripts / "key.pem")] if tls else []
        self.log = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(
            ["taskset", "-c", SERVER_CPUS, CLOT_BIN,
             "--origin", f"127.0.0.1:{ORIGIN_PORT}", "--listen", f"127.0.0.1:{CLOT_PORT}",
             "--admin", f"127.0.0.1:{CLOT_ADMIN_PORT}", "--workers", str(SERVER_THREADS), "--memory-mb", "1024",
             "--ttl", TTL, "--grace", GRACE, *extra],
            env={**os.environ, "BLOOD_THREADS": str(SERVER_THREADS)}, stdout=self.log, stderr=subprocess.STDOUT)
        processes.append(self.proc)

    def alive(self):
        if self.proc.poll() is not None:
            self.log.seek(0)
            tail = self.log.read()[-500:].decode(errors="replace").strip()
            raise RuntimeError(f"clot exited with {self.proc.returncode}: {tail}")

    def peak_mb(self):
        return status_kb(self.proc.pid, "VmHWM") / 1024

    def cpu_seconds(self):
        fields = Path(f"/proc/{self.proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        processes.remove(self.proc)


class Contained:
    """A server in a container, measured through its cgroup."""

    tls = True

    def run(self, image, mounts, options, command):
        self.container = start_container(self.name, image, mounts, options, command)
        pid = docker("inspect", "-f", "{{.State.Pid}}", self.container)
        group = Path(f"/proc/{pid}/cgroup").read_text().strip().split("::", 1)[1]
        self.cgroup = Path("/sys/fs/cgroup" + group)

    def alive(self):
        if docker("inspect", "-f", "{{.State.Running}}", self.container) != "true":
            raise RuntimeError(f"{self.name} exited: " + docker("logs", "--tail", "20", self.container))

    def stat(self, file):
        return {k: int(v) for k, v in (line.split() for line in (self.cgroup / file).read_text().splitlines())}

    def peak_mb(self):
        """Each process's own high-water RSS, then once what they share and the files on tmpfs."""
        pids = (self.cgroup / "cgroup.procs").read_text().split()
        own = sum(status_kb(pid, "VmHWM") - status_kb(pid, "RssShmem") for pid in pids)
        return own / 1024 + self.stat("memory.stat")["shmem"] / 1048576

    def cpu_seconds(self):
        return self.stat("cpu.stat")["usage_usec"] / 1e6

    def stop(self):
        docker("rm", "-f", self.container)


def varnish_flags(vcl, listen):
    return ["-F", "-f", vcl, *listen, "-T", "none", "-s", "malloc,1G", "-t", TTL, "-p", f"default_grace={GRACE}",
            "-p", "thread_pools=2", "-p", "thread_pool_min=500", "-p", "thread_pool_max=2000", "-p", "vsl_mask=none"]


class Varnish(Contained):
    name = "varnish"

    def start(self, tls, scripts):
        self.port = VARNISH_TLS_PORT if tls else VARNISH_PORT
        listen = (["-A", "/bench/varnish-tls.conf", "-p", "feature=+http2"] if tls
                  else ["-a", f"127.0.0.1:{VARNISH_PORT}"])
        self.run("varnish:latest",
                 [f"{BENCH / 'varnish.vcl'}:/etc/varnish/default.vcl:ro", f"{scripts}:/bench:ro"],
                 ["--tmpfs", "/var/lib/varnish/varnishd:exec", "--entrypoint", "varnishd"],
                 varnish_flags("/etc/varnish/default.vcl", listen))


class Vinyl(Contained):
    name, tls = "vinyl", False

    def start(self, tls, scripts):
        self.port = VINYL_PORT
        self.run("clot-vinyl", [f"{BENCH / 'varnish.vcl'}:/default.vcl:ro"],
                 ["--user", "vcache", "--tmpfs", "/var/lib/vinyl-cache/vinyld:exec", "--entrypoint", "vinyld"],
                 varnish_flags("/default.vcl", ["-a", f"127.0.0.1:{VINYL_PORT}"]))


class Nginx(Contained):
    name = "nginx"

    def start(self, tls, scripts):
        self.port = NGINX_TLS_PORT if tls else NGINX_PORT
        self.run("nginx:alpine",
                 [f"{BENCH / 'nginx-cache.conf'}:/etc/nginx/nginx.conf:ro", f"{scripts}:/bench:ro"],
                 ["--tmpfs", "/cache"], [])


SERVERS = {s.name: s for s in (Clot, Varnish, Nginx, Vinyl)}


def wrk_cpu_ticks():
    wanted = {f"cpu{i}" for i in WRK_CPUS}
    idle = total = 0
    for line in Path("/proc/stat").read_text().splitlines():
        name, *fields = line.split()
        if name in wanted:
            ticks = [int(f) for f in fields[:8]]
            idle += ticks[3] + ticks[4]
            total += sum(ticks)
    return idle, total


def wait_listening(port, alive):
    deadline = time.monotonic() + 15
    while True:
        alive()
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        # WSL in mirrored mode drops connections to a port nobody listens on yet
        except (ConnectionRefusedError, TimeoutError):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)


def fetch_all(server, targets, size, tls, scripts):
    """Every target answers 200 with `size` bytes. Waits for a server that is still starting."""
    wait_listening(server.port, server.alive)
    if tls:
        context = ssl.create_default_context(cafile=scripts / "cert.pem")
        conn = http.client.HTTPSConnection("127.0.0.1", server.port, timeout=10, context=context)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        for target in targets:
            conn.request("GET", target)
            response = conn.getresponse()
            length = len(response.read())
            if (response.status, length) != (200, size):
                raise RuntimeError(f"{target}: status {response.status}, {length} bytes instead of {size}")
    finally:
        conn.close()


def negotiated(server, scripts):
    """What a client that offers the same as wrk, which does not tell, agrees on with the server."""
    done = subprocess.run(["openssl", "s_client", "-brief", "-connect", f"127.0.0.1:{server.port}"],
                          env={**os.environ, "OPENSSL_CONF": str(scripts / "openssl.cnf")},
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    said = dict(line.split(": ", 1) for line in (done.stdout + done.stderr).splitlines() if ": " in line)
    return ", ".join(said.get(k, f"no {k}") for k in
                     ("Protocol version", "Ciphersuite", "Peer Temp Key", "Signature type"))


def h2load_result(out, scripts):
    """h2load's numbers under wrk's names, and what it negotiated."""
    said = dict(line.split(": ", 1) for line in out.splitlines() if ": " in line)
    m = json.loads((scripts / "out" / "h2load.json").read_text())["measurements"]
    requests, statuses, latency = m["requests"], m["status_codes"], m["performance"]["request"]
    return {
        "requests": requests["done"], "duration_us": m["duration"] * 1e6, "bytes": m["traffic"]["total"],
        "p50_us": latency["median"] * 1e6, "p99_us": latency["p99"] * 1e6,
        "errors": requests["failed"] + requests["errored"] + requests["timeout"]
        + statuses["3xx"] + statuses["4xx"] + statuses["5xx"],
        "tls": ", ".join(said.get(k, f"no {k}") for k in
                         ("TLS Protocol", "Cipher", "Negotiated Group", "Certificate", "Application protocol")),
    }


def load(server, scenario, seconds, scripts, measure):
    _, path, _, keys, connections, close, protocol = scenario
    h2 = protocol == "h2"
    threads = str(min(len(WRK_CPUS), connections))
    command = ["docker", "run", "--rm", "--name", container_name("wrk"), "--network", "host",
               "--cpuset-cpus", f"{WRK_CPUS[0]}-{WRK_CPUS[-1]}", "--ulimit", "nofile=65536:65536",
               "-v", f"{scripts}:/bench:ro"]
    if h2:
        # -t: h2load must print its first line at once
        command += ["-t", "-v", f"{scripts / 'out'}:/out", "clot-h2load", "-t", threads, "-c", str(connections),
                    "-m", "16", "-D", f"{seconds}s", "--tls13-ciphers", SUITE, "--groups", GROUP,
                    "--output-file", "/out/h2load.json"]
    else:
        command += ["-e", f"KEYS={keys}", "-e", "OPENSSL_CONF=/bench/openssl.cnf", "clot-wrk",
                    "-t", threads, "-c", str(connections), "-d", f"{seconds}s", "-s", "/bench/wrk.lua"]
    if close:
        command += ["-H", "Connection: close"]
    # wrk sends the host as the TLS server name, where Clot refuses an IP address
    command.append(f"{'http://127.0.0.1' if protocol == 'http' else 'https://localhost'}:{server.port}{path}")
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    processes.append(proc)
    usage = {}
    first = proc.stdout.readline()
    try:
        if first.strip() in ("GO", "starting benchmark...") and measure:
            # sample inside the run, away from wrk's start and end
            time.sleep(0.2)
            start, cpu, (idle, total) = time.monotonic(), server.cpu_seconds(), wrk_cpu_ticks()
            time.sleep(seconds - 0.4)
            end_idle, end_total = wrk_cpu_ticks()
            usage = {
                "cpu_cores": (server.cpu_seconds() - cpu) / (time.monotonic() - start),
                "wrk_cpu": 1 - (end_idle - idle) / (end_total - total),
            }
    finally:
        # even when sampling fails, so no wrk is left loading the next run
        out, err = proc.communicate(timeout=seconds + 30)
        processes.remove(proc)
    if h2 and proc.returncode == 0:
        return {**h2load_result(out, scripts), **usage}
    result = next((line[7:] for line in out.splitlines() if line.startswith("RESULT ")), None)
    if proc.returncode or result is None:
        raise RuntimeError(f"{'h2load' if h2 else 'wrk'} failed: {(err or first + out).strip()}")
    return {**json.loads(result), **usage}


def run_once(server, scenario, seconds, scripts):
    _, path, size, keys, _, _, protocol = scenario
    tls = protocol != "http"
    targets = [path] if keys == 1 else [f"{path}?k={i}" for i in range(1, keys + 1)]
    server.start(tls, scripts)
    try:
        fetch_all(server, targets, size, tls, scripts)
        load(server, scenario, min(seconds, 2), scripts, measure=False)
        wrk = load(server, scenario, seconds, scripts, measure=True)
        server.alive()
        memory = server.peak_mb()
        fetch_all(server, targets[-1:], size, tls, scripts)
        if protocol == "https":
            wrk["tls"] = negotiated(server, scripts)
    finally:
        server.stop()
    problems = []
    if wrk["errors"]:
        problems.append(f"{wrk['errors']} errors")
    average = wrk["bytes"] / max(wrk["requests"], 1)
    # headers on top of the body, plus the responses still in flight when wrk stopped
    if not size <= average <= size * 1.1 + 1024:
        problems.append(f"{average:.0f} bytes per response for a {size} byte body")
    return {
        "rps": wrk["requests"] / (wrk["duration_us"] / 1e6),
        "p50_ms": wrk["p50_us"] / 1000,
        "p99_ms": wrk["p99_us"] / 1000,
        "cpu_cores": wrk["cpu_cores"],
        "peak_mb": memory,
        "wrk_cpu": wrk["wrk_cpu"],
        "tls": wrk.get("tls"),
        "problems": problems,
    }


# key, title, format, which value is the best
METRICS = [("rps", "req/s", ",.0f", max), ("p50_ms", "p50 ms", ".2f", min), ("p99_ms", "p99 ms", ".2f", min),
           ("cpu_cores", "CPU cores", ".2f", None), ("peak_mb", "peak memory MB", ",.0f", min)]


def summarise(runs, scenarios, servers):
    rows = []
    for scenario, *_, protocol in scenarios:
        for server in servers:
            if protocol != "http" and not SERVERS[server].tls:
                rows.append({"scenario": scenario, "server": server, "missing": "no TLS of its own"})
                continue
            mine = [r for r in runs if (r["scenario"], r["server"]) == (scenario, server)]
            good = [r for r in mine if "rps" in r]
            row = {"scenario": scenario, "server": server}
            for key, *_ in METRICS:
                values = [r[key] for r in good]
                row[key] = values and {"median": statistics.median(values), "min": min(values), "max": max(values)}
            row["client_bound"] = any(r["wrk_cpu"] > 0.90 for r in good)
            row["failed_runs"] = sum(bool(r["problems"]) for r in mine)
            row["tls"] = sorted({r["tls"] for r in good if r["tls"]})
            rows.append(row)
    return rows


def markdown(rows):
    """The best of each scenario is bold; a server with failed runs cannot be the best."""
    best = {}
    for row in rows:
        for key, _, _, better in METRICS:
            if better and row.get(key) and not row["failed_runs"]:
                at, median = (row["scenario"], key), row[key]["median"]
                best[at] = better(best.get(at, median), median)
    head = ["scenario", "server", *[title for _, title, *_ in METRICS], "flags"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for row in rows:
        cells = [row["scenario"], row["server"]]
        for key, _, spec, _ in METRICS:
            v = row.get(key)
            if not v:
                cells.append("-")
                continue
            median = f"{v['median']:{spec}}"
            if not row["failed_runs"] and v["median"] == best.get((row["scenario"], key)):
                median = f"**{median}**"
            cells.append(f"{median} ({v['min']:{spec}}–{v['max']:{spec}})")
        flags = [row["missing"]] if "missing" in row else []
        if row.get("client_bound"):
            flags.append("client-bound")
        if row.get("failed_runs"):
            flags.append(f"{row['failed_runs']} failed runs")
        cells.append(", ".join(flags))
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("\nPeak memory counts shared memory once and includes nginx's cache files, which are on tmpfs.")
    lines += [f"\n{row['scenario']}, {row['server']}: {' / '.join(row['tls'])}" for row in rows if row.get("tls")]
    return "\n".join(lines)


def interrupted(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--seconds", type=int, default=10, help="length of each measured run")
    parser.add_argument("--only", metavar="NAME", default="", help="only the scenarios with NAME in their name")
    parser.add_argument("--servers", metavar="A,B", default=",".join(SERVERS), help="default: %(default)s")
    args = parser.parse_args()
    names = list(dict.fromkeys(args.servers.split(",")))
    if unknown := set(names) - set(SERVERS):
        parser.error(f"unknown servers: {', '.join(sorted(unknown))}")
    scenarios = [s for s in SCENARIOS if args.only in s[0]]
    if not scenarios:
        parser.error(f"no scenario has {args.only!r} in its name: {', '.join(s[0] for s in SCENARIOS)}")
    if args.rounds < 1 or args.seconds < 1:
        parser.error("--rounds and --seconds must be at least 1")
    if "clot" in names and not os.access(CLOT_BIN, os.X_OK):
        parser.error(f"no Clot binary at {CLOT_BIN} (set CLOT_BIN)")
    for port in (ORIGIN_PORT, VARNISH_PORT, CLOT_PORT, CLOT_ADMIN_PORT, VARNISH_TLS_PORT, CLOT_TLS_PORT,
                 NGINX_PORT, NGINX_TLS_PORT, VINYL_PORT):
        try:
            socket.create_server(("127.0.0.1", port)).close()
        except OSError as error:
            parser.error(f"port {port} is not free: {error}")

    signal.signal(signal.SIGTERM, interrupted)
    scripts = Path(tempfile.mkdtemp(prefix="clotbench-"))
    runs = []
    try:
        scripts.chmod(0o755)
        for name, size in {(s[1][1:], s[2]) for s in scenarios}:
            (scripts / name).write_bytes(b"x" * size)
        (scripts / "wrk.lua").write_text(WRK_SCRIPT)
        (scripts / "openssl.cnf").write_text(CLIENT_TLS)
        (scripts / "varnish-tls.conf").write_text(VARNISH_TLS)
        cert, key = scripts / "cert.pem", scripts / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "30", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        (scripts / "both.pem").write_text(key.read_text() + cert.read_text())
        for file in scripts.iterdir():
            file.chmod(0o644)
        (scripts / "out").mkdir()
        origin = start_container("origin", "nginx:alpine",
                                 [f"{BENCH / 'nginx.conf'}:/etc/nginx/nginx.conf:ro", f"{scripts}:/srv:ro"])

        def origin_alive():
            if docker("inspect", "-f", "{{.State.Running}}", origin) != "true":
                sys.exit("the origin exited: " + docker("logs", "--tail", "20", origin))

        wait_listening(ORIGIN_PORT, origin_alive)
        servers = [SERVERS[name]() for name in names]
        for round_ in range(args.rounds):
            # so that each server is first, second and so on equally often
            turn = round_ % len(servers)
            for scenario in scenarios:
                for server in servers[turn:] + servers[:turn]:
                    if scenario[-1] != "http" and not server.tls:
                        continue
                    run = {"round": round_ + 1, "scenario": scenario[0], "server": server.name}
                    try:
                        origin_alive()
                        run.update(run_once(server, scenario, args.seconds, scripts))
                        note = f"{run['rps']:,.0f} req/s"
                    except (OSError, RuntimeError, http.client.HTTPException, subprocess.TimeoutExpired) as error:
                        run["problems"] = [str(error)]
                        note = "failed"
                    runs.append(run)
                    print(f"round {run['round']}/{args.rounds}  {run['scenario']}  {run['server']}: {note}"
                          + "".join(f"\n    {p}" for p in run["problems"]), file=sys.stderr, flush=True)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        for proc in processes:
            proc.kill()
            proc.wait()
        if containers:
            subprocess.run(["docker", "rm", "-f", *containers], capture_output=True)
        shutil.rmtree(scripts)

    rows = summarise(runs, scenarios, names)
    print(markdown(rows))
    results = BENCH / "results"
    results.mkdir(exist_ok=True)
    out = results / f"{datetime.now():%Y%m%d-%H%M%S}.json"
    out.write_text(json.dumps(
        {"args": vars(args), "kernel": platform.release(), "cpus": os.cpu_count(), "summary": rows, "runs": runs},
        indent=1))
    print(f"\nmedian (min–max) of {args.rounds} rounds; raw data in {out}")
    return 1 if any(r["problems"] for r in runs) else 0


if __name__ == "__main__":
    sys.exit(main())
