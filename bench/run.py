#!/usr/bin/env python3
"""Clot (CLOT_BIN, default ./clot) against Varnish on this machine, one server at a time."""

import argparse
import http.client
import json
import os
import platform
import shutil
import signal
import socket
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
# nginx.conf and varnish.vcl name the origin port too
ORIGIN_PORT, VARNISH_PORT, CLOT_PORT, CLOT_ADMIN_PORT = 18081, 18082, 18083, 18084
# Few CPUs for the server, so that wrk can saturate it.
SERVER_THREADS, SERVER_CPUS, WRK_CPUS = 4, "0-3", range(4, 16)
TTL, GRACE = "3600", "10"

# name, path, body size, distinct keys, connections, new connection per request
SCENARIOS = [
    ("200 B hit", "/200b", 200, 1, 256, False),
    ("20 KB hit", "/20k", 20 * 1024, 1, 256, False),
    ("200 KB hit", "/200k", 200 * 1024, 1, 256, False),
    ("20 KB, 10k keys", "/20k", 20 * 1024, 10_000, 256, False),
    ("20 KB, new connection", "/20k", 20 * 1024, 1, 256, True),
    ("20 KB, latency at 16 connections", "/20k", 20 * 1024, 1, 16, False),
]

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
           "--ulimit", "nofile=65536:65536", *[a for m in mounts for a in ("-v", m)], *options, image, *command)
    return name


class Clot:
    name, port = "clot", CLOT_PORT

    def start(self):
        self.log = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(
            ["taskset", "-c", SERVER_CPUS, CLOT_BIN,
             "--origin", f"127.0.0.1:{ORIGIN_PORT}", "--listen", f"127.0.0.1:{CLOT_PORT}",
             "--admin", f"127.0.0.1:{CLOT_ADMIN_PORT}", "--workers", str(SERVER_THREADS), "--memory-mb", "1024",
             "--ttl", TTL, "--grace", GRACE],
            env={**os.environ, "BLOOD_THREADS": str(SERVER_THREADS)}, stdout=self.log, stderr=subprocess.STDOUT)
        processes.append(self.proc)

    def alive(self):
        if self.proc.poll() is not None:
            self.log.seek(0)
            tail = self.log.read()[-500:].decode(errors="replace").strip()
            raise RuntimeError(f"clot exited with {self.proc.returncode}: {tail}")

    def pids(self):
        return [self.proc.pid]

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


class Varnish:
    name, port = "varnish", VARNISH_PORT

    def start(self):
        self.container = start_container(
            "varnish", "varnish:latest", [f"{BENCH / 'varnish.vcl'}:/etc/varnish/default.vcl:ro"],
            ["--tmpfs", "/var/lib/varnish/varnishd:exec", "--entrypoint", "varnishd"],
            ["-F", "-f", "/etc/varnish/default.vcl", "-a", f"127.0.0.1:{VARNISH_PORT}", "-T", "none",
             "-s", "malloc,1G", "-t", TTL, "-p", f"default_grace={GRACE}", "-p", "thread_pools=2",
             "-p", "thread_pool_min=500", "-p", "thread_pool_max=2000", "-p", "vsl_mask=none"])
        pid = docker("inspect", "-f", "{{.State.Pid}}", self.container)
        group = Path(f"/proc/{pid}/cgroup").read_text().strip().split("::", 1)[1]
        self.cgroup = Path("/sys/fs/cgroup" + group)

    def alive(self):
        if docker("inspect", "-f", "{{.State.Running}}", self.container) != "true":
            raise RuntimeError("varnishd exited: " + docker("logs", "--tail", "20", self.container))

    def pids(self):
        return (self.cgroup / "cgroup.procs").read_text().split()

    def cpu_seconds(self):
        stat = dict(line.split() for line in (self.cgroup / "cpu.stat").read_text().splitlines())
        return int(stat["usage_usec"]) / 1e6

    def stop(self):
        docker("rm", "-f", self.container)


def peak_rss_mb(pids):
    """Sum of each process's high-water RSS, the same measure for both servers."""
    total = 0
    for pid in pids:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                total += int(line.split()[1])
    return total / 1024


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


def fetch_all(server, targets, size):
    """Every target answers 200 with `size` bytes. Waits for a server that is still starting."""
    wait_listening(server.port, server.alive)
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


def load(server, scenario, seconds, scripts, measure):
    _, path, _, keys, connections, close = scenario
    command = ["docker", "run", "--rm", "--name", container_name("wrk"), "--network", "host",
               "--cpuset-cpus", f"{WRK_CPUS[0]}-{WRK_CPUS[-1]}", "--ulimit", "nofile=65536:65536",
               "-v", f"{scripts}:/bench:ro", "-e", f"KEYS={keys}", "clot-wrk",
               "-t", str(min(len(WRK_CPUS), connections)), "-c", str(connections), "-d", f"{seconds}s", "-s", "/bench/wrk.lua"]
    if close:
        command += ["-H", "Connection: close"]
    command.append(f"http://127.0.0.1:{server.port}{path}")
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    processes.append(proc)
    usage = {}
    first = proc.stdout.readline()
    try:
        if first.strip() == "GO" and measure:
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
    result = next((line[7:] for line in out.splitlines() if line.startswith("RESULT ")), None)
    if proc.returncode or result is None:
        raise RuntimeError(f"wrk failed: {(err or first + out).strip()}")
    return {**json.loads(result), **usage}


def run_once(server, scenario, seconds, scripts):
    _, path, size, keys, _, _ = scenario
    targets = [path] if keys == 1 else [f"{path}?k={i}" for i in range(1, keys + 1)]
    server.start()
    try:
        fetch_all(server, targets, size)
        load(server, scenario, min(seconds, 2), scripts, measure=False)
        wrk = load(server, scenario, seconds, scripts, measure=True)
        server.alive()
        memory = peak_rss_mb(server.pids())
        fetch_all(server, targets[-1:], size)
    finally:
        server.stop()
    problems = []
    if wrk["errors"]:
        problems.append(f"{wrk['errors']} wrk errors")
    average = wrk["bytes"] / max(wrk["requests"], 1)
    # headers on top of the body, plus the responses still in flight when wrk stopped
    if not size <= average <= size * 1.1 + 1024:
        problems.append(f"{average:.0f} bytes per response for a {size} byte body")
    return {
        "rps": wrk["requests"] / (wrk["duration_us"] / 1e6),
        "p50_ms": wrk["p50_us"] / 1000,
        "p99_ms": wrk["p99_us"] / 1000,
        "cpu_cores": wrk["cpu_cores"],
        "peak_rss_mb": memory,
        "wrk_cpu": wrk["wrk_cpu"],
        "problems": problems,
    }


METRICS = [("rps", "req/s", ",.0f"), ("p50_ms", "p50 ms", ".2f"), ("p99_ms", "p99 ms", ".2f"),
           ("cpu_cores", "CPU cores", ".2f"), ("peak_rss_mb", "peak RSS MB", ",.0f")]


def summarise(runs):
    rows = []
    for scenario, *_ in SCENARIOS:
        for server in ("clot", "varnish"):
            mine = [r for r in runs if (r["scenario"], r["server"]) == (scenario, server)]
            good = [r for r in mine if "rps" in r]
            row = {"scenario": scenario, "server": server}
            for key, _, _ in METRICS:
                values = [r[key] for r in good]
                row[key] = values and {"median": statistics.median(values), "min": min(values), "max": max(values)}
            row["client_bound"] = any(r["wrk_cpu"] > 0.90 for r in good)
            row["failed_runs"] = sum(bool(r["problems"]) for r in mine)
            rows.append(row)
    return rows


def markdown(rows):
    head = ["scenario", "server", *[title for _, title, _ in METRICS], "flags"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for row in rows:
        cells = [row["scenario"], row["server"]]
        for key, _, spec in METRICS:
            v = row[key]
            cells.append(f"{v['median']:{spec}} ({v['min']:{spec}}–{v['max']:{spec}})" if v else "-")
        flags = ["client-bound"] if row["client_bound"] else []
        if row["failed_runs"]:
            flags.append(f"{row['failed_runs']} failed runs")
        cells.append(", ".join(flags))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def interrupted(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--seconds", type=int, default=10, help="length of each measured run")
    args = parser.parse_args()
    if args.rounds < 1 or args.seconds < 1:
        parser.error("--rounds and --seconds must be at least 1")
    if not os.access(CLOT_BIN, os.X_OK):
        parser.error(f"no Clot binary at {CLOT_BIN} (set CLOT_BIN)")
    for port in (ORIGIN_PORT, VARNISH_PORT, CLOT_PORT, CLOT_ADMIN_PORT):
        try:
            socket.create_server(("127.0.0.1", port)).close()
        except OSError as error:
            parser.error(f"port {port} is not free: {error}")

    signal.signal(signal.SIGTERM, interrupted)
    scripts = Path(tempfile.mkdtemp(prefix="clotbench-"))
    runs = []
    try:
        scripts.chmod(0o755)
        for name, size in {(s[1][1:], s[2]) for s in SCENARIOS}:
            (scripts / name).write_bytes(b"x" * size)
        (scripts / "wrk.lua").write_text(WRK_SCRIPT)
        for file in scripts.iterdir():
            file.chmod(0o644)
        origin = start_container("origin", "nginx:alpine",
                                 [f"{BENCH / 'nginx.conf'}:/etc/nginx/nginx.conf:ro", f"{scripts}:/srv:ro"])

        def origin_alive():
            if docker("inspect", "-f", "{{.State.Running}}", origin) != "true":
                sys.exit("the origin exited: " + docker("logs", "--tail", "20", origin))

        wait_listening(ORIGIN_PORT, origin_alive)
        servers = [Clot(), Varnish()]
        for round_ in range(args.rounds):
            for scenario in SCENARIOS:
                for server in servers[:: -1 if round_ % 2 else 1]:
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

    rows = summarise(runs)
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
