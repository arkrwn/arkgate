"""Soak test on one machine, loopback only.

Keeps one proxy with the imported rules under steady load: values that no
earlier request carried, requests that must be blocked, and a new policy every
few seconds. Fails when a request gets no answer or the wrong one, when a policy
does not become active, when memory still grows in the last quarter, or when
descriptors stay open after the load. The numbers describe one run on a shared machine.

What can leak here is tied to requests, connections and policies, not to the
clock. So the test packs many of them into minutes, and runs on several
machines at once with different values.

Usage: soak.py <directory of the pinned CRS rule set> <minutes> <requests per second> [number of the machine] [seconds between policies]
"""
import collections
import json
import os
import resource
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import bench

MINUTES, RATE = int(sys.argv[2]), int(sys.argv[3])
MACHINE = int(sys.argv[4]) if len(sys.argv) > 4 else 1
# Seconds between two policies.
CHANGE = float(sys.argv[5]) if len(sys.argv) > 5 else 5
# Seconds without load after each part, and at the end. The proxy closes a
# connection that nobody used for 60 seconds.
REST, IDLE = 5, 70
OUT = bench.ROOT / "reports" / "soak"
# One run of the load generator. It keeps every result until its end.
PART = max(1, MINUTES * 60 // 8)
MARK = '''rule "marker" {{
    when {{ path exact="/soak-{0}" }}
    action "block" status=403 reason="SOAK"
}}
route "all"'''


class Proxy(bench.Started):
    def __init__(self, app):
        self.home = bench.WORK / "soak"
        self.home.mkdir()
        shutil.copy(bench.WORK / "import.json", self.home / "import.json")
        self.port, self.metrics = bench.free_port(), bench.free_port()
        self.write(0)
        (self.home / "arkgate.kdl").write_text(
            f'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:{self.metrics}"\n'
            f'listener bind="127.0.0.1:{self.port}" mode="waf" fixed="app"\n'
            f'upstream name="app" address="127.0.0.1:{app.port}"\n')
        self.log = open(bench.WORK / "soak-errors.txt", "w")
        # The audit records of a run would fill the disk.
        self.process = subprocess.Popen(
            [bench.BIN / "release" / "arkgate", "serve", "--role", "all", "arkgate.kdl"],
            cwd=self.home, stdout=subprocess.DEVNULL, stderr=self.log)
        bench.wait_port(self.port, self.process)

    def write(self, number):
        new = self.home / "policy.tmp"
        new.write_text(bench.POLICY["t1"].replace('route "all"', MARK.format(number)))
        new.replace(self.home / "policy.kdl")

    def active(self, number):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/soak-{number}", timeout=5).close()
        except urllib.error.HTTPError as answer:
            return answer.code == 403
        except OSError:
            return False
        return False


class Watch(threading.Thread):
    """Samples the process and replaces the policy while the load runs."""

    def __init__(self, proxy):
        super().__init__(daemon=True)
        self.proxy, self.done = proxy, threading.Event()
        self.samples, self.reloads, self.missed = [], [], 0

    def run(self):
        started, number = time.monotonic(), 0
        while not self.done.wait(CHANGE):
            if usage := self.proxy.usage():
                self.samples.append(dict(usage, at=round(time.monotonic() - started)))
            number += 1
            self.proxy.write(number)
            begun = time.monotonic()
            while not self.proxy.active(number) and time.monotonic() - begun < 30:
                time.sleep(0.1)
            took = time.monotonic() - begun
            self.missed += took >= 30
            self.reloads.append(took)


def stolen():
    """Seconds in which the host of a virtual machine kept the CPU for others."""
    try:
        with open("/proc/stat") as stat:
            return int(stat.readline().split()[8]) / os.sysconf("SC_CLK_TCK")
    except OSError:
        return 0.0


def quarter(values, number):
    size = len(values) // 4
    return values[number * size:(number + 1) * size]


def main():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536) if hard > 0 else 65536, hard))
    shutil.rmtree(bench.WORK, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    bench.WORK.mkdir()
    OUT.mkdir(parents=True)
    with open(bench.WORK / "import.json", "w") as out:
        subprocess.run([bench.BIN / "release" / "arkgate", "import-crs"]
                       + sorted(str(p) for p in (bench.RULES / "rules").glob("*.conf")),
                       stdout=out, check=True)
    app = bench.upstream()
    proxy = Proxy(app)
    time.sleep(REST)
    before = proxy.usage()
    watch = Watch(proxy)
    watch.start()
    parts, rests, sent, offset = [], [], 0, MACHINE * 100_000_000
    while len(parts) < 8:
        taken = stolen()
        result = bench.load([proxy], RATE, PART, True, novel=True, first=offset + sent)
        sent += result["sent"]
        result.pop("series")
        result["stolen_s"] = round(stolen() - taken, 1)
        parts.append(result)
        (OUT / "parts.json").write_text(json.dumps(parts, indent=1))
        time.sleep(REST)
        rests.append(proxy.usage() or {"rss_kib": 0, "fds": 0})
        if proxy.process.poll() is not None:
            break
    watch.done.set()
    watch.join(timeout=60)
    (OUT / "samples.json").write_text(json.dumps(watch.samples))
    time.sleep(IDLE)
    alive = proxy.process.poll() is None
    after = proxy.usage() if alive else None
    if alive:
        with urllib.request.urlopen(f"http://127.0.0.1:{proxy.metrics}/metrics", timeout=5) as answer:
            (OUT / "metrics.txt").write_bytes(answer.read())
    reached = sum(n for kind, n in bench.seen(app).items() if kind.startswith("attack-"))
    proxy.stop()
    app.stop()

    unanswered = sum(p["no_answer"] for p in parts)
    stopped = sum(bench.blocked(p)[0] for p in parts)
    passed = sum(bench.blocked(p)[1] for p in parts)
    others = collections.Counter()
    for part in parts:
        for kind, answers in part["kinds"].items():
            if not kind.startswith("attack-"):
                others.update({status: n for status, n in answers.items() if status not in ("200", "0")})
    memory = [s["rss_kib"] / 1024 for s in watch.samples]
    files = [s["fds"] or 0 for s in watch.samples]
    middle = lambda values, number: statistics.median(quarter(values, number) or [0])
    p99 = [p["p99_ms"] for p in parts]
    checks = [
        ("The process survived", alive),
        ("Every request got an answer", unanswered == 0),
        ("Every harmless request got 200", not others),
        ("Every attack got 403 and none reached the upstream", stopped > 0 and passed == 0 and reached == 0),
        ("Every policy became active", bool(watch.reloads) and watch.missed == 0),
        ("Memory is flat: the last quarter is at most 5% above the third",
         middle(memory, 3) <= middle(memory, 2) * 1.05),
        (f"Descriptors come back: {IDLE} s after the load at most 10 more than before it",
         alive and (after["fds"] or 0) <= (before["fds"] or 0) + 10),
    ]
    lines = ["# Soak test", "",
             f"Machine {MACHINE}, {len(parts) * PART / 60:.3g} minutes at {RATE} requests per second, {sent} requests. "
             "One proxy with the imported CRS rules shares the machine with the load generator and the upstream.", ""]
    lines += [f"- {'PASS' if ok else 'FAIL'}. {text}" for text, ok in checks]
    lines += ["", "| Measure | First quarter | Second | Third | Last |", "| --- | --- | --- | --- | --- |"]
    for name, values in (("Resident memory, median MiB", memory), ("Open descriptors, median", files),
                         ("p99 latency, median ms", p99)):
        lines.append(f"| {name} | " + " | ".join(f"{middle(values, n):.1f}" for n in range(4)) + " |")
    lines += ["", f"- Without an answer: {unanswered}. Never sent by the load generator: {sum(p['not_sent'] for p in parts)}",
              f"- Attacks blocked: {stopped}, not blocked: {passed}, seen by the upstream: {reached}",
              f"- Harmless requests with another status: {dict(others) or 'none'}",
              f"- Descriptors {REST} s after each part: {', '.join(str(r['fds'] or 0) for r in rests)}",
              f"- Descriptors before the load: {before['fds']}, {IDLE} s after it: {after and after['fds']}",
              f"- Resident memory {REST} s after each part, MiB: {', '.join(str(r['rss_kib'] // 1024) for r in rests)}",
              f"- Policies replaced: {len(watch.reloads)}, slowest {max(watch.reloads, default=0):.1f} s until active",
              f"- Highest resident memory: {max(memory, default=0):.1f} MiB",
              f"- p99 of each part, ms: {', '.join(format(p, '.0f') for p in p99)}",
              f"- CPU seconds that the host took away in each part: {', '.join(str(p['stolen_s']) for p in parts)}",
              f"- Slowest part: p99 {max(p99):.1f} ms, slowest answer {max(p['max_ms'] for p in parts):.0f} ms", ""]
    (OUT / "report.md").write_text("\n".join(lines))
    print("\n".join(lines))
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
