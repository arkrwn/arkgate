"""Finds what one proxy holds with a given share of a machine.

Runs on Linux as root, loopback only. Each profile is a control group with a
CPU quota and a memory limit, the same limits that a container gets. The proxy
runs on the first CPUs of the machine, the load generator and the upstream on
the others. Every request carries values that no earlier request had.

A rate holds when every request gets 200 and the p99 is at most 50 ms. After
that the proxy runs at half of it with attacks, and the policy changes every
ten seconds. A profile is enough when that ends without a lost request and
without the kernel stopping the process.

Usage: sizing.py <directory of the pinned CRS rule set> <profile>...
A profile is <rules: t0 or t1>:<CPUs>:<MiB>, for example t1:0.5:256.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time

import bench

GROUPS = pathlib.Path("/sys/fs/cgroup")
OUT = bench.ROOT / "reports" / "sizing"
LADDER = [50, 100, 200, 350, 500, 750, 1000, 1500, 2000, 3000, 4000, 6000, 8000]
STEP, STEADY = 8, 60


class Limited:
    """A proxy inside its own control group."""

    def __init__(self, tier, cpus, mib, app, name):
        self.tier, self.group = tier, GROUPS / name
        self.group.mkdir()
        (self.group / "cpu.max").write_text(f"{int(cpus * 100000)} 100000")
        (self.group / "memory.max").write_text(str(mib << 20))
        if (self.group / "memory.swap.max").exists():
            (self.group / "memory.swap.max").write_text("0")
        self.home = bench.WORK / name
        self.home.mkdir()
        shutil.copy(bench.WORK / "import.json", self.home / "import.json")
        self.port, self.metrics = bench.free_port(), bench.free_port()
        self.change(0)
        (self.home / "arkgate.kdl").write_text(
            f'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:{self.metrics}"\n'
            f'listener bind="127.0.0.1:{self.port}" mode="waf" fixed="app"\n'
            f'upstream name="app" address="127.0.0.1:{app.port}"\n')
        self.log = open(bench.WORK / f"{name}.txt", "w")
        own = range(max(1, round(cpus + 0.49)))

        def enter():
            (self.group / "cgroup.procs").write_text(str(os.getpid()))
            os.sched_setaffinity(0, own)

        self.began = time.monotonic()
        self.process = subprocess.Popen(
            [bench.BIN / "release" / "arkgate", "serve", "--role", "all", "arkgate.kdl"],
            cwd=self.home, stdout=subprocess.DEVNULL, stderr=self.log, preexec_fn=enter)

    def ready(self):
        """Seconds until the port answers, or nothing if it never does."""
        import socket
        while time.monotonic() - self.began < 120:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return round(time.monotonic() - self.began, 1)
            except OSError:
                if self.process.poll() is not None:
                    return None
                time.sleep(0.05)
        return None

    def change(self, number):
        text = bench.POLICY[self.tier].replace('route "all" {', f'''route "marker" {{
    match path="/marker-{number}"
    upstream "app"
    on-engine-error "fail-closed"
}}
route "all" {{''')
        new = self.home / "policy.tmp"
        new.write_text(text)
        new.replace(self.home / "policy.kdl")

    def mib(self, name):
        return round(int((self.group / name).read_text()) / (1 << 20))

    def killed(self):
        events = dict(line.split() for line in (self.group / "memory.events").read_text().splitlines())
        return int(events.get("oom_kill", 0))

    def stop(self):
        self.process.kill()
        self.process.wait()
        self.log.close()
        for _ in range(50):
            try:
                self.group.rmdir()
                return
            except OSError:
                time.sleep(0.1)


def good(result):
    return (result["statuses"].get("200", 0) == result["sent"] and not result["no_answer"]
            and not result["not_sent"] and result["p99_ms"] <= bench.P99_LIMIT_MS)


def measure(profile, number):
    tier, cpus, mib = profile.split(":")
    app = bench.upstream()
    proxy = Limited(tier, float(cpus), int(mib), app, f"arkgate-sizing-{number}")
    row = dict(profile=profile, start_s=proxy.ready(), held=0)
    try:
        if row["start_s"] is None:
            row["result"] = "does not start" + (", out of memory" if proxy.killed() else "")
            return row
        time.sleep(2)
        row["idle_mib"] = proxy.mib("memory.current")
        sent = number * 10_000_000
        for rate in LADDER:
            result = bench.load([proxy], rate, STEP, False, novel=True, first=sent)
            sent += rate * STEP
            row["last"] = dict(rate=rate, p99_ms=result["p99_ms"], statuses=result["statuses"])
            if not good(result) or proxy.process.poll() is not None:
                break
            row["held"] = rate
        if proxy.process.poll() is not None or not row["held"]:
            row["result"] = "out of memory" if proxy.killed() else "holds no tested rate"
            return row
        time.sleep(3)
        done = threading.Event()

        def changes():
            count = 0
            while not done.wait(10):
                count += 1
                proxy.change(count)

        thread = threading.Thread(target=changes, daemon=True)
        thread.start()
        result = bench.load([proxy], row["held"] // 2, STEADY, True, novel=True, first=sent)
        done.set()
        thread.join()
        # Without rules the requests that look like attacks are ordinary ones.
        stopped, passed = bench.blocked(result) if tier != "t0" else (0, 0)
        harmless = sum(n for kind, answers in result["kinds"].items() if not kind.startswith("attack-")
                       for status, n in answers.items() if status != "200")
        row.update(steady_rate=row["held"] // 2, steady_p99_ms=result["p99_ms"], lost=result["no_answer"],
                   refused=harmless, passed=passed, blocked=stopped, peak_mib=proxy.mib("memory.peak"))
        if proxy.killed() or proxy.process.poll() is not None:
            row["result"] = "out of memory"
        else:
            row["result"] = "ok" if not (result["no_answer"] or harmless or passed) else "refuses requests"
        return row
    finally:
        proxy.stop()
        app.stop()


def main():
    if os.geteuid() != 0 or not (GROUPS / "cgroup.controllers").exists():
        sys.exit("needs Linux with control groups version 2, as root")
    (GROUPS / "cgroup.subtree_control").write_text("+cpu +memory")
    shutil.rmtree(bench.WORK, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    bench.WORK.mkdir()
    OUT.mkdir(parents=True)
    with open(bench.WORK / "import.json", "w") as out:
        subprocess.run([bench.BIN / "release" / "arkgate", "import-crs"]
                       + sorted(str(p) for p in (bench.RULES / "rules").glob("*.conf")),
                       stdout=out, check=True)
    total, rows = os.cpu_count(), []
    for number, profile in enumerate(sys.argv[2:], 1):
        own = max(1, round(float(profile.split(":")[1]) + 0.49))
        if own >= total:
            sys.exit(f"{profile} leaves no CPU for the load generator")
        # Inherited by the load generator and the upstream.
        os.sched_setaffinity(0, range(own, total))
        rows.append(measure(profile, number))
        print(json.dumps(rows[-1]), flush=True)
        (OUT / "sizing.json").write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
