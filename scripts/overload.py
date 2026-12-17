"""What a proxy does when too much happens at once, on one machine, loopback only.

Part 1 sends twice the rate that the proxy can hold while its policy file
changes every two seconds: to a good policy, to a broken one and to one whose
embedded test fails. The bad ones have no rules, so an attack at the upstream
shows that one of them became active. Part 2 keeps unfinished TLS handshakes
and very slow clients open while normal clients connect. Part 3 stops the proxy
in the middle of the load.

The upstream counts what reaches it, so the result does not depend on what the
proxy says about itself. Needs Linux and openssl.

Usage: overload.py <directory of the pinned CRS rule set> <minutes of part 1> <CPUs for the proxy>
"""
import collections
import json
import os
import resource
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import bench

MINUTES, CPUS = float(sys.argv[2]), int(sys.argv[3])
CHANGE = 2
OUT = bench.ROOT / "reports" / "overload"
LADDER = [100, 200, 350, 500, 750, 1000, 1500, 2000, 3000, 4000, 6000]
MARK = '''rule "marker" {{
        when {{ path exact="/{0}" }}
        action "block" status=403 reason="MARKER"
    }}
'''
HALF_OPEN, SLOW = 300, 100


def pin(cpus):
    return ["taskset", "-c", ",".join(map(str, cpus))]


def marked(tier, name):
    text = bench.POLICY[tier]
    at = text.index('    on-engine-error "fail-closed"\n')
    return text[:at] + "    " + MARK.format(name) + text[at:]


def policy(kind, number):
    """Each policy blocks one path of its own, which shows whether it is active."""
    if kind == "good":
        return marked("t1", f"good-{number}")
    text = marked("t0", f"bad-{number}")
    if kind == "broken":
        return text + "route {"
    return text + 'test "never" {\n    request method="GET" path="/"\n    expect "block"\n}\n'


class Proxy(bench.Started):
    def __init__(self, app, name, cpus):
        self.home = bench.WORK / name
        self.home.mkdir()
        shutil.copy(bench.WORK / "import.json", self.home / "import.json")
        for file in ("tls.crt", "tls.key"):
            shutil.copy(bench.WORK / file, self.home / file)
        self.port, self.tls, self.metrics = (bench.free_port() for _ in range(3))
        self.write("good", 0)
        (self.home / "arkgate.kdl").write_text(
            f'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:{self.metrics}"\n'
            f'listener bind="127.0.0.1:{self.port}" mode="waf" fixed="app"\n'
            f'listener bind="127.0.0.1:{self.tls}" mode="waf" fixed="app" cert="tls.crt" key="tls.key"\n'
            f'upstream name="app" address="127.0.0.1:{app.port}"\n')
        self.audit, self.log = self.home / "audit.txt", open(self.home / "errors.txt", "w")
        with open(self.audit, "w") as out:
            self.process = subprocess.Popen(
                [*pin(cpus), bench.BIN / "release" / "arkgate", "serve", "arkgate.kdl"],
                cwd=self.home, stdout=out, stderr=self.log)
        bench.wait_port(self.port, self.process)
        bench.wait_port(self.tls, self.process)

    def write(self, kind, number):
        new = self.home / "policy.tmp"
        new.write_text(policy(kind, number))
        new.replace(self.home / "policy.kdl")

    def status(self, path):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as answer:
                return answer.status
        except urllib.error.HTTPError as answer:
            return answer.code
        except OSError:
            return 0


class Changes(threading.Thread):
    """Good, broken and failing policies in turn."""

    def __init__(self, proxy):
        super().__init__(daemon=True)
        self.proxy, self.done = proxy, threading.Event()
        self.count, self.slow, self.active, self.samples = collections.Counter(), [], 0, []

    def run(self):
        number = 0
        while not self.done.is_set():
            number += 1
            for kind in ("good", "broken", "failing"):
                self.proxy.write(kind, number)
                self.count[kind] += 1
                begun = time.monotonic()
                if kind == "good":
                    while self.proxy.status(f"/good-{number}") != 403 and time.monotonic() - begun < 60:
                        time.sleep(0.1)
                    self.slow.append(time.monotonic() - begun)
                else:
                    self.done.wait(CHANGE)
                    self.active += self.proxy.status(f"/bad-{number}") == 403
                    self.active += self.proxy.status(f"/good-{number}") not in (403, 503, 0)
                if usage := self.proxy.usage():
                    self.samples.append(usage)
                self.done.wait(max(0, CHANGE - (time.monotonic() - begun)))


def attacks(app):
    return sum(n for kind, n in bench.seen(app).items() if kind.startswith("attack-"))


def capacity(app, proxy, clients):
    """The highest rate with every request answered as it should be."""
    held, first = LADDER[0], 1_000_000
    for rate in LADDER:
        result = bench.load([proxy], rate, 6, False, novel=True, first=first, prefix=pin(clients))
        first += result["sent"]
        if result["statuses"].get("200", 0) != result["sent"] or result["p99_ms"] > 100:
            break
        held = rate
    return held


def handshakes(proxy):
    """Normal TLS clients next to many that never finish and many that are slow."""
    trust = ssl.create_default_context(cafile=str(bench.WORK / "tls.crt"))
    before = proxy.usage()
    held, slow, stop = [], [], threading.Event()
    for _ in range(HALF_OPEN):
        raw = socket.create_connection(("127.0.0.1", proxy.tls), timeout=5)
        # The start of a TLS record that promises more than it sends.
        raw.sendall(b"\x16\x03\x01\x02\x00\x01")
        held.append(raw)
    for _ in range(SLOW):
        raw = socket.create_connection(("127.0.0.1", proxy.tls), timeout=5)
        slow.append(trust.wrap_socket(raw, server_hostname="localhost"))

    def drip():
        text = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: " + b"a" * 4000
        for byte in text:
            if stop.wait(1):
                return
            for client in slow:
                try:
                    client.send(bytes([byte]))
                except OSError:
                    pass

    threading.Thread(target=drip, daemon=True).start()
    peak, answers, took, end = 0, collections.Counter(), [], time.monotonic() + 60
    while time.monotonic() < end:
        begun = time.monotonic()
        try:
            request = urllib.request.Request(f"https://localhost:{proxy.tls}/")
            with urllib.request.urlopen(request, timeout=5, context=trust) as answer:
                answers[answer.status] += 1
        except urllib.error.HTTPError as answer:
            answers[answer.code] += 1
        except OSError as error:
            answers[type(error).__name__] += 1
        took.append(time.monotonic() - begun)
        if len(took) % 20 == 0 and (usage := proxy.usage()):
            peak = max(peak, usage["fds"])
        time.sleep(0.02)

    def open_still(clients):
        count = 0
        for client in clients:
            client.settimeout(0.01)
            try:
                # The answer to a cut connection may still be in the buffer. It
                # counts as closed only after the end of the stream.
                while client.recv(4096) != b"":
                    pass
            except TimeoutError:
                count += 1
            except OSError:
                pass
        return count

    waiting = open_still(held), open_still(slow)
    stop.set()
    for client in held + slow:
        client.close()
    time.sleep(70)
    took.sort()
    return dict(answers=dict(answers), p99_ms=round(took[int(len(took) * .99)] * 1000, 1),
                fds_before=before["fds"], fds_peak=peak, fds_after=proxy.usage()["fds"],
                half_open_after_60_s=waiting[0], slow_after_60_s=waiting[1])


def stopped(app, proxy, rate, clients):
    """SIGTERM in the middle of the load."""
    generator = threading.Thread(target=lambda: bench.load(
        [proxy], rate, 12, True, novel=True, first=900_000_000, in_flight=20000,
        connections=1000, queue=False, prefix=pin(clients)), daemon=True)
    generator.start()
    time.sleep(6)
    begun = time.monotonic()
    proxy.process.send_signal(signal.SIGTERM)
    try:
        code = proxy.process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        code = None
    took = time.monotonic() - begun
    generator.join()
    lines = proxy.audit.read_text().splitlines()
    damaged = 0
    for line in lines[-2000:]:
        try:
            json.loads(line)
        except json.JSONDecodeError:
            damaged += 1
    return dict(exit=code, seconds=round(took, 1), audit_lines=len(lines), damaged=damaged)


def main():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536) if hard > 0 else 65536, hard))
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) <= CPUS:
        sys.exit("the load generator needs a CPU of its own")
    mine, clients = cpus[:CPUS], cpus[CPUS:]
    os.sched_setaffinity(0, clients)
    shutil.rmtree(bench.WORK, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    bench.WORK.mkdir()
    OUT.mkdir(parents=True)
    with open(bench.WORK / "import.json", "w") as out:
        subprocess.run([bench.BIN / "release" / "arkgate", "import-crs"]
                       + sorted(str(p) for p in (bench.RULES / "rules").glob("*.conf")),
                       stdout=out, check=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", "tls.key", "-out", "tls.crt"],
                   cwd=bench.WORK, check=True, capture_output=True)
    app = bench.upstream(prefix=pin(clients))
    proxy = Proxy(app, "overload", mine)
    held = capacity(app, proxy, clients)
    time.sleep(70)
    before = proxy.usage()

    changes = Changes(proxy)
    changes.start()
    parts, first = [], 100_000_000
    while sum(p["seconds"] for p in parts) < MINUTES * 60:
        result = bench.load([proxy], held * 2, 20, True, novel=True, first=first,
                            in_flight=20000, connections=1000, queue=False, prefix=pin(clients))
        first += result["sent"]
        result.pop("series", None)
        parts.append(result)
        if proxy.process.poll() is not None:
            break
    changes.done.set()
    changes.join(timeout=90)
    alive = proxy.process.poll() is None
    if not alive:
        sys.exit("the proxy ended under load: " + (proxy.home / "errors.txt").read_text()[-2000:])
    reached = attacks(app)
    time.sleep(70)
    after = proxy.usage()
    statuses = collections.Counter()
    for part in parts:
        statuses.update(part["statuses"])
    memory = [s["rss_kib"] // 1024 for s in changes.samples]

    tls = handshakes(proxy)
    end = stopped(app, proxy, held * 2, clients)
    reached_end = attacks(app)
    app.stop()

    half = len(memory) // 2
    checks = [
        ("No attack reached the upstream while policies changed", reached == 0),
        ("No bad policy became active, and no good one was lost", changes.active == 0),
        ("Every good policy became active within 30 s", max(changes.slow) < 30),
        ("Memory does not keep growing: the second half is at most 10% above the first",
         max(memory[half:]) <= max(memory[:half]) * 1.10),
        ("Descriptors come back 70 s after the load", after["fds"] <= before["fds"] + 10),
        ("Every normal TLS client got 200 next to unfinished and slow ones", set(tls["answers"]) == {200}),
        ("Descriptors of unfinished and slow TLS clients come back", tls["fds_after"] <= tls["fds_before"] + 10),
        ("A slow head is cut: no slow client is open after 60 s", tls["slow_after_60_s"] == 0),
        ("SIGTERM under load ends with 0 within 30 s", end["exit"] == 0 and end["seconds"] < 30),
        ("The audit log has no damaged line", end["audit_lines"] > 0 and end["damaged"] == 0),
        ("No attack reached the upstream while the proxy stopped", reached_end == 0),
    ]
    report = ["# Overload test", "", f"Proxy on {len(mine)} CPU, load and upstream on {len(clients)}. "
              f"Held rate {held}, load {held * 2} requests per second for {sum(p['seconds'] for p in parts)} s.", ""]
    report += [f"- {'PASS' if ok else 'FAIL'}. {text}" for text, ok in checks]
    report += ["", f"- Answers by status, 0 is none: {dict(statuses)}",
               f"- Attacks at the upstream: {reached}, after the stop {reached_end}",
               f"- Policies written: {dict(changes.count)}, slowest good one {max(changes.slow):.1f} s",
               f"- Highest memory: first half {max(memory[:half])} MiB, second half {max(memory[half:])} MiB",
               f"- Descriptors before {before['fds']}, after {after['fds']}",
               f"- TLS with {HALF_OPEN} unfinished handshakes and {SLOW} slow clients: {tls}",
               f"- SIGTERM: {end}"]
    (OUT / "report.md").write_text("\n".join(report) + "\n")
    print("\n".join(report))
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
