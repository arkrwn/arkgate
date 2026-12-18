"""Bounded benchmark on one machine, loopback only.

Runs the same synthetic load against the upstream directly, against
Arkgate and against a Coraza reverse proxy, for three rule tiers. Writes
raw results and a report. The numbers describe a short run on a shared
machine. They are not a sizing estimate and not a soak test.

Usage: bench.py <directory of the pinned CRS rule set> [--quick]
       bench.py --http2-only [--quick]
"""
import json
import os
import pathlib
import platform
import resource
import shutil
import subprocess
import sys
import time

HTTP2_ONLY = "--http2-only" in sys.argv
QUICK = "--quick" in sys.argv
ARGS = [arg for arg in sys.argv[1:] if arg not in ("--http2-only", "--quick")]
RULES = pathlib.Path(ARGS[0]).resolve() if ARGS else None
ROOT = pathlib.Path.cwd()
BIN = ROOT / "target"
OUT = ROOT / "reports" / ("bench-http2" if HTTP2_ONLY else "bench")
RAW = OUT / "raw"
WORK = ROOT / ("bench-work-http2" if HTTP2_ONLY else "bench-work")
RATES = [200, 500] if QUICK else [100, 300, 1000]
SECONDS = 4 if QUICK else 15
LADDER = [500, 1000] if QUICK else [200, 500, 1000, 2000, 4000, 8000]
P99_LIMIT_MS = 50.0

POLICY = {
    "t0": """schema-version 1
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
""",
    "t1": """schema-version 1
crs "import.json"
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    crs {
        max-bytes 65536
        max-inspect-time "2000ms"
        on-incomplete "block" status=400
    }
}
""",
}
POLICY["t2"] = POLICY["t1"].replace('    crs {', '''    rule "bench-deny" {
        when { header "x-bench-deny" exact="yes" }
        action "block" status=403 reason="BENCH_DENY"
    }
    rate-limit "per-client" {
        key "client-ip"
        limit 100000000 per="1m" burst=1000000
        scope "local"
        on-store-error "local"
        action "block" status=429 reason="BENCH_LIMIT"
    }
    crs {''')


def free_port():
    import socket
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_port(port, process):
    import socket
    for _ in range(600):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            if process.poll() is not None:
                sys.exit(f"a benchmark process exited early: {process.args}")
            time.sleep(0.05)
    sys.exit("a benchmark process did not start")


class Started:
    """A running process and the loopback port it serves."""

    def __init__(self, args, port, cwd=None):
        self.port = port
        self.log = open(WORK / f"log-{port}.txt", "w")
        self.process = subprocess.Popen(args, cwd=cwd, stdout=self.log, stderr=subprocess.STDOUT)
        wait_port(port, self.process)

    def usage(self):
        """Resident memory in KiB, CPU seconds and open descriptors, when the system shows them."""
        pid = self.process.pid
        out = subprocess.run(["ps", "-o", "rss=,cputime=", "-p", str(pid)],
                             capture_output=True, text=True).stdout.split()
        if len(out) < 2:
            return None
        parts = [float(p) for p in out[1].replace("-", ":").split(":")]
        cpu = sum(value * 60 ** power for power, value in enumerate(reversed(parts)))
        fds = pathlib.Path(f"/proc/{pid}/fd")
        return dict(rss_kib=int(out[0]), cpu_s=cpu,
                    fds=len(list(fds.iterdir())) if fds.exists() else None)

    def stop(self):
        self.process.kill()
        self.process.wait()
        self.log.close()


def upstream(prefix=()):
    port = free_port()
    return Started([*prefix, BIN / "bench", "upstream", "--addr", f"127.0.0.1:{port}"], port)


def arkgate(tier, app, prefix=()):
    port, metrics = free_port(), free_port()
    home = WORK / f"arkgate-{tier}-{port}"
    home.mkdir(parents=True)
    shutil.copy(WORK / "import.json", home / "import.json")
    (home / "policy.kdl").write_text(POLICY[tier])
    (home / "arkgate.kdl").write_text(
        f'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:{metrics}"\n'
        f'listener bind="127.0.0.1:{port}" mode="waf" fixed="app"\n'
        f'upstream name="app" address="127.0.0.1:{app.port}"\n')
    return Started([*prefix, BIN / "release" / "arkgate", "serve", "--role", "all", "arkgate.kdl"],
                   port, cwd=home)


def coraza(tier, app):
    port = free_port()
    return Started([BIN / "coraza-proxy", "--addr", f"127.0.0.1:{port}", "--tier", tier,
                    "--upstream", f"127.0.0.1:{app.port}", "--rules", str(RULES)], port)


def load(targets, rate, seconds, attacks, watch=None, novel=False, in_flight=None, connections=None, queue=True, first=0, prefix=(), scheme="http", http2=False, insecure=False):
    """Run the load generator. Sample `watch` once a second while it runs."""
    args = [*prefix, BIN / "bench", "load", "--targets", ",".join(f"127.0.0.1:{t.port}" for t in targets),
            "--rate", str(rate), "--seconds", str(seconds)]
    if attacks:
        args.append("--attacks")
    if novel:
        args += ["--novel", "--first", str(first)]
    if in_flight:
        args += ["--max-in-flight", str(in_flight)]
    if connections:
        args += ["--connections", str(connections)]
    if not queue:
        args.append("--queue=false")
    if scheme != "http":
        args += ["--scheme", scheme]
    if http2:
        args.append("--http2")
    if insecure:
        args.append("--insecure")
    print("load", *args[3:], file=sys.stderr, flush=True)
    process = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    samples = []
    before = watch.usage() if watch else None
    while process.poll() is None:
        time.sleep(1)
        if watch and (now := watch.usage()):
            samples.append(now)
    result = json.loads(process.stdout.read())
    if before and samples:
        result["target"] = dict(
            peak_rss_kib=max(s["rss_kib"] for s in samples),
            cpu_s=round(samples[-1]["cpu_s"] - before["cpu_s"], 2),
            fds_first=samples[0]["fds"], fds_last=samples[-1]["fds"],
            rss_first_kib=samples[0]["rss_kib"], rss_last_kib=samples[-1]["rss_kib"])
    return result


def seen(app):
    import urllib.request
    with urllib.request.urlopen(f"http://127.0.0.1:{app.port}/__seen", timeout=5) as response:
        return json.load(response)


def save(name, data):
    (RAW / f"{name}.json").write_text(json.dumps(data, indent=2))
    return data


def blocked(result):
    """Attack requests by outcome: answered 403, or anything else."""
    stopped = passed = 0
    for kind, statuses in result["kinds"].items():
        if kind.startswith("attack-"):
            stopped += statuses.get("403", 0)
            passed += sum(count for status, count in statuses.items() if status != "403")
    return stopped, passed


def isolated_overload():
    """Compare client and audit times with separate CPUs on Linux."""
    if not hasattr(os, "sched_getaffinity") or not shutil.which("taskset"):
        return
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 4:
        return
    proxy, clients = cpus[:-2], cpus[-2:]

    def pin(group):
        return ["taskset", "-c", ",".join(map(str, group))]

    def measure(name, target, log, rate, seconds, first):
        result = load([target], rate, seconds, False, target, True, 20000,
                      1000, False, first=first, prefix=pin(clients))
        # The audit clock starts at new_ctx. Report how many records
        # survived overload separately from the client's 503 count.
        durations = []
        for line in log:
            if "INSPECT_OVERLOAD" not in line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("status") == 503 and "INSPECT_OVERLOAD" in event["reasons"]:
                durations.append(event["total_us"])
        durations.sort()
        result["proxy_cpus"] = proxy
        result["client_cpus"] = clients
        result["overload_audit_count"] = len(durations)
        if durations:
            result["overload_audit_p99_ms"] = durations[int((len(durations) - 1) * .99)] / 1000
        for answer in result["answers"].values():
            assert answer["timed"] == answer["count"]
            assert answer["after_write_p99_ms"] <= answer["p99_ms"]
        return save("isolated-" + name, result)

    def series(steps):
        app = upstream(prefix=pin(clients))
        try:
            target = arkgate("t1", app, prefix=pin(proxy))
            try:
                first = 0
                with open(target.log.name) as log:
                    for name, rate, seconds in steps:
                        row = measure(name, target, log, rate, seconds, first)
                        first += row["sent"]
                return row
            finally:
                target.stop()
        finally:
            app.stop()

    held = 0
    for rate in LADDER:
        row = series([(f"ladder-{rate}", rate, 6)])
        if row["statuses"].get("200", 0) != row["sent"] or row["p99_ms"] > P99_LIMIT_MS:
            break
        held = rate
    if held:
        for trial in range(1, 4):
            # Keep the proxy running as the rate rises. Record cold start
            # separately so the overload step measures a busy listener.
            series([(f"start-{trial}", min(held, 1000), 5),
                    (f"normal-{trial}", held, 10),
                    (f"overload-{trial}", held * 4, 10)])


def arkgate_tls(app, http2):
    port, metrics = free_port(), free_port()
    protocol = "http2" if http2 else "http1"
    home = WORK / f"arkgate-{protocol}-{port}"
    home.mkdir(parents=True)
    shutil.copy(WORK / "cert.pem", home / "cert.pem")
    shutil.copy(WORK / "key.pem", home / "key.pem")
    (home / "policy.kdl").write_text(POLICY["t0"])
    settings = "http2=#true" if http2 else ""
    (home / "arkgate.kdl").write_text(
        f'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:{metrics}"\n'
        f'listener bind="127.0.0.1:{port}" mode="waf" fixed="app" cert="cert.pem" key="key.pem" {settings}\n'
        f'upstream name="app" address="127.0.0.1:{app.port}"\n')
    return Started([BIN / "release" / "arkgate", "serve", "arkgate.kdl"],
                   port, cwd=home)


def command_version(args):
    try:
        return subprocess.run(args, capture_output=True, text=True).stdout.strip().splitlines()[0]
    except (OSError, IndexError):
        return "unknown"


def http2_only():
    if RULES is not None:
        sys.exit("--http2-only does not take a CRS directory")
    made = subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256",
        "-days", "1", "-nodes", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-keyout", str(WORK / "key.pem"), "-out", str(WORK / "cert.pem"),
    ], capture_output=True)
    if made.returncode:
        sys.exit(made.stderr.decode())
    app = upstream()
    targets = []
    rows = []
    try:
        for http2 in (False, True):
            label = "http2" if http2 else "http1"
            targets.append((label, arkgate_tls(app, http2), http2))
        for index, rate in enumerate(RATES):
            order = targets if index % 2 == 0 else list(reversed(targets))
            for label, target, http2 in order:
                result = save(f"{label}-rate-{rate}",
                              load([target], rate, SECONDS, False, target,
                                   scheme="https", http2=http2, insecure=True))
                expected = "HTTP/2.0" if http2 else "HTTP/1.1"
                if result.get("protocols") != {expected: result["answered"]}:
                    raise RuntimeError(
                        f"{label} at {rate} negotiated {result.get('protocols')}, expected {expected}")
                rows.append((label, rate, result))
    finally:
        for _, target, _ in targets:
            target.stop()
        app.stop()

    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1 << 20)
    lines = [
        "# HTTP/1.1 and HTTP/2 bounded benchmark", "",
        "Paired T0 requests against identical Arkgate listeners on one shared machine.",
        "Order alternates at each rate. This is a short synthetic run, not a sizing",
        "estimate, a soak test, or evidence that one protocol is faster in production.", "",
        "## Environment", "",
        f"- Machine: {platform.platform()}, {os.cpu_count()} logical CPUs, {memory} MiB memory",
        f"- Commit: {command_version(['git', 'rev-parse', 'HEAD'])}",
        f"- {command_version(['rustc', '--version'])}, {command_version(['go', 'version'])}",
        f"- Load: {SECONDS} s per rate, rates {RATES}, open loop, loopback TLS only",
        "- Mix: the existing T0 mix, 70% GET, 20% POST 1 KiB, 8% POST 16 KiB, 2% POST 60 KiB JSON",
        "- Every answer is checked with Go's resp.Proto. Raw JSON is in `raw/`.", "",
        "| Protocol | Rate | Answered | No answer | Achieved RPS | p50 ms | p95 ms | p99 ms | Peak RSS MiB | CPU s |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for label, rate, result in rows:
        target = result.get("target", {})
        rss = f"{target['peak_rss_kib'] / 1024:.0f}" if target else ""
        lines.append(
            f"| {label} | {rate} | {result['answered']} | {result['no_answer']} | "
            f"{result['achieved_rps']:.2f} | {result['p50_ms']:.2f} | {result['p95_ms']:.2f} | "
            f"{result['p99_ms']:.2f} | {rss} | {target.get('cpu_s', '')} |")
    (OUT / "report.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def main():
    if not HTTP2_ONLY and RULES is None:
        sys.exit("usage: bench.py <directory of the pinned CRS rule set> [--quick]")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536) if hard > 0 else 65536, hard))
    shutil.rmtree(WORK, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    WORK.mkdir()
    RAW.mkdir(parents=True)
    if HTTP2_ONLY:
        http2_only()
        return
    with open(WORK / "import.json", "w") as out:
        subprocess.run([BIN / "release" / "arkgate", "import-crs"]
                       + sorted(str(p) for p in (RULES / "rules").glob("*.conf")),
                       stdout=out, check=True)
    imported = len(json.loads((WORK / "import.json").read_text())["program"]["rules"])

    if not QUICK:
        isolated_overload()
    rows, forwarding, capacity = [], [], []
    makers = [("direct", None, lambda tier, app: app, False)]
    for tier in ("t0", "t1", "t2"):
        makers.append(("arkgate", tier, arkgate, False))
        makers.append(("coraza", tier, coraza, False))
    # The same tier with values that no earlier request carried.
    makers.append(("arkgate", "t1", arkgate, True))
    makers.append(("coraza", "t1", coraza, True))
    for system, tier, make, novel in makers:
        app = upstream()
        target = make(tier, app)
        attacks = tier in ("t1", "t2")
        label = system if tier is None else f"{system}-{tier}" + ("-novel" if novel else "")
        for rate in RATES:
            result = save(f"{label}-rate-{rate}",
                          load([target], rate, SECONDS, attacks, target, novel))
            stopped, passed = blocked(result)
            rows.append((label, rate, result, stopped, passed))
        if attacks:
            reached = {k: v for k, v in seen(app).items() if k.startswith("attack-")}
            forwarding.append((label, sum(reached.values())))
        best = 0
        for rate in LADDER:
            result = save(f"{label}-ladder-{rate}",
                          load([target], rate, 6 if not QUICK else 3, False, None, novel))
            if result["no_answer"] or result["p99_ms"] > P99_LIMIT_MS or result["statuses"].get("200", 0) != result["sent"]:
                break
            best = rate
        capacity.append((label, best))
        if target is not app:
            target.stop()
        app.stop()

    # The remaining measurements are for Arkgate with the imported rules.
    app = upstream()
    target = arkgate("t1", app)
    top = max(rate for label, rate in capacity if label == "arkgate-t1") or LADDER[0]
    # Overload uses values the target has not seen and lets many requests
    # be in flight, so that the target is the one that has to refuse. The
    # connections are limited, as they are for a proxy behind an edge.
    # Without that a slow target makes the generator open a connection for
    # every request, and the accept queue decides the result.
    held = max(rate for label, rate in capacity if label == "arkgate-t1-novel") or LADDER[0]
    overload = save("arkgate-t1-overload",
                    load([target], held * 4, 4 if QUICK else 10, False, target, True, 20000, 1000, False))
    # The same with clients that wait for a connection until they time out.
    # Most of what they send is then too old to be answered in time.
    queued = save("arkgate-t1-overload-queued",
                  load([target], held * 4, 4 if QUICK else 10, False, target, True, 20000, 1000))
    recovery = save("arkgate-t1-recovery", load([target], RATES[0], 4 if QUICK else 8, False, target))
    stability = save("arkgate-t1-stability",
                     load([target], max(RATES[0], top // 2), 10 if QUICK else 90, True, target))
    idle = []
    for count in ([200] if QUICK else [1000, 5000]):
        base = target.usage()
        holder = subprocess.Popen([BIN / "bench", "idle", "--target", f"127.0.0.1:{target.port}",
                                   "--count", str(count), "--hold", "6s"],
                                  stdout=subprocess.PIPE, text=True)
        opened = int(holder.stdout.readline() or 0)
        time.sleep(2)
        held = target.usage()
        holder.wait()
        if base and held and opened:
            idle.append(dict(asked=count, opened=opened,
                             kib_per_connection=round((held["rss_kib"] - base["rss_kib"]) / opened, 2)))
    save("arkgate-t1-idle", idle)
    target.stop()
    scaling = []
    for replicas in ([1, 2] if QUICK else [1, 2, 4]):
        group = [arkgate("t1", app) for _ in range(replicas)]
        best = 0
        for rate in LADDER:
            result = save(f"arkgate-t1-replicas-{replicas}-{rate}",
                          load(group, rate, 3 if QUICK else 6, False))
            if result["no_answer"] or result["p99_ms"] > P99_LIMIT_MS:
                break
            best = rate
        scaling.append((replicas, best))
        for member in group:
            member.stop()
    app.stop()

    def version(args):
        try:
            return subprocess.run(args, capture_output=True, text=True).stdout.strip().splitlines()[0]
        except (OSError, IndexError):
            return "unknown"

    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1 << 20)
    lines = [
        "# Bounded benchmark", "",
        "A short run on one shared machine. Load generator, upstream, Arkgate and the Coraza",
        "reverse proxy share the same cores, so they compete for CPU. The numbers are not a",
        "sizing estimate, not a soak test, and say nothing about a production configuration.", "",
        "## Environment", "",
        f"- Machine: {platform.platform()}, {os.cpu_count()} logical CPUs, {memory} MiB memory",
        f"- Commit: {version(['git', 'rev-parse', 'HEAD'])}",
        f"- {version(['rustc', '--version'])}, {version(['go', 'version'])}",
        "- Reference: Coraza 3.8.1 behind the Go standard reverse proxy",
        f"- Rule set: CRS at the pinned revision. Arkgate runs the {imported} imported rules.",
        "  Coraza runs the full rule set at paranoia level 1, which is more work",
        f"- Load: open loop, constant arrival rate, {SECONDS} s per rate, latency from the scheduled send time",
        "- Mix (an assumption): 70% GET, 20% POST 1 KiB, 8% POST 16 KiB, 2% POST 60 KiB JSON.",
        "  Tiers T1 and T2 add 5% requests from the public CRS fixtures that must be blocked",
        "- Rows marked novel give every request JSON values and a query value that were never sent",
        "  before. Field names repeat. The other rows send the same bodies again and again, which",
        "  is the best case for anything the target remembers between requests",
        "- T0 has no rules. T1 has the CRS rules. T2 adds one custom rule, and for Arkgate one rate limit",
        "  that never triggers. Coraza has no equivalent rate limit",
        "", "## Latency at fixed rates", "",
        "| Target | Rate | Answered | No answer | p50 ms | p95 ms | p99 ms | Peak RSS MiB | CPU s | Attacks blocked | Attacks without a 403 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for label, rate, r, stopped, passed in rows:
        t = r.get("target", {})
        rss = f"{t['peak_rss_kib'] / 1024:.0f}" if t else ""
        lines.append(f"| {label} | {rate} | {r['answered']} | {r['no_answer']} | {r['p50_ms']:.2f} | "
                     f"{r['p95_ms']:.2f} | {r['p99_ms']:.2f} | {rss} | {t.get('cpu_s', '')} | {stopped} | {passed} |")
    lines += ["", "## Highest rate that held", "",
              f"The highest rate on the ladder {LADDER} with every request answered 200 and p99 under "
              f"{P99_LIMIT_MS:.0f} ms. Zero means the first step already failed.", "",
              "| Target | Requests per second |", "| --- | --- |"]
    lines += [f"| {label} | {best} |" for label, best in capacity]
    lines += ["", "## Blocked requests never reached the upstream", "",
              "Attack requests counted by the upstream itself. Each number must be zero.", "",
              "| Target | Attack requests seen by the upstream |", "| --- | --- |"]
    lines += [f"| {label} | {count} |" for label, count in forwarding]
    rec, st = recovery, stability
    lines += ["", "## Arkgate with the imported rules, one replica", ""]
    for name, r in (("clients that give up when every connection is in use", overload),
                    ("clients that wait for a connection for up to 2 s", queued)):
        lines.append(
            f"- Overload with new values at {r['rate']} requests per second for {r['seconds']} s, {name}: "
            f"{r['answered']} answered, {r['written_no_answer']} sent without an answer in 2 s, "
            f"{r['never_written']} never sent by the load generator. Time from sending to the answer: "
            f"p50 {r['after_write_p50_ms']:.1f} ms, p99 {r['after_write_p99_ms']:.1f} ms. "
            f"Answers by status: { {k: v['count'] for k, v in r['answers'].items()} }")
    lines += [
        f"- Recovery right after, at {rec['rate']} per second: p99 {rec['p99_ms']:.2f} ms, {rec['no_answer']} without an answer",
        f"- Stability sample, {st['seconds']} s at {st['rate']} per second: p99 {st['p99_ms']:.2f} ms, "
        f"resident memory {st['target']['rss_first_kib'] // 1024} MiB at the start and {st['target']['rss_last_kib'] // 1024} MiB at the end, "
        f"open descriptors {st['target']['fds_first']} and {st['target']['fds_last']}, peak requests in flight {st['peak_in_flight']}",
    ]
    lines += [f"- Idle connections: {i['opened']} of {i['asked']} opened, about {i['kib_per_connection']} KiB resident memory each"
              for i in idle]
    lines += ["", "## Replicas on the same machine", "",
              "Replicas share the cores with each other and with the load generator, so this shows",
              "whether adding replicas hurts, not how a cluster scales.", "",
              "| Replicas | Highest rate that held |", "| --- | --- |"]
    lines += [f"| {replicas} | {best} |" for replicas, best in scaling]
    (OUT / "report.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    leaked = [label for label, count in forwarding if count and label.startswith("arkgate")]
    if leaked:
        sys.exit(f"blocked requests reached the upstream: {leaked}")


if __name__ == "__main__":
    main()
