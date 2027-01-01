"""Comparison benchmark on one machine, loopback only, or the programs
of it served for a client on another machine.

Sends the same synthetic load through Arkgate and through open source
proxies and firewalls, one at a time, and writes what each did. Two groups:

  plain   no rules: the upstream alone, Arkgate, NGINX, a minimal Pingora
          proxy, KrakenD CE and the Go standard reverse proxy
  waf     the Core Rule Set at paranoia level 1: Arkgate with the rules it
          imports, Coraza behind the Go reverse proxy, and ModSecurity 3 in
          NGINX

Every run is short and every process shares the CPUs of one machine with the
load generator and the upstream. The numbers say how the programs behaved
here, on this load. They are not a sizing estimate.

Usage: compare.py <directory of the pinned CRS rule set> [--quick] [--rounds N] [--only name,name]
       compare.py <directory of the pinned CRS rule set> --serve [first port] [--only name,name]

With --serve nothing is measured here. Every program starts once, in front
of one upstream, on its own port from the first port on, 19000 without one.
They listen on the private address that the machine uses to reach other
machines, or on the one of --bind, and run until the script is stopped.
scripts/compare-remote.py then asks them from another machine. Use it only
where nothing but an ingress of your own reaches these ports: the programs
have no protection of their own here. Arkgate refuses a listener without
mutual TLS on a public address and on every address at once, so the
address has to be a private one.

Needs target/release/arkgate, target/bench, target/coraza-proxy and
target/pingora-plain, and on the PATH or in target: nginx with the
ModSecurity module, and krakend. A program that is missing is left out and
named in the report.
"""
import json
import os
import pathlib
import platform
import resource
import shutil
import statistics
import subprocess
import sys
import time
import urllib.request

QUICK = "--quick" in sys.argv
SERVE = "--serve" in sys.argv


def option(name, default):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


def own_address():
    """The address that this machine uses to reach other machines. Nothing
    is sent: a UDP socket only asks the system for the way."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        except OSError:
            return "127.0.0.1"


# Where the programs listen. Loopback for a measurement on this machine.
BIND = option("--bind", own_address()) if SERVE else "127.0.0.1"
ROUNDS = int(option("--rounds", 1 if QUICK else 3))
ONLY = set(filter(None, option("--only", "").split(",")))
ARGS = [arg for index, arg in enumerate(sys.argv[1:], 1)
        if not arg.startswith("--") and sys.argv[index - 1] not in ("--rounds", "--only", "--bind")]
RULES = pathlib.Path(ARGS[0]).resolve() if ARGS else None
# The ports that --serve gives out, in the order in which the programs start.
FIXED = iter(range(int(ARGS[1]) if SERVE and len(ARGS) > 1 else 19000, 65536))
ROOT = pathlib.Path.cwd()
BIN = ROOT / "target"
OUT = ROOT / "reports" / "compare"
RAW = OUT / "raw"
WORK = ROOT / "compare-work"
P99_LIMIT_MS = 50.0
# Seconds of load that are not measured, before every part.
WARM = 2 if QUICK else 10
# The kinds of the light mix: no body, and a body of 1 KiB.
LIGHT = "get,post-1k"
GROUPS = {
    "plain": dict(rates=[500] if QUICK else [1000, 5000, 10000], seconds=3 if QUICK else 20,
                  ladder=[1000, 2000] if QUICK else [2000, 4000, 8000, 12000, 16000, 24000, 32000]),
    "waf": dict(rates=[50] if QUICK else [50, 500], seconds=3 if QUICK else 20,
                ladder=[25, 50] if QUICK else [25, 50, 100, 200, 500, 1000, 2000, 3000, 4000, 6000, 8000],
                light=[100, 200] if QUICK else [100, 200, 500, 1000, 2000, 4000, 8000, 12000, 16000],
                bare=[100, 200] if QUICK else [100, 200, 500, 1000, 2000, 4000, 8000, 12000, 16000],
                # One request at a time, more or less: what each kind costs
                # when nothing else is waiting.
                gentle=(10, 3) if QUICK else (20, 20)),
}
STEP = 3 if QUICK else 10
# With eight CPUs or more, the program has four of them to itself, and the
# upstream and the load generator have two each. Then the three do not take
# time from each other and the numbers say what the program does with four
# CPUs. With fewer, all share all, and the report says so.
CPUS = sorted(os.sched_getaffinity(0))
PINNED = len(CPUS) >= 8
CORES = dict(program=set(CPUS[:4]), upstream=set(CPUS[4:6]), load=set(CPUS[6:8])) if PINNED else {}
TICKS = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")
# The connector that was built for this run, or the one of the distribution.
MODULE = next((path for path in (BIN / "ngx_http_modsecurity_module.so",
                                 pathlib.Path("/usr/lib/nginx/modules/ngx_http_modsecurity_module.so")) if path.is_file()),
              BIN / "ngx_http_modsecurity_module.so")

ARKGATE_POLICY = {
    "plain": """schema-version 1
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
""",
    "waf": """schema-version 1
crs "import.json"
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    crs {
        max-bytes 131072
        max-inspect-time "2000ms"
        on-incomplete "block" status=400
    }
}
""",
}

# The directives of the two engines that read the rule language of
# ModSecurity. The same text for both, and the same as tools/coraza-diff/proxy.
SECLANG = """SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 131072
SecResponseBodyAccess Off
SecAuditEngine Off
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
Include {rules}/crs-setup.conf.example
Include {rules}/rules/*.conf
"""

NGINX = """worker_processes {workers};
worker_rlimit_nofile 65536;
pid {home}/nginx.pid;
error_log {home}/error.log warn;
{module}
events {{ worker_connections 16384; }}
http {{
    access_log {access};
    client_body_temp_path {home}/body;
    proxy_temp_path {home}/proxy;
    fastcgi_temp_path {home}/fastcgi;
    uwsgi_temp_path {home}/uwsgi;
    scgi_temp_path {home}/scgi;
    client_max_body_size 1m;
    client_body_buffer_size 128k;
    upstream app {{
        server 127.0.0.1:{app};
        keepalive 1024;
    }}
    server {{
        listen {bind}:{port} backlog=4096;
        {waf}
        location / {{
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
        }}
    }}
}}
"""


def free_port():
    import socket
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def listen_port():
    """The port that a program serves: the next fixed one with --serve."""
    return next(FIXED) if SERVE else free_port()


def fresh(name, serial=[0]):
    """A new directory under the work directory. The system gives a port a
    second time, so the port cannot be the whole name."""
    serial[0] += 1
    home = WORK / f"{name}-{serial[0]}"
    home.mkdir(parents=True)
    return home


def on(part):
    """Runs in the new process before the program: stay on the CPUs of this part."""
    cores = CORES.get(part)
    return (lambda: os.sched_setaffinity(0, cores)) if cores else None


def wait_port(port, process, host):
    import socket
    for _ in range(1200):
        try:
            socket.create_connection((host, port), timeout=1).close()
            return
        except OSError:
            if process.poll() is not None:
                raise RuntimeError(f"exited early: {' '.join(map(str, process.args))}")
            time.sleep(0.05)
    raise RuntimeError("did not start")


def tree(pid):
    """The process and everything it started, from /proc."""
    children = {}
    for entry in pathlib.Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            except OSError:
                continue
            children.setdefault(int(fields[1]), []).append(int(entry.name))
    found, queue = [], [pid]
    while queue:
        now = queue.pop()
        found.append(now)
        queue += children.get(now, [])
    return found


class Started:
    """A running program and the loopback port it serves."""

    def __init__(self, name, args, port, cwd=None, part="program", host=None):
        self.name, self.port = name, port
        self.log = open(fresh(f"log-{name}") / "output.txt", "w")
        self.process = subprocess.Popen([str(a) for a in args], cwd=cwd, stdout=self.log, stderr=subprocess.STDOUT,
                                        preexec_fn=on(part))
        try:
            wait_port(port, self.process, host or BIND)
        except RuntimeError:
            self.stop()
            raise

    def usage(self):
        """CPU seconds and resident memory in KiB of the program and its workers."""
        cpu = rss = 0
        for pid in tree(self.process.pid):
            try:
                fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
                cpu += int(fields[11]) + int(fields[12])
                rss += int(fields[21]) * PAGE // 1024
            except (OSError, IndexError):
                continue
        return dict(cpu_s=cpu / TICKS, rss_kib=rss)

    def stop(self):
        for pid in reversed(tree(self.process.pid)):
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        self.process.wait()
        self.log.close()


def find(name):
    for candidate in (BIN / name, BIN / "release" / name):
        if candidate.is_file():
            return candidate
    found = shutil.which(name) or shutil.which(name, path="/usr/sbin:/usr/local/sbin:/usr/local/bin")
    return pathlib.Path(found) if found else None


def version(args):
    try:
        done = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=20)
        lines = (done.stdout + done.stderr).strip().splitlines()
        return lines[0] if lines else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def upstream(outside=False):
    """The constant upstream, on loopback for the programs. With `outside`
    it is one that a client on another machine asks without a program."""
    host, port = (BIND, listen_port()) if outside else ("127.0.0.1", free_port())
    return Started("upstream", [BIN / "bench", "upstream", "--addr", f"{host}:{port}"], port, part="upstream",
                   host=host)


def arkgate(group, app):
    port, metrics = listen_port(), free_port()
    home = fresh(f"arkgate-{group}")
    if group == "waf":
        shutil.copy(WORK / "import.json", home / "import.json")
    (home / "policy.kdl").write_text(ARKGATE_POLICY[group])
    (home / "arkgate.kdl").write_text(
        f'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:{metrics}"\n'
        f'listener bind="{BIND}:{port}" mode="waf" fixed="app"\n'
        f'upstream name="app" address="127.0.0.1:{app.port}"\n')
    return Started("arkgate", [BIN / "release" / "arkgate", "serve", "--role", "all", "arkgate.kdl"], port, cwd=home)


def nginx(app, access="on", waf=False):
    port = listen_port()
    home = fresh("nginx")
    module = directive = ""
    if waf:
        (home / "modsecurity.conf").write_text(SECLANG.format(rules=RULES))
        module = f"load_module {MODULE};"
        directive = f"modsecurity on;\n        modsecurity_rules_file {home}/modsecurity.conf;"
    (home / "nginx.conf").write_text(NGINX.format(
        home=home, app=app.port, port=port, bind=BIND, module=module, waf=directive,
        # NGINX counts the CPUs of the machine, not the ones it may use.
        workers=len(CORES["program"]) if PINNED else "auto",
        access=f"{home}/access.log" if access == "on" else "off"))
    return Started("nginx", [find("nginx"), "-c", home / "nginx.conf", "-p", home, "-g", "daemon off;"], port)


def pingora(app):
    port = listen_port()
    return Started("pingora", [BIN / "pingora-plain", f"{BIND}:{port}", f"127.0.0.1:{app.port}"], port)


def krakend(app):
    port = listen_port()
    home = fresh("krakend")
    backend = dict(url_pattern="/api/items", encoding="no-op", host=[f"http://127.0.0.1:{app.port}"])
    endpoint = dict(endpoint="/api/items", output_encoding="no-op", input_query_strings=["*"], input_headers=["*"])
    (home / "krakend.json").write_text(json.dumps({
        # Version 4 is the file format of KrakenD 3.
        "version": 4, "port": port, "listen_ip": BIND, "timeout": "3s",
        "endpoints": [{**endpoint, "method": method, "backend": [{**backend, "method": method}]}
                      for method in ("GET", "POST")],
    }, indent=2))
    return Started("krakend", [find("krakend"), "run", "-c", home / "krakend.json"], port)


def go_proxy(group, app):
    port = listen_port()
    tier = "t1" if group == "waf" else "t0"
    return Started("coraza" if group == "waf" else "go", [
        BIN / "coraza-proxy", "--addr", f"{BIND}:{port}", "--tier", tier,
        "--upstream", f"127.0.0.1:{app.port}", "--rules", str(RULES)], port)


# Name, group, how to start it in front of the upstream, what has to exist,
# and whether every request carries values that no earlier one carried.
# With the rules they do: Arkgate remembers values that it found clean, so
# a load that repeats its bodies would measure that memory and not the
# rules. One more row shows Arkgate with repeated bodies, to say how much
# that memory is worth.
SUBJECTS = [
    ("direct", "plain", lambda app: app, [], False),
    ("arkgate", "plain", lambda app: arkgate("plain", app), ["release/arkgate"], False),
    ("nginx", "plain", lambda app: nginx(app), ["nginx"], False),
    ("nginx-no-log", "plain", lambda app: nginx(app, access="off"), ["nginx"], False),
    ("pingora", "plain", pingora, ["pingora-plain"], False),
    ("krakend", "plain", krakend, ["krakend"], False),
    ("go-proxy", "plain", lambda app: go_proxy("plain", app), ["coraza-proxy"], False),
    ("arkgate-crs", "waf", lambda app: arkgate("waf", app), ["release/arkgate"], True),
    ("coraza-crs", "waf", lambda app: go_proxy("waf", app), ["coraza-proxy"], True),
    ("modsecurity-crs", "waf", lambda app: nginx(app, waf=True), ["nginx", str(MODULE)], True),
    ("arkgate-crs-repeated", "waf", lambda app: arkgate("waf", app), ["release/arkgate"], False),
]


def missing(needs):
    return [need for need in needs
            if not (pathlib.Path(need).is_file() if need.startswith("/") else (BIN / need).is_file() or find(need))]


def load(target, rate, seconds, attacks=False, watch=None, kinds=None, timeout=None, novel=None):
    args = [BIN / "bench", "load", "--targets", f"127.0.0.1:{target.port}", "--rate", str(rate),
            "--seconds", str(seconds), "--max-in-flight", "20000"]
    if attacks:
        args.append("--attacks")
    if novel is not None:
        # Values that no earlier request of this program carried.
        args += ["--novel", "--first", str(novel)]
    if kinds:
        args += ["--kinds", kinds]
    if timeout:
        args += ["--timeout", timeout]
    before = watch.usage() if watch else None
    process = subprocess.Popen([str(a) for a in args], stdout=subprocess.PIPE, text=True, preexec_fn=on("load"))
    peak = 0
    while process.poll() is None:
        time.sleep(0.5)
        if watch:
            peak = max(peak, watch.usage()["rss_kib"])
    result = json.loads(process.stdout.read())
    result.pop("series", None)
    if watch:
        after = watch.usage()
        result["target"] = dict(cpu_s=round(after["cpu_s"] - before["cpu_s"], 3), peak_rss_kib=peak)
    return result


def seen(app):
    with urllib.request.urlopen(f"http://127.0.0.1:{app.port}/__seen", timeout=5) as response:
        return json.load(response)


def held(result):
    return not result["no_answer"] and result["p99_ms"] <= P99_LIMIT_MS and result["statuses"].get("200", 0) == result["sent"]


def testkit(target):
    """The attack and harmless cases of the test kit: how many requests got the answer that the case expects."""
    counts = {}
    for case, wanted in (("sqli", "blocked"), ("xss", "blocked"), ("other-attacks", "blocked"), ("harmless", "passed")):
        done = subprocess.run([sys.executable, ROOT / "testkit/test.py", "-port", str(target.port), "-feature", case,
                               "-timeout", "30"], capture_output=True, text=True)
        good = sum(1 for line in done.stdout.splitlines() if line.startswith("  ok  "))
        bad = [line.strip() for line in done.stdout.splitlines() if line.startswith("  FAIL")]
        counts[case] = dict(expected=wanted, as_expected=good, other=len(bad), which=bad)
    return counts


class Running:
    """A new upstream and a new copy of the program in front of it, for one
    part of the measurement. What an overload left behind in one part is
    gone in the next."""

    def __init__(self, make, novel):
        self.make, self.novel, self.sent = make, novel, 0

    def load(self, rate, seconds, measured=True, **options):
        result = load(self.target, rate, seconds, watch=self.watch if measured else None,
                      novel=self.sent if self.novel else None, **options)
        self.sent += rate * seconds
        return result

    def __enter__(self):
        self.app = upstream()
        try:
            self.target = self.make(self.app)
        except Exception:
            self.app.stop()
            raise
        self.watch = None if self.target is self.app else self.target
        return self

    def __exit__(self, *_error):
        if self.target is not self.app:
            self.target.stop()
        self.app.stop()


def climb(name, number, make, novel, steps, label, kinds=None):
    """The highest step of a ladder that held, and what every step did."""
    best, seen_steps = 0, []
    with Running(make, novel) as now:
        now.load(steps[0], WARM, measured=False, kinds=kinds)
        for rate in steps:
            result = now.load(rate, STEP, kinds=kinds)
            (RAW / f"{name}-r{number}-{label}-{rate}.json").write_text(json.dumps(result, indent=1))
            seen_steps.append(dict(rate=rate, held=held(result), p99_ms=result["p99_ms"], no_answer=result["no_answer"],
                                   achieved_rps=round(result["achieved_rps"], 1)))
            if not held(result):
                break
            best = rate
    return best, seen_steps


def measure(name, group, make, novel, number):
    settings = GROUPS[group]
    waf = group == "waf"
    runs = dict(name=name, group=group, round=number, novel=novel, rates=[])
    if waf and number == 1:
        with Running(make, novel) as now:
            runs["testkit"] = testkit(now.target)
    if waf:
        rate, seconds = settings["gentle"]
        with Running(make, novel) as now:
            now.load(rate, WARM, measured=False, attacks=True, timeout="30s")
            result = now.load(rate, seconds, attacks=True, timeout="30s")
            (RAW / f"{name}-r{number}-gentle-{rate}.json").write_text(json.dumps(result, indent=1))
            runs["gentle"] = result
    with Running(make, novel) as now:
        now.load(settings["rates"][0], WARM, measured=False, attacks=waf)
        for rate in settings["rates"]:
            result = now.load(rate, settings["seconds"], attacks=waf)
            (RAW / f"{name}-r{number}-rate-{rate}.json").write_text(json.dumps(result, indent=1))
            runs["rates"].append(result)
        if waf:
            # Counted by the upstream itself, over the warm-up and the rates.
            runs["attacks_forwarded"] = sum(count for kind, count in seen(now.app).items() if kind.startswith("attack-"))
    runs["highest_rate_held"], runs["ladder"] = climb(name, number, make, novel, settings["ladder"], "ladder")
    if waf:
        runs["highest_light_rate_held"], runs["light"] = climb(name, number, make, novel, settings["light"], "light", LIGHT)
        runs["highest_bare_rate_held"], runs["bare"] = climb(name, number, make, novel, settings["bare"], "bare", "get")
    return runs


def middle(values):
    values = [value for value in values if value is not None]
    return (round(statistics.median(values), 3), round(min(values), 3), round(max(values), 3)) if values else None


def summarize(all_runs):
    rows = {}
    for run in all_runs:
        rows.setdefault(run["name"], []).append(run)
    summary = []
    for name, runs in rows.items():
        entry = dict(name=name, group=runs[0]["group"], rounds=len(runs),
                     highest_rate_held=middle([run["highest_rate_held"] for run in runs]), rates={},
                     # For each ladder and each round, the step that did not
                     # hold, or nothing when the program held the last one.
                     stopped={label: [next((step for step in run[label] if not step["held"]), None) for run in runs]
                              for label in ("ladder", "light", "bare") if label in runs[0]})
        for index, first in enumerate(runs[0]["rates"]):
            same = [run["rates"][index] for run in runs]
            answered = [result["answered"] for result in same]
            cpu = [result.get("target", {}).get("cpu_s") for result in same]
            entry["rates"][str(first["rate"])] = dict(
                p50_ms=middle([result["p50_ms"] for result in same]),
                p99_ms=middle([result["p99_ms"] for result in same]),
                answered=middle(answered),
                no_answer=sum(result["no_answer"] for result in same),
                statuses={status: sum(result["statuses"].get(status, 0) for result in same)
                          for status in sorted({status for result in same for status in result["statuses"]})},
                cpu_ms_per_request=middle([1000 * c / a for c, a in zip(cpu, answered) if c is not None and a]),
                peak_rss_mib=middle([result["target"]["peak_rss_kib"] / 1024 for result in same if "target" in result]),
                attacks=({kind: {status: sum(result["kinds"].get(kind, {}).get(status, 0) for result in same)
                                 for status in sorted({s for result in same for s in result["kinds"].get(kind, {})})}
                          for kind in sorted({k for result in same for k in result["kinds"] if k.startswith("attack-")})}))
        if runs[0]["group"] == "waf":
            entry["attacks_forwarded"] = sum(run.get("attacks_forwarded", 0) for run in runs)
            entry["testkit"] = next((run["testkit"] for run in runs if "testkit" in run), None)
            entry["highest_light_rate_held"] = middle([run["highest_light_rate_held"] for run in runs])
            entry["highest_bare_rate_held"] = middle([run["highest_bare_rate_held"] for run in runs])
            gentle = [run["gentle"] for run in runs]
            entry["gentle"] = dict(
                rate=gentle[0]["rate"],
                cpu_ms_per_request=middle([1000 * result["target"]["cpu_s"] / result["answered"]
                                           for result in gentle if result["answered"]]),
                kinds={kind: dict(sent=sum(result["by_kind"][kind]["sent"] for result in gentle),
                                  answered=sum(result["by_kind"][kind]["answered"] for result in gentle),
                                  p50_ms=middle([result["by_kind"][kind]["p50_ms"] for result in gentle
                                                 if result["by_kind"][kind]["answered"]]),
                                  p99_ms=middle([result["by_kind"][kind]["p99_ms"] for result in gentle
                                                 if result["by_kind"][kind]["answered"]]),
                                  statuses={status: sum(result["kinds"][kind].get(status, 0) for result in gentle)
                                            for status in sorted({s for result in gentle for s in result["kinds"][kind]})})
                       for kind in sorted(gentle[0]["by_kind"])})
        summary.append(entry)
    return summary


def cell(value, digits=2):
    if value is None:
        return "n/a"
    med, low, high = value
    return f"{med:.{digits}f} ({low:.{digits}f} to {high:.{digits}f})"


def report(summary, machine, left_out):
    lines = ["# Comparison benchmark", "", "Median of the rounds, with the lowest and the highest round in brackets.", ""]
    lines += [f"- {key}: {value}" for key, value in machine.items()] + [""]
    for group, title in (("plain", "No rules"), ("waf", "Core Rule Set, paranoia level 1")):
        entries = [entry for entry in summary if entry["group"] == group]
        if not entries:
            continue
        lines += [f"## {title}", ""]
        for rate in GROUPS[group]["rates"]:
            lines += [f"### {rate} requests per second", "",
                      "| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |",
                      "| --- | ---: | ---: | ---: | ---: | ---: |"]
            for entry in entries:
                at = entry["rates"].get(str(rate))
                if at:
                    lines.append(f"| {entry['name']} | {cell(at['p50_ms'], 3)} | {cell(at['p99_ms'], 3)} | {at['no_answer']} | "
                                 f"{cell(at['cpu_ms_per_request'], 4)} | {cell(at['peak_rss_mib'], 1)} |")
            lines.append("")
        ladders = [("ladder", "highest_rate_held", "Whole mix")]
        if group == "waf":
            ladders += [("light", "highest_light_rate_held", f"Kinds {LIGHT}"), ("bare", "highest_bare_rate_held", "Kind get")]
        lines += ["### Highest rate that held", "",
                  f"A step of {STEP} seconds holds when every request is answered with 200 and p99 is at most "
                  f"{P99_LIMIT_MS:.0f} ms. Zero means that the first step did not hold.", ""]
        lines += [f"- {title}: the steps {', '.join(map(str, GROUPS[group][label]))}" for label, _key, title in ladders]
        lines += ["", "| Program | " + " | ".join(title for _label, _key, title in ladders) + " |",
                  "| --- | " + " | ".join("---:" for _ in ladders) + " |"]
        lines += [f"| {entry['name']} | " + " | ".join(cell(entry[key], 0) for _label, key, _title in ladders) + " |"
                  for entry in entries]
        lines += ["", "The step that did not hold, for each round: its rate, its p99 and the requests without an answer.", "",
                  "| Program | " + " | ".join(title for _label, _key, title in ladders) + " |",
                  "| --- | " + " | ".join("---" for _ in ladders) + " |"]
        for entry in entries:
            cells = []
            for label, _key, _title in ladders:
                cells.append(", ".join(
                    "held all" if step is None else f"{step['rate']}: {step['p99_ms']:.0f} ms, {step['no_answer']}"
                    for step in entry["stopped"][label]))
            lines.append(f"| {entry['name']} | " + " | ".join(cells) + " |")
        lines.append("")
        if group == "waf":
            rate = GROUPS[group]["gentle"][0]
            lines += [f"### What one request costs, by kind, at {rate} requests per second", "",
                      "The client waits up to 30 seconds here, so a slow answer is still an answer.", "",
                      "| Program | Kind | Sent | Answered | Statuses | p50 ms | p99 ms |", "| --- | --- | ---: | ---: | --- | ---: | ---: |"]
            for entry in entries:
                for kind, at in entry["gentle"]["kinds"].items():
                    statuses = ", ".join(f"{status}: {count}" for status, count in at["statuses"].items())
                    lines.append(f"| {entry['name']} | {kind} | {at['sent']} | {at['answered']} | {statuses} | "
                                 f"{cell(at['p50_ms'], 2)} | {cell(at['p99_ms'], 2)} |")
            lines += ["", "| Program | CPU ms per request of this mix |", "| --- | ---: |"]
            lines += [f"| {entry['name']} | {cell(entry['gentle']['cpu_ms_per_request'], 3)} |" for entry in entries] + [""]
            lines += ["### Attack requests of the load", "",
                      "| Program | Kind | Answers by status, all rounds | Reached the upstream |", "| --- | --- | --- | ---: |"]
            for entry in entries:
                kinds = {}
                for at in entry["rates"].values():
                    for kind, statuses in at["attacks"].items():
                        for status, count in statuses.items():
                            kinds.setdefault(kind, {}).setdefault(status, 0)
                            kinds[kind][status] += count
                for kind, statuses in kinds.items():
                    text = ", ".join(f"{status}: {count}" for status, count in statuses.items())
                    lines.append(f"| {entry['name']} | {kind} | {text} | {entry['attacks_forwarded']} |")
            lines += ["", "### Cases of the test kit", "",
                      "| Program | Case | Expected | As expected | Other |", "| --- | --- | --- | ---: | ---: |"]
            for entry in entries:
                for case, counts in (entry.get("testkit") or {}).items():
                    lines.append(f"| {entry['name']} | {case} | {counts['expected']} | {counts['as_expected']} | {counts['other']} |")
            lines.append("")
    if left_out:
        lines += ["## Left out", ""] + [f"- {name}: {reason}" for name, reason in left_out.items()] + [""]
    return "\n".join(lines)


def serve(subjects, left_out, machine):
    """Starts every program once in front of one upstream and waits. The
    file serve.json says which port each one has."""
    import signal
    started, ports = [], {}
    app = upstream()
    started.append(app)
    try:
        for name, group, make, _needs, _novel in subjects:
            # The same program with another load, which a client chooses.
            if name == "arkgate-crs-repeated":
                continue
            if name == "direct":
                # An upstream of its own: the one of the programs is on
                # loopback, where no other machine reaches it.
                alone = upstream(outside=True)
                started.append(alone)
                ports[name] = alone.port
                continue
            try:
                program = make(app)
            except Exception as error:  # the others still serve
                left_out[name] = f"did not start: {error}"
                continue
            started.append(program)
            ports[name] = program.port
        (OUT / "serve.json").write_text(json.dumps(dict(ports=ports, left_out=left_out, machine=machine), indent=1))
        for name, port in ports.items():
            print(f"{name} {port}", flush=True)
        for name, why in left_out.items():
            print(f"left out: {name}: {why}", flush=True)
        print("serving", flush=True)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        while all(program.process.poll() is None for program in started):
            time.sleep(1)
        print("a program ended", flush=True)
        return 1
    finally:
        for program in reversed(started):
            program.stop()


def main():
    if RULES is None:
        sys.exit(__doc__)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536) if hard > 0 else 65536, hard))
    shutil.rmtree(WORK, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    WORK.mkdir()
    RAW.mkdir(parents=True)
    subjects = [subject for subject in SUBJECTS if not ONLY or subject[0] in ONLY]
    left_out = {name: f"not found: {', '.join(gone)}" for name, _group, _make, needs, _novel in subjects if (gone := missing(needs))}
    subjects = [subject for subject in subjects if subject[0] not in left_out]
    if any(subject[1] == "waf" for subject in subjects):
        with open(WORK / "import.json", "w") as out:
            subprocess.run([str(BIN / "release" / "arkgate"), "import-crs"]
                           + sorted(str(p) for p in (RULES / "rules").glob("*.conf")), stdout=out, check=True)
    imported = None
    if (WORK / "import.json").is_file():
        program = json.loads((WORK / "import.json").read_text())
        outcomes = {}
        for entry in program["entries"]:
            outcome = entry["outcome"]
            reason = outcome.get("reason", "")
            # One line for the rules above the level, one for the rest.
            key = outcome["status"] if not reason else f"{outcome['status']}: " + (
                "a rule that is not translated" if reason.endswith("is not translated") else reason)
            outcomes[key] = outcomes.get(key, 0) + 1
        imported = dict(rules=len(program["program"]["rules"]), entries=dict(sorted(outcomes.items())))
    machine = {
        "rules that Arkgate imported": imported,
        "machine": f"{os.cpu_count()} CPUs, {platform.machine()}, Linux {platform.release()}",
        "use of the CPUs": (f"the program {sorted(CORES['program'])}, the upstream {sorted(CORES['upstream'])}, "
                            f"the load generator {sorted(CORES['load'])}" if PINNED else "all three share all CPUs"),
        "cpu": next((line.split(":", 1)[1].strip() for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines()
                     if line.startswith("model name")), "unknown"),
        "memory_mib": int(pathlib.Path("/proc/meminfo").read_text().split()[1]) // 1024,
        "arkgate": version([BIN / "release" / "arkgate", "--version"]),
        "nginx": version([find("nginx") or "nginx", "-v"]),
        "krakend": version([find("krakend") or "krakend", "version"]),
        "rounds": ROUNDS,
    }
    if SERVE:
        return serve(subjects, left_out, machine)
    all_runs = []
    for number in range(1, ROUNDS + 1):
        # Each round starts with another program, so that none is always
        # the first after a pause or the last on a warm machine.
        shift = (number - 1) % len(subjects)
        for name, group, make, _needs, novel in subjects[shift:] + subjects[:shift]:
            print(f"round {number}: {name}", file=sys.stderr, flush=True)
            try:
                all_runs.append(measure(name, group, make, novel, number))
            except Exception as error:  # one program that fails must not end the run of the others
                left_out[name] = f"failed in round {number}: {error}"
                print(f"  failed: {error}", file=sys.stderr, flush=True)
            (OUT / "runs.json").write_text(json.dumps(all_runs, indent=1))
    all_runs = [run for run in all_runs if run["name"] not in left_out]
    summary = summarize(all_runs)
    (OUT / "summary.json").write_text(json.dumps(dict(machine=machine, left_out=left_out, summary=summary), indent=1))
    text = report(summary, machine, left_out)
    (OUT / "report.md").write_text(text)
    print(text)


if __name__ == "__main__":
    sys.exit(main())
