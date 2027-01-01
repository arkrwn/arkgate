"""Asks the programs of `compare.py --serve` from another machine.

Two parts, and each runs when its option is given:

  latency  one request at a time to every program in turn, on a connection
           that stays open, and the time until the whole answer is there
  rules    the requests of a corpus, each on a connection of its own, to
           the programs with the Core Rule Set and to the upstream alone,
           and the status that each answered

Usage: compare-remote.py targets.json [--requests N] [--corpus corpus.json] [--workers N] [--tries N] [--out directory] [--as-written]

targets.json gives an address for each program by its name in the report
of scripts/compare.py, with `https://` or `http://`:

  {"direct": "https://one.example", "arkgate": "http://192.0.2.1:19001"}

The corpus comes from tools/compare/corpus.py. Some of its requests look
like attacks, so send them only to programs that you run yourself, and
through an ingress only when its owner allows such tests. The script sends
one request at a time for each worker and never more.

A request of the corpus names a host of its own. An ingress that finds its
customer by the Host header needs the name of the target there, so the
script writes that name, and it asks for the connection to be closed. With
--as-written it sends every request as the corpus has it, which is right
for a target that is a plain TCP address of the program.

A way over the internet loses connections, more of them when several are
opened at one time. A request without an answer is sent again, up to
--tries times in all (default 3), each time after a longer wait. The
result says for each program how many requests needed that and how many
stayed without an answer: a program that closes a connection without a
word does so at every try.

The time of a request here is mostly the way between the two machines.
What a program adds is the difference to `direct` in the same turn, which
is why the programs are asked in turns and not one after the other.
"""
import concurrent.futures
import http.client
import json
import pathlib
import socket
import ssl
import statistics
import sys
import time
import urllib.parse

WAF = ("arkgate-crs", "coraza-crs", "modsecurity-crs")
WARM = 5
TIMEOUT = 20
AS_WRITTEN = "--as-written" in sys.argv


def option(name, default):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


class Target:
    """One program: where it is, and a connection to it that stays open."""

    def __init__(self, name, address):
        parts = urllib.parse.urlsplit(address)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            sys.exit(f"{name}: {address!r} is no http or https address")
        self.name, self.tls, self.host = name, parts.scheme == "https", parts.hostname
        self.port = parts.port or (443 if self.tls else 80)
        self.authority = parts.netloc
        self.connection = None

    def connect(self):
        kind = http.client.HTTPSConnection if self.tls else http.client.HTTPConnection
        self.connection = kind(self.host, self.port, timeout=TIMEOUT)

    def ask(self, method, path, body=None):
        """The status and the seconds of one request. Status 0 is no answer."""
        headers = {"User-Agent": "arkgate-compare", "Accept": "*/*"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.connection is None:
            self.connect()
        begun = time.perf_counter()
        try:
            self.connection.request(method, path, body, headers)
            response = self.connection.getresponse()
            response.read()
            return response.status, time.perf_counter() - begun
        except (OSError, http.client.HTTPException):
            self.connection.close()
            self.connection = None
            return 0, time.perf_counter() - begun

    def raw(self, request):
        """Sends a request of the corpus and returns the status of the
        answer. Without --as-written two headers are what the way needs."""
        method, target, version, headers, body = request
        kept = headers
        if not AS_WRITTEN:
            kept = [(name, value) for name, value in headers if name.lower() not in ("host", "connection")]
            kept = [("Host", self.authority)] + kept + [("Connection", "close")]
        head = "".join(f"{name}: {value}\r\n" for name, value in kept)
        data = f"{method} {target} {version}\r\n{head}\r\n".encode() + (body or "").encode()
        try:
            sock = socket.create_connection((self.host, self.port), timeout=TIMEOUT)
            if self.tls:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
            with sock:
                sock.sendall(data)
                received = b""
                while b"\r\n" not in received and len(received) < 4096:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    received += chunk
            line = received.split(b"\r\n", 1)[0].split()
            return int(line[1]) if len(line) > 1 and line[0].startswith(b"HTTP/") and line[1].isdigit() else 0
        except (OSError, ValueError):
            return 0


def percentile(values, share):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * share))]


def latency(targets, count):
    """Every program in turn, `count` times for each kind of request. The
    turn starts with another program each time."""
    names = list(targets)
    kinds = {
        "get": lambda number: ("GET", f"/api/items?id={number}", None),
        # A body of 1 KiB whose values no earlier request carried.
        "post-1k": lambda number: ("POST", "/api/items", json.dumps(
            {"id": number, "note": f"n{number}-" + "x" * 960, "tags": ["a", "b"], "at": time.time()})),
    }
    result = {}
    for kind, make in kinds.items():
        times = {name: [] for name in names}
        statuses = {name: {} for name in names}
        over = {name: [] for name in names}
        for number in range(-WARM, count):
            shift = number % len(names)
            turn = {}
            for name in names[shift:] + names[:shift]:
                status, seconds = targets[name].ask(*make(f"{number}{name}" if kind == "get" else number * 1000 + names.index(name)))
                if number < 0:
                    continue
                statuses[name][status] = statuses[name].get(status, 0) + 1
                if status == 200:
                    times[name].append(seconds * 1000)
                    turn[name] = seconds * 1000
            for name, value in turn.items():
                if "direct" in turn and name != "direct":
                    over[name].append(value - turn["direct"])
            if number >= 0 and (number + 1) % 50 == 0:
                print(f"latency {kind}: {number + 1} of {count}", file=sys.stderr, flush=True)
        result[kind] = {name: dict(
            answered=len(times[name]), statuses=statuses[name],
            p50_ms=percentile(times[name], 0.5) if times[name] else None,
            p90_ms=percentile(times[name], 0.9) if times[name] else None,
            p99_ms=percentile(times[name], 0.99) if times[name] else None,
            min_ms=min(times[name]) if times[name] else None,
            over_direct_p50_ms=statistics.median(over[name]) if over[name] else None,
            over_direct_p25_ms=percentile(over[name], 0.25) if over[name] else None,
            over_direct_p75_ms=percentile(over[name], 0.75) if over[name] else None,
        ) for name in names}
    return result


def rules(targets, corpus, workers, tries=3):
    """Every request of the corpus to the upstream alone and to each
    program with the rules, and the status of each answer. Status 0 is no
    answer after every try."""
    asked = [name for name in ("direct",) + WAF if name in targets]
    done = [0]

    def answer(name, request):
        for attempt in range(1, tries + 1):
            status = targets[name].raw(request)
            if status:
                return status, attempt
            if attempt < tries:
                time.sleep(attempt)
        return 0, tries

    def one(entry):
        found = {name: answer(name, entry["request"]) for name in asked}
        done[0] += 1
        if done[0] % 200 == 0:
            print(f"rules: {done[0]} of {len(corpus)}", file=sys.stderr, flush=True)
        return dict(file=entry["file"], test=entry["test"], rule=entry["rule"], level=entry["level"],
                    expect=entry["expect"], statuses={name: status for name, (status, _) in found.items()},
                    tries={name: attempt for name, (_, attempt) in found.items() if attempt > 1})

    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        return list(pool.map(one, corpus))


def summarize(answers):
    """Counts over the requests that the upstream alone answered with 200:
    the way let those through, so a refusal is one of the program."""
    engines = [name for name in WAF if answers and name in answers[0]["statuses"]]
    reached = [a for a in answers if a["statuses"].get("direct") == 200]
    summary = dict(sent=len(answers), reached=len(reached),
                   stopped_on_the_way={str(k): v for k, v in sorted(count(a["statuses"].get("direct") for a in answers).items())})
    # What the way lost: a request that was sent again, and one that no
    # try got an answer to.
    summary["sent_again"] = {name: sum(name in a.get("tries", {}) for a in answers) for name in ["direct"] + engines}
    summary["never_answered"] = {name: sum(a["statuses"].get(name) == 0 for a in answers) for name in ["direct"] + engines}
    for label, want in (("must_match", True), ("must_not_match", False)):
        group = [a for a in reached if a["expect"] is want and a["level"] == 1]
        # A program stopped a request when it answered with an error: 403
        # is what its rules say, and 400, 413 or 415 what it says of a
        # request before any rule. The upstream alone answered 200, so the
        # error is the program's. A request that a program never answered
        # is in no comparison between the programs.
        whole = [a for a in group if all(a["statuses"][e] for e in engines)]
        part = dict(requests=len(group), answered_by_all=len(whole))
        for engine in engines:
            part[engine] = dict(stopped=sum(stopped(a["statuses"][engine]) for a in group),
                                by_the_rules=sum(a["statuses"][engine] == 403 for a in group),
                                statuses={str(k): v for k, v in sorted(count(a["statuses"][engine] for a in group).items())})
        part["all_the_same"] = sum(len({stopped(a["statuses"][e]) for e in engines}) == 1 for a in whole)
        for engine in engines:
            others = [e for e in engines if e != engine]
            part[f"only_{engine}_stopped"] = sum(
                stopped(a["statuses"][engine]) and not any(stopped(a["statuses"][e]) for e in others) for a in whole)
            part[f"only_{engine}_passed"] = sum(
                not stopped(a["statuses"][engine]) and all(stopped(a["statuses"][e]) for e in others) for a in whole)
        summary[label] = part
    return summary


def stopped(status):
    return status >= 400


def count(values):
    found = {}
    for value in values:
        found[value] = found.get(value, 0) + 1
    return found


def main():
    args = [arg for index, arg in enumerate(sys.argv[1:], 1)
            if not arg.startswith("--")
            and sys.argv[index - 1] not in ("--requests", "--corpus", "--workers", "--tries", "--out")]
    if len(args) != 1:
        sys.exit(__doc__)
    targets = {name: Target(name, address) for name, address in json.loads(pathlib.Path(args[0]).read_text()).items()}
    out = pathlib.Path(option("--out", "reports/compare-remote"))
    out.mkdir(parents=True, exist_ok=True)
    requests = int(option("--requests", 0))
    if requests:
        if "direct" not in targets:
            sys.exit("the latency part needs the target `direct`")
        found = latency(targets, requests)
        (out / "latency.json").write_text(json.dumps(found, indent=1))
        for kind, rows in found.items():
            print(f"\n{kind}: median, 90%, 99% in ms, and the median over direct in the same turn")
            for name, row in rows.items():
                if row["p50_ms"] is None:
                    print(f"  {name:18} no answer with 200: {row['statuses']}")
                    continue
                extra = "" if row["over_direct_p50_ms"] is None else f"   {row['over_direct_p50_ms']:+7.2f}"
                print(f"  {name:18} {row['p50_ms']:8.2f} {row['p90_ms']:8.2f} {row['p99_ms']:8.2f}{extra}")
    path = option("--corpus", None)
    if path:
        corpus = json.loads(pathlib.Path(path).read_text())
        answers = rules(targets, corpus, int(option("--workers", 4)), max(1, int(option("--tries", 3))))
        (out / "rules.json").write_text(json.dumps(answers))
        summary = summarize(answers)
        (out / "rules-summary.json").write_text(json.dumps(summary, indent=1))
        print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
