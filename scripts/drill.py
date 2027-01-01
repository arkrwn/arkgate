"""Run synthetic drills. Pass the path to the arkgate binary."""
import base64
import gzip
import http.client as http
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
from collections import Counter
from contextlib import ExitStack, contextmanager
from pathlib import Path

if len(sys.argv) != 2:
    sys.exit("usage: python3 scripts/drill.py target/debug/arkgate")

def free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]

ARK = Path(sys.argv[1]).resolve()
BIN = Path("target").resolve()
HOST = "127.0.0.1"
REPORT = Path("reports/drills.md").resolve()
BASE = '''schema-version 1
rule "deny" {
    when { path exact="/deny" }
    action "block" status=403 reason="DENY"
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
'''
ports = {8443, 9443}


def port():
    while (p := free_port()) in ports:
        pass
    ports.add(p)
    return p


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def wait(predicate, label, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.03)
    raise AssertionError("timeout waiting for " + label)


def write(name, data):
    tmp = Path(str(name) + ".tmp")
    tmp.write_bytes(data if isinstance(data, bytes) else data.encode())
    tmp.replace(name)


def kill(child):
    child.kill()
    child.wait(timeout=5)


def start(p, *args, pipe=False):
    log = stack.enter_context(open(f"{p}.log", "ab"))
    child = sp.Popen(args, stdout=sp.PIPE if pipe else log, stderr=log)
    stack.callback(kill, child)
    if pipe:
        stack.callback(child.stdout.close)

    def ready():
        check(child.poll() is None, f"{args[0]} exited before listening on {p}")
        try:
            socket.create_connection((HOST, p), 1).close()
            return True
        except OSError:
            return False

    wait(ready, str(p))
    return child


def request(p, path="/", body=None, headers=None, timeout=2):
    conn = http.HTTPConnection(HOST, p, timeout=timeout)
    try:
        conn.request("GET" if body is None else "POST", path, body, headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    except (OSError, http.HTTPException):
        return 0, b""
    finally:
        conn.close()


def status(p, *args, **kwargs):
    return request(p, *args, **kwargs)[0]


def expect(p, code, *args, **kwargs):
    got = status(p, *args, **kwargs)
    check(got == code, f"expected {code}, got {got}")


@contextmanager
def traffic(target, allowed=(200,), path="/"):
    """One paced client. A zero means no complete response."""
    done = threading.Event()
    samples = Counter()

    def send():
        while not done.is_set():
            samples[status(target(), path)] += 1
            done.wait(.025)

    worker = threading.Thread(target=send)
    worker.start()
    try:
        wait(lambda: samples[allowed[0]] >= 3, "steady traffic")
        yield samples
    finally:
        done.set()
        worker.join()
        notes.append(f"background {dict(samples)}")
    check(not set(samples).difference(allowed), "unexpected background result")


def app():
    p = port()
    return p, start(p, BIN / "bench", "upstream", "--addr", f"{HOST}:{p}")


class Proxy:
    def __init__(self, peer, policy=BASE, extra="", managed=False, pipe=False, mode="waf"):
        self.p, self.m = port(), port()
        self.state = Path(f"state{self.p}")
        self.file = Path(f"{self.p}.kdl")
        self.policy = Path(f"policy{self.p}.kdl")
        source = 'managed store="store" key="admin/signing.pub"'
        if not managed:
            write(self.policy, policy)
            source = f'policy "{self.policy}"'
        write(self.file, f'''{source}
state "{self.state}"
metrics "{HOST}:{self.m}"
threads 1
listener bind="{HOST}:{self.p}" mode="{mode}"{' fixed="app"' if mode == "waf" else ""}
upstream name="app" address="{HOST}:{peer}"
{extra}
''')
        self.args = [ARK, "serve", "--role", "proxy" if managed else "all", self.file]
        self.child = start(self.p, *self.args, pipe=pipe)
        wait(lambda: self.metric("policy_info") == 1, "metrics")

    def metric(self, name, label=""):
        code, data = request(self.m, "/metrics")
        check(code == 200, "metrics unavailable")
        return sum(float(line.split()[-1]) for line in data.decode().splitlines()
                   if line.startswith("arkgate_" + name) and label in line)

    def reason(self, name):
        wait(lambda: self.metric("decisions_total", f'reason="{name}"') > 0, name)

    def rejected(self, change):
        failures = lambda: self.metric("reload_total", 'result="failure"')
        before = failures()
        change()
        wait(lambda: failures() > before, "rejected reload")
        expect(self.p, 403, "/deny")

    def refuse_boot(self):
        result = sp.run(self.args, capture_output=True, timeout=10)
        check(result.returncode == 1, f"boot returned {result.returncode}")


def snapshots():
    peer, _ = app()
    x = Proxy(peer)
    spare = Proxy(peer)
    target = x.p
    with traffic(lambda: target) as samples:
        expect(x.p, 403, "/deny")
        x.rejected(lambda: write(x.policy, "invalid"))
        check(sp.run([ARK, "check", x.policy], capture_output=True, timeout=10).returncode > 0,
              "CLI accepted broken policy")
        broken = BASE + 'test "wrong" { request method="GET" path="/deny"; expect "allow" }\n'
        x.rejected(lambda: write(x.policy, broken))
        check(sp.run([ARK, "test", x.policy], capture_output=True, timeout=10).returncode > 0,
              "CLI accepted failed self-test")
        if os.geteuid() == 0:
            # The mode of a folder does not hold root back, which is who
            # runs this in a container.
            notes.append("state that cannot be written: not run as root")
        else:
            x.state.chmod(0o500)
            try:
                x.rejected(lambda: write(x.policy, BASE.replace("/deny", "/new")))
            finally:
                x.state.chmod(0o700)
        write(x.policy, BASE.replace("/deny", "/changed"))
        wait(lambda: status(x.p, "/changed") == 403, "new generation")
        write(x.policy, "invalid")
        target = spare.p
        sent = samples[200]
        wait(lambda: samples[200] >= sent + 2, "standby traffic")
        kill(x.child)
        write(x.state / "a", "broken")
        recovered = start(x.p, *x.args)
        expect(x.p, 403, "/deny")
        wait(lambda: x.metric("reload_total", "recovered") == 1, "recovery alert")
        kill(recovered)
        write(x.state / "b", "broken")
        x.refuse_boot()


def inspection():
    peer, _ = app()
    trap, decoy = app()
    policy = BASE.replace('route "app"', '''rule "trap" {
    when { path exact="/trap" }
    action "divert" to="trap" strip-credentials=#true reason="TRAP"
}
route "app"''').replace('    on-engine-error "fail-closed"', '''    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 1024
        max-inspect-time "1500ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }''')
    x = Proxy(peer, policy, f'upstream name="trap" address="{HOST}:{trap}" honeypot=#true')
    with traffic(lambda: x.p, (200, 503)):
        expect(x.p, 200, "/trap")
        kill(decoy)
        expect(x.p, 403, "/trap")
        wait(lambda: b"DIVERT_FALLBACK_BLOCK" in request(x.m, "/events")[1], "divert fallback")
        for body, code, reason in [("{", 400, "BODY_UNPARSEABLE"), (" " * 1025, 413, "BODY_OVERSIZE")]:
            expect(x.p, code, "/", body, {"Content-Type": "application/json"})
            x.reason(reason)
        with ExitStack() as held:
            for _ in range(33):
                s = held.enter_context(socket.create_connection((HOST, x.p), 5))
                s.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n"
                          b"Content-Type: application/json\r\nConnection: close\r\n\r\n{")
            x.reason("INSPECT_OVERLOAD")
            expect(x.p, 503)
            x.reason("INSPECT_TIMEOUT")
            response = http.HTTPResponse(s)
            response.begin()
            check(response.status == 503, "held inspection")
        wait(lambda: status(x.p) == 200, "admission recovery")
        notes.append(f'timeouts {x.metric("decisions_total", "INSPECT_TIMEOUT"):g}, '
                     f'overload {x.metric("decisions_total", "INSPECT_OVERLOAD"):g}')


def upstream():
    peer, child = app()
    x = Proxy(peer)
    with traffic(lambda: x.p, (200, 502, 503)) as samples:
        kill(child)
        wait(lambda: samples[502] + samples[503] >= 5, "unavailable peer")
        x.reason("PROXY_ERROR")
        start(peer, BIN / "bench", "upstream", "--addr", f"{HOST}:{peer}")
        wait(lambda: status(x.p) == 200, "upstream recovery")

    with socket.socket() as silent:
        silent.bind((HOST, 0))
        silent.listen()
        slow = Proxy(silent.getsockname()[1])
        with traffic(lambda: slow.p, (403,), "/deny"):
            started = time.monotonic()
            reply = status(slow.p, timeout=45)
            notes.append(f"silent peer {reply} after {time.monotonic() - started:.1f} s")
            check(reply in (502, 503), "silent peer timeout")
            slow.reason("PROXY_ERROR")


SHAPED = BASE.replace('route "app" {', '''route "shape" {
    match path-prefix="/shape"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 64
        json { remove "/secret" }
    }
}
route "app" {''')
SECRET = b'{"a":1,"secret":"s3cret"}'


class Answers(BaseHTTPRequestHandler):
    """A JSON upstream whose answers go wrong in the ways that the path names."""

    def do_GET(self):
        body, kind, encoding, announced = SECRET, "application/json", None, None
        if self.path.endswith("/big"):
            body = json.dumps({"secret": "s3cret", "fill": "x" * 200}).encode()
        elif self.path.endswith("/text"):
            body, kind = b"s3cret in plain text", "text/plain"
        elif self.path.endswith("/gzip"):
            body, encoding = gzip.compress(SECRET), "gzip"
        elif self.path.endswith("/cut"):
            announced = len(body) + 20
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(announced or len(body)))
        if encoding:
            self.send_header("Content-Encoding", encoding)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, *_):
        pass


def answers(p, handler=Answers):
    ThreadingHTTPServer.allow_reuse_address = True
    server = ThreadingHTTPServer((HOST, p), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def stop():
        server.shutdown()
        server.server_close()

    return stop


BEHAVIOR = BASE.replace('route "app" {', '''trust {
    ingress "loopback" {
        peer-cidrs "127.0.0.0/8"
        client-ip header="X-Client"
    }
}
behavior {
    signal "auth-failure-burst" window="5m" min-samples=10 weight=60
    signal "credential-stuffing" window="10m" min-samples=10 distinct=5 weight=80
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50
    score "auth" half-life="10m" {
        stage enter=150 leave=50 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
    }
    score "bot" half-life="10m" {
        stage enter=100 leave=40 {
            action "detect" reason="BHV_BOT_SEEN"
        }
    }
    score "recon" half-life="10m" {
        stage enter=100 leave=40 {
            action "detect" reason="BHV_RECON_SEEN"
        }
    }
}
route "login" {
    match method="POST" path="/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 65536
        max-inspect-time "500ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
route "app" {''')


class Login(BaseHTTPRequestHandler):
    """A login that refuses every password."""

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = b"denied"
        self.send_response(401)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, *_):
        pass


def behavior():
    peer = port()
    stop = answers(peer, Login)
    try:
        x = Proxy(peer, BEHAVIOR, "behavior-cells 1024", mode="waf+gateway")
        for n in range(3000):
            client = f"203.0.{113 + n // 250}.{n % 250}"
            body = json.dumps({"username": f"synthetic-{n}", "password": "wrong"})
            code, answer = request(x.p, "/login", body, {
                "Content-Type": "application/json", "X-Client": client})
            check(code == 401 and answer == b"denied",
                  f"client {n} got {code} {answer[:20]!r}")
        wait(lambda: x.metric("behavior_seconds_count") == 3000,
             "behavior observations", seconds=30)
        wait(lambda: 1 <= x.metric("behavior_cells", 'kind="all"') <= 1024,
             "behavior cells within the table")
        cells = x.metric("behavior_cells", 'kind="all"')
        evicted = x.metric("behavior_evictions_total", 'cause="capacity"')
        check(evicted > 0, "no capacity evictions")
        for cause in ["panic", "lock", "refused", "account"]:
            check(x.metric("behavior_errors_total", f'cause="{cause}"') == 0,
                  f"behavior errors {cause}")
        for cause in ["idle", "pinned"]:
            check(x.metric("behavior_evictions_total", f'cause="{cause}"') == 0,
                  f"behavior evictions {cause}")
        notes.append(f"cells {cells:g}, capacity evictions {evicted:g}")
    finally:
        stop()


def transform():
    peer = port()
    stop = answers(peer)
    try:
        x = Proxy(peer, SHAPED, mode="waf+gateway")
        check(request(x.p, "/shape/json") == (200, b'{"a":1}'), "not transformed")
        check(request(x.p, "/plain/json") == (200, SECRET), "a route without it changed")
        # A route without a transformation keeps answering while the other refuses.
        with traffic(lambda: x.p, path="/plain/json"):
            for path in ("big", "text", "gzip", "cut"):
                code, body = request(x.p, f"/shape/{path}")
                check(code == 502, f"{path} answered {code}")
                check(b"s3cret" not in body and b"x" * 8 not in body, f"{path} leaked the upstream body")
            expect(x.p, 403, "/deny")
            check(request(x.p, "/shape/json") == (200, b'{"a":1}'), "no recovery after refusals")
        log = lambda: Path(f"{x.p}.log").read_text(errors="replace")
        for cause in ("too-large", "parse", "encoding"):
            wait(lambda: f'"transform":"refused:{cause}"' in log(), f"audit of {cause}")
        wait(lambda: '"transform":"applied"' in log(), "audit of applied")
        check('"transform"' not in "".join(line for line in log().splitlines() if "/plain/" in line),
              "audit names a transformation on a route without one")
        stop()
        wait(lambda: status(x.p, "/shape/json") in (502, 503), "unavailable peer")
        stop = answers(peer)
        wait(lambda: request(x.p, "/shape/json") == (200, b'{"a":1}'), "upstream recovery")
        notes.append("refused: too large, not JSON, encoded, cut short")
    finally:
        stop()


BIG = 600_000

CACHE = '''schema-version 1
route "short" {
    match path-prefix="/short"
    upstream "app"
    on-engine-error "fail-closed"
    cache-response {
        ttl 2
        content-type "application/json"
    }
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    cache-response {
        ttl 60
        max-bytes 1048576
        content-type "application/json"
        vary "accept-language"
    }
}
'''

CACHE_OFF = CACHE.replace('''    cache-response {
        ttl 60
        max-bytes 1048576
        content-type "application/json"
        vary "accept-language"
    }
''', "")


class Cached(BaseHTTPRequestHandler):
    """A JSON upstream for the cache drill that counts every request it gets.

    The path decides what the answer says about being kept.
    """

    counts = Counter()

    def do_GET(self):
        path = self.path.split("?")[0]
        Cached.counts[path] += 1
        n = Cached.counts[path]
        headers = [("Content-Type", "application/json")]
        if path.startswith("/session"):
            headers.append(("Set-Cookie", "sid=secret"))
        elif path.startswith("/private"):
            headers.append(("Cache-Control", "private, max-age=60"))
        elif path.startswith("/unknown-vary"):
            headers.append(("Vary", "X-Unknown"))
        if path.startswith("/big"):
            body = f"{n:08d}:".encode() + b"x" * (BIG - 9)
        else:
            body = json.dumps({"n": n}).encode()
        self.send_response(200)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, *_):
        pass


def served(body):
    """The number that the upstream wrote into an answer of Cached."""
    return json.loads(body)["n"] if body.startswith(b"{") else int(body[:8])


def cache():
    peer = port()
    stop = answers(peer, Cached)
    x = Proxy(peer, CACHE, mode="waf+gateway")
    hits = lambda: x.metric("cache_total", 'result="hit"')

    def get(path, headers=None):
        code, body = request(x.p, path, headers=headers)
        check(code == 200, f"{path} answered {code}")
        return body

    # A public answer is kept and given to the next client.
    first = get("/app/public")
    check(get("/app/public") == first, "a second client got no stored answer")
    check(hits() == 1, "the stored answer was not counted as a hit")

    # An answer that says it is not for all never reaches another client.
    for path, why in [("/session/a", "Set-Cookie"),
                      ("/private/a", "Cache-Control private"),
                      ("/unknown-vary/a", "Vary beyond the route")]:
        before = hits()
        one, two = get(path), get(path)
        check(one != two, f"{why}: another client got the first answer")
        check(served(two) == served(one) + 1, f"{why}: the second answer was not a fresh one")
        check(hits() == before, f"{why}: the answer was served as a hit")

    # A request with a credential is never cached, and leaves nothing.
    was, before = x.metric("cache_total", 'result="bypass"'), hits()
    one = get("/app/key", {"Authorization": "Bearer x"})
    two = get("/app/key", {"Cookie": "sid=1"})
    three = get("/app/key")
    check(served(three) == served(two) + 1, "a plain request got the answer of a signed-in one")
    check(get("/app/key") == three, "the plain answer was not stored")
    check(hits() == before + 1, "the plain answer was not the only hit")
    check(x.metric("cache_total", 'result="bypass"') == was + 2,
          "the two requests with a credential were not counted as bypass")
    log = lambda: Path(f"{x.p}.log").read_text(errors="replace")
    for cause in ("authorization", "cookie"):
        wait(lambda cause=cause: f'"cache":"bypass:{cause}"' in log(), f"audit of {cause}")

    # A hit lives to the ttl, and not a moment longer, also when the
    # upstream is gone.
    kept = get("/short/a")
    check(get("/short/a") == kept, "the short answer was not given again")
    stop()
    check(get("/short/a") == kept, "a hit was not served while the upstream was down")
    time.sleep(2.2)
    code, body = request(x.p, "/short/a")
    check(code in (502, 503), f"after the ttl the client got {code}, not an error")
    check(body != kept, "a stale answer was served after the ttl")
    stop = answers(peer, Cached)
    wait(lambda: status(x.p, "/short/b") == 200, "upstream recovery")

    # A small cache-memory holds one of two answers of 600 KB, so the
    # older one is gone and the proxy keeps answering.
    y = Proxy(peer, CACHE, mode="waf+gateway", extra="cache-memory 1")

    def big(path):
        code, body = request(y.p, path)
        check(code == 200, f"{path} answered {code}")
        check(len(body) == BIG, f"{path} answered {len(body)} bytes, not {BIG}")
        return served(body)

    check(big("/big/a") == 1, "the first answer of /big/a is not the first")
    check(big("/big/b") == 1, "the first answer of /big/b is not the first")
    check(big("/big/a") == 2, "an entry past the memory bound was still a hit")
    check(big("/big/b") == 2, "two answers of 600 KB fit in cache-memory 1")
    for n in range(3, 6):
        check(big("/big/a") == n, f"/big/a was a hit after {n - 1} answers")
        check(big("/big/b") == n, f"/big/b was a hit after {n - 1} answers")
    check(y.metric("cache_total", 'result="hit"') == 0,
          "a hit although only one of the answers fits in cache-memory 1")
    notes.append("cache-memory 1 MiB with 600 KB answers: no hit for the evicted entry")

    # A reload that takes the cache off the route stops hits at once.
    reloads = x.metric("reload_total", 'result="success"')
    kept = get("/app/reload")
    check(get("/app/reload") == kept, "the answer was not stored before the reload")
    write(x.policy, CACHE_OFF)
    wait(lambda: x.metric("reload_total", 'result="success"') > reloads, "policy reload")
    before, counted = hits(), Cached.counts["/app/reload"]
    fresh = get("/app/reload")
    check(Cached.counts["/app/reload"] == counted + 1,
          "the request after the reload did not reach the upstream")
    check(fresh != kept, "the old answer was given after the cache was taken off")
    check(hits() == before, "a hit after the reload that took the cache off")


def audit():
    x = Proxy(app()[0], pipe=True)
    with traffic(lambda: x.p):
        drops = lambda decision: x.metric("audit_dropped_total", f'decision="{decision}"')
        for _ in range(2048):
            expect(x.p, 200)
            if _ % 64 == 0 and drops("allow"):
                break
        check(drops("allow") > 0, "no allow drops")
        expect(x.p, 403, "/deny")
        check(drops("block") == 0, "no block reserve")
        for _ in range(300):
            expect(x.p, 403, "/deny")
        wait(lambda: drops("block") > 0, "counted block drops")
        notes.append(f'allow drops {drops("allow"):g}, block drops {drops("block"):g}')


def limits():
    redis = port()

    def store():
        return start(redis, "redis-server", "--bind", HOST, "--port", str(redis),
                     "--save", "", "--appendonly", "no")

    child = store()
    policy = BASE.replace('route "app"', '''trust {
    ingress "test" {
        peer-cidrs "127.0.0.1/32"
        client-ip header="X-Case"
    }
}
route "limited" {
    match path="/limited"
    upstream "app"
    on-engine-error "fail-closed"
    rate-limit "global" {
        key "client-ip"
        limit 1 per="1m" burst=1
        scope "global"
        on-store-error "local"
        action "block" status=429 reason="LIMIT"
    }
}
route "app"''')
    peer, _ = app()
    extra = f'store "{HOST}:{redis}"\nreplicas 2'
    x, y = (Proxy(peer, policy, extra) for _ in range(2))

    def online(value):
        wait(lambda: all(z.metric("store_up") == value for z in (x, y)), f"store {value}")

    def limit(p, key):
        return status(p, "/limited", headers={"X-Case": f"2001:db8::{key:x}"})

    with traffic(lambda: y.p):
        online(1)
        kill(child)
        online(0)
        codes = [limit(x.p, 5000) for _ in range(4)]
        notes.append(f"offline {codes}")
        check(codes[0] == 200 and codes[-1] == 429, "local fallback")
        store()
        online(1)
        check(limit(x.p, 5000) == 429, "debt lost")
        for i in range(4200):
            check(limit(x.p, i) == 200, "fresh counter")
        wait(lambda: x.metric("limit_evictions") > 0, "evictions")
        notes.append(f'evictions {x.metric("limit_evictions"):g}')
        for _ in range(3):
            last = limit(x.p, 5001)
        check(last == 429, "no global denial")
        # Probe fresh keys until the first request on y sees a denial.
        def shared():
            key = next(sequence)
            for _ in range(3):
                limit(x.p, key)
            pending.append(key)
            return len(pending) > 10 and limit(y.p, pending.pop(0)) == 429

        pending, sequence = [], iter(range(6000, 65000))
        wait(shared, "propagated denial")
        kill(x.child)
        check(limit(y.p, 5001) == 429, "global denial lost with replica")


def country(epoch):
    # One MMDB tree node, with the left branch covering loopback.
    def string(s):
        return bytes([64 + len(s)]) + s.encode()

    data = b"\0\0\x11\0\0\1" + bytes(16)
    data += b"\xe1" + string("country") + b"\xe1" + string("iso_code") + string("ID")
    data += b"\xab\xcd\xefMaxMind.com\xe8"
    for key, n in [("binary_format_major_version", 2), ("binary_format_minor_version", 1),
                   ("ip_version", 4), ("record_size", 24)]:
        data += string(key) + bytes([161, n])
    data += string("description") + b"\xe1" + string("en") + string("Synthetic")
    data += string("node_count") + b"\xc1\1" + string("database_type") + string("Test-Country")
    return data + string("build_epoch") + b"\x08\x02" + epoch.to_bytes(8, "big")


def geo():
    write("geo.mmdb", country(int(time.time()) - 10))
    policy = BASE.replace('path exact="/deny"', 'all { path exact="/deny"; country "ID" }')
    x = Proxy(app()[0], policy, 'geo country="geo.mmdb" max_age=600')
    with traffic(lambda: x.p):
        expect(x.p, 403, "/deny")
        x.rejected(lambda: Path("geo.mmdb").unlink())
        x.rejected(lambda: write("geo.mmdb", country(1)))
        check(10 <= x.metric("geo_age_seconds") < 600, "active database age")


def keys():
    def encode(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    header = encode({"alg": "RS256", "kid": "example"})
    headers = {"Authorization": f"Bearer {header}.{encode({})}.AA"}
    policy = BASE.replace('route "app"', '''route "protected" {
    match path="/private"
    upstream "app"
    on-engine-error "fail-closed"
}
route "app"''')
    write("keys.json", '{"keys":[]}')
    config = 'jwt route="protected" issuer="https://id.example" audience="api" ' \
             'jwks="keys.json" algorithm="RS256" max_age=4'
    x = Proxy(app()[0], policy, config)
    with traffic(lambda: x.p):
        def probe():
            return status(x.p, "/private", headers=headers)

        check(probe() == 401, "unknown key")
        Path("keys.json").unlink()
        check(probe() == 401, "lost cached key set")
        wait(lambda: probe() == 503, "stale key set")
        x.reason("JWKS_STALE")
        write("keys.json", '{"keys":[]}')
        os.utime("keys.json", (1, 1))
        # A successful policy reload also proves the key refresh loop ran.
        write(x.policy, policy.replace("/deny", "/new"))
        wait(lambda: status(x.p, "/new") == 403, "refresh cycle")
        check(probe() == 503, "accepted expired file")
        write("keys.json", '{"keys":[]}')
        wait(lambda: probe() == 401, "fresh keys")


def elapsed(label, started, counts, before):
    delta = counts.copy() - before
    lost = sum(delta.values()) - delta[200]
    notes.append(f"{label} {(time.monotonic() - started) * 1000:.1f} ms, {lost}/{sum(delta.values())} lost")


def shadow():
    peer, _ = app()
    # Use the existing T2 header rule with one local Coraza-only fixture.
    Path("rules").mkdir()
    write("crs-setup.conf.example", "# Synthetic\n")
    write("rules/local.conf", 'SecRule REQUEST_URI "@streq /legacy" '
          '"id:100002,phase:1,deny,status:403,t:none,nolog"\n')
    coraza = port()
    start(coraza, BIN / "coraza-proxy", "--addr", f"{HOST}:{coraza}", "--tier", "t2",
          "--rules", ".", "--upstream", f"{HOST}:{peer}")
    policy = BASE.replace('rule "deny"', 'rule "deny" mode="shadow"')
    policy = policy.replace('route "app"', '''route "background" {
    match path="/load"
    upstream "app"
    on-engine-error "fail-closed"
}
route "app"''')
    x = Proxy(coraza, policy)
    target = x.p
    with traffic(lambda: target, (200, 0), "/load") as samples:
        observed = Counter()
        for _ in range(10):
            for path, headers in [("/", {}), ("/deny", {"X-Bench-Deny": "yes"}),
                                  ("/legacy", {}), ("/deny", {})]:
                total = x.metric("decisions_total", 'route="app"')
                before = x.metric("decisions_total", 'reason="DENY"')
                result = status(x.p, path, headers=headers)
                check(result in (200, 403), "invalid Coraza reply")
                # Only probe traffic uses this route.
                wait(lambda: x.metric("decisions_total", 'route="app"') > total, "probe decision")
                match = x.metric("decisions_total", 'reason="DENY"') > before
                observed[match, result == 403] += 1
                check(match == (path == "/deny") and (result == 403) == bool(headers or path == "/legacy"),
                      f"unexpected difference on {path}")
        notes.append(f"both allow {observed[False, False]}, both deny {observed[True, True]}, "
                     f"path only {observed[True, False]}, legacy only {observed[False, True]}")
        before, started = samples.copy(), time.monotonic()
        kill(x.child)
        wait(lambda: samples[0] > before[0], "gateway outage")
        target = coraza
        wait(lambda: samples[200] > before[200], "direct Coraza")
        elapsed("Coraza rollback", started, samples, before)
        expect(coraza, 403, "/legacy")


def admin():
    p = port()
    Path("files").mkdir()
    write("files/policy.kdl", BASE)
    write("admin.kdl", f'''state "admin"
store "store"
files "files"
initial "files/policy.kdl"
bind "{HOST}:{p}"
''')
    password = secrets.token_urlsafe(24)
    for role in ["editor", "approver"]:
        sp.run([ARK, "account", "admin.kdl", "set", role, "--role", role], check=True,
               input=password + "\n", text=True, timeout=15, capture_output=True)
    server = start(p, ARK, "serve", "--role", "admin", "admin.kdl")
    wait(lambda: Path("admin/tls/self-signed.crt").is_file(), "admin certificate")
    ctx = ssl.create_default_context(cafile="admin/tls/self-signed.crt")
    sessions = {}

    def api(role, path, data=None):
        conn = http.HTTPSConnection(HOST, p, context=ctx, timeout=10)
        headers = {"Origin": f"https://{HOST}:{p}", "Content-Type": "application/json"}
        headers.update(sessions.get(role, {}))
        try:
            conn.request("POST" if data is not None else "GET", "/api/v1/" + path,
                         json.dumps(data or {}), headers)
            response = conn.getresponse()
            check(response.status in (200, 201), f"{path} returned {response.status}")
            body = json.loads(response.read())
            if path == "session":
                sessions[role] = {"Cookie": response.getheader("Set-Cookie").split(";")[0],
                                  "X-Arkgate-Token": body["csrf"]}
            return body
        finally:
            conn.close()

    def publish(base, text):
        api("editor", "proposals", {"base": base, "summary": "Drill", "text": text})
        api("approver", f"proposals/{base}/approve", {})

    peer, _ = app()
    x, y = (Proxy(peer, managed=True) for _ in range(2))

    def active(path, code):
        return all(status(z.p, path) == code for z in (x, y))

    with traffic(lambda: x.p) as samples:
        for role in ["editor", "approver"]:
            api(role, "session", {"name": role, "password": password})
        check(active("/deny", 403), "initial rule")
        publish(1, BASE.replace("/deny", "/new"))
        wait(lambda: active("/new", 403) and active("/deny", 200), "second policy")
        before, started = samples.copy(), time.monotonic()
        publish(2, api("editor", "versions/1")["version"]["text"])
        wait(lambda: active("/deny", 403) and active("/new", 200), "policy rollback")
        elapsed("policy rollback", started, samples, before)
        kill(server)
        sent = samples[200]
        wait(lambda: samples[200] >= sent + 5, "traffic without admin")
        check(active("/deny", 403), "lost policy")
        file = Path("store/active.json")
        unsigned = json.loads(file.read_text())
        unsigned.update(sequence=4, signature=[])
        x.rejected(lambda: write(file, json.dumps(unsigned)))
        wait(lambda: y.metric("reload_total", "failure") > 0, "second replica rejection")
        check(active("/deny", 403), "lost active policy")

    def ingress():
        # A synthetic ingress probes the preferred replica before routing.
        return x.p if status(x.p, "/health") == 200 else y.p

    with traffic(ingress, (200, 0)) as samples:
        before, started = samples.copy(), time.monotonic()
        kill(x.child)
        wait(lambda: samples[200] >= before[200] + 5, "traffic on survivor")
        elapsed("survivor", started, samples, before)
        expect(y.p, 403, "/deny")


def main():
    global stack, notes
    REPORT.parent.mkdir(exist_ok=True)
    failed = 0
    with REPORT.open("w") as report:
        print("# Synthetic drills\n\nOne paced loopback client per drill. Status 0 means no complete reply.\n",
              file=report)
        for case in [snapshots, inspection, behavior, limits, geo, keys, audit, upstream, transform, cache, shadow, admin]:
            notes = []
            result = "PASS"
            root = Path.cwd()
            try:
                with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
                    stack.callback(os.chdir, root)
                    os.chdir(folder)
                    case()
            except Exception as err:
                failed += 1
                result = "FAIL"
                notes.append(str(err) if isinstance(err, AssertionError) else type(err).__name__)
            line = f"- {case.__name__} {result}. " + ". ".join(notes)
            print(line, file=report, flush=True)
            print(line, flush=True)
    return int(failed > 0)


if __name__ == "__main__":
    sys.exit(main())
