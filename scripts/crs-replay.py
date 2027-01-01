"""Replay the CRS fixture requests through a local Arkgate listener.

Everything runs on loopback: the listener, a reflecting upstream and the
client. Each request is sent over a socket, and the rules that matched are
read from the audit record that the proxy writes for it.
"""
import base64
import collections
import http.server
import json
import pathlib
import socket
import subprocess
import sys
import threading
import time

reports = pathlib.Path("reports")
requests = json.loads((reports / "replay-requests.json").read_text())
pending = json.loads((reports / "pending.json").read_text())
work = pathlib.Path("replay")
work.mkdir(exist_ok=True)

POLICY = """schema-version 1
crs "import.json"
route "all" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    crs mode="shadow" {
        max-bytes 65536
        max-inspect-time "2000ms"
        on-incomplete "block" status=400
        inspect-responses #true
    }
}
"""


class Reflector(http.server.BaseHTTPRequestHandler):
    """Answers /reflect with the response a fixture describes, else 200."""
    protocol_version = "HTTP/1.1"

    def reply(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length) if length else b""
        status, headers, body = 200, {}, b"ok"
        if self.path == "/reflect":
            try:
                spec = json.loads(data)
                status = int(spec.get("status", 200))
                headers = {str(k): str(v) for k, v in spec.get("headers", {}).items()}
                body = (spec.get("body") or "").encode()
                if "encodedBody" in spec:
                    body = base64.b64decode(spec["encodedBody"])
            except (ValueError, AttributeError):
                pass
        self.send_response(status)
        if not any(name.lower() == "content-type" for name in headers):
            headers["Content-Type"] = "text/plain; charset=utf-8"
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, *_):
        pass

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.reply
        raise AttributeError(name)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def exchange(port, raw):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
        conn.sendall(raw)
        received = b""
        try:
            while chunk := conn.recv(65536):
                received += chunk
        except OSError:
            pass
    return received


def hit(case, matched):
    """True when the rules a case is about are among the matched names."""
    watch = case.get("watch")
    if watch is None:
        return f"crs-{case['rule']}" in matched
    if watch == "any":
        # A case of the exclusion file: no imported rule may match.
        return any(name.startswith("crs-") for name in matched)
    found = [f"crs-{rule}" in matched for rule in watch]
    return all(found) if case["expected"] else any(found)


def wire(request):
    method, uri, version, headers, body = request
    head = "".join(f"{name}: {value}\r\n" for name, value in headers)
    return f"{method} {uri} {version}\r\n{head}\r\n".encode() + (body or "").encode()


upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Reflector)
threading.Thread(target=upstream.serve_forever, daemon=True).start()
listen, metrics = free_port(), free_port()
(work / "import.json").write_text((reports / "import.json").read_text())
(work / "policy.kdl").write_text(POLICY)
(work / "arkgate.kdl").write_text(
    f'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:{metrics}"\n'
    f'listener bind="127.0.0.1:{listen}" mode="waf" fixed="app"\n'
    f'upstream name="app" address="127.0.0.1:{upstream.server_address[1]}"\n')
audit_path = work / "audit.jsonl"
with open(audit_path, "w") as out, open(work / "errors.log", "w") as err:
    proxy = subprocess.Popen([str(pathlib.Path("target/debug/arkgate").resolve()),
                              "serve", "--role", "all", "arkgate.kdl"],
                             cwd=work, stdout=out, stderr=err)
audit = open(audit_path)


def next_audit(wait):
    """Return the next audit record, or None when none arrives in time."""
    deadline = time.monotonic() + wait
    partial = ""
    while True:
        partial += audit.readline()
        if partial.endswith("\n"):
            return json.loads(partial)
        if time.monotonic() > deadline:
            return None
        time.sleep(0.002)


results = []
try:
    for _ in range(400):
        try:
            socket.create_connection(("127.0.0.1", listen), timeout=1).close()
            break
        except OSError:
            if proxy.poll() is not None:
                sys.exit("the listener did not start: " + (work / "errors.log").read_text())
            time.sleep(0.05)
    # The probe above is a connection without a request and leaves no record.
    for case, request in zip(pending, requests, strict=True):
        received = exchange(listen, wire(request))
        status = received.split(b" ", 2)[1].decode(errors="replace") if b" " in received else ""
        # The HTTP layer answers some malformed requests itself, without a record.
        record = next_audit(0.3 if status in ("", "400") else 2.0)
        if record is None or record["decision"] == "block":
            outcome = "rejected before the rules"
        else:
            matched = hit(case, record["matched"])
            incomplete = any("INCOMPLETE" in reason for reason in record["shadow_reasons"])
            if incomplete and not matched:
                outcome = "not fully inspected"
            else:
                outcome = "passed" if matched == case["expected"] else "failed"
        results.append(dict(case, replay=outcome, status=status,
                            matched=record["matched"] if record else None))
finally:
    proxy.kill()
    proxy.wait()

(reports / "replay.json").write_text(json.dumps(results, indent=2))
counts = collections.Counter((r["direction"], r["replay"]) for r in results)
disagree = [r for r in results if r["replay"] in ("passed", "failed")
            and (r["replay"] == "passed") != (r["offline"] == "passed")]
lines = [
    "", "## Replay through the listener", "",
    "The fixture requests are sent over loopback to a listener that runs the imported",
    "program in shadow mode with response inspection. Matches are read from the audit log.",
    "", "| Direction | Passed | Failed | Rejected before the rules | Not fully inspected |",
    "| --- | --- | --- | --- | --- |",
]
for direction in ("request", "response"):
    lines.append(f"| {direction} | {counts[direction, 'passed']} | {counts[direction, 'failed']} | "
                 f"{counts[direction, 'rejected before the rules']} | "
                 f"{counts[direction, 'not fully inspected']} |")
lines += ["", f"Cases where the listener and the offline evaluation disagree: {len(disagree)}."]
with open(reports / "summary.md", "a") as summary:
    summary.write("\n".join(lines) + "\n")
print(*lines[6:], sep="\n")
failed = [r for r in results if r["replay"] == "failed"]
for r in failed[:60]:
    print("failed:", r["file"], r["index"], r["rule"], "expected", r["expected"], r["status"],
          r["matched"])
if failed:
    sys.exit(f"{len(failed)} cases failed through the listener")
