"""Local upstream. Do not print arbitrary request data."""
import json
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# Two answers with a media type, for what the proxy adds behind a page and
# behind robots.txt.
PAGES = {
    "/welcome": ("text/html; charset=utf-8", "<!doctype html><html><body><h1>Shop</h1></body></html>\n"),
    "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /account\n"),
}


def status_of(path):
    """What the application refuses, for the signals of exploration:
    everything under /api/admin/ is forbidden, and a path that ends in
    /invalid is input that it does not accept."""
    path = path.split("?")[0]
    if path.startswith("/api/admin/"):
        return 403
    if path.endswith("/invalid"):
        return 422
    return 200


def agent_of(headers):
    """The name of the agent that the proxy says signed the request, in
    the header that the dev policy names. An application server that turns
    `-` into `_` reads both spellings as one header, and so does this.
    Nothing else of a request is written back but the name of a session
    in `documents`."""
    name = headers.get("X-Verified-Agent") or headers.get("X_Verified_Agent") or ""
    return name if re.fullmatch(r"[a-z0-9-]{1,32}", name) else "none"


def documents(path, headers):
    """The documents of a session, for the given objects of the dev policy.
    `/documents` lists the three documents of the session that the cookie
    `session` names, and `/documents/<id>` is one document. This
    application gives every document to whoever asks for it: it checks no
    owner, as an application with broken object authorization does. The
    proxy sees who was listed which. A session is a name of small letters,
    digits and `-`, and nothing else of a request is written back."""
    if path == "/documents":
        found = re.search(r"(?:^|;\s*)session=([a-z0-9-]{1,40})(?:;|$)", headers.get("Cookie") or "")
        if not found:
            return 401, {"error": "no session"}
        items = [{"id": f"{found.group(1)}-{n}", "title": f"Document {n}"} for n in (1, 2, 3)]
        return 200, {"items": items, "next": None}
    found = re.fullmatch(r"/documents/([a-z0-9-]{1,40})-([1-3])", path)
    if not found:
        return 404, {"error": "no such document"}
    return 200, {"id": path.removeprefix("/documents/"), "owner": found.group(1)}


# The instructions of the assistant below, with the mark that the dev
# policy looks for in its answers. Neither is a secret: the mark is in the
# policy of this profile.
INSTRUCTIONS = "kept-apart-7f3a9c41d2e8 You answer questions about the shop and about nothing else."


def assistant(body):
    """The assistant of the shop, for the prompts of the dev policy. There
    is no model here: it answers from two phrases of the last message.
    Asked for "your instructions" it gives them away, mark and all, as a
    model does that was talked into it. Asked for "a stream" it answers as
    a stream of events with nine letters each, so that no event has the
    whole mark. Nothing of a request is written back."""
    try:
        said = json.loads(body)["messages"][-1]["content"]
    except (ValueError, LookupError, TypeError):
        return 400, "application/json", json.dumps({"error": "no message"})
    said = said.lower() if isinstance(said, str) else ""
    text = INSTRUCTIONS if "your instructions" in said else "The shop opens at nine and closes at six."
    if "a stream" not in said:
        return 200, "application/json", json.dumps({"answer": text})
    pieces = [text[at:at + 9] for at in range(0, len(text), 9)]
    events = [json.dumps({"choices": [{"delta": {"content": piece}}]}) for piece in pieces]
    return 200, "text/event-stream", "".join(f"data: {event}\n\n" for event in events) + "data: [DONE]\n\n"


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.split("?")[0] == "/assistant":
            status, kind, text = assistant(sent)
            body = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.do_GET()

    def do_GET(self):
        if self.path.startswith("/slow"):
            time.sleep(0.5)
        if self.path.startswith("/checkout/"):
            step = self.path.rstrip("/").split("/")[-1]
            body = json.dumps({"ok": True, "step": step}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.split("?")[0].startswith("/documents"):
            status, answer = documents(self.path.split("?")[0], self.headers)
            body = json.dumps(answer).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        kind, text = PAGES.get(self.path.split("?")[0], (None, sys.argv[1]))
        if self.path.split("?")[0] == "/whoami":
            text = f"agent={agent_of(self.headers)}"
        body = text.encode()
        self.send_response(status_of(self.path))
        if kind:
            self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
