#!/usr/bin/env python3
"""Send the requests of a case file to Arkgate and compare the answers.

    python3 testkit/test.py -target 127.0.0.1 -port 18080 -case testkit/cases/case-sqli.json

-case takes a file or a directory and can be repeated. Without it every case in
testkit/cases runs, except those that need a step by hand first. Needs Python 3.9
or later and nothing else. Use it only against an Arkgate that you run yourself:
the cases contain requests that look like attacks.
"""
import argparse
import collections
import concurrent.futures
import http.client
import json
import pathlib
import socket
import ssl
import sys

CASES = pathlib.Path(__file__).resolve().parent / "cases"
FIELDS = {"name", "request", "raw", "repeat", "parallel", "expect"}
EXPECTED = {"status", "body", "body-contains", "headers", "seen"}


class Invalid(Exception):
    """The case file is wrong, not Arkgate."""


def answer(response):
    body = response.read(1 << 20).decode("utf-8", "replace")
    return response.status, {k.lower(): v for k, v in response.getheaders()}, body


def connect(options):
    sock = socket.create_connection((options.target, options.port), timeout=options.timeout)
    if not options.tls:
        return sock
    context = ssl.create_default_context(cafile=options.ca)
    return context.wrap_socket(sock, server_hostname=options.host or options.target)


def send(step, options):
    """One request on its own connection: status, headers and body."""
    with connect(options) as sock:
        if "raw" in step:
            # Sent as it is, for requests that no HTTP library would build.
            sock.sendall("\r\n".join(step["raw"]).encode())
            response = http.client.HTTPResponse(sock)
            response.begin()
            return answer(response)
        request = step["request"]
        body = request.get("body")
        headers = {"Host": options.host or options.target, "User-Agent": "arkgate-testkit",
                   "Accept": "*/*", "Connection": "close"}
        if "json" in request:
            body = json.dumps(request["json"])
            headers["Content-Type"] = "application/json"
        if "body-size" in request:
            body = "x" * request["body-size"]
        headers.update(request.get("headers", {}))
        connection = http.client.HTTPConnection(options.target, options.port)
        connection.sock = sock
        connection.request(request.get("method", "POST" if body is not None else "GET"),
                           request.get("path", "/"), body.encode() if body is not None else None, headers)
        return answer(connection.getresponse())


def differences(expect, result):
    status, headers, body = result
    allowed = expect.get("status")
    if allowed is not None and status not in (allowed if isinstance(allowed, list) else [allowed]):
        yield f"status {status}, expected {allowed}"
    if "body" in expect and body != expect["body"]:
        yield f"body {body[:80]!r}, expected {expect['body']!r}"
    if "body-contains" in expect and expect["body-contains"] not in body:
        yield f"body {body[:80]!r} does not contain {expect['body-contains']!r}"
    for name, value in expect.get("headers", {}).items():
        found = headers.get(name.lower())
        if found is None or value not in ("*", found):
            yield f"header {name} is {found!r}, expected {value!r}"


def run(step, options):
    """The problems of one step, and what was seen."""
    expect, found, seen = step["expect"], [], collections.Counter()
    parallel = step.get("parallel", 1)

    def one(_):
        try:
            return send(step, options), None
        except (OSError, http.client.HTTPException) as error:
            return None, error

    if parallel > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
            results = list(pool.map(one, range(parallel)))
    else:
        results = [one(0) for _ in range(step.get("repeat", 1))]
    for result, error in results:
        if error is not None:
            return [f"no answer: {error or type(error).__name__}"], seen
        seen[result[0]] += 1
        found += [text for text in differences(expect, result) if text not in found]
    for status, least in expect.get("seen", {}).items():
        if seen[int(status)] < least:
            found.append(f"status {status} was seen {seen[int(status)]} times, expected at least {least}")
    return found, seen


def load(path):
    try:
        case = json.loads(path.read_text())
        for step in case["steps"]:
            if ("request" in step) == ("raw" in step) or not step["name"] or not step["expect"]:
                raise Invalid("a step needs a name, an expect, and either a request or raw")
            if unknown := (set(step) - FIELDS) | (set(step["expect"]) - EXPECTED):
                raise Invalid(f"unknown field {sorted(unknown)[0]!r}")
            if "parallel" in step:
                if not isinstance(step["parallel"], int) or step["parallel"] < 2 or step.get("repeat", 1) != 1:
                    raise Invalid("parallel is a number of at least 2 and cannot be combined with repeat")
        return case
    except (OSError, ValueError, KeyError, TypeError, Invalid) as error:
        sys.exit(f"{path}: {error if not isinstance(error, KeyError) else f'missing field {error}'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-target", "--target", default="127.0.0.1", help="address of Arkgate")
    parser.add_argument("-port", "--port", type=int, default=18080)
    parser.add_argument("-case", "--case", type=pathlib.Path, action="append", help="a case file or a directory")
    parser.add_argument("-host", "--host", help="value of the Host header, if it is not the target")
    parser.add_argument("-tls", "--tls", action="store_true", help="connect with HTTPS")
    parser.add_argument("-ca", "--ca", help="certificate to trust with -tls")
    parser.add_argument("-timeout", "--timeout", type=float, default=10)
    options = parser.parse_args()

    files = []
    for path in options.case or [CASES]:
        files += sorted(path.glob("*.json")) if path.is_dir() else [path]
    if not files:
        sys.exit("no case found")
    good = bad = 0
    for path in files:
        case = load(path)
        if case.get("first") and path not in (options.case or []):
            print(f"\n{path.name}: skipped, it needs a step by hand first. {case['first']}")
            continue
        print(f"\n{path.name}: {case.get('about', '')}")
        for step in case["steps"]:
            problems, seen = run(step, options)
            statuses = ", ".join(f"{status} x{count}" if count > 1 else str(status) for status, count in sorted(seen.items()))
            print(f"  {'FAIL' if problems else 'ok  '}  {step['name']}  [{statuses or 'no answer'}]")
            for problem in problems:
                print(f"          {problem}")
            good, bad = good + (not problems), bad + bool(problems)
    print(f"\n{good} passed, {bad} failed, target {options.target}:{options.port}")
    if bad:
        print("The page Events of the web UI shows the decision and the reason for each request.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
