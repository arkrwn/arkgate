"""Turns the regression tests of the Core Rule Set into a list of requests.

Usage: corpus.py <directory of the checkout of the rule set> > corpus.json

Keeps a test of a rule for requests that has one stage, whose input is
written as fields (method, uri, headers, data) and whose output says that
its rule must match or must not. The request is built the way the client
of the rule set builds it, as scripts/crs-report.py does. Each entry names
the file and the test, the rule and its paranoia level, whether the rule
must match, and the request as [method, target, protocol, headers, body].

Needs PyYAML. It reads files and sends nothing.
"""
import json
import pathlib
import re
import sys
import urllib.parse

import yaml

FORM = "application/x-www-form-urlencoded"
BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
FIELDS = {"method", "uri", "version", "headers", "port", "dest_addr", "data", "autocomplete_headers"}


def form_data(data):
    """Encode unescaped form pairs the way the reference test client does."""
    if "%" in data or "+" in data:
        return data
    tokens = data.split("&")
    if tokens[-1] == "":
        tokens.pop()
    out = []
    for token in tokens:
        key, eq, value = token.partition("=")
        out.append(urllib.parse.quote_plus(key) + eq + urllib.parse.quote_plus(value))
    return "&".join(out)


def build(request):
    """The request that the reference client would send, or None."""
    headers = request.get("headers", {})
    if not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values()):
        return None
    data = request.get("data")
    if data is not None and not isinstance(data, str):
        return None
    headers = list(headers.items())
    names = {name.lower() for name, _ in headers}
    complete = request.get("autocomplete_headers", "true") == "true"
    method = request.get("method", "GET")
    if data and complete:
        if "content-type" not in names:
            headers.append(("Content-Type", FORM))
        if any(n.lower() == "content-type" and v == FORM for n, v in headers):
            data = form_data(data)
    if any(n.lower() == "content-type" and "multipart/form-data;" in v for n, v in headers):
        data = (data or "").replace("\n", "\r\n")
    if complete:
        if "connection" not in names:
            headers.append(("Connection", "close"))
        if "content-length" not in names and (data or method in BODY_METHODS):
            headers.append(("Content-Length", str(len((data or "").encode()))))
    return [method, request.get("uri", "/"), request.get("version", "HTTP/1.1"), headers, data or None]


def levels(rules):
    found = {}
    for path in sorted(rules.glob("*.conf")):
        text = path.read_text().replace(chr(92) + "\n", "")
        for line in text.splitlines():
            if not line.strip().startswith("SecRule "):
                continue
            number = re.search(r"\bid:(\d+)", line)
            level = re.search(r"tag:'paranoia-level/(\d+)'", line)
            if number and level:
                found[int(number[1])] = int(level[1])
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    checkout = pathlib.Path(sys.argv[1])
    level_of = levels(checkout / "rules")
    root = checkout / "tests" / "regression" / "tests"
    out = []
    for path in sorted(root.rglob("*.y*ml")):
        if not path.parent.name.startswith("REQUEST-"):
            continue
        doc = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        if doc is None:
            continue
        rule = int(doc["rule_id"])
        for test in doc["tests"]:
            stages = test.get("stages", [])
            if len(stages) != 1:
                continue
            output = stages[0].get("output", {})
            log = output.get("log")
            if set(output) != {"log"} or not isinstance(log, dict) or set(log) - {"expect_ids", "no_expect_ids"}:
                continue
            expected = str(rule) in log.get("expect_ids", [])
            if expected == (str(rule) in log.get("no_expect_ids", [])):
                continue
            request = stages[0].get("input", {})
            if set(request) - FIELDS:
                continue
            built = build(request)
            if built is None or built[1] == "/reflect":
                continue
            out.append(dict(file=str(path.relative_to(root)), test=test.get("test_id"), rule=rule,
                            level=level_of.get(rule), expect=expected, request=built))
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
