"""Measure offline rule coverage. Never replay fixture destinations."""
import base64
import collections
import json
import os
import pathlib
import re
import subprocess
import urllib.parse

import yaml

reports = pathlib.Path("reports")
imported = json.loads((reports / "import.json").read_text())
rules = {rule["id"]: rule for rule in imported["program"]["rules"]}
entries = {item["id"]: item for item in imported["entries"] if item["id"]}
levels = {}
for path in sorted(pathlib.Path("corpus/rules").glob("*.conf")):
    text = path.read_text().replace(chr(92) + "\n", "")
    for line in text.splitlines():
        if not line.strip().startswith("SecRule "):
            continue
        number = re.search(r'\bid:(\d+)', line)
        level = re.search(r"tag:'paranoia-level/(\d+)'", line)
        if number and level:
            levels[int(number[1])] = int(level[1])

empty_files = []
cases = []
pending = []
wire = []
CORAZA = "target/coraza-diff"
# The detection level the reference engine runs at. The importer translates
# level 1, so a higher level only shows what the reference would add.
LEVEL = os.environ.get("CRS_PARANOIA_LEVEL", "1")
# Differences that are understood and kept. Any other difference fails the job.
ACCEPTED = {}
BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
inputs = [json.dumps(imported["program"])]


FORM = "application/x-www-form-urlencoded"
# Fixtures of this file test the target exclusions. Their rule ID names no
# rule. Each case says which rules must stay silent on a harmless request.
EXCLUSIONS = "REQUEST-999-COMMON-EXCEPTIONS-AFTER"
NO_RULE = r'\[id "\d+"\]'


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
    """Return the request the reference client would send, or a skip reason."""
    headers = request.get("headers", {})
    if not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values()):
        return None, "nonliteral headers"
    data = request.get("data")
    if data is not None and not isinstance(data, str):
        return None, "nonliteral body"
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
    return [method, request.get("uri", "/"), request.get("version", "HTTP/1.1"),
            headers, data or None], None


def reflect(built):
    """Return the response that the fixture backend builds from a request."""
    _, uri, _, _, data = built
    if uri != "/reflect":
        return None, "requires a backend other than the reflector"
    try:
        spec = json.loads(data or "")
        body = spec.get("body")
        if "encodedBody" in spec:
            body = base64.b64decode(spec["encodedBody"]).decode()
        headers = [[str(k), str(v)] for k, v in spec.get("headers", {}).items()]
        return [int(spec.get("status", 200)), headers, body], None
    except (ValueError, AttributeError, UnicodeDecodeError):
        return None, "unreadable reflector instruction"


def evaluate(case, test):
    rid = case["rule"]
    if case["pl"] is None:
        return "unclassified paranoia level"
    if rid not in rules:
        outcome = entries.get(rid, {}).get("outcome", {})
        return outcome.get("reason") or outcome.get("effect") or "no translation"
    stages = test.get("stages", [])
    if len(stages) != 1:
        return "requires stateful sequence"
    stage = stages[0]
    output = stage.get("output", {})
    if set(output) != {"log"}:
        return "requires HTTP or other assertions"
    log = output["log"]
    if not isinstance(log, dict) or set(log) - {"expect_ids", "no_expect_ids"}:
        return "unsupported log assertion"
    expected = str(rid) in log.get("expect_ids", [])
    if expected == (str(rid) in log.get("no_expect_ids", [])):
        return "unsupported log assertion"
    request = stage.get("input", {})
    if set(request) - {"method", "uri", "version", "headers", "port", "dest_addr",
                       "data", "autocomplete_headers"}:
        return "requires transport or encoded input"
    built, reason = build(request)
    sent = built
    if not reason and case["direction"] == "response":
        built, reason = reflect(built)
    if reason:
        return reason
    wire.append(sent)
    inputs.append(json.dumps(built))
    pending.append((case, expected))
    return None


def exempt(case, test):
    """Queue a case of the exclusion file. Sets what to watch for it."""
    stages = test.get("stages", [])
    if len(stages) != 1:
        return "requires stateful sequence"
    output = stages[0].get("output", {})
    log = output.get("log")
    if set(output) != {"log"} or not isinstance(log, dict) or len(log) != 1:
        return "unsupported log assertion"
    (kind, value), = log.items()
    if kind == "no_match_regex" and value == NO_RULE:
        # No rule at all. Only translated rules can be checked.
        case["watch"], expected = "any", False
    elif kind in ("expect_ids", "no_expect_ids") and isinstance(value, list) and value:
        case["watch"], expected = [int(v) for v in value], kind == "expect_ids"
        for rid in case["watch"]:
            if rid not in rules:
                outcome = entries.get(rid, {}).get("outcome", {})
                return outcome.get("reason") or outcome.get("effect") or "no translation"
    else:
        return "unsupported log assertion"
    request = stages[0].get("input", {})
    if set(request) - {"method", "uri", "version", "headers", "port", "dest_addr",
                       "data", "autocomplete_headers"}:
        return "requires transport or encoded input"
    built, reason = build(request)
    if reason:
        return reason
    wire.append(built)
    inputs.append(json.dumps(built))
    pending.append((case, expected))
    return None


def hit(case, ids, expected):
    """True when the rules a case is about matched, given the matched IDs."""
    watch = case.get("watch")
    if watch is None:
        return case["rule"] in ids
    if watch == "any":
        return bool(translated & set(ids))
    return all(r in ids for r in watch) if expected else any(r in ids for r in watch)


root = pathlib.Path("corpus/tests/regression/tests")
for path in sorted(root.rglob("*.y*ml")):
    doc = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    if doc is None:
        empty_files.append(str(path.relative_to(root)))
        continue
    rid = int(doc["rule_id"])
    family = path.parent.name
    for index, test in enumerate(doc["tests"], 1):
        case = dict(file=str(path.relative_to(root)), index=index, rule=rid,
                    test=test.get("test_id"), family=family, pl=levels.get(rid),
                    phase=entries.get(rid, {}).get("phase"),
                    direction=family.split("-")[0].lower(), status="skipped",
                    kind="rule")
        if family == EXCLUSIONS and rid not in levels:
            case["kind"] = "exclusion"
            case["reason"] = exempt(case, test)
        else:
            case["reason"] = evaluate(case, test)
        cases.append(case)

result = subprocess.run(["target/debug/examples/crs-eval"],
                        input="\n".join(inputs) + "\n", text=True,
                        capture_output=True, check=True)
# The reference engine evaluates the same messages when its adapter was built.
reference = [None] * len(pending)
if pathlib.Path(CORAZA).exists():
    other = subprocess.run([CORAZA, "corpus", LEVEL], input="\n".join(inputs[1:]) + "\n",
                           text=True, capture_output=True, check=True)
    reference = [json.loads(line) for line in other.stdout.splitlines()]
translated = set(rules)
differences = []
agreement = collections.Counter()
for (case, expected), line, theirs in zip(pending, result.stdout.splitlines(), reference,
                                          strict=True):
    outcome = json.loads(line)
    if theirs is not None:
        ours = translated & set(outcome["matched"])
        found = translated & set(theirs["matched"])
        case["reference"] = hit(case, found, expected)
        if theirs["error"] or outcome["incomplete"]:
            agreement["not compared"] += 1
        elif ours == found:
            agreement["same"] += 1
        elif all(("Arkgate only", r) in ACCEPTED for r in ours - found) and all(
                ("Coraza only", r) in ACCEPTED for r in found - ours):
            agreement["accepted"] += 1
        else:
            agreement["different"] += 1
        if ours != found and not (theirs["error"] or outcome["incomplete"]):
            differences.append(dict(file=case["file"], index=case["index"],
                                    rule=case["rule"], only_arkgate=sorted(ours - found),
                                    only_reference=sorted(found - ours)))
    matched = hit(case, outcome["matched"], expected)
    if outcome["incomplete"] and not (matched and expected):
        # A request that was not fully inspected cannot prove a clean result.
        case.update(status="skipped", reason=outcome["incomplete"])
    elif matched == expected:
        case.update(status="passed", reason=None)
    else:
        case.update(status="failed", reason="rule match differs from fixture",
                    expected=expected)

if not pending or not all(c["status"] == "passed" or c["reason"] for c in cases):
    raise ValueError("missing evaluations or incomplete accounting")
(reports / "empty-files.json").write_text(json.dumps(empty_files, indent=2))
(reports / "cases.json").write_text(json.dumps(cases, indent=2))
totals = collections.defaultdict(collections.Counter)
for case in cases:
    totals[case["family"], case["phase"], case["pl"]][case["status"]] += 1
request = [c for c in cases if c["direction"] == "request" and c["pl"] == 1]
passed = sum(c["status"] == "passed" for c in request)
failed = sum(c["status"] == "failed" for c in request)
response = [c for c in cases if c["direction"] == "response" and c["pl"] == 1]
answered = sum(c["status"] == "passed" for c in response)
reasons = collections.Counter(c["reason"] for c in request if c["status"] != "passed")
exclusion = [c for c in cases if c["kind"] == "exclusion"]
unknown = sum(c["pl"] is None for c in cases) - len(exclusion)
if not request or sum(t.total() for t in totals.values()) != len(cases):
    raise ValueError("invalid inventory")
summary = [
    "# CRS 4.25.2 offline coverage",
    "",
    f"PL1 request cases passed: {passed}/{len(request)} ({passed/len(request):.2%}).",
    f"PL1 request cases failed: {failed}. Skipped: {len(request) - passed - failed}.",
    f"PL1 response cases passed: {answered}/{len(response)}. "
    f"Failed: {sum(c['status'] == 'failed' for c in response)}.",
    f"Unclassified cases: {unknown}. Total cases: {len(cases)}.",
    f"Exclusion cases passed: {sum(c['status'] == 'passed' for c in exclusion)}/{len(exclusion)}. "
    f"Failed: {sum(c['status'] == 'failed' for c in exclusion)}.",
    f"Files without YAML documents: {len(empty_files)}. See empty-files.json.",
    "The import uses the fixture setup, which inspects XML attribute values.",
    "Rule matches are evaluated offline. No request is sent to any address.",
    "Gate incomplete. No verified rule claims or differential results.",
    "",
    "| Family | Phase | PL | Passed | Failed | Skipped |",
    "| --- | --- | --- | --- | --- | --- |",
]
for (family, phase, pl), counts in sorted(totals.items(), key=lambda item: str(item[0])):
    summary.append(f"| {family} | {phase} | {pl} | {counts['passed']} | "
                   f"{counts['failed']} | {counts['skipped']} |")
# Every case of the suite, so that the whole denominator is in view.
by_level = collections.defaultdict(collections.Counter)
for case in cases:
    by_level[case["direction"], case["pl"]][case["status"]] += 1
done = collections.Counter(case["status"] for case in cases)
summary += [
    "", "## Cases at every paranoia level", "",
    f"All cases: {len(cases)}. Passed: {done['passed']}. Failed: {done['failed']}. "
    f"Skipped: {done['skipped']}.",
    "A case whose rule was not translated is skipped with the reason from the import report.",
    "", "| Direction | PL | Cases | Passed | Failed | Skipped |",
    "| --- | --- | --- | --- | --- | --- |",
]
for (direction, pl), counts in sorted(by_level.items(), key=lambda item: str(item[0])):
    summary.append(f"| {direction} | {pl} | {counts.total()} | {counts['passed']} | "
                   f"{counts['failed']} | {counts['skipped']} |")
skipped = collections.Counter(c["reason"] for c in cases if c["status"] == "skipped")
summary += ["", "| Reason for a skip, all levels | Cases |", "| --- | --- |"]
summary += [f"| {reason} | {count} |" for reason, count in skipped.most_common()]
summary += ["", "## PL1 cases that did not pass", "", "| Reason | Cases |", "| --- | --- |"]
reasons.update(c["reason"] for c in response if c["status"] != "passed")
summary += [f"| {reason} | {count} |" for reason, count in reasons.most_common()]
reasons = collections.Counter(c["reason"] for c in exclusion if c["status"] != "passed")
summary += ["", "## Exclusion cases that did not pass", "",
            "A case of the exclusion file passes when no translated rule that it names",
            "matches. A rule that was not translated cannot be checked.", "",
            "| Reason | Cases |", "| --- | --- |"]
summary += [f"| {reason} | {count} |" for reason, count in reasons.most_common()]
# The listener replay sends the requests as the fixtures state them.
(reports / "replay-requests.json").write_text(json.dumps(wire))
(reports / "pending.json").write_text(json.dumps(
    [dict(file=c["file"], index=c["index"], rule=c["rule"], expected=want,
          direction=c["direction"], offline=c["status"], watch=c.get("watch"))
     for c, want in pending]))
(reports / "differential.json").write_text(json.dumps(differences, indent=2))
if agreement:
    by_rule = collections.Counter()
    for item in differences:
        by_rule.update(("Arkgate only", rule) for rule in item["only_arkgate"])
        by_rule.update(("Coraza only", rule) for rule in item["only_reference"])
    compared = agreement["same"] + agreement["different"] + agreement["accepted"]
    agree = sum(1 for case, _ in pending if case.get("reference") is not None
                and case["status"] != "skipped"
                and (case["status"] == "passed") == (case["reference"] == _))
    summary += [
        "", "## Differential against Coraza", "",
        "Both engines evaluate the same messages offline with the same pinned rules.",
        "A message counts as the same when both report the same set of translated rules.",
        "",
        f"Messages compared: {compared}. Same: {agreement['same']}. "
        f"Accepted differences: {agreement['accepted']}. "
        f"Different: {agreement['different']}. Not compared: {agreement['not compared']}.",
        f"Cases where both engines agree with each other on the rule under test: {agree}.",
        f"Cases where Coraza meets the fixture expectation: "
        f"{sum(1 for case, want in pending if case.get('reference') == want)}/{len(pending)}.",
        "", "| Side | Rule | Messages |", "| --- | --- | --- |",
    ]
    summary += [f"| {side} | {rule} | {count} |" for (side, rule), count in by_rule.most_common(40)]
    summary += ["", "Accepted differences:", ""]
    summary += [f"- {side}, rule {rule}: {why}" for (side, rule), why in ACCEPTED.items()]
else:
    summary += ["", "## Differential against Coraza", "", "Not run. The reference adapter was not built."]
(reports / "summary.md").write_text("\n".join(summary) + "\n")
print(*summary[:8], sep="\n")
broken = sum(c["status"] == "failed" for c in cases)
if os.environ.get("CRS_STRICT") and (broken or agreement["different"] or not agreement):
    raise SystemExit(f"{broken} failed cases, {agreement['different']} differences, "
                     f"reference compared: {bool(agreement)}")
