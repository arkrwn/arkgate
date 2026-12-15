"""Measure offline rule coverage. Never replay fixture destinations."""
import collections
import json
import pathlib
import re
import subprocess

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
inputs = [json.dumps(imported["program"])]


def evaluate(case, test):
    rid = case["rule"]
    if case["pl"] is None:
        return "unclassified paranoia level"
    if case["pl"] != 1:
        return "outside PL1"
    if rid not in rules:
        return entries.get(rid, {}).get("outcome", {}).get("reason", "no translation")
    if case["direction"] != "request":
        return "response adapter pending"
    links = rules[rid]["links"]
    if len(links) != 1 or len(links[0]["include"]) != 1:
        return "requires collection adapter"
    target = links[0]["include"][0]
    if target["variable"] not in ("request-method", "request-headers"):
        return "requires collection adapter"
    stages = test.get("stages", [])
    if len(stages) != 1:
        return "requires stateful sequence"
    stage = stages[0]
    output = stage.get("output", {})
    if set(output) != {"log"}:
        return "requires HTTP or other assertions"
    log = output["log"]
    if log == {"expect_ids": [str(rid)]}:
        expected = True
    elif log == {"no_expect_ids": [str(rid)]}:
        expected = False
    else:
        return "unsupported log assertion"
    request = stage.get("input", {})
    if set(request) - {"method", "uri", "version", "headers", "port", "dest_addr", "data"}:
        return "requires transport or encoded input"
    headers = request.get("headers", {})
    if not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values()):
        return "nonliteral headers"
    if target["variable"] == "request-headers":
        field = (target["key"] or {}).get("name")
        if field is None or field not in {name.lower() for name in headers}:
            return "implicit header value"
    if not request.get("method"):
        return "implicit method"
    inputs.append(json.dumps([request["method"], list(headers.items())]))
    pending.append((case, expected))
    return None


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
                    direction=family.split("-")[0].lower(), status="skipped")
        case["reason"] = evaluate(case, test)
        cases.append(case)

result = subprocess.run(["target/debug/examples/crs-eval"],
                        input="\n".join(inputs) + "\n", text=True,
                        capture_output=True, check=True)
for (case, expected), line in zip(pending, result.stdout.splitlines(), strict=True):
    if (case["rule"] in json.loads(line)) == expected:
        case.update(status="passed", reason=None)
    else:
        case.update(status="failed", reason="rule match differs from fixture")

if not pending or not all(c["status"] == "passed" or c["reason"] for c in cases):
    raise ValueError("missing evaluations or incomplete accounting")
(reports / "empty-files.json").write_text(json.dumps(empty_files, indent=2))
(reports / "cases.json").write_text(json.dumps(cases, indent=2))
totals = collections.defaultdict(collections.Counter)
for case in cases:
    totals[case["family"], case["phase"], case["pl"]][case["status"]] += 1
request = [c for c in cases if c["direction"] == "request" and c["pl"] == 1]
passed = sum(c["status"] == "passed" for c in request)
unknown = sum(c["pl"] is None for c in cases)
if not request or sum(t.total() for t in totals.values()) != len(cases):
    raise ValueError("invalid inventory")
summary = [
    "# CRS 4.25.2 offline coverage",
    "",
    f"PL1 request cases passed: {passed}/{len(request)} ({passed/len(request):.2%}).",
    f"Unclassified cases: {unknown}. Total cases: {len(cases)}.",
    f"Files without YAML documents: {len(empty_files)}. See empty-files.json.",
    "Gate incomplete. No verified rule claims or differential results.",
    "",
    "| Family | Phase | PL | Passed | Failed | Skipped |",
    "| --- | --- | --- | --- | --- | --- |",
]
for (family, phase, pl), counts in sorted(totals.items(), key=lambda item: str(item[0])):
    summary.append(f"| {family} | {phase} | {pl} | {counts['passed']} | "
                   f"{counts['failed']} | {counts['skipped']} |")
(reports / "summary.md").write_text("\n".join(summary) + "\n")
print(*summary[:5], sep="\n")
