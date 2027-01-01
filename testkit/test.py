#!/usr/bin/env python3
"""Send the requests of a case file to Arkgate and compare the answers.

    python3 testkit/test.py -target 127.0.0.1 -port 18080 -case testkit/cases/case-sqli.json

-case takes a file or a directory and can be repeated. -feature takes the name
of a case of testkit/cases, without "case-" and ".json", and can be repeated as
well. -list prints those names with what each one checks. Without -case and
-feature every case in testkit/cases runs, except those that need a step by hand
first. Needs Python 3.9 or later and nothing else. Use it only against an Arkgate that you run yourself:
the cases contain requests that look like attacks.
"""
import argparse
import base64
import collections
import concurrent.futures
import hashlib
import http.client
import itertools
import json
import pathlib
import random
import re
import socket
import ssl
import sys
import time

CASES = pathlib.Path(__file__).resolve().parent / "cases"
FIELDS = {"name", "request", "raw", "repeat", "parallel", "expect", "save", "wait", "proxy"}
EXPECTED = {"status", "status-not", "body", "body-contains", "body-lacks", "may-be-cut", "headers", "header",
            "no_header", "body_empty", "seen", "took-at-least"}
# The longest wait before one step, in seconds. A flow can ask for a least
# time between two steps.
WAIT_LIMIT = 3600
REQUEST_FIELDS = {"method", "path", "headers", "body", "json", "body-size", "cookies", "sign"}
# What a request that an agent signs can say: the private half of its
# Ed25519 key, where it says its keys are, for how many seconds the
# signature is good and how old it is, and the host that it is made for
# when that is not the one of the request.
SIGN_FIELDS = {"seed", "agent", "lifetime", "age", "host"}
SEED = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
AGENT_URL = re.compile(r"https://[A-Za-z0-9._~:/-]{1,120}")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
REF = re.compile(r"\$\{([^}]*)\}")
# The most bytes of one saved value. A flow ticket is 72 characters.
SAVE_LIMIT = 8192
# The work that a stage asks for: the token of the answer, and the most
# zero bits that the kit works for. The answer of the target is untrusted,
# and each bit doubles the time: 22 bits are a few seconds.
WORK_TOKEN = re.compile(r"[0-9a-f.]{1,80}")
WORK_BITS = 22
# Two numbers that a case can use without saving them: ${n} counts the
# requests of a step that repeats, from 1, and ${run} is one number from 1
# to 254 for a whole run of a case. With ${run} in a client address, a case
# that gets a client held can run again at once as another client.
COUNTERS = {"n", "run"}
# In a path only these two are replaced. Any other text stays as it is, so a
# case can still send a path that holds "${" as an attack would.
COUNTER = re.compile(r"\$\{(n|run)\}")


class Invalid(Exception):
    """The case file is wrong, not Arkgate."""


class Body(str):
    """The body of an answer. `cut` says that the connection ended before
    the answer was whole, so this is the part of it that came."""
    cut = False


# The most bytes of one answer that are read, whatever it declares.
ANSWER_LIMIT = 1 << 20


def answer(response):
    try:
        read = response.read(ANSWER_LIMIT)
        body = Body(read.decode("utf-8", "replace"))
        # A read with a limit returns what came and raises nothing when the
        # connection ends before the length that the header declared. What
        # is left of that length says so.
        body.cut = len(read) < ANSWER_LIMIT and bool(response.length)
    except (http.client.IncompleteRead, ConnectionError) as early:
        # The proxy ended the answer on its way. What came of it is kept,
        # and the step says whether that is what it expects.
        body = Body(getattr(early, "partial", b"").decode("utf-8", "replace"))
        body.cut = True
    raw = [(name, value) for name, value in response.getheaders()]
    headers = {}
    for name, value in raw:
        headers[name.lower()] = value
    return response.status, headers, body, raw


def usable(value, cookie=False):
    """Whether a value may go into a header or a cookie. The answer of the
    target is untrusted: no control character, no line break, and in a
    cookie nothing that ends the value or starts the next pair."""
    if not isinstance(value, str) or not value or len(value) > SAVE_LIMIT:
        return False
    if cookie:
        return all(0x21 <= ord(c) <= 0x7E and c not in ';,"\\' for c in value)
    return all(0x20 <= ord(c) <= 0x7E for c in value) and value == value.strip()


def substitute(text, saved, cookie=False):
    """Replace every ${name} by a saved value, or refuse the step."""
    def take(match):
        name = match.group(1)
        if name not in saved:
            raise Invalid(f"no saved value {name!r}")
        value = saved[name]
        where = "a cookie" if cookie else "a header"
        if not usable(value, cookie):
            raise Invalid(f"saved value {name!r} cannot be used in {where}")
        return value

    value = REF.sub(take, text)
    if not usable(value, cookie):
        raise Invalid("a value for a header or cookie is not usable")
    return value


# Ed25519, RFC 8032, with nothing but the standard library: the kit signs a
# request as an agent does. It is slow and it does not hide its key from a
# clock, which a test key does not need. Never sign with a real key here.
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P


def _point_x(y):
    """The even x of the point of the curve with this y."""
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    return _P - x if x & 1 else x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BASE = (_point_x(_BY), _BY, 1, _point_x(_BY) * _BY % _P)


def _point_add(a, b):
    e = ((a[1] + a[0]) * (b[1] + b[0]) - (a[1] - a[0]) * (b[1] - b[0])) % _P
    h = ((a[1] + a[0]) * (b[1] + b[0]) + (a[1] - a[0]) * (b[1] - b[0])) % _P
    c, d = 2 * a[3] * b[3] * _D % _P, 2 * a[2] * b[2] % _P
    f, g = d - c, d + c
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_bytes(scalar):
    """The base point that many times, as the 32 bytes of a key."""
    point, add = (0, 1, 1, 0), _BASE
    while scalar:
        if scalar & 1:
            point = _point_add(point, add)
        add, scalar = _point_add(add, add), scalar >> 1
    inverse = pow(point[2], _P - 2, _P)
    x, y = point[0] * inverse % _P, point[1] * inverse % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _secret(seed):
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    return scalar, digest[32:]


def ed25519_public(seed):
    return _point_bytes(_secret(seed)[0])


def ed25519_sign(seed, message):
    scalar, prefix = _secret(seed)
    public = _point_bytes(scalar)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    point = _point_bytes(r)
    h = int.from_bytes(hashlib.sha512(point + public + message).digest(), "little") % _L
    return point + ((r + h * scalar) % _L).to_bytes(32, "little")


def _url64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def signed(spec, host, tls, now=None):
    """The three headers of a request that an agent signs, RFC 9421 with
    the tag web-bot-auth: over the host and over the header that says where
    the keys of the agent are. The key is named by its thumbprint."""
    seed = base64.urlsafe_b64decode(spec["seed"] + "=")
    jwk = '{"crv":"Ed25519","kty":"OKP","x":"%s"}' % _url64(ed25519_public(seed))
    keyid = _url64(hashlib.sha256(jwk.encode("ascii")).digest())
    created = int(time.time() if now is None else now) - spec.get("age", 10)
    expires = created + spec.get("lifetime", 300)
    agent = '"%s"' % spec.get("agent", "https://agent.invalid")
    # The host as a signature has it: in small letters, without the port
    # that the scheme has anyway.
    authority, usual = spec.get("host", host).lower(), ":443" if tls else ":80"
    if authority.endswith(usual):
        authority = authority[:-len(usual)]
    said = (f'("@authority" "signature-agent");created={created};expires={expires}'
            f';keyid="{keyid}";alg="ed25519";tag="web-bot-auth"')
    base = f'"@authority": {authority}\n"signature-agent": {agent}\n"@signature-params": {said}'
    signature = base64.b64encode(ed25519_sign(seed, base.encode("ascii"))).decode("ascii")
    return {"Signature-Agent": agent, "Signature-Input": f"sig1={said}", "Signature": f"sig1=:{signature}:"}


def solve(token, bits):
    """The proof of the work that a stage asks for: the token, a point and
    the first value with which the SHA-256 of the three begins with that
    many zero bits."""
    for count in itertools.count():
        proof = f"{token}.{count:x}"
        digest = hashlib.sha256(proof.encode("ascii")).digest()
        if int.from_bytes(digest[:4], "big") >> (32 - bits) == 0:
            return proof


def worked(raw, name):
    """The proof for an answer that asks for work in the header `name` and
    says how much in `name`-bits, or the problem as a text."""
    def one(wanted):
        found = [v.strip() for k, v in raw if k.lower() == wanted.lower()]
        return found[0] if len(found) == 1 else None

    token, bits = one(name), one(f"{name}-bits")
    if token is None or bits is None:
        return None, f"header {name!r} and its bits are not in the answer once"
    if not WORK_TOKEN.fullmatch(token) or not bits.isascii() or not bits.isdigit() or len(bits) > 2:
        return None, "the work in the answer is not usable"
    if not 1 <= int(bits) <= WORK_BITS:
        return None, f"the answer asks for {int(bits)} bits, and the kit works for at most {WORK_BITS}"
    return solve(token, int(bits)), None


def save_from(step, result, saved):
    """Keep the values that a step names, from its answer. Problems name
    the step and the field, never the value."""
    status, _headers, _body, raw = result
    problems = []
    for name, spec in step.get("save", {}).items():
        if "work" in spec:
            value, problem = worked(raw, spec["work"])
            if problem:
                problems.append(f"save {name}: {problem}")
                continue
        elif "header" in spec:
            found = [v.strip() for k, v in raw if k.lower() == spec["header"].lower()]
            if not found:
                problems.append(f"save {name}: header {spec['header']!r} not in the answer")
                continue
            if len(found) > 1:
                problems.append(f"save {name}: header {spec['header']!r} appears {len(found)} times")
                continue
            value = found[0]
        else:
            found = []
            for key, val in raw:
                if key.lower() != "set-cookie":
                    continue
                pair = val.split(";", 1)[0].strip()
                if "=" in pair:
                    cname, cvalue = pair.split("=", 1)
                    if cname.strip() == spec["cookie"]:
                        found.append(cvalue.strip())
            if not found:
                problems.append(f"save {name}: cookie {spec['cookie']!r} not in the answer")
                continue
            value = found[-1]
            if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
        if not usable(value):
            problems.append(f"save {name}: the value in the answer is not usable")
            continue
        saved[name] = value
    return problems


def place_of(step, options):
    """The address and the port of the proxy that a step goes to: those of
    the second one for a step with "proxy": 2, of a case about several
    proxies that count together. The second proxy is at the same address as
    the first, or at the one of -target2."""
    if step.get("proxy", 1) == 1:
        return options.target, options.port
    second = getattr(options, "port2", None)
    if second is None:
        raise Invalid("the step goes to a second proxy, name its port with -port2")
    return getattr(options, "target2", None) or options.target, second


def connect(options, target, port):
    sock = socket.create_connection((target, port), timeout=options.timeout)
    if not options.tls:
        return sock
    context = ssl.create_default_context(cafile=options.ca)
    return context.wrap_socket(sock, server_hostname=options.host or target)


def send(step, options, saved=None):
    """One request on its own connection: status, headers and body. The
    request is built first, so a step that cannot be built opens no
    connection."""
    target, port = place_of(step, options)
    if "raw" in step:
        # Sent as it is, for requests that no HTTP library would build.
        with connect(options, target, port) as sock:
            sock.sendall("\r\n".join(step["raw"]).encode())
            response = http.client.HTTPResponse(sock)
            response.begin()
            return answer(response)
    request = step["request"]
    body = request.get("body")
    # A path takes the two counters and nothing that an answer said.
    numbers = {"n": "1", "run": "1", **(saved or {})}
    path = COUNTER.sub(lambda match: numbers[match.group(1)], request.get("path", "/"))
    headers = {"Host": options.host or target, "User-Agent": "arkgate-testkit",
               "Accept": "*/*", "Connection": "close"}
    if "json" in request:
        body = json.dumps(request["json"])
        headers["Content-Type"] = "application/json"
    if "body-size" in request:
        body = "x" * request["body-size"]
    for name, value in request.get("headers", {}).items():
        headers[name] = substitute(value, saved or {})
    if "sign" in request:
        headers.update(signed(request["sign"], headers["Host"], options.tls))
    if request.get("cookies"):
        pairs = []
        for cname, template in request["cookies"].items():
            pairs.append(f"{cname}={substitute(template, saved or {}, cookie=True)}")
        headers["Cookie"] = "; ".join(pairs)
    with connect(options, target, port) as sock:
        connection = http.client.HTTPConnection(target, port)
        connection.sock = sock
        connection.request(request.get("method", "POST" if body is not None else "GET"),
                           path, body.encode() if body is not None else None, headers)
        return answer(connection.getresponse())


def differences(expect, result):
    status, headers, body = result[:3]
    allowed = expect.get("status")
    if allowed is not None and status not in (allowed if isinstance(allowed, list) else [allowed]):
        yield f"status {status}, expected {allowed}"
    if status in expect.get("status-not", []):
        yield f"status {status}, expected another one"
    if "body" in expect and body != expect["body"]:
        yield f"body {body[:80]!r}, expected {expect['body']!r}"
    if "body-contains" in expect and expect["body-contains"] not in body:
        yield f"body {body[:80]!r} does not contain {expect['body-contains']!r}"
    if "body-lacks" in expect and expect["body-lacks"] in body:
        yield f"body has {expect['body-lacks']!r}, which it must not have"
    if getattr(body, "cut", False) and not expect.get("may-be-cut"):
        yield "the answer ended before it was whole"
    wanted = dict(expect.get("headers", {}))
    wanted.update(expect.get("header", {}))
    for name, value in wanted.items():
        found = headers.get(name.lower())
        if found is None or value not in ("*", found):
            yield f"header {name} is {found!r}, expected {value!r}"
    if "body_empty" in expect:
        if expect["body_empty"] and body != "":
            yield f"body {body[:80]!r}, expected an empty body"
        if not expect["body_empty"] and body == "":
            yield "an empty body, expected a body"
    for name in expect.get("no_header", []):
        if name.lower() in headers:
            yield f"header {name} is present, expected absent"


def run(step, options, saved=None):
    """The problems of one step, and what was seen. Values that the step
    saves go into `saved`, which the caller keeps between the steps."""
    if saved is None:
        saved = {}
    expect, found, seen = step["expect"], [], collections.Counter()
    parallel = step.get("parallel", 1)
    if "save" in step and (parallel != 1 or step.get("repeat", 1) != 1):
        return ["save cannot be combined with repeat or parallel"], seen
    if step.get("wait"):
        time.sleep(step["wait"])

    def one(index):
        # The time of one request, from before its connection to its last
        # byte, for a step that expects the proxy to hold it for a while.
        start = time.monotonic()
        try:
            result = send(step, options, {"run": "1", **saved, "n": str(index + 1)})
            return result, None, time.monotonic() - start
        except Invalid as error:
            return None, error, 0.0
        except (OSError, http.client.HTTPException) as error:
            return None, error, 0.0

    if parallel > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
            results = list(pool.map(one, range(parallel)))
    else:
        results = [one(index) for index in range(step.get("repeat", 1))]
    least = expect.get("took-at-least")
    for result, error, took in results:
        if error is not None:
            text = str(error) if isinstance(error, Invalid) else f"{error or type(error).__name__}"
            return [f"no answer: {text}"], seen
        seen[result[0]] += 1
        found += [text for text in differences(expect, result) if text not in found]
        # Only an answer with the first status that the step expects is
        # timed: in a step where some requests are held and others are
        # refused at once, the refused ones are fast by design.
        allowed = expect.get("status")
        timed = allowed is None or result[0] == (allowed[0] if isinstance(allowed, list) else allowed)
        if least is not None and timed and took < least:
            text = f"answered in {took:.2f} s, expected at least {least} s"
            if not any(known.startswith("answered in ") for known in found):
                found.append(text)
        if not found and "save" in step:
            found += save_from(step, result, saved)
    for status, least in expect.get("seen", {}).items():
        if seen[int(status)] < least:
            found.append(f"status {status} was seen {seen[int(status)]} times, expected at least {least}")
    return found, seen


def _strings(value, what):
    if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
        raise Invalid(f"{what} is a map of names to texts")
    return value


def _refs(text, saved, what):
    for match in REF.finditer(text):
        name = match.group(1)
        if not NAME.fullmatch(name or ""):
            raise Invalid(f"a bad reference in {what}: ${{{name}}}")
        if name not in saved:
            raise Invalid(f"{what} uses ${{{name}}} before a step saves it")
    if "${" in REF.sub("", text):
        raise Invalid(f"an unclosed reference in {what}")


def validate(case):
    """Whether a case file can run. Raises Invalid with the reason."""
    if not isinstance(case, dict) or not isinstance(case.get("steps"), list):
        raise Invalid("the case needs a list of steps")
    saved = set()
    for step in case["steps"]:
        if not isinstance(step, dict):
            raise Invalid("a step is an object")
        if ("request" in step) == ("raw" in step) or not step.get("name") or not step.get("expect"):
            raise Invalid("a step needs a name, an expect, and either a request or raw")
        if unknown := (set(step) - FIELDS) | (set(step["expect"]) - EXPECTED):
            raise Invalid(f"unknown field {sorted(unknown)[0]!r}")
        if "parallel" in step:
            if isinstance(step["parallel"], bool) or not isinstance(step["parallel"], int) or step["parallel"] < 2 or step.get("repeat", 1) != 1:
                raise Invalid("parallel is a number of at least 2 and cannot be combined with repeat")
        if "proxy" in step and (type(step["proxy"]) is not int or step["proxy"] not in (1, 2)):
            raise Invalid("proxy is 1 or 2")
        if "wait" in step:
            wait = step["wait"]
            if isinstance(wait, bool) or not isinstance(wait, (int, float)) or not 0 <= wait <= WAIT_LIMIT:
                raise Invalid(f"wait is a number of seconds from 0 to {WAIT_LIMIT}")
        expect = step["expect"]
        if "status-not" in expect:
            unwanted = expect["status-not"]
            if not isinstance(unwanted, list) or not unwanted or not all(
                isinstance(code, int) and not isinstance(code, bool) for code in unwanted
            ):
                raise Invalid("status-not is a list of status codes")
        if "took-at-least" in expect:
            least = expect["took-at-least"]
            if isinstance(least, bool) or not isinstance(least, (int, float)) or not 0 < least <= WAIT_LIMIT:
                raise Invalid(f"took-at-least is a number of seconds above 0, at most {WAIT_LIMIT}")
        if "body_empty" in expect and not isinstance(expect["body_empty"], bool):
            raise Invalid("body_empty is true or false")
        if "may-be-cut" in expect and not isinstance(expect["may-be-cut"], bool):
            raise Invalid("may-be-cut is true or false")
        if "body-lacks" in expect and (not isinstance(expect["body-lacks"], str) or not expect["body-lacks"]):
            raise Invalid("body-lacks is a text that the body must not have")
        for field in ("headers", "header"):
            if field in expect:
                _strings(expect[field], field)
        if "no_header" in expect:
            if not isinstance(expect["no_header"], list) or not all(
                isinstance(n, str) and TOKEN.fullmatch(n) for n in expect["no_header"]
            ):
                raise Invalid("no_header is a list of header names")
        if "request" in step:
            request = step["request"]
            if not isinstance(request, dict):
                raise Invalid("request is an object")
            if unknown := set(request) - REQUEST_FIELDS:
                raise Invalid(f"unknown field {sorted(unknown)[0]!r} in request")
            headers = _strings(request.get("headers", {}), "headers")
            cookies = _strings(request.get("cookies", {}), "cookies")
            for cname in cookies:
                if not TOKEN.fullmatch(cname):
                    raise Invalid(f"a bad cookie name {cname!r}")
            if cookies and any(n.lower() == "cookie" for n in headers):
                raise Invalid("cookies and a Cookie header cannot both be set")
            for where, text in list(headers.items()) + list(cookies.items()):
                _refs(text, saved | COUNTERS, f"the value of {where!r}")
            if not isinstance(request.get("path", "/"), str):
                raise Invalid("path is a text")
            if "sign" in request:
                sign = request["sign"]
                if not isinstance(sign, dict) or set(sign) - SIGN_FIELDS:
                    raise Invalid(f"sign is an object with {', '.join(sorted(SIGN_FIELDS))}")
                if not isinstance(sign.get("seed"), str) or not SEED.fullmatch(sign["seed"]):
                    raise Invalid("sign needs a seed: the 32 bytes of the private key as 43 characters of base64url")
                if "agent" in sign and not (isinstance(sign["agent"], str) and AGENT_URL.fullmatch(sign["agent"])):
                    raise Invalid("the agent of sign is a plain https address")
                for field, least in (("lifetime", 1), ("age", -WAIT_LIMIT)):
                    value = sign.get(field, least)
                    if type(value) is not int or not least <= value <= 30 * 86400:
                        raise Invalid(f"the {field} of sign is a whole number of seconds")
                if "host" in sign and not (isinstance(sign["host"], str) and usable(sign["host"])):
                    raise Invalid("the host of sign is a text")
                if any(n.lower() in ("signature", "signature-input", "signature-agent") for n in headers):
                    raise Invalid("sign and a signature header cannot both be set")
        if "save" in step:
            if step.get("repeat", 1) != 1 or "parallel" in step:
                raise Invalid("save cannot be combined with repeat or parallel")
            spec = step["save"]
            if not isinstance(spec, dict) or not spec:
                raise Invalid("save is a map of names to what to keep")
            for name, keep in spec.items():
                if not NAME.fullmatch(name) or name in COUNTERS:
                    raise Invalid(f"a bad saved name {name!r}")
                if not isinstance(keep, dict) or len(keep) != 1 or not set(keep) <= {"cookie", "header", "work"}:
                    raise Invalid(f"save {name} keeps a cookie, a header or the proof of the work of a header")
                kind, field = next(iter(keep.items()))
                if not isinstance(field, str) or not TOKEN.fullmatch(field):
                    raise Invalid(f"save {name} has a bad {kind} name")
            saved.update(spec)
    return case


def load(path):
    try:
        return validate(json.loads(path.read_text()))
    except (OSError, ValueError, KeyError, TypeError, Invalid) as error:
        sys.exit(f"{path}: {error if not isinstance(error, KeyError) else f'missing field {error}'}")


def features():
    """The cases of this directory by their short name, in the order of the names."""
    return {path.stem.removeprefix("case-"): path for path in sorted(CASES.glob("case-*.json"))}


def two_proxies(case):
    """Whether a step of the case goes to a second proxy."""
    return any(step.get("proxy", 1) == 2 for step in case["steps"])


def listing():
    """One line for each feature: its name and what its case says about itself."""
    found = features()
    width = max(map(len, found), default=0)
    lines = []
    for name, path in found.items():
        case = load(path)
        by_hand = "  (needs a step by hand first)" if case.get("first") else ""
        second = "  (needs a second proxy, -port2)" if two_proxies(case) else ""
        lines.append(f"{name.ljust(width)}  {case.get('about', '')}{by_hand}{second}")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-target", "--target", default="127.0.0.1", help="address of Arkgate")
    parser.add_argument("-port", "--port", type=int, default=18080)
    parser.add_argument("-port2", "--port2", type=int, help="port of a second Arkgate with the same policy and the same store, for a case about several proxies. The dev profile has one on 18090")
    parser.add_argument("-target2", "--target2", help="address of the second Arkgate, if it is not at the target. Without -port2 its port is the one of -port")
    parser.add_argument("-case", "--case", type=pathlib.Path, action="append", help="a case file or a directory")
    parser.add_argument("-feature", "--feature", action="append", help="a case of testkit/cases by its name, see -list")
    parser.add_argument("-list", "--list", action="store_true", help="print the names for -feature and stop")
    parser.add_argument("-host", "--host", help="value of the Host header, if it is not the target")
    parser.add_argument("-tls", "--tls", action="store_true", help="connect with HTTPS")
    parser.add_argument("-ca", "--ca", help="certificate to trust with -tls")
    parser.add_argument("-timeout", "--timeout", type=float, default=10)
    options = parser.parse_args()

    if options.list:
        print("\n".join(listing()))
        return 0
    if options.target2 and options.port2 is None:
        options.port2 = options.port
    known = features()
    for name in options.feature or []:
        if name not in known:
            sys.exit(f"no feature {name!r}. The names are: {', '.join(known)}")
        options.case = (options.case or []) + [known[name]]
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
        if two_proxies(case) and options.port2 is None:
            if path in (options.case or []):
                sys.exit(f"{path.name} needs a second proxy. Name its port with -port2, which is 18090 in the dev profile.")
            print(f"\n{path.name}: skipped, it needs a second proxy. Name its port with -port2.")
            continue
        print(f"\n{path.name}: {case.get('about', '')}")
        saved = {"run": str(random.SystemRandom().randint(1, 254))}
        for step in case["steps"]:
            problems, seen = run(step, options, saved)
            statuses = ", ".join(f"{status} x{count}" if count > 1 else str(status) for status, count in sorted(seen.items()))
            print(f"  {'FAIL' if problems else 'ok  '}  {step['name']}  [{statuses or 'no answer'}]")
            for problem in problems:
                print(f"          {problem}")
            good, bad = good + (not problems), bad + bool(problems)
    second = f" and {options.target2 or options.target}:{options.port2}" if options.port2 is not None else ""
    print(f"\n{good} passed, {bad} failed, target {options.target}:{options.port}{second}")
    if bad:
        print("The page Events of the web UI shows the decision and the reason for each request.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
