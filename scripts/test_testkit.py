import contextlib
import importlib.util
import io
import json
import pathlib
import socket
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_testkit():
    with mock.patch.object(sys, "argv", ["test.py", "x"]):
        spec = importlib.util.spec_from_file_location("arkgate_testkit", ROOT / "testkit/test.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


def reply(status, headers, body=b"ok"):
    lines = [f"HTTP/1.1 {status}"] + [f"{name}: {value}" for name, value in headers]
    lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


class RawServer:
    """One answer per connection, from a fixed list, on loopback."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.requests = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.closed = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.closed:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                data = b""
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    head, _, rest = data.partition(b"\r\n\r\n")
                    length = 0
                    for line in head.decode("latin-1").splitlines():
                        if line.lower().startswith("content-length:"):
                            length = int(line.split(":", 1)[1])
                    while len(rest) < length:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        rest += chunk
                        data += chunk
                except OSError:
                    pass
                self.requests.append(data.decode("latin-1"))
                answer = self.answers.pop(0) if self.answers else reply("200 OK", [])
                try:
                    conn.sendall(answer)
                except OSError:
                    pass

    def close(self):
        self.closed = True
        self.listener.close()
        self.thread.join(timeout=5)


class TestkitFlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tk = load_testkit()

    def run_steps(self, answers, steps):
        server = RawServer(answers)
        options = types.SimpleNamespace(
            target="127.0.0.1", port=server.port, tls=False, host=None, ca=None, timeout=5
        )
        saved = {}
        results = []
        try:
            for step in steps:
                results.append(self.tk.run(step, options, saved)[0])
        finally:
            requests = list(server.requests)
            server.close()
        return results, saved, requests

    def test_a_saved_cookie_and_header_are_sent_on_the_next_step(self):
        steps = [
            {
                "name": "start",
                "request": {"method": "POST", "path": "/start"},
                "save": {
                    "ticket": {"cookie": "__Host-arkgate-flow-checkout"},
                    "hdr": {"header": "x-ticket"},
                },
                "expect": {"status": 200, "header": {"cache-control": "no-store"}},
            },
            {
                "name": "next",
                "request": {
                    "method": "POST",
                    "path": "/next",
                    "headers": {"X-From": "${hdr}"},
                    "cookies": {"__Host-arkgate-flow-checkout": "${ticket}"},
                },
                "expect": {"status": 200, "body_empty": False, "no_header": ["set-cookie"]},
            },
        ]
        answers = [
            reply(
                "200 OK",
                [
                    ("Cache-Control", "no-store"),
                    ("Set-Cookie", "__Host-arkgate-flow-checkout=tok123; Path=/; HttpOnly"),
                    ("X-Ticket", "hdr456"),
                ],
                b'{"ok":true}',
            ),
            reply("200 OK", [], b"done"),
        ]
        results, saved, requests = self.run_steps(answers, steps)
        self.assertEqual(results, [[], []])
        self.assertEqual(saved, {"ticket": "tok123", "hdr": "hdr456"})
        self.assertEqual(len(requests), 2)
        self.assertIn("Cookie: __Host-arkgate-flow-checkout=tok123", requests[1])
        self.assertIn("x-from: hdr456", requests[1].lower())

    def test_a_missing_cookie_to_save_is_a_problem_and_keeps_nothing(self):
        steps = [
            {
                "name": "start",
                "request": {"path": "/start"},
                "save": {"ticket": {"cookie": "__Host-arkgate-flow-checkout"}},
                "expect": {"status": 200},
            }
        ]
        results, saved, requests = self.run_steps([reply("200 OK", [], b"ok")], steps)
        self.assertEqual(len(requests), 1)
        self.assertEqual(saved, {})
        self.assertTrue(any("save ticket" in problem for problem in results[0]), results)

    def test_a_saved_value_with_a_control_character_is_never_sent(self):
        steps = [
            {
                "name": "start",
                "request": {"path": "/start"},
                "save": {"hdr": {"header": "x-ticket"}},
                "expect": {"status": 200},
            },
            {
                "name": "next",
                "request": {"path": "/next", "headers": {"X-From": "${hdr}"}},
                "expect": {"status": 200},
            },
        ]
        answers = [reply("200 OK", [("X-Ticket", "bad\x01value")], b"ok")]
        results, saved, requests = self.run_steps(answers, steps)
        self.assertEqual(len(requests), 1)
        self.assertEqual(saved, {})
        self.assertTrue(results[0], results)

    def test_a_saved_value_that_is_no_cookie_is_never_sent_as_one(self):
        steps = [
            {
                "name": "start",
                "request": {"path": "/start"},
                "save": {"ticket": {"cookie": "sid"}},
                "expect": {"status": 200},
            },
            {
                "name": "next",
                "request": {
                    "path": "/next",
                    "cookies": {"__Host-arkgate-flow-checkout": "${ticket}"},
                },
                "expect": {"status": 200},
            },
        ]
        answers = [reply("200 OK", [("Set-Cookie", 'sid="a b"')], b"ok")]
        results, saved, requests = self.run_steps(answers, steps)
        self.assertEqual(len(requests), 1)
        self.assertTrue(any("cannot be used in a cookie" in p for p in results[1]), results)

    def test_an_oversize_saved_value_is_refused(self):
        steps = [
            {
                "name": "start",
                "request": {"path": "/start"},
                "save": {"hdr": {"header": "x-ticket"}},
                "expect": {"status": 200},
            }
        ]
        answers = [reply("200 OK", [("X-Ticket", "x" * 9000)], b"ok")]
        results, saved, _requests = self.run_steps(answers, steps)
        self.assertEqual(saved, {})
        self.assertTrue(any("not usable" in p for p in results[0]), results)

    def test_an_unknown_saved_value_is_a_problem_not_a_crash(self):
        steps = [
            {
                "name": "next",
                "request": {"path": "/next", "cookies": {"sid": "${missing}"}},
                "expect": {"status": 200},
            }
        ]
        results, _saved, requests = self.run_steps([], steps)
        self.assertEqual(requests, [])
        self.assertTrue(any("missing" in p for p in results[0]), results)

    def test_body_empty_and_no_header_are_checked(self):
        steps = [
            {
                "name": "next",
                "request": {"path": "/next"},
                "expect": {"status": 200, "body_empty": True, "no_header": ["set-cookie"]},
            }
        ]
        answers = [reply("200 OK", [("Set-Cookie", "sid=1")], b"x")]
        results, _saved, _requests = self.run_steps(answers, steps)
        self.assertEqual(len(results[0]), 2, results)

    def test_existing_cases_still_validate(self):
        for path in sorted((ROOT / "testkit/cases").glob("case-*.json")):
            with self.subTest(path=path.name):
                self.tk.validate(json.loads(path.read_text()))

    def test_bad_cases_are_refused(self):
        good = {
            "name": "s",
            "request": {"path": "/x"},
            "expect": {"status": 200},
        }
        cases = [
            {**good, "surprise": 1},
            {**good, "expect": {"status": 200, "surprise": 1}},
            {**good, "request": {"path": "/x", "cookies": {"sid": "${missing}"}}},
            {**good, "save": {"t": {"cookie": "sid"}}, "repeat": 2},
            {**good, "save": {"bad-name": {"cookie": "sid"}}},
            {**good, "save": {"t": {"cookie": "sid", "header": "x-y"}}},
            {
                **good,
                "request": {
                    "path": "/x",
                    "headers": {"Cookie": "sid=1"},
                    "cookies": {"sid": "1"},
                },
            },
            {**good, "expect": {"status": 200, "body_empty": "yes"}},
            {**good, "expect": {"status": 200, "no_header": "set-cookie"}},
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(self.tk.Invalid):
                    self.tk.validate({"steps": [case]})

    def test_a_status_that_must_not_come_fails_the_step_and_any_other_passes(self):
        step = {"name": "s", "request": {"path": "/"}, "expect": {"status-not": [403]}}
        results, _, _ = self.run_steps([reply("403 Forbidden", []), reply("404 Not Found", [])], [step, step])
        self.assertEqual(results, [["status 403, expected another one"], []])

    def test_an_answer_that_ends_early_fails_its_step_unless_the_step_allows_it(self):
        # The header promises 50 bytes and the connection ends after 14, as
        # an answer does that the proxy cut.
        early = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\nthe first part"
        plain = {"name": "s", "request": {"path": "/"}, "expect": {"status": 200}}
        allowed = {"name": "s", "request": {"path": "/"}, "expect": {"status": 200, "may-be-cut": True, "body-lacks": "the rest"}}
        found = {"name": "s", "request": {"path": "/"}, "expect": {"status": 200, "may-be-cut": True, "body-lacks": "first"}}
        results, _, requests = self.run_steps([early, early, early], [plain, allowed, found])
        self.assertEqual(len(requests), 3)
        self.assertEqual(results[0], ["the answer ended before it was whole"])
        self.assertEqual(results[1], [])
        self.assertEqual(results[2], ["body has 'first', which it must not have"])
        # A whole answer is judged the same with and without the word.
        whole = reply("200 OK", [], b"all of it")
        results, _, _ = self.run_steps([whole, whole], [allowed, {**plain, "expect": {"status": 200, "body-lacks": "of it"}}])
        self.assertEqual(results, [[], ["body has 'of it', which it must not have"]])

    def test_a_wrong_may_be_cut_or_body_lacks_is_refused(self):
        step = {"name": "s", "request": {"path": "/"}}
        for expect in ({"may-be-cut": "yes"}, {"may-be-cut": 1}, {"body-lacks": ""}, {"body-lacks": 7}, {"body-lacks": None}):
            with self.assertRaises(self.tk.Invalid, msg=repr(expect)):
                self.tk.validate({"steps": [{**step, "expect": {"status": 200, **expect}}]})
        self.tk.validate({"steps": [{**step, "expect": {"status": [200, 502], "may-be-cut": True, "body-lacks": "x"}}]})

    def test_a_wait_comes_before_the_request_of_its_step(self):
        step = {"name": "s", "wait": 2, "request": {"path": "/"}, "expect": {"status": 200}}
        slept = []
        with mock.patch.object(self.tk.time, "sleep", slept.append):
            results, _, requests = self.run_steps([], [step])
        self.assertEqual((results, slept, len(requests)), ([[]], [2], 1))

    def test_a_wrong_wait_or_status_list_is_refused_before_anything_is_sent(self):
        step = {"name": "s", "request": {"path": "/"}, "expect": {"status": 200}}
        for field, value in [("wait", -1), ("wait", 3601), ("wait", True), ("wait", "2")]:
            with self.subTest(field=field, value=value), self.assertRaises(self.tk.Invalid):
                self.tk.validate({"steps": [{**step, field: value}]})
        for value in [403, [], ["403"], [True]]:
            with self.subTest(value=value), self.assertRaises(self.tk.Invalid):
                self.tk.validate({"steps": [{**step, "expect": {"status-not": value}}]})
        self.tk.validate({"steps": [{**step, "wait": 0.5, "expect": {"status-not": [403, 429]}}]})


    def test_a_step_counts_its_requests_and_a_run_has_one_number(self):
        step = {
            "name": "s",
            "repeat": 3,
            "request": {
                "path": "/items/${n}?run=${run}&kept=${jndi:x}",
                "headers": {"X-Client": "198.18.${run}.${n}"},
            },
            "expect": {"status": 200},
        }
        self.tk.validate({"steps": [step]})
        results, saved, requests = self.run_steps([], [step])
        self.assertEqual((results, saved), ([[]], {}))
        for at, request in enumerate(requests, 1):
            # Only the two counters are replaced in a path.
            self.assertIn(f"GET /items/{at}?run=1&kept=${{jndi:x}} HTTP/1.1", request)
            self.assertIn(f"x-client: 198.18.1.{at}", request.lower())
        # Without repeat the count is 1, and requests at once count too.
        alone = {**step, "repeat": 1}
        _, _, requests = self.run_steps([], [alone])
        self.assertIn("GET /items/1?", requests[0])
        _, _, requests = self.run_steps([], [{**alone, "parallel": 3}])
        paths = sorted(request.split(" ")[1].split("?")[0] for request in requests)
        self.assertEqual(paths, ["/items/1", "/items/2", "/items/3"])

    def test_a_counter_is_no_name_to_save_and_a_saved_value_never_goes_into_a_path(self):
        step = {"name": "s", "request": {"path": "/x"}, "expect": {"status": 200}}
        for name in ("n", "run"):
            with self.subTest(name=name), self.assertRaises(self.tk.Invalid):
                self.tk.validate({"steps": [{**step, "save": {name: {"cookie": "sid"}}}]})
        steps = [
            {**step, "save": {"sid": {"header": "x-sid"}}},
            {"name": "next", "request": {"path": "/x/${sid}"}, "expect": {"status": 200}},
        ]
        _, saved, requests = self.run_steps([reply("200 OK", [("X-Sid", "../admin")])], steps)
        self.assertEqual(saved, {"sid": "../admin"})
        self.assertIn("GET /x/${sid} HTTP/1.1", requests[1])
        with self.assertRaises(self.tk.Invalid):
            self.tk.validate({"steps": [{**step, "request": {"path": 7}}]})

class TestkitFeatureTest(unittest.TestCase):
    """The names of -feature and -list, and what main does with them."""

    @classmethod
    def setUpClass(cls):
        cls.tk = load_testkit()

    def main(self, *args):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["test.py", *args]), contextlib.redirect_stdout(out):
            try:
                code = self.tk.main()
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue()

    def test_a_run_of_a_case_has_one_number_from_1_to_254(self):
        case = {"about": "a", "steps": [
            {"name": "one", "request": {"path": "/a/${run}"}, "expect": {"status": 200}},
            {"name": "two", "request": {"path": "/b", "headers": {"X-Client": "198.18.${run}.7"}}, "expect": {"status": 200}},
        ]}
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "case-numbers.json"
            path.write_text(json.dumps(case))
            seen = set()
            for _ in range(6):
                server = RawServer([])
                try:
                    code, out = self.main("-case", str(path), "-port", str(server.port))
                finally:
                    requests = list(server.requests)
                    server.close()
                self.assertEqual(code, 0, out)
                number = requests[0].split(" ")[1].removeprefix("/a/")
                self.assertTrue(number.isdigit() and 1 <= int(number) <= 254, number)
                # The same number for every step of the run.
                self.assertIn(f"x-client: 198.18.{number}.7", requests[1].lower())
                seen.add(number)
            self.assertGreater(len(seen), 1)

    def test_every_case_of_the_directory_has_a_name_and_says_what_it_checks(self):
        found = self.tk.features()
        files = sorted((ROOT / "testkit/cases").glob("*.json"))
        self.assertEqual(sorted(found.values()), files)
        self.assertEqual(found["sqli"].name, "case-sqli.json")
        lines = self.tk.listing()
        self.assertEqual(len(lines), len(files))
        for line in lines:
            name, _, about = line.partition("  ")
            self.assertIn(name, found)
            self.assertTrue(about.strip(), line)

    def test_list_prints_the_names_and_sends_nothing(self):
        server = RawServer([])
        try:
            code, out = self.main("-list", "-port", str(server.port))
        finally:
            requests = list(server.requests)
            server.close()
        self.assertEqual(code, 0)
        self.assertIn("sqli ", out)
        self.assertIn("needs a step by hand first", out)
        self.assertEqual(requests, [])

    def test_a_feature_runs_its_case_and_no_other(self):
        steps = json.loads((ROOT / "testkit/cases/case-sqli.json").read_text())["steps"]
        server = RawServer([reply("403 Forbidden", [])] * len(steps))
        try:
            code, out = self.main("-feature", "sqli", "-port", str(server.port))
        finally:
            requests = list(server.requests)
            server.close()
        self.assertEqual(code, 0, out)
        self.assertIn("case-sqli.json", out)
        self.assertNotIn("case-xss.json", out)
        self.assertEqual(len(requests), len(steps))
        self.assertIn(f"{len(steps)} passed, 0 failed", out)

    def test_a_feature_that_needs_a_step_by_hand_runs_when_it_is_named(self):
        server = RawServer([reply("403 Forbidden", [])] * 8)
        try:
            code, out = self.main("-feature", "my-change", "-port", str(server.port))
        finally:
            server.close()
        self.assertNotIn("skipped", out)
        self.assertIn("case-my-change.json", out)
        self.assertIn(code, (0, 1))

    def fleet(self, folder):
        """A case of three steps, the second of which goes to a second proxy."""
        case = {"about": "two proxies", "steps": [
            {"name": "one", "request": {"path": "/a"}, "expect": {"status": 200}},
            {"name": "two", "proxy": 2, "request": {"path": "/b"}, "expect": {"status": 200}},
            {"name": "three", "proxy": 1, "request": {"path": "/c"}, "expect": {"status": 200}},
        ]}
        path = pathlib.Path(folder) / "case-two.json"
        path.write_text(json.dumps(case))
        return path

    def test_a_step_for_the_second_proxy_goes_to_its_port_and_the_others_do_not(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.fleet(folder)
            first, second = RawServer([]), RawServer([])
            try:
                code, out = self.main("-case", str(path), "-port", str(first.port), "-port2", str(second.port))
            finally:
                to_first, to_second = list(first.requests), list(second.requests)
                first.close()
                second.close()
        self.assertEqual(code, 0, out)
        self.assertEqual([request.split(" ")[1] for request in to_first], ["/a", "/c"])
        self.assertEqual([request.split(" ")[1] for request in to_second], ["/b"])
        self.assertIn(f"3 passed, 0 failed, target 127.0.0.1:{first.port} and 127.0.0.1:{second.port}", out)

    def test_the_second_proxy_can_be_at_an_address_of_its_own(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.fleet(folder)
            first, second = RawServer([]), RawServer([])
            try:
                code, out = self.main("-case", str(path), "-port", str(first.port),
                                      "-target2", "localhost", "-port2", str(second.port))
            finally:
                to_first, to_second = list(first.requests), list(second.requests)
                first.close()
                second.close()
        self.assertEqual(code, 0, out)
        self.assertEqual([request.split(" ")[1] for request in to_first], ["/a", "/c"])
        self.assertEqual([request.split(" ")[1] for request in to_second], ["/b"])
        # Each proxy is asked under its own name.
        self.assertTrue(all("Host: 127.0.0.1\r\n" in request for request in to_first), to_first)
        self.assertTrue(all("Host: localhost\r\n" in request for request in to_second), to_second)
        self.assertIn(f"3 passed, 0 failed, target 127.0.0.1:{first.port} and localhost:{second.port}", out)

    def test_the_second_address_alone_takes_the_port_of_the_first(self):
        options = types.SimpleNamespace(target="a.example", port=443, port2=None, target2="b.example")
        parsed = self.tk.place_of({"proxy": 1}, options)
        self.assertEqual(parsed, ("a.example", 443))
        with tempfile.TemporaryDirectory() as folder:
            path = self.fleet(folder)
            first = RawServer([])
            try:
                code, out = self.main("-case", str(path), "-port", str(first.port), "-target2", "localhost")
            finally:
                requests = list(first.requests)
                first.close()
        self.assertEqual(code, 0, out)
        self.assertEqual([request.split(" ")[1] for request in requests], ["/a", "/b", "/c"])
        self.assertIn(f"and localhost:{first.port}", out)

    def test_a_case_for_two_proxies_sends_nothing_without_the_second_port(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.fleet(folder)
            server = RawServer([])
            try:
                # Named: the run stops and says what is missing.
                named, out = self.main("-case", str(path), "-port", str(server.port))
                self.assertIn("needs a second proxy", str(named))
                self.assertIn("-port2", str(named))
                self.assertEqual(out, "")
                # Found in a directory: skipped, and the run is no failure.
                code, out = self.main("-case", folder, "-port", str(server.port))
            finally:
                requests = list(server.requests)
                server.close()
        self.assertEqual(requests, [])
        self.assertIn("case-two.json: skipped, it needs a second proxy", out)
        self.assertIn("0 passed, 0 failed", out)
        self.assertEqual(code, 0)

    def test_a_step_names_the_first_proxy_or_the_second_and_nothing_else(self):
        step = {"name": "s", "request": {"path": "/"}, "expect": {"status": 200}}
        for proxy in (1, 2):
            self.tk.validate({"steps": [{**step, "proxy": proxy}]})
        for proxy in (0, 3, "2", True, 2.0, None):
            with self.assertRaises(self.tk.Invalid, msg=repr(proxy)):
                self.tk.validate({"steps": [{**step, "proxy": proxy}]})
        # Without the port of the second proxy the step opens no connection.
        options = types.SimpleNamespace(target="127.0.0.1", port=9, tls=False, host=None, ca=None, timeout=1)
        problems, seen = self.tk.run({**step, "proxy": 2}, options)
        self.assertEqual(len(problems), 1)
        self.assertIn("-port2", problems[0])
        self.assertEqual(sum(seen.values()), 0)

    def test_the_list_marks_the_case_that_needs_a_second_proxy(self):
        code, out = self.main("-list")
        self.assertEqual(code, 0)
        marked = [line for line in out.splitlines() if "needs a second proxy, -port2" in line]
        self.assertEqual([line.split()[0] for line in marked], ["fleet", "given-fleet"])

    def test_an_unknown_feature_stops_with_the_names(self):
        code, out = self.main("-feature", "no-such-feature")
        self.assertIn("no feature 'no-such-feature'", str(code))
        self.assertIn("sqli", str(code))
        self.assertEqual(out, "")


if __name__ == "__main__":
    unittest.main()
