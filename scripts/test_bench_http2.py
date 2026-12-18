import io
import sys
import unittest
from unittest import mock


class FakeProcess:
    last = None

    def __init__(self, args, **kwargs):
        self.args = args
        self.stdout = io.StringIO('{"kinds": {}}')
        FakeProcess.last = self

    def poll(self):
        return 0


class BenchHTTP2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with mock.patch.object(sys, "argv", ["bench.py"]):
            import scripts.bench as bench

        cls.bench = bench

    def test_http2_only_mode_needs_no_crs_checkout(self):
        with mock.patch.object(sys, "argv", ["bench.py", "--http2-only"]):
            import importlib

            module = importlib.reload(self.bench)
        self.assertTrue(module.HTTP2_ONLY)
        self.assertIsNone(module.RULES)
        self.assertEqual(module.OUT.name, "bench-http2")
        self.assertEqual(module.WORK.name, "bench-work")
        with mock.patch.object(sys, "argv", ["bench.py"]):
            importlib.reload(self.bench)

    def test_load_forwards_tls_and_protocol_flags(self):
        with mock.patch.object(self.bench.subprocess, "Popen", FakeProcess):
            self.bench.load(
                [], 100, 1, False, scheme="https", http2=True, insecure=True
            )
        args = FakeProcess.last.args
        self.assertIn("--scheme", args)
        self.assertIn("https", args)
        self.assertIn("--http2", args)
        self.assertIn("--insecure", args)

    def test_existing_plain_load_has_no_new_flags(self):
        with mock.patch.object(self.bench.subprocess, "Popen", FakeProcess):
            self.bench.load([], 100, 1, False)
        args = FakeProcess.last.args
        for flag in ["--scheme", "--http2", "--insecure"]:
            self.assertNotIn(flag, args)


if __name__ == "__main__":
    unittest.main()
