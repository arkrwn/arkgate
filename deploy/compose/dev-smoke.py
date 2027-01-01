"""Follows the first steps of the README: dev profile, test cases, web UI.

Builds and starts the dev profile under its own project name, runs the cases
of the testkit against its two proxies, takes a rule through the admin API
with two accounts, and removes everything. Connects to loopback only.
"""
import os
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
from admin_api import Admin, eventually  # noqa: E402

PORT, SECOND, UI = "18480", "18490", "9446"
COMPOSE = ["docker", "compose", "--profile", "dev"]
ENV = {**os.environ, "COMPOSE_PROJECT_NAME": "arkgate-dev-smoke", "ARKGATE_PORT": PORT, "ARKGATE_PORT_B": SECOND, "ARKGATE_ADMIN_PORT": UI}
RULE = '''    rule "mine" {
        when { path exact="/blocked-by-me" }
        action "block" status=403 reason="MY_RULE"
    }
'''


def compose(*args, **options):
    return subprocess.run([*COMPOSE, *args], cwd=HERE, env=ENV, check=True, text=True, **options)


def cases(*args):
    ports = ["-port", PORT, "-port2", SECOND]
    return subprocess.run([sys.executable, ROOT / "testkit/test.py", *ports, *args]).returncode


def active(admin, who, sequence):
    """Whether both proxies run the policy with this number."""
    replicas = admin.replicas(who)
    return len(replicas) == 2 and all(replica["sequence"] == sequence for replica in replicas)


def check(directory):
    shown = compose("logs", "--no-log-prefix", "accounts", capture_output=True).stdout
    passwords = dict(line.split() for line in shown.splitlines() if len(line.split()) == 2)
    certificate = pathlib.Path(directory) / "admin.crt"
    compose("cp", "admin:/state/tls/self-signed.crt", str(certificate))
    admin = Admin(int(UI), certificate)
    editor = admin.sign_in("editor", passwords["editor"])
    approver = admin.sign_in("approver", passwords["approver"])
    eventually(lambda: active(admin, editor, 1))
    assert cases() == 0, "a case failed"

    mine = ["-case", str(ROOT / "testkit/cases/case-my-change.json")]
    assert cases(*mine) == 1, "the rule exists before it was added"
    text = admin.expect(200, editor, "GET", "policy")[1]["version"]["text"]
    anchor = '    rule "deny" {\n'
    assert text.count(anchor) == 1
    change = {"base": 1, "summary": "Block a path", "text": text.replace(anchor, RULE + anchor)}
    admin.expect(201, editor, "POST", "proposals", change)
    admin.expect(403, editor, "POST", "proposals/1/approve")
    admin.expect(200, approver, "POST", "proposals/1/approve")
    eventually(lambda: active(admin, editor, 2))
    assert cases(*mine) == 0, "the approved rule does not work"
    print("ok: the first steps of the README work")


def main():
    try:
        compose("up", "-d", "--build")
        with tempfile.TemporaryDirectory() as directory:
            check(directory)
    except BaseException:
        subprocess.run([*COMPOSE, "logs", "--tail", "20", "admin", "proxy", "proxy-b"], cwd=HERE, env=ENV)
        raise
    finally:
        compose("down", "-v")


if __name__ == "__main__":
    main()
