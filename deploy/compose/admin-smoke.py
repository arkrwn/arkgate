"""Starts the prod profile with the admin role and takes a change through it.

Uses throwaway certificates and accounts and removes everything at the end.
Connects to loopback only. The upstream does not exist and is not contacted.
"""
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from admin_api import Admin, eventually  # noqa: E402

PORT = int(os.environ.get("ARKGATE_ADMIN_PORT", "9444"))
COMPOSE = ["docker", "compose", "-p", "arkgate-smoke", "-f", "prod.yaml", "-f", "admin.yaml", "--profile", "prod"]


def main():
    with tempfile.TemporaryDirectory(dir=HERE) as directory:
        tls = pathlib.Path(directory)
        tls.chmod(0o755)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=localhost", "-keyout", tls / "tls.key", "-out", tls / "tls.crt"],
                       check=True, stderr=subprocess.DEVNULL)
        # The container user is not the owner. The key is worthless.
        (tls / "tls.key").chmod(0o644)
        (tls / "ca.crt").write_bytes((tls / "tls.crt").read_bytes())
        env = {**os.environ, "ARKGATE_TLS": str(tls), "ARKGATE_ADMIN_PORT": str(PORT),
               "ARKGATE_BIND": "127.0.0.1", "ARKGATE_PORT": os.environ.get("ARKGATE_PORT", "9445")}

        def compose(*args, **options):
            return subprocess.run([*COMPOSE, *args], cwd=HERE, env=env, check=True, text=True, **options)

        try:
            compose("up", "-d", "--build", "--wait")
            check(compose, tls)
        except BaseException:
            subprocess.run([*COMPOSE, "logs", "--tail", "40"], cwd=HERE, env=env)
            raise
        finally:
            compose("down", "-v")


def check(compose, tls):
    compose("cp", "admin:/state/tls/self-signed.crt", str(tls / "admin.crt"))
    admin = Admin(PORT, tls / "admin.crt")

    def account(name, role):
        password = secrets.token_hex(16)
        compose("exec", "-T", "admin", "arkgate", "account", "/config/admin.kdl", "set", name, "--role", role,
                input=password + "\n")
        return admin.sign_in(name, password)

    admin.expect(401, {}, "GET", "policy")
    editor, approver = account("smoke-editor", "editor"), account("smoke-approver", "approver")
    eventually(lambda: admin.replicas(editor)[0]["sequence"] == 1)
    text = admin.expect(200, editor, "GET", "policy")[1]["version"]["text"]
    change = {"base": 1, "summary": "Smoke test", "text": text + "\n// smoke test\n"}
    admin.expect(201, editor, "POST", "proposals", change)
    admin.expect(403, editor, "POST", "proposals/1/approve")
    admin.expect(200, approver, "POST", "proposals/1/approve")
    eventually(lambda: admin.replicas(editor)[0]["sequence"] == 2)
    # The proxy sees the snapshots and the public key, and cannot write them.
    visible = compose("exec", "-T", "proxy", "sh", "-c",
                      "ls -R /state /store /trust; touch /store/x /trust/x 2>&1 || true",
                      capture_output=True).stdout
    for name in ("signing.pem", "accounts.json", "audit.jsonl", "proposals"):
        assert name not in visible, name
    assert "active.json" in visible and visible.count("Read-only file system") == 2, visible
    compose("stop", "admin")
    time.sleep(3)
    state = compose("ps", "proxy", "--format", "{{.State}}", capture_output=True).stdout.strip()
    assert state == "running", state
    print("ok: a change went from the UI API to the proxy, which outlives the admin role")


if __name__ == "__main__":
    main()
