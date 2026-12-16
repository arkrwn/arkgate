"""Installs the chart with the admin role and takes a change through it.

Needs kubectl, helm, openssl and a throwaway cluster that knows the image
`arkgate:local`. Uses its own namespace, certificates and accounts. Refuses
any context that is not a local `kind` cluster.
"""
import ast
import http.client
import json
import pathlib
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
from admin_api import Admin, eventually  # noqa: E402

SPACE = "arkgate-smoke"
NAME = "waf-arkgate"
POLICY = """schema-version 1
rule "deny" mode="shadow" {
    when { path exact="/deny" }
    action "block" status=403 reason="DENY"
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
"""


def run(*args, **options):
    return subprocess.run([str(a) for a in args], check=True, text=True, **options)


def kubectl(*args, **options):
    return run("kubectl", "-n", SPACE, *args, **options)


def read(*args):
    return kubectl(*args, capture_output=True).stdout


# Runs in the cluster, because a forwarded port belongs to one pod. Each request
# opens a connection. Every status is an answer, also the 502 of no upstream.
CLIENT = """
import collections, http.client, pathlib, ssl, threading
tls = ssl.create_default_context(cafile="/tls/ca.crt")
tls.check_hostname = False
tls.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
seen = collections.Counter()
def loop():
    while not pathlib.Path("/tmp/stop").exists():
        try:
            c = http.client.HTTPSConnection("%s", 443, context=tls, timeout=10)
            c.request("GET", "/x")
            c.getresponse().read()
            c.close()
            seen["answers"] += 1
        except Exception as e:
            seen[repr(e)] += 1
threads = [threading.Thread(target=loop) for _ in range(4)]
[t.start() for t in threads]
[t.join() for t in threads]
print(dict(seen))
"""


class Forward:
    """`kubectl port-forward` to one target for as long as the block runs."""

    def __init__(self, target, port):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.command = ["kubectl", "-n", SPACE, "port-forward", target, f"{self.port}:{port}"]

    def __enter__(self):
        self.process = subprocess.Popen(self.command, stdout=subprocess.DEVNULL)
        eventually(lambda: socket.create_connection(("127.0.0.1", self.port), 1).close() is None)
        return self.port

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait()


def main():
    context = run("kubectl", "config", "current-context", capture_output=True).stdout.strip()
    assert context.startswith("kind-"), f"{context} is not a throwaway cluster"
    run("kubectl", "create", "namespace", SPACE)
    try:
        with tempfile.TemporaryDirectory() as directory:
            check(pathlib.Path(directory))
    except BaseException:
        for args in (["get", "pods,pvc,events"], ["describe", "pods"],
                     ["logs", "--prefix", "--tail=40", "-l", "app.kubernetes.io/name=arkgate"]):
            subprocess.run(["kubectl", "-n", SPACE, *args])
        raise
    finally:
        run("kubectl", "delete", "namespace", SPACE, "--wait=false")


def check(home):
    crt, key = home / "tls.crt", home / "tls.key"
    names = f"subjectAltName=DNS:localhost,DNS:{NAME}-admin.{SPACE}.svc"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=arkgate-smoke",
        "-addext", names, "-addext", "keyUsage=critical,digitalSignature,keyCertSign", "-keyout", key, "-out", crt, stderr=subprocess.DEVNULL)
    # One certificate plays the authority, both servers and the client.
    for secret in ("listener", "admin"):
        kubectl("create", "secret", "generic", secret, f"--from-file=tls.crt={crt}",
                f"--from-file=tls.key={key}", f"--from-file=ca.crt={crt}")
    (home / "token").write_text(secrets.token_hex(32))
    kubectl("create", "secret", "generic", "token", f"--from-file={home / 'token'}")
    values = {
        "image": {"repository": "arkgate", "tag": "local"},
        "tls": {"secretName": "listener"},
        # Nothing listens there. A request that the policy lets through
        # ends in an error of the gateway.
        "upstreams": [{"name": "app", "address": "127.0.0.1:9"}],
        "policy": POLICY,
        "admin": {"enabled": True, "tlsSecretName": "admin", "tokenSecretName": "token"},
    }
    (home / "values.json").write_text(json.dumps(values))
    install = ["helm", "upgrade", "--install", "waf", HERE / "arkgate", "-n", SPACE, "-f", home / "values.json",
               "--wait", "--timeout", "180s"]
    run(*install, "--set", "replicaCount=0")
    kubectl("rollout", "status", f"statefulset/{NAME}-admin", "--timeout=120s")
    (home / "signing.pub").write_text(read("exec", f"{NAME}-admin-0", "--", "cat", "/data/state/signing.pub"))
    run(*install, "--set-file", f"admin.publicKey={home / 'signing.pub'}")

    passwords = {name: secrets.token_hex(16) for name in ("editor", "approver")}
    for name, password in passwords.items():
        kubectl("exec", "-i", f"{NAME}-admin-0", "--", "arkgate", "account", "/config/admin.kdl", "set", name,
                "--role", name, input=password + "\n")

    def everyone(admin, who, number):
        replicas = admin.replicas(who)
        return len(replicas) == 2 and all(r["up"] and r["sequence"] == number for r in replicas)

    with Forward(f"service/{NAME}-admin", 443) as port:
        admin = Admin(port, crt)
        editor, approver = (admin.sign_in(name, passwords[name]) for name in ("editor", "approver"))
        eventually(lambda: everyone(admin, editor, 1))
        assert status(crt, key, "/deny") != 403
        text = POLICY.replace('mode="shadow"', 'mode="enforce"')
        admin.expect(201, editor, "POST", "proposals", {"base": 1, "summary": "Enforce", "text": text})
        admin.expect(403, editor, "POST", "proposals/1/approve")
        admin.expect(200, approver, "POST", "proposals/1/approve")
        eventually(lambda: everyone(admin, editor, 2))
    assert status(crt, key, "/deny") == 403
    print("ok: a change reached both replicas")

    # The volume keeps the key, the accounts and the versions.
    kubectl("delete", "pod", f"{NAME}-admin-0")
    kubectl("rollout", "status", f"statefulset/{NAME}-admin", "--timeout=120s")
    mode = read("exec", f"{NAME}-admin-0", "--", "stat", "-c", "%a", "/data/state/signing.pem").strip()
    assert mode == "600", mode
    with Forward(f"service/{NAME}-admin", 443) as port:
        admin = Admin(port, crt)
        editor, approver = (admin.sign_in(name, passwords[name]) for name in ("editor", "approver"))
        admin.expect(201, editor, "POST", "proposals", {"base": 2, "summary": "Back", "text": POLICY})
        admin.expect(200, approver, "POST", "proposals/2/approve")
        eventually(lambda: everyone(admin, editor, 3))
    print("ok: a new admin pod goes on where the old one stopped")

    print("ok: no request was lost in three rolling updates,", rolling(), "answers")

    closed = probe(read("get", "pods", "-l", "app.kubernetes.io/component=proxy", "-o",
                        "jsonpath={.items[0].status.podIP}"))
    assert closed, "a pod outside the network policy can read the metrics"
    print("ok: the metrics port is closed for other pods")


def rolling():
    """Replaces every proxy three times under load and returns the number of answers."""
    spec = {"apiVersion": "v1", "spec": {
        "containers": [{"name": "client", "image": "python:3.13-alpine", "command": ["python3", "-c", CLIENT % NAME],
                        "volumeMounts": [{"name": "tls", "mountPath": "/tls"}]}],
        "volumes": [{"name": "tls", "secret": {"secretName": "listener"}}]}}
    kubectl("run", "client", "--image=python:3.13-alpine", "--restart=Never", f"--overrides={json.dumps(spec)}")
    kubectl("wait", "--for=condition=Ready", "pod/client", "--timeout=120s")
    for _ in range(3):
        kubectl("rollout", "restart", f"deployment/{NAME}")
        kubectl("rollout", "status", f"deployment/{NAME}", "--timeout=180s")
    # The last old pod is still on its way out.
    time.sleep(10)
    kubectl("exec", "client", "--", "touch", "/tmp/stop")
    kubectl("wait", "--for=jsonpath={.status.phase}=Succeeded", "pod/client", "--timeout=60s")
    seen = ast.literal_eval(read("logs", "client"))
    assert list(seen) == ["answers"] and seen["answers"] > 500, seen
    return seen["answers"]


def probe(address):
    """Whether a pod without the labels of the chart fails to connect."""
    script = f"timeout 5 bash -c 'exec 3<>/dev/tcp/{address}/%d' && echo open || echo closed"
    spec = {"apiVersion": "v1", "spec": {"containers": [{
        "name": "probe", "image": "arkgate:local", "imagePullPolicy": "Never",
        # The listener port shows that the pod can reach the address at all.
        "command": ["bash", "-c", "; ".join(script % port for port in (8443, 9090))]}]}}
    kubectl("run", "probe", "--image=arkgate:local", "--restart=Never", f"--overrides={json.dumps(spec)}")
    kubectl("wait", "--for=jsonpath={.status.phase}=Succeeded", "pod/probe", "--timeout=60s")
    lines = read("logs", "probe").split()
    assert lines[0] == "open", lines
    return lines[1] == "closed"


def status(crt, key, path):
    """The status that a replica gives a client with the right certificate."""
    context = ssl.create_default_context(cafile=crt)
    context.load_cert_chain(crt, key)
    with Forward(f"service/{NAME}", 443) as port:
        connection = http.client.HTTPSConnection("localhost", port, context=context, timeout=20)
        connection.request("GET", path)
        return connection.getresponse().status


if __name__ == "__main__":
    main()
