"""A small client of the admin API for the smoke tests in this directory."""
import http.client
import json
import ssl
import time


class Admin:
    def __init__(self, port, authority):
        self.port = port
        self.context = ssl.create_default_context(cafile=authority)

    def call(self, who, method, path, body=None):
        connection = http.client.HTTPSConnection("localhost", self.port, context=self.context, timeout=20)
        # A browser leaves the port out of the origin when it is the default of HTTPS.
        origin = "https://localhost" if self.port == 443 else f"https://localhost:{self.port}"
        headers = {"Origin": origin, "Content-Type": "application/json", **who}
        connection.request(method, f"/api/v1/{path}", json.dumps(body or {}), headers)
        answer = connection.getresponse()
        return answer, json.loads(answer.read())

    def expect(self, status, *request):
        answer, body = self.call(*request)
        assert answer.status == status, (request[1:3], answer.status, body)
        return answer, body

    def sign_in(self, name, password):
        answer, body = self.expect(200, {}, "POST", "session", {"name": name, "password": password})
        return {"Cookie": answer.getheader("Set-Cookie").split(";")[0], "X-Arkgate-Token": body["csrf"]}

    def replicas(self, who):
        return self.expect(200, who, "GET", "overview")[1]["replicas"]


def eventually(ready, seconds=60):
    """Waits for a condition. A connection that fails counts as not yet."""
    end = time.monotonic() + seconds
    while True:
        try:
            if ready():
                return
        except OSError:
            pass
        assert time.monotonic() < end, "expected state was not reached"
        time.sleep(0.5)
