"""Smoke test the dev profile using only local TCP sockets."""
import http.client
import time


def check(port, path, expected, content):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", path, headers={"Host": "example.com"})
        response = conn.getresponse()
        actual = response.status, response.read()
        if actual != (expected, content):
            raise RuntimeError(f"{port} {path}: got {actual!r}")
        print(port, path, response.status, content.decode())
    finally:
        conn.close()


if __name__ == "__main__":
    deadline = time.monotonic() + 30
    while True:
        try:
            check(18080, "/", 200, b"app")
            break
        except (OSError, http.client.HTTPException, RuntimeError):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)
    for port in (18080, 18081):
        check(port, "/deny", 403, b"")
        check(port, "/watch", 200, b"app")
        check(port, "/reply", 429, b"slow")
        check(port, "/trap", 200, b"honeypot")
    check(18082, "/deny", 200, b"app")
