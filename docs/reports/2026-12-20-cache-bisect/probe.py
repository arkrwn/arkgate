# One keep-alive connection, the same GET again and again, as the load tool sends it.
import http.client, sys, time, json
n = int(sys.argv[1]); lat = []; reconnects = 0; headers = {}
c = http.client.HTTPConnection("127.0.0.1", 18200)
h = {"X-Bench-Kind": "get", "User-Agent": "arkgate-bench", "Accept": "application/json"}
for i in range(n):
    t = time.perf_counter()
    try:
        c.request("GET", "/api/items?page=2&sort=name", headers=h)
        r = c.getresponse(); r.read()
    except Exception:
        reconnects += 1; c.close(); c = http.client.HTTPConnection("127.0.0.1", 18200)
        c.request("GET", "/api/items?page=2&sort=name", headers=h)
        r = c.getresponse(); r.read()
    lat.append((time.perf_counter() - t) * 1e6)
    if r.will_close: reconnects += 1
    headers = dict(r.getheaders())
lat = sorted(lat[n // 10:])
print(json.dumps({"requests": len(lat), "p50_us": round(lat[len(lat)//2], 1), "p90_us": round(lat[int(len(lat)*.9)], 1), "p99_us": round(lat[int(len(lat)*.99)], 1), "closed_or_reconnected": reconnects, "last_headers": headers}))
