# Local proxy pilot

Use synthetic traffic only. Start from the repository root with Docker Compose and Python 3.
The first build downloads images and dependencies. The smoke test connects only to loopback.

```sh
cd deploy/compose
docker compose --profile dev config --quiet
docker compose --profile dev up -d --build
python3 smoke.py
docker compose --profile dev logs proxy
```

| Loopback port | Mode | Expected result |
| --- | --- | --- |
| 18080 | waf | Fixed application upstream |
| 18081 | waf+gateway | Application selected by route |
| 18082 | gateway | Routing without WAF rules |

On the first two ports, GET /deny returns 403, /reply returns 429 with the body slow,
/watch reaches the application and /trap goes to the isolated honeypot.
On port 18082, /deny reaches the application. Both mocks return only their own name.
The fixture starts a Redis-compatible store. Its sample policy has no rate limits and the process file does not enable synchronization.
The all role runs the file compiler and proxy in one process. No admin API is exposed.

The configuration directory is mounted read-only. Edit config/policy.kdl on the host
to try reload. The proxy checks every second and runs embedded tests before activation.
Keep the embedded test for /deny valid. On a failed reload, check the active version
in JSON audit output. Metrics listen only on 127.0.0.1:9090 inside the container.
The snapshots volume contains the local cache and its private signing key. Keep it private.

This profile uses private subnets 172.28.190.0/24 through 172.28.192.0/24.
If they overlap other Docker networks, adjust both compose.yaml and config/arkgate.kdl.
Stop the profile while retaining its last known good policy with the following command.

```sh
docker compose --profile dev down
```
