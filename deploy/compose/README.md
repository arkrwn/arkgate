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

## Prod profile

`prod.yaml` runs the proxy role alone, built in release mode, for one host.
It has no mock services. The listener requires mutual TLS, so put an
ingress or load balancer in front that presents a client certificate.

1. Edit `prod/arkgate.kdl` and set the upstream to the private address of
   the application. Edit `prod/policy.kdl`, or point `ARKGATE_CONFIG` at
   your own directory with both files.
2. Put `tls.crt`, `tls.key` and `ca.crt` in a directory that the container
   user 10001 can read, and set `ARKGATE_TLS` to it. `ca.crt` is the
   authority that signs the client certificate of the ingress.
3. Check and start.

```sh
cd deploy/compose
ARKGATE_TLS=/path/to/tls docker compose -f prod.yaml --profile prod config --quiet
ARKGATE_TLS=/path/to/tls docker compose -f prod.yaml --profile prod up -d --build
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `ARKGATE_TLS` | none, required | Directory with the certificate, key and client authority |
| `ARKGATE_CONFIG` | `./prod` | Directory with `arkgate.kdl` and `policy.kdl` |
| `ARKGATE_BIND`, `ARKGATE_PORT` | `0.0.0.0`, `8443` | Host address and port |
| `ARKGATE_MEMORY` | `1g` | Memory limit of the container |

A listener uses one worker thread per CPU that the container can see. Add `threads <n>` to the process file to set the number yourself.
| `ARKGATE_IMAGE` | `arkgate:local` | Image name to build or pull |

Audit records go to the container log as JSON lines. Metrics listen on
loopback inside the container only, unless the admin role is added. The `snapshots` volume holds the last
known good policy and its signing key. This profile has not been run under
production traffic. For Kubernetes see the [Helm chart](../helm/arkgate).


## Admin role

`admin.yaml` adds the [admin role](../../docs/admin.md) and its web UI. The
proxy then follows the policy that is approved there.

1. Edit `managed/arkgate.kdl` and set the upstream. `managed/policy.kdl` is
   published as version 1 on the first start and is not read after that.
2. Start both roles.
3. Create at least one editor and one approver. Nobody can approve their
   own change.

```sh
cd deploy/compose
export ARKGATE_TLS=/path/to/tls
alias arkgate-prod='docker compose -f prod.yaml -f admin.yaml --profile prod'
arkgate-prod up -d --build
arkgate-prod exec -T admin arkgate account /config/admin.kdl set ada --role editor < password-of-ada
arkgate-prod exec -T admin arkgate account /config/admin.kdl set ben --role approver < password-of-ben
arkgate-prod logs admin
```

Open `https://localhost/`. The log shows the fingerprint of the
self-signed certificate. To use your own, mount it and add a `tls` line to
`managed/admin.kdl`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ARKGATE_ADMIN_BIND`, `ARKGATE_ADMIN_PORT` | `127.0.0.1`, `443` | Host address and port of the web UI |
| `ARKGATE_CONFIG` | `./managed` | Directory with `arkgate.kdl`, `admin.kdl` and `policy.kdl` |

The volume `admin-state` holds the accounts, every version, the audit log
and the signing key. Back it up together with `store`. The network
`control` uses the subnet 172.28.193.0/24. If that is taken, change it in
`admin.yaml` and in both process files.

`admin-smoke.py` starts everything with throwaway certificates and
accounts, takes a change through the API and removes it all again.
