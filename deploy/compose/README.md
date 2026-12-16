# Docker Compose

## Dev profile

Starts everything that is needed to try Arkgate on one machine. Use synthetic
traffic only. The first build downloads images, dependencies and the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset).

```sh
cd deploy/compose
docker compose --profile dev up -d --build
docker compose --profile dev logs accounts
python3 ../../testkit/test.py
```

| Address | What it is |
| --- | --- |
| `https://localhost/` | Web UI of the admin role. `ARKGATE_ADMIN_PORT` changes the port |
| `http://127.0.0.1:18080` | Mode `waf`, fixed application upstream. `ARKGATE_PORT` changes the port |
| `http://127.0.0.1:18081` | Mode `waf+gateway`, application selected by route |
| `http://127.0.0.1:18082` | Mode `gateway`, routing without WAF rules |

All ports listen on loopback. To test from another machine in a network you
trust, set `ARKGATE_BIND` and `ARKGATE_ADMIN_BIND` to an address of this host.
The proxy speaks plain HTTP here.

The service `accounts` creates `editor`, `approver` and `viewer` with random
passwords on the first start and prints them. Nobody can approve their own
change, so you need two of them to change the policy. The
[testkit](../../testkit/README.md#change-the-policy-in-the-web-ui) has the steps.

`dev/policy.kdl` becomes part of the image and is published as version 1 on
the first start. Later changes go through the web UI. To start again from the
file, run `down -v` and `up --build`.

Both mocks answer with their own name. The store is there for shared rate
limits, which the process file does not turn on. This profile uses the subnets
172.28.190.0/24 to 172.28.192.0/24 and 172.28.194.0/24. If they overlap other
Docker networks, adjust `compose.yaml` and the process files in `dev`.

```sh
docker compose --profile dev down
```

This keeps the accounts, the policies and the signing key in volumes. `down -v`
removes them. `dev-smoke.py` runs these steps under another project name and
removes everything again.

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
| `ARKGATE_IMAGE` | `arkgate:local` | Image name to build or pull |

A listener uses one worker thread per CPU that the container can see. Add
`threads <n>` to the process file to set the number yourself.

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
