# Docker Compose

## Dev profile

Starts everything that is needed to try Arkgate on one machine. Use synthetic
traffic only. The first build downloads images, dependencies and the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset).

Docker has to run first. `docker info` shows no error then. On a Mac, open
Docker Desktop or run `colima start`. The message "failed to connect to the
docker API" means that it does not run, and `sudo` does not help.
[On a Mac](#on-a-mac) has more.

```sh
cd deploy/compose
docker compose --profile dev up -d --build
docker compose --profile dev logs accounts
python3 ../../testkit/test.py
python3 ../../testkit/test.py -list   # the features that -feature takes
python3 ../../testkit/test.py -feature fleet -port2 18090   # the two proxies together
```

| Address | What it is |
| --- | --- |
| `https://localhost/` | Web UI of the admin role. `ARKGATE_ADMIN_PORT` changes the port |
| `http://127.0.0.1:18080` | Mode `waf`, fixed application upstream. `ARKGATE_PORT` changes the port |
| `http://127.0.0.1:18081` | Mode `waf+gateway`, application selected by route |
| `http://127.0.0.1:18082` | Mode `gateway`, routing without WAF rules |
| `http://127.0.0.1:18090` | The second proxy, `proxy-b`, in mode `waf`. `ARKGATE_PORT_B` changes the port |

All ports listen on loopback. To test from another machine in a network you
trust, set `ARKGATE_BIND` and `ARKGATE_ADMIN_BIND` to an address of this host.
The proxy speaks plain HTTP here.

The service `accounts` creates `editor`, `approver`, `viewer` and `admin`
with random passwords on the first start and prints them. Nobody can approve
their own change, so you need two of them to change the policy. `admin`
holds the roles admin, editor and approver here, so that one sign-in opens
every page, also Members, Settings and Integrations, and can propose a
change. In production the role admin is for the people who manage accounts,
and it neither proposes nor approves by itself. The
[guide of the test kit](../../testkit/README.md#change-the-policy-and-test-it) has the steps.

The image holds a small country database for the demo traffic of the
Traffic map. It knows the three documentation ranges and no real address.
The dev policy believes the header `X-Demo-Client` from this machine alone,
so that the demo can say where its requests come from:

```sh
python3 tools/demo/live-map-demo.py drive --port 18080 --seconds 120
```

Do not copy that `trust` block to a proxy that others can reach.

The dev policy also counts the walk over item numbers on `/items/` for an
address and for its network, and holds a client that walks for a minute. The
testkit case `case-behavior.json` shows it, with client addresses in the
same header. It also has the usual order of the routes of a small shop,
`/shop`, `/items/`, `/cart`, `/account` and `/account/export`, and holds a
client that leaves it four times in a minute, which `case-order.json`
shows.

The profile runs two proxies, `proxy` and `proxy-b`, with one policy. The
`behavior` and `scoring` blocks of the dev policy have `scope "global"`, so
the two count what a client does as one proxy would and hold it together.
`case-fleet.json` sends a script to the two in turns: neither sees its walk
alone, and both hold it. The process files `arkgate.kdl`
and `arkgate-b.kdl` name what this needs: the `store`, the `behavior-key`
that the service `accounts` makes once in the volume `fleet`, and
`replicas 2`. Stop the store to see the proxies go on alone, with half the
thresholds each, and start it to see them count together again:

```sh
docker compose --profile dev stop store
docker compose --profile dev start store
```

The page Overview of the web UI shows both proxies. A volume of an older
start keeps the policy that it has, without the scope: add `scope "global"`
to the two blocks in the web UI, or start again from the files.

The dev process file puts `app` in a pool of one endpoint with
`limit endpoint-requests=1`, so a second simultaneous request gets `503`
and the testkit case `case-pool-limit.json` covers it. `dev/policy.kdl`
becomes part of the image and is published as version 1 on the first
start. Later changes go through the web UI. To start again from the
file, run `down -v` and `up --build`.

Both mocks answer with their own name. The store carries the counts of
behavior analysis from one proxy to the other. This profile uses the subnets
172.28.190.0/24 to 172.28.192.0/24 and 172.28.194.0/24. If they overlap other
Docker networks, adjust `compose.yaml` and the process files in `dev`.

```sh
docker compose --profile dev down
```

This keeps the accounts, the policies and the signing key in volumes. `down -v`
removes them. `dev-smoke.py` runs these steps under another project name and
removes everything again.

## On a Mac

Arkgate runs on Linux only. On a Mac it runs inside the Linux machine of
Docker, which is how this profile works, and there is nothing to install
besides Docker, Git and Python.

- **Docker.** Docker Desktop or Colima. Both run a Linux machine with a
  share of the CPUs and the memory of the Mac. The recommended share is
  4 CPUs and 8 GB, see [What it needs](../../README.md#what-it-needs). With Colima that is
  `colima start --cpu 4 --memory 8`.
- **Apple silicon and Intel.** The image is built for the machine that
  builds it, so nothing is emulated and there is nothing to set.
- **Python.** `python3 --version` has to show 3.9 or later. The command line
  tools of Xcode bring one, and so does Homebrew.
- **Ports.** The web UI is on port 443 of loopback and the listeners are on
  18080 to 18082, and the second proxy is on 18090. `ARKGATE_ADMIN_PORT`,
  `ARKGATE_PORT` and `ARKGATE_PORT_B` move the web UI, 18080 and 18090 when
  something else has them.
- **The certificate.** It is self-signed, so Safari and Chrome warn once
  for `https://localhost/`. `curl` needs `-k` for it.
- **No native binary.** `cargo build` on macOS is not a supported way to
  run Arkgate. To work on the code, see
  [Run the tests of the project](../../README.md#run-the-tests-of-the-project).

## Prod profile

`prod.yaml` runs the proxy role alone, built in release mode, for one host.
It has no mock services. The listener requires mutual TLS, so put an
ingress or load balancer in front that presents a client certificate. Run
everything here in `deploy/compose`.

1. Edit `prod/arkgate.kdl` and set the upstream to the private address of
   the application. Edit `prod/policy.kdl`, or point `ARKGATE_CONFIG` at
   your own directory with both files.
2. Put `tls.crt`, `tls.key` and `ca.crt` in a directory that the container
   user 10001 can read, and set `ARKGATE_TLS` to it. `ca.crt` is the
   authority that signs the client certificate of the ingress. For a test,
   a throwaway set from OpenSSL is enough. It is not for anything that
   matters:

   ```sh
   mkdir tls && cd tls
   # The authority for the server and the client certificates.
   openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=test-ca"
   # The certificate of the proxy, for localhost.
   openssl req -newkey rsa:2048 -nodes -keyout tls.key -out server.csr -subj "/CN=localhost"
   printf "subjectAltName=DNS:localhost,IP:127.0.0.1\n" > server.ext
   openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out tls.crt -days 2 -extfile server.ext
   # A client certificate, as the ingress in front would present it.
   openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr -subj "/CN=test-client"
   openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 2
   # OpenSSL lets only you read the key, and the container has its own user.
   chmod 644 tls.key
   cd ..
   export ARKGATE_TLS=$PWD/tls
   ```
3. Check and start.

```sh
docker compose -f prod.yaml --profile prod config --quiet
docker compose -f prod.yaml --profile prod up -d --build
```

To try the requests, a server on the host stands in for the application. It
shows an empty directory and listens only where the container reaches the host,
at the gateway of its network:

```sh
gateway=$(docker network inspect arkgate-prod_default --format '{{(index .IPAM.Config 0).Gateway}}')
python3 -m http.server 9000 --bind "$gateway" --directory "$(mktemp -d)" &
sed -i "s/192.0.2.10:8080/$gateway:9000/" prod/arkgate.kdl
docker compose -f prod.yaml --profile prod restart proxy
```

```sh
# 200, the request reached the application, with the client certificate
curl -s -o /dev/null -w '%{http_code}\n' --cacert tls/ca.crt --cert tls/client.crt --key tls/client.key https://localhost:8443/
# 000, the listener refuses the TLS handshake without a client certificate
curl -s -o /dev/null -w '%{http_code}\n' --cacert tls/ca.crt https://localhost:8443/
```

Add this rule inside the route of `prod/policy.kdl` to see a blocked request. The
proxy takes it over within seconds:

```kdl
rule "admin" {
    when { path prefix="/admin" }
    action "block" status=403 reason="ADMIN"
}
```

```sh
# 403, the policy blocked it
curl -s -o /dev/null -w '%{http_code}\n' --cacert tls/ca.crt --cert tls/client.crt --key tls/client.key https://localhost:8443/admin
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

HTTP/2 is experimental and off by default. In `prod/arkgate.kdl`, review the
listener limits and change `http2=#false` to `http2=#true` to offer `h2` and
`http/1.1` through ALPN. The dev profile uses cleartext HTTP and does not offer
h2c. See [listener settings](../../docs/config-kdl.md#process-listeners).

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
