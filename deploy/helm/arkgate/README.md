# Arkgate Helm chart

Deploys the proxy role: a deployment, a service, a config map with the
process file and the policy, and a disruption budget. The
[admin role](../../../docs/admin.md) with its web UI can be added.

```sh
helm lint --strict deploy/helm/arkgate -f deploy/helm/arkgate/ci/test-values.yaml
helm template arkgate deploy/helm/arkgate -f my-values.yaml
```

`my-values.yaml` is yours to write. The chart cannot default these three, so a
minimal one looks like this:

```yaml
image:
  repository: registry.example.com/arkgate # the registry that has your image
  tag: 0.1.0 # the version that you built
tls:
  secretName: arkgate-tls
upstreams:
  - name: app
    address: "192.0.2.10:8080"
```

No image is published yet. Build one from this repository, as the
[Compose guide](../../compose/README.md) does, push it to a registry of yours
and name it here.

## What you must provide

| Value | Meaning |
| --- | --- |
| `image.repository`, `image.tag` | An image built from this repository, see `deploy/compose/Dockerfile` with `PROFILE=release` |
| `tls.secretName` | A TLS secret that also has `ca.crt`. The listener binds every address, and the process then requires mutual TLS |
| `upstreams` | Name and `IP:port` of each upstream. Host names are not resolved, so use a cluster IP |
| `policy` | The policy in KDL. Extra files go in `policyFiles`, or in an existing config map named by `policyFilesFrom` for a large CRS import report |

Values are checked against `values.schema.json` on lint, template and
install. The pod runs as user 10001 with a read only root file system and
no capabilities. Snapshots are kept in an `emptyDir`, so a new pod compiles
the policy again. A policy change is a new config map and a rolling update.

## Admin role

The proxies then follow the policy that is approved in the web UI, and
`policy` is only version 1. Provide two secrets:

| Value | Meaning |
| --- | --- |
| `admin.tlsSecretName` | `tls.crt` and `tls.key` for the name `<release>-arkgate-admin.<namespace>.svc`, and `ca.crt` with the authority that signed them. The proxies trust only that authority. Add the name that people use in the browser |
| `admin.tokenSecretName` | `token` with 32 to 256 visible characters, for example from `openssl rand -hex 32`. The proxies fetch the policy with it |

Your values also need `admin.enabled: true` and the two secret names. Then
create the namespace and the secrets. `tls.crt` must be valid for the service
names, and `ca.crt` is the authority of the client certificates for the proxy
and of the admin certificate for the admin role:

```sh
kubectl create namespace waf
kubectl -n waf create secret generic arkgate-tls --from-file=tls.crt --from-file=tls.key --from-file=ca.crt
kubectl -n waf create secret generic arkgate-admin-tls --from-file=tls.crt --from-file=tls.key --from-file=ca.crt
kubectl -n waf create secret generic arkgate-admin-token --from-literal=token=$(openssl rand -hex 32)
```

The signing key is created inside the volume of the admin role and stays
there. The proxies need its public half, so the first installation has two
steps.

```sh
helm install waf deploy/helm/arkgate -n waf -f my-values.yaml --set replicaCount=0
kubectl -n waf exec waf-arkgate-admin-0 -- cat /data/state/signing.pub > signing.pub
helm upgrade waf deploy/helm/arkgate -n waf -f my-values.yaml --set-file admin.publicKey=signing.pub
```

Keep `signing.pub` with your values. It is not a secret, but who can change
it decides which policies the proxies accept. Then create accounts and open
the web UI:

```sh
kubectl -n waf exec -i waf-arkgate-admin-0 -- arkgate account /config/admin.kdl set ada --role editor < password-of-ada
kubectl -n waf port-forward service/waf-arkgate-admin 8444:443
```

To let an approved change move an upstream, name the networks it may point
into, such as the service range of the cluster. The chart writes them into the
files of the admin role and of the proxies. Without the value, upstreams come
from `upstreams` only. See
[Upstreams of the proxies](../../../docs/admin.md#upstreams-of-the-proxies).

```yaml
admin:
  upstreamNetworks:
    - 10.96.0.0/12
```

Back up the volume. Without it the key is lost, and a new key needs the two
steps again. Removing the release keeps the volume.

A proxy pod that starts while the admin role is away waits in restarts until
it is back, because a new pod has no policy yet. Pods that run go on.

## Proxies that work as one

Each pod counts and signs alone unless the policy says otherwise. Three
parts of a policy have `scope "global"`, and each needs something that all
pods have in common:

| Part of the policy | Needs |
| --- | --- |
| A rate limit with `scope "global"` | `store` |
| A sequence flow with `scope "global"` | `store` and `keys.flowSecretName` |
| The `behavior` or the `scoring` block with `scope "global"` | `store` and `keys.behaviorSecretName` |

`store` is the address of a Redis compatible service, as an IP and a port.
A key is a secret with one entry `key` of 32 to 4096 random bytes:

```sh
openssl rand -out key 48
kubectl -n waf create secret generic arkgate-behavior-key --from-file=key
rm key
```

```yaml
store: "10.96.0.20:6379"
keys:
  behaviorSecretName: arkgate-behavior-key
```

The proxy takes a key only from a regular file that it owns and that nobody
else can read, and a file of a secret volume is neither. An init container
with the same image copies each key into memory, as the user of the proxy,
and the proxy reads it there. Three things follow:

- **A new key needs new pods.** Change the secret, then run
  `kubectl rollout restart deployment/<release>-arkgate`. While pods with
  the old key and pods with the new one run side by side, they refuse what
  the other half tells, and `arkgate_behavior_shared_total{event="refused"}`
  counts it. A ticket of a flow that was signed with the old key is no
  ticket any more.
- **A pod without its secret does not start.** It waits in `Init` until the
  secret exists.
- **Whoever reads the secret can add counts.** Keep it out of every other
  workload, and keep the store on a network that only the proxies reach:
  the store has no password and no TLS today.

[Several proxies](../../../docs/config-kdl.md#several-proxies) says what
the proxies tell each other and what happens while the store is away.
`replicas` of the process file is `replicaCount`. An autoscaler that
changes the number of pods does not change that line, so set `replicaCount`
to the number that usually runs: it only divides the thresholds while the
store is away.

## Metrics

With `admin.enabled` or `metrics.expose` the metrics listen on port 9090 of
each pod, and a network policy admits the admin role and what
`metrics.allowFrom` names. The port has no authentication and shows client
addresses. Check that your cluster enforces network policies. On GKE that
needs Dataplane V2 or network policy enforcement. Otherwise metrics listen on
loopback inside the pod.

## Limits

- Probes only check that the listener accepts connections.
- Everything with `scope "global"` needs `store`, a Redis compatible service on a private address without a password and without TLS.
- The keys of `keys` were rendered and the copy of the init container was run in a container. Nobody has installed the chart with them in a cluster yet.
- [`smoke.py`](../smoke.py) installs the chart on a single node `kind` cluster. It last ran on GitHub Actions in December 2026 and has no job in the pipeline of the project, so nothing installs the chart for a change today. The chart has not been run on a managed cluster or under production traffic.
