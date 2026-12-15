# Arkgate Helm chart

Deploys the proxy role: a deployment, a service, a config map with the
process file and the policy, and a disruption budget. It does not deploy
the admin role, which does not exist yet.

```sh
helm lint --strict deploy/helm/arkgate -f deploy/helm/arkgate/ci/test-values.yaml
helm template arkgate deploy/helm/arkgate -f my-values.yaml
```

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

## Limits

- Metrics listen on loopback inside the pod. Scraping them needs a sidecar or a later change.
- Probes only check that the listener accepts connections.
- Shared rate limits need `store`, a Redis compatible service on a private address.
- The chart has been linted and rendered in CI. It has not been installed on a cluster by this project.
