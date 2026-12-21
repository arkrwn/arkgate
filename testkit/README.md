# Test your Arkgate

`test.py` sends the requests of a case file and compares the answers of
Arkgate with what the case expects. It needs Python 3.9 or later and no
packages. The cases fit the policy of the
[dev profile](../deploy/compose/README.md).

```sh
python3 testkit/test.py -target 127.0.0.1 -port 18080
python3 testkit/test.py -target 127.0.0.1 -port 18080 -case testkit/cases/case-sqli.json
```

The exit code is 0 when everything passed. Some cases look like attacks, so
use them only against an Arkgate that you run yourself.

| Case | What it checks |
| --- | --- |
| `case-basics.json` | Allow, block, shadow, local answer and honeypot |
| `case-harmless.json` | Text that looks suspicious and must pass |
| `case-xss.json`, `case-sqli.json`, `case-other-attacks.json` | The OWASP rules, in the address, in forms and in JSON |
| `case-json-body.json` | Limits on a JSON body |
| `case-rate-limit.json` | Slowing down repeated sign-ins |
| `case-strict-http.json` | Requests that two servers could read differently |
| `case-pool-limit.json` | Two parallel requests on a pool with one place: one is answered, one gets 503 |
| `case-my-change.json` | A rule that you add yourself in the web UI, see the [README](../README.md#change-the-policy-and-test-it) |

## Write a case

```json
{
  "about": "My shop",
  "steps": [
    {
      "name": "an empty search is refused",
      "request": {"method": "POST", "path": "/search", "json": {"q": ""}},
      "expect": {"status": 422}
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `request` | `method`, `path`, `headers`, and one of `body`, `json` or `body-size` |
| `raw` | In place of `request`: the lines of a request, sent as they are |
| `repeat` | Send it this many times |
| `parallel` | Send it this many times at once, at least 2, instead of the sequential `repeat` |
| `expect` | `status` as a number or a list, `body`, `body-contains`, `headers` with a value or `*`, and `seen` with how often a status must appear |

More options: `-host` for the Host header, `-tls` and `-ca` for HTTPS.
