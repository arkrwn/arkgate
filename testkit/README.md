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
| `case-my-change.json` | A rule that you add yourself, see below |

## Change the policy in the web UI

1. Open `https://localhost/`. The certificate is self-signed, so the browser
   warns. `docker compose --profile dev logs admin` shows its fingerprint.
2. `docker compose --profile dev logs accounts` shows the accounts. Sign in
   as `editor`.
3. Choose Policy, then Change the policy. Add this rule inside
   `route "local"`, above `rule "deny"`:

   ```kdl
   rule "mine" {
       when { path exact="/blocked-by-me" }
       action "block" status=403 reason="MY_RULE"
   }
   ```

4. Choose Check, write a summary, and choose Propose change. You cannot
   approve it yourself.
5. Sign out, sign in as `approver`, open the change under Changes and approve
   it. Overview shows when the proxy runs version 2.
6. Run the case:

   ```sh
   python3 testkit/test.py -case testkit/cases/case-my-change.json
   ```

The page Events shows each decision with its reason. To go back, open version
1 under Policy and choose Propose this version again.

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
| `expect` | `status` as a number or a list, `body`, `body-contains`, `headers` with a value or `*`, and `seen` with how often a status must appear |

More options: `-host` for the Host header, `-tls` and `-ca` for HTTPS.
