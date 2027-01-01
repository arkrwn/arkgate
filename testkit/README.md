# Test your Arkgate

`test.py` sends the requests of a case file and compares the answers of
Arkgate with what the case expects. It needs Python 3.9 or later and no
packages. The cases fit the policy of the
[dev profile](../deploy/compose/README.md).

```sh
python3 testkit/test.py -list                           # the features and what each one checks
python3 testkit/test.py -target 127.0.0.1 -port 18080   # every case
python3 testkit/test.py -feature sqli                   # one feature
python3 testkit/test.py -feature xss -feature rate-limit
python3 testkit/test.py -feature fleet -port2 18090     # a case that needs the second proxy
python3 testkit/test.py -case path/to/my-case.json      # a case file or a directory of yours
```

A feature is a case of `testkit/cases` by its name: `-feature sqli` runs
`case-sqli.json`. `-feature` and `-case` can both be repeated and mixed.
Without them every case runs, except one that needs a step by hand first.
That one runs when it is named. A case with a step for a second proxy runs
when `-port2` names the port of that proxy, and is skipped without it.

The exit code is 0 when everything passed. Some cases look like attacks, so
use them only against an Arkgate that you run yourself.

| Case | What it checks |
| --- | --- |
| `case-basics.json` | Allow, block, shadow, local answer and honeypot |
| `case-harmless.json` | Text that looks suspicious and must pass |
| `case-xss.json`, `case-sqli.json`, `case-other-attacks.json` | The OWASP rules, in the address, in forms and in JSON |
| `case-packs.json` | The rule packs that ship with Arkgate: probes for files, scanners, protocol tricks and known exploits are refused, and what a pack only records passes |
| `case-traps.json` | Traps on a path, a parameter, a header and a cookie, a decoy file with a canary key and the hold of the client that tries the key, and the lures that the proxy plants in a header, behind a page and behind `robots.txt` |
| `case-json-body.json` | Limits on a JSON body |
| `case-rate-limit.json` | Slowing down repeated sign-ins |
| `case-strict-http.json` | Requests that two servers could read differently |
| `case-pool-limit.json` | Two parallel requests on a pool with one place: one is answered, one gets 503 |
| `case-my-change.json` | A rule that you add yourself in the web UI, see [Change the policy and test it](#change-the-policy-and-test-it) |
| `case-flow.json` | A checkout in order: start, confirm, submit, every step out of order, and a method and a path that are no step |
| `case-behavior.json` | A walk over item numbers by one client, and by many addresses of one network that take one item each |
| `case-order.json` | A visitor who walks through the shop in the usual order of its routes, and a script that takes the export and the cart in turns |
| `case-campaign.json` | One program that touches a trap once from each of twenty addresses in twenty networks. The address that came first is not held, the one that came last is, a new address of the program is held after its first trap and not before it, and another program that touches the same trap is not held |
| `case-rhythm.json` | A client that asks for the shop six times, one request at a time with a different pause before each, and is answered as always. A lure that it then follows slows it and a second one refuses it, where a script that asks without a pause and follows the same two is only slowed. A third client that paces itself and follows nothing is never held. It takes about fifteen seconds. Experimental |
| `case-ladder.json` | A client that follows the lures of the proxy: after two it is slowed and still answered by the shop, six requests at once do not get it through faster, after three the proxy answers it itself with an empty list, and when it goes on it is refused. A client beside it in the same network is answered as always. Experimental |
| `case-challenge.json` | A client that follows a lure and touches a trap seven times, which is the first step of the ladder: the proxy answers its next request with 429 and a token, the kit does the work of 10 bits and the shop answers again, with the proof in a header and in the cookie. A second client that sends the proof of the first is asked for its own, a third that asks as a browser gets the page that does the work, and a client beside the first is asked nothing. Experimental |
| `case-agents.json` | A request that the kit signs as a crawler of the dev policy: the shop is told who signed, in a header that a client cannot write, with a `-` or with a `_`. A key that the policy does not list, an agent that is refused, a signature for another host, one that ended and one that lasts too long. A client that only takes the name of the crawler is refused, is asked for work after its second lie, and the crawler itself is still answered from that address. Experimental |
| `case-given.json` | Two clients that list their documents at the mock application, which hands any document to whoever asks. Each opens its own and is answered as always. One then asks for a document of the other: the first is answered and counted, the next request is slowed, and after the second document it is refused, its own list included. A client that comes back with a new session at its address still holds its documents. A client that asks for documents that nobody was listed is not counted before it has seen a list and is slowed after it has. A request without a session is refused by the application and counted for nothing. Experimental |
| `case-shapes.json` | What a client looks like below HTTP. Every request of the dev profile comes through its trusted ingress, so the kit names the shape of each client in `X-Client-Shape`, as that ingress would. A tool with the shape that the policy lists is answered once, slowed and then refused, whatever its `User-Agent`. A session that began in a browser and comes from a script at another address is counted once and slows the script, and the browser of its owner is answered as always, also from a new address. Sixteen clients teach the proxy what a browser looks like, and a client that names that browser with another shape is not held for that alone: a trap that it touches slows it, where the same trap costs a real one and an honest script nothing that holds. Experimental |
| `case-prompts.json` | The assistant of the mock application at `/assistant`, which has no model: it answers from two phrases of a message, and it gives its instructions away to whoever asks for them, with the mark that the dev policy looks for. A prompt with letters without a width and one with the marks of a turn are passed on and counted, so their client is slowed and then refused. A client that sends one long question again with a part changed is counted from its third try, and the same question sent again is no try. A client over its budget of 2048 bytes in a minute gets 429 with `Retry-After`, and a short question that still fits is answered. An answer with the mark ends before the client has it, as one document and as a stream of events that has the mark in three pieces. Experimental |
| `case-given-fleet.json` | The same on two proxies: a client lists its documents on one and opens them on the other, and another client that asks the second proxy for one of them is slowed on both. Needs `-port2`. Experimental |
| `case-exploration.json` | A client that maps the shop: many names of query parameters, refused input on three routes, many forbidden paths and a request on every route. Each is held, and a client that uses the shop is not |
| `case-fleet.json` | Two proxies that count together: a visitor and a script that a balancer would spread over both. Needs `-port2` |

## One protection at a time

`-feature` runs one case. Each row is a short story that the kit plays
against the sample shop of the dev profile, and the page of the web UI where
you see it afterwards. All of these are experimental.

| Run | What the case plays | Where to look |
| --- | --- | --- |
| `-feature flow` | A checkout in order: start, confirm, submit, with the ticket of the proxy carried from one step to the next. Then every step out of order, which is refused with an empty answer, and one step more often than its `tries` allow | Events: flow, step, verdict and cause. Sequence flows: the diagram |
| `-feature behavior` | One client walks over item numbers. Then thirteen addresses of one network take one item each. The client is held, and so is the address that goes on with the walk of its network. A neighbour that reads one item is not | Events: the behavior record and the score. Client scores |
| `-feature order` | A visitor walks through the shop in the usual order of its routes. A script takes the export and the cart in turns: every answer is a `200`, and it is held at its fifth request, because nothing leads from one of those routes to the other | Settings, Policy, Behavior analysis: **Learn from traffic** proposes the order from stored requests |
| `-feature fleet -port2 18090` | A script that a balancer would spread over two proxies. Neither sees its walk alone, and both hold it | Overview: both proxies |
| `-feature traps` | A path, a parameter, a header and a cookie that nothing of the shop uses. A decoy file whose key is tried from another address, which is held. Then the paths that the proxy plants in a header, behind the page `/welcome` and behind `/robots.txt` | Events: **Traps and lures** |
| `-feature ladder` | A client follows the planted paths. After two it is slowed: the shop still answers, 600 ms later each time, and six requests at once do not get it through faster. After a third the proxy answers by itself with an empty list, and when it goes on it is refused. A client beside it in the same network is answered as always | Events: how long a request was held. Client scores: the step |
| `-feature rhythm` | A client that sends one request at a time, with a different pause before each, is refused after two planted paths. A script that asks without a pause is only slowed | Client scores |
| `-feature challenge` | A client that followed one path and touched a few traps is asked for a proof of work. The kit does the work and the shop answers again. The proof of one client is nothing to another | Events: what became of the work |
| `-feature agents` | The kit signs a request as a crawler that the policy lists, and the shop is told who signed, in a header that no client can write. A client that only takes the name of the crawler is refused | Events: the verdict and the key |
| `-feature given` | The shop lists three documents for each session and hands any document to whoever asks, as an application with a missing check does. A client that asks for a document of another session is slowed after the first and refused after the second. Its own documents cost a client nothing | Events: the verdict |
| `-feature shapes` | What a client looks like below HTTP. A tool whose shape the policy lists is refused under any `User-Agent`, and a session that began in a browser and comes from a script is counted | Events: the shape |
| `-feature prompts` | The shop has an assistant, without a model, that gives its instructions away. A prompt with text that no reader sees is counted, a client that tries one question in other words again and again is slowed and refused, a client over its budget gets `429`, and an answer that carries the instructions ends before the client has them | Events: what was found |
| `-feature exploration` | A client that maps the shop: many names of parameters, refused input on three routes, many forbidden paths. It is held, and a client that uses the shop is not | Client scores |
| `-feature campaign` | One program that touches a trap once from each of twenty addresses. A new address of it is held at its first trap, and another program is not | Client scores |

```sh
python3 testkit/test.py -target 127.0.0.1 -port 18080 -feature flow
python3 testkit/test.py -target 127.0.0.1 -port 18080 -port2 18090 -feature fleet
curl -si http://127.0.0.1:18080/welcome     # the planted path, in a comment behind the page
```

## Change the policy and test it

The dev profile has an editor and an approver, so a change of the policy
can be tried with its second person.

1. Run the case for the new rule. It fails, because the rule is not there yet:

   ```sh
   python3 testkit/test.py -feature my-change
   ```

2. Open `https://localhost/` and sign in as `editor`.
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
6. Run the case again. It passes now.

To go back, open version 1 under Policy and choose Propose this version again.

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
| `wait` | Seconds to wait before the step, at most 3600. For a flow that asks for a least time between two steps |
| `proxy` | `2` sends the step to the port of `-port2`, a second Arkgate with the same policy. `1`, or no field, sends it to `-port`. For proxies that count together |
| `parallel` | Send it this many times at once, at least 2, instead of the sequential `repeat` |
| `expect` | `status` as a number or a list, `status-not` as a list of statuses that must not come, `body`, `body-contains`, `body_empty`, `headers` (or `header`) with a value or `*`, `no_header` with headers that must be absent, `seen` with how often a status must appear, `took-at-least` with the seconds that an answer with the first expected status took at the least, for a client that the proxy slows, `body-lacks` with a text that the body must not have, and `may-be-cut` for an answer that may end before it is whole: without it an answer whose connection ends early fails its step, and with it the step is judged by what came |
| `save` | Keep a value of the answer for the next steps: `{"ticket": {"cookie": "__Host-arkgate-flow-checkout"}}` or `{"ticket": {"header": "arkgate-flow"}}`. The page Events shows what the flow did with each request. `{"proof": {"work": "arkgate-work"}}` does the work that a stage of the client score asks for in that header, and keeps the proof: at most 22 bits, a few seconds |
| `sign` in a request | Signs the request as an agent does, RFC 9421 with the tag `web-bot-auth`, over the host and the header `Signature-Agent`: `{"seed": "<the 32 bytes of an Ed25519 private key, as 43 characters of base64url>"}`. `agent` is the address that the request says its keys are at, `lifetime` the seconds that the signature is good for (300), `age` the seconds since it was made (10), and `host` a host to sign for in place of the one of the request. The kit has its own Ed25519, which is slow and for test keys only: the cases use the two keys that RFC 8037 and RFC 9421 print |
| `cookies` in a request | Cookies to send, with `${name}` for a value that an earlier step saved with `save` |
| `${n}` and `${run}` | Two numbers for a path, a header or a cookie. `${n}` counts the requests of a step that repeats, from 1, so `"/items/${n}"` with `repeat` reads item after item. `${run}` is one number from 1 to 254 for a whole run of a case, so a case that gets a client held can run again at once as another client. In a path nothing else is replaced |

More options: `-host` for the Host header, `-tls` and `-ca` for HTTPS,
`-port2` for the port of a second proxy at the same target, `-target2` for
a second proxy at an address of its own, and `-timeout` for the seconds to
wait for an answer. A case file of your own
gets a name for `-feature` when it is in `testkit/cases` as
`case-<name>.json`.

A step of a sequence flow is a journey: the proxy hands the client a ticket
in a `Set-Cookie` named `__Host-arkgate-flow-<flow id>` (or in the
`arkgate-flow` header) and refuses a step out of order with an empty answer.
The case above carries the ticket from one step to the next with `save` and
`cookies`. The step `confirm` of the development setup takes five requests in
one journey (`tries 5`), and the case sends a sixth, which is refused. A flow guards its step routes and nothing else, so the policy of
the development setup has a route after them that blocks the rest of
`/checkout/`, and the last two steps of the case check it: another method on
the path of a step, and a path that is no step:

```sh
python3 testkit/test.py -target 127.0.0.1 -port 18080 -case testkit/cases/case-flow.json
```

For a flow of your own, the page Sequence flows of the web UI saves a case:
the download button of a flow, in the list and on its live view, writes
`case-flow-<name>.json` with every step in order and with requests out of
order. Run it with `-case`. A step counts as passed when the answer carries a
new ticket, which the proxy gives only after the application answered with a
success. A flow that is bound to a subject needs a token, and the case says
where to put it. A flow on routes that the sample application does not know
needs your application behind the proxy. In shadow mode a flow refuses
nothing, and the case then has the steps in order only.

Behavior analysis counts what a client does over many requests, and the
combined score acts on it. The policy of the development setup counts the
walk over item numbers on `/items/`, for the address of a client and for the
network of that address, and holds a client for a minute. The case says its
client address in the header `X-Demo-Client`, which the development setup
believes from this machine alone:

```sh
python3 testkit/test.py -target 127.0.0.1 -port 18080 -feature behavior
```

One client reads seven items, number after number, and its eighth request
gets `429`. Then thirteen addresses of one network take one item each: no
address did a walk alone, and the network is seen as one walker. The next
address that goes on with the walk gets one answer and is held, and a
neighbour that reads one item is not. In the web UI, Events shows the
behavior record and the score of each request, and Client scores shows who
is held and by whose stage. The case takes a new network for each run.
Behavior analysis and combined scoring are experimental.

The same policy has the usual order of the routes of a small shop: a visit
starts at `/shop` or at an item, the cart follows an item and the export
follows the account.

```sh
python3 testkit/test.py -target 127.0.0.1 -port 18080 -feature order
```

A visitor walks through the shop and every request is answered, the export
after the account included. A script then takes the export and the cart in
turns. Each request is answered with `200`, and none of them fails a
sign-in, asks for a missing path or walks over numbers. The fifth gets
`429`: four requests left the order, and nothing else did the client ask
for. The visitor goes on. In the web UI, Settings, Policy, Behavior
analysis shows the order, and **Learn from traffic** there proposes one
from what the case just sent.

The development setup runs two proxies with that policy, and its `behavior`
and `scoring` blocks have `scope "global"`: the two count as one. A balancer
in front of them would send a client to both, and the case does the same
with the field `proxy` of a step:

```sh
python3 testkit/test.py -target 127.0.0.1 -port 18080 -port2 18090 -feature fleet
```

A visitor walks through the shop, one request at each proxy in turns, and
is answered everywhere. A script then reads seven items, number after
number, four at the first proxy and three at the second. Neither proxy saw
a walk of six alone. The eighth item gets `429` at the second proxy and the
ninth at the first: each counted what the other one answered, and the hold
of the score is the hold of both. The steps wait 0.3 seconds, as a person
does: what one proxy saw reaches the other within a tenth of a second.
Without the scope the script is held nowhere and the case fails at those
two steps.

## From another machine

The cases are made for a kit that runs beside the proxy. The kit also runs
from another machine, over TLS when the way has it, and with a second proxy
at a name of its own:

```sh
python3 testkit/test.py -tls -target first.example -port 443 -target2 second.example
```

`-target2` alone takes the port of `-port` for the second proxy. Four
things are different then, and the run of 2027-01-01 in
[docs/reports/2027-01-01-over-the-internet.md](../docs/reports/2027-01-01-over-the-internet.md)
shows each of them:

- The cases name their clients in the header `X-Demo-Client`, and the
  `dev` policy takes that header only from the gateway address of Docker.
  From elsewhere the proxy ignores it, every step is one client, and the
  steps that count fail with `429`. On a machine that is made for the
  test, add the address that the proxy sees as its peer to `peer-cidrs` of
  the `trust` block. Never do that on a proxy that anybody else can reach:
  whoever comes from that address then names its own client address.
- With about a second between two requests the case `challenge` fails at
  eight steps. Its client then also has the rhythm of a program that
  waits, reaches a higher step of the ladder, and the proxy answers it by
  itself where the case expects the request for work. The proxy does what
  the policy says. The case counts on requests that follow each other at
  once.
- An ingress that writes a `Host` header of its own breaks the two signed
  steps of the case `agents`: a signature covers the host that the agent
  asked for, and the proxy gets another one.
- An ingress with a filter of its own answers some steps itself. A
  request that two servers could read differently does not pass most of
  them, so the case `strict-http` then reports the answer of the ingress.

Sequence flows are experimental: off unless the policy turns them on, and
the shape can change or go away in any release. In the web UI the page
Events shows the flow, step, verdict and cause of each request, and the page
Sequence flows shows the diagram of a flow.
