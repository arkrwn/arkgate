# Examples

One policy for each protection. Each example has the same policy in KDL,
JSON and TOML, and `arkgate check` prints the same hash for all three. The
[configuration reference](../docs/config-kdl.md) explains every node.

```sh
arkgate check examples/search.kdl   # compiles it and prints its hash
arkgate test examples/search.kdl    # runs the tests inside the policy
```

| Example | What to look for |
| --- | --- |
| [Login](auth-login.kdl) | Client IP rate limit, burst allowance and store failure policy |
| [Search](search.kdl) | JSON schema, query allowlist, nested key checks and six embedded tests |
| [Admin](admin-geo-ua.kdl) | Country, ASN, User-Agent and diversion |
| [Rule packs](rule-packs.kdl) | Experimental: the rules that ship with Arkgate in one block, one pack that only records, two rules switched off and an exception for a rule of a pack |
| [Traps](traps.kdl) | Experimental: traps on paths, names and a cookie, a decoy file with a canary credential, three lures, one face for every refusal, and a score that adds them up |
| [Checkout](flow-checkout.kdl) | Experimental: a sequence flow with a pin, a gap and strikes |
| [Sign-in with a code](flow-login-code.kdl) | Experimental: a sequence flow that counts the tries of a step and closes the paths beside its steps |
| [Account watch](behavior-kinds.kdl) | Experimental: behavior analysis for an address, its network and the signed-in subject, with a combined score for each in shadow |
| [Shop walk](behavior-order.kdl) | Experimental: the usual order of the routes of a shop, and the signal for a client that leaves it |
| [Fleet watch](behavior-fleet.kdl) | Experimental: behavior analysis and a combined score that several proxies behind a balancer count together |
| [API mapping](behavior-exploration.kdl) | Experimental: the four signals for a client that maps an API instead of using it, over ten counted routes, with a combined score in shadow |
| [Campaign](scoring-campaign.kdl) | Experimental: a combined score that sees one program come from many addresses, and holds an address of it at its first trap where an address alone has three |
| [Ladder](scoring-ladder.kdl) | Experimental: a combined score with four steps that watch a client, slow it, answer it with an empty list in the place of the application, and refuse it when it still goes on |
| [Work](scoring-challenge.kdl) | Experimental: a combined score whose first step asks a client for a proof of work, a second that asks for sixteen times as much, and a third that refuses |
| [Signed agents](agents.kdl) | Experimental: a crawler that is known by its signature and kept out of the client score, an agent that signs and is refused, and a combined score that holds a client at its second lie about who it is |
| [Given objects](behavior-given.kdl) | Experimental: a list of orders whose answers say which client was given which order and which invoice, two routes that ask for one, and a combined score in shadow for a client that asks for what was listed for somebody else |
| [Shapes](behavior-shapes.kdl) | Experimental: the shape of each connection beside what the request says that it is, two listed shapes, a session that is followed by its cookie, the header of a trusted ingress, and a combined score in shadow in which a false browser pays more for a trap |
| [Prompts](behavior-prompts.kdl) | Experimental: an application with a language model behind it. Two routes say where their JSON bodies carry the text for the model and where a streamed answer carries its pieces, a node sets two budgets of bytes for each session and one mark that no answer may carry, and a combined score in shadow counts the four inputs |
| [Rhythm](scoring-rhythm.kdl) | Experimental: a combined score that sees a client send one request at a time with a pause to think before each, and slows it one trap sooner than a client that sends in another way |
