# Default packs

`use "default"` in the `packs` block of a policy runs all of these. Each
can also be named alone, and each rule can be switched off by name.

| Pack | Subject | Rules that act | Rules that record only |
| --- | --- | --- | --- |
| [`probes`](probes.kdl) | Files that no application serves on purpose: `.env`, `.git`, keys, debug pages. | 6 | 1 |
| [`scanners`](scanners.kdl) | Requests that say which attack tool sent them. | 3 | 1 |
| [`protocol`](protocol.kdl) | Methods and headers that go around an access rule. | 3 | 1 |
| [`exploits`](exploits.kdl) | The first request of exploits that are sent to every address. | 10 | 0 |
| [`ai-agents`](ai-agents.kdl) | Clients that say they are a crawler or an agent of an AI service. | 0 | 3 |

A rule records only when it would also match ordinary traffic of some
sites. Look at what it records in the audit log, then copy the rule into
the policy if it should act there.

A rule that acts answers `403`, or `404` where the request asks for a file
that is not meant to exist, or `405` for a method. The reason code of every
rule starts with the subject of its pack: `PROBE_`, `SCANNER_`,
`PROTOCOL_`, `EXPLOIT_`, `AI_`.

Changes to these files follow the versions of a pack: a rule that matches
more than before raises the second number, a rule that is removed or
renamed raises the first, and anything else raises the third.
