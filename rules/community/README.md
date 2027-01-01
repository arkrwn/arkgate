# Community packs

Packs that people who run Arkgate wrote for one product or one kind of
site and share with everybody else. A policy names the ones it wants:

```kdl
packs {
    use "wordpress"
}
```

`use "community"` runs all of them, which is rarely what a site wants: a
pack for a product that the site does not run only costs time.

| Pack | For |
| --- | --- |
| [`wordpress`](wordpress.kdl) | A site that runs WordPress: installer, debug log, user lists, code among the uploads. |

## Send a pack

1. Copy [`../template.kdl`](../template.kdl) to
   `rules/community/<name>.kdl`. JSON and TOML are taken too. The name of
   the file is the name of the pack: 2 to 32 characters of `a-z`, `0-9`
   and `-`.
2. Write the rules. Each has an `about` line that says what it matches and
   why, for the person who decides whether to run it.
3. Write the tests: for every rule a request that it matches, and for the
   pack at least one request that it leaves alone. The requests that a
   rule must not match are the more useful ones.
4. Run `arkgate pack check rules/community/<name>.kdl` until it prints
   `ok`.
5. Add a row to the table above and open a pull request.

## What is taken

- Rules about the head of a request: method, host, path, query, headers,
  country, network number and the bot signals. A pack does not know the
  address lists or the upstreams of the policy that uses it, so it has no
  `address-list` condition and no `"divert"` action.
- A rule that would match ordinary traffic of some sites is written with
  `mode="shadow"`, so that it records and does not refuse.
- One reason code for one rule, starting with the subject of the pack in
  upper case, such as `WORDPRESS_`.
- A pattern that the engine takes: it has no backreference and no
  lookaround, and it runs in time that grows with the length of the value
  only.
- Rules written by the person who sends them, or from a public description
  of a flaw, under Apache-2.0. Rules copied from a rule set under another
  license are not taken.
- No request that is an attack on a real system, no address or name of a
  real person or company in a test. Use the documentation ranges
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `example.com`.

The maintainers read every pack before it is merged, because a build
carries it to every site that runs that build.
