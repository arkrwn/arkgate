# Rule packs

Rules that ship with Arkgate. A pack is one file with a few rules about one
subject and the requests that prove what they match. A build of Arkgate
carries every pack of this folder, so a policy turns them on by name and
needs no file beside it.

| Folder | What is in it | Who keeps it |
| --- | --- | --- |
| [`default/`](default/) | Rules that fit almost every site: scanners, probes for files, protocol tricks, widely sent exploits, AI crawlers. | The maintainers of Arkgate. |
| [`community/`](community/) | Rules for one product or one kind of site, written and shared by people who run Arkgate. | Their authors, reviewed by the maintainers. |

Nothing runs until a policy asks for it:

```kdl
packs {
    use "default"                       // every pack of rules/default
    use "wordpress" mode="shadow"       // one pack by name, recording only
    off "probes.backup-file"            // one rule of a pack, by <pack>.<rule>
}
```

Remove the block, or one `use` line, and those rules are gone. The whole
description is in ["Rule packs" in docs/config-kdl.md](../docs/config-kdl.md#rule-packs).

## See what a build has

```sh
arkgate pack list                 # folder, name, version, rules, title
arkgate pack show probes          # every rule with what it matches
arkgate pack show probes --format json   # the pack as a file, to copy rules from
```

The admin UI lists the same under Protect, Rules, Packs.

## What a pack is not

- A pack is no patch. The `exploits` pack knows the request that a public
  exploit starts with and no variation of it. Update the product.
- A pack is no replacement for the OWASP CRS import, which looks inside
  bodies and parameters. A pack looks at the head of a request: method,
  host, path, query and headers.
- A name in a `User-Agent` is the word of the client. Rules that rest on it
  stop the careless.

## Write a pack

Start from [`template.kdl`](template.kdl) and read
[`community/README.md`](community/README.md). A pack can be KDL, JSON or
TOML, the three formats of a policy. The packs here are KDL because it
takes comments and reads like the policy that uses them.

```sh
arkgate pack check rules/community/my-pack.kdl
```
