# 0046. A place is matched as a lenient upstream reads it

- Status: Accepted
- Date: 2026-12-19

## Context

A route with `path` or `path-prefix`, and a rule with `exact` or `prefix`
on the path, name a place of the application: this route needs a token,
that rule blocks. The comparison was byte for byte on the normalized path.

Applications do not read a path byte for byte. Many frameworks serve `/a`
and `/a/` as one place. Servlet containers drop path parameters, so
`/a;x` is `/a` to them. Several widely used frameworks and servers ignore
upper and lower case in their routing. The proxy cannot know which of these
its upstream does.

With a byte for byte comparison, a request for `/admin/`, `/admin;x` or
`/Admin` missed the route or rule for `/admin`, fell to a wider route with
other demands, and still reached the place at an upstream that reads these
as one. A servlet container also reads the segment `..;x` as `..`, after
the proxy has matched the path with that segment as a name.

Two directions of error exist. When the proxy matches less than the
upstream serves, a protection is passed. When the proxy matches more than
the upstream serves, a request gets the demands of a place that the
upstream then does not find. The first is a hole. The second is a `404`
that came through a stricter or a looser route than it needed.

## Decision

1. A place is matched as the most lenient common upstream reads it. This
   holds for `path` and `path-prefix` of a route and for the operators
   `exact` and `prefix` on the path in a rule.
2. For such a match the path is read without its path parameters: in each
   segment a `;` and what follows it are dropped, and a segment of which
   nothing is left is gone. A slash at the end makes no difference to
   `exact`. Upper and lower case of ASCII letters make no difference.
3. A prefix that ends in a slash also takes the place itself: `/a/` takes
   `/a`. A prefix is still a prefix of the text, so `/a` takes `/ab`.
4. What matched byte for byte before still matches. A value that itself has
   a path parameter keeps its old meaning.
5. The operators `suffix`, `contains` and `regex` look at the normalized
   path as it is, with its path parameters and its case. They are for the
   content of a path, and a rule must see that content.
6. A request with a dot segment that carries a path parameter, such as
   `..;x` or `.;x`, is refused with `400`, also when the `;` came
   percent-encoded. So is a request with a percent-encoded slash
   inside a path parameter, such as `/a;%2F..`: an upstream that drops
   parameters reads no border there. A `..` goes past a segment that has
   parameters and no name, so `/a/;x/../b` is `/b`.
7. The normalized path itself does not change. Logs, the other operators,
   CRS rules and the upstream get what they got before.
8. Letters outside ASCII are compared as they are. The engine does not
   change Unicode text without being asked.

## Consequences

- A protection for a place holds for the spellings of that place that
  common upstreams accept.
- A route or rule that loosens something for a place, such as a route
  without a token for `/health`, now also takes `/health;x` and `/HEALTH`.
  At an upstream that reads these as other places, they are other
  resources that got the looser treatment. Such a resource would have to
  exist under that name to matter.
- Two routes whose paths differ only in case, in a slash at the end or in
  path parameters are one place now, and the first of them wins.
- A route that strips a prefix from the path refuses a request whose raw
  path does not start with that prefix, as before. With this decision more
  requests reach such a route, and they get that refusal instead of another
  route.
- An upstream that reads a path in yet another way is not covered: a
  second round of percent-decoding, a backslash as a separator, Unicode
  case, a script with a path behind it as in `/admin.php/x`, a format at
  the end as in `/admin.json`, or dots and spaces at the end that some
  servers drop. A rule with `regex` or a `path-prefix` is the tool for
  these.

## Alternatives

- Keep the byte for byte comparison and document it. The hole stays the
  default, and a tool for protection must not have that default.
- Refuse every path with a `;`, as some application firewalls do. This
  breaks applications that use path parameters, and it does nothing for the
  slash or for case.
- Change the normalized path itself. Rules that look for an attack in a
  path would then no longer see what is in the parameters.
- A setting per route. Whoever forgets it has the hole.
