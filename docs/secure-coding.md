# Secure coding rules

Arkgate stands in front of other people's applications. A flaw in it is a
flaw in all of them, and a security tool that is itself unsafe has failed at
its one job. **Security comes before features, speed and deadlines.** When a
change cannot be made safe, it is not made.

These rules hold for every line: the engine, the proxy, the admin role, the
web UI, the scripts and the deployment files. They hold for tests too, where
a test shows how a part behaves under attack. [AGENTS.md](../AGENTS.md)
makes them binding for every contributor.

Rust removes one class of flaws. It does not remove wrong logic, a missing
check, an unbounded input or a leaked secret. Nothing here may be skipped
because "Rust is safe".

## Before writing code

Answer these for the change. If one answer is unknown, find it out first.

1. Which input does an attacker control? Count request bytes, headers,
   file contents, answers of an upstream or of another service, and values
   that an admin with fewer rights can set.
2. What is the largest size, count, depth and time that this input can
   reach, and where is each one limited?
3. Who may do this, where is that checked, and is it checked on the server
   for exactly the object that is touched?
4. What happens on an error: does the part fail closed, and what does the
   error tell the caller?
5. Which secret or private value passes through, and where can it end up?

## Rules by kind of flaw

### Memory safety

- `unsafe` is forbidden in the workspace. A dependency that needs it is the
  captain's decision.
- No `unwrap`, `expect`, index or slice on data that an attacker
  influences. A panic in the request path is a denial of service.
- Arithmetic on attacker-influenced numbers uses checked or saturating
  operations.

### Limits and resource exhaustion

- Everything that a client, an upstream or a file can make grow has a
  limit that is written down: bytes, entries, depth, connections, time.
  This includes memory that is never freed, such as a map keyed by a
  client value. Such a map has a cap and a rule for what leaves it.
- Every wait on the network has a deadline.
- A regular expression that runs on attacker input comes from an engine
  that cannot backtrack without bound.
- A limit is tested at the limit and one above it.

### Injection

- A value never becomes a part of a statement, a command, a path, a
  header, a log line or a policy by pasting text together. SQL and
  ClickHouse values travel as parameters. A subprocess gets a list of
  arguments, never a shell line. A path from outside is checked against
  the directory it must stay in after it is resolved.
- A value that goes into an HTTP header is checked for control
  characters and line breaks.
- Names of columns, files and fields come from a fixed list in the code,
  never from a request.

### The web UI

- No `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `eval` or `new Function`. The page is built from elements and
  `textContent`.
- The content security policy stays strict: no inline script, no inline
  style, no script from another origin. A change that needs it loosened
  is refused.
- A value from a request, a header or an upstream is always shown as
  text, also in a title, a link target or an attribute. A link target
  from data is checked for its scheme.
- Every request that changes something is protected against cross-site
  forgery, and the session cookie stays `HttpOnly`, `Secure` and
  `SameSite`.

### Authorization

- Every endpoint names the permission it needs, and the server checks it.
  What the page hides is no protection.
- An object that is addressed by an identifier is checked to belong to
  the caller or to be allowed for the caller, every time, on the server.
  This is the rule against reaching another account's sessions, tokens or
  proposals by changing a number.
- Nobody approves their own change or gives themselves a right they do
  not have. A sensitive action asks for the password again.
- A new endpoint has a test for the caller without the right and for the
  caller without a session.

### Secrets and private data

- A secret is never returned by the API, shown by the page, written to a
  log, an audit record, an error message, a metric or a test fixture. The
  page shows where a secret comes from, not what it is.
- Secrets and tokens are compared in constant time and stored hashed
  where the value is not needed again.
- An error tells an outsider what to do next, not how the inside looks:
  no path, no stack, no statement, no version of a part.
- A file with a secret has mode 600 and the code refuses a looser one.
- What a client sent can be private. Bodies are not logged. A header is
  logged only when the configuration names it.

### Fail closed

- When a check cannot run, the request is refused, unless the operator
  chose otherwise in a setting that is documented.
- A new feature is off by default. A default never opens more than the
  setting before it.
- An answer that was refused never reaches the client in part: not one
  byte of a body that was blocked.
- A request to a place that a setting names, such as a webhook, an
  upstream or a provider, is checked against the networks that are
  allowed for it, after the name is resolved.

### Cryptography and transport

- No algorithm of our own. Algorithms, key sizes and modes come from the
  library and its safe defaults.
- A certificate is verified, also on loopback and in tests of the real
  path. There is no setting that turns verification off.
- Random values for secrets come from the operating system.

### Dependencies and the supply chain

- A new direct dependency is the captain's decision, with its reason.
- `cargo deny` stays green. An advisory is fixed or its exception is
  written down with a date.
- Versions are pinned by the lock file, and actions and images by digest
  or exact version.

## Before a pull request

- The new input paths have tests with hostile input: too large, too
  many, malformed, wrong type, wrong owner, no session.
- A parser of outside bytes has a fuzz target or an entry in an existing
  one.
- The description says which of these rules the change touches and how
  each is met, and what was not checked.

## When a flaw is found

Follow [SECURITY.md](../SECURITY.md). A flaw that is not public does not go
into a public issue, pull request or commit message. A flaw on `main` comes
before every feature.
