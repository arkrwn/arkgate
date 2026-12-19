# 0044. Settings of the admin role that change at run time

- Status: Accepted
- Date: 2026-12-19

## Context

The admin role reads its process file at start. The Settings page shows what
the file says and changes none of it. The plan for the web UI in
[issue 220](https://github.com/arkrwn/arkgate/issues/220) asks for settings
that an admin changes on the page.

Not every setting can move there. Some decide who reaches the process or
what the process reaches: the address it binds, its certificate, the
networks for upstreams and webhooks, the sign-in provider, the directories
and the keys. A web session that could change those could widen its own
reach, and a mistake could lock every admin out with no way back from the
page.

## Decision

A setting can change at run time when all of this holds:

- It does not decide who reaches the admin role, what the admin role
  reaches, where it keeps its state, or whom it trusts
- A wrong value cannot keep an admin from signing in and setting it back
- The process can take the new value without a restart

Such a setting is kept in `settings.json` in the state directory, beside
the accounts. A value there goes before the process file. Taking it out
gives the setting back to the file. A file that cannot be read stops the
start, as a broken accounts file does.

A change needs the permission `settings`, a session of an account with a
password of its own, and that password again. An access token cannot make
it. The audit log gets an entry with the old and the new value before the
change is made.

The first such setting is `history-days`, the days that requests stay in
the history. Fewer days remove the older requests for good, and the page
says so before the change.

Everything else stays in the process file, among it the list of proxies.
That list names addresses that the admin role fetches from, so it falls
under the first rule until it has a guard of its own.

## Alternatives

- Write the process file from the web UI: rejected. The file can be read
  only for the process, comes from a config map or a tool that would write
  it back, and holds the settings that must not move
- Put these settings into the signed snapshot, as
  [ADR 0037](0037-proxy-settings-in-the-snapshot.md) does for upstreams:
  rejected. They are settings of the admin role alone, and no proxy reads
  them
- Approval by a second person: rejected for now. The settings that qualify
  under the rules above change no traffic

## Consequences

- The state directory has one more file to back up
- What the Settings page shows can differ from the process file. The page
  says when a value was set there and what the file says
- A deployment that manages the process file with a tool keeps the file as
  the default, and the tool does not see what was changed on the page
- Each further setting is checked against the three rules, in its own
  change
