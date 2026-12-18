# 0035. Accounts are managed in the web UI by a role of its own

- Status: Accepted
- Date: 2026-12-18

## Context

[ADR 0022](0022-admin-role.md) keeps accounts on the host: the API cannot
create an account or change a role, so a stolen session cannot either. That
is safe and hard to live with. Every new person and every lost password
needs somebody with a shell on the host of the admin role, and in a
container that is a command inside the container.

The owner asked for accounts, roles and settings in the web UI. The danger
that ADR 0022 names stays: a person who can give out roles can make
themselves an editor and a second account an approver, and so pass the rule
that two people are needed for a change.

## Decision

There is a fourth role, `admin`. It manages local accounts in the web UI
and through the API: create, change roles, set a password, remove. It does
nothing else. An admin who also has to propose or approve gets those roles
like anybody else.

The limits:

- The first admin comes from the host, with `arkgate account`. Without an
  account that holds the role, nothing changes for an installation, and the
  API manages no account
- Every change of an account takes the password of the admin who makes it,
  in the same request. A session that somebody took over is not enough. A
  wrong password counts against the same limit as a wrong sign-in
- For that reason only an account with a local password can hold the role.
  A sign-in provider cannot give it
- Nobody changes their own account, apart from their own password. An admin
  cannot give themselves a role, and cannot remove the last admin, since
  that is themselves
- A change of roles or of the password ends the sessions of the account
- The audit entry is written before the change, with the name of the
  account and the new roles, and without any password
- An account of a sign-in provider is not managed here. Its roles come from
  the provider, as [ADR 0025](0025-oidc-sign-in.md) says

Roles stay a fixed list in this version. Groups and permissions of the
operator's own making need a place in the account file and in every check
of the API, and the fixed roles already separate the three things that
must not be in one hand: writing a change, approving it, and deciding who
may do either.

## Consequences

- Two people who work together can still pass the approval rule, as before:
  an admin makes a second account and uses it. The audit log shows the
  account, who made it and when. An installation that cannot accept this
  gives the role admin to nobody and stays with the host
- The account file is written by the admin process and by the command on
  the host. Both replace the file as a whole under the same lock
- A lost password of the only admin is reset on the host
- This replaces the sentence of ADR 0022 that the API cannot create an
  account or change a role. The rest of ADR 0022 stands
