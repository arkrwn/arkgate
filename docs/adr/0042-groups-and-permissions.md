# 0042. Groups of the operator's own making, from a fixed list of permissions

- Status: Accepted
- Date: 2026-12-19

## Context

[ADR 0035](0035-accounts-in-the-web-ui.md) keeps roles a fixed list of four:
`viewer`, `editor`, `approver` and `admin`. Since then the role `admin` has
grown. It manages accounts, and it also manages webhooks and alerts and
reads the settings of the process. An operator who wants one person to look
after webhooks has to let that person manage accounts too.

[#220](https://github.com/arkrwn/arkgate/issues/220) asks for groups and
permissions, also for accounts of a sign-in provider. The danger that ADR
0022 and ADR 0035 name stays the same: whoever decides what others may do
can pass the rule that a change needs two people.

## Decision

### Permissions

The API checks a permission, not a role. The list is fixed in the code:

| Permission | Allows |
| --- | --- |
| `read` | Overview, events, analytics, policy, versions, proposals, admin audit log. Every signed-in account has it |
| `propose` | Check a policy and propose a change |
| `approve` | Approve or reject the change of somebody else |
| `notify` | Webhooks and alerts: create, change, test, remove |
| `settings` | Read the settings of the process |
| `accounts` | Accounts and groups: create, change, remove |

An operator cannot add a permission. A new one comes with the feature that
needs it, in a decision record.

### Groups

A group is a name and a set of permissions. An account belongs to any
number of groups and has the permissions of all of them.

The four roles become built-in groups with the same names. They cannot be
changed or removed, and an account file of today is read without a change:

| Built-in group | Permissions |
| --- | --- |
| `viewer` | `read` |
| `editor` | `read`, `propose` |
| `approver` | `read`, `approve` |
| `admin` | `read`, `notify`, `settings`, `accounts` |

An operator makes own groups from `propose`, `approve`, `notify` and
`settings`. There are at most 64, with a name of at most 64 bytes of
letters, digits, `-` and `_` that is not the name of a built-in group. They
are in a file in the state directory, written as a whole under the lock of
the account file.

### What stays closed

- `accounts` is only in the built-in group `admin`. No group of the
  operator's making holds it, so there is one name to look for in the audit
  log and in a review of who can decide about others
- Only an account with a local password can be in `admin`, as in ADR 0035.
  A sign-in provider cannot give `accounts`
- Every change of a group and of the groups of an account takes the
  password of the person who makes it, in the same request, and is written
  to the admin audit log before it happens, with the old and the new
  permissions
- Nobody changes their own account. For the same reason nobody changes or
  removes a group that they are in themselves: that would change what they
  may do
- A group that an account or a mapping still uses is not removed
- A change of the permissions of a group ends the sessions of its members,
  as a change of roles does today
- The last account in `admin` cannot be removed, as before
- Nobody approves their own change, also when one group gives both
  `propose` and `approve`. That check is on the proposal and does not move
- An access token never allows more than its account does at the time of
  the call. The list of what a token may call at all stays as
  [ADR 0032](0032-access-tokens.md) has it

### Accounts of a sign-in provider

The process file maps a value of the group claim to a group:
`oidc-group claim="sec-oncall" group="oncall"`. The three settings
`viewer`, `editor` and `approver` of [ADR 0025](0025-oidc-sign-in.md) stay
and mean the same as a mapping to the built-in group. A mapping to `admin`
is refused when the file is read. A mapping to a group that does not exist
gives nothing and is shown on the Settings page, since groups can be made
after the process started.

### Not in this version

Permissions for some routes only. The policy is one document with one
history, and a proposal replaces it as a whole. A person who may only change
one route would need a check that compares the two documents rule by rule
and refuses every other difference, and an approval that understands the
same limit. That is a feature of its own with a record of its own. Until
then a permission is for the whole installation.

## Alternatives

- Permissions of the operator's own making, as free text: rejected. A check
  in the API that nobody wrote cannot be enforced, and a typing error would
  give nothing without a sign
- `accounts` in own groups: rejected. It would let an admin hand the power
  over accounts to a group that looks harmless by its name
- Keep the four roles and split `admin` into more fixed roles: rejected. It
  answers today's case and the next one needs a release again
- Take the groups of the sign-in provider as they are, without a mapping:
  rejected. A group name of the provider would then be a permission in
  Arkgate, decided by whoever manages the provider

## Consequences

- An installation that makes no group of its own sees no difference. The
  account file, the roles in the API and the sessions stay as they are
- The answer of `GET /session` and of the account list gets the permissions
  next to the groups, so that the web UI shows and hides by permission
- The check in every endpoint changes from a role to a permission. That is a
  change in many places, and one test goes through all endpoints with every
  built-in group and compares the answers with those of today
- Two people who work together can still pass the approval rule, as ADR 0035
  says. Groups do not change that
- It comes in three pull requests: permissions in place of roles in the
  checks without a change in behavior, then groups in the store and the API,
  then the Settings page and the mapping for a sign-in provider
