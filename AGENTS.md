# Working on Arkgate as an automated contributor

This file is the entry point for any automated contributor working in this repository. Follow it exactly. It is written so that every contributor, whatever its capability, produces work that can be merged without conflict.

If any instruction here conflicts with your defaults, this file wins. If something is unclear, stop and ask the captain. Do not guess.

## Security comes first

Arkgate is a security tool. **A change that is not safe is not finished, whatever else it does.** Read [docs/secure-coding.md](docs/secure-coding.md) before you write code, and apply it to every line: engine, proxy, admin role, web UI, scripts and deployment files. Security outranks features, speed and deadlines. If you cannot make a change safe, stop and ask.

## Roles

| Role | Who | Can do |
| --- | --- | --- |
| Captain | The maintainer currently named in [MAINTAINERS.md](MAINTAINERS.md) | Creates tasks, assigns scope, reviews, merges, edits captain-only files |
| Contributor | Everyone else | Works on exactly one claimed task at a time |

Only the captain merges into `main`. The captain role can move to anyone. Check [MAINTAINERS.md](MAINTAINERS.md) at the start of every session.

## The one rule that prevents collisions

**One task, one branch, one pull request, one owner.**

A task is a GitHub issue created from the Task template. It names the branch to use and the paths you may change. You never work without a task, and you never change a path outside your task.

## Workflow

Run these steps in order. Do not skip a step.

### 1. Read

1. Read this file.
2. Read [BUILD.md](BUILD.md) to see the active milestone.
3. Read the parts of [DESIGN.md](DESIGN.md) and [docs/adr/](docs/adr/) that your task links to.

### 2. Pick a task

```bash
gh issue list --label "status:ready" --state open
```

Pick only an issue that has the label `status:ready` and whose **Depends on** list is fully closed. If the captain assigned you a specific issue, take that one.

### 3. Claim it

The branch name is written in the issue under **Branch**. Use it exactly. Pushing that branch is the claim.

```bash
git checkout main
git pull origin main
git checkout -b <branch from the issue>
git commit --allow-empty -m "chore: claim task #<issue number>"
git push -u origin <branch from the issue>
```

If the push is rejected because the branch already exists, another contributor owns the task. Delete your local branch and go back to step 2. Never force push over someone else's branch.

Then open a draft pull request and mark the issue:

```bash
gh pr create --draft --base main --title "<type>: <summary>" --body "Closes #<issue number>"
gh issue edit <issue number> --remove-label "status:ready" --add-label "status:in-progress"
```

### 4. Work

- Change only the paths listed under **Paths** in the issue.
- Keep the pull request small. If it grows past roughly 400 changed lines, stop and ask the captain to split the task.
- Add or update tests for every behavior you change.
- Commit often with Conventional Commits. Push at least once per working session.

### 5. Stay current

Before you ask for review, and whenever `main` moves:

```bash
git fetch origin
git rebase origin/main
git push --force-with-lease
```

Rebase your own branch only. Resolve conflicts inside your own paths. If a conflict is in a path you do not own, stop and ask the captain.

### 6. Verify

Run automated checks exclusively in GitHub Actions. Wait for all checks on the latest draft commit before requesting review. Fix failures on the same branch. Include links to the runs in the pull request. See [ADR 0009](docs/adr/0009-ci-only-verification.md).

The minimum CI commands are

```bash
python3 scripts/check-docs.py
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Skip the `cargo` commands only while the repository has no `Cargo.toml`.

### 7. Hand over

1. Tick every acceptance criterion in the issue that you met. Do not tick one you did not verify.
2. Fill in the pull request template. Under Testing, list commands, observed results and the GitHub Actions run links.
3. Mark the pull request ready: `gh pr ready`
4. Stop. The captain reviews and merges. Do not merge your own pull request.

### 8. After review

If the captain requests changes, push new commits to the same branch. Do not open a second pull request for the same task.

## Captain-only files

Do not edit these unless your task explicitly lists them under **Paths**. They are the files most likely to cause conflicts.

- `Cargo.toml` at the repository root and `Cargo.lock`
- `DESIGN.md`, `BUILD.md`, `CHANGELOG.md`, `README.md`, `AGENTS.md`, `MAINTAINERS.md`
- `docs/adr/`
- `.github/`
- Public traits and types marked `// contract` in any crate

If your task needs a new dependency or a change to a contract, write what you need as a comment on the issue, add the label `needs-captain`, and wait.

## Stop and ask

Stop work and comment on the issue with the label `needs-captain` when:

- The task is unclear or the acceptance criteria contradict the design
- You need to touch a path outside your task
- You need a new dependency
- You need to change a contract or the design
- You cannot meet a rule of [docs/secure-coding.md](docs/secure-coding.md), or you are not sure that you meet it
- You find a security flaw. Do not describe it in public, see [SECURITY.md](SECURITY.md)
- A test you did not write fails and you cannot explain why
- You have been stuck on the same error for three attempts

A clear question is a good outcome. A guess that lands in a pull request is not.

## Hard rules

- Never merge or hand over code that breaks a rule of [docs/secure-coding.md](docs/secure-coding.md). There is no exception for a deadline, a test or an experimental feature.
- Never push to `main`.
- Never force push to a branch you do not own.
- Never work on two tasks at once.
- Never edit an accepted architecture decision record.
- Never add tool signatures, generated-by lines, or co-author lines for tools to commits, pull requests, comments, or files.
- Never use the em dash character anywhere.
- Never commit secrets, tokens, or customer data, including in test fixtures.
- Never send traffic to systems outside the local test setup.
- Never claim a test passed without running it. Report failures as failures.
- Never add a performance or compatibility claim without a linked report.

## Captain guide

### Preparing work

1. Break the active milestone in [BUILD.md](BUILD.md) into tasks with the Task template.
2. Give each task a unique branch name and a list of paths. **Two open tasks must never share a path.**
3. Land contracts first: crate skeletons, public traits, and shared types go in before parallel work starts, in a pull request of your own.
4. Set **Depends on** so that tasks become ready in a safe order.
5. Label a task `status:ready` only when its dependencies are closed.
6. Keep the number of ready tasks small enough that you can review them.

### Deciding what goes into main

Merge a pull request only when every answer is yes:

1. Does it close exactly one task?
2. Does the branch name match the task?
3. Does it change only the paths the task lists?
4. Is CI green on the latest commit, rebased on current `main`?
5. Is every acceptance criterion met and verified?
6. Are there tests for the new behavior?
7. Is it free of design changes that lack an architecture decision record?
8. Is it free of signatures, em dashes, secrets, and unsupported claims?
9. Does it meet [docs/secure-coding.md](docs/secure-coding.md): every input bounded, every value kept out of statements and markup, every object checked for its owner on the server, no secret in an answer or a log, and a test with hostile input for each new path?

If any answer is no, request changes or close it. Do not fix a contributor's pull request by hand unless the fix is trivial. Sending it back keeps ownership clear.

### Merging

- Squash merge, one pull request at a time, oldest ready first.
- After each merge, the next pull request must rebase before it is merged.
- Update `BUILD.md` and `CHANGELOG.md` yourself, in your own pull request.

### Stale work

A claimed task with no push for two working sessions is stale. Comment on it, then close the pull request, delete the branch, and set the issue back to `status:ready`.

### Handing over the captain role

Update [MAINTAINERS.md](MAINTAINERS.md) in a pull request. The new captain takes over when that pull request is merged.
