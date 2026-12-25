# GitHub repository protection baseline

This file records the administrator settings required for `main`. The connected
GitHub integration currently has read access to rulesets but not permission to
change branch protection or create/update rulesets. An administrator must apply
and verify these settings in Repository Settings -> Rules -> Rulesets.

## Required ruleset for `refs/heads/main`

Create or update an active repository ruleset with these settings:

- Require a pull request before merging.
- Require at least one approval from someone other than the PR author.
- Require review from Code Owners for security-sensitive files only after a
  second maintainer or team is assigned in `.github/CODEOWNERS`. Do not require
  the sole repository owner to approve their own pull request; that creates an
  unfulfillable review requirement. Until a second reviewer is designated,
  keep Code Owner review advisory and retain the independent-approval rule.
- Dismiss stale approvals when new commits are pushed.
- Require conversation resolution.
- Require these status checks from the `tests` workflow:
  - `test (3.10)`
  - `test (3.11)`
  - `test (3.12)`
- Require branches to be up to date before merging.
- Block force pushes and branch deletion.
- Do not configure a bypass actor for routine contributors. Keep any emergency
  bypass narrowly assigned to repository administrators and audited.

## Current ruleset observations

The original active `DGTS` ruleset blocks branch deletion and non-fast-forward
updates, but does not require pull requests, approvals, or successful CI checks.

During the follow-up review, two additional active rulesets named `DGTS-1` and
`DGTS-2` were visible. Both include the special `~ALL` ref pattern as well as
`refs/heads/DGTS`. `DGTS-1` repeats the deletion/non-fast-forward rules.
`DGTS-2` configures six required approvals, does not dismiss stale approvals,
does not require Code Owner review or conversation resolution, and grants an
always-on bypass to a repository-role actor. Confirm the effective scope of
`~ALL` and the intended bypass behavior in GitHub before relying on these
rulesets; if `~ALL` scopes them to every branch, the six-approval rule may
unexpectedly affect all PRs while the bypass may allow a broad class of actors
to skip it. The connected integration cannot edit these rulesets.

## Rollout

1. Confirm all three required status-check names appear on a successful PR.
2. Review the effective scope and bypass actors of all active rulesets.
3. Designate at least one independent reviewer and update CODEOWNERS to name that
   maintainer or team before requiring Code Owner review.
4. Create or update the ruleset scoped only to `main` and initially validate
   its effect.
5. Enable enforcement after the required checks are stable.
6. Verify that a direct push to `main` is rejected and that a PR with a failing
   check cannot merge.
7. Keep a documented emergency procedure and review bypass events.

## Operational limitation

The GitHub connector used for this repository can read the existing rulesets but
does not have administration permission to create or change them. No branch
protection setting has been represented as changed by this commit.
