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
  - `test (3.11)`
  - `test (3.12)`
- Require branches to be up to date before merging.
- Block force pushes and branch deletion.
- Do not configure a bypass actor for routine contributors. Keep any emergency
  bypass narrowly assigned to repository administrators and audited.

## Current ruleset observations

The original active `DGTS` ruleset blocks branch deletion and non-fast-forward
updates, but does not require pull requests, approvals, or successful CI checks.

Two additional active rulesets named `DGTS-1` and `DGTS-2` are also present.
GitHub defines the special `~ALL` ref pattern as matching all branches, so
these rulesets are not limited to the branch named `DGTS`:

- `DGTS` applies deletion and non-fast-forward protections to all branches.
- `DGTS-1` duplicates those same protections across all branches.
- `DGTS-2` requires six approving reviews across all branches, does not dismiss
  stale approvals, and does not require Code Owner review or conversation
  resolution. It also configures a `RepositoryRole` bypass actor with
  `bypass_mode: always`; verify the intended role and retain this only if the
  bypass is deliberately restricted to trusted administrators.

The six-review requirement is likely impractical for a small maintainer group
and can block ordinary PRs. Replace or narrow `DGTS-2` to `refs/heads/main`,
set a realistic independent approval count (normally one for a small project),
enable stale-review dismissal and conversation resolution, and limit bypass
to an explicitly designated emergency administrator. Remove the duplicate
`DGTS-1` ruleset if it has no separate purpose. The connected integration
cannot edit these rulesets.

## Rollout

1. Confirm both required status-check names (`test (3.11)` and `test (3.12)`) appear on a successful PR.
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

## Actions lockfile automation credential

The lockfile generator can resolve and create `.github/workflows/actions.lock`
with the default `GITHUB_TOKEN`, but GitHub rejects pushing that workflow
file unless the publishing credential also has the separate Workflows write
permission. Configure the repository Actions secret
`ACTIONS_LOCK_PR_TOKEN` as a fine-grained personal access token or GitHub App
token scoped to this repository with Contents: write, Pull requests: write,
and Workflows: write. The workflow deliberately fails with an actionable
message when this secret is absent; it does not fall back to a credential
that GitHub will reject. Rotate the token according to the repository's
credential policy.
