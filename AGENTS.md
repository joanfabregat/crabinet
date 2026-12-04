# Agent instructions

Crabinet is a public open-source project. Follow [CONTRIBUTING.md](CONTRIBUTING.md): run project Rust and JavaScript only in a locked-down container, never directly on the host, and keep the required checks green.

Keep deployment-specific details out of this repository. Hostnames, user names and email addresses, host paths, credentials, and operator tooling for a particular installation belong in that installation's own configuration, not in code, fixtures, scripts, or documentation here. Examples use `example.com`, `/srv/crabinet/...`, and the synthetic fixtures under `web/e2e/fixtures`.

## GitHub commit signing

When working in Codex Cloud, create commits on the remote pull request branch through GitHub's [`createCommitOnBranch`](https://docs.github.com/en/graphql/reference/commits#createcommitonbranch) mutation so GitHub signs them. Create the remote branch from the intended parent if needed. Set `expectedHeadOid` to the reviewed parent commit and send the intended file additions and deletions. If the branch advances, review the new head before retrying. Verify that the GitHub commits API reports `commit.verification.verified: true` for the resulting commit before opening or updating a pull request. If signing is unavailable, report the blocker before publishing an unsigned commit.
