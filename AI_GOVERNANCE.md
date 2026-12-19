# AI-assisted contributions

The submitting human owns the change and verifies its behavior. These review
tiers also apply to manual work. Use the highest applicable tier. CI checks
the declaration and a minimum tier based on paths. A reviewer must assess the
actual behavior, including changes disguised as documentation.

| Tier | Typical scope | Required human decision |
|---|---|---|
| Low | Prose and images | Author checks accuracy and licensing |
| Medium | Examples and tests | Independent contributor reviews behavior and test evidence |
| High | Dart API, Pigeon, dependencies and governance documents | Platform or policy owner reviews compatibility and failure modes |
| Critical | Native code, authentication policy, signing, key storage, CI, release tools and ownership | Maintainer authorizes scope before edits and an independent specialist approves the final diff |

An agent may draft low-risk changes independently. It cannot count as a
reviewer, waive a gate, merge, publish or change permissions. For critical
work, record who authorized the scope, the review link, applicable device
results and rollback steps. If an independent reviewer is unavailable,
hold the change. Apply the [existing preview rules](CONTRIBUTING.md) as well.

## Data and disclosure

Use approved tools with public source and synthetic examples. Keep unpublished
reports and internal designs in approved private systems. Never submit keys,
tokens, raw biometrics, production payloads, identifying attestation chains
or customer logs to an assistant. Review tool retention settings before use.
Disclose tools and tasks in the PR without pasting prompts or transcripts.
Review generated dependencies, provenance and licenses before accepting code.

## Enabling enforcement

A repository administrator should verify that the owner in .github/CODEOWNERS
has write access, add a second eligible specialist for owner-authored changes,
and require pull requests, code owner approval, stale review dismissal and
the **AI governance** status check on main. Require existing applicable tests
and restrict bypasses. Run the workflow once before selecting its check.
Test with a missing disclosure and a downgraded native change. A passing
check validates metadata only. Reviewers verify evidence and authorization.
Recheck the PR description before merge because descriptions can be edited.

See the [risk register and review record](docs/governance/review.md) and
[incident procedure](SECURITY.md).
