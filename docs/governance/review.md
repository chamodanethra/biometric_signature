# Maintainer review record

Review each release and after incidents. Track unresolved actions with an
owner and due date. Use PR links for public evidence and private references
for sensitive incidents.

| Risk | Owner | Evidence to inspect |
|---|---|---|
| Assistant introduces a credential fallback | Platform reviewer | Device denial and cancellation tests |
| Prompt or CI log exposes customer data | Maintainer | Synthetic fixture review and redacted incident record |
| Generated dependency changes provenance | Release owner | Pin, license, upstream diff and vendor checks |
| Agent bypasses human approval | Repository admin | Branch rules, effective owners and negative PR check |
| Approval is reused or applied to another action | Example owner | Expiry, replay and altered-request tests |

For each critical decision record the date, PR and revision, tool and scope,
authorizer, independent reviewer, evidence, residual risk, outcome and
rollback plan. Revisit the record when the revision changes.

## Planning crosswalk

Use NIST AI RMF Govern for ownership, Map for data and affected platforms,
Measure for test evidence, and Manage for remediation. For an ISO/IEC 42001
readiness review, collect the policy, review records and corrective actions.
This planning aid makes no certification or compliance claim.
