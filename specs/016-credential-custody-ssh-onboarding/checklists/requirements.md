# Spec 016 Requirements Checklist

## Scope and governance

- [ ] The branch is based on the protected Phase 01 main.
- [ ] P01 is the only predecessor and Spec 013 remains the readiness authority.
- [ ] The package names concrete software deliverables, not only research.
- [ ] No WordPress/WooCommerce or customer-production capability is in scope.
- [ ] Global `LIVE_CUSTOMER_PRODUCTION_ENABLED=NO` is preserved.

## Credential custody

- [ ] Only opaque credential references are persisted.
- [ ] Raw key, token, password, passphrase, and provider response values are
      absent from DB, logs, prompts, workers, checkpoints, evidence, reports,
      GitHub, argv, and shell history.
- [ ] Custody encryption/protection is proven and fails closed when absent.
- [ ] Custody paths are AppCare-specific, least privilege, and symlink-safe.
- [ ] Ed25519 generation/import uses hidden/protected input.
- [ ] Provider self-test has sanitized output.

## SSH trust boundary

- [ ] Tenant/application/target binding is immutable for a reference.
- [ ] Expected host fingerprint is mandatory and independently registered.
- [ ] Host-key mismatch denies before command execution.
- [ ] TOFU and insecure host-key fallback are impossible.
- [ ] Known-hosts material is AppCare-owned and target-safe.
- [ ] Remote user is non-root and not a WordPress/plugin identity.
- [ ] Typed operations, not arbitrary shell, are the only connector interface.
- [ ] Database backup, staging, deployment, and mutation classes remain denied.

## Bootstrap and lifecycle

- [ ] Manual public-key installation is the default path.
- [ ] One-time administrator bootstrap is separately authorized and exact
      scope-bound.
- [ ] No arbitrary account, sudo, command, service, or path is accepted.
- [ ] Expiration, revocation, rotation, and offboarding are durable.
- [ ] Revoked/offboarded references cannot be replayed or resurrected.
- [ ] Partial failure cleanup is scoped and idempotent.
- [ ] Restart recovery preserves revocation/expiry and does not expose secrets.

## Evidence and readiness

- [ ] Lifecycle/onboarding evidence is append-only or equivalently durable.
- [ ] Receipts have exact source revision, scope, class, status, and digest.
- [ ] Receipt sanitization is tested with credential-shaped sentinels.
- [ ] Spec 013 rejects stale, cross-scope, non-live, and caller-claimed
      readiness evidence.
- [ ] Reference/live evidence is labeled correctly.
- [ ] No capability is promoted without the evaluator's decision.

## Tests and security

- [ ] Positive fixture tests pass.
- [ ] Negative/adversarial tests pass.
- [ ] Timeout/output/resource bounds are tested.
- [ ] Cross-tenant and cross-application tests pass.
- [ ] Symlink/path/TOCTOU tests pass where applicable.
- [ ] Worker-policy and public-safety scans pass.
- [ ] Ruff and mypy pass.
- [ ] Dependency and secret scans pass.
- [ ] Codex Security diff scan passes with no unresolved material finding.
- [ ] Exact-head CI passes.
- [ ] Luna actual-diff/function approvals are recorded.
- [ ] Terra independent security approval is recorded.

## Hard exit

- [ ] P02 hard-exit flags are all PASS.
- [ ] Protected main is verified after merge.
- [ ] Customer production is unchanged.
- [ ] WordPress/plugin resources are unchanged.
- [ ] Any owner-only blocker is explicitly classified rather than bypassed.

