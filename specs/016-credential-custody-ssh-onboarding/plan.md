# Spec 016 Implementation Plan

## Plan status

This is a planning artifact created from protected main
`31f14f483c750387c419dadb7ac5f2b08a8c7277`. No implementation or readiness
promotion is included in this phase of planning.

## Dependency order

```text
P01 blueprint/enforcement
  -> P02-A contracts and custody boundary
  -> P02-B vault and opaque resolver
  -> P02-C restricted SSH onboarding/lifecycle
  -> P02-D evidence, restart, and Spec 013 integration
  -> P02-E live read-only acceptance (only if authorized trust anchor exists)
```

Spec 014 typed operations are a consumer of the resolver; Spec 015 and all
mutation capabilities remain downstream and denied.

## Work packets

### P02-A — contracts and threat boundary

Deliverables:

- typed credential and target contracts;
- lifecycle state machine and error taxonomy;
- custody-provider interface;
- approval/evidence schemas;
- capability-class deny list;
- threat model and data-flow diagrams.

Review gate: Luna confirms no raw secret crosses a typed boundary; Terra
challenges trust assumptions before coding.

### P02-B — vault and resolver

Deliverables:

- encrypted local pilot-vault adapter or approved provider adapter;
- Ed25519 generation/import through protected input;
- opaque reference registration and resolution;
- permission/ownership validation;
- expiry, revocation, rotation, and process-restart persistence.

Review gate: inspect actual custody implementation, metadata, failure paths,
and secret-sanitization tests. No plaintext shortcut is acceptable.

### P02-C — SSH onboarding and lifecycle

Deliverables:

- target registration with tenant/application binding;
- AppCare-owned known-hosts handling;
- strict host-fingerprint validation;
- manual public-key installation packet;
- separately authorized one-time bootstrap workflow;
- restricted non-root account/key policy;
- idempotent cleanup, revoke, and offboarding.

Review gate: actual diff and command construction review; no arbitrary shell,
sudo, service, or path input.

### P02-D — evidence and Spec 013 integration

Deliverables:

- durable append-only lifecycle receipts;
- deterministic evidence digest and exact-head binding;
- sanitized audit references;
- evaluator adapter using the Spec 013 truth system;
- downgrade behavior on expiry/revocation/failure/stale evidence;
- restart and duplicate-operation recovery.

Review gate: prove stale, cross-tenant, non-live, and caller-claimed evidence
cannot promote readiness.

### P02-E — bounded acceptance

Deliverables:

- fixture and AppCare-controlled reference acceptance;
- one bounded live read-only acceptance only if approved fingerprint and
  credential custody already exist;
- no customer production write or remote key install during implementation.

Review gate: Luna and Terra inspect raw evidence; Spec 013 evaluator decides
capability state.

## Required engineering loop

1. Saveruflo preflight when available.
2. Graphify query/update.
3. Repository-native Spec Kit workflow.
4. Luna freezes one packet and assigns one writer.
5. Worker implements only that packet.
6. Luna reads the actual diff and reviews each trust function.
7. Terra independently reviews P0/P1 security boundaries.
8. Deterministic, negative, adversarial, restart, and failure tests.
9. Ruff, mypy, dependency, secret/public-safety, and policy scans.
10. Codex Security `security-diff-scan`; use `verify-fix` if a finding is
    repaired.
11. Exact-head CI and Graphify final integrity.
12. Luna decides approve/reject/blocked.
13. Protected PR/merge only after all hard-exit evidence passes.

## Approval checkpoints

- No worker may approve its own implementation.
- No packet may promote readiness independently.
- No live acceptance may run before host identity and credential custody are
  independently verified.
- A code change invalidates exact-head receipts and requires regeneration.
- A failed owner-only gate freezes only that operation; safe fixture/reference
  work continues.

## Non-goals for this plan

Do not implement database adapters, scanners, filesystem backup, staging,
deployment, rollback, monitoring, WordPress/WooCommerce support, or customer
production onboarding inside Spec 016.

