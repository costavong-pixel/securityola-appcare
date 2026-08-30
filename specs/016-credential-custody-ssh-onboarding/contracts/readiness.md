# Spec 013 Readiness Integration Contract

## Authority

Spec 013 is the sole source of truth for capability supportability, evidence
classes, maturity, downgrade, and readiness. Spec 016 supplies typed evidence
to that evaluator; it must not create a second evaluator or a parallel
`SUPPORTED` boolean.

## Capability effect

Spec 016 may establish evidence for:

```text
CREDENTIAL_CUSTODY
CONNECT (only with qualifying evidence)
INVENTORY (only with qualifying evidence)
```

It must not promote:

```text
SOURCE_REVISION
FILESYSTEM_BACKUP
DATABASE_BACKUP
SECURITY_SCAN
STAGING
DEPLOY
PRODUCTION_VERIFY
ROLLBACK
MONITORING
CUSTOMER_ONBOARDING_READY
PILOT_READY
PAID_SERVICE_READY
```

Those capabilities remain governed by their own predecessor phases.

## Evidence acceptance

The evaluator must reject a credential/onboarding receipt when any of these
are missing, malformed, stale, or mismatched:

- tenant ID;
- application ID;
- target identity;
- source revision/exact head;
- host fingerprint reference;
- credential reference;
- operation class;
- evidence class;
- durable receipt reference;
- deterministic digest;
- Luna approval where required.

The evaluator must reject evidence when:

- it is fixture, reference, or controlled-provider evidence presented as
  `real_target`;
- a caller-supplied boolean claims `SUPPORTED` or readiness;
- the reference is expired, revoked, rotated, or cross-tenant;
- the production-disable invariant is absent or false;
- the receipt was generated for another source revision;
- a required predecessor capability is failed or missing.

## Downgrade behavior

Any of the following automatically downgrades dependent capability/readiness
state and prevents new connector use:

- credential revocation or expiry;
- host fingerprint mismatch or removal;
- custody encryption/provider failure;
- missing or invalid lifecycle evidence;
- restart recovery failure;
- stale exact-head evidence;
- cross-scope or secret-sanitization violation;
- failed required security gate.

Historical evidence remains immutable and labeled with its original status; it
must not be rewritten into a current PASS.

## Maturity mapping

Use exactly one of:

```text
DOCUMENTED
COMPONENT_IMPLEMENTED
RUNTIME_INTEGRATED
LIVE_VERIFIED
SERVICE_READY
```

Reference fixtures can support `COMPONENT_IMPLEMENTED` or
`RUNTIME_INTEGRATED` according to actual execution. Only qualifying exact
real-target evidence can support `LIVE_VERIFIED`; `SERVICE_READY` additionally
requires all dependent operational, security, recovery, monitoring, support,
and owner gates.

## Production interlock

This contract never authorizes production. The invariant remains:

```text
LIVE_CUSTOMER_PRODUCTION_ENABLED=NO
```

An application-scoped production action, when a later phase supports it,
requires persisted exact-scope approval, a valid preproduction receipt,
rollback evidence, and a separate owner-only authorization. Credential
resolution alone can never authorize production.

