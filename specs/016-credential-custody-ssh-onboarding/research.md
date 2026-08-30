# Spec 016 Research and Decisions

## Research status

This document records repository-grounded decisions for the Phase 02 design.
Provider-specific implementation research must be refreshed before coding and
must not be replaced by assumptions from an older AppCare run.

## Findings from current governance

1. Phase 01 is the protected governance baseline. Its machine-readable scope
   and fail-closed evaluator are authoritative.
2. Spec 014 defines typed, read-only Linux/SSH operations, strict host-key
   verification, bounded output, approved roots, and opaque credential
   references.
3. Spec 013 owns capability, evidence class, maturity, downgrade, and
   readiness decisions. Spec 016 must integrate with it rather than create a
   second evaluator.
4. The current supported profile is Linux-hosted PHP 8.x with Nginx/Apache
   and MariaDB/MySQL. WordPress and WooCommerce are future branches only.
5. The physical AppCare server is shared. AppCare custody must not cross the
   SecurityOla WordPress/plugin namespaces or identities.
6. Global customer production remains disabled. First-customer production
   authorization is a separate owner-only gate.

## Design decisions

### D-01 — Opaque references only

AppCare stores a provider-neutral opaque reference, not a secret. The
resolver is a narrow runtime interface with authorization, tenant binding,
expiry/revocation checks, and sanitized failure classes.

**Reason:** database/log/evidence/prompt leakage is a higher-risk failure than
the convenience of direct secret storage.

### D-02 — Provider-neutral custody interface

The contract supports an encrypted local pilot vault and a future external
secret provider. A provider is not considered usable until custody
protection, least privilege, rotation, and audit evidence are verified.

**Reason:** avoids coupling the generic Linux transport to one vault vendor or
to a plaintext file workaround.

### D-03 — Manual public-key installation first

The first bootstrap path produces a bounded installation packet and requires
separate administrator authorization. Automatic remote installation is not a
default capability.

**Reason:** SSH account/key mutation is materially different from read-only
inventory and must not be inferred from an onboarding form.

### D-04 — Strict fingerprint before resolution/use

The expected fingerprint is pre-registered and checked before any command.
Known-hosts data is AppCare-owned and target-scoped.

**Reason:** credential secrecy does not compensate for connecting to the wrong
host.

### D-05 — Lifecycle state is durable and monotonic

Revoked and offboarded references cannot be revived by replaying an earlier
request. Rotation creates a new reference and records the retirement of the
old one.

**Reason:** restart and duplicate-operation bugs can otherwise resurrect
access.

### D-06 — Evidence class is never inferred from transport success

A successful fixture, reference, or controlled-provider operation proves only
the corresponding evidence class. Only Spec 013 may promote a capability,
and real-target evidence is required for customer readiness.

**Reason:** the historical AppCare failure mode was treating synthetic success
as customer-service readiness.

## Alternatives rejected

- **Plaintext `.env` or private-key files in the repository/home directory:**
  violates custody and secret-boundary requirements.
- **Environment variables as the application database:** can leak through
  process inspection, crash dumps, or child processes; only a protected
  short-lived resolver boundary may use an environment handoff where
  unavoidable.
- **`ssh -o StrictHostKeyChecking=no`:** removes host identity protection.
- **Trust-on-first-use:** cannot prove that the first observed key belongs to
  the authorized target.
- **Model-generated shell or `sudo` commands:** violates typed-operation and
  worker-boundary requirements.
- **Shared root or WordPress account:** violates least privilege and the
  shared-server boundary.
- **A second readiness evaluator:** would allow contradictory capability truth.
- **Automatic key installation during read-only onboarding:** expands scope
  without an explicit administrator gate.

## Questions to resolve before implementation

- Which approved custody provider is available in the target runtime, and
  which non-secret self-test can prove it without exposing values?
- What exact AppCare-owned filesystem/OS identity is authorized for custody?
- Is a local encrypted pilot vault acceptable for the intended deployment, or
  must the runtime require an external provider before `ACTIVE`?
- What bounded one-time bootstrap transport is already authorized for the
  internal reference target?
- Which exact host-key source and independent verification chain are available
  for each live target?

These questions are implementation/configuration gates, not permission to
weaken the security model or request a new credential in ordinary engineering
work.

## Evidence refresh requirements

Before implementation is approved, re-check current:

- protected main and relevant Spec 014 contracts;
- custody runtime availability and file metadata;
- identity/group separation on the AppCare server;
- supported SSH library/provider versions;
- CI and Codex Security tool availability;
- owner authorization scope for any live read-only acceptance.

