# Spec 016 Quickstart

This is a safe implementation and review sequence. It is not a production
runbook and does not authorize customer writes.

## Preconditions

1. Verify the repository is on the protected Phase 01 main SHA and clean.
2. Read the Constitution, Phase 01 blueprint/scope, Spec 013, and Spec 014.
3. Confirm the intended custody path and identity are AppCare-specific.
4. Confirm the target, tenant, application, environment, host, and expected
   fingerprint are known before any SSH connection.
5. Confirm no WordPress/plugin path, identity, credential, or service is in
   scope.

## Safe development flow

1. Create one focused branch from protected main.
2. Implement typed contracts before provider code.
3. Use an isolated fixture vault with sentinel secrets for unit tests.
4. Test serialization, repr, errors, logs, prompts, and evidence for absence
   of sentinel secret material.
5. Test lifecycle transitions and restart recovery against a disposable
   AppCare database.
6. Test host-key and target binding before enabling any connector call.
7. Test the manual installation packet without executing it.
8. Test explicit bootstrap only with a controlled reference target and an
   application-scoped approval fixture; never customer production.
9. Run negative/adversarial tests before any live acceptance.
10. Run Luna actual-diff review, Terra review, Codex Security, exact-head CI,
    Graphify, and the available Saveruflo checkpoint.

## Live read-only acceptance gate

The live path is allowed only when all of the following are independently
verified:

- owner authorization already covers the exact target and operation;
- the expected host fingerprint came from a trusted, independently checked
  source;
- the credential is available through existing protected custody;
- the runtime identity is non-root and AppCare-scoped;
- the target allowlists are exact;
- Luna and Terra approve the raw trust-boundary evidence.

The permitted live operation is typed `CONNECT` plus read-only `INVENTORY`.
Do not install a key, write a file, alter a database, restart a service, or
change DNS/SSL/firewall/vhost configuration.

## Review evidence

Record only:

```text
credential_reference_id
public_key_fingerprint
target_id
operation_class
provider_boundary_reference
status
failure_class
implementation_sha
evidence_class
receipt_digest
```

Never record the private key, passphrase, provider token, SSH authorization
header, raw command line, or unredacted remote output.

## Failure handling

- missing custody or trust anchor: deny and report the exact missing class;
- expired/revoked reference: deny without retrying with another credential;
- host-key mismatch: stop before command execution;
- partial rotation/bootstrap: run scoped cleanup and leave the old state
  explicitly classified;
- restart: reload durable lifecycle state and re-check revocation/expiry;
- any code change after evidence: invalidate exact-head evidence and rerun
  the affected gates.

