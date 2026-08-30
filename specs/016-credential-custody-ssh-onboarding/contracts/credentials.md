# Credential Custody Contract

## Contract status

This is a provider-neutral contract. It does not authorize a provider,
credential creation, administrator bootstrap, or production mutation.

## Resolver interface

The implementation should expose typed operations equivalent to:

```text
register_reference(RegisterCredentialRequest) -> CredentialReference
resolve_reference(ResolveCredentialRequest) -> EphemeralCredentialHandle
validate_reference(ValidateCredentialRequest) -> CustodyValidationResult
expire_reference(ExpireCredentialRequest) -> LifecycleReceipt
revoke_reference(RevokeCredentialRequest) -> LifecycleReceipt
rotate_reference(RotateCredentialRequest) -> RotationReceipt
offboard_reference(OffboardCredentialRequest) -> OffboardingReceipt
```

`EphemeralCredentialHandle` is an internal capability object. It must not be
serializable, printable, loggable, or available to workers/models. Callers
receive only a connector operation result and sanitized receipt.

## Request invariants

Every request carries:

```text
tenant_id
application_id
target_id
request_id
operation_class
approval_reference (when required)
```

The resolver independently checks the persisted reference binding. A caller
cannot override the provider, bucket/path, remote user, target, operation
class, or expiry.

## Allowed lifecycle transitions

```text
REGISTERED -> ACTIVE
REGISTERED -> REVOKED
ACTIVE -> EXPIRED
ACTIVE -> REVOKED
ACTIVE -> ROTATED
EXPIRED -> OFFBOARDED
REVOKED -> OFFBOARDED
ROTATED -> OFFBOARDED
```

No transition leads from `EXPIRED`, `REVOKED`, `ROTATED`, or `OFFBOARDED` back
to `ACTIVE`. Repeated requests with the same idempotency key return the
original sanitized result and do not repeat side effects.

## Failure classes

Use stable sanitized classes:

```text
MISSING_REFERENCE
MALFORMED_REFERENCE
CROSS_TENANT_REFERENCE
CROSS_APPLICATION_REFERENCE
PROVIDER_UNAVAILABLE
PROVIDER_DENIED
ENCRYPTION_UNAVAILABLE
EXPIRED_REFERENCE
REVOKED_REFERENCE
ROTATED_REFERENCE
HOST_IDENTITY_REQUIRED
APPROVAL_REQUIRED
BOUNDARY_VIOLATION
TIMEOUT
OUTPUT_LIMIT
PARTIAL_FAILURE
ALREADY_COMPLETE
```

Raw provider/SSH text is normalized into one of these classes and is never
copied into public evidence.

## Secret-safety tests

Use sentinel private-key and token values in isolated tests. Assert that each
sentinel is absent from:

- serialized records;
- `repr`/exception/log output;
- worker/model packets;
- subprocess arguments and shell history;
- checkpoints, receipts, reports, and GitHub payloads.

