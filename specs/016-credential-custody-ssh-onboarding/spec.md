# Spec 016 — Credential Custody and SSH Onboarding

**Status:** DOCUMENTED  
**Phase:** P02  
**Predecessor:** P01 blueprint and enforcement (protected main `31f14f483c750387c419dadb7ac5f2b08a8c7277`)  
**Related capability:** Spec 014 generic Linux/SSH `CONNECT` and `INVENTORY`  
**Readiness authority:** Spec 013 readiness evaluator

## 1. Purpose

Build the credential-custody and onboarding boundary required before AppCare
can use the generic Linux/SSH transport for a real target. This specification
covers custody metadata, secret-provider integration, controlled key
provisioning, lifecycle operations, and the durable evidence needed to prove
that an SSH target is tenant- and application-scoped.

This is an AppCare capability. It must remain separate from the SecurityOla
WordPress product, its accounts, services, databases, logs, backups, and
credentials.

## 2. Product and security outcome

AppCare must preserve the product contract:

`SCAN -> FIX -> BACKUP -> MONITOR -> RECOVER`

For this phase the only capabilities under construction are credential
custody and SSH onboarding foundations. A successful implementation does not
promote backup, database, scanning, staging, deployment, rollback, monitoring,
customer onboarding, pilot, or paid-service readiness.

The resulting transport must be usable only after all of the following are
true:

1. the tenant and application are identified and authorized;
2. the SSH host identity is bound to a pre-registered fingerprint;
3. the credential is resolved through an approved provider without exposing
   its value to AppCare records or workers;
4. the remote account is non-root and restricted to approved operation
   classes;
5. the onboarding and lifecycle event has durable, sanitized evidence; and
6. the Spec 013 evaluator accepts the evidence for the requested capability.

## 3. Scope

### 3.1 In scope

- encrypted local pilot-vault interface and custody boundary;
- Ed25519 key generation and import through protected input paths;
- opaque credential references and runtime resolution;
- manual public-key installation instructions and receipt capture;
- separately authorized, one-time administrator bootstrap;
- dedicated non-root remote identity;
- SSH account/key restrictions and known-hosts isolation;
- credential activation, expiration, revocation, rotation, and offboarding;
- partial-failure cleanup and idempotent retries;
- durable audit/evidence records with secret sanitization;
- integration with the Spec 014 `LinuxTarget` and `LinuxSSHClient` contract;
- positive, negative, adversarial, restart, and failure-path tests.

### 3.2 Out of scope

- arbitrary shell execution or model-controlled commands;
- unrestricted root, sudo, firewall, DNS, SSL, service, or database changes;
- customer production mutation during implementation;
- WordPress or WooCommerce adapters;
- database backup/restore implementation from Spec 015;
- filesystem backup, scanning, staging, deployment, rollback, or monitoring
  promotion from later phases;
- copying customer production secrets or database contents into staging;
- replacing an existing authorized provider or inventing credentials;
- promoting fixture, reference, or controlled-provider evidence to
  `LIVE_VERIFIED` real-target evidence.

## 4. Binding inputs and dependencies

The implementation must conform to:

- `APPCARE_PRODUCT_IMPLEMENTATION_BLUEPRINT.md`;
- `docs/governance/APPCARE_CURRENT_SCOPE.json`;
- `.specify/memory/constitution.md`;
- `specs/013-product-readiness/`;
- `specs/014-generic-linux-ssh/`;
- `docs/security/PRE_BETA_SECURITY_GATE.md`, especially S04, S05, S17,
  S21, and S23;
- the protected Phase 01 merge on which this package is based.

The Spec 013 evaluator remains the sole authority for `SUPPORTED` and
readiness. This specification may provide evidence to that evaluator but may
not implement a parallel supportability truth system.

## 5. Required architecture

### 5.1 Credential value boundary

Raw private keys, passwords, tokens, passphrases, provider responses, and
SSH agent material MUST NOT enter:

- AppCare database rows;
- application logs or exception text;
- worker packets or model prompts;
- checkpoints, reports, GitHub issues, pull requests, or tests;
- evidence JSON or public artifacts;
- process arguments, shell history, or unprotected temporary files.

Persist only an opaque `credential_reference`, custody metadata, lifecycle
state, and sanitized provider/error references. The runtime resolver returns a
short-lived in-memory handle to a typed connector and must not expose the
secret to callers.

### 5.2 Vault and provider separation

The vault/provider interface must support an encrypted local pilot vault or an
approved external secret provider. If encryption-at-rest, key protection, or
provider availability cannot be proven, resolution fails closed.

Custody paths must be AppCare-specific and must not be under:

- `/home/debian/apps/appcare-opencode`;
- `/var/www` or any WordPress path;
- `/tmp` or a world-readable directory;
- generic shared provider namespaces.

Secret-bearing files, if an approved custody implementation requires them,
must be root-owned or owned by the dedicated custody identity, least
privilege, and atomically replaced. Their values are never hashed into public
evidence.

### 5.3 SSH target binding

The target extends Spec 014 `LinuxTarget` with:

- `tenant_id`;
- `application_id`;
- `environment`;
- hostname/IP and SSH port;
- expected host-key fingerprint;
- opaque credential reference;
- remote non-root user;
- approved application roots;
- approved service names;
- approved database identifiers;
- target status and lifecycle timestamps.

The fingerprint is mandatory. No trust-on-first-use, insecure
`StrictHostKeyChecking=no`, host substitution, or unbound known-hosts file is
allowed.

### 5.4 Provisioning and bootstrap

Public-key installation is a manual or separately authorized administrative
operation. The application may prepare a bounded, reviewable installation
packet but may not silently install a key or infer administrator authority.

One-time bootstrap must declare:

- exact tenant/application/target;
- exact account and key fingerprint;
- allowed command classes;
- expiry or completion condition;
- rollback/removal action;
- approving operator and approval reference.

The bootstrap path must never accept arbitrary commands, arbitrary sudo rules,
arbitrary account names, or arbitrary paths. A bootstrap failure must remove
only artifacts created by that job and must retain sanitized failure evidence.

### 5.5 Restricted remote identity

The default remote identity is non-root and must not be shared with
WordPress/plugin runtime identities, `appcare-backup`, database identities, or
unrelated applications. Authorized operations are typed Spec 014 operations
only. Database backup, staging control, deployment control, and mutation
classes remain denied until their later specifications authorize them.

## 6. Credential lifecycle

The lifecycle is:

`REGISTERED -> ACTIVE -> EXPIRED | REVOKED -> ROTATED | OFFBOARDED`

Rules:

- registration requires tenant/application/target binding and an opaque
  provider reference;
- activation requires custody self-test, host fingerprint presence, and
  coordinator approval for the operation class;
- expiration denies resolution without deleting historical evidence;
- revocation denies new and replayed operations immediately;
- rotation creates a new reference before retiring the old one and proves
  partial-failure recovery;
- offboarding revokes all active references, removes only AppCare-created
  remote keys when separately authorized, and records completion;
- duplicate lifecycle requests are idempotent and cannot resurrect a revoked
  credential;
- every transition has a sanitized, exact-scope, durable evidence record.

## 7. Security requirements

The implementation MUST:

1. fail closed on missing, malformed, expired, revoked, cross-tenant, or
   cross-application references;
2. validate host fingerprints before any remote command execution;
3. use AppCare-owned tenant-safe known-hosts material;
4. use an allowlisted typed command registry and argv/exec semantics;
5. reject shell metacharacters, newlines, NULs, traversal, arbitrary sudo,
   arbitrary systemd units, and arbitrary file paths;
6. bound connection, command, output, record, memory, disk, and retry costs;
7. sanitize remote output, errors, filenames, and key metadata;
8. prevent secrets from logs, prompts, evidence, process lists, and reports;
9. prevent tenant/application crossover in every request and stored receipt;
10. prevent a worker or caller from self-approving credential activation,
    bootstrap, production authority, or readiness;
11. preserve an immutable or append-only audit chain where the existing
    evidence store supports it; and
12. keep global `LIVE_CUSTOMER_PRODUCTION_ENABLED=NO`.

Threat coverage must include S04 credential custody, S05 SSH/remote
execution, S06 filesystem/archive safety, S11 remediation/AI safety, S17
worker/scheduler boundaries, S21 privacy/logging, and S23 resource controls.

## 8. Evidence model

Every lifecycle and onboarding receipt contains, at minimum:

- evidence kind and schema version;
- tenant/application/target binding;
- environment and operation class;
- opaque credential reference (never its value);
- host and port, with sanitized fingerprint reference;
- implementation revision and exact test references;
- evidence class (`fixture`, `reference`, `controlled_live_provider`, or
  `real_target`);
- status and failure classification;
- deterministic digest and timestamp;
- coordinator decision where approval is required.

Fixture/reference evidence is useful for component validation but cannot
promote a real target. A controlled live provider is not automatically a real
customer target. Spec 013 must reject missing or stale exact-head bindings,
cross-scope evidence, caller-supplied readiness booleans, and missing Luna
approval.

## 9. Acceptance requirements

### 9.1 Positive tests

- encrypted vault stores and retrieves only an opaque reference;
- Ed25519 generation/import produces the expected public fingerprint;
- valid target and fingerprint resolve through the typed SSH client;
- manual installation packet is exact-scope and sanitizes sensitive fields;
- authorized bootstrap creates a bounded plan and receipt;
- active credential resolves for an allowed read-only operation;
- expired and revoked credentials deny resolution;
- rotation preserves service continuity and retires the old reference;
- offboarding is idempotent and records completion;
- process restart reloads durable lifecycle state without resurrecting secrets;
- evidence digest is deterministic and exact-scope;
- Spec 013 reports only the capabilities supported by actual evidence.

### 9.2 Negative and adversarial tests

At minimum cover:

- missing/malformed vault key or credential reference;
- plaintext or world-readable custody destination;
- wrong tenant/application/target reference;
- credential from another tenant;
- expired, revoked, replayed, or superseded reference;
- missing, wrong, changed, malformed, or cross-tenant host fingerprint;
- hostname/IP substitution and known-hosts path escape;
- arbitrary shell, newline, NUL, metacharacter, glob, redirect, pipe,
  semicolon, command-substitution, sudo, or systemd input;
- arbitrary account, key comment, service, root, or database identifier;
- malicious remote output, secret-shaped output, malformed UTF-8, huge stdout,
  huge stderr, slow output, disconnect, timeout, and partial response;
- symlink/race escape in local custody, known-hosts, or installation staging;
- duplicate concurrent register/rotate/revoke/offboard requests;
- failure after key generation, after upload, and before receipt commit;
- worker packet containing a raw credential or a caller-claimed approval;
- fixture/reference receipt presented as real-target readiness;
- stale receipt from another protected-main revision;
- WordPress/plugin path, identity, group, or credential crossover.

No negative test may mutate customer production. Destructive cleanup tests use
isolated fixtures or an AppCare-controlled reference target only.

### 9.3 Reference/live evidence

The implementation must first pass isolated fixtures and an AppCare-controlled
reference runtime. A bounded live read-only acceptance may use the already
authorized Spec 014 target only after its trust anchor, custody reference, and
owner authorization are independently verified. It may prove credential
resolution and read-only CONNECT/INVENTORY only; it may not install keys,
change files, alter services, touch databases, or perform production writes.

Required evidence class and maturity must be explicit. `LIVE_VERIFIED` is not
permitted without qualifying exact-scope real-target evidence; reference
evidence alone remains `RUNTIME_INTEGRATED` at most.

## 10. Hard exit gate

P02 exits only when all are true:

```text
P02_SPEC_PACKAGE=PASS
P02_CUSTODY_BOUNDARY=PASS
P02_OPAQUE_REFERENCE=PASS
P02_ED25519_LIFECYCLE=PASS
P02_HOST_IDENTITY_BINDING=PASS
P02_RESTRICTED_REMOTE_IDENTITY=PASS
P02_BOOTSTRAP_OWNER_GATE=PASS
P02_ROTATION_REVOCATION_OFFBOARDING=PASS
P02_FAILURE_CLEANUP=PASS
P02_DURABLE_EVIDENCE=PASS
P02_NEGATIVE_SECURITY_TESTS=PASS
P02_RESTART_DURABILITY=PASS
P02_SPEC013_INTEGRATION=PASS
P02_LUNA_APPROVAL=PASS
P02_TERRA_APPROVAL=PASS
P02_CODEX_SECURITY=PASS
P02_EXACT_HEAD_CI=PASS
P02_PROTECTED_MAIN_VERIFIED=PASS
```

Any missing evidence, unresolved P0/P1 finding, failed negative test, stale
receipt, or unavailable required custody boundary is a hard block.

## 11. Maturity and readiness effect

This package is `DOCUMENTED` until code, deterministic tests, and runtime
integration exist. It may promote only the credential-custody component to
the exact maturity evidenced by the evaluator. It must not by itself promote
`CONNECT`, `INVENTORY`, `CREDENTIAL_ROTATION`, `FILESYSTEM_BACKUP`,
`DATABASE_BACKUP`, `SECURITY_SCAN`, `STAGING`, `DEPLOY`, `ROLLBACK`,
`MONITORING`, `CUSTOMER_ONBOARDING_READY`, `PILOT_READY`, or
`PAID_SERVICE_READY`.

The global production interlock remains:

```text
LIVE_CUSTOMER_PRODUCTION_ENABLED=NO
```

## 12. Prohibited actions and owner-only gates

Prohibited during implementation:

- customer production mutation;
- WordPress/plugin resources or identities;
- new provider accounts or credentials without owner authorization;
- secrets in chat, source, logs, issues, prompts, or evidence;
- unrestricted root/sudo or arbitrary command execution;
- silent TOFU or host-key bypass;
- automatic public-key installation;
- readiness promotion based on worker summaries or booleans.

Owner-only gates are limited to new account/credential creation, administrator
authorization for a one-time remote key installation, DNS/billing/legal
decisions, irreversible customer data changes, and first customer production
write. Routine code, test, CI, documentation, and protected PR operations do
not require owner interaction.

