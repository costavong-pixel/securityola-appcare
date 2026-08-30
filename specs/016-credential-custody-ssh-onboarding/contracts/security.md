# Spec 016 Security Contract

## Security invariants

1. No raw credential value leaves the custody boundary.
2. No SSH command executes before target identity and host fingerprint pass.
3. No operation accepts model-controlled shell text.
4. No remote account is root or an unrelated shared identity.
5. No target, tenant, application, path, service, or database allowlist is
   caller-overridden.
6. No reference, fixture, or worker claim independently authorizes readiness.
7. No revoked/expired/offboarded reference resolves.
8. No bootstrap occurs without exact application scope and a separate
   administrator approval.
9. No failure cleanup deletes pre-existing or unrelated data.
10. No global production flag becomes true.

## Threat-to-control map

| Threat | Required control |
| --- | --- |
| credential theft | encrypted custody, opaque references, no secret serialization |
| MITM/host replacement | pre-registered fingerprint, strict known-hosts |
| DNS/IP substitution | target binding and hostname/IP verification |
| command injection | closed typed operation registry and argv semantics |
| path/symlink escape | approved roots, component validation, revalidation |
| privilege escalation | non-root identity, no unrestricted sudo |
| tenant crossover | immutable scope binding and negative tests |
| output exfiltration | byte/record limits, sanitization, secret-shaped tests |
| replay/resurrection | durable monotonic lifecycle and idempotency |
| worker compromise | no secret access, no approval authority, bounded packets |
| resource exhaustion | connection/command/output/retry/disk limits |
| partial bootstrap | scoped cleanup and durable failure evidence |
| stale readiness | exact-head and Spec 013 evaluator binding |
| shared-server crossover | AppCare-specific identity/path checks |

## Mandatory deny tests

The implementation is rejected if any of these succeeds:

- missing/wrong/changed/malformed fingerprint proceeds to SSH;
- credential from another tenant resolves;
- expired/revoked reference resolves;
- arbitrary shell, newline, metacharacter, path, sudo, or service input runs;
- fixture/reference evidence promotes a real target;
- stale receipt passes exact-head validation;
- bootstrap proceeds without approval;
- worker-provided boolean sets readiness;
- secret sentinel appears in a receipt, log, prompt, or report;
- cleanup removes a file not created by the current isolated job.

## Required security review

Before protected merge, Luna reviews actual source and Terra reviews the
trust boundary independently. Codex Security must run a diff scan against the
exact branch range. If a finding is fixed, the scan and all exact-head
evidence are regenerated.

