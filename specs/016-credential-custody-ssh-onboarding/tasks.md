# Spec 016 Tasks

## Governance and design

- [ ] T016-01 Confirm protected-main base and clean worktree.
- [ ] T016-02 Run Saveruflo preflight and Graphify query/update.
- [ ] T016-03 Complete repository-native Spec Kit review.
- [ ] T016-04 Luna approves the complete requirements and threat boundary.
- [ ] T016-05 Terra independently challenges custody, SSH, bootstrap, and
      lifecycle assumptions.
- [ ] T016-06 Freeze the exact implementation packet and worker scope.

## Contracts

- [ ] T016-07 Implement typed `CredentialReference` and lifecycle contracts.
- [ ] T016-08 Integrate the existing Spec 014 `LinuxTarget` contract.
- [ ] T016-09 Define provider-neutral resolver and protected-input interfaces.
- [ ] T016-10 Define bootstrap plan, cleanup, approval, and evidence contracts.
- [ ] T016-11 Define bounded error, timeout, retry, and idempotency behavior.

## Custody

- [ ] T016-12 Implement encrypted local pilot-vault adapter or approved
      external-provider adapter; reject unprotected fallback.
- [ ] T016-13 Implement Ed25519 generation/import with protected input.
- [ ] T016-14 Implement opaque registration and runtime resolution.
- [ ] T016-15 Validate custody owner/group/mode and symlink boundaries.
- [ ] T016-16 Prove no secret values enter DB, logs, prompts, checkpoints,
      tests, reports, GitHub, argv, or evidence.

## SSH onboarding

- [ ] T016-17 Implement tenant/application/target identity validation.
- [ ] T016-18 Implement pre-registered host-key fingerprint validation.
- [ ] T016-19 Implement AppCare-owned known-hosts isolation.
- [ ] T016-20 Implement restricted non-root account/key policy.
- [ ] T016-21 Implement manual public-key installation packet.
- [ ] T016-22 Implement separate, one-time administrator bootstrap gate.
- [ ] T016-23 Prohibit arbitrary shell, sudo, systemd, paths, and mutation
      classes in the SSH integration.

## Lifecycle and durability

- [ ] T016-24 Implement activation and self-test fail-closed behavior.
- [ ] T016-25 Implement expiry and immediate revocation.
- [ ] T016-26 Implement rotation with old-reference retirement.
- [ ] T016-27 Implement offboarding and scoped remote-key cleanup.
- [ ] T016-28 Implement partial-failure cleanup and idempotent retries.
- [ ] T016-29 Prove restart recovery, duplicate prevention, and replay denial.

## Evidence and readiness

- [ ] T016-30 Persist sanitized lifecycle and onboarding evidence.
- [ ] T016-31 Bind receipts to exact source revision and deterministic digest.
- [ ] T016-32 Integrate with the Spec 013 evaluator and downgrade rules.
- [ ] T016-33 Prove fixture/reference evidence cannot become real-target
      readiness.

## Validation

- [ ] T016-34 Run positive unit and integration tests.
- [ ] T016-35 Run negative/adversarial tests from the requirements checklist.
- [ ] T016-36 Run restart, timeout, cancellation, and failure-cleanup tests.
- [ ] T016-37 Run Ruff, mypy, dependency audit, public-safety and secret scan.
- [ ] T016-38 Run worker-policy verification and build-lock checks.
- [ ] T016-39 Run Codex Security `security-diff-scan`; use `verify-fix` if
      findings are repaired.
- [ ] T016-40 Luna reviews every P02 trust function from the actual source.
- [ ] T016-41 Terra independently reviews P0/P1 security functions.
- [ ] T016-42 Run exact-head CI and inspect the actual jobs.
- [ ] T016-43 Run Graphify final integrity and Saveruflo checkpoint if available.

## Acceptance and merge

- [ ] T016-44 Verify no customer production or WordPress/plugin mutation.
- [ ] T016-45 Perform bounded reference acceptance if the environment exists.
- [ ] T016-46 Perform live read-only acceptance only with an existing trusted
      fingerprint and authorized custody.
- [ ] T016-47 Generate function-level Luna approval ledger.
- [ ] T016-48 Confirm every P02 hard-exit flag is PASS.
- [ ] T016-49 Create protected PR with exact evidence and sanitized report.
- [ ] T016-50 Merge only after exact-head evidence and all approvals pass.
- [ ] T016-51 Verify protected main and update the master issue.

