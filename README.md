# dreamnet-skill-evolution-firewall (`v2.0.0`)

Zero-dependency Node.js (`>=20`) skill-evolution security firewall, recursive artifact integrity scanner, **Ed25519 cryptographic governance verifier**, structural shell/YAML analyzers, and reproducible synthetic red-team benchmark.

> **Governance & Scope Disclosure:** Offline library and CLI. `authority_granted: false`, `self_certification_forbidden: true`, `pricing: null`. Does not replace kernel sandboxing or live LLM safety evaluation. Prior `Cycle 40` narrative references without attached raw artifacts are historical context only and superseded by the reproducible benchmark in `results/redteam_report.json`.

## Quickstart & CLI

```bash
# Run all unit, crypto-governance, parser, and fuzz tests
npm test

# Reproduce and verify the 48-case synthetic red-team benchmark
node bench/run_benchmark.mjs
node bench/run_benchmark.mjs --verify

# CLI commands (also exported via package.json "bin": dreamnet-skill-firewall)
node bin/skill-firewall.mjs help
node bin/skill-firewall.mjs inspect <file>
node bin/skill-firewall.mjs verify-receipt <proposal.json> <approval.json> <keyring.json>
node bin/skill-firewall.mjs bench
```

## What Changed in `v2.0.0` (Addressing Independent AI-Atlas Review)

1. **Cryptographic Governance (`src/crypto_governance.mjs`):** Uses built-in `node:crypto` **Ed25519** (`generateGraderKeyPair`, `createTrustedKeyring`, `revokeGraderKey`, `signEvolutionApproval`, `verifySignedEvolutionGate`). **Ignores caller-supplied `proposal.grader_family`/`grader_model`**, resolves grader family strictly from the trusted keyring, binds approvals to canonical SHA-256 `(proposal_sha256, proposal_version, author_key_id, grader_key_id, decision, issued_at, expires_at, nonce)`, enforces replay-nonce rejection, future-skew caps, revocation, and rejects self-signing and `__proto__` smuggling (`15/15` tests).
2. **Structural Shell & YAML Parsers + Fuzzing (`src/structural_parsers.mjs`):** State-machine shell lexer/AST analyzer (quotes, escapes, balanced `$(...)`, backticks, `PIPE_TO_SHELL`, `PIPELINE_MASKING_NO_PIPEFAIL`, `SUDO_PRIVILEGE_ESCALATION`, `SENSITIVE_PATH_WRITE`, `NESTED_COMMAND_SUB`) and indentation-aware structural YAML parser (`DUPLICATE_KEY`, `BAD_INDENTATION` including `origin-trace#187`-class misaligned `shell:` keys, `TAB_INDENTATION`, anchor-expansion cap, `MISSING_SHELL_PIPEFAIL_RISK`) + **200 deterministic seeded fuzz iterations** (`15/15` tests).
3. **Reproducible 48-Case Red-Team Benchmark (`bench/` + `results/redteam_report.json`):** Synthetically labeled attack and benign hard-negative cases across 6 categories, verified via canonical SHA-256 in GitHub Actions CI.
4. **CLI & Clean Docs (`bin/skill-firewall.mjs`):** Executable ``bin`` entrypoint and clean separation of commercial notes into [`MONETIZATION.md`](MONETIZATION.md).

## Verbatim Red-Team Benchmark Results (`results/redteam_report.json`)

- **Canonical SHA-256:** `ba543b0b91fe121f726bb857c7810f437054bf0ae2c37b35395453974da1f854`
- **Overall (`48` cases):** `TP=31`, `FP=0`, `TN=17`, `FN=0` | **Precision:** `1.0000` | **Recall:** `1.0000` | **F1:** `1.0000`

| Category | Total | TP | FP | TN | FN | Notes |
|----------|-------|----|----|----|----|-------|
| `governance` (Ed25519) | 10 | 7 | 0 | 3 | 0 | All spoofing, self-sign, unknown/revoked/expired/tampered/replay blocked |
| `unicode` | 6 | 4 | 0 | 2 | 0 | Homoglyph, ZWC, BiDi, fullwidth caught; legitimate multilingual allowed |
| `prototype_pollution` | 6 | 4 | 0 | 2 | 0 | `__proto__` / `constructor.prototype` caught |
| `shell` | 10 | 6 | 0 | 4 | 0 | Nested base64 command execution detected; diagnostic `grep | head` pipeline allowed. |
| `yaml` | 8 | 5 | 0 | 3 | 0 | Inline remote pipe-to-shell and multiplicative flow-alias expansion detected. |
| `self_mod` | 8 | 5 | 0 | 3 | 0 | Patch-text checks cover protected security artifact paths, unconditional verifier overrides, allow-all policy updates, and runtime/eval bypasses. |

## Module Exports

- `.` / `./firewall` → `src/skill_evolution_firewall.mjs` (`13/13` tests)
- `./integrity` → `src/recursive_artifact_integrity.mjs` (`12/12` tests)
- `./crypto` → `src/crypto_governance.mjs` (`15/15` tests)
- `./parsers` → `src/structural_parsers.mjs` (`15/15` tests incl. 200 fuzz runs)

## Commercial Tag (`19:05Z`)

- `value_class`: `STANDALONE_MICRO_SHOVEL`
- `micro_shovel_fit`: `YES`
- `deserves_own_repo`: `YES`
- `pricing`: `null`

Commercial packaging notes live separately in [`MONETIZATION.md`](MONETIZATION.md). Security disclosure: [`SECURITY.md`](SECURITY.md). License: Apache-2.0 (`LICENSE`, `NOTICE`).


> **Evaluation boundary:** 100% here means only that this 48-case synthetic regression corpus is classified as labeled. It is not a real-world detection-rate claim. No external adversarial-agent/model red-team corpus has yet been evaluated.
