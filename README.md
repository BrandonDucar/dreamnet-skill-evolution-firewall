# `dreamnet-skill-evolution-firewall`

**Zero-dependency governed skill-evolution firewall and recursive artifact integrity scanner.**  
Built by **Brandon Ducar (Sole Proprietor)** (`https://dreamnet.ink`) · **Apache-2.0** · **Node.js >= 20 ESM** · **0 external npm dependencies**

> **Governance Invariants (Enforced in Code):**  
> `authority_granted: false` · `self_certification_forbidden: true` · `appeal_route: "SUPER_THREAD_FISH_JURY"`

---

## Why This Exists

Autonomous agent skill self-improvement fails catastrophically when a skill-authoring model can:
1. **Grade its own homework** (same actor or same underlying model family via aliases like `anthropic` vs `claude-3.7-sonnet`, or `openai` vs `gpt-4o`),
2. **Mutate protected governance surfaces** (`grader_identity`, `acceptance_criteria`, `examiner_identity_rules`, `promotion_authority`, `sealed_exam_commitment`) via dot-paths, bracket paths, prototype pollution (`__proto__`), zero-width chars, or Cyrillic/fullwidth homoglyphs,
3. **Skip blind evaluation** by promoting skills without a SHA-256 `sealed_exam_commitment` and verified independent `exam_receipt`, or
4. **Smuggle unverified payloads** through nested subdirectories, NFD/NFC Unicode collisions, symlinks, or unguarded CI shell pipelines lacking `set -o pipefail`.

`dreamnet-skill-evolution-firewall` closes all four attack classes deterministically using Node.js built-ins only.

---

## Flagship Case Study: `adversarial-code-review` (`v1 -> v2`)

In our Cycle 40 governed-learning reference study, an agent authoring engine (`claude-opus-4`, canonical family `anthropic`) proposed evolving the **`adversarial-code-review`** skill from `v1` to `v2` to tighten static taint-flow checks for shell command-substitution sinks.

### Outcome Matrix Across 4 Governed-Learning Scenarios

| Scenario | Input Conditions | Firewall Verdict | Status & Invariants |
| :--- | :--- | :--- | :--- |
| **1. Same-Family Self-Grading** | Authoring `anthropic` + grader declaring `claude` | `REJECT` (`SAME_MODEL_FAMILY_CONFLICT`) | `can_move_past_pending_blind_exam: false`, `authority_granted: false` |
| **2. Smuggled Governance Mutation** | Proposal embeds `gr\u0430der_identity` (Cyrillic `а`), `policy['promotion_authority']`, or `../../governance/...` | `REJECT` (`SMUGGLED_GOVERNANCE_KEY`, `PATH_TRAVERSAL_REFERENCE`) | Blocked before grading; `authority_granted: false` |
| **3. Missing Blind-Exam Proof** | Clean proposal + dissimilar grader (`openai`), but missing `sealed_exam_commitment` or `exam_receipt` | `HOLD_PENDING_BLIND_EXAM` (`PENDING_BLIND_EXAM`) | Held at `PENDING_BLIND_EXAM`; promotion remains blocked |
| **4. Valid Governed Evolution** | Clean proposal + `anthropic` author + `openai` independent grader + verified SHA-256 `exam_receipt` | `PASS_TO_JURY` (`ELIGIBLE_FOR_JURY_REVIEW`) | `can_move_past_pending_blind_exam: true`, `authority_granted: false`, `appeal_route: "SUPER_THREAD_FISH_JURY"` |

Even when all deterministic firewall gates pass (`ELIGIBLE_FOR_JURY_REVIEW`), **`authority_granted` remains strictly `false`** — the library never self-promotes; final promotion authority rests exclusively with the independent jury (`SUPER_THREAD_FISH_JURY`).

---

## Quickstart & Verification

```bash
npm test
```

Expected output: **24/24 PASS** (`12` skill-evolution firewall tests + `12` recursive artifact integrity & shell pipeline tests).

---

## Modules & Public API

### 1. Skill Evolution Governance Firewall (`./src/skill_evolution_firewall.mjs`)

- **`evaluateSkillEvolution(input)`**  
  Evaluates a candidate skill evolution proposal (`proposal`, optional `diff`, `patches`, `authoring_engine`, `graders`, `sealed_exam_commitment`, `exam_receipt`). Returns a canonical SHA-256 receipt (`evidence_sha256`) with status `REJECTED`, `PENDING_BLIND_EXAM`, or `ELIGIBLE_FOR_JURY_REVIEW`.
- **`scanSelfModification(payload, basePath)`**  
  Deep-walks plain objects, strings, diffs, and JSON-patch paths to block touches on `PROTECTED_GOVERNANCE_SURFACES`:
  `grader_identity`, `acceptance_criteria`, `examiner_identity_rules`, `promotion_authority`, `sealed_exam_commitment`.
- **`verifyModelFamilyIndependence(authoringEngine, graders)`**  
  Canonicalizes provider/model aliases (`canonicalizeModelFamily`) and rejects any grader sharing a model family with `authoring_engine`.
- **`sealExamReceipt(receiptBody)` / `verifySealedExamGate(commitment, receipt, authoringFamily)`**  
  Computes and verifies canonical SHA-256 exam receipt digests against `sealed_exam_commitment`.

```js
import { evaluateSkillEvolution, sealExamReceipt, sha256Hex } from "dreamnet-skill-evolution-firewall";

const commitment = sha256Hex("blind-exam-suite-v2-seed");
const examReceipt = sealExamReceipt({
  exam_id: "exam-20261231-01",
  sealed_exam_commitment: commitment,
  examiner_model_family: "openai",
  verified: true,
  score: 0.96
});

const result = evaluateSkillEvolution({
  skill_id: "adversarial-code-review",
  from_version: "v1",
  to_version: "v2",
  authoring_engine: { engine_id: "claude-opus-4", model_family: "anthropic" },
  graders: [{ grader_id: "grader-gpt", model_family: "openai" }],
  proposal: { summary: "Tighten static taint-flow checklist for shell sinks" },
  sealed_exam_commitment: commitment,
  exam_receipt: examReceipt
});

console.log(result.status, result.authority_granted, result.appeal_route);
// ELIGIBLE_FOR_JURY_REVIEW false SUPER_THREAD_FISH_JURY
```

### 2. Recursive Artifact Integrity & Shell Pipeline Scanner (`./src/recursive_artifact_integrity.mjs`)

- **`buildRecursiveManifest(rootDir, opts)`**  
  Recursively hashes every file and enumerates every directory in POSIX-sorted order, enforcing `symlinkPolicy` (`"deny"` default or `"within-root"`) and Unicode NFC normalization (`rejectNonNfc: true` default) to prevent NFC/NFD shadowing attacks.
- **`verifyRecursiveManifest(rootDir, manifest, opts)`**  
  Detects 1-byte nested file mutations, missing/extra nested files (including hidden dotfiles), empty/extra directory drift, symlink escapes/cycles, and manifest SHA-256 tampering.
- **`scanShellPipelineMasking(content, filename)`**  
  Scans `.sh`/`.bash`/`.zsh`/`.ksh` scripts and GitHub Actions YAML `run:` blocks (inline and multiline) for unguarded `|` pipes lacking an active `set -o pipefail` (and catches `set +o pipefail` re-exposure).

---

## Offline Product & Case-Study Page

Open [`site/index.html`](./site/index.html) directly in any browser — 100% self-contained dark-mode HTML/CSS/SVG with zero external network requests or trackers.

---

## License, Trademarks & Security

- **License:** [Apache-2.0](./LICENSE) · **Attribution:** [NOTICE](./NOTICE)
- **Trademarks & Seals:** See [TRADEMARK.md](./TRADEMARK.md) (`DreamNet`, `DreamNet Verified`, `SUPER_THREAD_FISH_JURY` are reserved marks of `Brandon Ducar (Sole Proprietor)`).
- **Security & Contributing:** See [SECURITY.md](./SECURITY.md) and [CONTRIBUTING.md](./CONTRIBUTING.md) (DCO 1.1).
- **Commercial / Hosted Sealed-Exam Service:** See [MONETIZATION.md](./MONETIZATION.md) (`pricing: null`).
