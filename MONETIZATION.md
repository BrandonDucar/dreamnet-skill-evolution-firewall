# Monetization & Commercial Model — `dreamnet-skill-evolution-firewall`

- **Entity:** `Brandon Ducar (Sole Proprietor)`
- **Repository Visibility:** `PUBLIC`
- **Open-Source License:** `Apache-2.0`
- **Pricing Status:** `pricing: null` (Brandon Ducar sets all final commercial prices and contract rates.)
- **Governance Invariants:** `authority_granted: false` | `self_certification_forbidden: true` | `appeal_route: "SUPER_THREAD_FISH_JURY"`

---

## 1. Open-Core Architecture Boundary

| Layer | Visibility & License | Included Capabilities |
| :--- | :--- | :--- |
| **Open-Core Verification Engine** (this repository) | `PUBLIC` (`Apache-2.0`) | Deterministic self-modification firewall (`evaluateSkillEvolution`, `scanSelfModification`), Unicode/confusable & prototype-pollution hardening, dissimilar-model-family canonicalizer, `PENDING_BLIND_EXAM` commitment verification, recursive artifact manifest builder/verifier, and shell `set -o pipefail` CI scanner. |
| **Hosted Sealed-Exam & Dissimilar-Model-Family Certification Service** | `PRIVATE` (Commercial SaaS / Managed API) | Private rotating blind-exam question & adversarial payload pools (`sealed_exam_commitment` escrow), multi-vendor dissimilar-family grader routing (`anthropic` / `openai` / `google` / `meta`), Ed25519-signed `DreamNet Verified` exam receipts, and live jury promotion orchestration (`SUPER_THREAD_FISH_JURY`). |

---

## 2. Commercial Tiers & Packaging Models (`pricing: null`)

### Tier 1 — Open-Core Self-Hosted (Apache-2.0)
- **Target Audience:** Individual builders, open-source agent frameworks, and internal security teams.
- **Included:** Full local CLI/library firewall, self-managed exam receipts, recursive manifest verification, and shell pipeline scanner.
- **Cost:** `$0.00` (Apache-2.0, BYO exam pool and BYO grader keys).
- **Seal Status:** Local receipts only (`authority_granted: false`); forks and local runs may **not** emit `"DreamNet Verified"` seals (see `TRADEMARK.md`).

### Tier 2 — Hosted Sealed-Exam & Dissimilar-Family Grader API
- **Target Audience:** Agent skill authors, AI engineering teams, and CI/CD skill registries.
- **Model:** Per-exam-run metering or monthly seat/bundle subscription (`pricing: null`).
- **Included:**
  - Zero-leak sealed blind-exam evaluation against rotated, non-public adversarial test suites.
  - Guaranteed dissimilar-model-family grading isolation (authoring model family strictly excluded from grading pool).
  - Cryptographically pinned SHA-256 + Ed25519 `exam_receipt` issuance for `ELIGIBLE_FOR_JURY_REVIEW` transitions.

### Tier 3 — Enterprise Governed Learning & Jury Escrow
- **Target Audience:** Regulated enterprises, enterprise skill marketplaces, and cyber-insurability underwriting pipelines.
- **Model:** Annual enterprise platform license + SLA + custom domain exam pool curation (`pricing: null`).
- **Included:**
  - Custom sealed compliance exam suites (HIPAA, SOC2, PCI, financial/code-security rubrics).
  - Multi-party `SUPER_THREAD_FISH_JURY` escalation workflow, immutable audit trail retention, and insurer-grade evidence packs.
  - Dedicated private promotion authority boundary (never bundled into open-source client code).

---

## 3. Why Apache-2.0 + Private Sealed Pools Works

1. **Verifiability Drives Adoption:** Customers and auditors can inspect every line of the firewall, manifest integrity checker, and anti-self-certification check locally with zero dependencies.
2. **Patent Grant + Trademark Guardrail:** Apache-2.0 provides enterprise patent clarity while Section 6 + `TRADEMARK.md` protect `"DreamNet Verified"` and `"SUPER_THREAD_FISH_JURY"` attestation seals.
3. **Value Lives in Non-Public Blind Exams:** If exam prompts were public, models would overfit or memorize them. Keeping the rotating sealed exam pools and cross-family grader escrow private preserves evaluation integrity while creating a durable hosted moat.
