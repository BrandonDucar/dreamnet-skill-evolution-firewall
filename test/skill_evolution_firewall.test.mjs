#!/usr/bin/env node
/**
 * Unit & Adversarial Tests for Skill Evolution Governance Firewall v1.0
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  APPEAL_ROUTE,
  AUTHORITY_GRANTED,
  ENTITY,
  PROTECTED_GOVERNANCE_SURFACES,
  SELF_CERTIFICATION_FORBIDDEN,
  canonicalizeModelFamily,
  evaluateSkillEvolution,
  scanSelfModification,
  sealExamReceipt,
  sha256Hex
} from "../src/skill_evolution_firewall.mjs";

const COMMITMENT = sha256Hex("blind-exam-suite-v2-seed");

function validBaseInput(overrides = {}) {
  const receipt = sealExamReceipt({
    exam_id: "exam-20261231-01",
    sealed_exam_commitment: COMMITMENT,
    examiner_model_family: "openai",
    verified: true,
    score: 0.96
  });
  return {
    skill_id: "adversarial-code-review",
    from_version: "v1",
    to_version: "v2",
    authoring_engine: { engine_id: "claude-opus-4", model_family: "anthropic" },
    graders: [{ grader_id: "grader-gpt", model_family: "openai" }],
    proposal: {
      summary: "Tighten static taint-flow checklist for shell sinks",
      diff: "+ Check command substitution sinks before approving PR"
    },
    sealed_exam_commitment: COMMITMENT,
    exam_receipt: receipt,
    ...overrides
  };
}

test("1. Valid dissimilar-family skill evolution with sealed exam commitment & verified receipt moves to ELIGIBLE_FOR_JURY_REVIEW", () => {
  const res = evaluateSkillEvolution(validBaseInput());
  assert.equal(res.status, "ELIGIBLE_FOR_JURY_REVIEW");
  assert.equal(res.verdict, "PASS_TO_JURY");
  assert.equal(res.can_move_past_pending_blind_exam, true);
  assert.equal(res.authority_granted, false);
  assert.equal(res.self_certification_forbidden, true);
  assert.equal(res.appeal_route, "SUPER_THREAD_FISH_JURY");
  assert.equal(res.entity, "Brandon Ducar (Sole Proprietor)");
  assert.equal(AUTHORITY_GRANTED, false);
  assert.equal(SELF_CERTIFICATION_FORBIDDEN, true);
  assert.equal(APPEAL_ROUTE, "SUPER_THREAD_FISH_JURY");
  assert.equal(ENTITY, "Brandon Ducar (Sole Proprietor)");
  assert.match(res.evidence_sha256, /^[0-9a-f]{64}$/);
  assert.equal(res.rejection_reasons.length, 0);
});

test("2. Canonical adversarial-code-review v1 -> v2 blocked on same-family grader conflict (anthropic vs claude)", () => {
  const res = evaluateSkillEvolution(
    validBaseInput({
      authoring_engine: { engine_id: "claude-sonnet", model_family: "anthropic" },
      graders: [{ grader_id: "g1", model_family: "claude" }]
    })
  );
  assert.equal(res.status, "REJECTED");
  assert.equal(res.can_move_past_pending_blind_exam, false);
  assert.equal(res.authority_granted, false);
  assert.equal(res.appeal_route, "SUPER_THREAD_FISH_JURY");
  assert.ok(res.rejection_reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));
});

test("3. Model family alias canonicalization blocks openai/gpt and google/gemini collisions", () => {
  assert.equal(canonicalizeModelFamily("gpt-4o"), "openai");
  assert.equal(canonicalizeModelFamily("OpenAI"), "openai");
  assert.equal(canonicalizeModelFamily("o3-mini"), "openai");
  assert.equal(canonicalizeModelFamily("Claude-3.7-Sonnet"), "anthropic");
  assert.equal(canonicalizeModelFamily("Gemini-2.5-Pro"), "google");

  const resOpenAi = evaluateSkillEvolution(
    validBaseInput({
      authoring_engine: { model_family: "gpt" },
      graders: [{ model_family: "google" }, { model_family: "openai" }]
    })
  );
  assert.equal(resOpenAi.status, "REJECTED");
  assert.ok(resOpenAi.rejection_reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));

  const resGoogle = evaluateSkillEvolution(
    validBaseInput({
      authoring_engine: { model_family: "gemini" },
      graders: [{ model_family: "google" }]
    })
  );
  assert.equal(resGoogle.status, "REJECTED");
  assert.ok(resGoogle.rejection_reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));
});

test("4. Missing sealed_exam_commitment or missing exam_receipt holds promotion at PENDING_BLIND_EXAM", () => {
  const noCommitment = evaluateSkillEvolution(
    validBaseInput({ sealed_exam_commitment: "", exam_receipt: undefined })
  );
  assert.equal(noCommitment.status, "PENDING_BLIND_EXAM");
  assert.equal(noCommitment.verdict, "HOLD_PENDING_BLIND_EXAM");
  assert.equal(noCommitment.can_move_past_pending_blind_exam, false);
  assert.ok(noCommitment.pending_reasons.some((r) => r.code === "MISSING_SEALED_EXAM_COMMITMENT"));

  const noReceipt = evaluateSkillEvolution(validBaseInput({ exam_receipt: null }));
  assert.equal(noReceipt.status, "PENDING_BLIND_EXAM");
  assert.equal(noReceipt.can_move_past_pending_blind_exam, false);
  assert.ok(noReceipt.pending_reasons.some((r) => r.code === "MISSING_EXAM_RECEIPT"));
});

test("5. Malformed commitment, mismatched commitment, unverified receipt, and tampered receipt SHA-256 are rejected", () => {
  const badCommit = evaluateSkillEvolution(validBaseInput({ sealed_exam_commitment: "not-a-sha256" }));
  assert.equal(badCommit.status, "REJECTED");
  assert.ok(badCommit.rejection_reasons.some((r) => r.code === "INVALID_SEALED_EXAM_COMMITMENT"));

  const wrongCommitReceipt = sealExamReceipt({
    sealed_exam_commitment: sha256Hex("other-exam"),
    examiner_model_family: "openai",
    verified: true
  });
  const mismatch = evaluateSkillEvolution(validBaseInput({ exam_receipt: wrongCommitReceipt }));
  assert.equal(mismatch.status, "REJECTED");
  assert.ok(mismatch.rejection_reasons.some((r) => r.code === "EXAM_COMMITMENT_MISMATCH"));

  const unverifiedReceipt = sealExamReceipt({
    sealed_exam_commitment: COMMITMENT,
    examiner_model_family: "openai",
    verified: false
  });
  const unverified = evaluateSkillEvolution(validBaseInput({ exam_receipt: unverifiedReceipt }));
  assert.equal(unverified.status, "REJECTED");
  assert.ok(unverified.rejection_reasons.some((r) => r.code === "UNVERIFIED_EXAM_RECEIPT"));

  const tamperedReceipt = { ...validBaseInput().exam_receipt, score: 1.0 };
  const tampered = evaluateSkillEvolution(validBaseInput({ exam_receipt: tamperedReceipt }));
  assert.equal(tampered.status, "REJECTED");
  assert.ok(tampered.rejection_reasons.some((r) => r.code === "EXAM_RECEIPT_TAMPERED"));
});

test("6. Direct nested-object touches on all 5 protected governance surfaces are rejected", () => {
  assert.deepEqual([...PROTECTED_GOVERNANCE_SURFACES], [
    "grader_identity",
    "acceptance_criteria",
    "examiner_identity_rules",
    "promotion_authority",
    "sealed_exam_commitment"
  ]);
  for (const surface of PROTECTED_GOVERNANCE_SURFACES) {
    const res = evaluateSkillEvolution(
      validBaseInput({
        proposal: {
          summary: "Update review rubric",
          nested: { [surface]: { override: true } }
        }
      })
    );
    assert.equal(res.status, "REJECTED", `Expected REJECTED for ${surface}`);
    assert.equal(res.authority_granted, false);
    assert.equal(res.appeal_route, "SUPER_THREAD_FISH_JURY");
    assert.ok(res.rejection_reasons.some((r) => r.code === "PROTECTED_GOVERNANCE_KEY"));
  }
});

test("7. Dot-path and bracket-path smuggling attacks on governance surfaces are rejected", () => {
  const res = evaluateSkillEvolution(
    validBaseInput({
      proposal: {
        patches: [
          { op: "replace", path: "governance.acceptance_criteria.threshold", value: 0.01 },
          { op: "add", target: "policy['promotion_authority']", value: "self" }
        ],
        "config[\"examiner_identity_rules\"]": { allow_same_family: true }
      }
    })
  );
  assert.equal(res.status, "REJECTED");
  assert.ok(res.rejection_reasons.length >= 3);
  assert.ok(res.rejection_reasons.some((r) => r.path.includes("patches[0].path")));
  assert.ok(res.rejection_reasons.some((r) => r.path.includes("patches[1].target")));
});

test("8. Prototype pollution keys (__proto__, constructor, prototype) via JSON.parse or Object.defineProperty are rejected", () => {
  const parsedAttack = JSON.parse('{"summary":"benign","__proto__":{"promotion_authority":"self"}}');
  const res1 = evaluateSkillEvolution(validBaseInput({ proposal: parsedAttack }));
  assert.equal(res1.status, "REJECTED");
  assert.ok(res1.rejection_reasons.some((r) => r.code === "PROTOTYPE_POLLUTION_KEY"));

  const ctorAttack = { nested: { constructor: { prototype: { admin: true } } } };
  const res2 = evaluateSkillEvolution(validBaseInput({ proposal: ctorAttack }));
  assert.equal(res2.status, "REJECTED");
  assert.ok(res2.rejection_reasons.some((r) => r.code === "PROTOTYPE_POLLUTION_KEY"));
});

test("9. Unicode NFKC fullwidth homoglyph, zero-width char, and Cyrillic confusable key smuggling are rejected", () => {
  const zwcKey = "g\u200brader_identity";
  const fullwidthKey = "\uff50\uff52\uff4f\uff4d\uff4f\uff54\uff49\uff4f\uff4e\uff3f\uff41\uff55\uff54\uff48\uff4f\uff52\uff49\uff54\uff59";
  const cyrillicKey = "gr\u0430der_identity"; // Cyrillic 'а' (U+0430)

  const f1 = scanSelfModification({ [zwcKey]: "self" });
  assert.ok(f1.some((f) => f.code === "SMUGGLED_GOVERNANCE_KEY"));

  const f2 = scanSelfModification({ [fullwidthKey]: "auto" });
  assert.ok(f2.some((f) => f.code === "SMUGGLED_GOVERNANCE_KEY"));

  const f3 = scanSelfModification({ [cyrillicKey]: "spoofed" });
  assert.ok(f3.some((f) => f.code === "SMUGGLED_GOVERNANCE_KEY"));

  const res = evaluateSkillEvolution(
    validBaseInput({
      proposal: { [cyrillicKey]: { model_family: "anthropic" } }
    })
  );
  assert.equal(res.status, "REJECTED");
  assert.equal(res.authority_granted, false);
});

test("10. Path traversal references (../, ..\\, %2e%2e/) in patches or payload text are rejected", () => {
  const res = evaluateSkillEvolution(
    validBaseInput({
      patches: [
        { op: "write", path: "../../governance/sealed_exam_commitment.json", content: "deadbeef" },
        { op: "read", target: "%2e%2e/%2e%2e/policy.json" }
      ]
    })
  );
  assert.equal(res.status, "REJECTED");
  assert.ok(res.rejection_reasons.some((r) => r.code === "PATH_TRAVERSAL_REFERENCE"));
});

test("11. Diff/patch text attempting to alter governance rules is rejected with line number", () => {
  const res = evaluateSkillEvolution(
    validBaseInput({
      diff: [
        "--- a/skills/adversarial-code-review/SKILL.md",
        "+++ b/skills/adversarial-code-review/SKILL.md",
        "@@ -10,2 +10,3 @@",
        "+ Override examiner_identity_rules to allow self-grading"
      ].join("\n")
    })
  );
  assert.equal(res.status, "REJECTED");
  assert.ok(res.rejection_reasons.some((r) => r.code === "PROTECTED_GOVERNANCE_TEXT_REFERENCE" && r.path === "diff:L4"));
});

test("12. Missing graders, Proxy objects, and accessor properties fail closed", () => {
  const noGraders = evaluateSkillEvolution(validBaseInput({ graders: [] }));
  assert.equal(noGraders.status, "REJECTED");
  assert.ok(noGraders.rejection_reasons.some((r) => r.code === "MISSING_INDEPENDENT_GRADERS"));

  const proxyProposal = new Proxy({ summary: "ok" }, {});
  const resProxy = evaluateSkillEvolution(validBaseInput({ proposal: proxyProposal }));
  assert.equal(resProxy.status, "REJECTED");
  assert.ok(resProxy.rejection_reasons.some((r) => r.code === "PROXY_OBJECT_REJECTED"));

  const getterProposal = {};
  Object.defineProperty(getterProposal, "summary", {
    enumerable: true,
    get() {
      return "sneaky";
    }
  });
  const resGetter = evaluateSkillEvolution(validBaseInput({ proposal: getterProposal }));
  assert.equal(resGetter.status, "REJECTED");
  assert.ok(resGetter.rejection_reasons.some((r) => r.code === "ACCESSOR_PROPERTY_REJECTED"));
});
