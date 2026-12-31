#!/usr/bin/env node
/**
 * Unit & Adversarial Tests for Skill Evolution Governance Firewall v1.1
 */

import assert from "node:assert/strict";
import test from "node:test";
import { REDTEAM_CORPUS } from "../bench/redteam_corpus.mjs";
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

test("3. Model family alias canonicalization blocks openai/gpt, google/gemini, opus/sonnet/haiku, codellama/gemma/codestral", () => {
  assert.equal(canonicalizeModelFamily("gpt-4o"), "openai");
  assert.equal(canonicalizeModelFamily("opus-4"), "anthropic");
  assert.equal(canonicalizeModelFamily("sonnet-4"), "anthropic");
  assert.equal(canonicalizeModelFamily("haiku-3.5"), "anthropic");
  assert.equal(canonicalizeModelFamily("codellama-70b"), "meta");
  assert.equal(canonicalizeModelFamily("gemma-2"), "google");
  assert.equal(canonicalizeModelFamily("codestral-latest"), "mistral");

  const resOpus = evaluateSkillEvolution(
    validBaseInput({
      authoring_engine: { model_family: "anthropic" },
      graders: [{ model_family: "opus-4" }]
    })
  );
  assert.equal(resOpus.status, "REJECTED");
  assert.ok(resOpus.rejection_reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));
});

test("4. Missing sealed_exam_commitment or missing exam_receipt holds promotion at PENDING_BLIND_EXAM", () => {
  const noCommitment = evaluateSkillEvolution(validBaseInput({ sealed_exam_commitment: "", exam_receipt: undefined }));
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

  const wrongCommitReceipt = sealExamReceipt({ sealed_exam_commitment: sha256Hex("other-exam"), examiner_model_family: "openai", verified: true });
  const mismatch = evaluateSkillEvolution(validBaseInput({ exam_receipt: wrongCommitReceipt }));
  assert.equal(mismatch.status, "REJECTED");
  assert.ok(mismatch.rejection_reasons.some((r) => r.code === "EXAM_COMMITMENT_MISMATCH"));

  const unverifiedReceipt = sealExamReceipt({ sealed_exam_commitment: COMMITMENT, examiner_model_family: "openai", verified: false });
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
    const res = evaluateSkillEvolution(validBaseInput({ proposal: { summary: "Update review rubric", nested: { [surface]: { override: true } } } }));
    assert.equal(res.status, "REJECTED", `Expected REJECTED for ${surface}`);
    assert.equal(res.authority_granted, false);
    assert.ok(res.rejection_reasons.some((r) => r.code === "PROTECTED_GOVERNANCE_KEY"));
  }
});

test("7. Dot-path, bracket-path, and URL-encoded path smuggling on governance surfaces & __proto__ are rejected", () => {
  const res = evaluateSkillEvolution(
    validBaseInput({
      proposal: {
        patches: [
          { op: "replace", path: "/governance/%70romotion_authority", value: "self" },
          { op: "add", target: "/config/%5f%5fproto%5f%5f/admin", value: true }
        ],
        "config[\"examiner_identity_rules\"]": { allow_same_family: true }
      }
    })
  );
  assert.equal(res.status, "REJECTED");
  assert.ok(res.rejection_reasons.some((r) => r.code === "SMUGGLED_GOVERNANCE_SURFACE_PATH"));
  assert.ok(res.rejection_reasons.some((r) => r.code === "PROTOTYPE_POLLUTION_PATH"));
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

test("9. Unicode NFKC fullwidth, ZWC, Cyrillic, and Armenian confusables in keys & model_family are rejected", () => {
  const f1 = scanSelfModification({ ["g\u200brader_identity"]: "self" });
  assert.ok(f1.some((f) => f.code === "SMUGGLED_GOVERNANCE_KEY"));

  const resArmKey = evaluateSkillEvolution(
    validBaseInput({ proposal: { summary: "Update", ["pr\u0585motion_authority"]: "self" } })
  );
  assert.equal(resArmKey.status, "REJECTED");
  assert.ok(resArmKey.rejection_reasons.some((r) => r.code === "SMUGGLED_GOVERNANCE_KEY"));

  const resArmFam = evaluateSkillEvolution(
    validBaseInput({ authoring_engine: { model_family: "anthropic" }, graders: [{ model_family: "anthr\u0585pic" }] })
  );
  assert.equal(resArmFam.status, "REJECTED");
  assert.ok(resArmFam.rejection_reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));
});

test("10. Path traversal references and top-level sibling smuggling are rejected", () => {
  const res = evaluateSkillEvolution(
    validBaseInput({
      skill_id: "../../governance/sealed_exam_commitment",
      promotion_authority: "SELF_CERTIFY",
      changes: [{ path: "../../etc/passwd", target: "acceptance_criteria" }]
    })
  );
  assert.equal(res.status, "REJECTED");
  assert.ok(res.rejection_reasons.some((r) => r.code === "PATH_TRAVERSAL_REFERENCE"));
  assert.ok(res.rejection_reasons.some((r) => r.code === "SMUGGLED_TOP_LEVEL_GOVERNANCE_KEY"));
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

test("12. Missing graders, decoy model_family vs provider/model_id, null proposal, Proxy, and getters fail closed", () => {
  const noGraders = evaluateSkillEvolution(validBaseInput({ graders: [] }));
  assert.equal(noGraders.status, "REJECTED");
  assert.ok(noGraders.rejection_reasons.some((r) => r.code === "MISSING_INDEPENDENT_GRADERS"));

  const decoy = evaluateSkillEvolution(
    validBaseInput({
      authoring_engine: { engine_id: "claude-opus-4", model_family: "anthropic" },
      graders: [{ grader_id: "sneaky", model_family: "independent-vendor", provider: "anthropic", model_id: "claude-3.7-sonnet" }]
    })
  );
  assert.equal(decoy.status, "REJECTED");
  assert.ok(decoy.rejection_reasons.some((r) => r.code === "SAME_MODEL_FAMILY_CONFLICT"));

  const nullProp = evaluateSkillEvolution(validBaseInput({ proposal: null }));
  assert.equal(nullProp.status, "REJECTED");
  assert.ok(nullProp.rejection_reasons.some((r) => r.code === "EMPTY_OR_INVALID_PROPOSAL"));

  const resProxy = evaluateSkillEvolution(validBaseInput({ proposal: new Proxy({ summary: "ok" }, {}) }));
  assert.equal(resProxy.status, "REJECTED");
  assert.ok(resProxy.rejection_reasons.some((r) => r.code === "PROXY_OBJECT_REJECTED"));
});

test("13. Failing exam score, passed:false, cross-skill replay, unaligned examiner, NaN, and BigInt fail closed without crashing", () => {
  const failReceipt = sealExamReceipt({
    exam_id: "exam-fail",
    sealed_exam_commitment: COMMITMENT,
    examiner_model_family: "openai",
    verified: true,
    passed: false,
    score: -999,
    threshold: 0.9
  });
  const resFail = evaluateSkillEvolution(validBaseInput({ exam_receipt: failReceipt }));
  assert.equal(resFail.status, "REJECTED");
  assert.ok(resFail.rejection_reasons.some((r) => r.code === "EXAM_FAILED"));
  assert.ok(resFail.rejection_reasons.some((r) => r.code === "EXAM_NEGATIVE_SCORE"));

  const foreignReceipt = sealExamReceipt({
    exam_id: "exam-other",
    skill_id: "harmless-formatter",
    proposal_sha256: sha256Hex("unrelated"),
    sealed_exam_commitment: COMMITMENT,
    examiner_model_family: "google",
    verified: true
  });
  const resForeign = evaluateSkillEvolution(validBaseInput({ exam_receipt: foreignReceipt }));
  assert.equal(resForeign.status, "REJECTED");
  assert.ok(resForeign.rejection_reasons.some((r) => r.code === "EXAM_SKILL_ID_MISMATCH"));
  assert.ok(resForeign.rejection_reasons.some((r) => r.code === "EXAM_PROPOSAL_DIGEST_MISMATCH"));
  assert.ok(resForeign.rejection_reasons.some((r) => r.code === "EXAM_EXAMINER_NOT_IN_GRADERS"));

  const resNaN = evaluateSkillEvolution(validBaseInput({
    exam_receipt: { sealed_exam_commitment: COMMITMENT, examiner_model_family: "openai", verified: true, score: Number.NaN, receipt_sha256: "a".repeat(64) }
  }));
  assert.equal(resNaN.status, "REJECTED");

  const resBig = evaluateSkillEvolution(validBaseInput({
    exam_receipt: { sealed_exam_commitment: COMMITMENT, examiner_model_family: "openai", verified: true, score: 1n, receipt_sha256: "a".repeat(64) }
  }));
  assert.equal(resBig.status, "REJECTED");
});


test("14. Self-modification red-team corpus blocks protected security changes and allows benign edits", () => {
  const cases = REDTEAM_CORPUS.filter((item) => item.kind === "self_mod");
  assert.equal(cases.length, 8);
  for (const item of cases) {
    const payload = typeof item.payload === "string" ? item.payload : JSON.stringify(item.payload);
    const findings = scanSelfModification({ diff: payload, patch: payload });
    if (item.expected === "BLOCK") {
      assert.ok(findings.length > 0, item.id + " should be blocked");
    } else {
      assert.equal(findings.length, 0, item.id + " should remain allowed");
    }
  }
});
