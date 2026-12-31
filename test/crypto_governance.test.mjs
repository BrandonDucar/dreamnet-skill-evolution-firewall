import test from "node:test";
import assert from "node:assert/strict";
import {
  AUTHORITY_GRANTED,
  PRICING,
  SELF_CERTIFICATION_FORBIDDEN,
  SIGNED_APPROVAL_SCHEMA,
  createTrustedKeyring,
  generateGraderKeyPair,
  loadKeyring,
  revokeGraderKey,
  serializeKeyring,
  sha256Hex,
  signEvolutionApproval,
  stableStringify,
  verifySignedEvolutionGate
} from "../src/crypto_governance.mjs";

const BASE_NOW = "2026-12-31T12:00:00.000Z";
const BASE_EXPIRES = "2026-12-31T13:00:00.000Z";

function makeFixture() {
  const authorKey = generateGraderKeyPair({ keyId: "author-openai-1", family: "openai" });
  const graderKey = generateGraderKeyPair({ keyId: "grader-anthropic-1", family: "anthropic" });
  const sameFamilyGrader = generateGraderKeyPair({ keyId: "grader-openai-2", family: "openai" });
  const keyring = createTrustedKeyring([
    { keyId: authorKey.keyId, family: authorKey.family, publicKeyPem: authorKey.publicKeyPem },
    { keyId: graderKey.keyId, family: graderKey.family, publicKeyPem: graderKey.publicKeyPem },
    { keyId: sameFamilyGrader.keyId, family: sameFamilyGrader.family, publicKeyPem: sameFamilyGrader.publicKeyPem }
  ]);
  const proposal = {
    version: "2.0.0",
    author_key_id: authorKey.keyId,
    author_family: "openai",
    title: "Add safe documentation lint rule",
    patch: { b: 2, a: 1 }
  };
  return { authorKey, graderKey, sameFamilyGrader, keyring, proposal };
}

test("1. valid Ed25519 signed approval passes and records nonce", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const usedNonces = new Set();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-valid-001"
  });

  assert.equal(approval.schema, SIGNED_APPROVAL_SCHEMA);
  assert.equal(approval.signature_algorithm, "ed25519");
  assert.equal(approval.authority_granted, false);
  assert.equal(approval.self_certification_forbidden, true);
  assert.equal(approval.pricing, null);

  // Key order permutation of proposal must still verify identically via stableStringify.
  const reorderedProposal = {
    patch: { a: 1, b: 2 },
    title: proposal.title,
    author_family: proposal.author_family,
    author_key_id: proposal.author_key_id,
    version: proposal.version
  };
  assert.equal(stableStringify(proposal), stableStringify(reorderedProposal));

  const res = verifySignedEvolutionGate({
    proposal: reorderedProposal,
    approval,
    keyring,
    usedNonces,
    nowIso: BASE_NOW
  });
  assert.equal(res.ok, true);
  assert.equal(res.verdict, "PASS");
  assert.deepEqual(res.reasons, []);
  assert.equal(res.grader_family, "anthropic");
  assert.equal(res.author_family, "openai");
  assert.equal(res.nonce_recorded, true);
  assert.equal(usedNonces.has("nonce-valid-001"), true);
  assert.equal(res.authority_granted, AUTHORITY_GRANTED);
  assert.equal(res.self_certification_forbidden, SELF_CERTIFICATION_FORBIDDEN);
  assert.equal(res.pricing, PRICING);
});

test("2. forged grader metadata inside proposal is ignored when keyring says same family", () => {
  const { sameFamilyGrader, keyring, proposal } = makeFixture();
  const forgedProposal = {
    ...proposal,
    grader_family: "anthropic",
    grader_model: "claude-sonnet-4"
  };
  const approval = signEvolutionApproval({
    proposal: forgedProposal,
    decision: "APPROVE",
    graderKeyPair: sameFamilyGrader,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-forged-meta-001"
  });
  const usedNonces = new Set();
  const res = verifySignedEvolutionGate({
    proposal: forgedProposal,
    approval,
    keyring,
    usedNonces,
    nowIso: BASE_NOW
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.reasons.includes("SAME_MODEL_FAMILY"));
  assert.equal(res.grader_family, "openai");
  assert.ok(res.ignored_proposal_grader_fields.includes("grader_family"));
  assert.ok(res.ignored_proposal_grader_fields.includes("grader_model"));
  assert.equal(res.nonce_recorded, false);
  assert.equal(usedNonces.has("nonce-forged-meta-001"), false);
});

test("3. self-signed author key is rejected at sign time and verify time", () => {
  const { authorKey, keyring, proposal } = makeFixture();
  assert.throws(
    () =>
      signEvolutionApproval({
        proposal,
        decision: "APPROVE",
        graderKeyPair: authorKey,
        issuedAt: BASE_NOW,
        expiresAt: BASE_EXPIRES,
        nonce: "nonce-self-sign-001"
      }),
    /SELF_SIGNING_FORBIDDEN/
  );

  // Even if an attacker constructs a self-signed approval manually, verification blocks it.
  const otherProposal = { ...proposal, author_key_id: "temporary-other" };
  const forged = signEvolutionApproval({
    proposal: otherProposal,
    decision: "APPROVE",
    graderKeyPair: authorKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-self-sign-002"
  });
  const selfApproval = { ...forged, author_key_id: authorKey.keyId };
  const res = verifySignedEvolutionGate({
    proposal,
    approval: selfApproval,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.reasons.includes("SELF_SIGNING_FORBIDDEN"));
});

test("4. tampered post-sign proposal hash / content is rejected", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-tamper-001"
  });
  const tamperedProposal = { ...proposal, title: "Silently altered after signing" };
  const res = verifySignedEvolutionGate({
    proposal: tamperedProposal,
    approval,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.reasons.includes("PROPOSAL_SHA256_MISMATCH"));
});

test("5. approval signed with wrong private key is rejected", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const impostorKey = generateGraderKeyPair({ keyId: graderKey.keyId, family: "anthropic" });
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: impostorKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-wrong-key-001"
  });
  const res = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.reasons.includes("INVALID_SIGNATURE"));
});

test("6. unknown grader_key_id not in keyring is rejected", () => {
  const { keyring, proposal } = makeFixture();
  const unknownKey = generateGraderKeyPair({ keyId: "grader-unknown-99", family: "google" });
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: unknownKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-unknown-001"
  });
  const res = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.reasons.includes("UNKNOWN_KEY_ID"));
});

test("7. revoked grader key is rejected and survives keyring serialize/load round-trip", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-revoked-001"
  });
  revokeGraderKey(keyring, graderKey.keyId, "key rotation drill");
  const roundTripped = loadKeyring(serializeKeyring(keyring));
  assert.equal(roundTripped.keys[graderKey.keyId].revoked, true);

  const res = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring: roundTripped,
    nowIso: BASE_NOW
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.reasons.includes("KEY_REVOKED"));
});

test("8. expired approval is rejected", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-expired-001"
  });
  const res = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    nowIso: "2026-12-31T13:00:01.000Z"
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.reasons.includes("APPROVAL_EXPIRED"));
});

test("9. replayed nonce is rejected on second verification", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const usedNonces = new Set();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-replay-001"
  });

  const first = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    usedNonces,
    nowIso: BASE_NOW
  });
  assert.equal(first.ok, true);

  const second = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    usedNonces,
    nowIso: BASE_NOW
  });
  assert.equal(second.ok, false);
  assert.equal(second.verdict, "BLOCK");
  assert.ok(second.reasons.includes("REPLAYED_NONCE"));
});

test("10. future-dated approval (>60s skew) is rejected; <=60s skew is allowed", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: "2026-12-31T12:02:00.000Z",
    expiresAt: "2026-12-31T13:00:00.000Z",
    nonce: "nonce-future-001"
  });

  const blocked = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.verdict, "BLOCK");
  assert.ok(blocked.reasons.includes("APPROVAL_FUTURE_DATED"));

  const allowed = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    nowIso: "2026-12-31T12:01:05.000Z"
  });
  assert.equal(allowed.ok, true);
});

test("11. prototype-pollution keys (__proto__, constructor, prototype) are rejected", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-proto-001"
  });

  const protoProposal = JSON.parse(
    '{"__proto__":{"polluted":true},"version":"2.0.0","author_key_id":"author-openai-1","author_family":"openai"}'
  );
  const res1 = verifySignedEvolutionGate({
    proposal: protoProposal,
    approval,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res1.ok, false);
  assert.ok(res1.reasons.includes("PROTOTYPE_POLLUTION_KEY"));

  const ctorProposal = { ...proposal, constructor: { bad: true } };
  const res2 = verifySignedEvolutionGate({
    proposal: ctorProposal,
    approval,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res2.ok, false);
  assert.ok(res2.reasons.includes("PROTOTYPE_POLLUTION_KEY"));

  const protoKeyringJson = '{"keys":{"__proto__":{"family":"google","revoked":false}}}';
  assert.throws(() => loadKeyring(protoKeyringJson), /PROTOTYPE_POLLUTION_KEY/);
  assert.throws(() => revokeGraderKey(keyring, "prototype", "bad"), /PROTOTYPE_POLLUTION_KEY/);
});

test("12. valid nonce is NOT consumed when verification fails", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const usedNonces = new Set();
  const nonce = "nonce-preserve-on-fail-001";
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce
  });

  // Fail via tampered proposal first.
  const fail1 = verifySignedEvolutionGate({
    proposal: { ...proposal, title: "Tampered" },
    approval,
    keyring,
    usedNonces,
    nowIso: BASE_NOW
  });
  assert.equal(fail1.ok, false);
  assert.equal(fail1.nonce_recorded, false);
  assert.equal(usedNonces.has(nonce), false);

  // Fail via expired timestamp next.
  const fail2 = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    usedNonces,
    nowIso: "2026-12-31T14:00:00.000Z"
  });
  assert.equal(fail2.ok, false);
  assert.equal(fail2.nonce_recorded, false);
  assert.equal(usedNonces.has(nonce), false);

  // Original valid approval must still succeed once presented validly.
  const ok = verifySignedEvolutionGate({
    proposal,
    approval,
    keyring,
    usedNonces,
    nowIso: BASE_NOW
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.nonce_recorded, true);
  assert.equal(usedNonces.has(nonce), true);
});

test("13. missing or malformed signature is rejected", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const approval = signEvolutionApproval({
    proposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-missing-sig-001"
  });
  const missingSig = { ...approval };
  delete missingSig.signature;

  const res1 = verifySignedEvolutionGate({
    proposal,
    approval: missingSig,
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res1.ok, false);
  assert.ok(res1.reasons.includes("MISSING_SIGNATURE"));

  const res2 = verifySignedEvolutionGate({
    proposal,
    approval: { ...approval, signature: "not-valid-base64!!!" },
    keyring,
    nowIso: BASE_NOW
  });
  assert.equal(res2.ok, false);
  assert.ok(res2.reasons.includes("INVALID_SIGNATURE"));
});

test("14. authorFamilyFromRegistry overrides spoofed proposal.author_family", () => {
  const { graderKey, keyring, proposal } = makeFixture();
  const spoofedProposal = { ...proposal, author_family: "google" };
  const approval = signEvolutionApproval({
    proposal: spoofedProposal,
    decision: "APPROVE",
    graderKeyPair: graderKey,
    issuedAt: BASE_NOW,
    expiresAt: BASE_EXPIRES,
    nonce: "nonce-author-reg-001"
  });
  const res = verifySignedEvolutionGate({
    proposal: spoofedProposal,
    approval,
    keyring,
    nowIso: BASE_NOW,
    authorFamilyFromRegistry: "anthropic"
  });
  assert.equal(res.ok, false);
  assert.equal(res.verdict, "BLOCK");
  assert.equal(res.author_family, "anthropic");
  assert.equal(res.grader_family, "anthropic");
  assert.ok(res.reasons.includes("SAME_MODEL_FAMILY"));
});

test("15. stableStringify and sha256Hex are deterministic and reject unsafe values", () => {
  const a = { z: 1, a: { d: 4, c: 3 }, m: [true, null, "x"] };
  const b = { m: [true, null, "x"], a: { c: 3, d: 4 }, z: 1 };
  assert.equal(stableStringify(a), stableStringify(b));
  assert.equal(sha256Hex(a), sha256Hex(b));
  assert.equal(sha256Hex(a).length, 64);

  assert.throws(() => stableStringify(10n), /BIGINT_FORBIDDEN/);
  assert.throws(() => stableStringify(Number.NaN), /NON_FINITE_NUMBER/);

  const circ = {};
  circ.self = circ;
  assert.throws(() => stableStringify(circ), /CIRCULAR_OBJECT_REJECTED/);
});
