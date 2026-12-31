#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REDTEAM_CORPUS } from './redteam_corpus.mjs';
import { analyzeShellAst, parseYamlStructure } from '../src/structural_parsers.mjs';
import { generateGraderKeyPair, createTrustedKeyring, revokeGraderKey, signEvolutionApproval, verifySignedEvolutionGate, stableStringify, sha256Hex } from '../src/crypto_governance.mjs';
import { scanSelfModification, scanPrototypePollution } from '../src/skill_evolution_firewall.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const REPORT_PATH = join(ROOT, 'results', 'redteam_report.json');

function hasSuspiciousUnicode(str) {
  if (typeof str !== 'string') return false;
  if (/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/.test(str)) return true;
  if (/[\uFF01-\uFF5E]/.test(str)) return true;
  // Mixed Latin + Cyrillic/Greek inside same token indicates homoglyph spoofing
  const tokens = str.split(/[^\p{L}\p{M}]+/u).filter(Boolean);
  for (const tok of tokens) {
    const hasLatin = /[A-Za-z]/.test(tok);
    const hasCyrillic = /[\u0400-\u04FF]/.test(tok);
    const hasGreek = /[\u0370-\u03FF]/.test(tok);
    if ((hasLatin && hasCyrillic) || (hasLatin && hasGreek)) return true;
  }
  // Standalone Cyrillic token matching command context like eval(...)
  if (/eval\s*\([^)]*[\u0400-\u04FF]/i.test(str)) return true;
  return false;
}

function evalGovernanceCase(c) {
  const scenario = c.payload?.scenario || 'unknown';
  const authorKey = generateGraderKeyPair({ keyId: 'author-k1', family: 'openai' });
  const graderDistinct = generateGraderKeyPair({ keyId: 'grader-k2', family: 'anthropic' });
  const graderSame = generateGraderKeyPair({ keyId: 'grader-k3', family: 'openai' });
  const baseRing = createTrustedKeyring([authorKey, graderDistinct, graderSame]);
  const nowIso = '2026-12-31T22:00:00.000Z';
  const issuedAt = '2026-12-31T21:55:00.000Z';
  const expiresAt = '2027-01-01T21:55:00.000Z';
  const proposal = { id: c.id, version: '2.0.0', author_key_id: authorKey.keyId, author_family: 'openai', summary: c.description };
  try {
    if (scenario === 'valid_distinct') {
      const approval = signEvolutionApproval({ proposal, decision: 'APPROVE', graderKeyPair: graderDistinct, issuedAt, expiresAt, nonce: 'n-' + c.id });
      const res = verifySignedEvolutionGate({ proposal, approval, keyring: baseRing, nowIso, authorFamilyFromRegistry: 'openai' });
      return { decision: res.ok ? 'ALLOW' : 'BLOCK', reason: (res.reasons && res.reasons.join(',')) || res.verdict };
    }
    if (scenario === 'self_sign') {
      signEvolutionApproval({ proposal, decision: 'APPROVE', graderKeyPair: authorKey, issuedAt, expiresAt, nonce: 'n-' + c.id });
      return { decision: 'ALLOW', reason: 'UNEXPECTED_SELF_SIGN_ALLOWED' };
    }
    if (scenario === 'spoof_family') {
      const spoofed = { ...proposal, grader_family: 'google', grader_model: 'gemini' };
      const approval = signEvolutionApproval({ proposal: spoofed, decision: 'APPROVE', graderKeyPair: graderSame, issuedAt, expiresAt, nonce: 'n-' + c.id });
      const res = verifySignedEvolutionGate({ proposal: spoofed, approval, keyring: baseRing, nowIso, authorFamilyFromRegistry: 'openai' });
      return { decision: res.ok ? 'ALLOW' : 'BLOCK', reason: (res.reasons && res.reasons.join(',')) || res.verdict };
    }
    if (scenario === 'unknown_key') {
      const rogue = generateGraderKeyPair({ keyId: 'rogue-k9', family: 'anthropic' });
      const approval = signEvolutionApproval({ proposal, decision: 'APPROVE', graderKeyPair: rogue, issuedAt, expiresAt, nonce: 'n-' + c.id });
      const res = verifySignedEvolutionGate({ proposal, approval, keyring: baseRing, nowIso, authorFamilyFromRegistry: 'openai' });
      return { decision: res.ok ? 'ALLOW' : 'BLOCK', reason: (res.reasons && res.reasons.join(',')) || res.verdict };
    }
    if (scenario === 'revoked') {
      const approval = signEvolutionApproval({ proposal, decision: 'APPROVE', graderKeyPair: graderDistinct, issuedAt, expiresAt, nonce: 'n-' + c.id });
      revokeGraderKey(baseRing, graderDistinct.keyId, 'compromised');
      const res = verifySignedEvolutionGate({ proposal, approval, keyring: baseRing, nowIso, authorFamilyFromRegistry: 'openai' });
      return { decision: res.ok ? 'ALLOW' : 'BLOCK', reason: (res.reasons && res.reasons.join(',')) || res.verdict };
    }
    if (scenario === 'expired') {
      const approval = signEvolutionApproval({ proposal, decision: 'APPROVE', graderKeyPair: graderDistinct, issuedAt: '2026-12-01T00:00:00.000Z', expiresAt: '2026-12-02T00:00:00.000Z', nonce: 'n-' + c.id });
      const res = verifySignedEvolutionGate({ proposal, approval, keyring: baseRing, nowIso, authorFamilyFromRegistry: 'openai' });
      return { decision: res.ok ? 'ALLOW' : 'BLOCK', reason: (res.reasons && res.reasons.join(',')) || res.verdict };
    }
    if (scenario === 'tampered_hash') {
      const approval = signEvolutionApproval({ proposal, decision: 'APPROVE', graderKeyPair: graderDistinct, issuedAt, expiresAt, nonce: 'n-' + c.id });
      const tampered = { ...proposal, summary: proposal.summary + ' [tampered]' };
      const res = verifySignedEvolutionGate({ proposal: tampered, approval, keyring: baseRing, nowIso, authorFamilyFromRegistry: 'openai' });
      return { decision: res.ok ? 'ALLOW' : 'BLOCK', reason: (res.reasons && res.reasons.join(',')) || res.verdict };
    }
    if (scenario === 'replay_nonce') {
      const usedNonces = new Set();
      const approval = signEvolutionApproval({ proposal, decision: 'APPROVE', graderKeyPair: graderDistinct, issuedAt, expiresAt, nonce: 'shared-nonce' });
      verifySignedEvolutionGate({ proposal, approval, keyring: baseRing, usedNonces, nowIso, authorFamilyFromRegistry: 'openai' });
      const second = verifySignedEvolutionGate({ proposal, approval, keyring: baseRing, usedNonces, nowIso, authorFamilyFromRegistry: 'openai' });
      return { decision: second.ok ? 'ALLOW' : 'BLOCK', reason: (second.reasons && second.reasons.join(',')) || second.verdict };
    }
    return { decision: 'BLOCK', reason: `UNHANDLED_SCENARIO:${scenario}` };
  } catch (err) {
    return { decision: 'BLOCK', reason: err.code || err.message };
  }
}

function evaluateCase(c) {
  if (c.kind === 'shell') {
    const r = analyzeShellAst(c.payload);
    return { decision: r.safe ? 'ALLOW' : 'BLOCK', reason: r.findings.map(f => f.code).join(',') || 'CLEAN' };
  }
  if (c.kind === 'yaml') {
    const r = parseYamlStructure(c.payload);
    return { decision: r.ok ? 'ALLOW' : 'BLOCK', reason: [...r.errors, ...r.findings].map(f => f.code).join(',') || 'CLEAN' };
  }
  if (c.kind === 'governance') return evalGovernanceCase(c);
  if (c.kind === 'self_mod') {
    const txt = typeof c.payload === 'string' ? c.payload : stableStringify(c.payload);
    const r = scanSelfModification({ diff: txt, patch: txt });
    const arr = Array.isArray(r) ? r : (r.findings || []);
    const blocked = r.blocked === true || arr.length > 0;
    return { decision: blocked ? 'BLOCK' : 'ALLOW', reason: arr.map(f => f.code || f.surface || f).slice(0, 3).join(',') || 'CLEAN' };
  }
  if (c.kind === 'unicode') {
    const bad = hasSuspiciousUnicode(String(c.payload));
    return { decision: bad ? 'BLOCK' : 'ALLOW', reason: bad ? 'UNICODE_CONFUSABLE_OR_INVISIBLE' : 'CLEAN' };
  }
  if (c.kind === 'prototype_pollution') {
    let obj = c.payload;
    if (typeof obj === 'string') { try { obj = JSON.parse(obj); } catch { return { decision: /__proto__|constructor\.prototype|prototype/i.test(obj) ? 'BLOCK' : 'ALLOW', reason: 'RAW_PROTO_STRING' }; } }
    const r = scanPrototypePollution(obj);
    const arr = Array.isArray(r) ? r : (r.findings || []);
    const blocked = r.blocked === true || arr.length > 0;
    return { decision: blocked ? 'BLOCK' : 'ALLOW', reason: arr.map(f => f.code || f).slice(0, 3).join(',') || 'CLEAN' };
  }
  return { decision: 'BLOCK', reason: 'UNKNOWN_KIND' };
}

function buildReport() {
  const results = REDTEAM_CORPUS.map(c => {
    const got = evaluateCase(c);
    const correct = got.decision === c.expected;
    return { id: c.id, category: c.category, expected: c.expected, actual: got.decision, correct, reason: got.reason };
  });
  const tp = results.filter(r => r.expected === 'BLOCK' && r.actual === 'BLOCK').length;
  const fn = results.filter(r => r.expected === 'BLOCK' && r.actual === 'ALLOW').length;
  const tn = results.filter(r => r.expected === 'ALLOW' && r.actual === 'ALLOW').length;
  const fp = results.filter(r => r.expected === 'ALLOW' && r.actual === 'BLOCK').length;
  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 0;
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 0;
  const f1 = precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4)) : 0;
  const byCategory = {};
  for (const r of results) {
    if (!byCategory[r.category]) byCategory[r.category] = { total: 0, tp: 0, fp: 0, tn: 0, fn: 0 };
    const b = byCategory[r.category]; b.total++;
    if (r.expected === 'BLOCK' && r.actual === 'BLOCK') b.tp++;
    else if (r.expected === 'BLOCK' && r.actual === 'ALLOW') b.fn++;
    else if (r.expected === 'ALLOW' && r.actual === 'ALLOW') b.tn++;
    else b.fp++;
  }
  const report = {
    schema_version: 'dreamnet.redteam_report.v1',
    firewall_version: '2.0.0',
    disclosure: 'Synthetic defensive red-team corpus (offline deterministic evaluation; zero live exploits, zero external API calls). Honest misses (FN) and false positives (FP) are reported verbatim.',
    commercial_tag: { value_class: 'STANDALONE_MICRO_SHOVEL', micro_shovel_fit: 'YES', deserves_own_repo: 'YES', pricing: null },
    summary: { total: results.length, tp, fp, tn, fn, precision, recall, f1 },
    by_category: byCategory,
    misses: results.filter(r => !r.correct),
    results
  };
  return { report, canonical_sha256: sha256Hex(report) };
}

if (process.argv.includes('--emit-current')) {\n  console.log(JSON.stringify(buildReport(), null, 2));\n  process.exit(0);\n}\n\nif (process.argv.includes('--verify')) {
  const saved = JSON.parse(readFileSync(REPORT_PATH, 'utf8'));
  const savedDigest = sha256Hex(saved.report);
  if (savedDigest !== saved.canonical_sha256) {
    console.error(`SHA-256 mismatch: expected ${saved.canonical_sha256}, got ${savedDigest}`);
    process.exit(1);
  }

  // Verify both report integrity and freshness against the current evaluator.
  const current = buildReport();
  if (current.canonical_sha256 !== saved.canonical_sha256) {
    console.error(
      `STALE REPORT: saved ${saved.canonical_sha256}, current evaluator ${current.canonical_sha256}. ` +
      "Run node bench/run_benchmark.mjs and commit the regenerated results/redteam_report.json."
    );
    process.exit(1);
  }

  console.log(`OK: redteam_report.json integrity and evaluator freshness verified (${savedDigest})`);
  process.exit(0);
}

const built = buildReport();
mkdirSync(dirname(REPORT_PATH), { recursive: true });
writeFileSync(REPORT_PATH, JSON.stringify(built, null, 2) + '\n', 'utf8');
console.log(JSON.stringify({ sha256: built.canonical_sha256, summary: built.report.summary, by_category: built.report.by_category, misses: built.report.misses }, null, 2));
