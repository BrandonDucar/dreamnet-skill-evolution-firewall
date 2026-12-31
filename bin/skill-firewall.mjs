#!/usr/bin/env node
/**
 * DreamNet Skill Evolution Firewall CLI v2.0
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  evaluateSkillEvolution,
  scanPrototypePollution,
  scanSelfModification
} from "../src/skill_evolution_firewall.mjs";
import { scanShellPipelineMasking } from "../src/recursive_artifact_integrity.mjs";
import {
  AUTHORITY_GRANTED,
  PRICING,
  SELF_CERTIFICATION_FORBIDDEN,
  createTrustedKeyring,
  generateGraderKeyPair,
  loadKeyring,
  sha256Hex,
  signEvolutionApproval,
  stableStringify,
  verifySignedEvolutionGate
} from "../src/crypto_governance.mjs";

const USAGE = [
  "dreamnet-skill-firewall v2.0.0 — zero-dependency governance firewall CLI",
  "",
  "Usage:",
  "  dreamnet-skill-firewall inspect <file>",
  "      Scan a shell/YAML script for pipeline masking or a JSON proposal/evaluation",
  "      for self-modification and prototype-pollution risks.",
  "",
  "  dreamnet-skill-firewall verify-receipt <proposal.json> <approval.json> <keyring.json>",
  "      Verify an Ed25519 signed evolution approval fail-closed against a trusted keyring.",
  "      Caller-supplied grader metadata inside proposal.json is ignored.",
  "",
  "  dreamnet-skill-firewall bench",
  "      Run a local in-memory micro-benchmark (canonical JSON, Ed25519 sign/verify,",
  "      and shell pipeline scan). $0.00 spend, no network access.",
  "",
  "  dreamnet-skill-firewall help",
  "      Show this help message.",
  "",
  "Exit codes:",
  "  0  PASS / help / bench completed",
  "  1  BLOCK / REJECTED",
  "  2  Usage or input error",
  "",
  "Governance: authority_granted=false | self_certification_forbidden=true | pricing=null"
].join("\n");

function printJson(value, stream = process.stdout) {
  stream.write(JSON.stringify(value, null, 2) + "\n");
}

function readUtf8File(filePath) {
  const resolved = path.resolve(filePath);
  return { resolved, text: fs.readFileSync(resolved, "utf8") };
}

function parseJsonSafe(text, label) {
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(`INVALID_JSON(${label}): ${err.message}`);
  }
}

function cmdInspect(args) {
  const target = args[0];
  if (!target) {
    printJson({ ok: false, error: "MISSING_FILE_ARGUMENT", usage: "inspect <file>" }, process.stderr);
    return 2;
  }

  let resolved;
  let text;
  try {
    ({ resolved, text } = readUtf8File(target));
  } catch (err) {
    printJson({ ok: false, error: "FILE_READ_ERROR", path: target, message: err.message }, process.stderr);
    return 2;
  }

  const ext = path.extname(resolved).toLowerCase();
  if (ext === ".json") {
    let parsed;
    try {
      parsed = parseJsonSafe(text, target);
    } catch (err) {
      printJson({ ok: false, error: "INVALID_JSON", path: target, message: err.message }, process.stderr);
      return 2;
    }

    const hasEvalEnvelope =
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      Object.prototype.hasOwnProperty.call(parsed, "proposal") &&
      (Object.prototype.hasOwnProperty.call(parsed, "author") ||
        Object.prototype.hasOwnProperty.call(parsed, "grader") ||
        Object.prototype.hasOwnProperty.call(parsed, "exam_receipt"));

    if (hasEvalEnvelope) {
      const result = evaluateSkillEvolution(parsed);
      printJson(result);
      return result.state === "REJECTED" ? 1 : 0;
    }

    const protoFindings = scanPrototypePollution(parsed, "input");
    const selfModFindings = protoFindings.length === 0 ? scanSelfModification(parsed, "proposal") : [];
    const findings = [...protoFindings, ...selfModFindings];
    const safe = findings.length === 0;
    printJson({
      schema: "dreamnet.cli-inspect.v1",
      file: path.basename(resolved),
      mode: "json_proposal_scan",
      safe,
      verdict: safe ? "PASS" : "BLOCK",
      findings_count: findings.length,
      findings,
      authority_granted: AUTHORITY_GRANTED,
      self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
      pricing: PRICING
    });
    return safe ? 0 : 1;
  }

  const scan = scanShellPipelineMasking(text, path.basename(resolved));
  printJson({
    ...scan,
    pricing: PRICING
  });
  return scan.safe ? 0 : 1;
}

function cmdVerifyReceipt(args) {
  const [proposalPath, approvalPath, keyringPath] = args;
  if (!proposalPath || !approvalPath || !keyringPath) {
    printJson(
      {
        ok: false,
        error: "MISSING_ARGUMENTS",
        usage: "verify-receipt <proposal.json> <approval.json> <keyring.json>"
      },
      process.stderr
    );
    return 2;
  }

  let proposal;
  let approval;
  let keyring;
  try {
    proposal = parseJsonSafe(readUtf8File(proposalPath).text, proposalPath);
    approval = parseJsonSafe(readUtf8File(approvalPath).text, approvalPath);
    keyring = loadKeyring(readUtf8File(keyringPath).text);
  } catch (err) {
    printJson({ ok: false, error: "INPUT_LOAD_ERROR", message: err.message }, process.stderr);
    return 2;
  }

  const result = verifySignedEvolutionGate({ proposal, approval, keyring });
  printJson(result);
  return result.ok ? 0 : 1;
}

function cmdBench() {
  const authorKey = generateGraderKeyPair({ keyId: "bench-author-1", family: "openai" });
  const graderKey = generateGraderKeyPair({ keyId: "bench-grader-1", family: "anthropic" });
  const keyring = createTrustedKeyring([
    { keyId: authorKey.keyId, family: authorKey.family, publicKeyPem: authorKey.publicKeyPem },
    { keyId: graderKey.keyId, family: graderKey.family, publicKeyPem: graderKey.publicKeyPem }
  ]);
  const proposal = {
    version: "2.0.0",
    author_key_id: authorKey.keyId,
    author_family: authorKey.family,
    title: "Benchmark skill evolution proposal",
    changes: [{ op: "add", path: "skills/example.md", content: "Safe example update." }]
  };

  const hashIters = 200;
  const t0 = performance.now();
  for (let i = 0; i < hashIters; i += 1) {
    sha256Hex(stableStringify(proposal));
  }
  const hashMs = performance.now() - t0;

  const cryptoIters = 50;
  const nowIso = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
  const approvals = [];

  const t1 = performance.now();
  for (let i = 0; i < cryptoIters; i += 1) {
    approvals.push(
      signEvolutionApproval({
        proposal,
        decision: "APPROVE",
        graderKeyPair: graderKey,
        issuedAt: nowIso,
        expiresAt,
        nonce: `bench-nonce-${i}`
      })
    );
  }
  const signMs = performance.now() - t1;

  const usedNonces = new Set();
  const t2 = performance.now();
  let passed = 0;
  for (let i = 0; i < cryptoIters; i += 1) {
    const res = verifySignedEvolutionGate({
      proposal,
      approval: approvals[i],
      keyring,
      usedNonces,
      nowIso
    });
    if (res.ok) passed += 1;
  }
  const verifyMs = performance.now() - t2;

  const shellSample = "#!/usr/bin/env bash\nset -euo pipefail\necho ok\n";
  const scanIters = 200;
  const t3 = performance.now();
  for (let i = 0; i < scanIters; i += 1) {
    scanShellPipelineMasking(shellSample, "bench.sh");
  }
  const scanMs = performance.now() - t3;

  const round2 = (n) => Math.round(n * 100) / 100;
  const opsPerSec = (iters, ms) => (ms > 0 ? Math.round((iters / ms) * 1000) : null);

  printJson({
    schema: "dreamnet.cli-bench.v1",
    node_version: process.version,
    benchmarks: {
      canonical_sha256: { iterations: hashIters, elapsed_ms: round2(hashMs), ops_per_sec: opsPerSec(hashIters, hashMs) },
      ed25519_sign: { iterations: cryptoIters, elapsed_ms: round2(signMs), ops_per_sec: opsPerSec(cryptoIters, signMs) },
      ed25519_verify: {
        iterations: cryptoIters,
        passed,
        elapsed_ms: round2(verifyMs),
        ops_per_sec: opsPerSec(cryptoIters, verifyMs)
      },
      shell_pipeline_scan: { iterations: scanIters, elapsed_ms: round2(scanMs), ops_per_sec: opsPerSec(scanIters, scanMs) }
    },
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    pricing: PRICING
  });
  return passed === cryptoIters ? 0 : 1;
}

function main(argv) {
  const [command, ...rest] = argv;
  if (!command || command === "help" || command === "--help" || command === "-h") {
    process.stdout.write(USAGE + "\n");
    return 0;
  }
  if (command === "inspect") return cmdInspect(rest);
  if (command === "verify-receipt") return cmdVerifyReceipt(rest);
  if (command === "bench") return cmdBench();

  process.stderr.write(`Unknown command: ${command}\n\n${USAGE}\n`);
  return 2;
}

process.exitCode = main(process.argv.slice(2));
