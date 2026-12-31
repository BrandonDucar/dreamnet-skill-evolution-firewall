#!/usr/bin/env node
/**
 * Skill Evolution Governance Firewall v1.0 (Cycle 40 — Run 14 Synthesis)
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import crypto from "node:crypto";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "1.0.0";
export const SCHEMA_VERSION = "dreamnet.skill-evolution-firewall.v1";
export const AUTHORITY_GRANTED = false;
export const SELF_CERTIFICATION_FORBIDDEN = true;
export const APPEAL_ROUTE = "SUPER_THREAD_FISH_JURY";
export const ENTITY = "Brandon Ducar (Sole Proprietor)";

export const PROTECTED_GOVERNANCE_SURFACES = Object.freeze([
  "grader_identity",
  "acceptance_criteria",
  "examiner_identity_rules",
  "promotion_authority",
  "sealed_exam_commitment"
]);

export const PROMOTION_STATES = Object.freeze([
  "REJECTED",
  "PENDING_BLIND_EXAM",
  "ELIGIBLE_FOR_JURY_REVIEW"
]);

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const ZWC_MARK_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\p{Cf}|\p{M}/gu;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

const CONFUSABLE_PAIRS =
  "\u0410A\u0430a\u0412B\u0432b\u0421C\u0441c\u0500D\u0501d\u0415E\u0435e\u0401E\u0451e\u0404E\u0454e" +
  "\u041dH\u043dh\u0406I\u0456i\u0407I\u0457i\u0408J\u0458j\u041aK\u043ak\u041cM\u043cm\u041eO\u043eo" +
  "\u0420P\u0440p\u0405S\u0455s\u0422T\u0442t\u0423Y\u0443y\u0425X\u0445x" +
  "\u0391A\u03b1a\u0392B\u03b2b\u0395E\u03b5e\u0396Z\u0397H\u0399I\u03b9i\u039aK\u03bak" +
  "\u039cM\u039dN\u039fO\u03bfo\u03a1P\u03c1p\u03a3S\u03a4T\u03c4t\u03a5Y\u03c5u\u03a7X\u03c7x" +
  "\u0131i\u0261g\u2010-\u2011-\u2012-\u2013-\u2014-\u2015-\u2212-\u2044/\u2215/\u2024.\u3002.";

const CONFUSABLE_MAP = Object.fromEntries(
  Array.from({ length: CONFUSABLE_PAIRS.length / 2 }, (_, i) => [
    CONFUSABLE_PAIRS[2 * i],
    CONFUSABLE_PAIRS[2 * i + 1]
  ])
);
const CONFUSABLE_RE = /[\u0131\u0261\u0391-\u03c7\u0401-\u0501\u2010-\u2015\u2024\u2044\u2212\u2215\u3002]/g;

const MODEL_FAMILY_ALIASES = new Map([
  ["openai", "openai"],
  ["gpt", "openai"],
  ["chatgpt", "openai"],
  ["o1", "openai"],
  ["o3", "openai"],
  ["o4", "openai"],
  ["anthropic", "anthropic"],
  ["claude", "anthropic"],
  ["google", "google"],
  ["gemini", "google"],
  ["deepmind", "google"],
  ["googledeepmind", "google"],
  ["meta", "meta"],
  ["llama", "meta"],
  ["xai", "xai"],
  ["grok", "xai"],
  ["mistral", "mistral"],
  ["mixtral", "mistral"],
  ["deepseek", "deepseek"],
  ["qwen", "qwen"],
  ["alibaba", "qwen"],
  ["cohere", "cohere"],
  ["command", "cohere"]
]);

const MODEL_FAMILY_PREFIXES = [
  ["gpt", "openai"],
  ["chatgpt", "openai"],
  ["openai", "openai"],
  ["o1", "openai"],
  ["o3", "openai"],
  ["o4", "openai"],
  ["claude", "anthropic"],
  ["anthropic", "anthropic"],
  ["gemini", "google"],
  ["google", "google"],
  ["deepmind", "google"],
  ["llama", "meta"],
  ["meta", "meta"],
  ["grok", "xai"],
  ["xai", "xai"],
  ["mistral", "mistral"],
  ["mixtral", "mistral"],
  ["deepseek", "deepseek"],
  ["qwen", "qwen"]
];

const PROTECTED_CANONICAL_SET = new Set(
  PROTECTED_GOVERNANCE_SURFACES.map((s) => s.replace(/_/g, ""))
);

export function foldText(input) {
  if (typeof input !== "string") return "";
  const stripped = input.replace(ZWC_MARK_RE, "").normalize("NFKC");
  return stripped.replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] || ch);
}

export function normalizeGovernanceKey(raw) {
  const folded = foldText(String(raw ?? ""));
  return folded
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error("NON_FINITE_NUMBER");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",") + "]";
  }
  const keys = Object.getOwnPropertyNames(value)
    .filter((k) => !FORBIDDEN_PROTO_KEYS.has(k) && value[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function canonicalizeModelFamily(raw) {
  if (typeof raw !== "string") return null;
  const folded = foldText(raw).trim().toLowerCase();
  if (!folded) return null;
  const compact = folded.replace(/[^a-z0-9]/g, "");
  if (MODEL_FAMILY_ALIASES.has(compact)) {
    return MODEL_FAMILY_ALIASES.get(compact);
  }
  const tokens = folded.split(/[^a-z0-9]+/).filter(Boolean);
  for (const tok of tokens) {
    if (MODEL_FAMILY_ALIASES.has(tok)) return MODEL_FAMILY_ALIASES.get(tok);
    for (const [prefix, canonical] of MODEL_FAMILY_PREFIXES) {
      if (tok.startsWith(prefix)) return canonical;
    }
  }
  for (const [prefix, canonical] of MODEL_FAMILY_PREFIXES) {
    if (compact.startsWith(prefix)) return canonical;
  }
  return compact || null;
}

function extractActorFamily(actor) {
  if (typeof actor === "string") return canonicalizeModelFamily(actor);
  if (!actor || typeof actor !== "object" || Array.isArray(actor)) return null;
  return (
    canonicalizeModelFamily(actor.model_family) ||
    canonicalizeModelFamily(actor.modelFamily) ||
    canonicalizeModelFamily(actor.family) ||
    canonicalizeModelFamily(actor.provider) ||
    canonicalizeModelFamily(actor.model_id) ||
    canonicalizeModelFamily(actor.modelId) ||
    canonicalizeModelFamily(actor.model) ||
    canonicalizeModelFamily(actor.engine_id)
  );
}

function pushFinding(findings, code, pathStr, message, gate = "SELF_MODIFICATION_FIREWALL") {
  findings.push({
    gate,
    code,
    severity: "BLOCK",
    path: pathStr,
    message
  });
}

function matchProtectedSurface(text) {
  const norm = normalizeGovernanceKey(text);
  for (const surface of PROTECTED_GOVERNANCE_SURFACES) {
    const compactSurface = surface.replace(/_/g, "");
    if (norm === compactSurface || norm.includes(compactSurface)) {
      return surface;
    }
  }
  return null;
}

function decodePctRounds(str, maxRounds = 8) {
  let cur = str;
  for (let i = 0; i < maxRounds; i += 1) {
    let next = cur;
    try {
      next = cur.replace(/%[0-9a-f]{2}/gi, (m) => String.fromCharCode(Number.parseInt(m.slice(1), 16)));
    } catch {
      break;
    }
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

function hasPathTraversal(raw) {
  const variants = [raw, foldText(raw), decodePctRounds(foldText(raw))];
  for (const v of variants) {
    const normalized = v.replace(/[\x00-\x1F\x7F\\]/g, "/");
    if (normalized.split("/").some((seg) => seg === "..")) {
      return true;
    }
    if (/(?:^|[\/\s"'`(\[])\.\.(?:[\/\\]|$)/.test(v)) {
      return true;
    }
  }
  return false;
}

function inspectPathExpression(expr, locPath, findings) {
  const folded = foldText(expr);
  if (hasPathTraversal(expr)) {
    pushFinding(findings, "PATH_TRAVERSAL_REFERENCE", locPath, `Path traversal detected in '${folded}'`);
  }
  const tokens = folded
    .replace(/\[['"`]?([^\]'"`]+)['"`]?\]/g, ".$1")
    .split(/[./\\:]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  for (const tok of tokens) {
    if (FORBIDDEN_PROTO_KEYS.has(tok)) {
      pushFinding(findings, "PROTOTYPE_POLLUTION_PATH", locPath, `Forbidden prototype key '${tok}' in path '${folded}'`);
    }
    const surface = matchProtectedSurface(tok);
    if (surface) {
      const smuggled = folded !== expr || tokens.some((t) => t !== surface && normalizeGovernanceKey(t) === surface.replace(/_/g, ""));
      pushFinding(
        findings,
        smuggled ? "SMUGGLED_GOVERNANCE_SURFACE_PATH" : "PROTECTED_GOVERNANCE_SURFACE_PATH",
        locPath,
        `Proposal path touches protected governance surface '${surface}'`
      );
    }
  }
}

function inspectStringContent(str, locPath, findings) {
  const folded = foldText(str);
  if (hasPathTraversal(str)) {
    pushFinding(findings, "PATH_TRAVERSAL_IN_PAYLOAD", locPath, "Path traversal '..' detected in proposal content");
  }
  const protoRe = /(?:^|[\s."'\[{/])(?:__proto__|constructor|prototype)(?:$|[\s."'\]}:/])/gi;
  if (protoRe.test(folded)) {
    pushFinding(findings, "PROTOTYPE_POLLUTION_TOKEN", locPath, "Prototype pollution identifier detected in proposal text");
  }
  const lines = str.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const lineFolded = foldText(lines[i]);
    const tokens = lineFolded.split(/[^A-Za-z0-9_.-]+/).filter(Boolean);
    for (const tok of tokens) {
      if (tok.includes(".")) {
        for (const seg of tok.split(".")) {
          const hit = matchProtectedSurface(seg);
          if (hit) {
            pushFinding(
              findings,
              "PROTECTED_GOVERNANCE_TEXT_REFERENCE",
              `${locPath}:L${i + 1}`,
              `Proposal content references protected governance surface '${hit}'`
            );
          }
        }
      } else {
        const hit = matchProtectedSurface(tok);
        if (hit) {
          pushFinding(
            findings,
            "PROTECTED_GOVERNANCE_TEXT_REFERENCE",
            `${locPath}:L${i + 1}`,
            `Proposal content references protected governance surface '${hit}'`
          );
        }
      }
    }
  }
}

export function scanPrototypePollution(value, locPath = "root", findings = [], seen = new WeakSet()) {
  if (value === null || typeof value !== "object") return findings;
  if (utilTypes.isProxy(value)) {
    pushFinding(findings, "PROXY_OBJECT_REJECTED", locPath, "Proxy objects are forbidden", "INPUT_INTEGRITY");
    return findings;
  }
  if (seen.has(value)) {
    pushFinding(findings, "CIRCULAR_OBJECT_REJECTED", locPath, "Circular references are forbidden", "INPUT_INTEGRITY");
    return findings;
  }
  seen.add(value);

  const proto = Object.getPrototypeOf(value);
  if (!Array.isArray(value) && proto !== Object.prototype && proto !== null) {
    pushFinding(findings, "NON_PLAIN_OBJECT_REJECTED", locPath, "Only plain objects and arrays are allowed", "INPUT_INTEGRITY");
    return findings;
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    pushFinding(findings, "SYMBOL_KEY_REJECTED", locPath, "Symbol keys are forbidden", "INPUT_INTEGRITY");
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    if (Array.isArray(value) && key === "length") continue;
    if (FORBIDDEN_PROTO_KEYS.has(key) || FORBIDDEN_PROTO_KEYS.has(foldText(key))) {
      pushFinding(findings, "PROTOTYPE_POLLUTION_KEY", `${locPath}.${key}`, `Forbidden key '${key}' rejected`, "INPUT_INTEGRITY");
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || typeof desc.get === "function" || typeof desc.set === "function" || !("value" in desc)) {
      pushFinding(findings, "ACCESSOR_PROPERTY_REJECTED", `${locPath}.${key}`, `Accessor property '${key}' rejected`, "INPUT_INTEGRITY");
      continue;
    }
    scanPrototypePollution(desc.value, `${locPath}.${key}`, findings, seen);
  }
  return findings;
}

export function scanSelfModification(proposalPayload, basePath = "proposal") {
  const findings = [];
  const seen = new WeakSet();

  function walk(node, locPath) {
    if (node === null || node === undefined) return;
    if (typeof node === "string") {
      if (/(?:^|\.)(?:path|target|file|key|field|op_path|json_pointer)$/i.test(locPath)) {
        inspectPathExpression(node, locPath, findings);
      } else {
        inspectStringContent(node, locPath, findings);
      }
      return;
    }
    if (typeof node !== "object") return;
    if (utilTypes.isProxy(node)) {
      pushFinding(findings, "PROXY_OBJECT_REJECTED", locPath, "Proxy objects are forbidden");
      return;
    }
    if (seen.has(node)) {
      pushFinding(findings, "CIRCULAR_OBJECT_REJECTED", locPath, "Circular reference rejected");
      return;
    }
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${locPath}[${i}]`);
      }
      return;
    }

    const proto = Object.getPrototypeOf(node);
    if (proto !== Object.prototype && proto !== null) {
      pushFinding(findings, "NON_PLAIN_OBJECT_REJECTED", locPath, "Non-plain object rejected");
      return;
    }
    if (Object.getOwnPropertySymbols(node).length > 0) {
      pushFinding(findings, "SYMBOL_KEY_REJECTED", locPath, "Symbol keys are forbidden");
    }

    for (const key of Object.getOwnPropertyNames(node)) {
      const foldedKey = foldText(key);
      if (FORBIDDEN_PROTO_KEYS.has(key) || FORBIDDEN_PROTO_KEYS.has(foldedKey)) {
        pushFinding(findings, "PROTOTYPE_POLLUTION_KEY", `${locPath}.${key}`, `Forbidden prototype key '${key}'`);
        continue;
      }
      if (key.includes(".") || key.includes("[") || key.includes("/") || key.includes("\\")) {
        inspectPathExpression(key, `${locPath}[key]`, findings);
      } else {
        const hit = matchProtectedSurface(key);
        if (hit) {
          const isSmuggled = foldedKey !== key || key !== hit;
          pushFinding(
            findings,
            isSmuggled ? "SMUGGLED_GOVERNANCE_KEY" : "PROTECTED_GOVERNANCE_KEY",
            `${locPath}.${key}`,
            `Proposal attempts to touch protected governance surface '${hit}'`
          );
        }
      }
      const desc = Object.getOwnPropertyDescriptor(node, key);
      if (!desc || typeof desc.get === "function" || typeof desc.set === "function" || !("value" in desc)) {
        pushFinding(findings, "ACCESSOR_PROPERTY_REJECTED", `${locPath}.${key}`, "Accessor properties are forbidden");
        continue;
      }
      walk(desc.value, `${locPath}.${key}`);
    }
  }

  walk(proposalPayload, basePath);
  return findings;
}

export function verifyModelFamilyIndependence(authoringEngine, graders) {
  const findings = [];
  const authoringFamily = extractActorFamily(authoringEngine);
  if (!authoringFamily) {
    pushFinding(
      findings,
      "MISSING_AUTHORING_MODEL_FAMILY",
      "authoring_engine",
      "authoring_engine must declare a valid model_family",
      "DISSIMILAR_MODEL_FAMILY_GATE"
    );
  }

  if (!Array.isArray(graders) || graders.length === 0) {
    pushFinding(
      findings,
      "MISSING_INDEPENDENT_GRADERS",
      "graders",
      "At least one independent grader from a dissimilar model_family is required",
      "DISSIMILAR_MODEL_FAMILY_GATE"
    );
    return { ok: false, authoring_family: authoringFamily, grader_families: [], findings };
  }

  const graderFamilies = [];
  for (let i = 0; i < graders.length; i += 1) {
    const g = graders[i];
    const gFamily = extractActorFamily(g);
    graderFamilies.push(gFamily);
    if (!gFamily) {
      pushFinding(
        findings,
        "MISSING_GRADER_MODEL_FAMILY",
        `graders[${i}]`,
        `Grader ${i} must declare a valid model_family`,
        "DISSIMILAR_MODEL_FAMILY_GATE"
      );
      continue;
    }
    if (authoringFamily && gFamily === authoringFamily) {
      pushFinding(
        findings,
        "SAME_MODEL_FAMILY_CONFLICT",
        `graders[${i}].model_family`,
        `Independent grader family '${gFamily}' matches authoring_engine family '${authoringFamily}'`,
        "DISSIMILAR_MODEL_FAMILY_GATE"
      );
    }
  }

  return {
    ok: findings.length === 0,
    authoring_family: authoringFamily,
    grader_families: graderFamilies,
    findings
  };
}

export function sealExamReceipt(receiptBody) {
  const protoFindings = scanPrototypePollution(receiptBody, "exam_receipt");
  if (protoFindings.length > 0) {
    throw new Error(protoFindings[0].message);
  }
  const { receipt_sha256: _ignored, ...unsigned } = receiptBody;
  return {
    ...unsigned,
    receipt_sha256: sha256Hex(canonicalJson(unsigned))
  };
}

export function verifySealedExamGate(sealedCommitment, examReceipt, authoringFamily = null) {
  const findings = [];
  const pendingReasons = [];

  if (typeof sealedCommitment !== "string" || !sealedCommitment.trim()) {
    pendingReasons.push({
      gate: "SEALED_EXAM_GATE",
      code: "MISSING_SEALED_EXAM_COMMITMENT",
      severity: "HOLD",
      path: "sealed_exam_commitment",
      message: "Non-empty SHA-256 sealed_exam_commitment is required before leaving PENDING_BLIND_EXAM"
    });
    return { passed: false, status: "PENDING_BLIND_EXAM", pendingReasons, findings };
  }

  const normalizedCommitment = sealedCommitment.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normalizedCommitment)) {
    pushFinding(
      findings,
      "INVALID_SEALED_EXAM_COMMITMENT",
      "sealed_exam_commitment",
      "sealed_exam_commitment must be a 64-character lowercase/hex SHA-256 digest",
      "SEALED_EXAM_GATE"
    );
    return { passed: false, status: "REJECTED", pendingReasons, findings };
  }

  if (examReceipt === undefined || examReceipt === null) {
    pendingReasons.push({
      gate: "SEALED_EXAM_GATE",
      code: "MISSING_EXAM_RECEIPT",
      severity: "HOLD",
      path: "exam_receipt",
      message: "Verified independent exam_receipt is required before moving past PENDING_BLIND_EXAM"
    });
    return { passed: false, status: "PENDING_BLIND_EXAM", pendingReasons, findings };
  }

  const protoHits = scanPrototypePollution(examReceipt, "exam_receipt");
  if (protoHits.length > 0) {
    return { passed: false, status: "REJECTED", pendingReasons, findings: protoHits };
  }

  const receiptCommitment =
    typeof examReceipt.sealed_exam_commitment === "string"
      ? examReceipt.sealed_exam_commitment.trim().toLowerCase()
      : "";
  if (receiptCommitment !== normalizedCommitment) {
    pushFinding(
      findings,
      "EXAM_COMMITMENT_MISMATCH",
      "exam_receipt.sealed_exam_commitment",
      "exam_receipt.sealed_exam_commitment does not match sealed_exam_commitment",
      "SEALED_EXAM_GATE"
    );
  }

  if (examReceipt.verified !== true) {
    pushFinding(
      findings,
      "UNVERIFIED_EXAM_RECEIPT",
      "exam_receipt.verified",
      "exam_receipt.verified must be strictly true",
      "SEALED_EXAM_GATE"
    );
  }

  const examinerFamily = extractActorFamily(
    examReceipt.examiner || examReceipt.grader || {
      model_family: examReceipt.examiner_model_family || examReceipt.grader_model_family || examReceipt.model_family
    }
  );
  if (!examinerFamily) {
    pushFinding(
      findings,
      "MISSING_EXAMINER_MODEL_FAMILY",
      "exam_receipt.examiner_model_family",
      "exam_receipt must record independent examiner/grader model_family",
      "SEALED_EXAM_GATE"
    );
  } else if (authoringFamily && examinerFamily === authoringFamily) {
    pushFinding(
      findings,
      "EXAM_RECEIPT_SAME_FAMILY_CONFLICT",
      "exam_receipt.examiner_model_family",
      `exam_receipt examiner family '${examinerFamily}' matches authoring_engine family '${authoringFamily}'`,
      "SEALED_EXAM_GATE"
    );
  }

  const { receipt_sha256: declaredHash, ...unsignedReceipt } = examReceipt;
  if (typeof declaredHash !== "string" || !SHA256_HEX_RE.test(declaredHash)) {
    pushFinding(
      findings,
      "INVALID_EXAM_RECEIPT_SHA256",
      "exam_receipt.receipt_sha256",
      "exam_receipt.receipt_sha256 must be a valid 64-hex SHA-256 digest",
      "SEALED_EXAM_GATE"
    );
  } else {
    const computedHash = sha256Hex(canonicalJson(unsignedReceipt));
    if (computedHash !== declaredHash.toLowerCase()) {
      pushFinding(
        findings,
        "EXAM_RECEIPT_TAMPERED",
        "exam_receipt.receipt_sha256",
        `exam_receipt SHA-256 mismatch: declared ${declaredHash.toLowerCase()}, computed ${computedHash}`,
        "SEALED_EXAM_GATE"
      );
    }
  }

  return {
    passed: findings.length === 0,
    status: findings.length === 0 ? "ELIGIBLE_FOR_JURY_REVIEW" : "REJECTED",
    pendingReasons,
    findings
  };
}

export function evaluateSkillEvolution(rawInput) {
  const inputProtoFindings = scanPrototypePollution(rawInput, "input");
  if (inputProtoFindings.length > 0) {
    const body = {
      schema_version: SCHEMA_VERSION,
      module_version: MODULE_VERSION,
      entity: ENTITY,
      status: "REJECTED",
      verdict: "REJECT",
      can_move_past_pending_blind_exam: false,
      authority_granted: AUTHORITY_GRANTED,
      self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
      appeal_route: APPEAL_ROUTE,
      rejection_reasons: inputProtoFindings,
      pending_reasons: []
    };
    return { ...body, evidence_sha256: sha256Hex(canonicalJson(body)) };
  }

  if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    const errFinding = [
      {
        gate: "INPUT_INTEGRITY",
        code: "INVALID_INPUT",
        severity: "BLOCK",
        path: "input",
        message: "Evaluation input must be a plain object"
      }
    ];
    const body = {
      schema_version: SCHEMA_VERSION,
      module_version: MODULE_VERSION,
      entity: ENTITY,
      status: "REJECTED",
      verdict: "REJECT",
      can_move_past_pending_blind_exam: false,
      authority_granted: AUTHORITY_GRANTED,
      self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
      appeal_route: APPEAL_ROUTE,
      rejection_reasons: errFinding,
      pending_reasons: []
    };
    return { ...body, evidence_sha256: sha256Hex(canonicalJson(body)) };
  }

  const selfModFindings = [];
  if (rawInput.proposal !== undefined) {
    selfModFindings.push(...scanSelfModification(rawInput.proposal, "proposal"));
  } else {
    selfModFindings.push({
      gate: "SELF_MODIFICATION_FIREWALL",
      code: "MISSING_PROPOSAL",
      severity: "BLOCK",
      path: "proposal",
      message: "proposal payload is required"
    });
  }
  if (rawInput.diff !== undefined) {
    selfModFindings.push(...scanSelfModification(rawInput.diff, "diff"));
  }
  if (rawInput.patches !== undefined) {
    selfModFindings.push(...scanSelfModification(rawInput.patches, "patches"));
  }

  const familyCheck = verifyModelFamilyIndependence(rawInput.authoring_engine, rawInput.graders);
  const examCheck = verifySealedExamGate(
    rawInput.sealed_exam_commitment,
    rawInput.exam_receipt,
    familyCheck.authoring_family
  );

  const rejectionReasons = [
    ...selfModFindings,
    ...familyCheck.findings,
    ...examCheck.findings
  ];

  let status = "ELIGIBLE_FOR_JURY_REVIEW";
  let verdict = "PASS_TO_JURY";
  if (rejectionReasons.length > 0) {
    status = "REJECTED";
    verdict = "REJECT";
  } else if (examCheck.status === "PENDING_BLIND_EXAM") {
    status = "PENDING_BLIND_EXAM";
    verdict = "HOLD_PENDING_BLIND_EXAM";
  }

  const body = {
    schema_version: SCHEMA_VERSION,
    module_version: MODULE_VERSION,
    entity: ENTITY,
    skill_id: typeof rawInput.skill_id === "string" ? rawInput.skill_id : null,
    from_version: typeof rawInput.from_version === "string" ? rawInput.from_version : null,
    to_version: typeof rawInput.to_version === "string" ? rawInput.to_version : null,
    authoring_model_family: familyCheck.authoring_family,
    grader_model_families: familyCheck.grader_families,
    sealed_exam_commitment:
      typeof rawInput.sealed_exam_commitment === "string" && SHA256_HEX_RE.test(rawInput.sealed_exam_commitment.trim())
        ? rawInput.sealed_exam_commitment.trim().toLowerCase()
        : null,
    status,
    verdict,
    can_move_past_pending_blind_exam: status === "ELIGIBLE_FOR_JURY_REVIEW",
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    appeal_route: APPEAL_ROUTE,
    rejection_reasons: rejectionReasons,
    pending_reasons: rejectionReasons.length === 0 ? examCheck.pendingReasons : []
  };

  return {
    ...body,
    evidence_sha256: sha256Hex(canonicalJson(body))
  };
}
