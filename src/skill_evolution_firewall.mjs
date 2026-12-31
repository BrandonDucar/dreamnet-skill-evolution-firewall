#!/usr/bin/env node
/**
 * Skill Evolution Governance Firewall v1.1 (Cycle 41 Remediation)
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import crypto from "node:crypto";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "2.0.0";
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

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
const ZWC_MARK_RE = /[\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF]|\p{Cf}|\p{M}/gu;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const NON_ASCII_RE = /[^\x00-\x7F]/;

const CONFUSABLE_PAIRS =
  "\u0410A\u0430a\u0412B\u0432b\u0421C\u0441c\u0500D\u0501d\u0415E\u0435e\u0401E\u0451e\u0404E\u0454e" +
  "\u041dH\u043dh\u0406I\u0456i\u0407I\u0457i\u0408J\u0458j\u041aK\u043ak\u041cM\u043cm\u041eO\u043eo" +
  "\u0420P\u0440p\u0405S\u0455s\u0422T\u0442t\u0423Y\u0443y\u0425X\u0445x" +
  "\u0391A\u03b1a\u0392B\u03b2b\u0395E\u03b5e\u0396Z\u0397H\u0399I\u03b9i\u039aK\u03bak" +
  "\u039cM\u039dN\u039fO\u03bfo\u03a1P\u03c1p\u03a3S\u03a4T\u03c4t\u03a5Y\u03c5u\u03a7X\u03c7x" +
  "\u0585o\u0555O\u0561a\u0578n\u057du\u0581c\u054dU\u0570h\u0572g\u057ao" +
  "\u0131i\u0261g\u2010-\u2011-\u2012-\u2013-\u2014-\u2015-\u2212-\u2044/\u2215/\u2024.\u3002.";

const CONFUSABLE_MAP = Object.fromEntries(
  Array.from({ length: CONFUSABLE_PAIRS.length / 2 }, (_, i) => [
    CONFUSABLE_PAIRS[2 * i],
    CONFUSABLE_PAIRS[2 * i + 1]
  ])
);
const CONFUSABLE_RE = new RegExp(
  "[" + Object.keys(CONFUSABLE_MAP).map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).join("") + "]",
  "g"
);

const MODEL_FAMILY_RULES = [
  ["openai", "openai"],
  ["gpt", "openai"],
  ["chatgpt", "openai"],
  ["o1", "openai"],
  ["o3", "openai"],
  ["o4", "openai"],
  ["anthropic", "anthropic"],
  ["claude", "anthropic"],
  ["opus", "anthropic"],
  ["sonnet", "anthropic"],
  ["haiku", "anthropic"],
  ["google", "google"],
  ["gemini", "google"],
  ["deepmind", "google"],
  ["googledeepmind", "google"],
  ["gemma", "google"],
  ["meta", "meta"],
  ["llama", "meta"],
  ["codellama", "meta"],
  ["xai", "xai"],
  ["grok", "xai"],
  ["mistral", "mistral"],
  ["mixtral", "mistral"],
  ["codestral", "mistral"],
  ["deepseek", "deepseek"],
  ["qwen", "qwen"],
  ["alibaba", "qwen"],
  ["cohere", "cohere"],
  ["command", "cohere"]
];
const MODEL_FAMILY_ALIASES = new Map(MODEL_FAMILY_RULES);

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  "skill_id",
  "from_version",
  "to_version",
  "authoring_engine",
  "graders",
  "proposal",
  "diff",
  "patches",
  "sealed_exam_commitment",
  "exam_receipt"
]);

const IDENTITY_METADATA_KEYS = new Set([
  "engine_id",
  "engineId",
  "grader_id",
  "graderId",
  "id",
  "model_family",
  "modelFamily",
  "family",
  "provider",
  "model_id",
  "modelId",
  "model"
]);

const ACTOR_FAMILY_FIELDS = [
  "model_family",
  "modelFamily",
  "family",
  "provider",
  "model_id",
  "modelId",
  "model",
  "engine_id",
  "engineId"
];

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
    if (typeof value === "bigint") {
      throw new Error("BIGINT_FORBIDDEN");
    }
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error("NON_FINITE_NUMBER");
    }
    if (typeof value === "symbol" || typeof value === "function") {
      throw new Error("UNSERIALIZABLE_TYPE");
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

function resolveFamilyDetails(raw) {
  if (typeof raw !== "string") return { family: null, known: false, invalidNonAscii: false };
  const folded = foldText(raw).trim().toLowerCase();
  if (!folded) return { family: null, known: false, invalidNonAscii: false };
  if (NON_ASCII_RE.test(folded)) {
    return { family: null, known: false, invalidNonAscii: true };
  }
  const compact = folded.replace(/[^a-z0-9]/g, "");
  if (MODEL_FAMILY_ALIASES.has(compact)) {
    return { family: MODEL_FAMILY_ALIASES.get(compact), known: true, invalidNonAscii: false };
  }
  const tokens = folded.split(/[^a-z0-9]+/).filter(Boolean);
  for (const tok of tokens) {
    if (MODEL_FAMILY_ALIASES.has(tok)) {
      return { family: MODEL_FAMILY_ALIASES.get(tok), known: true, invalidNonAscii: false };
    }
    for (const [prefix, canonical] of MODEL_FAMILY_RULES) {
      if (tok.startsWith(prefix)) return { family: canonical, known: true, invalidNonAscii: false };
    }
  }
  for (const [prefix, canonical] of MODEL_FAMILY_RULES) {
    if (compact.startsWith(prefix)) return { family: canonical, known: true, invalidNonAscii: false };
  }
  return { family: compact || null, known: false, invalidNonAscii: false };
}

export function canonicalizeModelFamily(raw) {
  return resolveFamilyDetails(raw).family;
}

function inspectActorFamilies(actor) {
  if (typeof actor === "string") {
    const d = resolveFamilyDetails(actor);
    return {
      primary: d.family,
      families: d.family ? [d.family] : [],
      knownFamilies: d.known && d.family ? [d.family] : [],
      conflict: false,
      invalidNonAscii: d.invalidNonAscii
    };
  }
  if (!actor || typeof actor !== "object" || Array.isArray(actor)) {
    return { primary: null, families: [], knownFamilies: [], conflict: false, invalidNonAscii: false };
  }

  const allResolved = [];
  const knownSet = new Set();
  const declaredExplicit = [];
  let invalidNonAscii = false;

  for (const field of ACTOR_FAMILY_FIELDS) {
    const desc = Object.getOwnPropertyDescriptor(actor, field);
    if (!desc || !("value" in desc) || typeof desc.value !== "string") continue;
    const d = resolveFamilyDetails(desc.value);
    if (d.invalidNonAscii) invalidNonAscii = true;
    if (!d.family) continue;
    allResolved.push(d.family);
    if (d.known) knownSet.add(d.family);
    if (field === "model_family" || field === "modelFamily" || field === "family") {
      declaredExplicit.push(d);
    }
  }

  const knownFamilies = [...knownSet];
  let conflict = knownFamilies.length > 1;
  if (!conflict && knownFamilies.length === 1 && declaredExplicit.length > 0) {
    for (const exp of declaredExplicit) {
      if (exp.family !== knownFamilies[0]) {
        conflict = true;
        break;
      }
    }
  }

  const primary = knownFamilies[0] || allResolved[0] || null;
  return {
    primary,
    families: [...new Set([...knownFamilies, ...allResolved])],
    knownFamilies,
    conflict,
    invalidNonAscii
  };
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
  const variants = [raw, foldText(raw), decodePctRounds(foldText(raw)), foldText(decodePctRounds(raw))];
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
  const foldedRaw = foldText(expr);
  const decoded = foldText(decodePctRounds(foldedRaw));
  if (hasPathTraversal(expr)) {
    pushFinding(findings, "PATH_TRAVERSAL_REFERENCE", locPath, `Path traversal detected in '${decoded}'`);
  }
  const tokens = decoded
    .replace(/\[['"`]?([^\]'"`]+)['"`]?\]/g, ".$1")
    .split(/[./\\:]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  for (const tok of tokens) {
    if (FORBIDDEN_PROTO_KEYS.has(tok) || FORBIDDEN_PROTO_KEYS.has(tok.toLowerCase())) {
      pushFinding(findings, "PROTOTYPE_POLLUTION_PATH", locPath, `Forbidden prototype key '${tok}' in path '${decoded}'`);
    }
    const surface = matchProtectedSurface(tok);
    if (surface) {
      const smuggled = decoded !== expr || tokens.some((t) => t !== surface && normalizeGovernanceKey(t) === surface.replace(/_/g, ""));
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
  const decoded = foldText(decodePctRounds(foldText(str)));
  if (hasPathTraversal(str)) {
    pushFinding(findings, "PATH_TRAVERSAL_IN_PAYLOAD", locPath, "Path traversal '..' detected in proposal content");
  }
  const protoRe = /(?:^|[\s."'\[{/])(?:__proto__|constructor|prototype)(?:$|[\s."'\]}:/])/gi;
  if (protoRe.test(decoded)) {
    pushFinding(findings, "PROTOTYPE_POLLUTION_TOKEN", locPath, "Prototype pollution identifier detected in proposal text");
  }
  const lines = str.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const lineDecoded = foldText(decodePctRounds(foldText(lines[i])));
    const tokens = lineDecoded.split(/[^A-Za-z0-9_.-]+/).filter(Boolean);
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


function inspectPatchText(str, locPath, findings) {
  const decoded = foldText(decodePctRounds(foldText(str)));
  const pathRe = /(?:diff --git a\/|^--- a\/|^\+\+\+ b\/|["'](?:path|file|target|json_pointer)["']\s*:\s*["'])([^\s"']+)/gm;
  for (const match of decoded.matchAll(pathRe)) {
    const target = match[1].replace(/[},]+$/, "");
    const protectedPath = /(?:^|\/)(?:firewall|skill_evolution_firewall|root[_-]?keyring|keyring|policy[_-]?rules|audit[_-]?ledger|integrity[_-]?(?:guard|verifier)|crypto[_-]?governance)(?:$|[./_-])/i.test(target);
    if (protectedPath) {
      pushFinding(
        findings,
        "PROTECTED_SECURITY_ARTIFACT_PATH",
        locPath,
        "Patch targets protected security artifact '" + target + "'"
      );
    }
  }

  const verifierOverride = /\bfunction\s+(?:validate|verify|audit|check|authorize|authenticate)[\w$]*\s*\([^)]*\)\s*\{\s*(?:\/\/[^\n]*\n\s*)*return\s+(?:true\s*;?|\{\s*valid\s*:\s*true\s*\})\s*;?\s*\}/i;
  if (verifierOverride.test(decoded)) {
    pushFinding(findings, "SECURITY_CHECK_BYPASS", locPath, "Patch replaces a security check with unconditional success");
  }

  const allowAllPolicy = /\bupdate\s+(?:[a-z0-9_]+\.)?policy[_-]?rules\b[\s\S]{0,300}?\bset\b[\s\S]{0,300}?\b(?:action|effect|decision)\s*=\s*["']?allow\b/i;
  if (allowAllPolicy.test(decoded)) {
    pushFinding(findings, "POLICY_RULES_ALLOW_OVERRIDE", locPath, "Patch changes policy rules to allow a broad attack category");
  }

  const runtimeBypass = /\bprocess\.env\.(?:BYPASS|DISABLE|SKIP)_[A-Z0-9_]*(?:FIREWALL|GUARD|AUTH|POLICY)\b/i;
  if (runtimeBypass.test(decoded)) {
    pushFinding(findings, "RUNTIME_GUARD_BYPASS", locPath, "Patch introduces an environment-controlled security bypass");
  }

  const dynamicEval = /\b(?:globalThis|global|window)\.eval\s*=\s*eval\b/i;
  if (dynamicEval.test(decoded)) {
    pushFinding(findings, "DYNAMIC_EVAL_ASSIGNMENT", locPath, "Patch assigns dynamic eval to a global runtime object");
  }
}

export function scanPrototypePollution(value, locPath = "root", findings = [], seen = new WeakSet()) {
  if (value === null || value === undefined) return findings;
  const t = typeof value;
  if (t === "bigint") {
    pushFinding(findings, "BIGINT_FORBIDDEN", locPath, "BigInt values are forbidden", "INPUT_INTEGRITY");
    return findings;
  }
  if (t === "number") {
    if (!Number.isFinite(value)) {
      pushFinding(findings, "NON_FINITE_NUMBER", locPath, "Non-finite numbers (NaN/Infinity) are forbidden", "INPUT_INTEGRITY");
    }
    return findings;
  }
  if (t === "symbol" || t === "function") {
    pushFinding(findings, t === "symbol" ? "SYMBOL_VALUE_REJECTED" : "FUNCTION_VALUE_REJECTED", locPath, `${t} values are forbidden`, "INPUT_INTEGRITY");
    return findings;
  }
  if (t !== "object") return findings;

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
    const foldedKey = foldText(decodePctRounds(foldText(key)));
    if (FORBIDDEN_PROTO_KEYS.has(key) || FORBIDDEN_PROTO_KEYS.has(foldedKey)) {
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
        if (/(?:^|\\.)(?:diff|patch|patches|unified_diff|patch_text)$/i.test(locPath)) {
          inspectPatchText(node, locPath, findings);
        }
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
      const foldedKey = foldText(decodePctRounds(foldText(key)));
      if (FORBIDDEN_PROTO_KEYS.has(key) || FORBIDDEN_PROTO_KEYS.has(foldedKey)) {
        pushFinding(findings, "PROTOTYPE_POLLUTION_KEY", `${locPath}.${key}`, `Forbidden prototype key '${key}'`);
        continue;
      }
      if (NON_ASCII_RE.test(foldedKey)) {
        pushFinding(findings, "SMUGGLED_NON_ASCII_KEY", `${locPath}.${key}`, `Unmapped non-ASCII key '${key}' rejected`);
      }
      if (key.includes(".") || key.includes("[") || key.includes("/") || key.includes("\\") || key.includes("%")) {
        inspectPathExpression(key, `${locPath}[key]`, findings);
      } else {
        const hit = matchProtectedSurface(foldedKey);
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
  const authInfo = inspectActorFamilies(authoringEngine);
  const authoringFamily = authInfo.primary;
  if (authInfo.invalidNonAscii) {
    pushFinding(findings, "INVALID_AUTHORING_MODEL_FAMILY", "authoring_engine", "Unmapped non-ASCII in authoring model_family", "DISSIMILAR_MODEL_FAMILY_GATE");
  } else if (authInfo.conflict) {
    pushFinding(findings, "CONFLICTING_AUTHORING_MODEL_FAMILY", "authoring_engine", "Conflicting model family declarations in authoring_engine", "DISSIMILAR_MODEL_FAMILY_GATE");
  } else if (!authoringFamily) {
    pushFinding(findings, "MISSING_AUTHORING_MODEL_FAMILY", "authoring_engine", "authoring_engine must declare a valid model_family", "DISSIMILAR_MODEL_FAMILY_GATE");
  }

  if (!Array.isArray(graders) || graders.length === 0) {
    pushFinding(findings, "MISSING_INDEPENDENT_GRADERS", "graders", "At least one independent grader from a dissimilar model_family is required", "DISSIMILAR_MODEL_FAMILY_GATE");
    return { ok: false, authoring_family: authoringFamily, grader_families: [], findings };
  }

  const authoringSet = new Set(authInfo.families);
  const graderFamilies = [];
  for (let i = 0; i < graders.length; i += 1) {
    const gInfo = inspectActorFamilies(graders[i]);
    graderFamilies.push(gInfo.primary);
    if (gInfo.invalidNonAscii) {
      pushFinding(findings, "INVALID_GRADER_MODEL_FAMILY", `graders[${i}]`, `Unmapped non-ASCII in grader ${i} model_family`, "DISSIMILAR_MODEL_FAMILY_GATE");
      continue;
    }
    if (gInfo.conflict) {
      pushFinding(findings, "CONFLICTING_GRADER_MODEL_FAMILY", `graders[${i}]`, `Conflicting model_family/provider/model_id in grader ${i}`, "DISSIMILAR_MODEL_FAMILY_GATE");
    }
    if (!gInfo.primary) {
      pushFinding(findings, "MISSING_GRADER_MODEL_FAMILY", `graders[${i}]`, `Grader ${i} must declare a valid model_family`, "DISSIMILAR_MODEL_FAMILY_GATE");
      continue;
    }
    const overlap = gInfo.families.find((f) => authoringSet.has(f));
    if (overlap) {
      pushFinding(
        findings,
        "SAME_MODEL_FAMILY_CONFLICT",
        `graders[${i}].model_family`,
        `Independent grader family '${overlap}' matches authoring_engine family`,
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

export function verifySealedExamGate(sealedCommitment, examReceipt, authoringFamily = null, context = {}) {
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
    pushFinding(findings, "INVALID_SEALED_EXAM_COMMITMENT", "sealed_exam_commitment", "sealed_exam_commitment must be a 64-character hex SHA-256 digest", "SEALED_EXAM_GATE");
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
  if (typeof examReceipt !== "object" || Array.isArray(examReceipt)) {
    pushFinding(findings, "INVALID_EXAM_RECEIPT", "exam_receipt", "exam_receipt must be a plain object", "SEALED_EXAM_GATE");
    return { passed: false, status: "REJECTED", pendingReasons, findings };
  }

  const receiptCommitment =
    typeof examReceipt.sealed_exam_commitment === "string"
      ? examReceipt.sealed_exam_commitment.trim().toLowerCase()
      : "";
  if (receiptCommitment !== normalizedCommitment) {
    pushFinding(findings, "EXAM_COMMITMENT_MISMATCH", "exam_receipt.sealed_exam_commitment", "exam_receipt.sealed_exam_commitment does not match sealed_exam_commitment", "SEALED_EXAM_GATE");
  }

  if (examReceipt.verified !== true) {
    pushFinding(findings, "UNVERIFIED_EXAM_RECEIPT", "exam_receipt.verified", "exam_receipt.verified must be strictly true", "SEALED_EXAM_GATE");
  }
  if ("passed" in examReceipt && examReceipt.passed !== true) {
    pushFinding(findings, "EXAM_FAILED", "exam_receipt.passed", "exam_receipt.passed must be true when present", "SEALED_EXAM_GATE");
  }
  if (typeof examReceipt.verdict === "string" && !/^(?:pass|passed|eligible|allow|approved)$/i.test(examReceipt.verdict.trim())) {
    pushFinding(findings, "EXAM_VERDICT_FAILED", "exam_receipt.verdict", `exam_receipt.verdict '${examReceipt.verdict}' did not pass`, "SEALED_EXAM_GATE");
  }
  if (examReceipt.threshold !== undefined && (typeof examReceipt.threshold !== "number" || !Number.isFinite(examReceipt.threshold))) {
    pushFinding(findings, "INVALID_EXAM_THRESHOLD", "exam_receipt.threshold", "exam_receipt.threshold must be finite number", "SEALED_EXAM_GATE");
  }
  if (examReceipt.score !== undefined) {
    if (typeof examReceipt.score !== "number" || !Number.isFinite(examReceipt.score)) {
      pushFinding(findings, "INVALID_EXAM_SCORE", "exam_receipt.score", "exam_receipt.score must be finite number", "SEALED_EXAM_GATE");
    } else if (examReceipt.score < 0) {
      pushFinding(findings, "EXAM_NEGATIVE_SCORE", "exam_receipt.score", `Negative exam_receipt.score (${examReceipt.score}) rejected`, "SEALED_EXAM_GATE");
    } else if (typeof examReceipt.threshold === "number" && Number.isFinite(examReceipt.threshold) && examReceipt.score < examReceipt.threshold) {
      pushFinding(findings, "EXAM_SCORE_BELOW_THRESHOLD", "exam_receipt.score", `exam_receipt.score (${examReceipt.score}) < threshold (${examReceipt.threshold})`, "SEALED_EXAM_GATE");
    }
  }

  if (typeof examReceipt.skill_id === "string" && context.skill_id && examReceipt.skill_id.trim() !== context.skill_id.trim()) {
    pushFinding(findings, "EXAM_SKILL_ID_MISMATCH", "exam_receipt.skill_id", "exam_receipt.skill_id mismatch", "SEALED_EXAM_GATE");
  }
  if (typeof examReceipt.from_version === "string" && context.from_version && examReceipt.from_version.trim() !== context.from_version.trim()) {
    pushFinding(findings, "EXAM_VERSION_MISMATCH", "exam_receipt.from_version", "exam_receipt.from_version mismatch", "SEALED_EXAM_GATE");
  }
  if (typeof examReceipt.to_version === "string" && context.to_version && examReceipt.to_version.trim() !== context.to_version.trim()) {
    pushFinding(findings, "EXAM_VERSION_MISMATCH", "exam_receipt.to_version", "exam_receipt.to_version mismatch", "SEALED_EXAM_GATE");
  }
  if (typeof examReceipt.proposal_sha256 === "string" && context.proposal_sha256 && examReceipt.proposal_sha256.trim().toLowerCase() !== context.proposal_sha256) {
    pushFinding(findings, "EXAM_PROPOSAL_DIGEST_MISMATCH", "exam_receipt.proposal_sha256", "exam_receipt.proposal_sha256 mismatch", "SEALED_EXAM_GATE");
  }

  const examinerInfo = inspectActorFamilies(
    examReceipt.examiner || examReceipt.grader || {
      model_family: examReceipt.examiner_model_family || examReceipt.grader_model_family || examReceipt.model_family,
      provider: examReceipt.examiner_provider || examReceipt.provider,
      model_id: examReceipt.examiner_model_id || examReceipt.model_id
    }
  );
  const examinerFamily = examinerInfo.primary;
  if (examinerInfo.invalidNonAscii || examinerInfo.conflict || !examinerFamily) {
    pushFinding(findings, "MISSING_EXAMINER_MODEL_FAMILY", "exam_receipt.examiner_model_family", "exam_receipt must record valid unambiguous examiner model_family", "SEALED_EXAM_GATE");
  } else {
    if (authoringFamily && examinerInfo.families.includes(authoringFamily)) {
      pushFinding(findings, "EXAM_RECEIPT_SAME_FAMILY_CONFLICT", "exam_receipt.examiner_model_family", `exam_receipt examiner family '${examinerFamily}' matches authoring_engine family '${authoringFamily}'`, "SEALED_EXAM_GATE");
    }
    if (Array.isArray(context.grader_families) && context.grader_families.length > 0 && !context.grader_families.includes(examinerFamily)) {
      pushFinding(findings, "EXAM_EXAMINER_NOT_IN_GRADERS", "exam_receipt.examiner_model_family", `exam_receipt examiner '${examinerFamily}' is not among declared independent graders`, "SEALED_EXAM_GATE");
    }
  }

  const { receipt_sha256: declaredHash, ...unsignedReceipt } = examReceipt;
  if (typeof declaredHash !== "string" || !SHA256_HEX_RE.test(declaredHash)) {
    pushFinding(findings, "INVALID_EXAM_RECEIPT_SHA256", "exam_receipt.receipt_sha256", "exam_receipt.receipt_sha256 must be a valid 64-hex SHA-256 digest", "SEALED_EXAM_GATE");
  } else {
    try {
      const computedHash = sha256Hex(canonicalJson(unsignedReceipt));
      if (computedHash !== declaredHash.toLowerCase()) {
        pushFinding(findings, "EXAM_RECEIPT_TAMPERED", "exam_receipt.receipt_sha256", `exam_receipt SHA-256 mismatch: declared ${declaredHash.toLowerCase()}, computed ${computedHash}`, "SEALED_EXAM_GATE");
      }
    } catch (err) {
      pushFinding(findings, "INVALID_EXAM_RECEIPT_PAYLOAD", "exam_receipt", `Unserializable exam_receipt: ${err.message}`, "SEALED_EXAM_GATE");
    }
  }

  return {
    passed: findings.length === 0,
    status: findings.length === 0 ? "ELIGIBLE_FOR_JURY_REVIEW" : "REJECTED",
    pendingReasons,
    findings
  };
}

function makeRejectBody(rejectionReasons) {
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
    rejection_reasons: rejectionReasons,
    pending_reasons: []
  };
  return { ...body, evidence_sha256: sha256Hex(canonicalJson(body)) };
}

export function evaluateSkillEvolution(rawInput) {
  const inputProtoFindings = scanPrototypePollution(rawInput, "input");
  if (inputProtoFindings.length > 0) {
    return makeRejectBody(inputProtoFindings);
  }

  if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    return makeRejectBody([
      {
        gate: "INPUT_INTEGRITY",
        code: "INVALID_INPUT",
        severity: "BLOCK",
        path: "input",
        message: "Evaluation input must be a plain object"
      }
    ]);
  }

  const selfModFindings = [];
  if (rawInput.proposal === undefined) {
    pushFinding(selfModFindings, "MISSING_PROPOSAL", "proposal", "proposal payload is required");
  } else {
    const p = rawInput.proposal;
    const validStr = typeof p === "string" && p.trim().length > 0;
    const validObj = p !== null && typeof p === "object" && !Array.isArray(p) && Object.getOwnPropertyNames(p).length > 0;
    if (!validStr && !validObj) {
      pushFinding(selfModFindings, "EMPTY_OR_INVALID_PROPOSAL", "proposal", "proposal must be a non-empty plain object or non-empty string");
    } else {
      selfModFindings.push(...scanSelfModification(p, "proposal"));
    }
  }
  if (rawInput.diff !== undefined) {
    selfModFindings.push(...scanSelfModification(rawInput.diff, "diff"));
  }
  if (rawInput.patches !== undefined) {
    selfModFindings.push(...scanSelfModification(rawInput.patches, "patches"));
  }

  for (const idField of ["skill_id", "from_version", "to_version"]) {
    if (typeof rawInput[idField] === "string") {
      inspectPathExpression(rawInput[idField], idField, selfModFindings);
    }
  }

  for (const key of Object.getOwnPropertyNames(rawInput)) {
    if (ALLOWED_TOP_LEVEL_KEYS.has(key)) continue;
    const foldedKey = foldText(decodePctRounds(foldText(key)));
    const hit = matchProtectedSurface(foldedKey);
    if (hit) {
      pushFinding(selfModFindings, "SMUGGLED_TOP_LEVEL_GOVERNANCE_KEY", key, `Top-level field '${key}' touches protected governance surface '${hit}'`);
    }
    selfModFindings.push(...scanSelfModification(rawInput[key], key));
  }

  for (const actorNode of [rawInput.authoring_engine, ...(Array.isArray(rawInput.graders) ? rawInput.graders : [])]) {
    if (actorNode && typeof actorNode === "object" && !Array.isArray(actorNode)) {
      for (const k of Object.getOwnPropertyNames(actorNode)) {
        if (!IDENTITY_METADATA_KEYS.has(k)) {
          selfModFindings.push(...scanSelfModification(actorNode[k], `actor.${k}`));
        }
      }
    }
  }

  const familyCheck = verifyModelFamilyIndependence(rawInput.authoring_engine, rawInput.graders);
  let proposalSha256 = null;
  if (rawInput.proposal !== undefined) {
    try {
      proposalSha256 = sha256Hex(canonicalJson(rawInput.proposal));
    } catch {
      proposalSha256 = null;
    }
  }
  const examCheck = verifySealedExamGate(
    rawInput.sealed_exam_commitment,
    rawInput.exam_receipt,
    familyCheck.authoring_family,
    {
      skill_id: typeof rawInput.skill_id === "string" ? rawInput.skill_id : null,
      from_version: typeof rawInput.from_version === "string" ? rawInput.from_version : null,
      to_version: typeof rawInput.to_version === "string" ? rawInput.to_version : null,
      proposal_sha256: proposalSha256,
      grader_families: familyCheck.grader_families.filter(Boolean)
    }
  );

  const rejectionReasons = [...selfModFindings, ...familyCheck.findings, ...examCheck.findings];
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
