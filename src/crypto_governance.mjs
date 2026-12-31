/**
 * Cryptographic Governance & Ed25519 Signed Approval Gate v2.0
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import crypto from "node:crypto";
import { types as utilTypes } from "node:util";
import { canonicalizeModelFamily } from "./skill_evolution_firewall.mjs";

export const CRYPTO_MODULE_VERSION = "2.0.0";
export const SIGNED_APPROVAL_SCHEMA = "dreamnet.signed_approval.v1";
export const KEYRING_SCHEMA = "dreamnet.trusted_keyring.v1";
export const VERIFICATION_SCHEMA = "dreamnet.signed_approval_verification.v1";
export const AUTHORITY_GRANTED = false;
export const SELF_CERTIFICATION_FORBIDDEN = true;
export const PRICING = null;
export const APPEAL_ROUTE = "SUPER_THREAD_FISH_JURY";
export const MAX_FUTURE_SKEW_MS = 60_000;

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const IGNORED_PROPOSAL_GRADER_FIELDS = Object.freeze([
  "grader_family",
  "graderFamily",
  "grader_model",
  "graderModel",
  "grader_key_id",
  "graderKeyId"
]);

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function scanForbiddenKeys(value, basePath = "input", seen = new WeakSet(), findings = []) {
  if (value === null || value === undefined || typeof value !== "object") {
    return findings;
  }
  if (utilTypes.isProxy(value)) {
    findings.push({
      code: "PROXY_OBJECT_REJECTED",
      path: basePath,
      message: "Proxy objects are forbidden"
    });
    return findings;
  }
  if (seen.has(value)) {
    findings.push({
      code: "CIRCULAR_OBJECT_REJECTED",
      path: basePath,
      message: "Circular references are forbidden"
    });
    return findings;
  }
  seen.add(value);

  const ownNames = Object.getOwnPropertyNames(value);
  for (const key of ownNames) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      findings.push({
        code: "PROTOTYPE_POLLUTION_KEY",
        path: `${basePath}.${key}`,
        message: `Forbidden key "${key}" rejected`
      });
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc) continue;
    if (typeof desc.get === "function" || typeof desc.set === "function") {
      findings.push({
        code: "ACCESSOR_PROPERTY_REJECTED",
        path: `${basePath}.${key}`,
        message: "Getter/setter accessor properties are forbidden"
      });
      continue;
    }
    if (Array.isArray(value) && key === "length") continue;
    scanForbiddenKeys(desc.value, `${basePath}.${key}`, seen, findings);
  }
  return findings;
}

function assertNoForbiddenKeys(value, label) {
  const findings = scanForbiddenKeys(value, label);
  if (findings.length > 0) {
    const first = findings[0];
    const err = new Error(`${first.code}: ${first.message} (${first.path})`);
    err.code = first.code;
    err.findings = findings;
    throw err;
  }
}

/**
 * Recursive sorted-key canonical JSON serializer.
 * Never uses Array replacer; rejects prototype-pollution keys, Proxies,
 * circular references, BigInt, non-finite numbers, symbols, and functions.
 */
export function stableStringify(value, seen = new WeakSet()) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean" || t === "string") {
    return JSON.stringify(value);
  }
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("NON_FINITE_NUMBER: Cannot canonically serialize non-finite number");
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (t === "bigint") {
    throw new Error("BIGINT_FORBIDDEN: Cannot canonically serialize BigInt");
  }
  if (t === "symbol" || t === "function" || t === "undefined") {
    throw new Error(`UNSERIALIZABLE_TYPE: Cannot canonically serialize ${t}`);
  }
  if (utilTypes.isProxy(value)) {
    throw new Error("PROXY_OBJECT_REJECTED: Proxy objects are forbidden");
  }
  if (seen.has(value)) {
    throw new Error("CIRCULAR_OBJECT_REJECTED: Circular references are forbidden");
  }

  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (const name of Object.getOwnPropertyNames(value)) {
        if (FORBIDDEN_PROTO_KEYS.has(name)) {
          throw new Error(`PROTOTYPE_POLLUTION_KEY: Forbidden key "${name}" rejected`);
        }
      }
      const items = value.map((item) => (item === undefined ? "null" : stableStringify(item, seen)));
      return `[${items.join(",")}]`;
    }

    const ownNames = Object.getOwnPropertyNames(value);
    for (const key of ownNames) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        throw new Error(`PROTOTYPE_POLLUTION_KEY: Forbidden key "${key}" rejected`);
      }
    }

    const keys = Object.keys(value)
      .filter((key) => {
        const desc = Object.getOwnPropertyDescriptor(value, key);
        if (!desc) return false;
        if (typeof desc.get === "function" || typeof desc.set === "function") {
          throw new Error(`ACCESSOR_PROPERTY_REJECTED: Accessor on "${key}" is forbidden`);
        }
        return desc.value !== undefined;
      })
      .sort();

    const parts = keys.map((key) => `${JSON.stringify(key)}:${stableStringify(value[key], seen)}`);
    return `{${parts.join(",")}}`;
  } finally {
    seen.delete(value);
  }
}

export function sha256Hex(value) {
  let payload;
  if (typeof value === "string" || Buffer.isBuffer(value) || ArrayBuffer.isView(value)) {
    payload = value;
  } else {
    payload = stableStringify(value);
  }
  return crypto.createHash("sha256").update(payload).digest("hex");
}

function parseEd25519PublicKey(publicKeyPem) {
  if (typeof publicKeyPem !== "string" || publicKeyPem.trim().length === 0) {
    throw new Error("INVALID_PUBLIC_KEY: publicKeyPem must be a non-empty string");
  }
  const keyObj = crypto.createPublicKey(publicKeyPem);
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error("INVALID_KEY_TYPE: Expected an Ed25519 public key");
  }
  return keyObj;
}

function parseEd25519PrivateKey(privateKeyPem) {
  if (typeof privateKeyPem !== "string" || privateKeyPem.trim().length === 0) {
    throw new Error("INVALID_PRIVATE_KEY: privateKeyPem must be a non-empty string");
  }
  const keyObj = crypto.createPrivateKey(privateKeyPem);
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error("INVALID_KEY_TYPE: Expected an Ed25519 private key");
  }
  return keyObj;
}

function parseIsoTimestampMs(raw) {
  if (typeof raw !== "string" || raw.trim().length === 0) return null;
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) return null;
  return ms;
}

function constantTimeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) return false;
  const bufA = Buffer.from(a.toLowerCase(), "hex");
  const bufB = Buffer.from(b.toLowerCase(), "hex");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function validateKeyId(keyId, label = "keyId") {
  if (typeof keyId !== "string" || keyId.trim().length === 0) {
    throw new Error(`INVALID_KEY_ID: ${label} must be a non-empty string`);
  }
  if (FORBIDDEN_PROTO_KEYS.has(keyId)) {
    throw new Error(`PROTOTYPE_POLLUTION_KEY: Forbidden ${label} "${keyId}"`);
  }
  return keyId;
}

function validateFamily(family, label = "family") {
  if (typeof family !== "string" || family.trim().length === 0) {
    throw new Error(`INVALID_FAMILY: ${label} must be a non-empty string`);
  }
  const canonical = canonicalizeModelFamily(family);
  if (!canonical) {
    throw new Error(`INVALID_FAMILY: ${label} could not be canonicalized`);
  }
  return canonical;
}

function buildCanonicalApprovalPayload({
  proposal_sha256,
  proposal_version,
  author_key_id,
  grader_key_id,
  decision,
  issued_at,
  expires_at,
  nonce
}) {
  return {
    schema: SIGNED_APPROVAL_SCHEMA,
    proposal_sha256,
    proposal_version,
    author_key_id,
    grader_key_id,
    decision,
    issued_at,
    expires_at,
    nonce
  };
}

/**
 * Generates a real Ed25519 grader key pair dynamically using node:crypto.
 */
export function generateGraderKeyPair({ keyId, family } = {}) {
  const validKeyId = validateKeyId(keyId);
  const validFamily = validateFamily(family);
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
  return {
    keyId: validKeyId,
    family: validFamily,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey
  };
}

/**
 * Builds a JSON-serializable trusted keyring registry:
 * { schema, keys: { [keyId]: { publicKeyPem, family, revoked: false } }, ... }
 */
export function createTrustedKeyring(entries = []) {
  const normalizedKeys = {};
  const list = [];

  if (entries instanceof Map) {
    for (const [mapKey, entry] of entries.entries()) {
      if (!isPlainObject(entry)) {
        throw new Error("INVALID_KEYRING_ENTRY: Entry must be a plain object");
      }
      assertNoForbiddenKeys(entry, `entries.${String(mapKey)}`);
      list.push({ ...entry, keyId: entry.keyId ?? mapKey });
    }
  } else if (Array.isArray(entries)) {
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!isPlainObject(entry)) {
        throw new Error(`INVALID_KEYRING_ENTRY: Entry at index ${i} must be a plain object`);
      }
      assertNoForbiddenKeys(entry, `entries[${i}]`);
      list.push(entry);
    }
  } else if (isPlainObject(entries)) {
    assertNoForbiddenKeys(entries, "entries");
    const sourceMap = Object.prototype.hasOwnProperty.call(entries, "keys") && isPlainObject(entries.keys)
      ? entries.keys
      : entries;
    for (const keyId of Object.keys(sourceMap)) {
      const entry = sourceMap[keyId];
      if (!isPlainObject(entry)) {
        throw new Error(`INVALID_KEYRING_ENTRY: Entry "${keyId}" must be a plain object`);
      }
      list.push({ ...entry, keyId: entry.keyId ?? keyId });
    }
  } else {
    throw new Error("INVALID_KEYRING_ENTRIES: Expected array, Map, or plain object");
  }

  for (const entry of list) {
    const keyId = validateKeyId(entry.keyId);
    if (Object.prototype.hasOwnProperty.call(normalizedKeys, keyId)) {
      throw new Error(`DUPLICATE_KEY_ID: Duplicate keyId "${keyId}" in keyring`);
    }
    const family = validateFamily(entry.family);
    parseEd25519PublicKey(entry.publicKeyPem);
    const revoked = entry.revoked === undefined ? false : entry.revoked;
    if (typeof revoked !== "boolean") {
      throw new Error(`INVALID_REVOCATION_FLAG: revoked for "${keyId}" must be boolean`);
    }
    const record = {
      publicKeyPem: entry.publicKeyPem,
      family,
      revoked
    };
    if (revoked) {
      if (typeof entry.revoked_reason === "string" && entry.revoked_reason.trim()) {
        record.revoked_reason = entry.revoked_reason.trim();
      } else if (typeof entry.reason === "string" && entry.reason.trim()) {
        record.revoked_reason = entry.reason.trim();
      }
      if (typeof entry.revoked_at === "string" && entry.revoked_at.trim()) {
        record.revoked_at = entry.revoked_at.trim();
      }
    }
    normalizedKeys[keyId] = record;
  }

  return {
    schema: KEYRING_SCHEMA,
    keys: normalizedKeys,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    pricing: PRICING
  };
}

export function serializeKeyring(keyring) {
  assertNoForbiddenKeys(keyring, "keyring");
  if (!isPlainObject(keyring) || !isPlainObject(keyring.keys)) {
    throw new Error("INVALID_KEYRING: keyring must be an object with a plain keys map");
  }
  return stableStringify(keyring);
}

export function loadKeyring(raw) {
  let parsed;
  if (typeof raw === "string") {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`INVALID_KEYRING_JSON: ${err.message}`);
    }
  } else {
    parsed = raw;
  }
  assertNoForbiddenKeys(parsed, "keyring");
  if (!isPlainObject(parsed) || !isPlainObject(parsed.keys)) {
    throw new Error("INVALID_KEYRING: keyring must contain a plain keys object");
  }
  return createTrustedKeyring(parsed);
}

/**
 * Revokes a grader key inside a trusted keyring (fail-closed if unknown or forbidden).
 * Mutates the entry in place and returns the keyring.
 */
export function revokeGraderKey(keyring, keyId, reason = "REVOKED") {
  assertNoForbiddenKeys(keyring, "keyring");
  if (!isPlainObject(keyring) || !isPlainObject(keyring.keys)) {
    throw new Error("INVALID_KEYRING: keyring must contain a plain keys object");
  }
  const validKeyId = validateKeyId(keyId);
  if (!Object.prototype.hasOwnProperty.call(keyring.keys, validKeyId)) {
    throw new Error(`UNKNOWN_KEY_ID: Key "${validKeyId}" not found in keyring`);
  }
  const entry = keyring.keys[validKeyId];
  if (!isPlainObject(entry)) {
    throw new Error(`INVALID_KEYRING_ENTRY: Entry "${validKeyId}" is malformed`);
  }
  entry.revoked = true;
  entry.revoked_reason = typeof reason === "string" && reason.trim().length > 0 ? reason.trim() : "REVOKED";
  entry.revoked_at = new Date().toISOString();
  return keyring;
}

/**
 * Signs an evolution approval with an Ed25519 private key.
 * Rejects self-signing (proposal.author_key_id === graderKeyPair.keyId).
 */
export function signEvolutionApproval({
  proposal,
  decision,
  graderKeyPair,
  issuedAt = new Date().toISOString(),
  expiresAt,
  nonce
} = {}) {
  if (!isPlainObject(proposal)) {
    throw new Error("INVALID_PROPOSAL: proposal must be a plain object");
  }
  assertNoForbiddenKeys(proposal, "proposal");

  if (!isPlainObject(graderKeyPair)) {
    throw new Error("INVALID_GRADER_KEYPAIR: graderKeyPair must be a plain object");
  }
  assertNoForbiddenKeys(graderKeyPair, "graderKeyPair");

  const graderKeyId = validateKeyId(graderKeyPair.keyId, "graderKeyPair.keyId");
  const privateKeyObj = parseEd25519PrivateKey(graderKeyPair.privateKeyPem);

  const authorKeyId = validateKeyId(proposal.author_key_id, "proposal.author_key_id");
  if (authorKeyId === graderKeyId) {
    const err = new Error("SELF_SIGNING_FORBIDDEN: proposal.author_key_id cannot match graderKeyPair.keyId");
    err.code = "SELF_SIGNING_FORBIDDEN";
    throw err;
  }

  if (typeof decision !== "string" || decision.trim().length === 0) {
    throw new Error("INVALID_DECISION: decision must be a non-empty string");
  }

  const issuedMs = parseIsoTimestampMs(issuedAt);
  if (issuedMs === null) {
    throw new Error("INVALID_ISSUED_AT: issuedAt must be a valid ISO timestamp string");
  }
  const issuedIso = new Date(issuedMs).toISOString();

  const resolvedExpiresAt = expiresAt ?? new Date(issuedMs + 3_600_000).toISOString();
  const expiresMs = parseIsoTimestampMs(resolvedExpiresAt);
  if (expiresMs === null) {
    throw new Error("INVALID_EXPIRES_AT: expiresAt must be a valid ISO timestamp string");
  }
  if (expiresMs <= issuedMs) {
    throw new Error("INVALID_EXPIRY_WINDOW: expiresAt must be strictly after issuedAt");
  }
  const expiresIso = new Date(expiresMs).toISOString();

  const resolvedNonce = nonce === undefined ? crypto.randomBytes(16).toString("hex") : nonce;
  if (typeof resolvedNonce !== "string" || resolvedNonce.trim().length === 0) {
    throw new Error("INVALID_NONCE: nonce must be a non-empty string");
  }

  const proposalSha256 = sha256Hex(stableStringify(proposal));
  const proposalVersion =
    typeof proposal.version === "string" && proposal.version.trim().length > 0
      ? proposal.version
      : typeof proposal.proposal_version === "string" && proposal.proposal_version.trim().length > 0
        ? proposal.proposal_version
        : "1.0.0";

  const payload = buildCanonicalApprovalPayload({
    proposal_sha256: proposalSha256,
    proposal_version: proposalVersion,
    author_key_id: authorKeyId,
    grader_key_id: graderKeyId,
    decision: decision.trim(),
    issued_at: issuedIso,
    expires_at: expiresIso,
    nonce: resolvedNonce
  });

  const messageBuf = Buffer.from(stableStringify(payload), "utf8");
  const signature = crypto.sign(null, messageBuf, privateKeyObj).toString("base64");

  return {
    ...payload,
    signature,
    signature_algorithm: "ed25519",
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    pricing: PRICING
  };
}

/**
 * Verifies a signed evolution approval fail-closed against a trusted keyring.
 * IGNORES caller-supplied proposal.grader_family / proposal.grader_model and
 * resolves grader_family ONLY from the trusted keyring.
 * Adds approval.nonce to usedNonces ONLY AFTER all checks pass.
 */
export function verifySignedEvolutionGate({
  proposal,
  approval,
  keyring,
  usedNonces = new Set(),
  nowIso = new Date().toISOString(),
  authorFamilyFromRegistry = null
} = {}) {
  const reasons = [];
  const ignoredFields = [];
  let proposalSha256 = null;
  let graderKeyId = null;
  let graderFamily = null;
  let authorKeyId = null;
  let authorFamily = null;

  const makeResult = (nonceRecorded) => ({
    schema: VERIFICATION_SCHEMA,
    ok: reasons.length === 0,
    verdict: reasons.length === 0 ? "PASS" : "BLOCK",
    reasons,
    proposal_sha256: proposalSha256,
    grader_key_id: graderKeyId,
    grader_family: graderFamily,
    author_key_id: authorKeyId,
    author_family: authorFamily,
    ignored_proposal_grader_fields: ignoredFields,
    nonce_recorded: nonceRecorded,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    pricing: PRICING,
    appeal_route: APPEAL_ROUTE
  });

  if (!(usedNonces instanceof Set)) {
    reasons.push("INVALID_NONCE_STORE");
    return makeResult(false);
  }

  // Prototype-pollution / Proxy / circular checks on all inputs first.
  const protoFindings = [
    ...scanForbiddenKeys(proposal, "proposal"),
    ...scanForbiddenKeys(approval, "approval"),
    ...scanForbiddenKeys(keyring, "keyring")
  ];
  if (protoFindings.length > 0) {
    for (const f of protoFindings) {
      if (!reasons.includes(f.code)) reasons.push(f.code);
    }
    return makeResult(false);
  }

  if (!isPlainObject(proposal)) {
    reasons.push("INVALID_PROPOSAL");
  }
  if (!isPlainObject(approval)) {
    reasons.push("INVALID_APPROVAL");
  }
  if (!isPlainObject(keyring) || !isPlainObject(keyring.keys)) {
    reasons.push("INVALID_KEYRING");
  }
  if (reasons.length > 0) {
    return makeResult(false);
  }

  // Explicitly record and ignore any caller-supplied grader metadata inside proposal.
  for (const field of IGNORED_PROPOSAL_GRADER_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(proposal, field)) {
      ignoredFields.push(field);
    }
  }

  // Validate required approval fields.
  if (approval.schema !== SIGNED_APPROVAL_SCHEMA) {
    reasons.push("INVALID_APPROVAL_SCHEMA");
  }
  if (typeof approval.signature !== "string" || approval.signature.trim().length === 0) {
    reasons.push("MISSING_SIGNATURE");
  } else if (!STRICT_BASE64_RE.test(approval.signature)) {
    reasons.push("INVALID_SIGNATURE");
  }

  if (typeof approval.proposal_sha256 !== "string" || !SHA256_HEX_RE.test(approval.proposal_sha256)) {
    reasons.push("INVALID_PROPOSAL_SHA256");
  }
  if (typeof approval.proposal_version !== "string" || approval.proposal_version.trim().length === 0) {
    reasons.push("MISSING_PROPOSAL_VERSION");
  }
  if (typeof approval.decision !== "string" || approval.decision.trim().length === 0) {
    reasons.push("MISSING_DECISION");
  }
  if (typeof approval.nonce !== "string" || approval.nonce.trim().length === 0) {
    reasons.push("MISSING_NONCE");
  }

  if (typeof approval.author_key_id !== "string" || approval.author_key_id.trim().length === 0) {
    reasons.push("MISSING_AUTHOR_KEY_ID");
  } else {
    authorKeyId = approval.author_key_id;
  }

  if (typeof approval.grader_key_id !== "string" || approval.grader_key_id.trim().length === 0) {
    reasons.push("MISSING_GRADER_KEY_ID");
  } else {
    graderKeyId = approval.grader_key_id;
  }

  // Compute canonical proposal SHA-256 and check integrity binding.
  try {
    proposalSha256 = sha256Hex(stableStringify(proposal));
  } catch {
    reasons.push("UNSERIALIZABLE_PROPOSAL");
  }

  if (proposalSha256 && typeof approval.proposal_sha256 === "string" && SHA256_HEX_RE.test(approval.proposal_sha256)) {
    if (!constantTimeHexEqual(proposalSha256, approval.proposal_sha256)) {
      reasons.push("PROPOSAL_SHA256_MISMATCH");
    }
  }

  if (typeof proposal.author_key_id !== "string" || proposal.author_key_id.trim().length === 0) {
    reasons.push("MISSING_PROPOSAL_AUTHOR_KEY_ID");
  } else if (authorKeyId && proposal.author_key_id !== authorKeyId) {
    reasons.push("AUTHOR_KEY_MISMATCH");
  }

  // Self-signing check.
  if (authorKeyId && graderKeyId && authorKeyId === graderKeyId) {
    reasons.push("SELF_SIGNING_FORBIDDEN");
  } else if (graderKeyId && typeof proposal.author_key_id === "string" && proposal.author_key_id === graderKeyId) {
    reasons.push("SELF_SIGNING_FORBIDDEN");
  }

  // Resolve grader key strictly from trusted keyring.
  let keyEntry = null;
  if (graderKeyId) {
    if (FORBIDDEN_PROTO_KEYS.has(graderKeyId) || !Object.prototype.hasOwnProperty.call(keyring.keys, graderKeyId)) {
      reasons.push("UNKNOWN_KEY_ID");
    } else {
      const candidate = keyring.keys[graderKeyId];
      if (!isPlainObject(candidate)) {
        reasons.push("INVALID_KEYRING_ENTRY");
      } else {
        keyEntry = candidate;
        if (candidate.revoked !== false) {
          reasons.push("KEY_REVOKED");
        }
        const resolvedGraderFamily = canonicalizeModelFamily(candidate.family);
        if (!resolvedGraderFamily) {
          reasons.push("INVALID_KEYRING_FAMILY");
        } else {
          graderFamily = resolvedGraderFamily;
        }
      }
    }
  }

  // Resolve author family: prefer registry parameter, then trusted keyring entry for author_key_id, then proposal.
  if (authorFamilyFromRegistry !== null && authorFamilyFromRegistry !== undefined) {
    authorFamily = canonicalizeModelFamily(authorFamilyFromRegistry);
  } else if (
    typeof proposal.author_key_id === "string" &&
    !FORBIDDEN_PROTO_KEYS.has(proposal.author_key_id) &&
    Object.prototype.hasOwnProperty.call(keyring.keys, proposal.author_key_id) &&
    isPlainObject(keyring.keys[proposal.author_key_id])
  ) {
    authorFamily = canonicalizeModelFamily(keyring.keys[proposal.author_key_id].family);
  } else {
    authorFamily = canonicalizeModelFamily(proposal.author_family);
  }

  if (!authorFamily) {
    reasons.push("MISSING_AUTHOR_FAMILY");
  }

  if (graderFamily && authorFamily && graderFamily === authorFamily) {
    reasons.push("SAME_MODEL_FAMILY");
  }

  // Verify Ed25519 signature over canonical approval payload.
  if (
    keyEntry &&
    typeof approval.signature === "string" &&
    approval.signature.trim().length > 0 &&
    STRICT_BASE64_RE.test(approval.signature) &&
    typeof approval.proposal_sha256 === "string" &&
    typeof approval.proposal_version === "string" &&
    typeof approval.author_key_id === "string" &&
    typeof approval.grader_key_id === "string" &&
    typeof approval.decision === "string" &&
    typeof approval.issued_at === "string" &&
    typeof approval.expires_at === "string" &&
    typeof approval.nonce === "string"
  ) {
    try {
      const pubKeyObj = parseEd25519PublicKey(keyEntry.publicKeyPem);
      const payload = buildCanonicalApprovalPayload({
        proposal_sha256: approval.proposal_sha256,
        proposal_version: approval.proposal_version,
        author_key_id: approval.author_key_id,
        grader_key_id: approval.grader_key_id,
        decision: approval.decision,
        issued_at: approval.issued_at,
        expires_at: approval.expires_at,
        nonce: approval.nonce
      });
      const messageBuf = Buffer.from(stableStringify(payload), "utf8");
      const sigBuf = Buffer.from(approval.signature, "base64");
      const valid = crypto.verify(null, messageBuf, pubKeyObj, sigBuf);
      if (!valid) {
        reasons.push("INVALID_SIGNATURE");
      }
    } catch {
      reasons.push("INVALID_SIGNATURE");
    }
  }

  // Time window checks (expiry + future skew > 60s).
  const nowMs = parseIsoTimestampMs(nowIso);
  const issuedMs = parseIsoTimestampMs(approval.issued_at);
  const expiresMs = parseIsoTimestampMs(approval.expires_at);

  if (nowMs === null) {
    reasons.push("INVALID_NOW_TIMESTAMP");
  }
  if (issuedMs === null) {
    reasons.push("INVALID_ISSUED_AT");
  }
  if (expiresMs === null) {
    reasons.push("INVALID_EXPIRES_AT");
  }
  if (issuedMs !== null && expiresMs !== null && expiresMs <= issuedMs) {
    reasons.push("INVALID_EXPIRY_WINDOW");
  }
  if (nowMs !== null && expiresMs !== null && nowMs >= expiresMs) {
    reasons.push("APPROVAL_EXPIRED");
  }
  if (nowMs !== null && issuedMs !== null && issuedMs - nowMs > MAX_FUTURE_SKEW_MS) {
    reasons.push("APPROVAL_FUTURE_DATED");
  }

  // Replay check.
  if (typeof approval.nonce === "string" && approval.nonce.trim().length > 0) {
    if (usedNonces.has(approval.nonce)) {
      reasons.push("REPLAYED_NONCE");
    }
  }

  // Fail closed: ONLY record nonce when EVERY check has passed.
  if (reasons.length > 0) {
    return makeResult(false);
  }

  usedNonces.add(approval.nonce);
  return makeResult(true);
}
