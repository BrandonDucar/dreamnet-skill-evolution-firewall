#!/usr/bin/env node
/**
 * Recursive Artifact Integrity & Shell Pipeline Masking Scanner v1.1 (Cycle 41 Remediation)
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "1.1.0";
export const MANIFEST_SCHEMA_VERSION = "dreamnet.recursive-artifact-manifest.v1";
export const VERIFICATION_SCHEMA_VERSION = "dreamnet.recursive-artifact-verification.v1";
export const AUTHORITY_GRANTED = false;
export const SELF_CERTIFICATION_FORBIDDEN = true;
export const APPEAL_ROUTE = "SUPER_THREAD_FISH_JURY";
export const ENTITY = "Brandon Ducar (Sole Proprietor)";
export const VALID_SYMLINK_POLICIES = Object.freeze(["deny", "within-root"]);

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const UNSAFE_FILENAME_CHAR_RE =
  /[\x00-\x1F\x7F\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\p{Cf}/u;
const STRIP_COLLISION_RE =
  /[\x00-\x1F\x7F\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\p{Cf}|\p{M}/gu;

export class IntegrityError extends Error {
  constructor(code, message, details = {}) {
    super(`${code}: ${message}`);
    this.name = "IntegrityError";
    this.code = code;
    this.details = details;
  }
}

function cmpPosix(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "bigint") {
      throw new IntegrityError("BIGINT_FORBIDDEN", "BigInt value in JSON");
    }
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new IntegrityError("NON_FINITE_NUMBER", "Non-finite number in JSON");
    }
    if (typeof value === "symbol" || typeof value === "function") {
      throw new IntegrityError("UNSERIALIZABLE_TYPE", "Unserializable type in JSON");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",") + "]";
  }
  const keys = Object.getOwnPropertyNames(value)
    .filter((k) => !FORBIDDEN_KEYS.has(k) && value[k] !== undefined)
    .sort(cmpPosix);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function isWithinRoot(targetReal, rootReal) {
  if (targetReal === rootReal) return true;
  const prefix = rootReal.endsWith(path.sep) ? rootReal : rootReal + path.sep;
  return targetReal.startsWith(prefix);
}

function sanitizeUntrustedValue(raw, rootLabel = "manifest") {
  const seen = new WeakSet();
  function clone(node, loc) {
    if (node === null || node === undefined) return node;
    const t = typeof node;
    if (t === "bigint") throw new IntegrityError("BIGINT_FORBIDDEN", `BigInt at ${loc}`);
    if (t === "number") {
      if (!Number.isFinite(node)) throw new IntegrityError("NON_FINITE_NUMBER", `Non-finite number at ${loc}`);
      return node;
    }
    if (t === "string" || t === "boolean") return node;
    if (t === "symbol" || t === "function") throw new IntegrityError("INVALID_VALUE_TYPE", `${t} at ${loc}`);
    if (utilTypes.isProxy(node)) throw new IntegrityError("PROXY_REJECTED", `Proxy at ${loc}`);
    if (seen.has(node)) throw new IntegrityError("CIRCULAR_REFERENCE", `Circular ref at ${loc}`);
    seen.add(node);

    if (Array.isArray(node)) {
      return node.map((_, i) => {
        const d = Object.getOwnPropertyDescriptor(node, String(i));
        if (d && (typeof d.get === "function" || typeof d.set === "function" || !("value" in d))) {
          throw new IntegrityError("ACCESSOR_REJECTED", `Accessor at ${loc}[${i}]`);
        }
        return clone(d ? d.value : undefined, `${loc}[${i}]`);
      });
    }
    const proto = Object.getPrototypeOf(node);
    if (proto !== Object.prototype && proto !== null) {
      throw new IntegrityError("NON_PLAIN_OBJECT", `Non-plain object at ${loc}`);
    }
    if (Object.getOwnPropertySymbols(node).length > 0) {
      throw new IntegrityError("SYMBOL_KEY_REJECTED", `Symbol key at ${loc}`);
    }
    const clean = {};
    for (const k of Object.getOwnPropertyNames(node)) {
      if (FORBIDDEN_KEYS.has(k)) throw new IntegrityError("FORBIDDEN_KEY", `Forbidden key '${k}' at ${loc}`);
      const d = Object.getOwnPropertyDescriptor(node, k);
      if (!d || typeof d.get === "function" || typeof d.set === "function" || !("value" in d)) {
        throw new IntegrityError("ACCESSOR_REJECTED", `Accessor '${k}' at ${loc}`);
      }
      Object.defineProperty(clean, k, {
        value: clone(d.value, `${loc}.${k}`),
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    return clean;
  }

  if (utilTypes.isProxy(raw)) throw new IntegrityError("PROXY_REJECTED", `Proxy at ${rootLabel}`);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new IntegrityError("INVALID_MANIFEST", `${rootLabel} must be a plain object`);
  }
  return clone(raw, rootLabel);
}

function normalizeOpts(opts = {}) {
  if (utilTypes.isProxy(opts) || opts === null || typeof opts !== "object" || Array.isArray(opts)) {
    throw new IntegrityError("INVALID_OPTIONS", "opts must be a plain object");
  }
  const symlinkPolicy = opts.symlinkPolicy === undefined ? "deny" : opts.symlinkPolicy;
  if (!VALID_SYMLINK_POLICIES.includes(symlinkPolicy)) {
    throw new IntegrityError(
      "INVALID_SYMLINK_POLICY",
      `symlinkPolicy must be one of: ${VALID_SYMLINK_POLICIES.join(", ")}`
    );
  }
  const rejectNonNfc = opts.rejectNonNfc === undefined ? true : opts.rejectNonNfc;
  if (typeof rejectNonNfc !== "boolean") {
    throw new IntegrityError("INVALID_OPTION", "rejectNonNfc must be boolean");
  }
  return { symlinkPolicy, rejectNonNfc };
}

function scanDirectoryTree(rootDir, opts) {
  if (typeof rootDir !== "string" || !rootDir.trim() || rootDir.includes("\x00")) {
    throw new IntegrityError("INVALID_ROOT_DIR", "rootDir must be a valid non-empty path");
  }
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    throw new IntegrityError("ROOT_NOT_FOUND", `Root directory does not exist: ${path.basename(absRoot)}`);
  }
  const rootStat = fs.lstatSync(absRoot);
  if (rootStat.isSymbolicLink() && opts.symlinkPolicy === "deny") {
    throw new IntegrityError("SYMLINK_DENIED", "Root directory itself cannot be a symlink under deny policy", { path: "." });
  }
  if (!fs.statSync(absRoot).isDirectory()) {
    throw new IntegrityError("ROOT_NOT_DIRECTORY", "rootDir must be a directory");
  }

  const rootReal = fs.realpathSync(absRoot);
  const files = [];
  const directories = [];
  const violations = [];
  const seenNfcPaths = new Map();
  const seenStrippedPaths = new Map();

  function registerNfcPath(relPosix) {
    if (UNSAFE_FILENAME_CHAR_RE.test(relPosix)) {
      violations.push({
        code: "INVALID_FILENAME_CONTROL_CHAR",
        path: relPosix,
        message: `Path contains forbidden invisible, BiDi, or control character: ${JSON.stringify(relPosix)}`
      });
    }
    const nfc = relPosix.normalize("NFC");
    if (seenNfcPaths.has(nfc)) {
      const existing = seenNfcPaths.get(nfc);
      violations.push({
        code: "UNICODE_NFC_COLLISION",
        path: relPosix,
        collides_with: existing,
        message: `Unicode NFC collision between '${relPosix}' and '${existing}'`
      });
    } else {
      seenNfcPaths.set(nfc, relPosix);
    }
    const stripped = nfc.replace(STRIP_COLLISION_RE, "");
    if (seenStrippedPaths.has(stripped) && seenStrippedPaths.get(stripped) !== relPosix) {
      violations.push({
        code: "UNICODE_INVISIBLE_COLLISION",
        path: relPosix,
        collides_with: seenStrippedPaths.get(stripped),
        message: `Invisible/format character path collision with '${seenStrippedPaths.get(stripped)}'`
      });
    } else {
      seenStrippedPaths.set(stripped, relPosix);
    }
    if (opts.rejectNonNfc && relPosix !== nfc) {
      violations.push({
        code: "UNICODE_NON_NFC_PATH",
        path: relPosix,
        nfc_form: nfc,
        message: `Path '${relPosix}' is not in canonical Unicode NFC form`
      });
    }
  }

  function walk(absDir, relBase, ancestors) {
    const entries = fs.readdirSync(absDir, { withFileTypes: true }).sort((a, b) => cmpPosix(a.name, b.name));
    for (const ent of entries) {
      const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
      const absEntry = path.join(absDir, ent.name);
      registerNfcPath(rel);

      const lst = fs.lstatSync(absEntry);
      if (lst.isSymbolicLink()) {
        if (opts.symlinkPolicy === "deny") {
          violations.push({
            code: "SYMLINK_DENIED",
            path: rel,
            message: `Symlink rejected under 'deny' policy: ${rel}`
          });
          continue;
        }
        let targetReal;
        try {
          targetReal = fs.realpathSync(absEntry);
        } catch {
          violations.push({
            code: "SYMLINK_DANGLING",
            path: rel,
            message: `Dangling or unresolvable symlink: ${rel}`
          });
          continue;
        }
        if (!isWithinRoot(targetReal, rootReal)) {
          violations.push({
            code: "SYMLINK_ESCAPE",
            path: rel,
            message: `Symlink escapes root boundary: ${rel}`
          });
          continue;
        }
        const targetStat = fs.statSync(targetReal);
        if (targetStat.isDirectory()) {
          if (ancestors.has(targetReal)) {
            violations.push({
              code: "SYMLINK_CYCLE",
              path: rel,
              message: `Symlink directory cycle detected: ${rel}`
            });
            continue;
          }
          const nextAncestors = new Set(ancestors);
          nextAncestors.add(targetReal);
          directories.push(rel);
          walk(absEntry, rel, nextAncestors);
          continue;
        }
        if (targetStat.isFile()) {
          const buf = fs.readFileSync(targetReal);
          files.push({
            path: rel,
            bytes: buf.length,
            sha256_hex: sha256Hex(buf),
            is_symlink: true
          });
          continue;
        }
        violations.push({
          code: "UNSUPPORTED_ENTRY_TYPE",
          path: rel,
          message: `Unsupported symlink target type: ${rel}`
        });
        continue;
      }

      if (lst.isDirectory()) {
        const dirReal = fs.realpathSync(absEntry);
        if (ancestors.has(dirReal)) {
          violations.push({
            code: "SYMLINK_CYCLE",
            path: rel,
            message: `Directory cycle detected: ${rel}`
          });
          continue;
        }
        const nextAncestors = new Set(ancestors);
        nextAncestors.add(dirReal);
        directories.push(rel);
        walk(absEntry, rel, nextAncestors);
      } else if (lst.isFile()) {
        const buf = fs.readFileSync(absEntry);
        files.push({
          path: rel,
          bytes: buf.length,
          sha256_hex: sha256Hex(buf),
          is_symlink: false
        });
      } else {
        violations.push({
          code: "UNSUPPORTED_ENTRY_TYPE",
          path: rel,
          message: `Unsupported filesystem entry type: ${rel}`
        });
      }
    }
  }

  walk(absRoot, "", new Set([rootReal]));
  files.sort((a, b) => cmpPosix(a.path, b.path));
  directories.sort(cmpPosix);
  return { absRoot, rootReal, files, directories, violations };
}

export function buildRecursiveManifest(rootDir, opts = {}) {
  const cleanOpts = normalizeOpts(opts);
  const scan = scanDirectoryTree(rootDir, cleanOpts);
  if (scan.violations.length > 0) {
    const first =
      scan.violations.find((v) => v.code === "UNICODE_NFC_COLLISION") ||
      scan.violations.find((v) => v.code === "INVALID_FILENAME_CONTROL_CHAR") ||
      scan.violations[0];
    throw new IntegrityError(first.code, first.message, { violations: scan.violations });
  }

  const totalBytes = scan.files.reduce((acc, f) => acc + f.bytes, 0);
  const body = {
    schema_version: MANIFEST_SCHEMA_VERSION,
    module_version: MODULE_VERSION,
    entity: ENTITY,
    symlink_policy: cleanOpts.symlinkPolicy,
    reject_non_nfc: cleanOpts.rejectNonNfc,
    file_count: scan.files.length,
    directory_count: scan.directories.length,
    total_bytes: totalBytes,
    directories: scan.directories,
    files: scan.files,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    appeal_route: APPEAL_ROUTE
  };

  return {
    ...body,
    manifest_sha256: sha256Hex(canonicalJson(body))
  };
}

export function verifyRecursiveManifest(rootDir, rawManifest, opts = {}) {
  const violations = [];
  let manifest;
  try {
    manifest = sanitizeUntrustedValue(rawManifest, "manifest");
  } catch (err) {
    violations.push({
      code: err.code || "INVALID_MANIFEST",
      path: ".",
      message: err.message
    });
    return finalizeVerification(violations, 0, 0);
  }

  const { manifest_sha256: declaredManifestHash, ...unsignedManifest } = manifest;
  if (typeof declaredManifestHash !== "string" || !SHA256_HEX_RE.test(declaredManifestHash)) {
    violations.push({
      code: "INVALID_MANIFEST_SHA256",
      path: ".",
      message: "Manifest missing valid 64-hex manifest_sha256"
    });
  } else {
    try {
      const computedManifestHash = sha256Hex(canonicalJson(unsignedManifest));
      if (computedManifestHash !== declaredManifestHash.toLowerCase()) {
        violations.push({
          code: "MANIFEST_HASH_TAMPERED",
          path: ".",
          message: `Manifest SHA-256 mismatch: declared ${declaredManifestHash.toLowerCase()}, computed ${computedManifestHash}`
        });
      }
    } catch (err) {
      violations.push({
        code: err.code || "INVALID_MANIFEST",
        path: ".",
        message: err.message
      });
    }
  }

  let mergedOpts;
  try {
    const cleanOpts = sanitizeUntrustedValue(opts ?? {}, "opts");
    mergedOpts = normalizeOpts({
      symlinkPolicy: cleanOpts.symlinkPolicy ?? manifest.symlink_policy ?? "deny",
      rejectNonNfc: cleanOpts.rejectNonNfc ?? manifest.reject_non_nfc ?? true
    });
  } catch (err) {
    violations.push({
      code: err.code || "INVALID_OPTIONS",
      path: ".",
      message: err.message
    });
    return finalizeVerification(violations, 0, 0);
  }

  let scan;
  try {
    scan = scanDirectoryTree(rootDir, mergedOpts);
  } catch (err) {
    violations.push({
      code: err.code || "SCAN_ERROR",
      path: ".",
      message: err.message
    });
    return finalizeVerification(violations, 0, 0);
  }

  violations.push(...scan.violations);

  const actualFiles = new Map(scan.files.map((f) => [f.path, f]));
  const actualDirs = new Set(scan.directories);
  const expectedFilesList = Array.isArray(manifest.files) ? manifest.files : [];
  const expectedDirsList = Array.isArray(manifest.directories) ? manifest.directories : [];
  const expectedFileMap = new Map();
  const expectedNfcMap = new Map();

  for (const ef of expectedFilesList) {
    if (!ef || typeof ef.path !== "string") {
      violations.push({ code: "INVALID_MANIFEST_ENTRY", path: ".", message: "Malformed file entry in manifest" });
      continue;
    }
    if (UNSAFE_FILENAME_CHAR_RE.test(ef.path)) {
      violations.push({
        code: "INVALID_FILENAME_CONTROL_CHAR",
        path: ef.path,
        message: `Manifest entry contains forbidden control/BiDi character: ${JSON.stringify(ef.path)}`
      });
    }
    expectedFileMap.set(ef.path, ef);
    expectedNfcMap.set(ef.path.normalize("NFC"), ef.path);
    const actual = actualFiles.get(ef.path);
    if (!actual) {
      violations.push({
        code: "MISSING_FILE",
        path: ef.path,
        message: `Expected nested file is missing: ${ef.path}`
      });
      continue;
    }
    if (actual.bytes !== ef.bytes) {
      violations.push({
        code: "FILE_SIZE_MISMATCH",
        path: ef.path,
        expected_bytes: ef.bytes,
        actual_bytes: actual.bytes,
        message: `Size mismatch for ${ef.path}: expected ${ef.bytes}, actual ${actual.bytes}`
      });
    }
    if (actual.sha256_hex !== String(ef.sha256_hex).toLowerCase()) {
      violations.push({
        code: "FILE_HASH_MISMATCH",
        path: ef.path,
        expected_sha256: String(ef.sha256_hex).toLowerCase(),
        actual_sha256: actual.sha256_hex,
        message: `SHA-256 mismatch for ${ef.path}`
      });
    }
  }

  for (const actual of scan.files) {
    if (!expectedFileMap.has(actual.path)) {
      const nfc = actual.path.normalize("NFC");
      if (expectedNfcMap.has(nfc) && expectedNfcMap.get(nfc) !== actual.path) {
        violations.push({
          code: "UNICODE_NFC_COLLISION",
          path: actual.path,
          collides_with: expectedNfcMap.get(nfc),
          message: `Disk path '${actual.path}' collides in NFC with manifest path '${expectedNfcMap.get(nfc)}'`
        });
      } else {
        violations.push({
          code: "UNEXPECTED_FILE",
          path: actual.path,
          message: `Unexpected unlisted file detected: ${actual.path}`
        });
      }
    }
  }

  const expectedDirSet = new Set(expectedDirsList);
  for (const ed of expectedDirSet) {
    if (!actualDirs.has(ed)) {
      violations.push({
        code: "MISSING_DIRECTORY",
        path: ed,
        message: `Expected directory is missing: ${ed}`
      });
    }
  }
  for (const ad of actualDirs) {
    if (!expectedDirSet.has(ad)) {
      violations.push({
        code: "UNEXPECTED_DIRECTORY",
        path: ad,
        message: `Unexpected extra directory detected: ${ad}`
      });
    }
  }

  return finalizeVerification(violations, scan.files.length, scan.directories.length);
}

function finalizeVerification(violations, checkedFiles, checkedDirectories) {
  const body = {
    schema_version: VERIFICATION_SCHEMA_VERSION,
    module_version: MODULE_VERSION,
    entity: ENTITY,
    valid: violations.length === 0,
    verdict: violations.length === 0 ? "PASS" : "FAIL",
    checked_files: checkedFiles,
    checked_directories: checkedDirectories,
    violation_count: violations.length,
    violations,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    appeal_route: APPEAL_ROUTE
  };
  return {
    ...body,
    verification_sha256: sha256Hex(canonicalJson(body))
  };
}

function stripQuotesAndComments(line) {
  let out = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
        break;
      }
      out += ch;
    }
  }
  return out;
}

function extractInlineSubshellBodies(rawLine) {
  const cleaned = rawLine.replace(/(?:^|\s)#.*$/, "");
  const bodies = [];
  const patterns = [
    /(?:^|[;&|\s])(?:\/(?:usr\/)?bin\/)?(?:ba|z|k|da)?sh\s+(?:-[A-Za-z]+\s+)*-c\s+("(?:[^"\\]|\\.)*"|'(?:[^']*)'|`(?:[^`\\]|\\.)*`)/g,
    /(?:^|[;&|\s])eval\s+("(?:[^"\\]|\\.)*"|'(?:[^']*)'|`(?:[^`\\]|\\.)*`)/g
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(cleaned)) !== null) {
      const q = m[1];
      const inner = q.slice(1, -1).replace(/\\(["'\\])/g, "$1");
      if (inner.trim()) bodies.push(inner);
    }
  }
  return bodies;
}

function hasSinglePipe(activeSegment) {
  for (let i = 0; i < activeSegment.length; i += 1) {
    if (activeSegment[i] === "|") {
      if (activeSegment[i + 1] === "|") {
        i += 1;
        continue;
      }
      return true;
    }
  }
  return false;
}

function enablesUnconditionalPipefail(activeSegment, condDepth) {
  if (condDepth > 0) return false;
  const setRe = /(?:^|[;&\s])set\s+(?:-[A-Za-z]*o\s+pipefail|[^\n;]*\s-o\s+pipefail)(?:\s|$|[;&])/g;
  const m = setRe.exec(activeSegment);
  if (!m) return false;
  const prefix = activeSegment.slice(0, m.index);
  if (/\b(?:if|elif|then|else|while|until|for)\b/.test(prefix) || /(?:\|\||&&)\s*$/.test(prefix.trim())) {
    return false;
  }
  return true;
}

function disablesPipefail(activeSegment) {
  return /(?:^|[;&\s])set\s+(?:\+[A-Za-z]*o\s+pipefail|[^\n;]*\+o\s+pipefail)(?:\s|$|[;&])/.test(activeSegment);
}

function unwrapYamlScalar(rest) {
  const mDouble = /^"((?:[^"\\]|\\.)*)"(?:\s+#.*)?$/.exec(rest);
  if (mDouble) return mDouble[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  const mSingle = /^'((?:[^']|'')*)'(?:\s+#.*)?$/.exec(rest);
  if (mSingle) return mSingle[1].replace(/''/g, "'");
  return rest;
}

function extractYamlRunBlocks(lines) {
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const m = /^(\s*(?:-\s*)?)run\s*:\s*(.*)$/.exec(line);
    if (!m) continue;
    const keyIndent = m[1].length;
    const rest = m[2].trim();
    if (/^[|>][+-]?(?:\s+#.*)?$/.test(rest)) {
      const blockLines = [];
      let j = i + 1;
      for (; j < lines.length; j += 1) {
        const sub = lines[j];
        if (!sub.trim()) {
          blockLines.push({ lineNum: j + 1, text: "" });
          continue;
        }
        const subIndent = sub.search(/\S/);
        if (subIndent <= keyIndent) break;
        blockLines.push({ lineNum: j + 1, text: sub });
      }
      blocks.push({ scope: `yaml_run_L${i + 1}`, lines: blockLines });
      i = j - 1;
    } else if (rest && !rest.startsWith("#")) {
      blocks.push({
        scope: `yaml_run_L${i + 1}`,
        lines: [{ lineNum: i + 1, text: unwrapYamlScalar(rest) }]
      });
    }
  }
  return blocks;
}

function scanScopeLines(lines, filename, scopeName, findings) {
  let pipefailActive = false;
  let condDepth = 0;
  for (const entry of lines) {
    const trimmed = entry.text.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const active = stripQuotesAndComments(entry.text);

    const opens = (active.match(/\b(?:if|case|while|until|for)\b/g) || []).length;
    const closes = (active.match(/\b(?:fi|esac|done)\b/g) || []).length;
    const lineCondDepth = condDepth + (opens > closes ? opens - closes : 0);

    if (enablesUnconditionalPipefail(active, lineCondDepth)) pipefailActive = true;
    if (disablesPipefail(active)) pipefailActive = false;
    condDepth = Math.max(0, condDepth + opens - closes);

    if (hasSinglePipe(active) && !pipefailActive) {
      findings.push({
        code: "UNGUARDED_SHELL_PIPELINE",
        severity: "BLOCK",
        filename,
        scope: scopeName,
        line: entry.lineNum,
        snippet: trimmed,
        message: `Unguarded multi-stage shell pipeline at line ${entry.lineNum} without active 'set -o pipefail'`
      });
    }

    for (const body of extractInlineSubshellBodies(entry.text)) {
      const subLines = body.split(/[;\n]/).map((s) => ({ lineNum: entry.lineNum, text: s }));
      scanScopeLines(subLines, filename, `${scopeName}:subshell`, findings);
    }
  }
}

export function scanShellPipelineMasking(content, filename = "script.sh") {
  if (typeof content !== "string") {
    throw new IntegrityError("INVALID_CONTENT", "content must be a string");
  }
  if (typeof filename !== "string" || !filename.trim()) {
    throw new IntegrityError("INVALID_FILENAME", "filename must be a non-empty string");
  }

  const lines = content.split(/\r?\n/);
  const lower = filename.toLowerCase();
  const isYaml = lower.endsWith(".yml") || lower.endsWith(".yaml");
  const isShellExt = /\.(?:sh|bash|zsh|ksh)$/.test(lower);
  const hasShellShebang = /^#!\s*\/(?:usr\/bin\/env\s+|bin\/|usr\/bin\/)(?:ba|z|k)?sh\b/.test(lines[0] || "");

  const scopes = [];
  if (isYaml) {
    scopes.push(...extractYamlRunBlocks(lines));
  } else if (isShellExt || hasShellShebang) {
    scopes.push({
      scope: "shell_script",
      lines: lines.map((text, idx) => ({ lineNum: idx + 1, text }))
    });
  } else {
    const yamlBlocks = extractYamlRunBlocks(lines);
    if (yamlBlocks.length > 0) {
      scopes.push(...yamlBlocks);
    } else {
      scopes.push({
        scope: "shell_script",
        lines: lines.map((text, idx) => ({ lineNum: idx + 1, text }))
      });
    }
  }

  const findings = [];
  for (const sc of scopes) {
    scanScopeLines(sc.lines, filename, sc.scope, findings);
  }

  const body = {
    schema_version: "dreamnet.shell-pipeline-scan.v1",
    module_version: MODULE_VERSION,
    entity: ENTITY,
    filename,
    safe: findings.length === 0,
    verdict: findings.length === 0 ? "PASS" : "BLOCK",
    findings_count: findings.length,
    findings,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    appeal_route: APPEAL_ROUTE
  };

  return {
    ...body,
    scan_sha256: sha256Hex(canonicalJson(body))
  };
}
