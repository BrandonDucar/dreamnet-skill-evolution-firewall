#!/usr/bin/env node
/**
 * Recursive Artifact Integrity & Shell Pipeline Masking Scanner v1.0 (Cycle 40 — Run 14 Synthesis)
 * Closes nested-file manifest blind spots and shell pipe exit-code masking.
 * Zero external npm dependencies (Node.js built-ins only).
 * Entity: Brandon Ducar (Sole Proprietor)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const MODULE_VERSION = "1.0.0";
export const MANIFEST_SCHEMA_VERSION = "dreamnet.recursive-artifact-manifest.v1";
export const VERIFICATION_SCHEMA_VERSION = "dreamnet.recursive-artifact-verification.v1";
export const AUTHORITY_GRANTED = false;
export const SELF_CERTIFICATION_FORBIDDEN = true;
export const APPEAL_ROUTE = "SUPER_THREAD_FISH_JURY";
export const ENTITY = "Brandon Ducar (Sole Proprietor)";
export const VALID_SYMLINK_POLICIES = Object.freeze(["deny", "within-root"]);

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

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
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new IntegrityError("NON_FINITE_NUMBER", "Non-finite number in JSON");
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

function normalizeOpts(opts = {}) {
  if (opts === null || typeof opts !== "object" || Array.isArray(opts)) {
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
  if (typeof rootDir !== "string" || !rootDir.trim()) {
    throw new IntegrityError("INVALID_ROOT_DIR", "rootDir must be a non-empty path");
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
  const visitedDirs = new Set([rootReal]);

  function registerNfcPath(relPosix) {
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
    if (opts.rejectNonNfc && relPosix !== nfc) {
      violations.push({
        code: "UNICODE_NON_NFC_PATH",
        path: relPosix,
        nfc_form: nfc,
        message: `Path '${relPosix}' is not in canonical Unicode NFC form`
      });
    }
  }

  function walk(absDir, relBase) {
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
          if (visitedDirs.has(targetReal)) {
            violations.push({
              code: "SYMLINK_CYCLE",
              path: rel,
              message: `Symlink directory cycle detected: ${rel}`
            });
            continue;
          }
          visitedDirs.add(targetReal);
          directories.push(rel);
          walk(absEntry, rel);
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
        visitedDirs.add(dirReal);
        directories.push(rel);
        walk(absEntry, rel);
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

  walk(absRoot, "");
  files.sort((a, b) => cmpPosix(a.path, b.path));
  directories.sort(cmpPosix);
  return { absRoot, rootReal, files, directories, violations };
}

export function buildRecursiveManifest(rootDir, opts = {}) {
  const cleanOpts = normalizeOpts(opts);
  const scan = scanDirectoryTree(rootDir, cleanOpts);
  if (scan.violations.length > 0) {
    const first = scan.violations.find((v) => v.code === "UNICODE_NFC_COLLISION") || scan.violations[0];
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

export function verifyRecursiveManifest(rootDir, manifest, opts = {}) {
  const violations = [];
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    violations.push({
      code: "INVALID_MANIFEST",
      path: ".",
      message: "Manifest must be a plain object"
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
    const computedManifestHash = sha256Hex(canonicalJson(unsignedManifest));
    if (computedManifestHash !== declaredManifestHash.toLowerCase()) {
      violations.push({
        code: "MANIFEST_HASH_TAMPERED",
        path: ".",
        message: `Manifest SHA-256 mismatch: declared ${declaredManifestHash.toLowerCase()}, computed ${computedManifestHash}`
      });
    }
  }

  const mergedOpts = normalizeOpts({
    symlinkPolicy: opts.symlinkPolicy ?? manifest.symlink_policy ?? "deny",
    rejectNonNfc: opts.rejectNonNfc ?? manifest.reject_non_nfc ?? true
  });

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

function enablesPipefail(activeSegment) {
  return /(?:^|[;&\s])set\s+(?:-[A-Za-z]*o\s+pipefail|[^\n;]*\s-o\s+pipefail)(?:\s|$|[;&])/.test(activeSegment);
}

function disablesPipefail(activeSegment) {
  return /(?:^|[;&\s])set\s+\+o\s+pipefail(?:\s|$|[;&])/.test(activeSegment);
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
        lines: [{ lineNum: i + 1, text: rest }]
      });
    }
  }
  return blocks;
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
    let pipefailActive = false;
    for (const entry of sc.lines) {
      const trimmed = entry.text.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const active = stripQuotesAndComments(entry.text);
      if (enablesPipefail(active)) pipefailActive = true;
      if (disablesPipefail(active)) pipefailActive = false;

      if (hasSinglePipe(active) && !pipefailActive) {
        findings.push({
          code: "UNGUARDED_SHELL_PIPELINE",
          severity: "BLOCK",
          filename,
          scope: sc.scope,
          line: entry.lineNum,
          snippet: trimmed,
          message: `Unguarded multi-stage shell pipeline at line ${entry.lineNum} without active 'set -o pipefail'`
        });
      }
    }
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
