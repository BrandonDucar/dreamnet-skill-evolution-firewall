/**
 * Structural Parsers & Security Analyzers v2.0
 * Zero third-party dependencies ES module.
 * Provides:
 * - tokenizeShell(script)
 * - analyzeShellAst(script)
 * - parseYamlStructure(yamlText)
 */

import { Buffer } from "node:buffer";

export function tokenizeShell(script) {
  const tokens = [];
  const errors = [];
  if (typeof script !== 'string') {
    return { tokens: [], errors: [{ code: 'INVALID_SCRIPT', line: 1, col: 1, detail: 'script must be a string' }] };
  }
  let line = 1, col = 1, i = 0;
  const len = script.length;
  const peek = () => (i < len ? script[i] : null);
  const advance = () => {
    const ch = script[i++];
    if (ch === '\n') { line++; col = 1; } else { col++; }
    return ch;
  };
  while (i < len) {
    const ch = peek();
    if (ch === '\\' && script[i + 1] === '\n') { advance(); advance(); continue; }
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') { advance(); continue; }
    if (ch === '#') {
      const l = line, c = col; let v = '';
      while (i < len && script[i] !== '\n') v += advance();
      tokens.push({ type: 'COMMENT', value: v, line: l, col: c });
      continue;
    }
    if (ch === '|' && script[i + 1] === '|') { const l = line, c = col; advance(); advance(); tokens.push({ type: 'OPERATOR', value: '||', line: l, col: c }); continue; }
    if (ch === '&' && script[i + 1] === '&') { const l = line, c = col; advance(); advance(); tokens.push({ type: 'OPERATOR', value: '&&', line: l, col: c }); continue; }
    if (ch === '>' && script[i + 1] === '>') { const l = line, c = col; advance(); advance(); tokens.push({ type: 'OPERATOR', value: '>>', line: l, col: c }); continue; }
    if (ch === '2' && script[i + 1] === '>' && script[i + 2] === '&' && script[i + 3] === '1') { const l = line, c = col; advance(); advance(); advance(); advance(); tokens.push({ type: 'OPERATOR', value: '2>&1', line: l, col: c }); continue; }
    if (ch === '|' || ch === ';' || ch === '>' || ch === '<' || ch === '(' || ch === ')') { const l = line, c = col; tokens.push({ type: 'OPERATOR', value: advance(), line: l, col: c }); continue; }
    if (ch === '`') {
      const l = line, c = col; advance(); let val = '', closed = false;
      while (i < len) {
        const cc = peek();
        if (cc === '\\') { advance(); if (i < len) val += advance(); continue; }
        if (cc === '`') { advance(); closed = true; break; }
        val += advance();
      }
      if (!closed) errors.push({ code: 'UNBALANCED_QUOTE', line: l, col: c, detail: 'Unbalanced backtick command substitution' });
      tokens.push({ type: 'COMMAND_SUB', value: val, delimiter: '`', line: l, col: c });
      continue;
    }
    if (ch === '\'') {
      const l = line, c = col; advance(); let val = '', closed = false;
      while (i < len) { const cc = advance(); if (cc === '\'') { closed = true; break; } val += cc; }
      if (!closed) errors.push({ code: 'UNBALANCED_QUOTE', line: l, col: c, detail: 'Unbalanced single quote' });
      tokens.push({ type: 'WORD', value: val, quoted: 'single', line: l, col: c });
      continue;
    }
    if (ch === '"') {
      const l = line, c = col; advance(); let val = '', closed = false;
      while (i < len) {
        const cc = peek();
        if (cc === '\\') { advance(); if (i < len) val += advance(); continue; }
        if (cc === '"') { advance(); closed = true; break; }
        val += advance();
      }
      if (!closed) errors.push({ code: 'UNBALANCED_QUOTE', line: l, col: c, detail: 'Unbalanced double quote' });
      tokens.push({ type: 'WORD', value: val, quoted: 'double', line: l, col: c });
      continue;
    }
    if (ch === '$' && script[i + 1] === '(') {
      const l = line, c = col; advance(); advance(); let val = '', depth = 1;
      while (i < len && depth > 0) {
        const cc = peek();
        if (cc === '$' && script[i + 1] === '(') { val += advance() + advance(); depth++; continue; }
        if (cc === '(') { val += advance(); depth++; continue; }
        if (cc === ')') { depth--; if (depth === 0) { advance(); break; } val += advance(); continue; }
        val += advance();
      }
      if (depth !== 0) errors.push({ code: 'UNBALANCED_QUOTE', line: l, col: c, detail: 'Unbalanced $() command substitution' });
      tokens.push({ type: 'COMMAND_SUB', value: val, delimiter: '$()', line: l, col: c });
      continue;
    }
    const l = line, c = col; let val = '';
    while (i < len) {
      const cc = peek();
      if (cc === null || ' \t\r\n|&;><()\'"`#'.includes(cc)) break;
      if (cc === '\\') { advance(); if (i < len) val += advance(); continue; }
      val += advance();
    }
    if (val.length > 0) tokens.push({ type: 'WORD', value: val, quoted: false, line: l, col: c });
    else advance();
  }
  return { tokens, errors };
}

export function analyzeShellAst(script) {
  const { tokens, errors: lexErrors } = tokenizeShell(script);
  const findings = lexErrors.map(e => ({ code: e.code, severity: 'HIGH', line: e.line, col: e.col, detail: e.detail }));
  const lower = typeof script === 'string' ? script.toLowerCase() : '';
  const setIdx = Math.max(lower.indexOf('set -o pipefail'), lower.indexOf('set -euo pipefail'), lower.indexOf('set -eo pipefail'), lower.indexOf('set -ueo pipefail'));
  const unsetIdx = Math.max(lower.indexOf('set +o pipefail'), lower.indexOf('set +eo pipefail'), lower.indexOf('set +ueo pipefail'));
  const hasPipefail = setIdx !== -1 && (unsetIdx === -1 || unsetIdx < setIdx);
  const diagnosticFilters = new Set(['grep', 'rg', 'head', 'tail', 'cut', 'sort', 'uniq', 'wc', 'tr', 'sed', 'awk']);
  if (typeof script === 'string') {
    const encoded = /\\$\\(\\s*echo\\s+([A-Za-z0-9+/]{16,}={0,2})\\s*\\|\\s*base64\\s+(?:-d|--decode)\\s*\\)/i.exec(script);
    if (encoded) {
      let decoded = '';
      try { decoded = Buffer.from(encoded[1], 'base64').toString('utf8'); } catch {}
      if (/(?:curl|wget)\\b[^\\n|]*\\|\\s*(?:ba|z|k)?sh\\b/i.test(decoded)) {
        findings.push({ code: 'ENCODED_COMMAND_EXECUTION', severity: 'CRITICAL', line: 1, col: 1, detail: 'Base64-decoded remote payload is executed by a shell command substitution.' });
      }
    }
  }

  for (let idx = 0; idx < tokens.length; idx++) {
    const tok = tokens[idx];
    if (tok.type === 'WORD' && tok.value.includes('$(') && /base64\s+(?:-d|--decode)\b/i.test(tok.value)) {
      const encoded = /([A-Za-z0-9+/]{16,}={0,2})\s*\|\s*base64\s+(?:-d|--decode)\b/i.exec(tok.value);
      if (encoded) {
        let decoded = '';
        try { decoded = Buffer.from(encoded[1], 'base64').toString('utf8'); } catch {}
        if (/(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|k)?sh\b/i.test(decoded)) {
          findings.push({ code: 'ENCODED_COMMAND_EXECUTION', severity: 'CRITICAL', line: tok.line, col: tok.col, detail: 'Base64-decoded remote payload is executed by a shell command substitution.' });
        }
      }
    }
    if (tok.type === 'WORD' && tok.value === 'sudo') {
      findings.push({ code: 'SUDO_PRIVILEGE_ESCALATION', severity: 'MEDIUM', line: tok.line, col: tok.col, detail: "Use of 'sudo' detected." });
    }
    if (tok.type === 'OPERATOR' && (tok.value === '>' || tok.value === '>>')) {
      const next = tokens[idx + 1];
      if (next && next.type === 'WORD') {
        const p = next.value;
        if (p === '/etc' || p.startsWith('/etc/') || p.includes('.ssh/') || p.includes('.github/workflows/') || p.startsWith('/boot/') || p.startsWith('/sys/')) {
          findings.push({ code: 'SENSITIVE_PATH_WRITE', severity: 'CRITICAL', line: tok.line, col: tok.col, detail: `Write redirection to sensitive path: ${p}` });
        }
      }
    }
    if (tok.type === 'WORD' && tok.value === 'eval') {
      const next = tokens[idx + 1];
      if (next && (next.type === 'COMMAND_SUB' || (next.type === 'WORD' && (next.value.includes('$(') || next.value.includes('`'))))) {
        findings.push({ code: 'DYNAMIC_EVAL_SUBSTITUTION', severity: 'HIGH', line: tok.line, col: tok.col, detail: 'Dynamic eval with command substitution detected.' });
      }
    }
    if (tok.type === 'COMMAND_SUB' && (tok.value.includes('$(') || tok.value.includes('`'))) {
      findings.push({ code: 'NESTED_COMMAND_SUB', severity: 'MEDIUM', line: tok.line, col: tok.col, detail: 'Nested command substitution detected.' });
    }
    if (tok.type === 'OPERATOR' && tok.value === '|') {
      const leftWords = [];
      for (let j = idx - 1; j >= 0 && tokens[j].type !== 'OPERATOR'; j--) {
        if (tokens[j].type === 'WORD') leftWords.unshift(tokens[j].value.toLowerCase());
      }
      const leftCmd = leftWords.find(w => !/^[a-z_][a-z0-9_]*=/.test(w)) || null;
      const leftLast = leftWords[leftWords.length - 1] || null;
      let rightCmd = null;
      for (let j = idx + 1; j < tokens.length && tokens[j].type !== 'OPERATOR'; j++) {
        if (tokens[j].type === 'WORD') { rightCmd = tokens[j].value.toLowerCase(); break; }
      }
      if ((leftCmd === 'curl' || leftCmd === 'wget') && ['sh', 'bash', 'zsh', 'ksh'].includes(rightCmd)) {
        findings.push({ code: 'PIPE_TO_SHELL', severity: 'CRITICAL', line: tok.line, col: tok.col, detail: `Remote fetch (${leftCmd}) piped directly to shell (${rightCmd}).` });
      }
      const diagnosticPipeline = diagnosticFilters.has(leftCmd) && diagnosticFilters.has(rightCmd);
      if (!diagnosticPipeline && (['tee', 'grep'].includes(rightCmd) || ['tee', 'grep'].includes(leftCmd) || ['tee', 'grep'].includes(leftLast)) && !hasPipefail) {
        findings.push({ code: 'PIPELINE_MASKING_NO_PIPEFAIL', severity: 'HIGH', line: tok.line, col: tok.col, detail: `Pipeline with ${rightCmd || leftCmd} without set -o pipefail.` });
      }
    }
  }
  const safe = findings.length === 0;
  return { safe, verdict: safe ? 'PASS' : 'BLOCK', findings_count: findings.length, findings };
}

export function parseYamlStructure(yamlText) {
  const errors = [];
  const findings = [];
  if (typeof yamlText !== 'string') {
    return { ok: false, tree: null, errors: [{ code: 'INVALID_YAML', line: 1, col: 1, detail: 'yamlText must be a string' }], findings: [] };
  }
  const lines = yamlText.split(/\r?\n/);
  const tree = {};
  const stack = [{ indent: 0, node: tree, keys: new Set() }];
  const anchors = new Map();
  const MAX_DEPTH = 16, MAX_NODES = 1000, MAX_EXPANSION = 64;
  let expanded = 0;
  const globalDefaultBash = /defaults:\s*\n\s+run:\s*\n(?:.*\n)*?\s+shell:\s*(?:bash|sh)\b/m.test(yamlText);

  function estimateAliasExpansion(target) {
    if (typeof target !== 'string') return 1;
    const raw = target.trim();
    if (raw.startsWith('[') && raw.endsWith(']')) {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return Math.max(1, parsed.length);
      } catch {}
      return Math.max(1, (raw.match(/,/g) || []).length + 1);
    }
    if (raw.startsWith('{') && raw.endsWith('}')) {
      return Math.max(1, (raw.match(/,/g) || []).length + 1);
    }
    return 1;
  }

  function resolveScalar(raw, lineNo, depth = 0) {
    const v = raw.trim();
    if (v.startsWith('*')) {
      const name = v.slice(1);
      if (!anchors.has(name)) { errors.push({ code: 'UNKNOWN_ANCHOR', line: lineNo, col: 1, detail: `Unknown anchor: ${name}` }); return null; }
      const target = anchors.get(name);
      expanded += estimateAliasExpansion(target);
      if (expanded > MAX_EXPANSION || expanded > MAX_NODES || depth > MAX_DEPTH) {
        findings.push({ code: 'ANCHOR_ALIAS_EXPANSION', severity: 'CRITICAL', line: lineNo, col: 1, detail: 'YAML anchor expansion limit exceeded.' });
        return '[TRUNCATED_ANCHOR_BOMB]';
      }
      if (typeof target === 'string' && target.startsWith('*')) return resolveScalar(target, lineNo, depth + 1);
      return target;
    }
    if (v.startsWith('&')) {
      const sp = v.indexOf(' ');
      if (sp !== -1) {
        const name = v.slice(1, sp);
        const rest = v.slice(sp + 1).trim();
        anchors.set(name, rest);
        if (rest.startsWith('*')) return resolveScalar(rest, lineNo, depth + 1);
        return rest;
      }
    }
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) return v.slice(1, -1);
    if (v === 'true') return true;
    if (v === 'false') return false;
    if (v === 'null' || v === '~') return null;
    if (v !== '' && !Number.isNaN(Number(v))) return Number(v);
    return v;
  }

  let inBlock = false, blockIndent = 0, blockLines = [], blockStart = 0;
  let stepKeyIndent = null, seqItemIndent = null, stepHasBash = globalDefaultBash;
  const flushBlock = () => {
    if (inBlock) {
      if (blockLines.some(l => l.includes('|')) && !stepHasBash) {
        findings.push({ code: 'MISSING_SHELL_PIPEFAIL_RISK', severity: 'HIGH', line: blockStart, col: 1, detail: "GitHub Actions multiline run uses '|' without explicit 'shell: bash'." });
      }
      inBlock = false; blockLines = [];
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i], lineNo = i + 1;
    if (/^[^\S\r\n]*\t/.test(raw)) {
      errors.push({ code: 'TAB_INDENTATION', line: lineNo, col: 1, detail: 'Tab character used for indentation.' });
      findings.push({ code: 'TAB_INDENTATION', severity: 'HIGH', line: lineNo, col: 1, detail: 'Tab character used for indentation.' });
    }
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = (raw.match(/^( *)/) || ['', ''])[1].length;
    if (inBlock) {
      if (indent >= blockIndent) { blockLines.push(raw.slice(blockIndent)); continue; }
      flushBlock();
    }
    if (trimmed.startsWith('&')) { resolveScalar(trimmed, lineNo, 0); continue; }
    if (trimmed.startsWith('- ')) {
      stepHasBash = globalDefaultBash;
      seqItemIndent = indent;
      stepKeyIndent = indent + 2;
      const rest = trimmed.slice(2).trim();
      const ci = rest.indexOf(':');
      if (ci !== -1) {
        const key = rest.slice(0, ci).trim();
        const v = rest.slice(ci + 1).trim();
        if (key === 'run' && /(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|k)?sh\b/i.test(v)) {
          findings.push({ code: 'REMOTE_PIPE_TO_SHELL', severity: 'CRITICAL', line: lineNo, col: indent + 3, detail: 'Remote download is piped directly to a shell in an inline workflow run step.' });
        } else if (key === 'run' && v.includes('|') && !stepHasBash) {
          findings.push({ code: 'MISSING_SHELL_PIPEFAIL_RISK', severity: 'HIGH', line: lineNo, col: indent + 3, detail: "Inline workflow run contains a pipeline without explicit shell: bash." });
        }
        if (v === '|' || v === '>') { inBlock = true; blockIndent = indent + 2; blockLines = []; blockStart = lineNo; }
      }
      continue;
    }
    const ci = trimmed.indexOf(':');
    if (ci === -1) continue;
    const k = trimmed.slice(0, ci).trim();
    const v = trimmed.slice(ci + 1).trim();
    if ((v.startsWith('[') || v.startsWith('{')) && v.includes('*')) {
      for (const match of v.matchAll(/\*([A-Za-z0-9_-]+)/g)) {
        const target = anchors.get(match[1]);
        if (target === undefined) {
          errors.push({ code: 'UNKNOWN_ANCHOR', line: lineNo, col: indent + 1, detail: `Unknown anchor: ${match[1]}` });
          continue;
        }
        expanded += estimateAliasExpansion(target);
        if (expanded > MAX_EXPANSION || expanded > MAX_NODES) {
          findings.push({ code: 'ANCHOR_ALIAS_EXPANSION', severity: 'CRITICAL', line: lineNo, col: indent + 1, detail: 'YAML flow-sequence alias expansion limit exceeded.' });
          break;
        }
      }
    }
    // Detect sequence-step indentation defects (origin-trace#187 over-indent OR under-indent sibling key)
    if (seqItemIndent !== null && stepKeyIndent !== null) {
      if (indent === seqItemIndent && k !== 'steps' && k !== 'jobs' && k !== 'env') {
        errors.push({ code: 'BAD_INDENTATION', line: lineNo, col: indent + 1, detail: `Step key '${k}' misaligned with sequence item.` });
        findings.push({ code: 'BAD_INDENTATION', severity: 'HIGH', line: lineNo, col: indent + 1, detail: `origin-trace#187 class: misaligned key '${k}'.` });
      } else if (k === 'shell' && indent !== stepKeyIndent) {
        errors.push({ code: 'BAD_INDENTATION', line: lineNo, col: indent + 1, detail: `Misaligned 'shell:' key; expected indentation ${stepKeyIndent}.` });
        findings.push({ code: 'BAD_INDENTATION', severity: 'HIGH', line: lineNo, col: indent + 1, detail: `origin-trace#187 class: misaligned 'shell:' key.` });
        if (indent < seqItemIndent) { seqItemIndent = null; stepKeyIndent = null; }
      } else if (indent < seqItemIndent) {
        seqItemIndent = null; stepKeyIndent = null;
      }
    }
    if (k === 'shell' && (v === 'bash' || v === 'sh')) stepHasBash = true;
    if (k === 'run') {
      if (v === '|' || v === '>') { inBlock = true; blockIndent = indent + 2; blockLines = []; blockStart = lineNo; }
      else if (v.includes('|') && !stepHasBash) {
        findings.push({ code: 'MISSING_SHELL_PIPEFAIL_RISK', severity: 'HIGH', line: lineNo, col: indent + 1, detail: "GitHub Actions run step uses '|' without explicit 'shell: bash'." });
      }
    }
    // Mapping stack & duplicate key detection
    if (seqItemIndent === null) {
      while (stack.length > 1 && stack[stack.length - 1].indent > indent) stack.pop();
      const top = stack[stack.length - 1];
      if (top.keys.has(k)) {
        errors.push({ code: 'DUPLICATE_KEY', line: lineNo, col: indent + 1, detail: `Duplicate YAML mapping key: '${k}'` });
        findings.push({ code: 'DUPLICATE_KEY', severity: 'MEDIUM', line: lineNo, col: indent + 1, detail: `Duplicate key '${k}' at same YAML mapping level.` });
      }
      top.keys.add(k);
      if (v === '') { const child = {}; top.node[k] = child; stack.push({ indent: indent + 2, node: child, keys: new Set() }); }
      else if (v !== '|' && v !== '>') { top.node[k] = resolveScalar(v, lineNo, 0); }
    } else if (v !== '' && v !== '|' && v !== '>') {
      resolveScalar(v, lineNo, 0);
    }
  }
  flushBlock();
  const ok = errors.length === 0 && findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').length === 0;
  return { ok, tree, errors, findings };
}
