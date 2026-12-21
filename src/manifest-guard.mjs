/**
 * ForgeAudit Manifest Security Guard
 *
 * Zero-dependency parser & compliance auditor for Atlassian Forge `manifest.yml`.
 * Enforces the "Runs on Atlassian" zero-egress and strictly read-only invariants:
 *   1. Only explicitly allowed read-only Jira scopes + `storage:app`.
 *   2. Zero `permissions.external` declarations (no fetch, images, scripts, styles, fonts, frames).
 *   3. Zero outbound URLs (`http://` or `https://`) anywhere in non-comment manifest content.
 *   4. Native Forge Node.js runtime (`nodejs22.x` or `nodejs20.x`) and Async Events consumer present.
 */

export const ALLOWED_READ_ONLY_SCOPES = Object.freeze([
  'read:jira-work',
  'read:jira-user',
  'storage:app',
]);

export const FORBIDDEN_SCOPE_PREFIXES = Object.freeze([
  'write:',
  'manage:',
  'delete:',
  'admin:',
]);

export const ALLOWED_RUNTIMES = Object.freeze([
  'nodejs22.x',
  'nodejs20.x',
]);

/**
 * Strip YAML comments outside quoted strings and return non-empty structural lines.
 * @param {string} rawYaml
 * @returns {Array<{ lineNumber: number, indent: number, text: string }>}
 */
function tokenizeYamlLines(rawYaml) {
  const lines = String(rawYaml).replace(/\r\n/g, '\n').split('\n');
  const tokens = [];

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    let inSingle = false;
    let inDouble = false;
    let stripped = '';

    for (let j = 0; j < rawLine.length; j += 1) {
      const ch = rawLine[j];
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
      } else if (ch === '#' && !inSingle && !inDouble) {
        break;
      }
      stripped += ch;
    }

    const trimmedRight = stripped.trimEnd();
    if (!trimmedRight.trim()) continue;

    const indent = trimmedRight.length - trimmedRight.trimStart().length;
    tokens.push({
      lineNumber: i + 1,
      indent,
      text: trimmedRight.trim(),
    });
  }

  return tokens;
}

/**
 * Extract structured sections from a Forge manifest.yml without external YAML dependencies.
 * @param {string} rawYaml
 */
export function parseForgeManifest(rawYaml) {
  const tokens = tokenizeYamlLines(rawYaml);
  const stack = [];
  const scopes = [];
  const externalKeys = [];
  const externalUrls = [];
  const consumers = [];
  let runtimeName = null;
  let appId = null;

  for (const token of tokens) {
    while (stack.length > 0 && stack[stack.length - 1].indent >= token.indent) {
      stack.pop();
    }

    const parentPath = stack.map((s) => s.key).join('.');
    const isListItem = token.text.startsWith('- ');
    const body = isListItem ? token.text.slice(2).trim() : token.text;

    if (/https?:\/\//i.test(body)) {
      externalUrls.push({ lineNumber: token.lineNumber, text: body });
    }

    // List item of scalar strings (e.g., permissions.scopes)
    if (isListItem && !body.includes(': ')) {
      const value = body.replace(/^['"]|['"]$/g, '').trim();
      if (parentPath === 'permissions.scopes') {
        scopes.push(value);
      }
      if (parentPath.startsWith('permissions.external')) {
        externalKeys.push({ lineNumber: token.lineNumber, path: `${parentPath}[]`, value });
      }
      continue;
    }

    const colonIdx = body.indexOf(':');
    if (colonIdx !== -1) {
      const key = body.slice(0, colonIdx).trim();
      const rawValue = body.slice(colonIdx + 1).trim();
      const value = rawValue.replace(/^['"]|['"]$/g, '').trim();
      const fullPath = parentPath ? `${parentPath}.${key}` : key;

      if (
        fullPath === 'permissions.external' ||
        fullPath.startsWith('permissions.external.') ||
        key === 'external' && parentPath === 'permissions' ||
        key === 'fetch' && parentPath.startsWith('permissions')
      ) {
        externalKeys.push({ lineNumber: token.lineNumber, path: fullPath, value: value || null });
      }

      if (fullPath === 'app.runtime.name') {
        runtimeName = value;
      }
      if (fullPath === 'app.id') {
        appId = value;
      }
      if (parentPath === 'modules.consumer' && key === 'queue') {
        consumers.push({ queue: value, lineNumber: token.lineNumber });
      }

      // Push container keys onto the indentation stack
      if (!rawValue) {
        stack.push({ indent: token.indent, key });
      } else if (isListItem) {
        // Inline mapping inside a list item, e.g., `- key: forgeaudit-scan-consumer`
        // Allow subsequent sibling properties at greater indent to inherit parent list path
        stack.push({ indent: token.indent, key: '__item__' });
        // Actually, keep parentPath clean for sibling keys under `- key:`
        stack.pop();
      }
    }
  }

  // Fallback check for `queue:` directly under `modules.consumer` items
  if (consumers.length === 0) {
    let inConsumerSection = false;
    let consumerIndent = -1;
    for (const token of tokens) {
      if (token.text === 'consumer:') {
        inConsumerSection = true;
        consumerIndent = token.indent;
        continue;
      }
      if (inConsumerSection && token.indent <= consumerIndent) {
        inConsumerSection = false;
      }
      if (inConsumerSection && token.text.startsWith('queue:')) {
        const queueName = token.text.slice('queue:'.length).trim().replace(/^['"]|['"]$/g, '');
        consumers.push({ queue: queueName, lineNumber: token.lineNumber });
      }
    }
  }

  return {
    scopes,
    externalKeys,
    externalUrls,
    consumers,
    runtimeName,
    appId,
  };
}

/**
 * Evaluate a Forge manifest.yml string for strict zero-egress and read-only compliance.
 * @param {string} rawYaml
 */
export function auditForgeManifest(rawYaml) {
  const parsed = parseForgeManifest(rawYaml);
  const violations = [];

  if (parsed.scopes.length === 0) {
    violations.push({
      code: 'MANIFEST-001',
      severity: 'CRITICAL',
      message: 'No permissions.scopes declared in manifest.yml.',
    });
  }

  for (const scope of parsed.scopes) {
    if (FORBIDDEN_SCOPE_PREFIXES.some((prefix) => scope.startsWith(prefix))) {
      violations.push({
        code: 'MANIFEST-002',
        severity: 'CRITICAL',
        message: `Forbidden mutating/admin scope detected: "${scope}". ForgeAudit must remain strictly read-only.`,
      });
    } else if (!ALLOWED_READ_ONLY_SCOPES.includes(scope)) {
      violations.push({
        code: 'MANIFEST-003',
        severity: 'HIGH',
        message: `Scope "${scope}" is not in the approved read-only allowlist (${ALLOWED_READ_ONLY_SCOPES.join(', ')}).`,
      });
    }
  }

  for (const requiredScope of ALLOWED_READ_ONLY_SCOPES) {
    if (!parsed.scopes.includes(requiredScope)) {
      violations.push({
        code: 'MANIFEST-004',
        severity: 'MEDIUM',
        message: `Required ForgeAudit scope "${requiredScope}" is missing from permissions.scopes.`,
      });
    }
  }

  if (parsed.externalKeys.length > 0) {
    for (const ext of parsed.externalKeys) {
      violations.push({
        code: 'MANIFEST-005',
        severity: 'CRITICAL',
        message: `External egress permission detected at line ${ext.lineNumber} (${ext.path}). Breaks "Runs on Atlassian" zero-egress guarantee.`,
      });
    }
  }

  if (parsed.externalUrls.length > 0) {
    for (const urlHit of parsed.externalUrls) {
      violations.push({
        code: 'MANIFEST-006',
        severity: 'CRITICAL',
        message: `External HTTP/HTTPS URL detected at line ${urlHit.lineNumber}: "${urlHit.text}". Zero outbound endpoints permitted.`,
      });
    }
  }

  if (!parsed.runtimeName || !ALLOWED_RUNTIMES.includes(parsed.runtimeName)) {
    violations.push({
      code: 'MANIFEST-007',
      severity: 'HIGH',
      message: `Unsupported or missing Forge runtime "${parsed.runtimeName ?? 'none'}". Expected one of: ${ALLOWED_RUNTIMES.join(', ')}.`,
    });
  }

  if (parsed.consumers.length === 0) {
    violations.push({
      code: 'MANIFEST-008',
      severity: 'HIGH',
      message: 'Missing Forge Async Events consumer module required for chunked background auditing.',
    });
  }

  const compliant = violations.length === 0;
  return {
    compliant,
    badgeEligible: compliant ? 'Runs on Atlassian' : 'NOT_ELIGIBLE',
    zeroEgressVerified: parsed.externalKeys.length === 0 && parsed.externalUrls.length === 0,
    readOnlyVerified:
      parsed.scopes.length > 0 &&
      parsed.scopes.every((s) => ALLOWED_READ_ONLY_SCOPES.includes(s)),
    runtime: parsed.runtimeName,
    appId: parsed.appId,
    scopes: [...parsed.scopes],
    consumers: [...parsed.consumers],
    violations,
  };
}
