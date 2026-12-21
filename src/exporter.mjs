/**
 * ForgeAudit Tamper-Evident SHA-256 Evidence Bundle Exporter & Independent Verifier
 *
 * Generates canonical, reproducible, offline-verifiable audit evidence packages:
 *   1. `audit-report.json`      — Canonical key-sorted JSON report
 *   2. `sod-findings.csv`       — Strict RFC-4180 CSV (CRLF endings)
 *   3. `audit-report.md`        — Auditor-ready Markdown executive & findings report
 *   4. `audit-report.html`      — Zero-CDN, strict-CSP, print-ready self-contained HTML
 *   5. `evidence-manifest.json` — SHA-256 file hashes + bundleRootHash + manifestContentHash
 *
 * Zero external runtime dependencies (`node:crypto`, `node:fs`, `node:path` only).
 */

import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export const BUNDLE_SCHEMA_VERSION = '1.0.0';
export const GENERATOR_NAME = 'ForgeAudit';
export const GENERATOR_VERSION = '0.1.0';

/**
 * Recursively produce a key-sorted clone of any JSON-compatible value.
 */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalize(item));
  }
  const sorted = {};
  const keys = Object.keys(value).sort();
  for (const key of keys) {
    if (value[key] !== undefined) {
      sorted[key] = canonicalize(value[key]);
    }
  }
  return sorted;
}

/**
 * Deterministic canonical JSON stringification (sorted keys, 2-space indent, trailing LF).
 */
export function canonicalJsonStringify(value) {
  return `${JSON.stringify(canonicalize(value), null, 2)}\n`;
}

/**
 * Compute lowercase hex SHA-256 digest over a UTF-8 string or Buffer.
 * @param {string | Buffer} data
 */
export function sha256Hex(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  return createHash('sha256').update(buf).digest('hex');
}

/**
 * Escape a single CSV cell per RFC-4180.
 */
export function escapeCsvCell(value) {
  const str = value === null || value === undefined ? '' : String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Render findings to strict RFC-4180 CSV with CRLF (`\r\n`) record delimiters.
 */
export function renderFindingsCsv(report) {
  const headers = [
    'issue_key',
    'project_key',
    'summary',
    'issue_type',
    'current_status',
    'compliance_status',
    'three_way_sod_proven',
    'author_id',
    'author_name',
    'approver_id',
    'approver_name',
    'approved_at',
    'deployer_id',
    'deployer_name',
    'deployed_at',
    'violation_count',
    'violation_codes',
    'highest_severity',
    'evidence_refs',
  ];

  const rows = [headers.map(escapeCsvCell).join(',')];

  for (const f of report.findings ?? []) {
    const row = [
      f.issueKey,
      f.projectKey,
      f.summary,
      f.issueType,
      f.currentStatus,
      f.complianceStatus,
      f.threeWaySeparationProven ? 'true' : 'false',
      f.actors?.author?.accountId ?? '',
      f.actors?.author?.displayName ?? '',
      f.actors?.approver?.accountId ?? '',
      f.actors?.approver?.displayName ?? '',
      f.actors?.approver?.approvedAt ?? '',
      f.actors?.deployer?.accountId ?? '',
      f.actors?.deployer?.displayName ?? '',
      f.actors?.deployer?.deployedAt ?? '',
      String(f.violationCount ?? 0),
      (f.violations ?? []).map((v) => `${v.ruleId}:${v.code}`).join('; '),
      f.highestSeverity ?? 'NONE',
      (f.evidenceRefs ?? []).join('; '),
    ];
    rows.push(row.map(escapeCsvCell).join(','));
  }

  return `${rows.join('\r\n')}\r\n`;
}

function escapeMdCell(value) {
  return String(value ?? '—').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * Render an auditor-ready Markdown report.
 */
export function renderAuditMarkdown(report, meta) {
  const s = report.summary;
  const scan = report.scan ?? {};
  const lines = [];

  lines.push('# ForgeAudit Change-Management & Segregation-of-Duties (SoD) Evidence Report');
  lines.push('');
  lines.push('> **Zero-Egress Guarantee**: Generated natively inside the Atlassian Forge boundary with strictly read-only Jira scopes (`read:jira-work`, `read:jira-user`, `storage:app`).');
  lines.push('');
  lines.push('## 1. Audit Scope & Provenance');
  lines.push('');
  lines.push('| Field | Value |');
  lines.push('| :--- | :--- |');
  lines.push(`| **Bundle ID** | \`${escapeMdCell(meta.bundleId)}\` |`);
  lines.push(`| **Generated At (UTC)** | \`${escapeMdCell(meta.generatedAt)}\` |`);
  lines.push(`| **Scan ID** | \`${escapeMdCell(scan.scanId ?? 'local-scan')}\` |`);
  lines.push(`| **Projects** | \`${escapeMdCell((scan.projectKeys ?? []).join(', ') || 'ALL')}\` |`);
  lines.push(`| **Date Window** | \`${escapeMdCell(scan.fromDate ?? 'UNBOUNDED')} -> ${escapeMdCell(scan.toDate ?? 'UNBOUNDED')}\` |`);
  lines.push(`| **JQL Query** | \`${escapeMdCell(scan.jql ?? 'N/A')}\` |`);
  lines.push(`| **Chunks Processed** | ${scan.processedChunks ?? 1} (chunk size: ${scan.chunkSize ?? 'N/A'}, duplicate retries skipped: ${scan.retryDuplicatesSkipped ?? 0}) |`);
  lines.push('');

  lines.push('## 2. Executive Compliance Scorecard');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| :--- | ---: |');
  lines.push(`| Total Change Tickets Scanned | ${s.totalIssuesScanned} |`);
  lines.push(`| Production Deployed Changes | ${s.deployedChangesCount} |`);
  lines.push(`| Compliant Deployed Changes (3-Way SoD Proven) | ${s.compliantDeployedCount} |`);
  lines.push(`| Non-Compliant Changes (Violations Found) | ${s.nonCompliantCount} |`);
  lines.push(`| In-Flight / Not Yet Deployed (Clean) | ${s.notDeployedCleanCount} |`);
  lines.push(`| **Deployed Change Compliance Rate** | **${s.deployedComplianceRatePct}%** |`);
  lines.push(`| Total SoD Control Violations | ${s.totalViolations} |`);
  lines.push(`| Critical / High Violations | ${s.countsBySeverity.CRITICAL} Critical / ${s.countsBySeverity.HIGH} High |`);
  lines.push('');

  lines.push('## 3. Control Framework Rule Breakdown');
  lines.push('');
  lines.push('| Rule ID | Code | Severity | Control Mapping | Violations |');
  lines.push('| :--- | :--- | :--- | :--- | ---: |');
  for (const rule of Object.values(report.ruleCatalog ?? {})) {
    const count = s.countsByRule[rule.ruleId] ?? 0;
    lines.push(
      `| \`${rule.ruleId}\` | \`${rule.code}\` | ${rule.severity} | ${rule.controls.join(', ')} | ${count} |`
    );
  }
  lines.push('');

  lines.push('## 4. Change-Control Audit Register');
  lines.push('');
  lines.push('| Issue | Status | 3-Way SoD | Author | Approver | Deployer | Violations |');
  lines.push('| :--- | :--- | :--- | :--- | :--- | :--- | :--- |');
  for (const f of report.findings ?? []) {
    const authorLabel = f.actors.author?.displayName ?? f.actors.author?.accountId ?? 'MISSING';
    const approverLabel = f.actors.approver
      ? f.actors.approver.displayName ?? f.actors.approver.accountId ?? 'UNATTRIBUTED'
      : 'NONE';
    const deployerLabel = f.actors.deployer
      ? f.actors.deployer.displayName ?? f.actors.deployer.accountId ?? 'UNATTRIBUTED'
      : 'NOT DEPLOYED';
    const violSummary =
      f.violations.length === 0
        ? 'None'
        : f.violations.map((v) => `\`${v.ruleId}\` ${v.code}`).join(', ');
    lines.push(
      `| \`${escapeMdCell(f.issueKey)}\` | **${f.complianceStatus}** | ${f.threeWaySeparationProven ? 'PROVEN' : 'NO'} | ${escapeMdCell(authorLabel)} | ${escapeMdCell(approverLabel)} | ${escapeMdCell(deployerLabel)} | ${violSummary} |`
    );
  }
  lines.push('');

  const nonCompliant = (report.findings ?? []).filter((f) => f.violations.length > 0);
  if (nonCompliant.length > 0) {
    lines.push('## 5. Detailed Exception & Remediation Register');
    lines.push('');
    for (const f of nonCompliant) {
      lines.push(`### ${f.issueKey}: ${f.summary}`);
      lines.push('');
      for (const v of f.violations) {
        lines.push(`- **[${v.severity}] \`${v.ruleId}\` (${v.code})**: ${v.detail}`);
        lines.push(`  - Controls: ${v.controls.join(', ')}`);
        lines.push(`  - Evidence Refs: \`${v.evidenceRefs.join('`, `')}\``);
      }
      lines.push('');
    }
  }

  lines.push('## 6. Independent Cryptographic Verification');
  lines.push('');
  lines.push('Auditors can independently verify bundle tamper-evidence offline using Node.js 22+ with zero network access:');
  lines.push('');
  lines.push('```bash');
  lines.push('node bin/forgeaudit.mjs verify --bundle <bundle-directory>');
  lines.push('```');
  lines.push('');

  return `${lines.join('\n')}`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function statusBadgeClass(status) {
  if (status === 'COMPLIANT') return 'badge-pass';
  if (status === 'NON_COMPLIANT') return 'badge-fail';
  return 'badge-neutral';
}

function severityBadgeClass(severity) {
  if (severity === 'CRITICAL') return 'sev-critical';
  if (severity === 'HIGH') return 'sev-high';
  return 'sev-low';
}

/**
 * Render a 100% self-contained, zero-CDN, strict-CSP, print-ready HTML evidence report.
 */
export function renderAuditHtml(report, meta) {
  const s = report.summary;
  const scan = report.scan ?? {};

  const ruleRows = Object.values(report.ruleCatalog ?? {})
    .map((rule) => {
      const count = s.countsByRule[rule.ruleId] ?? 0;
      return `<tr>
        <td><code>${escapeHtml(rule.ruleId)}</code></td>
        <td><code>${escapeHtml(rule.code)}</code></td>
        <td><span class="sev ${severityBadgeClass(rule.severity)}">${escapeHtml(rule.severity)}</span></td>
        <td>${escapeHtml(rule.controls.join(', '))}</td>
        <td class="num"><strong>${count}</strong></td>
      </tr>`;
    })
    .join('\n');

  const findingRows = (report.findings ?? [])
    .map((f) => {
      const authorText = f.actors.author?.displayName
        ? `${f.actors.author.displayName} (${f.actors.author.accountId ?? 'missing-id'})`
        : f.actors.author?.accountId ?? 'MISSING';
      const approverText = f.actors.approver
        ? `${f.actors.approver.displayName ?? 'Unknown'} (${f.actors.approver.accountId ?? 'missing-id'})`
        : '—';
      const deployerText = f.actors.deployer
        ? `${f.actors.deployer.displayName ?? 'Unknown'} (${f.actors.deployer.accountId ?? 'missing-id'})`
        : '—';
      const violationTags =
        f.violations.length === 0
          ? '<span class="muted">None</span>'
          : f.violations
              .map(
                (v) =>
                  `<div class="v-item"><span class="sev ${severityBadgeClass(v.severity)}">${escapeHtml(v.ruleId)}</span> ${escapeHtml(v.code)}</div>`
              )
              .join('');

      return `<tr>
        <td><strong><code>${escapeHtml(f.issueKey)}</code></strong><div class="sub">${escapeHtml(f.summary)}</div></td>
        <td><span class="badge ${statusBadgeClass(f.complianceStatus)}">${escapeHtml(f.complianceStatus)}</span></td>
        <td class="center">${f.threeWaySeparationProven ? 'YES' : 'NO'}</td>
        <td>${escapeHtml(authorText)}</td>
        <td>${escapeHtml(approverText)}<div class="sub">${escapeHtml(f.actors.approver?.approvedAt ?? '')}</div></td>
        <td>${escapeHtml(deployerText)}<div class="sub">${escapeHtml(f.actors.deployer?.deployedAt ?? '')}</div></td>
        <td>${violationTags}</td>
      </tr>`;
    })
    .join('\n');

  const exceptionBlocks = (report.findings ?? [])
    .filter((f) => f.violations.length > 0)
    .map((f) => {
      const items = f.violations
        .map(
          (v) => `<li>
            <span class="sev ${severityBadgeClass(v.severity)}">${escapeHtml(v.severity)}</span>
            <strong><code>${escapeHtml(v.ruleId)}</code> ${escapeHtml(v.code)}</strong>: ${escapeHtml(v.detail)}
            <div class="sub">Controls: ${escapeHtml(v.controls.join(', '))} | Evidence: <code>${escapeHtml(v.evidenceRefs.join(', '))}</code></div>
          </li>`
        )
        .join('\n');
      return `<div class="exception-card">
        <h3><code>${escapeHtml(f.issueKey)}</code> — ${escapeHtml(f.summary)}</h3>
        <ul>${items}</ul>
      </div>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  <title>ForgeAudit SoD Evidence Report — ${escapeHtml(meta.bundleId)}</title>
  <style>
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0f4c81;
      --pass-bg: #dcfce7;
      --pass-fg: #166534;
      --fail-bg: #fee2e2;
      --fail-fg: #991b1b;
      --high-bg: #ffedd5;
      --high-fg: #9a3412;
      --neutral-bg: #e2e8f0;
      --neutral-fg: #334155;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      font-size: 14px;
    }
    .container { max-width: 1200px; margin: 0 auto; }
    header {
      background: var(--accent);
      color: #ffffff;
      padding: 24px 28px;
      border-radius: 10px;
      margin-bottom: 20px;
    }
    header h1 { margin: 0 0 6px 0; font-size: 22px; }
    header p { margin: 0; opacity: 0.92; font-size: 13px; }
    .meta-strip {
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      margin-top: 12px;
      font-size: 12px;
      opacity: 0.95;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
    }
    .kpi .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi .value { font-size: 26px; font-weight: 700; margin-top: 4px; color: var(--text); }
    .section {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 20px;
      margin-bottom: 20px;
    }
    .section h2 { margin: 0 0 14px 0; font-size: 17px; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { border-bottom: 1px solid var(--border); padding: 10px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; color: var(--text); }
    td.num, th.num { text-align: right; }
    td.center, th.center { text-align: center; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
    .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
    .muted { color: var(--muted); }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.03em;
    }
    .badge-pass { background: var(--pass-bg); color: var(--pass-fg); }
    .badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
    .badge-neutral { background: var(--neutral-bg); color: var(--neutral-fg); }
    .sev {
      display: inline-block;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
    }
    .sev-critical { background: var(--fail-bg); color: var(--fail-fg); }
    .sev-high { background: var(--high-bg); color: var(--high-fg); }
    .sev-low { background: var(--neutral-bg); color: var(--neutral-fg); }
    .v-item { margin-bottom: 4px; }
    .exception-card {
      border: 1px solid #fecaca;
      background: #fff7f7;
      border-radius: 6px;
      padding: 14px;
      margin-bottom: 12px;
    }
    .exception-card h3 { margin: 0 0 8px 0; font-size: 14px; }
    .exception-card ul { margin: 0; padding-left: 18px; }
    .exception-card li { margin-bottom: 6px; }
    footer {
      font-size: 12px;
      color: var(--muted);
      text-align: center;
      padding: 12px 0;
    }
    @media print {
      body { background: #ffffff; padding: 0; }
      header { background: #0f172a; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
      .section, .kpi { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>ForgeAudit Segregation-of-Duties (SoD) Evidence Report</h1>
      <p>Native Atlassian Forge Zero-Egress Change-Management Audit — Proving Author != Approver != Deployer</p>
      <div class="meta-strip">
        <span><strong>Bundle ID:</strong> ${escapeHtml(meta.bundleId)}</span>
        <span><strong>Generated (UTC):</strong> ${escapeHtml(meta.generatedAt)}</span>
        <span><strong>Projects:</strong> ${escapeHtml((scan.projectKeys ?? []).join(', ') || 'ALL')}</span>
        <span><strong>Window:</strong> ${escapeHtml(scan.fromDate ?? 'UNBOUNDED')} to ${escapeHtml(scan.toDate ?? 'UNBOUNDED')}</span>
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="label">Changes Scanned</div>
        <div class="value">${s.totalIssuesScanned}</div>
      </div>
      <div class="kpi">
        <div class="label">Deployed Changes</div>
        <div class="value">${s.deployedChangesCount}</div>
      </div>
      <div class="kpi">
        <div class="label">3-Way SoD Proven</div>
        <div class="value">${s.compliantDeployedCount}</div>
      </div>
      <div class="kpi">
        <div class="label">Non-Compliant Tickets</div>
        <div class="value">${s.nonCompliantCount}</div>
      </div>
      <div class="kpi">
        <div class="label">Deployed Compliance</div>
        <div class="value">${s.deployedComplianceRatePct}%</div>
      </div>
      <div class="kpi">
        <div class="label">Total Violations</div>
        <div class="value">${s.totalViolations}</div>
      </div>
    </div>

    <div class="section">
      <h2>1. Control Framework Breakdown (SOC 2 CC8.1 / ISO 27001 A.8.32 / SOX ITGC)</h2>
      <table>
        <thead>
          <tr>
            <th>Rule ID</th>
            <th>Code</th>
            <th>Severity</th>
            <th>Mapped Controls</th>
            <th class="num">Violations</th>
          </tr>
        </thead>
        <tbody>
          ${ruleRows}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>2. Change-Control Audit Register</h2>
      <table>
        <thead>
          <tr>
            <th>Issue</th>
            <th>Status</th>
            <th class="center">3-Way SoD</th>
            <th>Author</th>
            <th>Approver</th>
            <th>Deployer</th>
            <th>Violations</th>
          </tr>
        </thead>
        <tbody>
          ${findingRows}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>3. Exception &amp; Violation Details</h2>
      ${exceptionBlocks || '<p class="muted">Zero Segregation-of-Duties violations detected in this audit window.</p>'}
    </div>

    <footer>
      Generated offline by ${escapeHtml(GENERATOR_NAME)} v${escapeHtml(GENERATOR_VERSION)} | Zero external scripts or CDNs | Verify SHA-256 hashes against <code>evidence-manifest.json</code>.
    </footer>
  </div>
</body>
</html>
`;
}

/**
 * Compute deterministic root digest across sorted manifest file descriptors.
 */
export function computeBundleRootHash(files) {
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const lines = sorted.map((f) => `${f.sha256}  ${f.path}\n`).join('');
  return sha256Hex(lines);
}

/**
 * Build all bundle files and cryptographic manifest in memory (zero filesystem side effects).
 */
export function buildEvidenceArtifacts(report, { bundleId = null, generatedAt = null } = {}) {
  const effectiveGeneratedAt = generatedAt ?? new Date().toISOString();
  const effectiveBundleId =
    bundleId ?? `forgeaudit-${report?.scan?.scanId ?? 'scan'}`;

  const bundleMeta = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    generator: GENERATOR_NAME,
    generatorVersion: GENERATOR_VERSION,
    bundleId: effectiveBundleId,
    generatedAt: effectiveGeneratedAt,
  };

  const fullJsonReport = {
    ...report,
    bundleMetadata: bundleMeta,
  };

  const artifactMap = {
    'audit-report.json': canonicalJsonStringify(fullJsonReport),
    'sod-findings.csv': renderFindingsCsv(report),
    'audit-report.md': renderAuditMarkdown(report, bundleMeta),
    'audit-report.html': renderAuditHtml(report, bundleMeta),
  };

  const sortedPaths = Object.keys(artifactMap).sort();
  const fileEntries = sortedPaths.map((filePath) => {
    const buf = Buffer.from(artifactMap[filePath], 'utf8');
    return {
      path: filePath,
      bytes: buf.byteLength,
      sha256: sha256Hex(buf),
    };
  });

  const bundleRootHash = computeBundleRootHash(fileEntries);

  const manifestPayload = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    generator: GENERATOR_NAME,
    generatorVersion: GENERATOR_VERSION,
    bundleId: effectiveBundleId,
    generatedAt: effectiveGeneratedAt,
    hashAlgorithm: 'SHA-256',
    scanScope: {
      scanId: report?.scan?.scanId ?? null,
      projectKeys: report?.scan?.projectKeys ?? [],
      fromDate: report?.scan?.fromDate ?? null,
      toDate: report?.scan?.toDate ?? null,
      jql: report?.scan?.jql ?? null,
      totalIssuesScanned: report?.summary?.totalIssuesScanned ?? 0,
      deployedChangesCount: report?.summary?.deployedChangesCount ?? 0,
      nonCompliantCount: report?.summary?.nonCompliantCount ?? 0,
      totalViolations: report?.summary?.totalViolations ?? 0,
    },
    files: fileEntries,
    bundleRootHash,
  };

  const manifestContentHash = sha256Hex(canonicalJsonStringify(manifestPayload));
  const manifest = {
    ...manifestPayload,
    manifestContentHash,
  };

  const manifestJson = canonicalJsonStringify(manifest);

  return {
    manifest,
    files: {
      ...artifactMap,
      'evidence-manifest.json': manifestJson,
    },
  };
}

/**
 * Write a complete tamper-evident evidence bundle to `outputDir`.
 */
export function writeEvidenceBundle(report, outputDir, options = {}) {
  const absDir = resolve(outputDir);
  mkdirSync(absDir, { recursive: true });

  const { manifest, files } = buildEvidenceArtifacts(report, options);
  const writtenPaths = [];

  for (const [relativeName, content] of Object.entries(files).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0
  )) {
    const dest = join(absDir, relativeName);
    writeFileSync(dest, content, 'utf8');
    writtenPaths.push(dest);
  }

  return {
    outputDir: absDir,
    manifest,
    writtenPaths,
  };
}

/**
 * Independently verify a tamper-evident ForgeAudit evidence bundle on disk.
 * Checks:
 *   1. `evidence-manifest.json` integrity (`manifestContentHash`)
 *   2. Every listed artifact exists, matches exact byte count, and matches SHA-256 digest
 *   3. `bundleRootHash` matches recomputed root hash across all files
 *   4. (Strict mode) Zero unexpected / injected files in bundle directory
 */
export function verifyEvidenceBundle(bundleDir, { strict = true } = {}) {
  const absDir = resolve(bundleDir);
  const errors = [];
  const checkedFiles = [];
  const manifestPath = join(absDir, 'evidence-manifest.json');

  let manifest;
  try {
    const rawManifest = readFileSync(manifestPath, 'utf8');
    manifest = JSON.parse(rawManifest);
  } catch (err) {
    return {
      valid: false,
      bundleDir: absDir,
      bundleId: null,
      bundleRootHash: null,
      manifestContentHash: null,
      checkedFiles: [],
      errors: [`Unable to read or parse evidence-manifest.json: ${err.message}`],
    };
  }

  if (manifest.hashAlgorithm !== 'SHA-256') {
    errors.push(`Unsupported hashAlgorithm "${manifest.hashAlgorithm}". Expected "SHA-256".`);
  }

  // 1. Verify manifestContentHash (catches tampering with manifest metadata fields)
  const { manifestContentHash, ...manifestWithoutSelfHash } = manifest;
  const expectedManifestHash = sha256Hex(canonicalJsonStringify(manifestWithoutSelfHash));
  if (!manifestContentHash || manifestContentHash !== expectedManifestHash) {
    errors.push(
      `Manifest integrity failure: manifestContentHash mismatch (recorded=${manifestContentHash ?? 'missing'}, computed=${expectedManifestHash}).`
    );
  }

  // 2. Verify each artifact file
  const declaredFiles = Array.isArray(manifest.files) ? manifest.files : [];
  if (declaredFiles.length === 0) {
    errors.push('Manifest lists zero evidence files.');
  }

  const recomputedEntries = [];
  for (const entry of declaredFiles) {
    const targetPath = join(absDir, entry.path);
    try {
      const stats = statSync(targetPath);
      const buf = readFileSync(targetPath);
      const actualHash = sha256Hex(buf);
      const sizeMatch = stats.size === entry.bytes;
      const hashMatch = actualHash === entry.sha256;

      checkedFiles.push({
        path: entry.path,
        bytes: stats.size,
        expectedBytes: entry.bytes,
        sha256: actualHash,
        expectedSha256: entry.sha256,
        valid: sizeMatch && hashMatch,
      });

      recomputedEntries.push({ path: entry.path, sha256: actualHash });

      if (!sizeMatch) {
        errors.push(
          `Byte-size mismatch for "${entry.path}" (recorded=${entry.bytes}, actual=${stats.size}).`
        );
      }
      if (!hashMatch) {
        errors.push(
          `SHA-256 tamper detected in "${entry.path}" (recorded=${entry.sha256}, actual=${actualHash}).`
        );
      }
    } catch (err) {
      checkedFiles.push({
        path: entry.path,
        valid: false,
        error: err.message,
      });
      errors.push(`Missing or unreadable evidence file "${entry.path}": ${err.message}`);
    }
  }

  // 3. Verify bundleRootHash
  const computedRootHash = computeBundleRootHash(recomputedEntries);
  if (!manifest.bundleRootHash || computedRootHash !== manifest.bundleRootHash) {
    errors.push(
      `bundleRootHash mismatch (recorded=${manifest.bundleRootHash ?? 'missing'}, computed=${computedRootHash}).`
    );
  }

  // 4. Strict mode: ensure no unexpected extra files were injected into the bundle directory
  if (strict) {
    const allowedNames = new Set([
      'evidence-manifest.json',
      ...declaredFiles.map((f) => f.path),
    ]);
    const dirEntries = readdirSync(absDir).sort();
    for (const name of dirEntries) {
      if (!allowedNames.has(name)) {
        errors.push(`Unexpected unauthorized file found in evidence bundle directory: "${name}".`);
      }
    }
  }

  return {
    valid: errors.length === 0,
    bundleDir: absDir,
    bundleId: manifest.bundleId ?? null,
    bundleRootHash: manifest.bundleRootHash ?? null,
    manifestContentHash: manifest.manifestContentHash ?? null,
    checkedFiles,
    errors,
  };
}
