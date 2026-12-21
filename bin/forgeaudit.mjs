#!/usr/bin/env node
/**
 * ForgeAudit Standalone CLI
 *
 * Zero-dependency command-line tool for:
 *   - Running end-to-end chunked Jira SoD scans against exported/fixture datasets
 *   - Generating tamper-evident SHA-256 evidence bundles
 *   - Independently verifying bundle cryptographic integrity offline
 *   - Auditing `manifest.yml` for "Runs on Atlassian" zero-egress compliance
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { auditForgeManifest } from '../src/manifest-guard.mjs';
import {
  FixtureJiraClient,
  ForgeAuditScanner,
  InMemoryQueueAdapter,
  InMemoryStorageAdapter,
} from '../src/scanner.mjs';
import { verifyEvidenceBundle, writeEvidenceBundle } from '../src/exporter.mjs';

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const flags = {};
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = rest[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    }
  }
  return { command, flags };
}

function printUsage() {
  console.log(`ForgeAudit CLI (Zero-Dependency Offline Audit & Verifier)

Usage:
  forgeaudit scan --input <issues.json> --output <bundle-dir> [options]
    --project <KEYS>       Comma-separated Jira project keys (e.g., FIN,PAY)
    --from <YYYY-MM-DD>    Start date filter (inclusive)
    --to <YYYY-MM-DD>      End date filter (inclusive)
    --chunk-size <N>       Chunk page size for simulated Async Events scanner (default: 25)
    --scan-id <ID>         Explicit scan identifier (default: derived deterministically)
    --bundle-id <ID>       Explicit bundle identifier
    --generated-at <ISO>   Deterministic UTC ISO timestamp for reproducible hashing

  forgeaudit verify --bundle <bundle-dir> [--non-strict]
    Independently verifies SHA-256 hashes, bundleRootHash, and manifestContentHash.

  forgeaudit check-manifest --manifest <manifest.yml>
    Audits manifest.yml for "Runs on Atlassian" read-only & zero-egress compliance.
`);
}

async function runScan(flags) {
  if (!flags.input || !flags.output) {
    console.error('Error: `scan` requires --input <file.json> and --output <dir>.');
    process.exit(2);
  }

  const inputPath = resolve(flags.input);
  const raw = JSON.parse(readFileSync(inputPath, 'utf8'));
  const issues = Array.isArray(raw) ? raw : Array.isArray(raw.issues) ? raw.issues : [];

  const projectKeys = flags.project
    ? String(flags.project)
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean)
    : [];
  const fromDate = flags.from ?? null;
  const toDate = flags.to ?? null;
  const chunkSize = flags['chunk-size'] ? Number(flags['chunk-size']) : 25;
  const generatedAt = flags['generated-at'] ?? new Date().toISOString();
  const scanId =
    flags['scan-id'] ??
    `scan-${projectKeys.join('-').toLowerCase() || 'all'}-${fromDate ?? 'start'}-${toDate ?? 'end'}`;
  const bundleId = flags['bundle-id'] ?? `forgeaudit-${scanId}`;

  const storage = new InMemoryStorageAdapter();
  const queue = new InMemoryQueueAdapter();
  const jiraClient = new FixtureJiraClient(issues);
  const scanner = new ForgeAuditScanner({
    jiraClient,
    storage,
    queue,
    now: () => generatedAt,
  });

  await scanner.startScan({
    scanId,
    projectKeys,
    fromDate,
    toDate,
    chunkSize,
  });

  await queue.drain((event) => scanner.processChunk(event));
  const report = await scanner.getScanReport(scanId);
  const result = writeEvidenceBundle(report, flags.output, {
    bundleId,
    generatedAt,
  });

  const s = report.summary;
  console.log(`ForgeAudit Scan Complete`);
  console.log(`  Bundle Dir       : ${result.outputDir}`);
  console.log(`  Bundle ID        : ${result.manifest.bundleId}`);
  console.log(`  Chunks Processed : ${report.scan.processedChunks} (chunkSize=${report.scan.chunkSize})`);
  console.log(`  Changes Scanned  : ${s.totalIssuesScanned}`);
  console.log(`  Deployed Changes : ${s.deployedChangesCount}`);
  console.log(`  Compliant (3-Way): ${s.compliantDeployedCount} (${s.deployedComplianceRatePct}%)`);
  console.log(`  Non-Compliant    : ${s.nonCompliantCount} (${s.totalViolations} total violations)`);
  console.log(`  Bundle Root Hash : ${result.manifest.bundleRootHash}`);
  console.log(`  Manifest Hash    : ${result.manifest.manifestContentHash}`);
}

function runVerify(flags) {
  if (!flags.bundle) {
    console.error('Error: `verify` requires --bundle <bundle-dir>.');
    process.exit(2);
  }
  const strict = !flags['non-strict'];
  const verification = verifyEvidenceBundle(flags.bundle, { strict });

  if (verification.valid) {
    console.log(`VERIFIED: Evidence bundle passed all SHA-256 tamper-evidence checks.`);
    console.log(`  Bundle Dir       : ${verification.bundleDir}`);
    console.log(`  Bundle ID        : ${verification.bundleId}`);
    console.log(`  Files Checked    : ${verification.checkedFiles.length}`);
    console.log(`  Bundle Root Hash : ${verification.bundleRootHash}`);
    console.log(`  Manifest Hash    : ${verification.manifestContentHash}`);
    for (const f of verification.checkedFiles) {
      console.log(`    [OK] ${f.path} (${f.bytes} bytes) sha256=${f.sha256}`);
    }
    process.exit(0);
  }

  console.error(`VERIFICATION FAILED: Evidence bundle tamper or corruption detected!`);
  for (const err of verification.errors) {
    console.error(`  [FAIL] ${err}`);
  }
  process.exit(1);
}

function runCheckManifest(flags) {
  const manifestPath = resolve(flags.manifest ?? 'manifest.yml');
  const rawYaml = readFileSync(manifestPath, 'utf8');
  const audit = auditForgeManifest(rawYaml);

  if (audit.compliant) {
    console.log(`COMPLIANT: ${manifestPath} qualifies for "${audit.badgeEligible}".`);
    console.log(`  Runtime          : ${audit.runtime}`);
    console.log(`  Scopes           : ${audit.scopes.join(', ')}`);
    console.log(`  Zero Egress      : ${audit.zeroEgressVerified}`);
    console.log(`  Strictly ReadOnly: ${audit.readOnlyVerified}`);
    console.log(`  Async Consumers  : ${audit.consumers.map((c) => c.queue).join(', ')}`);
    process.exit(0);
  }

  console.error(`NON-COMPLIANT: ${manifestPath} failed ForgeAudit security guard checks!`);
  for (const v of audit.violations) {
    console.error(`  [${v.severity}] ${v.code}: ${v.message}`);
  }
  process.exit(1);
}

const { command, flags } = parseArgs(process.argv.slice(2));

if (!command || command === '--help' || command === '-h') {
  printUsage();
  process.exit(0);
}

if (command === 'scan') {
  await runScan(flags);
} else if (command === 'verify') {
  runVerify(flags);
} else if (command === 'check-manifest') {
  runCheckManifest(flags);
} else {
  console.error(`Unknown command: "${command}"`);
  printUsage();
  process.exit(2);
}
