import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  FixtureJiraClient,
  ForgeAuditScanner,
  InMemoryQueueAdapter,
  InMemoryStorageAdapter,
} from '../src/scanner.mjs';
import {
  verifyEvidenceBundle,
  writeEvidenceBundle,
} from '../src/exporter.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = resolve(__dirname, '..');
const FIXTURE_PATH = resolve(ROOT_DIR, 'fixtures', 'jira-change-sample.json');
const CLI_PATH = resolve(ROOT_DIR, 'bin', 'forgeaudit.mjs');
const fixtureData = JSON.parse(readFileSync(FIXTURE_PATH, 'utf8'));

async function runFixtureScan() {
  const storage = new InMemoryStorageAdapter();
  const queue = new InMemoryQueueAdapter();
  const jiraClient = new FixtureJiraClient(fixtureData.issues);
  const scanner = new ForgeAuditScanner({
    jiraClient,
    storage,
    queue,
    now: () => '2026-04-01T00:00:00.000Z',
  });
  await scanner.startScan({
    scanId: 'export-test-scan',
    projectKeys: ['FIN', 'PAY'],
    fromDate: '2026-01-01',
    toDate: '2026-03-31',
    chunkSize: 4,
  });
  await queue.drain((event) => scanner.processChunk(event));
  return scanner.getScanReport('export-test-scan');
}

test('evidence bundle export is byte-for-byte deterministic, RFC-4180 CSV valid, zero-CDN HTML, and verifies cleanly', async () => {
  const report = await runFixtureScan();
  const dirA = mkdtempSync(join(tmpdir(), 'forgeaudit-a-'));
  const dirB = mkdtempSync(join(tmpdir(), 'forgeaudit-b-'));

  try {
    const resA = writeEvidenceBundle(report, dirA, {
      bundleId: 'bundle-repro',
      generatedAt: '2026-04-01T00:00:00.000Z',
    });
    const resB = writeEvidenceBundle(report, dirB, {
      bundleId: 'bundle-repro',
      generatedAt: '2026-04-01T00:00:00.000Z',
    });

    // Reproducibility check
    assert.equal(resA.manifest.bundleRootHash, resB.manifest.bundleRootHash);
    assert.equal(resA.manifest.manifestContentHash, resB.manifest.manifestContentHash);
    assert.deepEqual(resA.manifest.files, resB.manifest.files);

    // Independent verification check
    const verification = verifyEvidenceBundle(dirA);
    assert.equal(verification.valid, true, `Unexpected errors: ${JSON.stringify(verification.errors)}`);
    assert.equal(verification.checkedFiles.length, 4);

    // RFC-4180 CSV check (CRLF line endings + escaped comma and doubled quotes on FIN-101)
    const csv = readFileSync(join(dirA, 'sod-findings.csv'), 'utf8');
    assert.ok(csv.includes('\r\n'), 'CSV must use CRLF line endings per RFC-4180');
    assert.ok(
      csv.includes('"Upgrade ledger rounding precision, ""ISO-4217"" FX tables"'),
      'CSV must escape commas and double quotes per RFC-4180'
    );

    // Zero-CDN HTML check (zero external URLs, strict CSP header present)
    const html = readFileSync(join(dirA, 'audit-report.html'), 'utf8');
    assert.ok(
      html.includes('Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:;"'),
      'HTML report must enforce strict offline CSP'
    );
    assert.equal(/https?:\/\//i.test(html), false, 'HTML report must contain ZERO external http/https links or CDNs');
    assert.equal(/<script/i.test(html), false, 'HTML report must contain ZERO script tags');
  } finally {
    rmSync(dirA, { recursive: true, force: true });
    rmSync(dirB, { recursive: true, force: true });
  }
});

test('SHA-256 verifier detects 1-byte tampering in CSV, JSON, manifest metadata, missing files, and extra injected files', async () => {
  const report = await runFixtureScan();

  // Helper to create fresh bundle directory
  const makeFresh = () => {
    const dir = mkdtempSync(join(tmpdir(), 'forgeaudit-tamper-'));
    writeEvidenceBundle(report, dir, {
      bundleId: 'bundle-tamper-test',
      generatedAt: '2026-04-01T00:00:00.000Z',
    });
    return dir;
  };

  // 1. Tamper with 1 character in sod-findings.csv
  const d1 = makeFresh();
  try {
    const csvPath = join(d1, 'sod-findings.csv');
    const tampered = readFileSync(csvPath, 'utf8').replace('NON_COMPLIANT', 'COMPLIANT    ');
    writeFileSync(csvPath, tampered, 'utf8');
    const v1 = verifyEvidenceBundle(d1);
    assert.equal(v1.valid, false);
    assert.ok(v1.errors.some((e) => e.includes('SHA-256 tamper detected in "sod-findings.csv"')));
    assert.ok(v1.errors.some((e) => e.includes('bundleRootHash mismatch')));
  } finally {
    rmSync(d1, { recursive: true, force: true });
  }

  // 2. Tamper with metadata inside evidence-manifest.json
  const d2 = makeFresh();
  try {
    const manifestPath = join(d2, 'evidence-manifest.json');
    const m = JSON.parse(readFileSync(manifestPath, 'utf8'));
    m.generatedAt = '2026-04-02T00:00:00.000Z';
    writeFileSync(manifestPath, JSON.stringify(m, null, 2), 'utf8');
    const v2 = verifyEvidenceBundle(d2);
    assert.equal(v2.valid, false);
    assert.ok(v2.errors.some((e) => e.includes('manifestContentHash mismatch')));
  } finally {
    rmSync(d2, { recursive: true, force: true });
  }

  // 3. Delete an artifact file
  const d3 = makeFresh();
  try {
    unlinkSync(join(d3, 'audit-report.md'));
    const v3 = verifyEvidenceBundle(d3);
    assert.equal(v3.valid, false);
    assert.ok(v3.errors.some((e) => e.includes('Missing or unreadable evidence file "audit-report.md"')));
  } finally {
    rmSync(d3, { recursive: true, force: true });
  }

  // 4. Inject an unauthorized extra file
  const d4 = makeFresh();
  try {
    writeFileSync(join(d4, 'injected-notes.txt'), 'unofficial override', 'utf8');
    const v4 = verifyEvidenceBundle(d4);
    assert.equal(v4.valid, false);
    assert.ok(v4.errors.some((e) => e.includes('Unexpected unauthorized file')));
  } finally {
    rmSync(d4, { recursive: true, force: true });
  }
});

test('CLI end-to-end executes check-manifest, scan, and verify with exit code 0', () => {
  const outDir = mkdtempSync(join(tmpdir(), 'forgeaudit-cli-'));
  try {
    const manifestOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'check-manifest', '--manifest', resolve(ROOT_DIR, 'manifest.yml')],
      { encoding: 'utf8' }
    );
    assert.match(manifestOut, /COMPLIANT.*Runs on Atlassian/);

    const scanOut = execFileSync(
      process.execPath,
      [
        CLI_PATH,
        'scan',
        '--input',
        FIXTURE_PATH,
        '--output',
        outDir,
        '--project',
        'FIN,PAY',
        '--from',
        '2026-01-01',
        '--to',
        '2026-03-31',
        '--chunk-size',
        '4',
        '--generated-at',
        '2026-04-01T00:00:00.000Z',
      ],
      { encoding: 'utf8' }
    );
    assert.match(scanOut, /ForgeAudit Scan Complete/);
    assert.match(scanOut, /Chunks Processed : 4/);

    const verifyOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'verify', '--bundle', outDir],
      { encoding: 'utf8' }
    );
    assert.match(verifyOut, /VERIFIED: Evidence bundle passed all SHA-256 tamper-evidence checks/);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});
