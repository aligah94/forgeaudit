import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  FixtureJiraClient,
  ForgeAuditScanner,
  InMemoryQueueAdapter,
  InMemoryStorageAdapter,
} from '../src/scanner.mjs';
import {
  createForgeHandlers,
  createForgeJiraClient,
} from '../src/forge-handlers.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURE_PATH = resolve(__dirname, '..', 'fixtures', 'jira-change-sample.json');
const fixtureData = JSON.parse(readFileSync(FIXTURE_PATH, 'utf8'));

test('chunked scanner paginates across 4 cursor pages with chunkSize=4 and checkpoints each chunk in KVS', async () => {
  const storage = new InMemoryStorageAdapter();
  const queue = new InMemoryQueueAdapter();
  const jiraClient = new FixtureJiraClient(fixtureData.issues);
  const scanner = new ForgeAuditScanner({
    jiraClient,
    storage,
    queue,
    now: () => '2026-04-01T00:00:00.000Z',
  });

  const initialMeta = await scanner.startScan({
    scanId: 'q1-audit',
    projectKeys: ['FIN', 'PAY'],
    fromDate: '2026-01-01',
    toDate: '2026-03-31',
    chunkSize: 4,
  });
  assert.equal(initialMeta.status, 'QUEUED');
  assert.equal(queue.pending.length, 1);

  const outcomes = await queue.drain((event) => scanner.processChunk(event));
  assert.equal(outcomes.length, 4);
  assert.equal(outcomes[0].status, 'CHUNK_PROCESSED');
  assert.equal(outcomes[0].issueCount, 4);
  assert.equal(outcomes[1].issueCount, 4);
  assert.equal(outcomes[2].issueCount, 4);
  assert.equal(outcomes[3].status, 'COMPLETED');
  assert.equal(outcomes[3].issueCount, 2);

  // Verify Jira cursor API was called 4 times with non-null tokens after page 0
  assert.equal(jiraClient.calls.length, 4);
  assert.equal(jiraClient.calls[0].nextPageToken, null);
  assert.ok(jiraClient.calls[1].nextPageToken);
  assert.ok(jiraClient.calls[2].nextPageToken);
  assert.ok(jiraClient.calls[3].nextPageToken);

  const report = await scanner.getScanReport('q1-audit');
  assert.equal(report.scan.status, 'COMPLETED');
  assert.equal(report.scan.processedChunks, 4);
  assert.equal(report.summary.totalIssuesScanned, 14);
  assert.equal(report.findings.length, 14);
});

test('scanner handles Forge Async Events duplicate redelivery idempotently with zero duplicated findings', async () => {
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
    scanId: 'idempotent-test',
    projectKeys: ['FIN', 'PAY'],
    chunkSize: 5,
  });

  // Pop chunk #0 and process it twice (simulating at-least-once Forge Async Events retry)
  const chunk0Event = queue.pending.shift();
  const firstRun = await scanner.processChunk({ body: chunk0Event });
  assert.equal(firstRun.status, 'CHUNK_PROCESSED');
  assert.equal(firstRun.issueCount, 5);

  const duplicateRun = await scanner.processChunk({ body: chunk0Event });
  assert.equal(duplicateRun.status, 'DUPLICATE_SKIPPED');

  // Drain remaining chunks normally
  await queue.drain((event) => scanner.processChunk(event));

  const report = await scanner.getScanReport('idempotent-test');
  assert.equal(report.scan.status, 'COMPLETED');
  assert.equal(report.scan.retryDuplicatesSkipped, 1);
  assert.equal(report.findings.length, 14);
  assert.equal(report.summary.totalViolations, 11);
  // Jira API should have been called 3 times (5+5+4), NOT 4 times!
  assert.equal(jiraClient.calls.length, 3);
});

test('scanner recovers gracefully from transient Jira API failure on retry', async () => {
  const storage = new InMemoryStorageAdapter();
  const queue = new InMemoryQueueAdapter();
  const baseClient = new FixtureJiraClient(fixtureData.issues);
  let failOnce = true;

  const flakyJiraClient = {
    async searchIssues(params) {
      if (params.nextPageToken && failOnce) {
        failOnce = false;
        throw new Error('HTTP 429 Jira Cloud rate limit exceeded');
      }
      return baseClient.searchIssues(params);
    },
  };

  const scanner = new ForgeAuditScanner({
    jiraClient: flakyJiraClient,
    storage,
    queue,
    now: () => '2026-04-01T00:00:00.000Z',
  });

  await scanner.startScan({
    scanId: 'retry-recovery',
    chunkSize: 7,
  });

  // Process chunk 0 -> succeeds and enqueues chunk 1
  const chunk0 = queue.pending.shift();
  const res0 = await scanner.processChunk({ body: chunk0 });
  assert.equal(res0.status, 'CHUNK_PROCESSED');

  // Process chunk 1 -> first attempt throws 429
  const chunk1 = queue.pending.shift();
  await assert.rejects(() => scanner.processChunk({ body: chunk1 }), /429/);

  // Forge Async Events retries chunk 1 -> succeeds and completes scan
  const res1 = await scanner.processChunk({ body: chunk1 });
  assert.equal(res1.status, 'COMPLETED');
  assert.equal(res1.totalIssuesEvaluated, 14);
});

test('Forge runtime handlers wire scanChunkHandler, uiActions, and createForgeJiraClient cleanly', async () => {
  const storage = new InMemoryStorageAdapter();
  const queue = new InMemoryQueueAdapter();
  const capturedRequests = [];

  // Mock @forge/api surface
  const mockForgeApi = {
    route(strings, ...values) {
      return strings.reduce((acc, s, i) => acc + s + (values[i] ?? ''), '');
    },
    asApp() {
      return {
        async requestJira(url, init) {
          capturedRequests.push({ url, init });
          const body = JSON.parse(init.body);
          const subset = fixtureData.issues.slice(0, body.maxResults);
          return {
            ok: true,
            status: 200,
            async json() {
              return { issues: subset, nextPageToken: null, isLast: true };
            },
          };
        },
      };
    },
  };

  const forgeJiraClient = createForgeJiraClient(mockForgeApi);
  const handlers = createForgeHandlers({
    jiraClient: forgeJiraClient,
    storage,
    queue,
    now: () => '2026-04-01T00:00:00.000Z',
  });

  const started = await handlers.dispatchUiAction('startAuditScan', {
    payload: { scanId: 'forge-ui-scan', projectKeys: ['FIN'], chunkSize: 5 },
  });
  assert.equal(started.status, 'QUEUED');

  await queue.drain((event) => handlers.handleScanChunk(event));

  assert.equal(capturedRequests.length, 1);
  assert.equal(capturedRequests[0].url, '/rest/api/3/search/jql');
  assert.equal(capturedRequests[0].init.method, 'POST');

  const bundle = await handlers.dispatchUiAction('exportEvidenceBundle', {
    payload: {
      scanId: 'forge-ui-scan',
      bundleId: 'bundle-forge-ui',
      generatedAt: '2026-04-01T00:00:00.000Z',
    },
  });
  assert.equal(bundle.manifest.bundleId, 'bundle-forge-ui');
  assert.equal(bundle.manifest.files.length, 4);

  const manifestAudit = await handlers.dispatchUiAction('verifyManifestCompliance');
  assert.equal(manifestAudit.compliant, true);
  assert.equal(manifestAudit.badgeEligible, 'Runs on Atlassian');
});
