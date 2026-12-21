/**
 * ForgeAudit Async Events Chunked Scanner Engine
 *
 * Designed around Atlassian Forge runtime constraints:
 *   - Cursor-paginated Jira Cloud enhanced search (`nextPageToken`, max chunk size <= 50)
 *   - Checkpointing into Forge Key-Value Storage (`storage:app`) with per-chunk partitioning
 *     to stay safely below Forge KVS per-key size limits (240 KiB)
 *   - Strictly idempotent chunk consumption to handle Forge Async Events at-least-once
 *     delivery and transient retries without duplicating findings or corrupting state.
 */

import {
  DEFAULT_POLICY,
  ENGINE_VERSION,
  SOD_RULES,
  buildAuditSummary,
  compareIssueKeys,
  evaluateIssue,
} from './sod-engine.mjs';

export const DEFAULT_CHUNK_SIZE = 25;
export const MAX_CHUNK_SIZE = 50;

/**
 * Build a deterministic Jira JQL query from structured audit parameters.
 */
export function buildAuditJql({ projectKeys = [], fromDate = null, toDate = null, jqlOverride = null } = {}) {
  if (jqlOverride && String(jqlOverride).trim()) {
    return String(jqlOverride).trim();
  }
  const clauses = [];
  const cleanProjects = projectKeys
    .map((p) => String(p).trim().toUpperCase())
    .filter(Boolean)
    .sort();

  if (cleanProjects.length === 1) {
    clauses.push(`project = ${cleanProjects[0]}`);
  } else if (cleanProjects.length > 1) {
    clauses.push(`project in (${cleanProjects.join(', ')})`);
  }

  if (fromDate) {
    clauses.push(`updated >= "${String(fromDate).trim()}"`);
  }
  if (toDate) {
    clauses.push(`updated <= "${String(toDate).trim()}"`);
  }

  const where = clauses.length > 0 ? `${clauses.join(' AND ')} ` : '';
  return `${where}ORDER BY key ASC`;
}

/**
 * In-memory Storage adapter conforming to the `@forge/storage` contract.
 * Serializes through JSON on every set/get to faithfully mirror Forge KVS behavior.
 */
export class InMemoryStorageAdapter {
  constructor() {
    this._store = new Map();
    this.metrics = { reads: 0, writes: 0, deletes: 0 };
  }

  async get(key) {
    this.metrics.reads += 1;
    if (!this._store.has(key)) return undefined;
    return JSON.parse(this._store.get(key));
  }

  async set(key, value) {
    this.metrics.writes += 1;
    const serialized = JSON.stringify(value);
    if (Buffer.byteLength(serialized, 'utf8') > 240 * 1024) {
      throw new Error(`Forge KVS key "${key}" exceeds 240 KiB limit.`);
    }
    this._store.set(key, serialized);
  }

  async delete(key) {
    this.metrics.deletes += 1;
    this._store.delete(key);
  }

  keys() {
    return [...this._store.keys()].sort();
  }
}

/**
 * In-memory Async Events Queue adapter conforming to `@forge/events` `Queue.push()`.
 */
export class InMemoryQueueAdapter {
  constructor({ key = 'forgeaudit-scan-queue' } = {}) {
    this.key = key;
    this.pending = [];
    this.history = [];
  }

  async push(payload) {
    const items = Array.isArray(payload) ? payload : [payload];
    for (const item of items) {
      const cloned = JSON.parse(JSON.stringify(item));
      this.pending.push(cloned);
      this.history.push(cloned);
    }
    return `job-${this.history.length}`;
  }

  /**
   * Drain queued chunk events through a consumer handler (for local CLI & integration testing).
   */
  async drain(handler, { maxIterations = 1000 } = {}) {
    const outcomes = [];
    let iterations = 0;
    while (this.pending.length > 0) {
      iterations += 1;
      if (iterations > maxIterations) {
        throw new Error(`Queue drain exceeded maxIterations (${maxIterations}).`);
      }
      const nextPayload = this.pending.shift();
      const result = await handler({ body: nextPayload });
      outcomes.push(result);
    }
    return outcomes;
  }
}

/**
 * Local Jira Cloud REST API v3 cursor-paginated client backed by an in-memory issue fixture array.
 * Implements `nextPageToken` cursor pagination matching `/rest/api/3/search/jql`.
 */
export class FixtureJiraClient {
  constructor(issues = []) {
    this._issues = [...issues].sort((a, b) => compareIssueKeys(a.key, b.key));
    this.calls = [];
  }

  _filterIssues({ projectKeys, fromDate, toDate }) {
    const allowedProjects =
      Array.isArray(projectKeys) && projectKeys.length > 0
        ? new Set(projectKeys.map((p) => String(p).trim().toUpperCase()))
        : null;
    const fromMs = fromDate ? Date.parse(`${fromDate}T00:00:00.000Z`) : null;
    const toMs = toDate ? Date.parse(`${toDate}T23:59:59.999Z`) : null;

    return this._issues.filter((issue) => {
      const pKey = String(issue?.fields?.project?.key ?? issue?.key?.split('-')[0] ?? '').toUpperCase();
      if (allowedProjects && !allowedProjects.has(pKey)) return false;

      const updatedStr = issue?.fields?.updated ?? issue?.fields?.created ?? null;
      if ((fromMs || toMs) && updatedStr) {
        const ts = Date.parse(updatedStr);
        if (Number.isFinite(ts)) {
          if (fromMs !== null && ts < fromMs) return false;
          if (toMs !== null && ts > toMs) return false;
        }
      }
      return true;
    });
  }

  async searchIssues({ jql, nextPageToken = null, maxResults = DEFAULT_CHUNK_SIZE, filter = {} }) {
    this.calls.push({ jql, nextPageToken, maxResults });
    const filtered = this._filterIssues(filter);

    let offset = 0;
    if (nextPageToken) {
      const decoded = Buffer.from(String(nextPageToken), 'base64url').toString('utf8');
      const parsed = JSON.parse(decoded);
      offset = Number.isInteger(parsed.offset) && parsed.offset >= 0 ? parsed.offset : 0;
    }

    const pageSize = Math.min(Math.max(1, Number(maxResults) || DEFAULT_CHUNK_SIZE), MAX_CHUNK_SIZE);
    const slice = filtered.slice(offset, offset + pageSize);
    const nextOffset = offset + slice.length;
    const isLast = nextOffset >= filtered.length;
    const nextToken = isLast
      ? null
      : Buffer.from(JSON.stringify({ offset: nextOffset }), 'utf8').toString('base64url');

    return {
      issues: slice,
      nextPageToken: nextToken,
      isLast,
      totalMatched: filtered.length,
    };
  }
}

/**
 * Storage key helpers for deterministic checkpoint layout.
 */
function metaKey(scanId) {
  return `scan:${scanId}:meta`;
}

function chunkReceiptKey(scanId, chunkSeq) {
  return `scan:${scanId}:chunk:${chunkSeq}:receipt`;
}

function chunkFindingsKey(scanId, chunkSeq) {
  return `scan:${scanId}:chunk:${chunkSeq}:findings`;
}

function summaryKey(scanId) {
  return `scan:${scanId}:summary`;
}

/**
 * ForgeAudit Chunked Scanner Orchestrator.
 */
export class ForgeAuditScanner {
  constructor({ jiraClient, storage, queue, policy = DEFAULT_POLICY, now = () => new Date().toISOString() }) {
    if (!jiraClient) throw new Error('ForgeAuditScanner requires a jiraClient.');
    if (!storage) throw new Error('ForgeAuditScanner requires a storage adapter.');
    if (!queue) throw new Error('ForgeAuditScanner requires a queue adapter.');

    this.jiraClient = jiraClient;
    this.storage = storage;
    this.queue = queue;
    this.policy = { ...DEFAULT_POLICY, ...policy };
    this.now = now;
  }

  /**
   * Initialize a new scan checkpoint and push chunk #0 to the Forge Async Events queue.
   */
  async startScan({
    scanId,
    projectKeys = [],
    fromDate = null,
    toDate = null,
    chunkSize = DEFAULT_CHUNK_SIZE,
    jqlOverride = null,
  }) {
    if (!scanId || !String(scanId).trim()) {
      throw new Error('scanId is required to start a scan.');
    }
    const safeChunkSize = Math.min(Math.max(1, Number(chunkSize) || DEFAULT_CHUNK_SIZE), MAX_CHUNK_SIZE);
    const cleanProjects = projectKeys.map((p) => String(p).trim().toUpperCase()).filter(Boolean).sort();
    const jql = buildAuditJql({ projectKeys: cleanProjects, fromDate, toDate, jqlOverride });
    const startedAt = this.now();

    const meta = {
      scanId,
      status: 'QUEUED',
      jql,
      projectKeys: cleanProjects,
      fromDate,
      toDate,
      chunkSize: safeChunkSize,
      startedAt,
      updatedAt: startedAt,
      completedAt: null,
      processedChunks: 0,
      committedChunkSeqs: [],
      totalIssuesEvaluated: 0,
      lastCursor: null,
      nextCursor: null,
      retryDuplicatesSkipped: 0,
    };

    await this.storage.set(metaKey(scanId), meta);

    await this.queue.push({
      scanId,
      chunkSeq: 0,
      cursor: null,
      idempotencyKey: `${scanId}:0:START`,
    });

    return meta;
  }

  /**
   * Process a single chunk event from Forge Async Events with strict idempotency & checkpointing.
   */
  async processChunk(eventPayload) {
    const payload = eventPayload?.body ?? eventPayload;
    const { scanId, chunkSeq, cursor = null } = payload ?? {};

    if (!scanId || typeof chunkSeq !== 'number') {
      throw new Error('Invalid chunk event payload: scanId and numeric chunkSeq are required.');
    }

    const meta = await this.storage.get(metaKey(scanId));
    if (!meta) {
      throw new Error(`Scan checkpoint not found for scanId="${scanId}".`);
    }

    // Idempotency guard: if this chunkSeq was already committed, do not re-evaluate or duplicate findings.
    const existingReceipt = await this.storage.get(chunkReceiptKey(scanId, chunkSeq));
    if (existingReceipt && existingReceipt.committed === true) {
      meta.retryDuplicatesSkipped = (meta.retryDuplicatesSkipped ?? 0) + 1;
      meta.updatedAt = this.now();
      await this.storage.set(metaKey(scanId), meta);

      // Crash recovery: if previous invocation committed the chunk but crashed before enqueuing next chunk
      if (existingReceipt.nextCursor && !existingReceipt.nextChunkEnqueued) {
        await this.queue.push({
          scanId,
          chunkSeq: chunkSeq + 1,
          cursor: existingReceipt.nextCursor,
          idempotencyKey: `${scanId}:${chunkSeq + 1}:${existingReceipt.nextCursor}`,
        });
        existingReceipt.nextChunkEnqueued = true;
        await this.storage.set(chunkReceiptKey(scanId, chunkSeq), existingReceipt);
      }

      return {
        status: 'DUPLICATE_SKIPPED',
        scanId,
        chunkSeq,
        issueCount: existingReceipt.issueCount,
        hasMore: Boolean(existingReceipt.nextCursor),
      };
    }

    // Fetch next page using Jira Cloud cursor pagination
    const page = await this.jiraClient.searchIssues({
      jql: meta.jql,
      nextPageToken: cursor,
      maxResults: meta.chunkSize,
      filter: {
        projectKeys: meta.projectKeys,
        fromDate: meta.fromDate,
        toDate: meta.toDate,
      },
    });

    const issues = Array.isArray(page.issues) ? page.issues : [];
    const chunkFindings = issues.map((issue) => evaluateIssue(issue, this.policy));
    const hasMore = Boolean(page.nextPageToken) && page.isLast !== true;
    const nextCursor = hasMore ? page.nextPageToken : null;

    // 1. Persist chunk findings in isolated KVS key
    await this.storage.set(chunkFindingsKey(scanId, chunkSeq), chunkFindings);

    // 2. Write idempotency receipt BEFORE enqueueing next chunk
    const receipt = {
      scanId,
      chunkSeq,
      cursor,
      nextCursor,
      issueCount: chunkFindings.length,
      issueKeys: chunkFindings.map((f) => f.issueKey),
      committed: true,
      nextChunkEnqueued: false,
      committedAt: this.now(),
    };
    await this.storage.set(chunkReceiptKey(scanId, chunkSeq), receipt);

    // 3. Update checkpoint metadata
    const committedSet = new Set(meta.committedChunkSeqs ?? []);
    committedSet.add(chunkSeq);
    meta.committedChunkSeqs = [...committedSet].sort((a, b) => a - b);
    meta.processedChunks = meta.committedChunkSeqs.length;
    meta.lastCursor = cursor;
    meta.nextCursor = nextCursor;
    meta.updatedAt = this.now();
    meta.status = hasMore ? 'IN_PROGRESS' : 'FINALIZING';

    // Recompute evaluated count deterministically from committed receipts
    let totalCount = 0;
    for (const seq of meta.committedChunkSeqs) {
      const r = seq === chunkSeq ? receipt : await this.storage.get(chunkReceiptKey(scanId, seq));
      totalCount += r?.issueCount ?? 0;
    }
    meta.totalIssuesEvaluated = totalCount;
    await this.storage.set(metaKey(scanId), meta);

    // 4. Enqueue next chunk OR finalize scan
    if (hasMore) {
      await this.queue.push({
        scanId,
        chunkSeq: chunkSeq + 1,
        cursor: nextCursor,
        idempotencyKey: `${scanId}:${chunkSeq + 1}:${nextCursor}`,
      });
      receipt.nextChunkEnqueued = true;
      await this.storage.set(chunkReceiptKey(scanId, chunkSeq), receipt);

      return {
        status: 'CHUNK_PROCESSED',
        scanId,
        chunkSeq,
        issueCount: chunkFindings.length,
        hasMore: true,
        nextCursor,
      };
    }

    // Finalize: merge all chunks, deduplicate by issueKey defensively, compute final summary
    const mergedFindings = await this._loadAllFindings(scanId, meta.committedChunkSeqs);
    const summary = buildAuditSummary(mergedFindings);

    meta.status = 'COMPLETED';
    meta.completedAt = this.now();
    meta.updatedAt = meta.completedAt;
    meta.totalIssuesEvaluated = mergedFindings.length;
    await this.storage.set(metaKey(scanId), meta);
    await this.storage.set(summaryKey(scanId), summary);

    return {
      status: 'COMPLETED',
      scanId,
      chunkSeq,
      issueCount: chunkFindings.length,
      hasMore: false,
      totalIssuesEvaluated: mergedFindings.length,
      summary,
    };
  }

  async _loadAllFindings(scanId, committedChunkSeqs) {
    const byKey = new Map();
    for (const seq of committedChunkSeqs) {
      const chunkFindings = (await this.storage.get(chunkFindingsKey(scanId, seq))) ?? [];
      for (const finding of chunkFindings) {
        byKey.set(finding.issueKey, finding);
      }
    }
    return [...byKey.values()].sort((a, b) => compareIssueKeys(a.issueKey, b.issueKey));
  }

  async getScanStatus(scanId) {
    return this.storage.get(metaKey(scanId));
  }

  /**
   * Reconstruct the complete canonical audit report from checkpointed KVS keys.
   */
  async getScanReport(scanId) {
    const meta = await this.storage.get(metaKey(scanId));
    if (!meta) {
      throw new Error(`Scan not found for scanId="${scanId}".`);
    }
    const findings = await this._loadAllFindings(scanId, meta.committedChunkSeqs ?? []);
    const summary = (await this.storage.get(summaryKey(scanId))) ?? buildAuditSummary(findings);

    return {
      schemaVersion: '1.0.0',
      generator: 'ForgeAudit',
      engineVersion: ENGINE_VERSION,
      scan: {
        scanId: meta.scanId,
        status: meta.status,
        jql: meta.jql,
        projectKeys: meta.projectKeys,
        fromDate: meta.fromDate,
        toDate: meta.toDate,
        chunkSize: meta.chunkSize,
        processedChunks: meta.processedChunks,
        retryDuplicatesSkipped: meta.retryDuplicatesSkipped ?? 0,
        startedAt: meta.startedAt,
        completedAt: meta.completedAt,
      },
      ruleCatalog: SOD_RULES,
      summary,
      findings,
    };
  }
}
