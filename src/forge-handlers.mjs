/**
 * ForgeAudit Atlassian Forge Runtime Adapter Layer
 *
 * Bridges the zero-dependency core engine (`scanner.mjs`, `sod-engine.mjs`, `exporter.mjs`)
 * to native Atlassian Forge runtime SDKs (`@forge/api`, `@forge/events`, `@forge/storage`,
 * `@forge/resolver`) while maintaining 100% dependency-injected testability with zero
 * local `node_modules` required.
 *
 * Architectural Guarantee:
 *   - Uses ONLY `api.asApp().requestJira(...)` (strictly read-only GET/POST search)
 *   - Uses ONLY Forge-hosted `storage` (`storage:app`) and `Queue` (`@forge/events`)
 *   - ZERO external `fetch()` calls.
 */

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { ForgeAuditScanner } from './scanner.mjs';
import { auditForgeManifest } from './manifest-guard.mjs';
import { buildEvidenceArtifacts } from './exporter.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));

/**
 * Create a Jira Cloud REST API v3 client backed by `@forge/api` (`asApp().requestJira`).
 * Strictly calls read-only Jira endpoints inside the Atlassian cloud boundary.
 *
 * @param {object} forgeApi - `@forge/api` module (default export + `route` tagged template)
 */
export function createForgeJiraClient(forgeApi) {
  const apiDefault = forgeApi.default ?? forgeApi;
  const route = forgeApi.route;

  if (!apiDefault?.asApp || typeof route !== 'function') {
    throw new Error('Invalid @forge/api adapter: expected asApp() and route tagged template.');
  }

  return {
    async searchIssues({ jql, nextPageToken = null, maxResults = 25 }) {
      const payload = {
        jql,
        maxResults,
        expand: 'changelog',
        fields: [
          'project',
          'summary',
          'issuetype',
          'status',
          'created',
          'updated',
          'resolutiondate',
          'creator',
          'reporter',
          'assignee',
        ],
      };
      if (nextPageToken) {
        payload.nextPageToken = nextPageToken;
      }

      const response = await apiDefault
        .asApp()
        .requestJira(route`/rest/api/3/search/jql`, {
          method: 'POST',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        });

      if (!response.ok) {
        const text = typeof response.text === 'function' ? await response.text() : '';
        throw new Error(`Jira search failed with HTTP ${response.status}: ${text}`);
      }

      const data = await response.json();
      return {
        issues: Array.isArray(data.issues) ? data.issues : [],
        nextPageToken: data.nextPageToken ?? null,
        isLast: data.isLast ?? !data.nextPageToken,
      };
    },
  };
}

/**
 * Lazily load native Forge SDKs only when running inside Atlassian Forge runtime.
 */
async function loadDefaultForgeDeps() {
  const [forgeApi, forgeEvents, forgeStorage] = await Promise.all([
    import('@forge/api'),
    import('@forge/events'),
    import('@forge/storage'),
  ]);

  const QueueClass = forgeEvents.Queue ?? forgeEvents.default?.Queue;
  const storageObj = forgeStorage.storage ?? forgeStorage.default;

  return {
    jiraClient: createForgeJiraClient(forgeApi),
    storage: storageObj,
    queue: new QueueClass({ key: 'forgeaudit-scan-queue' }),
  };
}

/**
 * Factory creating the Forge Async Events consumer and Admin UI resolver handlers.
 * Accepts injected dependencies for zero-network unit & integration tests.
 */
export function createForgeHandlers(deps = null) {
  let cachedDeps = deps;

  async function resolveDeps() {
    if (!cachedDeps) {
      cachedDeps = await loadDefaultForgeDeps();
    }
    return cachedDeps;
  }

  async function getScanner() {
    const { jiraClient, storage, queue, now } = await resolveDeps();
    return new ForgeAuditScanner({ jiraClient, storage, queue, now });
  }

  /**
   * Forge Async Events Consumer (`modules.consumer` -> `scan-chunk-worker.handleScanChunk`).
   */
  async function handleScanChunk(event) {
    const scanner = await getScanner();
    return scanner.processChunk(event);
  }

  /**
   * UI Resolver action map (`modules.function` -> `audit-ui-resolver`).
   */
  const uiActions = {
    async startAuditScan({ payload = {} } = {}) {
      const scanner = await getScanner();
      const scanId = payload.scanId ?? `scan-${Date.now()}`;
      return scanner.startScan({
        scanId,
        projectKeys: payload.projectKeys ?? [],
        fromDate: payload.fromDate ?? null,
        toDate: payload.toDate ?? null,
        chunkSize: payload.chunkSize ?? 25,
        jqlOverride: payload.jqlOverride ?? null,
      });
    },

    async getScanStatus({ payload = {} } = {}) {
      const scanner = await getScanner();
      return scanner.getScanStatus(payload.scanId);
    },

    async getAuditReport({ payload = {} } = {}) {
      const scanner = await getScanner();
      return scanner.getScanReport(payload.scanId);
    },

    async exportEvidenceBundle({ payload = {} } = {}) {
      const scanner = await getScanner();
      const report = await scanner.getScanReport(payload.scanId);
      return buildEvidenceArtifacts(report, {
        bundleId: payload.bundleId ?? `bundle-${payload.scanId}`,
        generatedAt: payload.generatedAt,
      });
    },

    async verifyManifestCompliance() {
      const manifestPath = resolve(__dirname, '..', 'manifest.yml');
      const rawYaml = readFileSync(manifestPath, 'utf8');
      return auditForgeManifest(rawYaml);
    },
  };

  async function dispatchUiAction(actionName, req = {}) {
    const fn = uiActions[actionName];
    if (!fn) {
      throw new Error(`Unknown ForgeAudit UI resolver action: "${actionName}"`);
    }
    return fn(req);
  }

  return {
    handleScanChunk,
    uiActions,
    dispatchUiAction,
  };
}

// Default Forge runtime exports matching `manifest.yml` handler references
const defaultHandlers = createForgeHandlers();

export async function scanChunkHandler(event, context) {
  return defaultHandlers.handleScanChunk(event, context);
}

export async function uiHandler(req) {
  const action = req?.call?.functionKey ?? req?.action ?? 'getScanStatus';
  return defaultHandlers.dispatchUiAction(action, req);
}
