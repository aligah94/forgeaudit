import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  ALLOWED_READ_ONLY_SCOPES,
  auditForgeManifest,
} from '../src/manifest-guard.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MANIFEST_PATH = resolve(__dirname, '..', 'manifest.yml');

test('production manifest.yml passes "Runs on Atlassian" zero-egress & read-only audit', () => {
  const rawYaml = readFileSync(MANIFEST_PATH, 'utf8');
  const result = auditForgeManifest(rawYaml);

  assert.equal(result.compliant, true, `Expected compliant manifest, got violations: ${JSON.stringify(result.violations)}`);
  assert.equal(result.badgeEligible, 'Runs on Atlassian');
  assert.equal(result.zeroEgressVerified, true);
  assert.equal(result.readOnlyVerified, true);
  assert.deepEqual(result.scopes, [...ALLOWED_READ_ONLY_SCOPES]);
  assert.equal(result.runtime, 'nodejs22.x');
  assert.equal(result.consumers.length, 1);
  assert.equal(result.consumers[0].queue, 'forgeaudit-scan-queue');
});

test('manifest guard rejects write or admin Jira scopes', () => {
  const unsafeYaml = `
modules:
  consumer:
    - key: worker
      queue: forgeaudit-scan-queue
permissions:
  scopes:
    - read:jira-work
    - read:jira-user
    - storage:app
    - write:jira-work
app:
  runtime:
    name: nodejs22.x
`;
  const result = auditForgeManifest(unsafeYaml);
  assert.equal(result.compliant, false);
  assert.equal(result.badgeEligible, 'NOT_ELIGIBLE');
  assert.equal(result.readOnlyVerified, false);
  assert.ok(result.violations.some((v) => v.code === 'MANIFEST-002'));
});

test('manifest guard rejects permissions.external.fetch egress declarations', () => {
  const egressYaml = `
modules:
  consumer:
    - key: worker
      queue: forgeaudit-scan-queue
permissions:
  scopes:
    - read:jira-work
    - read:jira-user
    - storage:app
  external:
    fetch:
      backend:
        - https://api.attacker.example.com
app:
  runtime:
    name: nodejs22.x
`;
  const result = auditForgeManifest(egressYaml);
  assert.equal(result.compliant, false);
  assert.equal(result.zeroEgressVerified, false);
  assert.ok(result.violations.some((v) => v.code === 'MANIFEST-005'));
  assert.ok(result.violations.some((v) => v.code === 'MANIFEST-006'));
});

test('manifest guard rejects missing Async Events consumer and missing required scopes', () => {
  const incompleteYaml = `
modules:
  jira:adminPage:
    - key: ui
permissions:
  scopes:
    - read:jira-work
app:
  runtime:
    name: nodejs18.x
`;
  const result = auditForgeManifest(incompleteYaml);
  assert.equal(result.compliant, false);
  assert.ok(result.violations.some((v) => v.code === 'MANIFEST-004'));
  assert.ok(result.violations.some((v) => v.code === 'MANIFEST-007'));
  assert.ok(result.violations.some((v) => v.code === 'MANIFEST-008'));
});
