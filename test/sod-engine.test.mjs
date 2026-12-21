import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  compareIssueKeys,
  evaluateIssue,
  evaluateIssues,
} from '../src/sod-engine.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURE_PATH = resolve(__dirname, '..', 'fixtures', 'jira-change-sample.json');
const fixtureData = JSON.parse(readFileSync(FIXTURE_PATH, 'utf8'));

test('compareIssueKeys sorts naturally by project key and numeric issue ID', () => {
  const keys = ['PAY-10', 'FIN-10', 'FIN-2', 'FIN-1', 'PAY-2'];
  keys.sort(compareIssueKeys);
  assert.deepEqual(keys, ['FIN-1', 'FIN-2', 'FIN-10', 'PAY-2', 'PAY-10']);
});

test('proves 3-way SoD compliance when author != approver != deployer and approvedAt <= deployedAt', () => {
  const fin101 = fixtureData.issues.find((i) => i.key === 'FIN-101');
  const finding = evaluateIssue(fin101);

  assert.equal(finding.complianceStatus, 'COMPLIANT');
  assert.equal(finding.threeWaySeparationProven, true);
  assert.equal(finding.violationCount, 0);
  assert.equal(finding.highestSeverity, 'NONE');
  assert.equal(finding.actors.author.accountId, '5d1001-alice');
  assert.equal(finding.actors.approver.accountId, '5d1002-ben');
  assert.equal(finding.actors.deployer.accountId, '5d1003-clara');
});

test('SOD-001: detects author self-approval (FIN-103)', () => {
  const issue = fixtureData.issues.find((i) => i.key === 'FIN-103');
  const finding = evaluateIssue(issue);

  assert.equal(finding.complianceStatus, 'NON_COMPLIANT');
  assert.equal(finding.threeWaySeparationProven, false);
  assert.deepEqual(
    finding.violations.map((v) => v.ruleId),
    ['SOD-001']
  );
  assert.equal(finding.violations[0].code, 'SELF_APPROVAL');
  assert.equal(finding.highestSeverity, 'CRITICAL');
});

test('SOD-002: detects author self-deployment (FIN-104)', () => {
  const issue = fixtureData.issues.find((i) => i.key === 'FIN-104');
  const finding = evaluateIssue(issue);

  assert.equal(finding.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(
    finding.violations.map((v) => v.ruleId),
    ['SOD-002']
  );
  assert.equal(finding.violations[0].code, 'SELF_DEPLOYMENT');
});

test('SOD-003: detects approver-deployer overlap (FIN-105)', () => {
  const issue = fixtureData.issues.find((i) => i.key === 'FIN-105');
  const finding = evaluateIssue(issue);

  assert.equal(finding.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(
    finding.violations.map((v) => v.ruleId),
    ['SOD-003']
  );
  assert.equal(finding.violations[0].code, 'APPROVER_DEPLOYER_OVERLAP');
  assert.equal(finding.highestSeverity, 'HIGH');
});

test('SOD-001 + SOD-002 + SOD-003: detects solo cowboy change (FIN-106)', () => {
  const issue = fixtureData.issues.find((i) => i.key === 'FIN-106');
  const finding = evaluateIssue(issue);

  assert.equal(finding.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(
    finding.violations.map((v) => v.ruleId),
    ['SOD-001', 'SOD-002', 'SOD-003']
  );
});

test('SOD-004: detects production deployment with missing approval (FIN-107)', () => {
  const issue = fixtureData.issues.find((i) => i.key === 'FIN-107');
  const finding = evaluateIssue(issue);

  assert.equal(finding.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(
    finding.violations.map((v) => v.ruleId),
    ['SOD-004']
  );
  assert.equal(finding.violations[0].code, 'MISSING_APPROVAL');
});

test('SOD-005: detects retroactive approval recorded after production deployment (FIN-108)', () => {
  const issue = fixtureData.issues.find((i) => i.key === 'FIN-108');
  const finding = evaluateIssue(issue);

  assert.equal(finding.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(
    finding.violations.map((v) => v.ruleId),
    ['SOD-005']
  );
  assert.equal(finding.violations[0].code, 'DEPLOYED_BEFORE_APPROVAL');
  assert.match(finding.violations[0].detail, /180 minute\(s\) BEFORE approval/);
});

test('SOD-006: detects missing or anonymized actor attribution (PAY-203 deployer & PAY-204 approver)', () => {
  const pay203 = evaluateIssue(fixtureData.issues.find((i) => i.key === 'PAY-203'));
  assert.equal(pay203.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(pay203.violations.map((v) => v.ruleId), ['SOD-006']);
  assert.match(pay203.violations[0].detail, /deployer/);

  const pay204 = evaluateIssue(fixtureData.issues.find((i) => i.key === 'PAY-204'));
  assert.equal(pay204.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(pay204.violations.map((v) => v.ruleId), ['SOD-006']);
  assert.match(pay204.violations[0].detail, /approver/);
});

test('handles in-flight tickets cleanly without false positives (FIN-109) while still catching pre-deploy self-approval (PAY-205)', () => {
  const fin109 = evaluateIssue(fixtureData.issues.find((i) => i.key === 'FIN-109'));
  assert.equal(fin109.isDeployed, false);
  assert.equal(fin109.complianceStatus, 'NOT_DEPLOYED');
  assert.equal(fin109.violationCount, 0);

  const pay205 = evaluateIssue(fixtureData.issues.find((i) => i.key === 'PAY-205'));
  assert.equal(pay205.isDeployed, false);
  assert.equal(pay205.complianceStatus, 'NON_COMPLIANT');
  assert.deepEqual(pay205.violations.map((v) => v.ruleId), ['SOD-001']);
});

test('ignores staging deployments when evaluating production SoD (PAY-201)', () => {
  const pay201 = evaluateIssue(fixtureData.issues.find((i) => i.key === 'PAY-201'));
  assert.equal(pay201.complianceStatus, 'COMPLIANT');
  assert.equal(pay201.threeWaySeparationProven, true);
  assert.equal(pay201.actors.deployer.accountId, '5d1009-ivan');
});

test('evaluateIssues produces deterministic summary counts across the entire 14-ticket fixture', () => {
  const result = evaluateIssues(fixtureData.issues);
  assert.equal(result.summary.totalIssuesScanned, 14);
  assert.equal(result.summary.deployedChangesCount, 12);
  assert.equal(result.summary.compliantDeployedCount, 4);
  assert.equal(result.summary.nonCompliantCount, 9);
  assert.equal(result.summary.notDeployedCleanCount, 1);
  assert.equal(result.summary.deployedComplianceRatePct, 33.33);
  assert.equal(result.summary.totalViolations, 11);
  assert.deepEqual(result.summary.countsByRule, {
    'SOD-001': 3,
    'SOD-002': 2,
    'SOD-003': 2,
    'SOD-004': 1,
    'SOD-005': 1,
    'SOD-006': 2,
  });
});
