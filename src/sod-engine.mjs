/**
 * ForgeAudit Deterministic Segregation-of-Duties (SoD) & Change-Management Rule Engine
 *
 * Proves three-way separation of duties (`author != approver != deployer`) across Jira
 * change-management issues, changelogs, JSM approvals, and deployment records.
 *
 * Zero external dependencies; 100% deterministic output for cryptographic reproducibility.
 */

export const ENGINE_VERSION = '0.1.0';

export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  NONE: 0,
});

export const SOD_RULES = Object.freeze({
  'SOD-001': Object.freeze({
    ruleId: 'SOD-001',
    code: 'SELF_APPROVAL',
    title: 'Author Self-Approved Change',
    severity: 'CRITICAL',
    controls: ['SOC2-CC8.1', 'ISO27001-A.8.32', 'SOX-ITGC-CM02'],
    description: 'The change author/implementer approved their own change ticket.',
  }),
  'SOD-002': Object.freeze({
    ruleId: 'SOD-002',
    code: 'SELF_DEPLOYMENT',
    title: 'Author Self-Deployed Change to Production',
    severity: 'CRITICAL',
    controls: ['SOC2-CC8.1', 'ISO27001-A.5.3', 'SOX-ITGC-CM03'],
    description: 'The change author/implementer deployed their own change to production.',
  }),
  'SOD-003': Object.freeze({
    ruleId: 'SOD-003',
    code: 'APPROVER_DEPLOYER_OVERLAP',
    title: 'Approver Also Executed Production Deployment',
    severity: 'HIGH',
    controls: ['SOC2-CC8.1', 'ISO27001-A.5.3', 'SOX-ITGC-CM03'],
    description: 'The same actor both approved and deployed the change, violating strict 3-way SoD.',
  }),
  'SOD-004': Object.freeze({
    ruleId: 'SOD-004',
    code: 'MISSING_APPROVAL',
    title: 'Production Deployment Without Recorded Approval',
    severity: 'CRITICAL',
    controls: ['SOC2-CC8.1', 'ISO27001-A.8.32', 'SOX-ITGC-CM01'],
    description: 'The change reached production deployment without any recorded approval evidence.',
  }),
  'SOD-005': Object.freeze({
    ruleId: 'SOD-005',
    code: 'DEPLOYED_BEFORE_APPROVAL',
    title: 'Retroactive Approval Recorded After Deployment',
    severity: 'CRITICAL',
    controls: ['SOC2-CC8.1', 'ISO27001-A.8.32', 'SOX-ITGC-CM01'],
    description: 'Production deployment timestamp precedes the recorded approval timestamp.',
  }),
  'SOD-006': Object.freeze({
    ruleId: 'SOD-006',
    code: 'MISSING_ACTOR_ATTRIBUTION',
    title: 'Missing or Unverifiable Actor Identity',
    severity: 'HIGH',
    controls: ['SOC2-CC6.1', 'ISO27001-A.8.15', 'SOX-ITGC-CM04'],
    description: 'A required change-control actor (author, approver, or deployer) lacks a verifiable Atlassian accountId.',
  }),
});

export const DEFAULT_POLICY = Object.freeze({
  approvalStatuses: Object.freeze([
    'approved',
    'cab approved',
    'change approved',
    'ready for deployment',
    'ready for release',
  ]),
  deploymentStatuses: Object.freeze([
    'deployed',
    'deployed to production',
    'released',
    'in production',
  ]),
  productionEnvironments: Object.freeze([
    'production',
    'prod',
    'live',
  ]),
  invalidAccountIds: Object.freeze([
    '',
    'unknown',
    'anonymous',
    'unassigned',
    'null',
    'undefined',
  ]),
});

/**
 * Natural deterministic comparator for Jira issue keys (e.g., FIN-2 < FIN-10 < PAY-1).
 * @param {string} a
 * @param {string} b
 */
export function compareIssueKeys(a, b) {
  const matchA = /^([A-Za-z0-9_]+)-(\d+)$/.exec(String(a));
  const matchB = /^([A-Za-z0-9_]+)-(\d+)$/.exec(String(b));
  if (matchA && matchB) {
    if (matchA[1] !== matchB[1]) {
      return matchA[1] < matchB[1] ? -1 : 1;
    }
    const numA = Number(matchA[2]);
    const numB = Number(matchB[2]);
    if (numA !== numB) return numA - numB;
  }
  const strA = String(a);
  const strB = String(b);
  if (strA === strB) return 0;
  return strA < strB ? -1 : 1;
}

function normalizeStatus(value) {
  return String(value ?? '').trim().toLowerCase();
}

function isValidAccountId(accountId, policy) {
  if (typeof accountId !== 'string') return false;
  const trimmed = accountId.trim();
  if (!trimmed) return false;
  const invalidSet = policy.invalidAccountIds ?? DEFAULT_POLICY.invalidAccountIds;
  return !invalidSet.includes(trimmed.toLowerCase());
}

function normalizeActor(rawActor, policy) {
  if (!rawActor || typeof rawActor !== 'object') {
    return {
      accountId: null,
      displayName: null,
      emailAddress: null,
      attributionValid: false,
    };
  }
  const rawId = typeof rawActor.accountId === 'string' ? rawActor.accountId.trim() : null;
  const valid = isValidAccountId(rawId, policy);
  return {
    accountId: valid ? rawId : null,
    displayName: typeof rawActor.displayName === 'string' && rawActor.displayName.trim()
      ? rawActor.displayName.trim()
      : null,
    emailAddress: typeof rawActor.emailAddress === 'string' && rawActor.emailAddress.trim()
      ? rawActor.emailAddress.trim()
      : null,
    attributionValid: valid,
  };
}

function getSortedChangelogHistories(issue) {
  const histories = issue?.changelog?.histories;
  if (!Array.isArray(histories)) return [];
  return [...histories].sort((a, b) => {
    const tA = Date.parse(a?.created ?? '') || 0;
    const tB = Date.parse(b?.created ?? '') || 0;
    if (tA !== tB) return tA - tB;
    const idA = String(a?.id ?? '');
    const idB = String(b?.id ?? '');
    if (idA === idB) return 0;
    return idA < idB ? -1 : 1;
  });
}

/**
 * Extract the change Author / Implementer deterministically with evidence lineage.
 */
function extractAuthor(issue, policy) {
  const fields = issue?.fields ?? {};
  const candidates = [
    { source: 'fields.author', raw: fields.author },
    { source: 'fields.developer', raw: fields.developer },
    { source: 'fields.assignee', raw: fields.assignee },
    { source: 'fields.creator', raw: fields.creator },
    { source: 'fields.reporter', raw: fields.reporter },
  ];

  // Prefer the first explicitly populated candidate (even if its accountId is invalid, unless an earlier valid one exists)
  for (const candidate of candidates) {
    if (candidate.raw && typeof candidate.raw === 'object') {
      const normalized = normalizeActor(candidate.raw, policy);
      if (normalized.attributionValid) {
        return {
          ...normalized,
          source: candidate.source,
          evidenceRef: `${issue.key}:${candidate.source}`,
          timestamp: fields.created ?? null,
        };
      }
    }
  }

  // If a candidate object was present but lacked a valid accountId, preserve its metadata for audit trail
  const firstPresent = candidates.find((c) => c.raw && typeof c.raw === 'object');
  return {
    accountId: null,
    displayName: firstPresent?.raw?.displayName ?? null,
    emailAddress: firstPresent?.raw?.emailAddress ?? null,
    attributionValid: false,
    source: firstPresent ? firstPresent.source : 'none',
    evidenceRef: firstPresent ? `${issue.key}:${firstPresent.source}` : `${issue.key}:missing-author`,
    timestamp: fields.created ?? null,
  };
}

/**
 * Extract Approval evidence from JSM `fields.approvals`, `fields.approver`, or changelog status transitions.
 */
function extractApprovals(issue, policy) {
  const fields = issue?.fields ?? {};
  const approvalStatuses = new Set(
    (policy.approvalStatuses ?? DEFAULT_POLICY.approvalStatuses).map(normalizeStatus)
  );
  const events = [];

  // 1. Jira Service Management native approvals array
  if (Array.isArray(fields.approvals)) {
    for (let idx = 0; idx < fields.approvals.length; idx += 1) {
      const approval = fields.approvals[idx];
      const decision = normalizeStatus(approval?.finalDecision ?? approval?.decision);
      if (decision === 'approved') {
        const approvers = Array.isArray(approval.approvers) && approval.approvers.length > 0
          ? approval.approvers
          : [{ approver: approval.approver ?? null, approverDecision: 'approved' }];

        for (let aIdx = 0; aIdx < approvers.length; aIdx += 1) {
          const entry = approvers[aIdx];
          const entryDecision = normalizeStatus(entry?.approverDecision ?? 'approved');
          if (entryDecision !== 'approved') continue;
          const actorObj = entry?.approver ?? entry;
          const actor = normalizeActor(actorObj, policy);
          events.push({
            ...actor,
            timestamp: entry?.decidedAt ?? approval?.completedDate ?? approval?.decidedAt ?? null,
            source: 'fields.approvals',
            evidenceRef: `approval:${approval?.id ?? idx}:${aIdx}`,
          });
        }
      }
    }
  }

  // 2. Explicit custom approver field (when accompanied by approvedAt or approval status)
  if (fields.approver && typeof fields.approver === 'object' && events.length === 0) {
    const actor = normalizeActor(fields.approver, policy);
    events.push({
      ...actor,
      timestamp: fields.approvedAt ?? null,
      source: 'fields.approver',
      evidenceRef: `${issue.key}:fields.approver`,
    });
  }

  // 3. Changelog transitions into an approval status
  const histories = getSortedChangelogHistories(issue);
  for (const history of histories) {
    const items = Array.isArray(history?.items) ? history.items : [];
    const movedToApproved = items.some(
      (item) =>
        normalizeStatus(item?.field) === 'status' &&
        approvalStatuses.has(normalizeStatus(item?.toString))
    );
    if (movedToApproved) {
      const actor = normalizeActor(history.author, policy);
      events.push({
        ...actor,
        timestamp: history.created ?? null,
        source: 'changelog.status',
        evidenceRef: `changelog:${history.id ?? 'unknown'}`,
      });
    }
  }

  // Deterministic ordering by timestamp ASC, then source, then evidenceRef
  events.sort((a, b) => {
    const tA = Date.parse(a.timestamp ?? '') || Number.MAX_SAFE_INTEGER;
    const tB = Date.parse(b.timestamp ?? '') || Number.MAX_SAFE_INTEGER;
    if (tA !== tB) return tA - tB;
    if (a.source !== b.source) return a.source < b.source ? -1 : 1;
    if (a.evidenceRef === b.evidenceRef) return 0;
    return a.evidenceRef < b.evidenceRef ? -1 : 1;
  });

  return events;
}

/**
 * Extract Production Deployment evidence from `issue.deployments`, `fields.deployer`, or changelog transitions.
 */
function extractDeployments(issue, policy) {
  const fields = issue?.fields ?? {};
  const deploymentStatuses = new Set(
    (policy.deploymentStatuses ?? DEFAULT_POLICY.deploymentStatuses).map(normalizeStatus)
  );
  const prodEnvs = new Set(
    (policy.productionEnvironments ?? DEFAULT_POLICY.productionEnvironments).map(normalizeStatus)
  );
  const events = [];

  // 1. Structured deployment records (e.g., Jira Deployment info / CI-CD linked records)
  const rawDeployments = Array.isArray(issue?.deployments)
    ? issue.deployments
    : Array.isArray(fields?.deployments)
      ? fields.deployments
      : [];

  for (let idx = 0; idx < rawDeployments.length; idx += 1) {
    const dep = rawDeployments[idx];
    const env = normalizeStatus(dep?.environment ?? 'production');
    const state = normalizeStatus(dep?.state ?? dep?.status ?? 'successful');
    if (!prodEnvs.has(env)) continue;
    if (['failed', 'cancelled', 'aborted', 'rolled_back'].includes(state)) continue;

    const actor = normalizeActor(dep?.deployer ?? dep?.actor, policy);
    events.push({
      ...actor,
      timestamp: dep?.deployedAt ?? dep?.lastUpdated ?? null,
      environment: dep?.environment ?? 'production',
      source: 'issue.deployments',
      evidenceRef: `deployment:${dep?.id ?? idx}`,
    });
  }

  // 2. Explicit deployer field
  if (fields.deployer && typeof fields.deployer === 'object' && events.length === 0) {
    const actor = normalizeActor(fields.deployer, policy);
    events.push({
      ...actor,
      timestamp: fields.deployedAt ?? null,
      environment: 'production',
      source: 'fields.deployer',
      evidenceRef: `${issue.key}:fields.deployer`,
    });
  }

  // 3. Changelog transition into a production deployment status
  if (events.length === 0) {
    const histories = getSortedChangelogHistories(issue);
    for (const history of histories) {
      const items = Array.isArray(history?.items) ? history.items : [];
      const movedToDeployed = items.some(
        (item) =>
          normalizeStatus(item?.field) === 'status' &&
          deploymentStatuses.has(normalizeStatus(item?.toString))
      );
      if (movedToDeployed) {
        const actor = normalizeActor(history.author, policy);
        events.push({
          ...actor,
          timestamp: history.created ?? null,
          environment: 'production',
          source: 'changelog.status',
          evidenceRef: `changelog:${history.id ?? 'unknown'}`,
        });
      }
    }
  }

  // 4. Fallback: current issue status itself is a deployment status with no changelog/deployment entries
  const currentStatus = normalizeStatus(fields?.status?.name ?? fields?.status);
  if (events.length === 0 && deploymentStatuses.has(currentStatus)) {
    events.push({
      accountId: null,
      displayName: null,
      emailAddress: null,
      attributionValid: false,
      timestamp: fields.resolutiondate ?? fields.updated ?? null,
      environment: 'production',
      source: 'fields.status',
      evidenceRef: `${issue.key}:fields.status`,
    });
  }

  events.sort((a, b) => {
    const tA = Date.parse(a.timestamp ?? '') || Number.MAX_SAFE_INTEGER;
    const tB = Date.parse(b.timestamp ?? '') || Number.MAX_SAFE_INTEGER;
    if (tA !== tB) return tA - tB;
    if (a.evidenceRef === b.evidenceRef) return 0;
    return a.evidenceRef < b.evidenceRef ? -1 : 1;
  });

  return events;
}

function makeViolation(ruleId, detail, evidenceRefs = []) {
  const rule = SOD_RULES[ruleId];
  return {
    ruleId: rule.ruleId,
    code: rule.code,
    title: rule.title,
    severity: rule.severity,
    controls: [...rule.controls],
    detail,
    evidenceRefs: [...new Set(evidenceRefs.filter(Boolean))].sort(),
  };
}

/**
 * Deterministically evaluate a single Jira change-management issue against all SoD rules.
 * @param {object} issue
 * @param {object} [policy]
 */
export function evaluateIssue(issue, policy = DEFAULT_POLICY) {
  const mergedPolicy = { ...DEFAULT_POLICY, ...policy };
  const fields = issue?.fields ?? {};
  const issueKey = String(issue?.key ?? 'UNKNOWN-0');
  const projectKey = String(fields?.project?.key ?? issueKey.split('-')[0] ?? 'UNKNOWN');
  const summary = String(fields?.summary ?? '');
  const issueType = String(fields?.issuetype?.name ?? fields?.issueType ?? 'Change');
  const currentStatus = String(fields?.status?.name ?? fields?.status ?? 'Unknown');

  const author = extractAuthor(issue, mergedPolicy);
  const approvals = extractApprovals(issue, mergedPolicy);
  const deployments = extractDeployments(issue, mergedPolicy);

  const primaryApproval = approvals[0] ?? null;
  const primaryDeployment = deployments[0] ?? null;
  const isDeployed = primaryDeployment !== null;
  const hasApproval = primaryApproval !== null;

  const violations = [];

  // SOD-006: Missing actor attribution checks
  const missingRoles = [];
  const missingRefs = [];
  if (!author.attributionValid) {
    missingRoles.push('author');
    missingRefs.push(author.evidenceRef);
  }
  if (hasApproval && !primaryApproval.attributionValid) {
    missingRoles.push('approver');
    missingRefs.push(primaryApproval.evidenceRef);
  }
  if (isDeployed && !primaryDeployment.attributionValid) {
    missingRoles.push('deployer');
    missingRefs.push(primaryDeployment.evidenceRef);
  }
  if (missingRoles.length > 0) {
    violations.push(
      makeViolation(
        'SOD-006',
        `Unverifiable or missing Atlassian accountId for role(s): ${missingRoles.join(', ')}.`,
        missingRefs
      )
    );
  }

  // SOD-001: Self-approval (checks primary approval AND any approval executed by author)
  const selfApprovalEvent = author.attributionValid
    ? approvals.find((a) => a.attributionValid && a.accountId === author.accountId)
    : null;
  if (selfApprovalEvent) {
    violations.push(
      makeViolation(
        'SOD-001',
        `Author ${author.displayName ?? author.accountId} (${author.accountId}) approved their own change.`,
        [author.evidenceRef, selfApprovalEvent.evidenceRef]
      )
    );
  }

  if (isDeployed) {
    // SOD-004: Missing approval before production deployment
    if (!hasApproval) {
      violations.push(
        makeViolation(
          'SOD-004',
          `Change was deployed to ${primaryDeployment.environment} (${primaryDeployment.timestamp ?? 'unknown time'}) with zero recorded approval evidence.`,
          [primaryDeployment.evidenceRef]
        )
      );
    }

    // SOD-002: Author self-deployed to production
    if (
      author.attributionValid &&
      primaryDeployment.attributionValid &&
      author.accountId === primaryDeployment.accountId
    ) {
      violations.push(
        makeViolation(
          'SOD-002',
          `Author ${author.displayName ?? author.accountId} (${author.accountId}) deployed their own change to ${primaryDeployment.environment}.`,
          [author.evidenceRef, primaryDeployment.evidenceRef]
        )
      );
    }

    // SOD-003: Approver-deployer overlap
    if (
      hasApproval &&
      primaryApproval.attributionValid &&
      primaryDeployment.attributionValid &&
      primaryApproval.accountId === primaryDeployment.accountId
    ) {
      violations.push(
        makeViolation(
          'SOD-003',
          `Approver ${primaryApproval.displayName ?? primaryApproval.accountId} (${primaryApproval.accountId}) also executed the ${primaryDeployment.environment} deployment.`,
          [primaryApproval.evidenceRef, primaryDeployment.evidenceRef]
        )
      );
    }

    // SOD-005: Deployed before approval (retroactive approval)
    if (hasApproval && primaryApproval.timestamp && primaryDeployment.timestamp) {
      const approvedMs = Date.parse(primaryApproval.timestamp);
      const deployedMs = Date.parse(primaryDeployment.timestamp);
      if (Number.isFinite(approvedMs) && Number.isFinite(deployedMs) && deployedMs < approvedMs) {
        const diffMinutes = Math.round((approvedMs - deployedMs) / 60000);
        violations.push(
          makeViolation(
            'SOD-005',
            `Deployed at ${primaryDeployment.timestamp}, which is ${diffMinutes} minute(s) BEFORE approval at ${primaryApproval.timestamp}.`,
            [primaryDeployment.evidenceRef, primaryApproval.evidenceRef]
          )
        );
      }
    }
  }

  // Canonical sort of violations by ruleId ASC
  violations.sort((a, b) => (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));

  const highestSeverity = violations.reduce((best, v) => {
    return SEVERITY_RANK[v.severity] > SEVERITY_RANK[best] ? v.severity : best;
  }, 'NONE');

  const threeWaySeparationProven = Boolean(
    isDeployed &&
      hasApproval &&
      violations.length === 0 &&
      author.attributionValid &&
      primaryApproval.attributionValid &&
      primaryDeployment.attributionValid &&
      author.accountId !== primaryApproval.accountId &&
      author.accountId !== primaryDeployment.accountId &&
      primaryApproval.accountId !== primaryDeployment.accountId
  );

  let complianceStatus;
  if (violations.length > 0) {
    complianceStatus = 'NON_COMPLIANT';
  } else if (!isDeployed) {
    complianceStatus = 'NOT_DEPLOYED';
  } else {
    complianceStatus = 'COMPLIANT';
  }

  const evidenceRefs = [
    author.evidenceRef,
    primaryApproval?.evidenceRef,
    primaryDeployment?.evidenceRef,
  ].filter(Boolean);

  return {
    issueKey,
    projectKey,
    summary,
    issueType,
    currentStatus,
    createdAt: fields.created ?? null,
    updatedAt: fields.updated ?? null,
    isDeployed,
    hasApproval,
    complianceStatus,
    threeWaySeparationProven,
    highestSeverity,
    violationCount: violations.length,
    actors: {
      author: {
        accountId: author.accountId,
        displayName: author.displayName,
        source: author.source,
        evidenceRef: author.evidenceRef,
        attributionValid: author.attributionValid,
      },
      approver: primaryApproval
        ? {
            accountId: primaryApproval.accountId,
            displayName: primaryApproval.displayName,
            approvedAt: primaryApproval.timestamp,
            source: primaryApproval.source,
            evidenceRef: primaryApproval.evidenceRef,
            attributionValid: primaryApproval.attributionValid,
          }
        : null,
      deployer: primaryDeployment
        ? {
            accountId: primaryDeployment.accountId,
            displayName: primaryDeployment.displayName,
            deployedAt: primaryDeployment.timestamp,
            environment: primaryDeployment.environment,
            source: primaryDeployment.source,
            evidenceRef: primaryDeployment.evidenceRef,
            attributionValid: primaryDeployment.attributionValid,
          }
        : null,
    },
    evidenceRefs: [...new Set(evidenceRefs)].sort(),
    violations,
  };
}

/**
 * Build deterministic aggregate statistics across a list of evaluated findings.
 * @param {Array<object>} findings
 */
export function buildAuditSummary(findings) {
  const sorted = [...findings].sort((a, b) => compareIssueKeys(a.issueKey, b.issueKey));

  const countsByRule = {};
  for (const ruleId of Object.keys(SOD_RULES)) {
    countsByRule[ruleId] = 0;
  }

  const countsBySeverity = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  let deployedCount = 0;
  let compliantDeployedCount = 0;
  let nonCompliantCount = 0;
  let notDeployedCleanCount = 0;
  let totalViolations = 0;

  const actorViolationMap = new Map();

  for (const f of sorted) {
    if (f.isDeployed) deployedCount += 1;
    if (f.complianceStatus === 'COMPLIANT') compliantDeployedCount += 1;
    if (f.complianceStatus === 'NON_COMPLIANT') nonCompliantCount += 1;
    if (f.complianceStatus === 'NOT_DEPLOYED') notDeployedCleanCount += 1;

    for (const v of f.violations) {
      totalViolations += 1;
      countsByRule[v.ruleId] = (countsByRule[v.ruleId] ?? 0) + 1;
      countsBySeverity[v.severity] = (countsBySeverity[v.severity] ?? 0) + 1;

      const offendingActor =
        v.ruleId === 'SOD-001' || v.ruleId === 'SOD-002'
          ? f.actors.author
          : v.ruleId === 'SOD-003'
            ? f.actors.approver
            : v.ruleId === 'SOD-004' || v.ruleId === 'SOD-005'
              ? f.actors.deployer
              : null;

      if (offendingActor?.accountId) {
        const prev = actorViolationMap.get(offendingActor.accountId) ?? {
          accountId: offendingActor.accountId,
          displayName: offendingActor.displayName ?? offendingActor.accountId,
          violationCount: 0,
          issueKeys: new Set(),
        };
        prev.violationCount += 1;
        prev.issueKeys.add(f.issueKey);
        actorViolationMap.set(offendingActor.accountId, prev);
      }
    }
  }

  const deployedComplianceRatePct =
    deployedCount === 0
      ? 100
      : Number(((compliantDeployedCount / deployedCount) * 100).toFixed(2));

  const topOffendingActors = [...actorViolationMap.values()]
    .map((entry) => ({
      accountId: entry.accountId,
      displayName: entry.displayName,
      violationCount: entry.violationCount,
      issueKeys: [...entry.issueKeys].sort(compareIssueKeys),
    }))
    .sort((a, b) => {
      if (b.violationCount !== a.violationCount) return b.violationCount - a.violationCount;
      return a.accountId < b.accountId ? -1 : a.accountId > b.accountId ? 1 : 0;
    });

  return {
    totalIssuesScanned: sorted.length,
    deployedChangesCount: deployedCount,
    compliantDeployedCount,
    nonCompliantCount,
    notDeployedCleanCount,
    deployedComplianceRatePct,
    totalViolations,
    countsByRule,
    countsBySeverity,
    topOffendingActors,
  };
}

/**
 * Evaluate a collection of Jira issues and return canonical sorted findings + summary.
 * @param {Array<object>} issues
 * @param {object} [policy]
 */
export function evaluateIssues(issues, policy = DEFAULT_POLICY) {
  const findings = issues
    .map((issue) => evaluateIssue(issue, policy))
    .sort((a, b) => compareIssueKeys(a.issueKey, b.issueKey));

  return {
    engineVersion: ENGINE_VERSION,
    ruleCatalog: SOD_RULES,
    summary: buildAuditSummary(findings),
    findings,
  };
}
