# ForgeAudit Change-Management & Segregation-of-Duties (SoD) Evidence Report

> **Zero-Egress Guarantee**: Generated natively inside the Atlassian Forge boundary with strictly read-only Jira scopes (`read:jira-work`, `read:jira-user`, `storage:app`).

## 1. Audit Scope & Provenance

| Field | Value |
| :--- | :--- |
| **Bundle ID** | `forgeaudit-scan-fin-pay-2026-01-01-2026-03-31` |
| **Generated At (UTC)** | `2026-04-01T00:00:00.000Z` |
| **Scan ID** | `scan-fin-pay-2026-01-01-2026-03-31` |
| **Projects** | `FIN, PAY` |
| **Date Window** | `2026-01-01 -> 2026-03-31` |
| **JQL Query** | `project in (FIN, PAY) AND updated >= "2026-01-01" AND updated <= "2026-03-31" ORDER BY key ASC` |
| **Chunks Processed** | 4 (chunk size: 4, duplicate retries skipped: 0) |

## 2. Executive Compliance Scorecard

| Metric | Value |
| :--- | ---: |
| Total Change Tickets Scanned | 14 |
| Production Deployed Changes | 12 |
| Compliant Deployed Changes (3-Way SoD Proven) | 4 |
| Non-Compliant Changes (Violations Found) | 9 |
| In-Flight / Not Yet Deployed (Clean) | 1 |
| **Deployed Change Compliance Rate** | **33.33%** |
| Total SoD Control Violations | 11 |
| Critical / High Violations | 7 Critical / 4 High |

## 3. Control Framework Rule Breakdown

| Rule ID | Code | Severity | Control Mapping | Violations |
| :--- | :--- | :--- | :--- | ---: |
| `SOD-001` | `SELF_APPROVAL` | CRITICAL | SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM02 | 3 |
| `SOD-002` | `SELF_DEPLOYMENT` | CRITICAL | SOC2-CC8.1, ISO27001-A.5.3, SOX-ITGC-CM03 | 2 |
| `SOD-003` | `APPROVER_DEPLOYER_OVERLAP` | HIGH | SOC2-CC8.1, ISO27001-A.5.3, SOX-ITGC-CM03 | 2 |
| `SOD-004` | `MISSING_APPROVAL` | CRITICAL | SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM01 | 1 |
| `SOD-005` | `DEPLOYED_BEFORE_APPROVAL` | CRITICAL | SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM01 | 1 |
| `SOD-006` | `MISSING_ACTOR_ATTRIBUTION` | HIGH | SOC2-CC6.1, ISO27001-A.8.15, SOX-ITGC-CM04 | 2 |

## 4. Change-Control Audit Register

| Issue | Status | 3-Way SoD | Author | Approver | Deployer | Violations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `FIN-101` | **COMPLIANT** | PROVEN | Alice Chen | Ben Patel | Clara Morales | None |
| `FIN-102` | **COMPLIANT** | PROVEN | David Okafor | Ben Patel | Clara Morales | None |
| `FIN-103` | **NON_COMPLIANT** | NO | Elena Rostova | Elena Rostova | Clara Morales | `SOD-001` SELF_APPROVAL |
| `FIN-104` | **NON_COMPLIANT** | NO | Alice Chen | Ben Patel | Alice Chen | `SOD-002` SELF_DEPLOYMENT |
| `FIN-105` | **NON_COMPLIANT** | NO | David Okafor | Farah Al-Mansoor | Farah Al-Mansoor | `SOD-003` APPROVER_DEPLOYER_OVERLAP |
| `FIN-106` | **NON_COMPLIANT** | NO | Gavin Brooks | Gavin Brooks | Gavin Brooks | `SOD-001` SELF_APPROVAL, `SOD-002` SELF_DEPLOYMENT, `SOD-003` APPROVER_DEPLOYER_OVERLAP |
| `FIN-107` | **NON_COMPLIANT** | NO | Elena Rostova | NONE | Clara Morales | `SOD-004` MISSING_APPROVAL |
| `FIN-108` | **NON_COMPLIANT** | NO | Alice Chen | Ben Patel | Clara Morales | `SOD-005` DEPLOYED_BEFORE_APPROVAL |
| `FIN-109` | **NOT_DEPLOYED** | NO | David Okafor | Ben Patel | NOT DEPLOYED | None |
| `PAY-201` | **COMPLIANT** | PROVEN | Hana Takahashi | Farah Al-Mansoor | Ivan Petrov | None |
| `PAY-202` | **COMPLIANT** | PROVEN | Alice Chen | Farah Al-Mansoor | Ivan Petrov | None |
| `PAY-203` | **NON_COMPLIANT** | NO | Hana Takahashi | Farah Al-Mansoor | Legacy CI Webhook | `SOD-006` MISSING_ACTOR_ATTRIBUTION |
| `PAY-204` | **NON_COMPLIANT** | NO | Elena Rostova | Deleted Account | Ivan Petrov | `SOD-006` MISSING_ACTOR_ATTRIBUTION |
| `PAY-205` | **NON_COMPLIANT** | NO | Gavin Brooks | Gavin Brooks | NOT DEPLOYED | `SOD-001` SELF_APPROVAL |

## 5. Detailed Exception & Remediation Register

### FIN-103: Adjust daily wire transfer velocity threshold for treasury desk

- **[CRITICAL] `SOD-001` (SELF_APPROVAL)**: Author Elena Rostova (5d1005-elena) approved their own change.
  - Controls: SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM02
  - Evidence Refs: `FIN-103:fields.assignee`, `approval:apr-103:0`

### FIN-104: Patch reconciliation batch job deadlock timeout

- **[CRITICAL] `SOD-002` (SELF_DEPLOYMENT)**: Author Alice Chen (5d1001-alice) deployed their own change to production.
  - Controls: SOC2-CC8.1, ISO27001-A.5.3, SOX-ITGC-CM03
  - Evidence Refs: `FIN-104:fields.assignee`, `changelog:chg-104-2`

### FIN-105: Enable automated VAT ledger export for EMEA entities

- **[HIGH] `SOD-003` (APPROVER_DEPLOYER_OVERLAP)**: Approver Farah Al-Mansoor (5d1006-farah) also executed the production deployment.
  - Controls: SOC2-CC8.1, ISO27001-A.5.3, SOX-ITGC-CM03
  - Evidence Refs: `changelog:chg-105-1`, `changelog:chg-105-2`

### FIN-106: Hotfix general ledger posting rules during month-end close

- **[CRITICAL] `SOD-001` (SELF_APPROVAL)**: Author Gavin Brooks (5d1007-gavin) approved their own change.
  - Controls: SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM02
  - Evidence Refs: `FIN-106:fields.assignee`, `changelog:chg-106-1`
- **[CRITICAL] `SOD-002` (SELF_DEPLOYMENT)**: Author Gavin Brooks (5d1007-gavin) deployed their own change to production.
  - Controls: SOC2-CC8.1, ISO27001-A.5.3, SOX-ITGC-CM03
  - Evidence Refs: `FIN-106:fields.assignee`, `changelog:chg-106-2`
- **[HIGH] `SOD-003` (APPROVER_DEPLOYER_OVERLAP)**: Approver Gavin Brooks (5d1007-gavin) also executed the production deployment.
  - Controls: SOC2-CC8.1, ISO27001-A.5.3, SOX-ITGC-CM03
  - Evidence Refs: `changelog:chg-106-1`, `changelog:chg-106-2`

### FIN-107: Bypass queue circuit breaker for delayed SWIFT confirmations

- **[CRITICAL] `SOD-004` (MISSING_APPROVAL)**: Change was deployed to production (2026-02-20T03:40:00.000Z) with zero recorded approval evidence.
  - Controls: SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM01
  - Evidence Refs: `deployment:dep-107-prod`

### FIN-108: Update database connection pool limit on ledger writer

- **[CRITICAL] `SOD-005` (DEPLOYED_BEFORE_APPROVAL)**: Deployed at 2026-02-25T09:15:00.000Z, which is 180 minute(s) BEFORE approval at 2026-02-25T12:15:00.000Z.
  - Controls: SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM01
  - Evidence Refs: `approval:apr-108:0`, `deployment:dep-108-prod`

### PAY-203: Roll out BIN table update via legacy unattributed deploy bot

- **[HIGH] `SOD-006` (MISSING_ACTOR_ATTRIBUTION)**: Unverifiable or missing Atlassian accountId for role(s): deployer.
  - Controls: SOC2-CC6.1, ISO27001-A.8.15, SOX-ITGC-CM04
  - Evidence Refs: `deployment:dep-203-prod`

### PAY-204: Modify fraud scoring webhook timeout to 4500ms

- **[HIGH] `SOD-006` (MISSING_ACTOR_ATTRIBUTION)**: Unverifiable or missing Atlassian accountId for role(s): approver.
  - Controls: SOC2-CC6.1, ISO27001-A.8.15, SOX-ITGC-CM04
  - Evidence Refs: `approval:apr-204:0`

### PAY-205: Pre-release self-approval test on SEPA instant payout adapter

- **[CRITICAL] `SOD-001` (SELF_APPROVAL)**: Author Gavin Brooks (5d1007-gavin) approved their own change.
  - Controls: SOC2-CC8.1, ISO27001-A.8.32, SOX-ITGC-CM02
  - Evidence Refs: `PAY-205:fields.assignee`, `changelog:chg-205-1`

## 6. Independent Cryptographic Verification

Auditors can independently verify bundle tamper-evidence offline using Node.js 22+ with zero network access:

```bash
node bin/forgeaudit.mjs verify --bundle <bundle-directory>
```
