# ForgeAudit Trust Center — Security & Auditor Assurance Sheet

**Document Classification**: Public / Customer Security & External Auditor Reference  
**Product**: ForgeAudit for Jira Cloud (Atlassian Forge)  
**Architecture Badge Target**: Atlassian **"Runs on Atlassian"** (100% Native Forge, Zero External Egress)  
**Version**: 0.1.0  

---

## 1. Executive Security Summary

ForgeAudit is engineered from first principles to pass Enterprise InfoSec reviews and Big-4 ITGC/SOC 2/ISO 27001 external audits without introducing a new sub-processor or external data boundary:

1. **Zero External Egress**: `manifest.yml` declares **zero** `permissions.external` entries (no `fetch`, no external scripts, no external stylesheets, no remote fonts, no webhooks). Atlassian's Forge runtime platform enforces this boundary at the infrastructure egress proxy layer.
2. **Strictly Read-Only Jira Access**: ForgeAudit requests only `read:jira-work`, `read:jira-user`, and `storage:app`. It cannot create, edit, transition, approve, or delete Jira issues, workflows, or user records.
3. **Zero Third-Party Infrastructure**: All compute, Async Events queuing, and checkpoint storage execute exclusively inside Atlassian's cloud infrastructure (covered by Atlassian's SOC 2 Type II, ISO 27001, and data residency controls).
4. **Cryptographically Tamper-Evident Evidence**: Every exported audit bundle includes canonical SHA-256 file hashes, a Merkle-style `bundleRootHash`, and a `manifestContentHash` verifiable completely offline via a zero-dependency Node.js CLI.

---

## 2. Zero-Egress Data Flow Architecture

```text
+-------------------------------------------------------------------------+
|                    ATLASSIAN CLOUD TENANT BOUNDARY                      |
|                                                                         |
|  +-----------------+     read-only JQL      +------------------------+  |
|  |   Jira Cloud    | <--------------------- | ForgeAudit Async       |  |
|  |  REST API v3    | ---------------------> | Events Chunk Worker    |  |
|  | (Issues & Logs) |   paginated JSON       | (src/scanner.mjs)      |  |
|  +-----------------+                        +-----------+------------+  |
|                                                         |               |
|                                                         v               |
|  +-----------------+     read checkpoints   +------------------------+  |
|  | Jira Admin Page | <--------------------- | Atlassian Forge KVS    |  |
|  | (Native UI Kit) |                        | (storage:app)          |  |
|  +--------+--------+                        +------------------------+  |
|           |                                                             |
|           | Browser Download (Zero External CDN / Strict CSP HTML)      |
+-----------|-------------------------------------------------------------+
            v
   [ Auditor Local Machine ] ---> Offline SHA-256 Verifier (bin/forgeaudit.mjs)
```

---

## 3. Least-Privilege Permission Matrix

| Scope / Permission | Status | Purpose & Justification |
| :--- | :--- | :--- |
| `read:jira-work` | **GRANTED** | Read-only JQL search, issue fields, changelogs, and approval/deployment metadata. |
| `read:jira-user` | **GRANTED** | Resolve actor `accountId` and `displayName` to prove `author != approver != deployer`. |
| `storage:app` | **GRANTED** | Store chunk scan checkpoints and idempotency receipts inside Atlassian-hosted Forge KVS. |
| `write:jira-work` | **FORBIDDEN** | Enforced by automated CI guard (`src/manifest-guard.mjs`). |
| `manage:jira-*` / `delete:*` | **FORBIDDEN** | Enforced by automated CI guard (`src/manifest-guard.mjs`). |
| `permissions.external.fetch` | **FORBIDDEN** | Zero outbound network egress allowed; enforced by Forge platform + CI guard. |

---

## 4. Compliance Control Framework Mapping

| ForgeAudit Rule | Rule Code | Severity | SOC 2 (2017 TSC) | ISO/IEC 27001:2022 | SOX 404 ITGC |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SOD-001` | `SELF_APPROVAL` | CRITICAL | CC8.1 | A.8.32 | CM-02 (Change Approval) |
| `SOD-002` | `SELF_DEPLOYMENT` | CRITICAL | CC8.1 | A.5.3 | CM-03 (Segregation of Duties) |
| `SOD-003` | `APPROVER_DEPLOYER_OVERLAP` | HIGH | CC8.1 | A.5.3 | CM-03 (Segregation of Duties) |
| `SOD-004` | `MISSING_APPROVAL` | CRITICAL | CC8.1 | A.8.32 | CM-01 (Change Authorization) |
| `SOD-005` | `DEPLOYED_BEFORE_APPROVAL` | CRITICAL | CC8.1 | A.8.32 | CM-01 (Pre-Deploy Approval) |
| `SOD-006` | `MISSING_ACTOR_ATTRIBUTION` | HIGH | CC6.1 | A.8.15 | CM-04 (Audit Trail Integrity) |

---

## 5. Tamper-Evident Cryptographic Integrity Specification

Every evidence bundle contains 5 files:
- `audit-report.json`: Canonical key-sorted JSON containing scan provenance, summary, rule catalog, and per-issue findings with actor evidence references (`approval:*`, `changelog:*`, `deployment:*`).
- `sod-findings.csv`: Strict RFC-4180 CSV (`\r\n` endings, RFC-4180 quote escaping) ready for Big-4 Excel/ACL/IDEA audit ingestion.
- `audit-report.md`: Structured Markdown executive summary and exception register.
- `audit-report.html`: Self-contained HTML report with `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">` and zero external URLs or CDNs.
- `evidence-manifest.json`: Cryptographic manifest recording:
  1. Exact byte size and `SHA-256` hex digest for every artifact file.
  2. `bundleRootHash`: `SHA-256` over the lexicographically sorted lines `<sha256>  <path>\n`.
  3. `manifestContentHash`: `SHA-256` over the canonical JSON of `evidence-manifest.json` excluding `manifestContentHash` itself, preventing silent modification of manifest timestamps or scope metadata.

### Offline Verification Procedure for External Auditors

Auditors require only Node.js 22+ and **zero internet access** or third-party packages:

```bash
node bin/forgeaudit.mjs verify --bundle /path/to/evidence-bundle
```

Exit code `0` guarantees:
- Zero bit-flips or edits in any CSV, JSON, Markdown, or HTML evidence file.
- Zero tampering with `evidence-manifest.json` metadata.
- Zero unauthorized files injected into the bundle directory.

---

## 6. Reliability, Data Minimization & Retention

- **At-Least-Once Idempotency**: Forge Async Events workers checkpoint each chunk receipt (`scan:<scanId>:chunk:<seq>:receipt`) before enqueuing the next cursor page. Duplicate redeliveries are detected and skipped with zero finding duplication.
- **Data Minimization**: ForgeAudit stores only minimal change-control audit fields (`issueKey`, actor `accountId`/`displayName`, approval/deployment timestamps, and violation codes) in Forge KVS; issue body descriptions, attachments, and comments are never persisted.
- **Tenant Isolation & Erasure**: All KVS data is scoped strictly to the installing Jira Cloud tenant (`storage:app`) and is automatically destroyed by Atlassian upon app uninstallation.
