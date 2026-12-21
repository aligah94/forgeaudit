# Atlassian Marketplace Listing Copy — ForgeAudit

**Product Name**: ForgeAudit — Zero-Egress SoD & Change Audit Evidence  
**Platform**: Jira Cloud (100% Native Atlassian Forge · **"Runs on Atlassian"** Eligible)  
**Target Categories**: Compliance & Governance, Auditing, IT Service Management (ITSM), Admin Tools  
**Version**: 0.1.0  

---

## 1. Marketplace Tagline (<= 140 characters)

> Prove Jira Segregation of Duties (`author != approver != deployer`) with zero external egress and SHA-256 tamper-evident audit bundles.

---

## 2. Short Summary (Marketplace Search Card)

Automated, 100% native Atlassian Forge change-management auditing for SOC 2 CC8.1, ISO 27001 A.8.32, and SOX 404 ITGC. Strictly read-only Jira scopes, zero external servers, and offline-verifiable SHA-256 CSV/JSON/Markdown/HTML evidence packs.

---

## 3. Full Marketplace Overview

### Stop Manually Screenshotting Jira Tickets for SOC 2, ISO 27001 & SOX Audits

External auditors demand verifiable proof that no engineer authored, approved, and deployed the same production change. Collecting Jira change histories by hand takes weeks—and connecting a third-party SaaS compliance scraper triggers months of InfoSec vendor review.

**ForgeAudit solves both problems natively inside Atlassian Cloud.**

Built 100% on **Atlassian Forge** with **zero external egress**, ForgeAudit scans large Jira Cloud change-management histories using timeout-safe Forge Async Events queues, evaluates deterministic **Segregation of Duties (SoD)** rules (`SOD-001` through `SOD-006`), and exports cryptographically verifiable **SHA-256 evidence bundles** directly from Jira Admin.

### Why CISOs & Big-4 Auditors Fast-Track ForgeAudit

- **"Runs on Atlassian" Native Architecture**: All compute, async queuing, and checkpoint storage run exclusively inside Atlassian's cloud boundary—zero third-party sub-processors, zero external databases, zero external API calls.
- **Strictly Read-Only Permissions**: Requests only `read:jira-work`, `read:jira-user`, and `storage:app`. ForgeAudit can never create, edit, approve, transition, or delete Jira issues.
- **Deterministic 3-Way SoD Engine**: Evaluates immutable Atlassian `accountId` records and transition/approval/deployment timestamps across six audit controls:
  - `SOD-001` (`SELF_APPROVAL`) — Critical · SOC 2 CC8.1 / ISO 27001 A.8.32 / SOX CM-02
  - `SOD-002` (`SELF_DEPLOYMENT`) — Critical · SOC 2 CC8.1 / ISO 27001 A.5.3 / SOX CM-03
  - `SOD-003` (`APPROVER_DEPLOYER_OVERLAP`) — High · SOC 2 CC8.1 / ISO 27001 A.5.3 / SOX CM-03
  - `SOD-004` (`MISSING_APPROVAL`) — Critical · SOC 2 CC8.1 / ISO 27001 A.8.32 / SOX CM-01
  - `SOD-005` (`DEPLOYED_BEFORE_APPROVAL`) — Critical · SOC 2 CC8.1 / ISO 27001 A.8.32 / SOX CM-01
  - `SOD-006` (`MISSING_ACTOR_ATTRIBUTION`) — High · SOC 2 CC6.1 / ISO 27001 A.8.15 / SOX CM-04
- **Tamper-Evident Multi-Format Exports**: One-click export of RFC-4180 CSV (Excel/ACL/IDEA ready), canonical JSON, Markdown, zero-CDN HTML, and `evidence-manifest.json` with SHA-256 file hashes, `bundleRootHash`, and `manifestContentHash` verifiable completely offline.

---

## 4. Atlassian Marketplace Highlights (3 Feature Blocks)

### Highlight 1: 100% Native Zero-Egress Security ("Runs on Atlassian")
Pass InfoSec vendor review in minutes, not quarters. `manifest.yml` declares zero `permissions.external.*` endpoints and strictly read-only Jira scopes (`read:jira-work`, `read:jira-user`, `storage:app`). Every byte of Jira data stays inside Atlassian's cloud boundary.

### Highlight 2: Timeout-Safe Async Scans & Deterministic SoD Rules
Scan quarters or full fiscal years of Jira change tickets reliably via Forge Async Events chunked cursor pagination with idempotent KVS checkpointing. Catch self-approvals, self-deployments, retroactive approvals, missing approvals, and unattributed deploy bots with zero false positives on staging deploys.

### Highlight 3: Offline SHA-256 Tamper-Evident Audit Bundles
Hand external auditors a self-contained bundle (`sod-findings.csv`, `audit-report.json`, `audit-report.md`, `audit-report.html`, `evidence-manifest.json`). Auditors verify zero tampering in seconds offline with Node.js 22+—catching even a 1-byte edit or injected file.

---

## 5. Pricing Model (Paid via Atlassian Marketplace)

Because ForgeAudit operates with zero third-party cloud infrastructure overhead, pricing stays transparent, predictable, and self-serve:

| Jira Cloud User Tier | Monthly Price | Included Capabilities |
| :--- | :--- | :--- |
| **Up to 10 users** | **Free ($0 / mo)** | Full SoD rule engine (`SOD-001..SOD-006`), chunked Async Events scanner, CSV/JSON/MD/HTML exports, offline SHA-256 verifier. |
| **11+ users (Standard Cloud)** | **$1.50 / user / month** | Unlimited Jira change scans, multi-project Q1–Q4 audit bundles, full Trust Center assurance pack, Marketplace billing & procurement. |
| **Annual Billing (Optional)** | **10 months billed (2 months free)** | Available natively through Atlassian Marketplace annual subscription option. |

- **30-Day Free Evaluation**: Standard Atlassian Marketplace 30-day free trial for all paid tiers.
- **Zero Custom Procurement Overhead**: 100% self-serve purchase, invoicing, and license management via Atlassian Marketplace.

---

## 6. Security & Privacy Tab Metadata

- **Hosting & Data Residency**: 100% Atlassian Forge (inherits customer's Atlassian Cloud data residency and compliance certifications).
- **External Data Egress**: None (`0` external fetch domains, `0` external CDNs, `0` third-party analytics).
- **Jira Scopes Requested**:
  - `read:jira-work`
  - `read:jira-user`
  - `storage:app`
- **Data Minimization**: Stores only minimal scan cursor checkpoints and audit finding metadata (`issueKey`, actor `accountId`, transition timestamps, rule codes) in tenant-isolated Forge KVS. Descriptions, attachments, and comments are never persisted.
- **Data Deletion**: Automatic tenant-scoped erasure by Atlassian upon app uninstallation.
- **Trust Center URL**: `docs/index.html` (GitHub Pages static Trust Center) & `docs/TRUST_CENTER_SECURITY_SHEET.md`.

---

## 7. Support SLA & Maintenance Policy

ForgeAudit is engineered as a zero-touch, self-serve native Forge application with transparent asynchronous support SLAs:

| Severity | Definition | Initial Response Target | Target Resolution / Workaround |
| :--- | :--- | :--- | :--- |
| **P1 — Critical** | App fails to load in Jira Admin or scan pipeline returns blocking errors across tenant. | **<= 8 business hours** | **<= 24 business hours** |
| **P2 — High** | Partial export issue, rule edge case, or degraded scan throughput with workaround available. | **<= 1 business day** | **<= 3 business days** |
| **P3 — Normal** | General usage questions, auditor evidence format inquiries, or feature requests. | **<= 2 business days** | Scheduled minor release |

- **Support Hours**: Monday–Friday, 08:00–17:00 UTC (excluding public holidays).
- **Support Channel**: Asynchronous ticket portal + public Trust Center & offline verification documentation (no phone/high-touch onboarding required).
- **Security Vulnerability Disclosure**: Dedicated security contact acknowledged within 24 hours; zero-egress `manifest.yml` changes are gated by automated CI compliance guards (`npm run check:manifest`).

---

## 8. Visual Asset Plan

| Asset | File Path | Marketplace Caption |
| :--- | :--- | :--- |
| **Hero Screenshot #1** | `docs/preview_audit_report.png` | *Verified Q1 2026 SoD Evidence Report & SHA-256 Tamper-Proof Manifest — 14 tickets scanned, 11 SoD violations flagged, Runs on Atlassian zero-egress architecture.* |
| **Trust Center Page** | `docs/index.html` | *Public zero-CDN Trust Center page detailing exact read-only scopes, architecture diagram, and offline SHA-256 verification.* |
