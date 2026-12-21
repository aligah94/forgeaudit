# ForgeAudit — Zero-Egress Jira Change-Management & SoD Evidence Engine

**ForgeAudit** is a 100% native Atlassian Forge app (**"Runs on Atlassian"** eligible) that continuously audits Jira Cloud change-management tickets for **Segregation of Duties (SoD)** (`author != approver != deployer`) and exports cryptographically tamper-evident **SHA-256 evidence bundles** for SOC 2 CC8.1, ISO 27001 A.8.32, and SOX 404 ITGC audits.

- **0 AED Out-of-Pocket Architecture**: Runs natively on Atlassian Forge Free Developer Sandbox and Atlassian Cloud compute/storage — zero AWS/GCP servers, zero external databases, zero external runtime dependencies in the core engine.
- **Zero External Egress**: Strictly read-only scopes (`read:jira-work`, `read:jira-user`, `storage:app`) and zero `permissions.external.*` declarations, verified automatically by `src/manifest-guard.mjs`.
- **Tamper-Evident Offline Verification**: Generates canonical RFC-4180 CSV, JSON, Markdown, zero-CDN HTML, and `evidence-manifest.json` verifiable offline with Node.js 22+.

---

## Project Layout

```text
forgeaudit/
├── manifest.yml                          # "Runs on Atlassian" zero-egress Forge manifest
├── package.json                          # Node.js 22 ESM, zero core runtime dependencies
├── bin/
│   └── forgeaudit.mjs                    # Standalone CLI (scan, verify, check-manifest)
├── src/
│   ├── index.mjs                         # Package barrel export
│   ├── manifest-guard.mjs                # Automated manifest zero-egress & read-only guard
│   ├── sod-engine.mjs                    # Deterministic SoD rule engine (SOD-001..SOD-006)
│   ├── scanner.mjs                       # Forge Async Events chunked cursor scanner + checkpointing
│   ├── exporter.mjs                      # Canonical CSV/JSON/MD/HTML + SHA-256 manifest & verifier
│   ├── forge-handlers.mjs                # Native Forge runtime adapter (@forge/api, @forge/events, @forge/storage)
│   └── ui/
│       └── index.mjs                     # Native Forge UI Kit console metadata stub
├── fixtures/
│   └── jira-change-sample.json           # Realistic Q1 2026 FIN/PAY Jira change dataset (14 tickets)
├── sample-output/                        # Generated & SHA-256 verified sample evidence bundle
├── docs/
│   └── TRUST_CENTER_SECURITY_SHEET.md    # Enterprise CISO & Big-4 auditor security sheet
└── test/
    ├── manifest-guard.test.mjs           # Zero-egress & read-only manifest compliance tests
    ├── sod-engine.test.mjs               # Full SoD rule violation matrix tests
    ├── scanner.test.mjs                  # Cursor pagination, checkpointing, idempotent retry & handler tests
    └── exporter-verifier.test.mjs        # Reproducibility, RFC-4180 CSV, zero-CDN HTML & tamper-detection tests
```

---

## Quick Start (Zero Dependencies — Node.js 22+)

No `npm install` or external network access is required to run the core engine, full test suite, or offline evidence verifier:

```bash
# 1. Verify manifest.yml "Runs on Atlassian" zero-egress compliance
npm run check:manifest

# 2. Run the full unit & integration test suite (node --test)
npm test

# 3. Generate a deterministic SHA-256 evidence bundle from the sample Jira fixture
npm run scan:sample

# 4. Independently verify the generated evidence bundle offline
npm run verify:sample

# Or run the entire verification pipeline in one command:
npm run verify:all
```

---

## Deterministic SoD Rule Matrix

| Rule ID | Code | Severity | What It Proves / Catches |
| :--- | :--- | :--- | :--- |
| `SOD-001` | `SELF_APPROVAL` | CRITICAL | Change author approved their own change ticket. |
| `SOD-002` | `SELF_DEPLOYMENT` | CRITICAL | Change author deployed their own change to production. |
| `SOD-003` | `APPROVER_DEPLOYER_OVERLAP` | HIGH | Approver and production deployer are the same person (breaks 3-way SoD). |
| `SOD-004` | `MISSING_APPROVAL` | CRITICAL | Production deployment executed with zero recorded approval evidence. |
| `SOD-005` | `DEPLOYED_BEFORE_APPROVAL` | CRITICAL | Retroactive approval timestamp occurs *after* production deployment timestamp. |
| `SOD-006` | `MISSING_ACTOR_ATTRIBUTION` | HIGH | Missing or unidentifiable Atlassian `accountId` for author, approver, or deployer. |

---

## Atlassian Forge 0-AED Free Developer Sandbox Deployment

Deploy ForgeAudit to a free Atlassian Cloud Developer Site with **0 AED** infrastructure cost:

### Prerequisites
1. Free Atlassian Developer Account & free Jira Cloud developer site (`https://go.atlassian.com/cloud-dev`).
2. Node.js 22+ and Atlassian Forge CLI (`npm install -g @forge/cli`).

### Deployment Steps

```bash
# 1. Authenticate Forge CLI with your Atlassian API token
forge login

# 2. Install optional Forge runtime SDK peer packages for bundling
npm install @forge/api @forge/events @forge/resolver @forge/storage

# 3. Register your unique Atlassian app ID (replaces placeholder app.id in manifest.yml)
forge register

# 4. Verify zero-egress manifest compliance + Forge official lint
npm run check:manifest
forge lint

# 5. Deploy natively to Atlassian Forge (zero external servers)
forge deploy

# 6. Install onto your free Jira Cloud developer site
forge install
```

After installation, open **Jira Settings -> Apps -> ForgeAudit SoD Evidence** to trigger chunked background scans and export tamper-evident SHA-256 bundles.

---

## Security & Auditor Documentation

See [docs/TRUST_CENTER_SECURITY_SHEET.md](docs/TRUST_CENTER_SECURITY_SHEET.md) for the complete zero-egress architecture diagram, permission matrix, SOC 2 / ISO 27001 / SOX control mapping, and offline SHA-256 verification protocol.
