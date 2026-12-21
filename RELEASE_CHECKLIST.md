# ForgeAudit Release Checklist — 0-AED Jira Sandbox Deploy & Marketplace Listing

**App**: ForgeAudit for Jira Cloud (`manifest.yml` · `nodejs22.x`)  
**Target Badge**: Atlassian **"Runs on Atlassian"** (100% Native Forge, Zero External Egress, Strictly Read-Only Scopes)  
**Out-of-Pocket Cost through Sandbox Deploy & Initial Listing**: **0 AED**  

---

## Phase 0 — Automated Local Pre-Flight Gate (0 AED)

Run the full zero-dependency verification suite before touching `@forge/cli`:

```bash
cd /home/antigravity/ventures/forgeaudit
npm run verify:all
```

Confirm every gate passes with exit code `0`:
- [ ] `npm run check:manifest` — Confirms `manifest.yml` declares **only** `read:jira-work`, `read:jira-user`, `storage:app` and **zero** `permissions.external.*` entries (`Zero Egress: true`, `Strictly ReadOnly: true`).
- [ ] `npm test` — Confirms **23/23** unit & integration tests pass (manifest guard, SoD rule matrix `SOD-001..SOD-006`, chunked cursor scanner + idempotent retry, RFC-4180 CSV / zero-CDN HTML / SHA-256 tamper detection).
- [ ] `npm run scan:sample` — Generates deterministic Q1 2026 FIN/PAY bundle (`14` tickets scanned, `12` deployed, `11` SoD violations).
- [ ] `npm run verify:sample` — Confirms `4/4` files pass SHA-256 verification (`bundleRootHash`: `d869ebd240ddd583e6e2c19d2729317be8a2aa34a0643c8cf1c4ae318714ac88`).
- [ ] Confirm `docs/index.html`, `docs/TRUST_CENTER_SECURITY_SHEET.md`, `docs/marketplace-listing.md`, and `docs/preview_audit_report.png` are up to date with zero external CDN links.

---

## Phase 1 — 0-AED Free Jira Cloud Developer Sandbox Setup

1. **Provision Free Atlassian Developer Site (0 AED)**:
   - Sign in at `https://go.atlassian.com/cloud-dev` and create a free Jira Cloud developer site (e.g., `forgeaudit-dev.atlassian.net`).
   - Create an Atlassian API Token at `https://id.atlassian.com/manage-profile/security/api-tokens`.
2. **Install `@forge/cli` & Authenticate (Node.js 22+ required)**:
   ```bash
   node -v                               # Verify >= v22.0.0
   npm install -g @forge/cli
   forge --version
   forge login                           # Enter Atlassian account email + API token
   ```
3. **Install Forge Runtime SDK Packages (for Forge bundler)**:
   ```bash
   cd /home/antigravity/ventures/forgeaudit
   npm install @forge/api @forge/events @forge/resolver @forge/storage
   ```
4. **Register Unique Forge App ID**:
   ```bash
   forge register "ForgeAudit SoD Evidence"
   ```
   - Verify `manifest.yml` `app.id` is updated from `ari:cloud:ecosystem::app/00000000-0000-0000-0000-000000000000` to your real Forge App ARI.
   - Re-run `npm run check:manifest` to confirm zero unintended manifest changes.
5. **Lint, Deploy & Install to Free Development Sandbox**:
   ```bash
   forge lint
   forge deploy -e development
   forge install -e development --product jira --site <your-dev-site>.atlassian.net
   ```
6. **Sandbox Smoke Test**:
   - Open `https://<your-dev-site>.atlassian.net/jira/settings/apps` -> **ForgeAudit SoD Evidence**.
   - Create 2–3 test change tickets in a Jira sandbox project (one compliant 3-way SoD, one self-approved).
   - Trigger an Async Events scan, confirm chunk checkpoints persist in Forge KVS (`forge logs -e development`), download the bundle, and verify offline:
     ```bash
     node bin/forgeaudit.mjs verify --bundle /path/to/downloaded-bundle
     ```

---

## Phase 2 — Production Environment & "Runs on Atlassian" Verification (0 AED)

1. **Deploy to Forge Production Environment**:
   ```bash
   npm run check:manifest
   forge lint
   forge deploy -e production
   forge install -e production --product jira --site <your-dev-site>.atlassian.net --upgrade
   ```
2. **Enable Sharing & Inspect Trust Eligibility in Atlassian Developer Console**:
   - Open `https://developer.atlassian.com/console/myapps/` -> Select **ForgeAudit SoD Evidence**.
   - Navigate to **Distribution** -> Set distribution status to **Sharing** (generates free install link for pilot users at 0 AED).
   - Navigate to **Permissions** & **Runs on Atlassian Eligibility**:
     - Verify `External fetch` = **None (0 domains)**.
     - Verify `Remote backends` = **None**.
     - Verify scopes match strictly: `read:jira-work`, `read:jira-user`, `storage:app`.
     - Verify **Runs on Atlassian** badge status shows **Eligible**.

---

## Phase 3 — Publish Static Zero-CDN Trust Center on GitHub Pages (0 AED)

1. Push the `docs/` directory (`docs/index.html`, `docs/preview_audit_report.png`, `docs/TRUST_CENTER_SECURITY_SHEET.md`) to your GitHub repository.
2. In GitHub Repository **Settings -> Pages**:
   - Source: **Deploy from a branch**
   - Branch: `main` / Folder: `/docs`
3. Verify the live Trust Center URL loads cleanly with:
   - Zero network requests to third-party domains (inspect Browser DevTools -> Network tab).
   - Crisp rendering of `preview_audit_report.png` and inline SVG zero-egress architecture diagram.
   - Strict CSP header/meta compliance with zero console violations.

---

## Phase 4 — Atlassian Marketplace Partner Portal Listing

> **Governance Gate**: Creating an Atlassian Marketplace Vendor Partner account and agreeing to the Atlassian Marketplace Partner Agreement / Paid-via-Atlassian payout terms is an external legal/commercial commitment. Obtain founder sign-off before submitting final public Marketplace publication.

1. **Vendor Profile Setup** (`https://marketplace.atlassian.com/manage/vendors`):
   - Create/verify Vendor Profile (0 AED listing fee on Atlassian Marketplace).
   - Configure privacy policy URL, security/Trust Center URL (`https://<org>.github.io/forgeaudit/`), and support portal URL.
2. **Create App Listing** (linked to Forge Production App ID):
   - Copy tagline, short summary, full overview, and 3 highlight blocks verbatim from `docs/marketplace-listing.md`.
   - Upload `docs/preview_audit_report.png` as Hero Screenshot #1.
   - Configure Pricing:
     - **Free for ≤ 10 Jira users** (`$0/mo`).
     - **Paid via Atlassian**: **$1.50 / user / month** (Standard Cloud tiered pricing, 30-day free trial).
   - Complete the **Security & Privacy** questionnaire referencing `docs/TRUST_CENTER_SECURITY_SHEET.md` and confirm **"Runs on Atlassian"** badge opt-in.
3. **Marketplace Approval Submission**:
   - Submit version `0.1.0` for Atlassian Marketplace review (typically 3–5 business days).
   - Monitor review tickets and verify automated installation flow once approved.

---

## Cost & Governance Summary

| Milestone | Estimated Spend | Approval Requirement |
| :--- | :--- | :--- |
| Local build, test, SHA-256 verification & docs | **0 AED** | Auto-Approved |
| Free Jira Cloud Developer Sandbox & `forge deploy` | **0 AED** | Auto-Approved (requires developer Atlassian account) |
| GitHub Pages Trust Center (`docs/index.html`) | **0 AED** | Auto-Approved |
| Atlassian Marketplace Vendor Agreement & Paid Listing | **0 AED listing fee** (Atlassian revenue share on paid sales) | **Founder Approval Required** (legal/commercial partner agreement) |
