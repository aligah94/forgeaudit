/**
 * ForgeAudit Native Forge UI Kit Entrypoint Placeholder
 *
 * Rendered strictly inside Jira Cloud Admin Page (`render: native`) with zero external
 * scripts, stylesheets, or network calls ("Runs on Atlassian" compliant).
 *
 * When bundled for Atlassian Forge deployment (`forge deploy`), this module invokes
 * `startAuditScan`, `getScanStatus`, and `exportEvidenceBundle` via `@forge/bridge`.
 */

export const UI_CONSOLE_METADATA = Object.freeze({
  appName: 'ForgeAudit',
  pageTitle: 'ForgeAudit SoD Evidence',
  renderMode: 'native',
  externalNetworkCalls: 0,
  resolverActions: Object.freeze([
    'startAuditScan',
    'getScanStatus',
    'getAuditReport',
    'exportEvidenceBundle',
    'verifyManifestCompliance',
  ]),
});
