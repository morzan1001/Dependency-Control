import type { MigrationItemStatus } from '@/types/pqcMigration';
import type { ReportFramework } from '@/types/compliance';
import type { NotificationFilter } from '@/types/user';

export const AVAILABLE_ANALYZERS = [
  { id: 'trivy', label: 'Trivy (Container/FS)', description: 'Scans container images and filesystems for vulnerabilities (CVEs) and misconfigurations.', category: 'vulnerability' },
  { id: 'grype', label: 'Grype (Anchore)', description: 'A vulnerability scanner for container images and filesystems, similar to Trivy.', category: 'vulnerability' },
  { id: 'osv', label: 'OSV (Open Source Vulnerabilities)', description: 'Checks dependencies against the Open Source Vulnerabilities (OSV) database.', category: 'vulnerability' },
  { id: 'deps_dev', label: 'Deps.dev (Google)', description: 'Queries Google\'s deps.dev API for security, license, and maintenance information.', category: 'vulnerability' },
  { id: 'epss_kev', label: 'EPSS/KEV Enrichment', description: 'Enriches vulnerabilities with EPSS exploitation probability and CISA Known Exploited Vulnerabilities (KEV) data. Requires vulnerability scanners (Trivy, Grype, OSV) to find CVEs first.', category: 'enrichment', isPostProcessor: true, dependsOn: ['trivy', 'grype', 'osv', 'deps_dev'] },
  { id: 'reachability', label: 'Reachability Analysis', description: 'Analyzes if vulnerable code paths are reachable from your application. Requires vulnerability findings and a callgraph uploaded via CI/CD.', category: 'enrichment', isPostProcessor: true, dependsOn: ['trivy', 'grype', 'osv', 'deps_dev'], requiresCallgraph: true },
  { id: 'end_of_life', label: 'End of Life (EOL)', description: 'Checks if packages have reached their End-of-Life date and are no longer supported.', category: 'compliance' },
  { id: 'license_compliance', label: 'License Compliance', description: 'Analyzes package licenses to ensure compliance with project policies.', category: 'compliance' },
  { id: 'os_malware', label: 'Open Source Malware', description: 'Checks packages against the Open Source Malware database for known malicious packages.', category: 'security' },
  { id: 'typosquatting', label: 'Typosquatting', description: 'Detects potential typosquatting attacks (packages with names similar to popular ones).', category: 'security' },
  { id: 'hash_verification', label: 'Hash Verification', description: 'Verifies package integrity by comparing checksums against official registry hashes (PyPI, npm).', category: 'security' },
  { id: 'maintainer_risk', label: 'Maintainer Risk', description: 'Assesses supply chain risks: stale packages, single maintainers, archived repos, and more.', category: 'quality' },
  { id: 'outdated_packages', label: 'Outdated Packages', description: 'Identifies packages that are not on the latest version.', category: 'quality' },
  { id: 'opengrep', label: 'OpenGrep (SAST)', description: 'Static Application Security Testing (SAST) tool to find security flaws in code.', category: 'sast' },
  { id: 'kics', label: 'KICS (IaC)', description: 'Finds security vulnerabilities, compliance issues, and infrastructure misconfigurations in IaC.', category: 'sast' },
  { id: 'bearer', label: 'Bearer (SAST/Data)', description: 'Static Application Security Testing (SAST) and Data Security tool.', category: 'sast' },
  { id: 'cbomkit', label: 'CBOMkit (Crypto)', description: 'Inventories the cryptography in the code as a CBOM for the crypto findings, PQC migration plan and crypto compliance reports.', category: 'sast' },
  { id: 'trufflehog', label: 'TruffleHog (Secrets)', description: 'Scans for hardcoded secrets, passwords, and keys in the codebase.', category: 'secrets' },
];

export const ANALYZER_CATEGORIES = {
  vulnerability: { label: 'Vulnerability Scanners', description: 'Detect known vulnerabilities (CVEs) in dependencies', icon: 'shield-alert' },
  enrichment: { label: 'Vulnerability Enrichment', description: 'Enrich vulnerability findings with additional context (runs after vulnerability scanners)', icon: 'sparkles' },
  compliance: { label: 'Compliance & Lifecycle', description: 'Check license compliance and package lifecycle status', icon: 'scale' },
  security: { label: 'Supply Chain Security', description: 'Detect malicious packages and supply chain attacks', icon: 'shield-check' },
  quality: { label: 'Code Quality', description: 'Assess package maintenance and update status', icon: 'bar-chart' },
  sast: { label: 'SAST (Code Analysis)', description: 'Static analysis of source code for security flaws', icon: 'code' },
  secrets: { label: 'Secret Scanning', description: 'Detect exposed credentials and secrets', icon: 'key' },
};

export const TEAM_ROLES = [
  { value: 'member', label: 'Member' },
  { value: 'admin', label: 'Admin' },
] as const;

export const REPORT_FRAMEWORK_LABELS: Record<ReportFramework, string> = {
  'nist-sp-800-131a': 'NIST SP 800-131A',
  'bsi-tr-02102': 'BSI TR-02102',
  'cnsa-2.0': 'CNSA 2.0',
  'fips-140-3': 'FIPS 140-3 (algorithm-level)',
  'iso-19790': 'ISO/IEC 19790 (algorithm-level)',
  'pqc-migration-plan': 'PQC Migration Plan',
  'license-audit': 'License Audit (project policy)',
  'cve-remediation-sla': 'CVE Remediation SLA',
};

export const FINDING_TYPE_LABELS: Record<string, string> = {
  vulnerability: 'Vulnerability',
  secret: 'Secret',
  sast: 'SAST',
  iac: 'IaC',
  system_warning: 'System Error',
  outdated: 'Outdated',
  license: 'License',
  quality: 'Quality',
  eol: 'EOL',
  malware: 'Malware',
};

export const CRYPTO_FINDING_TYPES = [
  { value: 'crypto_weak_algorithm', label: 'Weak algorithm' },
  { value: 'crypto_weak_key', label: 'Weak key' },
  { value: 'crypto_quantum_vulnerable', label: 'Quantum-vulnerable' },
  { value: 'crypto_cert_expired', label: 'Certificate expired' },
  { value: 'crypto_cert_expiring_soon', label: 'Certificate expiring soon' },
  { value: 'crypto_cert_not_yet_valid', label: 'Certificate not yet valid' },
  { value: 'crypto_cert_weak_signature', label: 'Certificate weak signature' },
  { value: 'crypto_cert_weak_key', label: 'Certificate weak key' },
  { value: 'crypto_cert_self_signed', label: 'Certificate self-signed' },
  { value: 'crypto_cert_validity_too_long', label: 'Certificate validity too long' },
  { value: 'crypto_weak_protocol', label: 'Weak protocol' },
  { value: 'crypto_key_management', label: 'Key management misuse' },
] as const;

export const MIGRATION_STATUS_LABEL: Record<MigrationItemStatus, string> = {
  migrate_now: 'Migrate now',
  migrate_soon: 'Migrate soon',
  plan_migration: 'Plan migration',
  monitor: 'Monitor',
};

export const DEFAULT_PAGE_SIZE = 50;
export const SMALL_PAGE_SIZE = 20;
export const PROJECT_GRID_PAGE_SIZE = 12;
export const DROPDOWN_PAGE_SIZE = 100;
export const MAX_SCANS_FOR_CHARTS = 100;
export const VIRTUAL_SCROLL_OVERSCAN = 20;

export const LOGIN_RETURN_KEY = 'login-return-to';

export const DEBOUNCE_DELAY_MS = 300;
export const COPY_FEEDBACK_DELAY_MS = 2000;
export const API_TIMEOUT_MS = 30000;
export const API_REFRESH_TIMEOUT_MS = 10000;
// A request can queue behind another caller's recompute; giving up early abandons a result that lands in the cache anyway.
export const UPDATE_FREQUENCY_TIMEOUT_MS = 300000;

// Any one grants a usable tab; keep in sync with the per-tab checks in pages/Analytics.tsx.
export const ANALYTICS_ROUTE_PERMISSIONS = [
  'analytics:read',
  'analytics:summary',
  'analytics:tree',
  'analytics:impact',
  'analytics:hotspots',
  'analytics:recommendations',
  'analytics:search',
] as const;

export const POST_PROCESSOR_ANALYZERS = ['epss_kev', 'reachability'] as const;

// Must match `RELEASE_ENVIRONMENT_PATTERN` and `DEFAULT_RELEASE_ENVIRONMENT` in backend/app/core/constants.py.
export const RELEASE_ENVIRONMENT_PATTERN = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const DEFAULT_RELEASE_ENVIRONMENT = 'production';
// Must match `RELEASE_VERSION_MAX_LENGTH` in backend/app/core/constants.py.
export const RELEASE_VERSION_MAX_LENGTH = 128;

// Must match `WEBHOOK_VALID_EVENTS` in backend/app/core/constants.py.
export const WEBHOOK_EVENTS = [
  {
    id: 'scan.completed',
    label: 'Scan Completed',
    description: 'Fires when a project scan finishes successfully.',
  },
  {
    id: 'vulnerability.found',
    label: 'Vulnerability Found',
    description: 'Fires when a scan finds critical, high, KEV or high-EPSS vulnerabilities.',
  },
  {
    id: 'vulnerability.fix_available',
    label: 'Fix Available',
    description: 'Fires when a vulnerability gains a fix the previous scan on this branch did not have.',
  },
  {
    id: 'analysis.failed',
    label: 'Analysis Failed',
    description: 'Fires when a scan or analysis run fails.',
  },
  {
    id: 'sbom.ingested',
    label: 'SBOM Ingested',
    description: 'Fires when an SBOM is ingested for a project.',
  },
  {
    id: 'crypto_asset.ingested',
    label: 'Crypto Asset Ingested',
    description: 'Fires when a CBOM is uploaded for a project.',
  },
  {
    id: 'crypto_policy.changed',
    label: 'Crypto Policy Changed',
    description: 'Fires on every create/update/delete/revert of a crypto policy.',
  },
  {
    id: 'license_policy.changed',
    label: 'License Policy Changed',
    description: 'Fires on every create/update/delete/revert of a license policy.',
  },
  {
    id: 'compliance_report.generated',
    label: 'Compliance Report Generated',
    description: 'Fires when a compliance report finishes, completed or failed.',
  },
] as const;

// Must match `NOTIFICATION_EVENTS` in backend/app/core/constants.py.
export const NOTIFICATION_EVENTS = [
  {
    id: 'analysis_completed',
    label: 'Analysis Completed',
    description: 'When a dependency scan finishes.',
  },
  {
    id: 'analysis_failed',
    label: 'Analysis Failed',
    description: 'When a scan errors out and could not complete.',
  },
  {
    id: 'vulnerability_found',
    label: 'Vulnerability Found',
    description: 'When critical/high vulnerabilities or KEV entries are detected.',
  },
  {
    id: 'vulnerability_fix_available',
    label: 'Fix Available',
    description: 'When a vulnerability gains a fix the previous scan on this branch did not have.',
  },
  {
    id: 'sbom_ingested',
    label: 'SBOM Ingested',
    description: 'When new SBOM data is uploaded for the project (can be noisy in CI).',
  },
  {
    id: 'crypto_asset_ingested',
    label: 'Crypto Asset Ingested',
    description: 'When a CBOM is uploaded for the project.',
  },
  {
    id: 'crypto_policy_changed',
    label: 'Crypto Policy Changed',
    description: 'When the project\'s cryptography policy is updated.',
  },
  {
    id: 'license_policy_changed',
    label: 'License Policy Changed',
    description: 'When the project\'s license policy is updated.',
  },
  {
    id: 'compliance_report_generated',
    label: 'Compliance Report Generated',
    description: 'When a new compliance report is rendered for the project.',
  },
] as const;

export const EMPTY_NOTIFICATION_FILTER: NotificationFilter = { min_severity: null, only_actionable: false, only_with_fix: false };

export const NOTIFICATION_CHANNELS = [
  { id: 'email', label: 'Email' },
  { id: 'slack', label: 'Slack' },
  { id: 'mattermost', label: 'Mattermost' },
] as const;
