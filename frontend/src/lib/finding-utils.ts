import { Container, FileCode, HardDrive, Layers, type LucideIcon } from 'lucide-react'
import type { Severity } from '@/types/common'
import { CRYPTO_FINDING_TYPES } from '@/lib/constants'
import type { ReachabilityInfo } from '@/types/scan'

export function advisoryUrl(id: string): string | null {
  if (id?.startsWith('CVE-')) return `https://nvd.nist.gov/vuln/detail/${id}`
  if (id?.startsWith('GHSA-')) return `https://github.com/advisories/${id}`
  return null
}

// Recharts can't take Tailwind token classes, so the charts of both themes share these fixed colours.
export const SEVERITY_CHART_COLORS: Record<Severity, string> = {
  CRITICAL: '#dc2626',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#3b82f6',
  NEGLIGIBLE: '#0f766e',
  INFO: '#6b7280',
  UNKNOWN: '#9ca3af',
}

export const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NEGLIGIBLE', 'INFO', 'UNKNOWN']

export function severitySlices(counts: Partial<Record<Lowercase<Severity>, number>>) {
  return SEVERITY_ORDER.map((severity) => {
    const key = severity.toLowerCase() as Lowercase<Severity>
    return { key, name: severity.charAt(0) + key.slice(1), value: counts[key] || 0, color: SEVERITY_CHART_COLORS[severity] }
  })
}

// A Recharts legend sorts its entries alphabetically unless given a sorter.
export const bySeriesOrder = (series: readonly string[]) => (entry: { value?: string }) => series.indexOf(entry.value ?? '')
export const bySeverityOrder = (entry: { value?: string }) => SEVERITY_ORDER.indexOf(entry.value?.toUpperCase() as Severity)

const FINDING_TYPE_BADGE_CLASSES: Record<string, string> = {
  vulnerability: 'border-red-200 bg-red-50 text-red-700 hover:bg-red-100 dark:border-red-800 dark:bg-red-950/50 dark:text-red-400 dark:hover:bg-red-900/50',
  secret: 'border-orange-200 bg-orange-50 text-orange-700 hover:bg-orange-100 dark:border-orange-800 dark:bg-orange-950/50 dark:text-orange-400 dark:hover:bg-orange-900/50',
  sast: 'border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-400 dark:hover:bg-blue-900/50',
  iac: 'border-indigo-200 bg-indigo-50 text-indigo-700 hover:bg-indigo-100 dark:border-indigo-800 dark:bg-indigo-950/50 dark:text-indigo-400 dark:hover:bg-indigo-900/50',
  system_warning: 'bg-destructive/90 hover:bg-destructive',
  outdated: 'border-yellow-200 bg-yellow-50 text-yellow-700 hover:bg-yellow-100 dark:border-yellow-800 dark:bg-yellow-950/50 dark:text-yellow-400 dark:hover:bg-yellow-900/50',
  license: 'border-purple-200 bg-purple-50 text-purple-700 hover:bg-purple-100 dark:border-purple-800 dark:bg-purple-950/50 dark:text-purple-400 dark:hover:bg-purple-900/50',
  quality: 'border-green-200 bg-green-50 text-green-700 hover:bg-green-100 dark:border-green-800 dark:bg-green-950/50 dark:text-green-400 dark:hover:bg-green-900/50',
  eol: 'border-orange-200 bg-orange-50 text-orange-700 hover:bg-orange-100 dark:border-orange-800 dark:bg-orange-950/50 dark:text-orange-400 dark:hover:bg-orange-900/50',
  malware: 'border-pink-200 bg-pink-50 text-pink-700 hover:bg-pink-100 dark:border-pink-800 dark:bg-pink-950/50 dark:text-pink-400 dark:hover:bg-pink-900/50',
}

const CRYPTO_BADGE_CLASSES = 'border-teal-200 bg-teal-50 text-teal-700 hover:bg-teal-100 dark:border-teal-800 dark:bg-teal-950/50 dark:text-teal-400 dark:hover:bg-teal-900/50'

export function getFindingTypeBadgeClass(type: string): string {
  const key = type?.toLowerCase()
  if (key in FINDING_TYPE_BADGE_CLASSES) return FINDING_TYPE_BADGE_CLASSES[key]
  return CRYPTO_FINDING_TYPES.some((crypto) => crypto.value === key) ? CRYPTO_BADGE_CLASSES : ''
}

function severityFill(severity: string): string {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL':
      return 'bg-severity-critical hover:bg-severity-critical text-severity-critical-foreground'
    case 'HIGH':
      return 'bg-severity-high hover:bg-severity-high text-severity-high-foreground'
    case 'MEDIUM':
      return 'bg-severity-medium hover:bg-severity-medium text-severity-medium-foreground'
    case 'LOW':
      return 'bg-severity-low hover:bg-severity-low text-severity-low-foreground'
    case 'NEGLIGIBLE':
      return 'bg-severity-negligible hover:bg-severity-negligible text-severity-negligible-foreground'
    case 'INFO':
      return 'bg-severity-info hover:bg-severity-info text-severity-info-foreground'
    default:
      return 'bg-severity-unknown hover:bg-severity-unknown text-severity-unknown-foreground'
  }
}

export function getSeverityBgColor(severity: string): string {
  // The dark unknown fill equals the muted row highlight, so every pill keeps an outline there.
  return `${severityFill(severity)} dark:border-foreground/40`
}

export function getSeverityBadgeVariant(severity: string): 'destructive' | 'default' | 'secondary' | 'outline' {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'destructive'
    case 'MEDIUM':
    case 'WARNING':
      return 'default'
    case 'LOW':
    case 'INFO':
      return 'secondary'
    default:
      return 'outline'
  }
}

export function getScoreColor(score: number): string {
  if (score < 3) return 'text-severity-critical'
  if (score < 5) return 'text-severity-high'
  if (score < 7) return 'text-severity-medium'
  return 'text-success'
}

// Colour for the backend 0-100 risk score (distinct from getScoreColor's 0-10 scorecard scale).
export function getRiskColorClass(score: number): string {
  if (score >= 70) return 'text-severity-critical'
  if (score >= 40) return 'text-severity-high'
  if (score >= 20) return 'text-severity-medium'
  return 'text-muted-foreground'
}

export function getScoreBorderColor(score: number): string {
  if (score < 3) return 'border-red-200 dark:border-red-800'
  if (score < 5) return 'border-amber-200 dark:border-amber-800'
  if (score < 7) return 'border-yellow-200 dark:border-yellow-800'
  return 'border-green-200 dark:border-green-800'
}

export function formatScorecardCriticalIssue(issue: string): string {
  switch (issue) {
    case 'Maintained':
      return 'Not Maintained'
    case 'Vulnerabilities':
      return 'Has Vulnerabilities'
    case 'Dangerous-Workflow':
      return 'Dangerous Workflow'
    default:
      return issue
  }
}

export function getEpssColorClass(score: number): string {
  if (score >= 0.1) return 'text-severity-critical'
  if (score >= 0.01) return 'text-severity-high'
  return 'text-muted-foreground'
}

export function formatEpssScore(
  epss: number | undefined | null,
  decimals: number = 1,
  fallback: string | null = null
): string | null {
  if (epss === undefined || epss === null) return fallback
  // EPSS is a probability below 1, so a near-certain 0.99999 must not round up to 100%.
  return `${Math.min(epss * 100, 100 - 10 ** -decimals).toFixed(decimals)}%`
}

// Above the 99th percentile the share is below 1%, which whole-number rounding would show as "Top 0%".
export function formatEpssTopShare(percentile: number): string {
  return `Top ${Math.max(1, Math.round(100 - percentile))}%`
}

// weaponized/active mean exploited in the wild (KEV), so they render as critical.
export function getExploitMaturityClass(maturity: string | null | undefined): string {
  if (maturity === 'weaponized' || maturity === 'active') return 'text-severity-critical font-medium';
  if (maturity === 'high') return 'text-severity-high';
  if (maturity === 'medium') return 'text-severity-medium';
  return '';
}

export type ReachabilityVerdict = 'reachable' | 'unreachable' | 'unknown'

// Only an explicit false is a falsification by a covering callgraph; a missing verdict must never read as unreachable.
export function getReachabilityDisplay(
  reachability: ReachabilityInfo
): { verdict: ReachabilityVerdict; label: string } {
  if (reachability.is_reachable === true) {
    const confirmed = reachability.analysis_level === 'symbol'
    return { verdict: 'reachable', label: confirmed ? 'Reachable (confirmed)' : 'Reachable (imported)' }
  }
  if (reachability.is_reachable === false) {
    return { verdict: 'unreachable', label: 'Not Reachable' }
  }
  return { verdict: 'unknown', label: 'Reachability unknown' }
}

export function getSecretTreeStatusInfo(
  inCurrentTree: boolean | null | undefined
): { label: string; className: string } | null {
  if (inCurrentTree === true) {
    return { label: 'In current code', className: 'bg-green-100 text-success' }
  }
  if (inCurrentTree === false) {
    return { label: 'Only in history', className: 'bg-amber-100 text-severity-medium' }
  }
  return null
}

interface SecretFindingLike {
  type?: string
  details?: { in_current_tree?: boolean | null; verified?: boolean }
}

// Mirrors calculate_secret_severity (these drop to LOW); recomputed because older stored scans still say CRITICAL.
export function isSecretDeprioritized(finding: SecretFindingLike): boolean {
  return (
    finding.type === 'secret' &&
    finding.details?.in_current_tree === false &&
    finding.details?.verified !== true
  )
}

interface FindingWithDetails {
  id: string
  type?: string
  details?: {
    vulnerabilities?: ReadonlyArray<{ id?: string }>
    quality_issues?: ReadonlyArray<{ id?: string }>
  }
}

export function getDisplayId(finding: FindingWithDetails): string | undefined {
  const vulnCount = finding.details?.vulnerabilities?.length ?? 0
  if (finding.type === 'vulnerability') {
    if (vulnCount > 1) return 'Multiple Vulnerabilities'
    if (vulnCount === 1) return finding.details?.vulnerabilities?.[0]?.id
  }
  const qualityCount = finding.details?.quality_issues?.length ?? 0
  if (finding.type === 'quality') {
    if (qualityCount > 1) return 'Multiple Quality Issues'
    if (qualityCount === 1) return finding.details?.quality_issues?.[0]?.id
  }
  return finding.id
}

export function getSecretRemediationHint(
  verified: boolean | null | undefined,
  inCurrentTree: boolean | null | undefined
): { text: string; tone: 'danger' | 'muted' } | null {
  if (inCurrentTree === false) {
    if (verified === true) {
      return {
        tone: 'danger',
        text: 'Live credential found only in git history. Deleting the file will not remove it — rotate this secret immediately.',
      }
    }
    return {
      tone: 'muted',
      text: 'This secret only exists in git history. Deleting the current file will not clear it — rotate the credential to be safe, then waive this finding to dismiss it.',
    }
  }
  if (inCurrentTree === true) {
    return { tone: 'muted', text: 'Remove the secret from the code and rotate the credential.' }
  }
  return null
}

export interface SourceInfo {
  icon: LucideIcon
  label: string
  color: string
  bgColor?: string
}

export function getSourceInfo(sourceType?: string): SourceInfo | null {
  switch (sourceType) {
    case 'image':
      return { 
        icon: Container, 
        label: 'Docker Image', 
        color: 'text-blue-500',
        bgColor: 'bg-blue-50 border-blue-200 dark:bg-blue-950/50 dark:border-blue-800'
      }
    case 'file':
      return { 
        icon: FileCode, 
        label: 'Source File', 
        color: 'text-green-500',
        bgColor: 'bg-green-50 border-green-200 dark:bg-green-950/50 dark:border-green-800'
      }
    case 'directory':
      return { 
        icon: HardDrive, 
        label: 'Directory', 
        color: 'text-amber-500',
        bgColor: 'bg-amber-50 border-amber-200 dark:bg-amber-950/50 dark:border-amber-800'
      }
    case 'application':
      return { 
        icon: Layers, 
        label: 'Application', 
        color: 'text-purple-500',
        bgColor: 'bg-purple-50 border-purple-200 dark:bg-purple-950/50 dark:border-purple-800'
      }
    default:
      return null
  }
}
