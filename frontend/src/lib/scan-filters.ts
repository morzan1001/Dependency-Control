import { SEVERITY_ORDER } from '@/lib/finding-utils'
import type { ScanFindingsParams } from '@/types/scan'

type ScanFilterKey = 'severity' | 'priority' | 'epss' | 'maturity' | 'dependencies' | 'waived' | 'license' | 'history'

export interface ScanFilterField {
  readonly key: ScanFilterKey
  readonly param: string
  readonly label: string
  readonly allLabel: string
  readonly options: readonly { readonly value: string; readonly label: string }[]
  readonly tabs?: readonly string[]
}

export interface FindingsFilterProps {
  severity?: string
  hideInfo?: boolean
  priority?: string
  maturity?: string
  epss?: string
  directOnly?: boolean
  licenseCategory?: string
  hideHistoricalSecrets?: boolean
}

// "All except Info" is the hide_info filter, not a severity, so it lives in its own param; a severity wins if a URL holds both.
const ALL_EXCEPT_INFO = 'all_except_info'
const INFO_PARAM = 'info'
const VULNERABILITY_TABS = ['overview', 'security']
const DEPENDENCY_TABS = ['overview', 'security', 'compliance', 'quality']

const titleCase = (value: string) => value.charAt(0).toUpperCase() + value.slice(1).toLowerCase()

export const SCAN_FILTER_FIELDS: readonly ScanFilterField[] = [
  {
    key: 'severity',
    param: 'severity',
    label: 'Severity',
    allLabel: 'All severities',
    options: [{ value: ALL_EXCEPT_INFO, label: 'All except Info' }, ...SEVERITY_ORDER.map((s) => ({ value: s, label: titleCase(s) }))],
  },
  {
    key: 'priority',
    param: 'priority',
    label: 'Priority',
    allLabel: 'All',
    tabs: VULNERABILITY_TABS,
    options: [
      { value: 'actionable', label: 'Actionable' },
      { value: 'kev', label: 'KEV' },
      { value: 'deprioritized', label: 'Deprioritized' },
    ],
  },
  {
    key: 'epss',
    param: 'epss',
    label: 'EPSS',
    allLabel: 'All',
    tabs: VULNERABILITY_TABS,
    options: [
      { value: 'high', label: 'High (>10%)' },
      { value: 'medium', label: 'Medium (1–10%)' },
      { value: 'low', label: 'Low (<1%)' },
    ],
  },
  {
    key: 'maturity',
    param: 'maturity',
    label: 'Exploit maturity',
    allLabel: 'All',
    tabs: VULNERABILITY_TABS,
    options: ['weaponized', 'active', 'high', 'medium', 'low', 'unknown'].map((m) => ({ value: m, label: titleCase(m) })),
  },
  {
    key: 'dependencies',
    param: 'direct',
    label: 'Dependencies',
    allLabel: 'All dependencies',
    tabs: DEPENDENCY_TABS,
    options: [{ value: 'only', label: 'Direct only' }],
  },
  {
    key: 'waived',
    param: 'waived',
    label: 'Waived',
    allLabel: 'Hide waived',
    options: [{ value: 'all', label: 'Show waived' }],
  },
  {
    key: 'license',
    param: 'license',
    label: 'License category',
    allLabel: 'All categories',
    tabs: ['compliance'],
    options: [
      { value: 'weak_copyleft', label: 'Weak Copyleft' },
      { value: 'strong_copyleft', label: 'Strong Copyleft' },
      { value: 'network_copyleft', label: 'Network Copyleft' },
      { value: 'proprietary', label: 'Proprietary' },
      { value: 'unknown', label: 'Unknown' },
    ],
  },
  {
    key: 'history',
    param: 'history',
    label: 'Git history',
    allLabel: 'All secrets',
    tabs: ['secrets'],
    options: [{ value: 'current', label: 'Current tree only' }],
  },
]

export function applicableFields(tab: string): readonly ScanFilterField[] {
  return SCAN_FILTER_FIELDS.filter((field) => !field.tabs || field.tabs.includes(tab))
}

export function fieldValue(params: URLSearchParams, field: ScanFilterField): string | undefined {
  const raw = params.get(field.param)
  // The backend matches severity case-insensitively, so a hand-written ?severity=critical keeps working.
  const value = field.key === 'severity' ? raw?.toUpperCase() : raw
  if (value != null && field.options.some((option) => option.value === value)) return value
  if (field.key === 'severity' && params.get(INFO_PARAM) === 'hide') return ALL_EXCEPT_INFO
  return undefined
}

export function withFieldValue(params: URLSearchParams, field: ScanFilterField, value: string | undefined): URLSearchParams {
  const next = new URLSearchParams(params)
  next.delete(field.param)
  if (field.key === 'severity') {
    next.delete(INFO_PARAM)
    if (value === ALL_EXCEPT_INFO) {
      next.set(INFO_PARAM, 'hide')
      return next
    }
  }
  if (value) next.set(field.param, value)
  return next
}

export function activeFilterCount(params: URLSearchParams, tab: string): number {
  return applicableFields(tab).filter((field) => fieldValue(params, field) !== undefined).length
}

export function activeFilterSummary(params: URLSearchParams, tab: string): string[] {
  return applicableFields(tab).flatMap((field) => {
    const value = fieldValue(params, field)
    const option = field.options.find((o) => o.value === value)
    return option ? [`${field.label}: ${option.label}`] : []
  })
}

export function clearFilterParams(params: URLSearchParams): URLSearchParams {
  const next = new URLSearchParams(params)
  for (const field of SCAN_FILTER_FIELDS) next.delete(field.param)
  next.delete(INFO_PARAM)
  return next
}

export function findingsFilterProps(params: URLSearchParams, tab: string): { filters: FindingsFilterProps; showWaived: boolean } {
  const filters: FindingsFilterProps = {}
  let showWaived = false
  for (const field of applicableFields(tab)) {
    const value = fieldValue(params, field)
    if (value === undefined) continue
    switch (field.key) {
      case 'severity':
        if (value === ALL_EXCEPT_INFO) filters.hideInfo = true
        else filters.severity = value
        break
      case 'priority':
        filters.priority = value
        break
      case 'epss':
        filters.epss = value
        break
      case 'maturity':
        filters.maturity = value
        break
      case 'dependencies':
        filters.directOnly = true
        break
      case 'waived':
        showWaived = true
        break
      case 'license':
        filters.licenseCategory = value
        break
      case 'history':
        filters.hideHistoricalSecrets = true
        break
    }
  }
  return { filters, showWaived }
}

export function filterQueryParams(filters: FindingsFilterProps): Partial<ScanFindingsParams> {
  return {
    ...(filters.severity ? { severity: filters.severity } : {}),
    ...(filters.hideInfo ? { hide_info: true } : {}),
    ...(filters.priority ? { priority: filters.priority } : {}),
    ...(filters.maturity ? { maturity: filters.maturity } : {}),
    ...(filters.epss ? { epss: filters.epss } : {}),
    ...(filters.directOnly ? { direct_only: true } : {}),
    ...(filters.licenseCategory ? { license_category: filters.licenseCategory } : {}),
    ...(filters.hideHistoricalSecrets ? { hide_historical_secrets: true } : {}),
  }
}
