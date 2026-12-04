import { describe, expect, it } from 'vitest'

import {
  SCAN_FILTER_FIELDS,
  activeFilterCount,
  activeFilterSummary,
  applicableFields,
  clearFilterParams,
  filterQueryParams,
  findingsFilterProps,
  withFieldValue,
} from '../scan-filters'

const field = (key: string) => SCAN_FILTER_FIELDS.find((f) => f.key === key)!
const params = (query: string) => new URLSearchParams(query)
const keys = (tab: string) => applicableFields(tab).map((f) => f.key)

describe('applicableFields', () => {
  it('offers each field only on the tabs where it can match', () => {
    expect(keys('overview')).toEqual(['severity', 'priority', 'epss', 'maturity', 'dependencies', 'waived'])
    expect(keys('security')).toEqual(['severity', 'priority', 'epss', 'maturity', 'dependencies', 'waived'])
    expect(keys('compliance')).toEqual(['severity', 'dependencies', 'waived', 'license'])
    expect(keys('quality')).toEqual(['severity', 'dependencies', 'waived'])
    expect(keys('secrets')).toEqual(['severity', 'waived', 'history'])
    expect(keys('sast')).toEqual(['severity', 'waived'])
    expect(keys('crypto')).toEqual(['severity', 'waived'])
  })
})

describe('findingsFilterProps and activeFilterCount', () => {
  it('reads the public deep-link params', () => {
    expect(findingsFilterProps(params('priority=deprioritized&maturity=unknown&epss=low&waived=all'), 'overview')).toEqual({
      filters: { priority: 'deprioritized', maturity: 'unknown', epss: 'low' },
      showWaived: true,
    })
  })

  it('never passes or counts a field that does not apply to the tab', () => {
    const query = params('epss=high&severity=HIGH')
    expect(findingsFilterProps(query, 'sast').filters).toEqual({ severity: 'HIGH' })
    expect(activeFilterCount(query, 'sast')).toBe(1)
    expect(activeFilterCount(query, 'overview')).toBe(2)
  })

  it('accepts a severity in any case, as the backend does', () => {
    expect(findingsFilterProps(params('severity=critical'), 'overview').filters).toEqual({ severity: 'CRITICAL' })
    expect(activeFilterCount(params('severity=critical'), 'overview')).toBe(1)
  })

  it('ignores a value the field does not offer', () => {
    expect(findingsFilterProps(params('epss=bogus&severity=SPICY'), 'overview').filters).toEqual({})
    expect(activeFilterCount(params('epss=bogus'), 'overview')).toBe(0)
    expect(findingsFilterProps(params('severity=all_except_info'), 'overview').filters).toEqual({})
  })

  it('maps dependencies, license category and git history', () => {
    expect(findingsFilterProps(params('direct=only&license=strong_copyleft'), 'compliance').filters).toEqual({
      directOnly: true,
      licenseCategory: 'strong_copyleft',
    })
    expect(findingsFilterProps(params('history=current'), 'secrets').filters).toEqual({ hideHistoricalSecrets: true })
  })
})

describe('activeFilterSummary', () => {
  it('names each filter that applies on the tab with its label and chosen option', () => {
    const query = params('epss=high&waived=all&info=hide')
    expect(activeFilterSummary(query, 'overview')).toEqual(['Severity: All except Info', 'EPSS: High (>10%)', 'Waived: Show waived'])
    expect(activeFilterSummary(query, 'sast')).toEqual(['Severity: All except Info', 'Waived: Show waived'])
    expect(activeFilterSummary(params(''), 'overview')).toEqual([])
  })
})

describe('withFieldValue', () => {
  it('turns All except Info into hideInfo and never keeps it beside a severity', () => {
    const allExceptInfo = field('severity').options[0].value
    let query = withFieldValue(params('severity=HIGH'), field('severity'), allExceptInfo)
    expect(query.get('severity')).toBeNull()
    expect(query.get('info')).toBe('hide')
    expect(findingsFilterProps(query, 'security').filters).toEqual({ hideInfo: true })

    query = withFieldValue(query, field('severity'), 'CRITICAL')
    expect(query.get('info')).toBeNull()
    expect(query.get('severity')).toBe('CRITICAL')

    query = withFieldValue(query, field('severity'), undefined)
    expect(query.toString()).toBe('')
  })

  it('sets and removes a plain field param, keeping the rest', () => {
    let query = withFieldValue(params('tab=security'), field('epss'), 'medium')
    expect(query.toString()).toBe('tab=security&epss=medium')
    query = withFieldValue(query, field('epss'), undefined)
    expect(query.toString()).toBe('tab=security')
  })
})

describe('clearFilterParams', () => {
  it('removes every filter param and keeps the rest', () => {
    const query = params('tab=security&severity=HIGH&info=hide&priority=kev&epss=low&maturity=low&direct=only&waived=all&license=x&history=current')
    expect(clearFilterParams(query).toString()).toBe('tab=security')
  })
})

describe('filterQueryParams', () => {
  it('turns filters into findings API params', () => {
    expect(
      filterQueryParams({
        severity: 'HIGH',
        hideInfo: true,
        priority: 'kev',
        maturity: 'low',
        epss: 'high',
        directOnly: true,
        licenseCategory: 'weak_copyleft',
        hideHistoricalSecrets: true,
      }),
    ).toEqual({
      severity: 'HIGH',
      hide_info: true,
      priority: 'kev',
      maturity: 'low',
      epss: 'high',
      direct_only: true,
      license_category: 'weak_copyleft',
      hide_historical_secrets: true,
    })
    expect(filterQueryParams({})).toEqual({})
  })
})
