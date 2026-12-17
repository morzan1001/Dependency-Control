import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'

import { DeltaReachability, DeltaWaivers } from '../DeltaComparability'
import type { ScanDeltaResponse } from '@/types/scanDelta'

const FROM_SCAN_ID = 'a'
const TO_SCAN_ID = 'b'
const PROJECT_ID = 'p1'
const FIRST_PAGE = 1
const PAGE_SIZE = 50
const ONE_PAGE = 1
const COVERABLE = 120
const ANALYSED = 118
const NOT_ANALYSED = 0
const FROM_WAIVED = 12
const TO_WAIVED = 9
const SAME_WAIVED = 4
const NO_WAIVERS = 0
const WAIVER_ONLY = 2
const ONE_WAIVER_ONLY = 1
const NO_WAIVER_ONLY = 0
const RISK_SCORE_WARNING = /only its risk scores are reachability-adjusted/i
const LAPSED_WAIVER_WARNING = /before treating an added finding as newly introduced/i
const BOTH_SIDES_HIDE = /sit below what the two scans themselves report/i

// Annotated, not inferred: an inferred fixture drops a field from the response type silently.
function delta(overrides: Partial<ScanDeltaResponse> = {}): ScanDeltaResponse {
  return {
    category: 'findings',
    from_scan_id: FROM_SCAN_ID,
    to_scan_id: TO_SCAN_ID,
    project_id: PROJECT_ID,
    totals: { added: 0, removed: 0, unchanged: 0, changed: 0, by_severity: {}, by_type: {} },
    page: FIRST_PAGE,
    page_size: PAGE_SIZE,
    total_pages: ONE_PAGE,
    items: [],
    from_waived_excluded: NO_WAIVERS,
    to_waived_excluded: NO_WAIVERS,
    waiver_only_changes: NO_WAIVER_ONLY,
    ...overrides,
  }
}

describe('DeltaReachability', () => {
  afterEach(cleanup)

  it('stays out of the way when neither scan reports reachability', () => {
    const { container } = render(<DeltaReachability from={null} to={undefined} />)

    expect(container).toBeEmptyDOMElement()
  })

  it('treats a scan with nothing coverable or analysed as reporting no reachability', () => {
    const none = { coverable_count: 0, analyzed_count: 0 }
    const { container } = render(<DeltaReachability from={none} to={none} />)

    expect(container).toBeEmptyDOMElement()
  })

  it('names the reachability each side was scored with and warns that scores cannot be compared', () => {
    render(
      <DeltaReachability
        from={{ coverable_count: COVERABLE, analyzed_count: NOT_ANALYSED }}
        to={{ coverable_count: COVERABLE, analyzed_count: ANALYSED }}
      />,
    )

    expect(screen.getByText(new RegExp(`reachability ${NOT_ANALYSED}/${COVERABLE} analysed`))).toBeInTheDocument()
    expect(screen.getByText(new RegExp(`reachability ${ANALYSED}/${COVERABLE} analysed`))).toBeInTheDocument()
    expect(screen.getByText(RISK_SCORE_WARNING)).toBeInTheDocument()
  })

  it('says a side reports no reachability at all rather than printing a zero', () => {
    render(<DeltaReachability from={null} to={{ coverable_count: COVERABLE, analyzed_count: ANALYSED }} />)

    expect(screen.getByText(/no reachability/)).toBeInTheDocument()
    expect(screen.getByText(RISK_SCORE_WARNING)).toBeInTheDocument()
  })

  it('leaves the scores alone when both sides carry the same kind of enrichment', () => {
    const analysed = { coverable_count: COVERABLE, analyzed_count: ANALYSED }
    render(<DeltaReachability from={analysed} to={analysed} />)

    expect(screen.queryByText(RISK_SCORE_WARNING)).not.toBeInTheDocument()
  })
})

describe('DeltaWaivers', () => {
  afterEach(cleanup)

  it('stays out of the way when no waiver hides anything', () => {
    const { container } = render(<DeltaWaivers delta={delta()} />)

    expect(container).toBeEmptyDOMElement()
  })

  it('renders nothing before the first response lands', () => {
    const { container } = render(<DeltaWaivers delta={undefined} />)

    expect(container).toBeEmptyDOMElement()
  })

  it('counts the waived findings hidden per side and says how many changes a waiver explains', () => {
    render(
      <DeltaWaivers
        delta={delta({ from_waived_excluded: FROM_WAIVED, to_waived_excluded: TO_WAIVED, waiver_only_changes: WAIVER_ONLY })}
      />,
    )

    expect(screen.getByText(new RegExp(`${FROM_WAIVED} waived hidden`))).toBeInTheDocument()
    expect(screen.getByText(new RegExp(`${TO_WAIVED} waived hidden`))).toBeInTheDocument()
    expect(screen.getByText(LAPSED_WAIVER_WARNING)).toBeInTheDocument()
    expect(screen.getByText(new RegExp(`^${WAIVER_ONLY} of these changes`))).toBeInTheDocument()
  })

  it('warns about a lapsed waiver even when both sides hide the same number of findings', () => {
    render(
      <DeltaWaivers
        delta={delta({ from_waived_excluded: SAME_WAIVED, to_waived_excluded: SAME_WAIVED, waiver_only_changes: ONE_WAIVER_ONLY })}
      />,
    )

    expect(screen.getByText(LAPSED_WAIVER_WARNING)).toBeInTheDocument()
  })

  it('explains the shortfall without the lapsed-waiver warning when no change is a waiver difference', () => {
    render(<DeltaWaivers delta={delta({ from_waived_excluded: FROM_WAIVED, to_waived_excluded: TO_WAIVED })} />)

    expect(screen.getByText(BOTH_SIDES_HIDE)).toBeInTheDocument()
    expect(screen.queryByText(LAPSED_WAIVER_WARNING)).not.toBeInTheDocument()
  })
})
