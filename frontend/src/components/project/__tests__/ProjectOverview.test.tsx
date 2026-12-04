import type { ReactNode } from 'react'
import { fireEvent, render, screen, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { describe, it, expect, vi, beforeEach } from 'vitest'

import { ProjectOverview } from '../ProjectOverview'
import { scanApi } from '@/api/scans'
import type { EPSSKEVSummary } from '@/components/PostProcessorResults'
import type { LatestProjectRelease } from '@/hooks/queries/use-releases'
import type { ReleaseItem } from '@/types/release'
import type { BranchTip, EnhancedStats, ProjectBranchTips, ScanAnalysisResult, ScanWithReleases } from '@/types/scan'

const PROJECT_ID = 'p1'
const MAIN_BRANCH = 'main'
const USABLE_STATUSES = ['completed', 'completed_with_errors']

const mockUseProjectScans = vi.fn()
const mockUseProjectBranchTips = vi.fn()
const mockUseScan = vi.fn()
const mockUseScanResults = vi.fn()
const mockUseLatestProjectRelease = vi.fn()
const mockUseWaiverList = vi.fn()
const mockNavigate = vi.fn()

vi.mock('@/api/scans')
vi.mock('@/hooks/queries/use-scans', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks/queries/use-scans')>()),
  useProjectScans: (...args: unknown[]) => mockUseProjectScans(...args),
  useProjectBranchTips: (...args: unknown[]) => mockUseProjectBranchTips(...args),
  useScan: (...args: unknown[]) => mockUseScan(...args),
  useScanResults: (...args: unknown[]) => mockUseScanResults(...args),
}))

vi.mock('@/hooks/queries/use-releases', () => ({
  useLatestProjectRelease: (...args: unknown[]) => mockUseLatestProjectRelease(...args),
}))

vi.mock('@/hooks/queries/use-waivers', () => ({
  useWaiverList: (...args: unknown[]) => mockUseWaiverList(...args),
}))

vi.mock('react-router-dom', () => ({
  useNavigate: () => mockNavigate,
  Link: ({ to, children, className }: { to: string; children: ReactNode; className?: string }) => (
    <a href={to} className={className}>{children}</a>
  ),
}))

// Isolate the gating logic: render a probe instead of the real dashboard.
vi.mock('@/components/ThreatIntelligenceDashboard', () => ({
  ThreatIntelligenceDashboard: () => <div data-testid="threat-intel-dashboard" />,
}))

// recharts is heavy in jsdom; stub the pieces used so gating is what we test.
vi.mock('recharts', () => {
  const Passthrough = ({ children }: { children?: React.ReactNode }) => <div>{children}</div>
  return {
    ResponsiveContainer: Passthrough,
    LineChart: ({ children, data }: { children?: React.ReactNode; data?: unknown }) => (
      <div data-testid="trend-chart" data-points={JSON.stringify(data)}>{children}</div>
    ),
    BarChart: Passthrough,
    PieChart: Passthrough,
    Line: () => null,
    Bar: () => null,
    Pie: () => null,
    Cell: () => null,
    XAxis: () => null,
    YAxis: () => null,
    CartesianGrid: () => null,
    Tooltip: () => null,
    Legend: () => null,
  }
})

function makeScan(overrides: Partial<ScanWithReleases>, stats: EnhancedStats): ScanWithReleases {
  return {
    id: 'scan-1',
    project_id: PROJECT_ID,
    branch: MAIN_BRANCH,
    status: 'completed',
    is_rescan: false,
    is_release: false,
    releases: [],
    created_at: '2026-07-01T00:00:00Z',
    stats,
    ...overrides,
  }
}

// Annotated, not inferred: an inferred fixture drops a field from the hook's type silently.
const noReleases: LatestProjectRelease = { latestRelease: undefined, hasReleases: false, isLoading: false }

// Derives the tips the endpoint would answer from the fixture's scans, for tests that set no tips.
function deriveTips(scans: ScanWithReleases[]): ProjectBranchTips {
  const byBranch = new Map<string, BranchTip>()
  for (const scan of scans) {
    const row: BranchTip = byBranch.get(scan.branch) ?? { branch: scan.branch, scan_count: 0, tip: null }
    if (!scan.is_rescan) row.scan_count += 1
    const beatsHeld =
      USABLE_STATUSES.includes(scan.status) &&
      (row.tip === null ||
        (Boolean(scan.is_rescan) !== Boolean(row.tip.is_rescan)
          ? !scan.is_rescan
          : new Date(scan.created_at) > new Date(row.tip.created_at)))
    if (beatsHeld) row.tip = scan
    byBranch.set(scan.branch, row)
  }
  return { branches: [...byBranch.values()].sort((a, b) => a.branch.localeCompare(b.branch)) }
}

function renderOverview(
  scans: ScanWithReleases[],
  selectedBranches: string[] = [MAIN_BRANCH],
  releases: LatestProjectRelease = noReleases,
  offPageScans: ScanWithReleases[] = [],
  branchTips: ProjectBranchTips = deriveTips(scans),
) {
  const byId = new Map([...scans, ...offPageScans].map((scan) => [scan.id, scan]))
  mockUseProjectScans.mockReturnValue({ data: scans, isLoading: false })
  mockUseProjectBranchTips.mockReturnValue({ data: branchTips, isLoading: false })
  mockUseScan.mockImplementation((scanId: string) => ({ data: byId.get(scanId) }))
  mockUseLatestProjectRelease.mockReturnValue(releases)
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <ProjectOverview projectId={PROJECT_ID} selectedBranches={selectedBranches} />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  mockUseScanResults.mockReturnValue({ data: [] })
  mockUseWaiverList.mockReturnValue({ data: undefined })
})

describe('ProjectOverview - enrichment cards', () => {
  const EPSS_ROW: ScanAnalysisResult = {
    id: 'scan-1:epss_kev', scan_id: 'scan-1', analyzer_name: 'epss_kev', source: null, created_at: '2026-07-01T00:05:00Z', size: 512,
  }
  // The epss_kev post-processor's summary as the engine stores it.
  const EPSS_SUMMARY: EPSSKEVSummary = {
    total_vulnerabilities: 12,
    epss_enriched: 12,
    kev_matches: 2,
    kev_ransomware: 1,
    epss_scores: { high: 2, medium: 3, low: 7 },
    exploit_maturity: { weaponized: 1, active: 1, high: 1, medium: 3, low: 6, unknown: 0 },
    avg_epss_score: 0.0712,
    max_epss_score: 0.9431,
    avg_risk_score: 31.2,
    max_risk_score: 88.4,
    kev_details: [
      { cve: 'CVE-2021-44228', component: 'log4j-core', due_date: '2021-12-24', ransomware: true },
      { cve: 'CVE-2023-4863', component: 'libwebp', due_date: '2023-10-04', ransomware: false },
    ],
    high_risk_cves: [],
    high_risk_total: 0,
    timestamp: '2026-07-01T00:06:00+00:00',
  }

  it('loads the post-processor result it shows and renders its EPSS/KEV summary', async () => {
    vi.mocked(scanApi.getResult).mockResolvedValue(EPSS_SUMMARY)
    mockUseScanResults.mockReturnValue({ data: [EPSS_ROW] })

    renderOverview([makeScan({}, { critical: 1 })])

    expect(await screen.findByText('CVE-2021-44228')).toBeInTheDocument()
    expect(scanApi.getResult).toHaveBeenCalledWith('scan-1', EPSS_ROW.id)
  })

  it('links the EPSS/KEV summary to the filtered findings of the scan it summarises', async () => {
    vi.mocked(scanApi.getResult).mockResolvedValue(EPSS_SUMMARY)
    mockUseScanResults.mockReturnValue({ data: [EPSS_ROW] })

    renderOverview([makeScan({}, { critical: 1 })])

    expect((await screen.findByText('Likely to be exploited')).closest('a')).toHaveAttribute(
      'href',
      `/projects/${PROJECT_ID}/scans/scan-1?epss=high&waived=all`,
    )
  })
})

describe('ProjectOverview - ThreatIntelligenceDashboard gating', () => {
  it('renders the dashboard when reachability analysis exists with zero KEV/high-EPSS', () => {
    // Gating keys off the canonical analyzed_count / unreachable_count fields.
    const scan = makeScan(
      {},
      {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        unknown: 0,
        reachability: {
          analyzed_count: 200,
          reachable_count: 0,
          confirmed_reachable_count: 0,
          likely_reachable_count: 0,
          unreachable_count: 150,
          unknown_count: 50,
          reachable_critical: 0,
          reachable_high: 0,
        },
      },
    )
    renderOverview([scan])
    expect(screen.getByTestId('threat-intel-dashboard')).toBeInTheDocument()
  })

  it('renders the dashboard for medium-EPSS-only threat intel (no KEV/high-EPSS)', () => {
    const scan = makeScan(
      {},
      {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        unknown: 0,
        threat_intel: {
          kev_count: 0,
          kev_ransomware_count: 0,
          high_epss_count: 0,
          medium_epss_count: 5,
          avg_epss_score: 0.05,
          max_epss_score: 0.09,
          weaponized_count: 0,
          active_exploitation_count: 0,
        },
      },
    )
    renderOverview([scan])
    expect(screen.getByTestId('threat-intel-dashboard')).toBeInTheDocument()
  })

  it('does NOT render the dashboard when there is no enrichment data', () => {
    const scan = makeScan(
      {},
      { critical: 2, high: 1, medium: 0, low: 0, info: 0, unknown: 0 },
    )
    renderOverview([scan])
    expect(screen.queryByTestId('threat-intel-dashboard')).not.toBeInTheDocument()
  })
})

describe('ProjectOverview - multi-branch headline counts (W8)', () => {
  const branchScans = [
    makeScan({ id: 's-main', branch: 'main' }, { critical: 6, high: 11, risk_score: 40 }),
    makeScan({ id: 's-a', branch: 'feature-a' }, { critical: 5, high: 7, risk_score: 12 }),
    makeScan({ id: 's-b', branch: 'feature-b' }, { critical: 4, high: 6, risk_score: 12 }),
  ]

  it('shows the worst branch, not the sum, when several branches are selected', () => {
    renderOverview(branchScans, ['main', 'feature-a', 'feature-b'])

    expect(screen.getByText('6')).toBeInTheDocument()
    expect(screen.getByText('11')).toBeInTheDocument()
    // Summing across branches counts every shared CVE once per branch: 15 critical / 24 high.
    expect(screen.queryByText('15')).not.toBeInTheDocument()
    expect(screen.queryByText('24')).not.toBeInTheDocument()
  })

  it('names the branch the headline numbers come from', () => {
    renderOverview(branchScans, ['main', 'feature-a', 'feature-b'])

    expect(screen.getAllByText(/Branch main —/).length).toBeGreaterThan(0)
  })
})

describe('ProjectOverview - the High Issues tile', () => {
  it('writes its count and icon in the severity colour, like the dashboard tile', () => {
    renderOverview([makeScan({}, { critical: 2, high: 11 })])

    const tile = screen.getByText('High Issues').closest('.rounded-lg') as HTMLElement
    expect(within(tile).getByText('11')).toHaveClass('text-severity-high')
    expect(tile.querySelector('svg')).toHaveClass('text-severity-high')
  })
})

describe('ProjectOverview - headline numbers after a failed rescan', () => {
  const HEAD_SCAN_ID = 's-main'
  const RESCAN_ID = 's-main-rescan'
  const COMPLETE_CRITICAL = 42
  const PARTIAL_CRITICAL = 337

  it('keeps the complete count rather than what a failed rescan managed to persist', () => {
    // The page shows no failure of its own, so a partial count here reads as the security posture.
    renderOverview([
      makeScan(
        {
          id: HEAD_SCAN_ID,
          latest_rescan_id: RESCAN_ID,
          latest_run: { scan_id: RESCAN_ID, status: 'failed', stats: { critical: PARTIAL_CRITICAL } },
        },
        { critical: COMPLETE_CRITICAL },
      ),
    ])

    expect(screen.getByText(String(COMPLETE_CRITICAL))).toBeInTheDocument()
    expect(screen.queryByText(String(PARTIAL_CRITICAL))).not.toBeInTheDocument()
  })
})

describe('ProjectOverview - the branch headline is the branch tip', () => {
  const TIP_SCAN_ID = 's-tip'
  const OLD_COMMIT_SCAN_ID = 's-old-commit'
  const RESCAN_ID = 's-rescan-of-old-commit'
  const TIP_BUILT_AT = '2026-08-10T00:00:00Z'
  const OLD_COMMIT_BUILT_AT = '2026-08-01T00:00:00Z'
  const RESCAN_RAN_AT = '2026-09-01T00:00:00Z'
  const TIP_CRITICAL = 11
  const OLD_COMMIT_CRITICAL = 77

  it('ignores a rescan of an older commit that ran after the tip was built', () => {
    // A rescan carries today's date over an older commit, so time order alone would mislabel its numbers.
    renderOverview([
      makeScan({ id: TIP_SCAN_ID, created_at: TIP_BUILT_AT }, { critical: TIP_CRITICAL }),
      makeScan({ id: OLD_COMMIT_SCAN_ID, created_at: OLD_COMMIT_BUILT_AT }, { critical: OLD_COMMIT_CRITICAL }),
      makeScan(
        { id: RESCAN_ID, created_at: RESCAN_RAN_AT, is_rescan: true },
        { critical: OLD_COMMIT_CRITICAL },
      ),
    ])

    expect(screen.getByText(String(TIP_CRITICAL))).toBeInTheDocument()
    expect(screen.queryByText(String(OLD_COMMIT_CRITICAL))).not.toBeInTheDocument()
  })
})

describe('ProjectOverview - a project with more scans than the chart window holds', () => {
  const BUSY_BRANCH = 'main'
  const QUIET_BRANCH = 'release/2.0'
  const BUSY_CRITICAL = 1
  const QUIET_CRITICAL = 50
  const BUSY_SCAN_COUNT = 120
  const QUIET_SCAN_COUNT = 1

  const busyTip = makeScan({ id: 's-busy-tip', branch: BUSY_BRANCH }, { critical: BUSY_CRITICAL, risk_score: 11 })
  const quietTip = makeScan(
    { id: 's-quiet-tip', branch: QUIET_BRANCH, created_at: '2026-01-01T00:00:00Z' },
    { critical: QUIET_CRITICAL, risk_score: 97 },
  )
  // The page of scans holds only the busy branch; the quiet branch's newest scan fell out of it.
  const page = [busyTip]
  const tips: ProjectBranchTips = {
    branches: [
      { branch: BUSY_BRANCH, scan_count: BUSY_SCAN_COUNT, tip: busyTip },
      { branch: QUIET_BRANCH, scan_count: QUIET_SCAN_COUNT, tip: quietTip },
    ],
  }
  const selected = [BUSY_BRANCH, QUIET_BRANCH]

  it('takes the headline from the worst branch even when its scans are off the page', () => {
    renderOverview(page, selected, noReleases, [], tips)

    expect(screen.getAllByText(/Branch release\/2\.0 —/).length).toBeGreaterThan(0)
    expect(screen.getAllByText(String(QUIET_CRITICAL)).length).toBeGreaterThan(0)
  })

  it('counts every scan of the selected branches, not the ones that fit on the page', () => {
    renderOverview(page, selected, noReleases, [], tips)

    expect(screen.getByText(String(BUSY_SCAN_COUNT + QUIET_SCAN_COUNT))).toBeInTheDocument()
  })
})

describe('ProjectOverview - the trend window', () => {
  const scanAt = (index: number): ScanWithReleases =>
    makeScan({ id: `s-${index}`, created_at: `2026-07-${String((index % 28) + 1).padStart(2, '0')}T00:00:00Z` }, { critical: 1 })
  const BOUNDED_NOTE = /newest 100 scans — older ones are outside the plot/

  it('says the plot stops at the window once the page is full', () => {
    renderOverview(Array.from({ length: 100 }, (_unused, index) => scanAt(index)))

    expect(screen.getByText(BOUNDED_NOTE)).toBeInTheDocument()
  })

  it('says nothing when every scan of the project is plotted', () => {
    renderOverview(Array.from({ length: 99 }, (_unused, index) => scanAt(index)))

    expect(screen.queryByText(BOUNDED_NOTE)).not.toBeInTheDocument()
  })
})

describe('ProjectOverview - the trend line', () => {
  const trendPoints = () => JSON.parse(screen.getByTestId('trend-chart').dataset.points ?? '[]') as Record<string, unknown>[]

  it('plots only scans whose numbers are complete', () => {
    renderOverview([
      makeScan({ id: 's-done', created_at: '2026-07-01T00:00:00Z' }, { critical: 3, high: 2 }),
      makeScan({ id: 's-partial', status: 'completed_with_errors', created_at: '2026-07-02T00:00:00Z' }, { critical: 1, high: 1 }),
      makeScan({ id: 's-queued', status: 'pending', created_at: '2026-07-03T00:00:00Z' }, {}),
      makeScan({ id: 's-failed', status: 'failed', created_at: '2026-07-04T00:00:00Z' }, { critical: 0 }),
    ])

    expect(trendPoints().map((point) => point[MAIN_BRANCH])).toEqual([5, 2])
  })
})

describe('ProjectOverview - waiver tile', () => {
  it('counts the waivers that have not expired', () => {
    const ACTIVE = 2
    const ALL = 5
    mockUseWaiverList.mockImplementation((_projectId: string, options?: { active?: boolean }) => ({
      data: { pages: [{ total: options?.active ? ACTIVE : ALL }] },
    }))

    renderOverview([makeScan({}, { critical: 1 })])

    const tile = screen.getByText('Active Waivers').closest('.bg-card') as HTMLElement
    expect(within(tile).getByText(String(ACTIVE))).toBeInTheDocument()
    expect(within(tile).queryByText(String(ALL))).not.toBeInTheDocument()
  })
})

describe('ProjectOverview - release tile', () => {
  const PRODUCTION = 'production'
  const STAGING = 'staging'
  const RELEASE_VERSION = 'v1.2.3'
  const STAGING_VERSION = 'v1.3.0-rc1'
  const RELEASED_AT = '2026-08-01T00:00:00Z'
  const HEAD_CREATED_AT = '2026-09-01T00:00:00Z'
  const RETIRED_BRANCH = 'release-1.0'
  const SECOND_BRANCH = 'feature-b'
  const HEAD_SCAN_ID = 's-head'
  const HEAD_RESCAN_ID = 's-head-rescan'
  const RELEASE_SCAN_ID = 's-release'
  const RELEASE_RESCAN_ID = 's-release-rescan'
  const OFF_PAGE_SCAN_ID = 's-off-page'
  const HEAD_CRITICAL = 9
  const HEAD_HIGH = 9
  const HEAD_RESCANNED_CRITICAL = 4
  const RELEASE_CRITICAL = 2
  const RELEASE_HIGH = 3
  const RESCANNED_CRITICAL = 1
  const OFF_PAGE_CRITICAL = 5
  const SECOND_BRANCH_CRITICAL = 3
  const SECOND_BRANCH_HIGH = 3
  const CRITICAL_TILE = 'Critical Issues'
  const HIGH_TILE = 'High Issues'
  const CRITICAL_SEVERITY = 'CRITICAL'
  const SHOW_RELEASE_BUTTON = 'Show release numbers'
  const SHOW_HEAD_BUTTON = 'Show HEAD numbers'
  const RELEASE_TILE_TITLE = 'Latest Release'
  const NOT_ANALYSED_TEXT = 'Nothing in its rescan chain has finished analysing'
  const CHAIN_BOUNDED_TEXT = 'Rescan chain longer than the walk follows — a newer analysis may exist'

  function findingsUrl(scanId: string, severity: string): string {
    return `/projects/${PROJECT_ID}/scans/${scanId}?severity=${severity}`
  }

  function releaseList(overrides: Partial<ReleaseItem> = {}): LatestProjectRelease {
    const item: ReleaseItem = {
      scan_id: RELEASE_SCAN_ID,
      project_id: PROJECT_ID,
      environment: PRODUCTION,
      version: RELEASE_VERSION,
      released_at: RELEASED_AT,
      commit_hash: null,
      branch: MAIN_BRANCH,
      scan_status: 'completed',
      analysis_scan_id: RELEASE_SCAN_ID,
      analysis_chain_bounded: false,
      ...overrides,
    }
    return { latestRelease: item, hasReleases: true, isLoading: false }
  }

  const head = makeScan(
    { id: HEAD_SCAN_ID, created_at: HEAD_CREATED_AT },
    { critical: HEAD_CRITICAL, high: HEAD_HIGH },
  )
  const release = makeScan(
    {
      id: RELEASE_SCAN_ID,
      created_at: RELEASED_AT,
      is_release: true,
      releases: [{ environment: PRODUCTION, version: RELEASE_VERSION, released_at: RELEASED_AT }],
    },
    { critical: RELEASE_CRITICAL, high: RELEASE_HIGH },
  )
  // The endpoint follows the rescan chain itself, so the row names the rescan as the analysis.
  const releaseRescan = makeScan(
    { id: RELEASE_RESCAN_ID, created_at: HEAD_CREATED_AT, is_rescan: true },
    { critical: RESCANNED_CRITICAL, high: 0 },
  )
  const releaseRescanQueued = makeScan(
    {
      id: RELEASE_SCAN_ID,
      created_at: RELEASED_AT,
      is_release: true,
      releases: [{ environment: PRODUCTION, version: RELEASE_VERSION, released_at: RELEASED_AT }],
      // A queued rescan has analysed nothing yet, so its summary carries no stats.
      latest_run: { scan_id: RELEASE_RESCAN_ID, status: 'pending' },
    },
    { critical: RELEASE_CRITICAL, high: RELEASE_HIGH },
  )
  const releaseRescanWithoutStats = makeScan(
    {
      id: RELEASE_SCAN_ID,
      created_at: RELEASED_AT,
      is_release: true,
      releases: [{ environment: PRODUCTION, version: RELEASE_VERSION, released_at: RELEASED_AT }],
      latest_run: { scan_id: RELEASE_RESCAN_ID, status: 'completed', stats: null },
    },
    { critical: RELEASE_CRITICAL, high: RELEASE_HIGH },
  )

  // Tile numbers repeat on the page, and Card has no data-slot, so rounded-lg finds the tile around a title.
  function tile(title: string) {
    return screen.getByText(title).closest('.rounded-lg') as HTMLElement
  }

  it('names the latest release', () => {
    renderOverview([head, release], [MAIN_BRANCH], releaseList())

    expect(screen.getByLabelText(`Release ${RELEASE_VERSION} in ${PRODUCTION}`)).toBeInTheDocument()
  })

  it('names whichever environment the release went to, rather than assuming production', () => {
    renderOverview(
      [head, release],
      [MAIN_BRANCH],
      releaseList({ environment: STAGING, version: STAGING_VERSION }),
    )

    expect(screen.getByLabelText(`Release ${STAGING_VERSION} in ${STAGING}`)).toBeInTheDocument()
  })

  it('takes the release the endpoint names, not the newest flagged scan on the page', () => {
    const newerFlagged = makeScan(
      {
        id: 's-newer-flagged',
        created_at: HEAD_CREATED_AT,
        is_release: true,
        releases: [{ environment: STAGING, version: STAGING_VERSION, released_at: HEAD_CREATED_AT }],
      },
      { critical: RELEASE_CRITICAL, high: RELEASE_HIGH },
    )
    renderOverview([head, release, newerFlagged], [MAIN_BRANCH], releaseList())

    expect(screen.getByLabelText(`Release ${RELEASE_VERSION} in ${PRODUCTION}`)).toBeInTheDocument()
    expect(screen.queryByLabelText(`Release ${STAGING_VERSION} in ${STAGING}`)).not.toBeInTheDocument()
  })

  it('shows no tile at all on a project that reports no release', () => {
    // An empty tile reads as a missing report rather than as a repo that does not release.
    renderOverview([head])

    expect(screen.queryByText(RELEASE_TILE_TITLE)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: SHOW_RELEASE_BUTTON })).not.toBeInTheDocument()
  })

  it('shows the tile once the project reports one', () => {
    renderOverview([head, release], [MAIN_BRANCH], releaseList())

    expect(screen.getByText(RELEASE_TILE_TITLE)).toBeInTheDocument()
    expect(screen.queryByText(CHAIN_BOUNDED_TEXT)).not.toBeInTheDocument()
  })

  it('says the analysis may be stale when the rescan walk stopped at its bound', () => {
    renderOverview([head, release], [MAIN_BRANCH], releaseList({ analysis_chain_bounded: true }))

    expect(screen.getByText(CHAIN_BOUNDED_TEXT)).toBeInTheDocument()
  })

  it('offers no numbers for a release whose analysis has not finished', () => {
    renderOverview([head], [MAIN_BRANCH], releaseList({ analysis_scan_id: null }))

    expect(screen.getByLabelText(`Release ${RELEASE_VERSION} in ${PRODUCTION}`)).toBeInTheDocument()
    expect(screen.getByText(NOT_ANALYSED_TEXT)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: SHOW_RELEASE_BUTTON })).not.toBeInTheDocument()
  })

  it('shows HEAD numbers until the switch is used', () => {
    renderOverview([head, release], [MAIN_BRANCH], releaseList())

    expect(within(tile(CRITICAL_TILE)).getByText(String(HEAD_CRITICAL))).toBeInTheDocument()
    expect(within(tile(HIGH_TILE)).getByText(String(HEAD_HIGH))).toBeInTheDocument()
  })

  it('switches the headline numbers to the release', () => {
    renderOverview([head, release], [MAIN_BRANCH], releaseList())

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))

    expect(within(tile(CRITICAL_TILE)).getByText(String(RELEASE_CRITICAL))).toBeInTheDocument()
    expect(within(tile(HIGH_TILE)).getByText(String(RELEASE_HIGH))).toBeInTheDocument()
    expect(screen.getByRole('button', { name: SHOW_HEAD_BUTTON })).toBeInTheDocument()
  })

  it('names the environment the switched numbers describe, not just the branch', () => {
    renderOverview([head, release], [MAIN_BRANCH], releaseList())

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))

    expect(
      screen.getAllByText(`Release in ${PRODUCTION} on ${MAIN_BRANCH} — click to view findings`).length,
    ).toBeGreaterThan(0)
    expect(screen.queryByText(`Branch ${MAIN_BRANCH} — click to view findings`)).not.toBeInTheDocument()
  })

  it('reads the analysis the release row names, not the released scan', () => {
    renderOverview(
      [head, release],
      [MAIN_BRANCH],
      releaseList({ analysis_scan_id: RELEASE_RESCAN_ID }),
      [releaseRescan],
    )

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))
    fireEvent.click(tile(CRITICAL_TILE))

    expect(within(tile(CRITICAL_TILE)).getByText(String(RESCANNED_CRITICAL))).toBeInTheDocument()
    expect(mockNavigate).toHaveBeenCalledWith(findingsUrl(RELEASE_RESCAN_ID, CRITICAL_SEVERITY))
  })

  it('keeps the release numbers while its rescan is still queued', () => {
    renderOverview([head, releaseRescanQueued], [MAIN_BRANCH], releaseList())

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))

    expect(within(tile(CRITICAL_TILE)).getByText(String(RELEASE_CRITICAL))).toBeInTheDocument()
  })

  it('sends the tile to the release whose numbers it shows, not to the queued rescan', () => {
    renderOverview([head, releaseRescanQueued], [MAIN_BRANCH], releaseList())

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))
    fireEvent.click(tile(CRITICAL_TILE))

    expect(mockNavigate).toHaveBeenCalledWith(findingsUrl(RELEASE_SCAN_ID, CRITICAL_SEVERITY))
    expect(mockUseScanResults).toHaveBeenLastCalledWith(RELEASE_SCAN_ID)
  })

  it('keeps release numbers and release identity together when a finished rescan reports none', () => {
    renderOverview([head, releaseRescanWithoutStats], [MAIN_BRANCH], releaseList())

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))
    fireEvent.click(tile(CRITICAL_TILE))

    expect(within(tile(CRITICAL_TILE)).getByText(String(RELEASE_CRITICAL))).toBeInTheDocument()
    expect(mockNavigate).toHaveBeenCalledWith(findingsUrl(RELEASE_SCAN_ID, CRITICAL_SEVERITY))
  })

  it('reads the HEAD rescan numbers too, so the switch compares like with like', () => {
    const headRescanned = makeScan(
      {
        id: HEAD_SCAN_ID,
        created_at: HEAD_CREATED_AT,
        latest_run: {
          scan_id: HEAD_RESCAN_ID,
          status: 'completed',
          stats: { critical: HEAD_RESCANNED_CRITICAL, high: 0 },
        },
      },
      { critical: HEAD_CRITICAL, high: HEAD_HIGH },
    )
    renderOverview([headRescanned, release], [MAIN_BRANCH], releaseList())

    expect(within(tile(CRITICAL_TILE)).getByText(String(HEAD_RESCANNED_CRITICAL))).toBeInTheDocument()

    fireEvent.click(tile(CRITICAL_TILE))

    expect(mockNavigate).toHaveBeenCalledWith(findingsUrl(HEAD_RESCAN_ID, CRITICAL_SEVERITY))
  })

  it('turns the branch tabs off while release numbers are shown', () => {
    const otherBranch = makeScan(
      { id: 's-second-branch', branch: SECOND_BRANCH, created_at: HEAD_CREATED_AT },
      { critical: SECOND_BRANCH_CRITICAL, high: SECOND_BRANCH_HIGH },
    )
    renderOverview([head, release, otherBranch], [MAIN_BRANCH, SECOND_BRANCH], releaseList())

    expect(screen.getByRole('tab', { name: MAIN_BRANCH })).toBeEnabled()

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))

    expect(screen.getByRole('tab', { name: MAIN_BRANCH })).toBeDisabled()
    expect(screen.getByRole('tab', { name: SECOND_BRANCH })).toBeDisabled()
  })

  it('shows no tile for a release flag no release record backs', () => {
    const flaggedOnly = makeScan(
      { id: 's-flagged', created_at: RELEASED_AT, is_release: true },
      { critical: RELEASE_CRITICAL, high: RELEASE_HIGH },
    )
    renderOverview([head, flaggedOnly])

    expect(screen.queryByText(RELEASE_TILE_TITLE)).not.toBeInTheDocument()
  })

  it('names a release that sits outside the branches and the page this view loaded', () => {
    const offPage = makeScan(
      { id: OFF_PAGE_SCAN_ID, branch: RETIRED_BRANCH, created_at: RELEASED_AT, is_release: true },
      { critical: OFF_PAGE_CRITICAL },
    )
    renderOverview(
      [head],
      [MAIN_BRANCH],
      releaseList({ branch: RETIRED_BRANCH, analysis_scan_id: OFF_PAGE_SCAN_ID }),
      [offPage],
    )

    expect(screen.getByLabelText(`Release ${RELEASE_VERSION} in ${PRODUCTION}`)).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: SHOW_RELEASE_BUTTON }))

    expect(within(tile(CRITICAL_TILE)).getByText(String(OFF_PAGE_CRITICAL))).toBeInTheDocument()
  })
})

describe('ProjectOverview - the trend and severity cards on a phone or tablet', () => {
  it('splits the row 4 to 3 only from lg on, so below it neither card spans columns the grid lacks', () => {
    renderOverview([makeScan({ id: 's-1', created_at: '2026-07-01T00:00:00Z' }, { critical: 1 })])

    const trends = screen.getByText('Vulnerability Trends').closest('.bg-card')
    const severity = screen.getByText('Severity Distribution').closest('.bg-card')
    expect(trends).toHaveClass('lg:col-span-4')
    expect(trends).not.toHaveClass('col-span-4')
    expect(severity).toHaveClass('lg:col-span-3')
    expect(severity).not.toHaveClass('col-span-3')
  })
})

describe('ProjectOverview - the Critical Issues tile', () => {
  it('writes its count and icon in the severity colour, like the High Issues tile', () => {
    renderOverview([makeScan({}, { critical: 2, high: 11 })])

    const tile = screen.getByText('Critical Issues').closest('.rounded-lg') as HTMLElement
    expect(within(tile).getByText('2')).toHaveClass('text-severity-critical')
    expect(tile.querySelector('svg')).toHaveClass('text-severity-critical')
  })
})
