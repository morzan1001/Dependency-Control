// Force a non-UTC timezone so date parsing is exercised in local time.
process.env.TZ = 'America/New_York'

import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { describe, it, expect, vi, afterEach } from 'vitest'
import { DeltaHeader } from '../DeltaHeader'
import * as scansApi from '@/api/scans'
import { useLatestProjectRelease, type LatestProjectRelease } from '@/hooks/queries/use-releases'
import { SCAN_WINDOW_PAGE_SIZE, useProjectScanWindow } from '@/hooks/queries/use-scans'
import type { ReleaseItem } from '@/types/release'
import type { ReachabilityStats, ScanWithReleases } from '@/types/scan'

vi.mock('@/api/scans')
vi.mock('@/hooks/queries/use-scans', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks/queries/use-scans')>()),
  useProjectScanWindow: vi.fn(),
}))
vi.mock('@/hooks/queries/use-releases')

const PROJECT_ID = 'p1'
const PRODUCTION = 'production'
const STAGING = 'staging'
const RELEASE_VERSION = 'v1.2.3'
const RELEASE_SCAN_ID = 'rel-outside-window'
const RELEASE_RESCAN_ID = 'rel-rescan'
const COMMIT_HASH = 'a'.repeat(40)
const QUICK_PICK_LABEL = `Latest ${PRODUCTION} release`
const STAGING_QUICK_PICK_LABEL = `Latest ${STAGING} release`
const ANY_QUICK_PICK_LABEL = /^Latest .+ release$/
const RELEASE_MARKER_LABEL = 'Release'

// The project-scans hook excludes this rescan from its options; annotated so no field drops silently.
const rescan: ScanWithReleases = { id: 'rescan-1', project_id: PROJECT_ID, branch: 'feature-x', status: 'completed', created_at: '2026-08-10T12:00:00Z', releases: [] }
const toScan: ScanWithReleases = { id: 'b', project_id: PROJECT_ID, branch: 'main', status: 'completed', created_at: '2026-08-09T12:00:00Z', releases: [] }
const releasedOption: ScanWithReleases = { id: 'released-option', project_id: PROJECT_ID, branch: 'main', status: 'completed', created_at: '2026-08-08T12:00:00Z', is_release: true, releases: [] }

const release: ReleaseItem = {
  scan_id: RELEASE_SCAN_ID,
  project_id: PROJECT_ID,
  environment: PRODUCTION,
  version: RELEASE_VERSION,
  commit_hash: COMMIT_HASH,
  branch: 'main',
  released_at: '2026-01-01T00:00:00Z',
  scan_status: 'completed',
  analysis_scan_id: RELEASE_SCAN_ID,
  analysis_chain_bounded: false,
}

function getOne(id: string): Promise<ScanWithReleases> {
  const known = [rescan, toScan, releasedOption].find((scan) => scan.id === id)
  if (known) return Promise.resolve(known)
  return Promise.reject(new Error(`unexpected scan id ${id}`))
}

function renderHeader(
  onChange = vi.fn(),
  releases: ReleaseItem[] = [],
  toScanId: string = toScan.id,
) {
  // Annotated, not inferred: an inferred fixture drops a field from the hook's type silently.
  const resolved: LatestProjectRelease = {
    latestRelease: releases[0],
    hasReleases: releases.length > 0,
    isLoading: false,
  }
  vi.mocked(useLatestProjectRelease).mockReturnValue(resolved)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <DeltaHeader projectId={PROJECT_ID} fromScanId={rescan.id} toScanId={toScanId} onChange={onChange} />
    </QueryClientProvider>,
  )
  return { onChange }
}

function mockScanSources(options: ScanWithReleases[] = [toScan], complete = true) {
  vi.mocked(scansApi.scanApi.getOne).mockImplementation(getOne)
  const fetchNextPage = vi.fn()
  vi.mocked(useProjectScanWindow).mockReturnValue(
    { data: { pages: [options], pageParams: [0] }, hasNextPage: !complete, fetchNextPage } as unknown as ReturnType<typeof useProjectScanWindow>,
  )
  return fetchNextPage
}

describe('DeltaHeader', () => {
  afterEach(() => vi.clearAllMocks())

  it('says the pickers are a window and offers to widen it when older scans exist', () => {
    mockScanSources([toScan, releasedOption], false)

    renderHeader()

    expect(screen.getByText(/this project has older ones/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: `Load ${SCAN_WINDOW_PAGE_SIZE} older` })).toBeInTheDocument()
  })

  it('claims nothing about older scans once the window read to the end', () => {
    mockScanSources([toScan, releasedOption], true)

    renderHeader()

    expect(screen.queryByText(/this project has older ones/)).not.toBeInTheDocument()
  })

  it('asks the window for another page when the widen control is used', () => {
    const fetchNextPage = mockScanSources([toScan], false)

    renderHeader()
    fireEvent.click(screen.getByRole('button', { name: `Load ${SCAN_WINDOW_PAGE_SIZE} older` }))

    expect(fetchNextPage).toHaveBeenCalledTimes(1)
  })

  it('reads each older page once, however often the window is widened', async () => {
    const actual = await vi.importActual<typeof import('@/hooks/queries/use-scans')>('@/hooks/queries/use-scans')
    vi.mocked(useProjectScanWindow).mockImplementation(actual.useProjectScanWindow)
    vi.mocked(scansApi.scanApi.getOne).mockImplementation(getOne)
    vi.mocked(scansApi.scanApi.getProjectScans).mockImplementation(async (_, params) =>
      Array.from({ length: SCAN_WINDOW_PAGE_SIZE }, (_, index) => ({ ...toScan, id: `s${(params?.skip ?? 0) + index}` })))

    renderHeader()
    for (const offered of [2, 3, 4].map((pages) => pages * SCAN_WINDOW_PAGE_SIZE)) {
      fireEvent.click(await screen.findByRole('button', { name: `Load ${SCAN_WINDOW_PAGE_SIZE} older` }))
      await screen.findByText(`The pickers offer the ${offered} most recent scans; this project has older ones.`)
    }

    const skips = vi.mocked(scansApi.scanApi.getProjectScans).mock.calls.map(([, params]) => params?.skip)
    expect(skips).toEqual([0, 1, 2, 3].map((page) => page * SCAN_WINDOW_PAGE_SIZE))
  })

  it('offers a scan once when a newer scan shifts the next page onto it', async () => {
    const actual = await vi.importActual<typeof import('@/hooks/queries/use-scans')>('@/hooks/queries/use-scans')
    vi.mocked(useProjectScanWindow).mockImplementation(actual.useProjectScanWindow)
    vi.mocked(scansApi.scanApi.getOne).mockImplementation(getOne)
    const server = Array.from({ length: 4 * SCAN_WINDOW_PAGE_SIZE }, (_, index) => ({ ...toScan, id: `s${index}` }))
    vi.mocked(scansApi.scanApi.getProjectScans).mockImplementation(async (_, { skip = 0, limit = 0 } = {}) =>
      server.slice(skip, skip + limit))

    renderHeader()
    await screen.findByText(`The pickers offer the ${SCAN_WINDOW_PAGE_SIZE} most recent scans; this project has older ones.`)
    server.unshift({ ...toScan, id: 'created-between-widens' })
    fireEvent.click(screen.getByRole('button', { name: `Load ${SCAN_WINDOW_PAGE_SIZE} older` }))

    await screen.findByText(`The pickers offer the ${2 * SCAN_WINDOW_PAGE_SIZE - 1} most recent scans; this project has older ones.`)
  })

  it("shows the compared scan's label on the From side even though it is excluded from the pickable options", async () => {
    mockScanSources()

    renderHeader()

    const [fromTrigger] = screen.getAllByRole('combobox')
    await waitFor(() => expect(fromTrigger).toHaveTextContent(/feature-x/))
  })

  it('swaps the pair when the swap button is clicked', () => {
    mockScanSources()

    const { onChange } = renderHeader()

    fireEvent.click(screen.getByLabelText('Swap scans'))

    expect(onChange).toHaveBeenCalledWith(toScan.id, rescan.id)
  })

  it('marks a released scan with an icon rather than a word, because the trigger width is fixed', async () => {
    mockScanSources([toScan, releasedOption])

    renderHeader(vi.fn(), [], releasedOption.id)

    await waitFor(() => expect(screen.getByLabelText(RELEASE_MARKER_LABEL)).toBeInTheDocument())
  })
})

describe('DeltaHeader - release quick pick', () => {
  afterEach(() => vi.clearAllMocks())

  it('is hidden when the project has no release', () => {
    mockScanSources()

    renderHeader()

    expect(screen.queryByRole('button', { name: ANY_QUICK_PICK_LABEL })).not.toBeInTheDocument()
  })

  // An unqualified fetch returns any environment's newest release, so staging could pose as production.
  it('names the environment it resolved, which need not be production', () => {
    mockScanSources()

    renderHeader(vi.fn(), [{ ...release, environment: STAGING }])

    expect(screen.getByRole('button', { name: STAGING_QUICK_PICK_LABEL })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: QUICK_PICK_LABEL })).not.toBeInTheDocument()
  })

  it('compares the release against the current To side', () => {
    mockScanSources()

    const { onChange } = renderHeader(vi.fn(), [release])

    fireEvent.click(screen.getByRole('button', { name: QUICK_PICK_LABEL }))

    expect(onChange).toHaveBeenCalledWith(RELEASE_SCAN_ID, toScan.id)
  })

  it('says nothing about releases on a project that reports none, rather than hinting at a fault', () => {
    mockScanSources()

    renderHeader()

    expect(screen.queryByText(/release/i)).not.toBeInTheDocument()
  })
})

describe('DeltaHeader - what the comparison uses', () => {
  const COVERABLE = 120
  const ANALYSED = 118
  const NOT_ANALYSED = 0
  const RISK_SCORE_WARNING = /only its risk scores are reachability-adjusted/i

  const reachability = (analyzed: number): ReachabilityStats => ({
    analyzed_count: analyzed, coverable_count: COVERABLE, reachable_count: 0, confirmed_reachable_count: 0,
    likely_reachable_count: 0, unreachable_count: 0, unknown_count: 0, reachable_critical: 0, reachable_high: 0,
  })

  afterEach(() => vi.clearAllMocks())

  it('names the compared scan on each side before the scans load, so the row does not grow later', () => {
    mockScanSources()
    vi.mocked(scansApi.scanApi.getOne).mockReturnValue(new Promise(() => {}))

    renderHeader()

    for (const id of [rescan.id, toScan.id]) {
      expect(screen.getByTitle(id)).toBeInTheDocument()
      expect(screen.getByTitle(id).previousElementSibling).toHaveClass('min-h-4')
    }
  })

  it("describes each side with its scan's branch and commit", async () => {
    mockScanSources()
    vi.mocked(scansApi.scanApi.getOne).mockImplementation((id) =>
      getOne(id).then((scan) => ({ ...scan, commit_hash: COMMIT_HASH })))

    renderHeader()

    expect(await screen.findByText(rescan.branch)).toBeInTheDocument()
    expect(screen.getByText(toScan.branch)).toBeInTheDocument()
    expect(screen.getAllByText(COMMIT_HASH.slice(0, 7))).toHaveLength(2)
  })

  it('names the reachability each scan was scored with and warns that their scores cannot be compared', async () => {
    mockScanSources()
    vi.mocked(scansApi.scanApi.getOne).mockImplementation((id) => getOne(id).then((scan) => ({
      ...scan, stats: { reachability: reachability(id === rescan.id ? NOT_ANALYSED : ANALYSED) },
    })))

    renderHeader()

    expect(await screen.findByText(new RegExp(`reachability ${NOT_ANALYSED}/${COVERABLE} analysed`))).toBeInTheDocument()
    expect(screen.getByText(new RegExp(`reachability ${ANALYSED}/${COVERABLE} analysed`))).toBeInTheDocument()
    expect(screen.getByText(RISK_SCORE_WARNING)).toBeInTheDocument()
  })

  // A scan still loading is not a scan without a callgraph, so half an answer would be a false warning.
  it('holds the reachability line until both scans are known', async () => {
    mockScanSources()
    vi.mocked(scansApi.scanApi.getOne).mockImplementation((id) => (id === rescan.id
      ? new Promise(() => {})
      : getOne(id).then((scan) => ({ ...scan, stats: { reachability: reachability(ANALYSED) } }))))

    renderHeader()

    await screen.findByText(toScan.branch)
    expect(screen.queryByText(/reachability/)).not.toBeInTheDocument()
    expect(screen.queryByText(RISK_SCORE_WARNING)).not.toBeInTheDocument()
  })

  it('says nothing about reachability when neither scan reports any', async () => {
    mockScanSources()

    renderHeader()

    await screen.findByText(rescan.branch)
    expect(screen.queryByText(/reachability/)).not.toBeInTheDocument()
  })

  it('names the environment and version the quick pick would compare against', () => {
    mockScanSources()

    renderHeader(vi.fn(), [release])

    expect(
      screen.getByText(`Compares the ${PRODUCTION} release ${RELEASE_VERSION} against the To scan.`),
    ).toBeInTheDocument()
  })

  it('does not offer a release that is already one side of the comparison', () => {
    mockScanSources()

    const { onChange } = renderHeader(
      vi.fn(),
      [{ ...release, scan_id: toScan.id, analysis_scan_id: toScan.id }],
    )

    fireEvent.click(screen.getByRole('button', { name: QUICK_PICK_LABEL }))

    expect(onChange).not.toHaveBeenCalled()
    expect(screen.getByText(`Already comparing the ${PRODUCTION} release.`)).toBeInTheDocument()
  })

  it('picks the scan the rescan chain resolved, the one the backend reports the release as', () => {
    mockScanSources()

    const { onChange } = renderHeader(vi.fn(), [{ ...release, analysis_scan_id: RELEASE_RESCAN_ID }])

    fireEvent.click(screen.getByRole('button', { name: QUICK_PICK_LABEL }))

    expect(onChange).toHaveBeenCalledWith(RELEASE_RESCAN_ID, toScan.id)
  })

  it('says so rather than offering a release whose chain holds no readable scan', () => {
    mockScanSources()

    renderHeader(vi.fn(), [{ ...release, scan_status: null, analysis_scan_id: null }])

    expect(screen.queryByRole('button', { name: QUICK_PICK_LABEL })).not.toBeInTheDocument()
    expect(
      screen.getByText(`The ${PRODUCTION} release has no readable scan to compare.`),
    ).toBeInTheDocument()
  })
})

describe('DeltaHeader on a narrow screen', () => {
  afterEach(() => vi.clearAllMocks())

  it('stacks From, the swap button and To on a phone and lets each side shrink beside the other from sm on', () => {
    mockScanSources()

    renderHeader()

    const swap = screen.getByRole('button', { name: 'Swap scans' })
    expect(swap).toHaveClass('self-center', 'sm:self-auto')
    const row = swap.parentElement
    expect(row).toHaveClass('flex-col', 'sm:flex-row', 'sm:items-end')
    expect(screen.getByText('From').parentElement).toHaveClass('min-w-0')
  })
})

describe("DeltaHeader accessible names", () => {
  it("names each scan dropdown by the side it picks", async () => {
    mockScanSources();
    renderHeader();

    expect(await screen.findByRole("combobox", { name: "From" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "To" })).toBeInTheDocument();
  });
});
