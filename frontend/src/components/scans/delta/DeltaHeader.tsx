import { ArrowLeftRight, GitBranch, GitCommit, Rocket } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import { DeltaReachability } from '@/components/scans/delta/DeltaComparability'
import { useLatestProjectRelease } from '@/hooks/queries/use-releases'
import { SCAN_WINDOW_PAGE_SIZE, useProjectScanWindow, useScan } from '@/hooks/queries/use-scans'
import { formatDateTime, shortCommitHash } from '@/lib/utils'
import { isScanUsable } from '@/lib/scan-status'
import type { ReleaseItem } from '@/types/release'
import { Scan } from '@/types/scan'

const RELEASE_MARKER_LABEL = 'Release'
const COMPARED_PREFIX = 'compared: '

interface DeltaHeaderProps {
  projectId: string
  fromScanId: string
  toScanId: string
  onChange: (from: string, to: string) => void
}

function ScanLabel({ scan }: { readonly scan: Scan }) {
  const pipeline = scan.pipeline_iid ? `#${scan.pipeline_iid} · ` : ''
  return (
    <span className="flex items-center gap-1">
      {`${pipeline}${scan.branch} · ${formatDateTime(scan.created_at)}`}
      {/* An icon, not a word: the select trigger has a fixed width and would clip the label. */}
      {scan.is_release && (
        <Rocket role="img" aria-label={RELEASE_MARKER_LABEL} className="h-3 w-3 shrink-0 text-success" />
      )}
    </span>
  )
}

function releaseHint(release: ReleaseItem, alreadyCompared: boolean): string {
  if (release.analysis_scan_id === null) {
    return `The ${release.environment} release has no readable scan to compare.`
  }
  if (alreadyCompared) return `Already comparing the ${release.environment} release.`
  const version = release.version ? ` ${release.version}` : ''
  return `Compares the ${release.environment} release${version} against the To scan.`
}

function ScanSide({ label, scanId, scan, options, onSelect }: {
  readonly label: string
  readonly scanId: string
  readonly scan: Scan | undefined
  readonly options: Scan[]
  readonly onSelect: (id: string) => void
}) {
  // A rescan or a release older than the option window is missing from the options, which would leave the trigger blank.
  const currentInOptions = options.some((option) => option.id === scanId)
  return (
    <div className="min-w-0 flex-1 space-y-2">
      <p className="text-xs font-medium uppercase text-muted-foreground">{label}</p>
      <Select value={scanId} onValueChange={onSelect}>
        <SelectTrigger aria-label={label}><SelectValue /></SelectTrigger>
        <SelectContent>
          {scan && !currentInOptions && (
            <SelectItem value={scanId}><ScanLabel scan={scan} /></SelectItem>
          )}
          {options.map((option) => (
            <SelectItem key={option.id} value={option.id}><ScanLabel scan={option} /></SelectItem>
          ))}
        </SelectContent>
      </Select>
      <div className="space-y-1 text-xs text-muted-foreground">
        {/* min-h-4 keeps this line in place while the scan loads. */}
        <div className="flex min-h-4 flex-wrap items-center gap-x-3 gap-y-1">
          {scan?.branch && <span className="flex items-center gap-1"><GitBranch className="h-3 w-3" />{scan.branch}</span>}
          {scan?.commit_hash && (
            <span className="flex items-center gap-1 font-mono">
              <GitCommit className="h-3 w-3" />{shortCommitHash(scan.commit_hash)}
            </span>
          )}
          {scan?.created_at && <span>{formatDateTime(scan.created_at)}</span>}
        </div>
        <p className="truncate font-mono" title={scanId}>{`${COMPARED_PREFIX}${scanId}`}</p>
      </div>
    </div>
  )
}

export function DeltaHeader({ projectId, fromScanId, toScanId, onChange }: Readonly<DeltaHeaderProps>) {
  const { data: fromScan } = useScan(fromScanId)
  const { data: toScan } = useScan(toScanId)
  const { data, hasNextPage, fetchNextPage } = useProjectScanWindow(projectId)
  // Pages are offsets read click by click, so a scan created in between repeats one already shown.
  const scanById = new Map((data?.pages.flat() ?? []).map((s) => [s.id, s]))
  const options = [...scanById.values()].filter((s) => isScanUsable(s.status))
  // Any environment, so a staging-only project gets a quick pick; the button names the environment that won.
  const { latestRelease } = useLatestProjectRelease(projectId)
  // Not scan_id: a rescan moves the release's analysis on, and from=release follows it; null if none of the chain is readable.
  const releaseScanId = latestRelease?.analysis_scan_id ?? null
  const alreadyCompared = releaseScanId !== null
    && (releaseScanId === fromScanId || releaseScanId === toScanId)

  return (
    <Card>
      <CardContent className="flex flex-col gap-3 pt-6">
        {latestRelease && (
          <div className="flex flex-wrap items-center gap-2">
            {releaseScanId !== null && (
              <Button
                variant="outline"
                size="sm"
                className="w-fit shrink-0"
                disabled={alreadyCompared}
                onClick={() => onChange(releaseScanId, toScanId)}
              >
                <Rocket className="mr-2 h-3 w-3" />
                {`Latest ${latestRelease.environment} release`}
              </Button>
            )}
            <span className="text-xs text-muted-foreground">
              {releaseHint(latestRelease, alreadyCompared)}
            </span>
          </div>
        )}
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end">
          <ScanSide label="From" scanId={fromScanId} scan={fromScan} options={options}
            onSelect={(id) => id !== toScanId && onChange(id, toScanId)} />
          <Button variant="outline" size="icon" className="shrink-0 self-center sm:self-auto"
            onClick={() => onChange(toScanId, fromScanId)} aria-label="Swap scans">
            <ArrowLeftRight className="h-4 w-4" />
          </Button>
          <ScanSide label="To" scanId={toScanId} scan={toScan} options={options}
            onSelect={(id) => id !== fromScanId && onChange(fromScanId, id)} />
        </div>
        {hasNextPage && (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-muted-foreground">
              {`The pickers offer the ${options.length} most recent scans; this project has older ones.`}
            </span>
            <Button variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={() => fetchNextPage()}>
              {`Load ${SCAN_WINDOW_PAGE_SIZE} older`}
            </Button>
          </div>
        )}
        {/* A scan still loading is not one without a callgraph, so half an answer would warn falsely. */}
        {fromScan && toScan && (
          <DeltaReachability from={fromScan.stats?.reachability} to={toScan.stats?.reachability} />
        )}
      </CardContent>
    </Card>
  )
}
