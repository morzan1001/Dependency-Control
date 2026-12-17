import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'
import type { ReachabilityStats } from '@/types/scan'
import type { ScanDeltaResponse } from '@/types/scanDelta'

const NONE = 0
const FROM_LABEL = 'From'
const TO_LABEL = 'To'
const NO_REACHABILITY = 'no reachability'
const RISK_SCORES_INCOMPARABLE =
  'Only one side carries a callgraph, so only its risk scores are reachability-adjusted. '
  + 'Read the counts below; a risk-score change between these two scans measures the enrichment, not the code.'
const waiversDiverged = (count: number) =>
  `${count} of these changes are a waiver difference rather than a code difference: the finding is on `
  + 'both sides, waived on one. Waivers are re-evaluated only for the newest scan, so check the waiver '
  + 'list before treating an added finding as newly introduced.'
const WAIVERS_HIDDEN =
  'Waived findings are hidden on both sides, so these totals sit below what the two scans themselves report.'

type Reachability = Pick<ReachabilityStats, 'analyzed_count' | 'coverable_count'> | null | undefined

// Same rule as the delta endpoint: a scan with nothing coverable and nothing analysed reports no reachability.
const reported = (side: Reachability) => (side?.coverable_count || side?.analyzed_count ? side : null)

function NoteBox({ from, to, className, children }: {
  readonly from: string | null
  readonly to: string | null
  readonly className?: string
  readonly children: ReactNode
}) {
  return (
    <div className={cn('flex flex-col gap-1 rounded-md border border-dashed bg-muted/30 p-2 text-xs text-muted-foreground', className)}>
      {from !== null && to !== null && (
        <div className="flex flex-wrap gap-x-6 gap-y-1">
          <span><span className="font-medium uppercase">{FROM_LABEL}</span>{' '}{from}</span>
          <span><span className="font-medium uppercase">{TO_LABEL}</span>{' '}{to}</span>
        </div>
      )}
      {children}
    </div>
  )
}

function reachabilityText(side: Reachability): string {
  if (!side) return NO_REACHABILITY
  return `reachability ${side.analyzed_count}/${side.coverable_count ?? NONE} analysed`
}

export function DeltaReachability(props: { readonly from: Reachability; readonly to: Reachability }) {
  const from = reported(props.from)
  const to = reported(props.to)
  // Two scans that both report nothing have nothing to explain.
  if (!from && !to) return null

  const diverged = ((from?.analyzed_count ?? NONE) > NONE) !== ((to?.analyzed_count ?? NONE) > NONE)
  return (
    <NoteBox from={reachabilityText(from)} to={reachabilityText(to)}>
      {diverged && <span>{RISK_SCORES_INCOMPARABLE}</span>}
    </NoteBox>
  )
}

export function DeltaWaivers({ delta, className }: { readonly delta: ScanDeltaResponse | undefined; readonly className?: string }) {
  if (!delta) return null
  const { from_waived_excluded: fromWaived, to_waived_excluded: toWaived, waiver_only_changes: waiverOnly } = delta
  const showWaived = fromWaived > NONE || toWaived > NONE
  if (!showWaived && waiverOnly <= NONE) return null

  return (
    <NoteBox
      from={showWaived ? `${fromWaived} waived hidden` : null}
      to={showWaived ? `${toWaived} waived hidden` : null}
      className={className}
    >
      {/* Equal counts hide unequal sets, so the warning keys on the changes a waiver actually explains. */}
      <span>{waiverOnly > NONE ? waiversDiverged(waiverOnly) : WAIVERS_HIDDEN}</span>
    </NoteBox>
  )
}
