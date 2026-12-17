import { Card, CardContent } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { SeverityBadge } from '@/components/findings/SeverityBadge'
import { bySeverityOrder } from '@/lib/finding-utils'
import { cn } from '@/lib/utils'
import type { DeltaCategory, ScanDeltaTotals } from '@/types/scanDelta'

interface DeltaSummaryCardsProps {
  readonly category: DeltaCategory
  readonly totals: ScanDeltaTotals | undefined
  readonly className?: string
}

export function DeltaSummaryCards({ category, totals, className }: DeltaSummaryCardsProps) {
  const tiles = [
    { label: 'Added', value: totals && `+${totals.added}`, className: 'text-green-600' },
    { label: 'Removed', value: totals && `−${totals.removed}`, className: 'text-red-600' },
    ...(category === 'crypto' ? [] : [{ label: 'Changed', value: totals && `↻${totals.changed}`, className: 'text-blue-600' }]),
    { label: 'Unchanged', value: totals && `${totals.unchanged}`, className: 'text-muted-foreground' },
  ]
  const severities = Object.entries(totals?.by_severity ?? {})
    .filter(([, count]) => count > 0)
    .sort(([a], [b]) => bySeverityOrder({ value: a }) - bySeverityOrder({ value: b }))

  return (
    <div className={cn('space-y-2', className)}>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {tiles.map((tile) => (
          <Card key={tile.label}>
            <CardContent className="py-3">
              {/* h-7 is the text-xl line height, so the tile keeps its height when the number lands. */}
              <div className={`text-xl font-bold ${tile.className}`}>{tile.value ?? <Skeleton className="h-7 w-12" />}</div>
              <p className="text-xs text-muted-foreground">{tile.label}</p>
            </CardContent>
          </Card>
        ))}
      </div>
      {severities.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-muted-foreground">By severity:</span>
          {severities.map(([severity, count]) => (
            <span key={severity} className="flex items-center gap-1">
              <SeverityBadge severity={severity} /> {count}
            </span>
          ))}
        </div>
      )}
    </div>
  )
}
