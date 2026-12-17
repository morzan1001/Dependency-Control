import { Link, useParams, useSearchParams } from 'react-router-dom'
import { useQueries } from '@tanstack/react-query'
import { ArrowLeft } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { FindingsDeltaTab } from '@/components/scans/delta/tabs/FindingsDeltaTab'
import { ComponentsDeltaTab } from '@/components/scans/delta/tabs/ComponentsDeltaTab'
import { CryptoDeltaTab } from '@/components/scans/delta/tabs/CryptoDeltaTab'
import { DeltaBadge } from '@/components/scans/delta/shared/DeltaBadge'
import { DeltaHeader } from '@/components/scans/delta/DeltaHeader'
import { deltaQuery } from '@/components/scans/delta/shared/useDeltaTabQuery'
import type { ScanDeltaResponse } from '@/types/scanDelta'

const TABS = [
  { category: 'findings', label: 'Findings', Body: FindingsDeltaTab },
  { category: 'components', label: 'Components', Body: ComponentsDeltaTab },
  { category: 'crypto', label: 'Crypto', Body: CryptoDeltaTab },
] as const

const changeCount = (delta: ScanDeltaResponse | undefined): number | null =>
  delta ? delta.totals.added + delta.totals.removed + delta.totals.changed : null

export default function ScanDelta() {
  const { id = '' } = useParams<{ id: string }>()
  const [searchParams, setSearchParams] = useSearchParams()
  const from = searchParams.get('from') ?? ''
  const to = searchParams.get('to') ?? ''
  const tab = TABS.find(({ category }) => category === searchParams.get('tab'))?.category ?? 'findings'
  const valid = !!id && !!from && !!to && from !== to

  // Each tab opens on page 1 unfiltered, so it renders from these entries instead of asking again.
  const summaries = useQueries({
    queries: TABS.map(({ category }) => ({
      ...deltaQuery({ category, projectId: id, fromScanId: from, toScanId: to, filters: { change: 'all' } }),
      enabled: valid,
    })),
  })

  if (!valid) {
    return (
      <div>
        <Card>
          <CardContent className="flex flex-col items-center gap-3 py-12">
            <p className="font-medium">Invalid scan comparison</p>
            <p className="text-sm text-muted-foreground">Pick two different scans from the Pipelines tab.</p>
            <Button asChild variant="outline">
              <Link to={id ? `/projects/${id}` : '/dashboard'}>Back to project</Link>
            </Button>
          </CardContent>
        </Card>
      </div>
    )
  }

  const setParams = (next: Record<string, string>) => {
    const params = new URLSearchParams(searchParams)
    for (const [key, value] of Object.entries(next)) params.set(key, value)
    setSearchParams(params, { replace: true })
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <Button variant="ghost" size="icon" asChild>
          <Link to={`/projects/${id}`}><ArrowLeft className="h-4 w-4" /></Link>
        </Button>
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Scan delta</h1>
          <p className="text-muted-foreground">Added, removed, and changed entries between two scans.</p>
        </div>
      </div>

      <DeltaHeader projectId={id} fromScanId={from} toScanId={to}
        onChange={(nextFrom, nextTo) => setParams({ from: nextFrom, to: nextTo })} />

      {/* key remounts tab bodies on pair change so filters/pagination reset */}
      <Tabs key={`${from}->${to}`} value={tab} onValueChange={(value) => setParams({ tab: value })} className="space-y-4">
        <TabsList>
          {TABS.map(({ category, label }, index) => (
            <TabsTrigger key={category} value={category}>
              {label} <DeltaBadge count={changeCount(summaries[index].data)} />
            </TabsTrigger>
          ))}
        </TabsList>
        {TABS.map(({ category, Body }) => (
          <TabsContent key={category} value={category}>
            <Body projectId={id} fromScanId={from} toScanId={to} />
          </TabsContent>
        ))}
      </Tabs>
    </div>
  )
}
