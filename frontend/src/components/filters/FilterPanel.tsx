import type { ReactNode } from 'react'
import { Filter, X } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'

interface FilterPanelProps {
  readonly id?: string
  readonly title?: string
  readonly description?: string
  readonly activeCount: number
  readonly onClearAll?: () => void
  readonly children: ReactNode
}

export function FilterPanel({ id, title = 'Filters', description, activeCount, onClearAll, children }: FilterPanelProps) {
  return (
    <div id={id} className="p-4 border rounded-lg bg-muted/50 space-y-4">
      <div className="flex items-start justify-between gap-2">
        <div className="grid gap-1">
          <h4 className="font-medium">{title}</h4>
          {description && <p className="text-sm text-muted-foreground">{description}</p>}
        </div>
        {activeCount > 0 && onClearAll && (
          <Button variant="ghost" size="sm" type="button" onClick={onClearAll}>
            <X className="h-4 w-4 mr-1" />
            Clear all
          </Button>
        )}
      </div>
      <div className="grid gap-4 grid-cols-[repeat(auto-fill,minmax(12rem,1fr))]">{children}</div>
    </div>
  )
}

interface FilterToggleButtonProps {
  readonly open: boolean
  readonly onToggle: () => void
  readonly activeCount: number
  readonly controls?: string
  /** "Label: value" per active filter, shown beside the button while the panel is closed. */
  readonly summary?: readonly string[]
}

export function FilterToggleButton({ open, onToggle, activeCount, controls, summary = [] }: FilterToggleButtonProps) {
  const summaryText = summary.join(' · ')
  return (
    <div className="flex min-w-0 items-center gap-2">
      {!open && summaryText && (
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={false}
          aria-controls={controls}
          title={summaryText}
          className="min-w-0 truncate rounded text-sm text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {summaryText}
        </button>
      )}
      <Button
        variant={open ? 'default' : 'outline'}
        size="sm"
        type="button"
        aria-expanded={open}
        aria-controls={controls}
        onClick={onToggle}
        className="shrink-0"
      >
        <Filter className="h-4 w-4 mr-2" />
        Filters
        {activeCount > 0 && (
          <Badge variant="secondary" className="ml-2">
            {activeCount}
          </Badge>
        )}
      </Button>
    </div>
  )
}
