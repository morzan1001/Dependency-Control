import type { ReactNode } from 'react'

import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

const ALL = '__all__'

export interface FilterOption {
  readonly value: string
  readonly label: ReactNode
}

interface FilterSelectProps {
  readonly id: string
  readonly label: string
  readonly value: string | undefined
  readonly onValueChange: (value: string | undefined) => void
  readonly allLabel: string
  readonly options: readonly FilterOption[]
  readonly disabled?: boolean
}

export function FilterSelect({ id, label, value, onValueChange, allLabel, options, disabled }: FilterSelectProps) {
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{label}</Label>
      <Select value={value ?? ALL} onValueChange={(next) => onValueChange(next === ALL ? undefined : next)} disabled={disabled}>
        <SelectTrigger id={id}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{allLabel}</SelectItem>
          {options.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  )
}
