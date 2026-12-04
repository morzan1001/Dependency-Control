import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { FilterPanel, FilterToggleButton } from '../FilterPanel'
import { FilterSelect } from '../FilterSelect'

const OPTIONS = [
  { value: 'high', label: 'High' },
  { value: 'low', label: 'Low' },
]

describe('FilterSelect', () => {
  it('shows the all label while no value is set', () => {
    render(<FilterSelect id="f" label="EPSS" value={undefined} onValueChange={vi.fn()} allLabel="All" options={OPTIONS} />)

    expect(screen.getByRole('combobox', { name: 'EPSS' })).toHaveTextContent('All')
  })

  it('reports the chosen value, and undefined for the all option', () => {
    const onValueChange = vi.fn()
    render(<FilterSelect id="f" label="EPSS" value="high" onValueChange={onValueChange} allLabel="All" options={OPTIONS} />)
    expect(screen.getByRole('combobox', { name: 'EPSS' })).toHaveTextContent('High')

    fireEvent.click(screen.getByRole('combobox', { name: 'EPSS' }))
    fireEvent.click(screen.getByRole('option', { name: 'Low' }))
    expect(onValueChange).toHaveBeenLastCalledWith('low')

    fireEvent.click(screen.getByRole('combobox', { name: 'EPSS' }))
    fireEvent.click(screen.getByRole('option', { name: 'All' }))
    expect(onValueChange).toHaveBeenLastCalledWith(undefined)
  })
})

describe('FilterPanel', () => {
  it('offers Clear all only while a filter is active', () => {
    const onClearAll = vi.fn()
    const { rerender } = render(
      <FilterPanel activeCount={0} onClearAll={onClearAll}>
        <span>field</span>
      </FilterPanel>,
    )
    expect(screen.queryByRole('button', { name: /Clear all/ })).toBeNull()

    rerender(
      <FilterPanel activeCount={2} onClearAll={onClearAll}>
        <span>field</span>
      </FilterPanel>,
    )
    fireEvent.click(screen.getByRole('button', { name: /Clear all/ }))
    expect(onClearAll).toHaveBeenCalledTimes(1)
  })

  it('names itself Filters unless given a title, and shows a description', () => {
    const { rerender } = render(
      <FilterPanel activeCount={0} onClearAll={vi.fn()}>
        <span />
      </FilterPanel>,
    )
    expect(screen.getByText('Filters')).toBeInTheDocument()

    rerender(
      <FilterPanel title="Vulnerability alert filter" description="Applies to X." activeCount={0} onClearAll={vi.fn()}>
        <span />
      </FilterPanel>,
    )
    expect(screen.getByText('Vulnerability alert filter')).toBeInTheDocument()
    expect(screen.getByText('Applies to X.')).toBeInTheDocument()
  })
})

describe('FilterToggleButton', () => {
  it('reflects the open state and counts the active filters', () => {
    render(<FilterToggleButton open activeCount={3} onToggle={vi.fn()} controls="panel" />)

    const button = screen.getByRole('button', { name: /Filters/ })
    expect(button).toHaveAttribute('aria-expanded', 'true')
    expect(button).toHaveAttribute('aria-controls', 'panel')
    expect(button).toHaveTextContent('3')
  })

  it('names the active filters beside it while the panel is closed, and opens the panel from there', () => {
    const onToggle = vi.fn()
    const { rerender } = render(
      <FilterToggleButton open={false} activeCount={2} onToggle={onToggle} summary={['EPSS: High (>10%)', 'Waived: Show waived']} />,
    )

    const summary = screen.getByRole('button', { name: /EPSS: High \(>10%\) · Waived: Show waived/ })
    fireEvent.click(summary)
    expect(onToggle).toHaveBeenCalledTimes(1)

    rerender(<FilterToggleButton open activeCount={2} onToggle={onToggle} summary={['EPSS: High (>10%)', 'Waived: Show waived']} />)
    expect(screen.queryByText(/EPSS: High/)).toBeNull()
  })

  it('shows no count while nothing is active and toggles on click', () => {
    const onToggle = vi.fn()
    render(<FilterToggleButton open={false} activeCount={0} onToggle={onToggle} />)

    const button = screen.getByRole('button', { name: /Filters/ })
    expect(button).toHaveAttribute('aria-expanded', 'false')
    expect(button).not.toHaveTextContent(/\d/)
    fireEvent.click(button)
    expect(onToggle).toHaveBeenCalledTimes(1)
  })
})
