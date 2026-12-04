import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { toast } from 'sonner'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { userApi } from '@/api/users'
import { createMutationCache } from '@/lib/mutation-cache'
import type { User } from '@/types/user'

import { NotificationPreferencesCard } from '../NotificationPreferencesCard'

vi.mock('@/api/users', () => ({ userApi: { updateMe: vi.fn() } }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const USER: User = {
  id: 'u1',
  username: 'u1',
  email: 'u1@test.com',
  is_active: true,
  permissions: [],
  totp_enabled: false,
  notification_preferences: { analysis_completed: ['email'] },
}

function renderCard(availableChannels: string[] | undefined = ['email']) {
  return render(
    <QueryClientProvider client={new QueryClient({ mutationCache: createMutationCache() })}>
      <NotificationPreferencesCard user={USER} availableChannels={availableChannels} />
    </QueryClientProvider>,
  )
}

describe('NotificationPreferencesCard', () => {
  beforeEach(() => vi.clearAllMocks())

  it("says an untouched alert filter leaves each project's default in force", () => {
    renderCard()

    expect(screen.getByText("Leave it at Any severity and All findings to use each project's default.")).toBeInTheDocument()
  })

  it('shows nothing while no channel is configured', () => {
    const { container } = renderCard([])

    expect(container).toBeEmptyDOMElement()
  })

  it('saves the events that keep a channel and leaves the unchecked ones out', async () => {
    vi.mocked(userApi.updateMe).mockResolvedValue(USER)
    renderCard()

    fireEvent.click(screen.getByRole('checkbox', { name: 'Analysis Completed: Email' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Vulnerability Found: Email' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save Preferences' }))

    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Notification preferences saved'))
    expect(userApi.updateMe).toHaveBeenCalledWith({
      notification_preferences: { vulnerability_found: ['email'] },
      notification_filter: { min_severity: null, only_actionable: false, only_with_fix: false },
    })
  })

  it('offers the fix-available event so a user can subscribe to it', async () => {
    vi.mocked(userApi.updateMe).mockResolvedValue(USER)
    renderCard()

    fireEvent.click(screen.getByRole('checkbox', { name: 'Fix Available: Email' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save Preferences' }))

    await waitFor(() => expect(userApi.updateMe).toHaveBeenCalled())
    expect(vi.mocked(userApi.updateMe).mock.calls[0][0].notification_preferences?.vulnerability_fix_available).toEqual([
      'email',
    ])
  })

  it('saves the criticality filter alongside the channels', async () => {
    vi.mocked(userApi.updateMe).mockResolvedValue(USER)
    renderCard()

    fireEvent.click(screen.getByRole('combobox', { name: 'Minimum severity' }))
    fireEvent.click(screen.getByRole('option', { name: 'High and above' }))
    fireEvent.click(screen.getByRole('combobox', { name: 'Fix' }))
    fireEvent.click(screen.getByRole('option', { name: 'Fix available only' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save Preferences' }))

    await waitFor(() => expect(userApi.updateMe).toHaveBeenCalled())
    expect(vi.mocked(userApi.updateMe).mock.calls[0][0].notification_filter).toEqual({
      min_severity: 'HIGH',
      only_actionable: false,
      only_with_fix: true,
    })
  })

  it('names a save that failed and why', async () => {
    vi.mocked(userApi.updateMe).mockRejectedValue(new Error('Network Error'))
    renderCard()

    fireEvent.click(screen.getByRole('button', { name: 'Save Preferences' }))

    await waitFor(() => expect(toast.error).toHaveBeenCalledWith('Failed to save preferences', { description: 'Network Error' }))
  })
})
