import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { toast } from 'sonner'

import { deleteProjectPolicy, getEffectivePolicy, getSystemPolicy, putProjectPolicy, putSystemPolicy } from '@/api/cryptoPolicy'
import { createMutationCache } from '@/lib/mutation-cache'
import { listProjectAudit, listSystemAudit, revertProjectPolicy, revertSystemPolicy } from '@/api/policyAudit'
import type { CryptoRule, EffectivePolicy } from '@/types/cryptoPolicy'
import type { PolicyAuditEntry } from '@/types/policyAudit'

import { CryptoPolicyPage } from '../admin/CryptoPolicyPage'
import { CryptoPolicyOverridePage } from '../project/CryptoPolicyOverridePage'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/api/cryptoPolicy', () => ({
  getSystemPolicy: vi.fn(),
  putSystemPolicy: vi.fn(),
  getEffectivePolicy: vi.fn(),
  putProjectPolicy: vi.fn(),
  deleteProjectPolicy: vi.fn(),
}))
vi.mock('@/api/policyAudit', () => ({
  listSystemAudit: vi.fn(),
  listProjectAudit: vi.fn(),
  revertSystemPolicy: vi.fn(),
  revertProjectPolicy: vi.fn(),
  pruneSystemAudit: vi.fn(),
  pruneProjectAudit: vi.fn(),
}))

const PROJECT_ID = 'p1'

function auditEntry(scope: 'system' | 'project'): PolicyAuditEntry {
  return {
    _id: `${scope}-v1`, policy_scope: scope, project_id: scope === 'project' ? PROJECT_ID : null, version: 1,
    action: 'update', actor_user_id: 'u1', actor_display_name: 'alice', timestamp: '2026-10-01T10:00:00Z',
    snapshot: {}, change_summary: 'Added 1 rule', comment: null, reverted_from_version: null,
  }
}

function renderWithClient(ui: React.ReactElement): QueryClient {
  const client = new QueryClient({ mutationCache: createMutationCache(), defaultOptions: { queries: { retry: false } } })
  render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>)
  return client
}

const mutationMetas = (client: QueryClient) => client.getMutationCache().getAll().map((mutation) => mutation.meta)

async function revertFirstEntry() {
  fireEvent.click(await screen.findByTitle('Revert to this version'))
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'back to v1' } })
  fireEvent.click(screen.getByRole('button', { name: 'Confirm revert' }))
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(getSystemPolicy).mockResolvedValue({ scope: 'system', rules: [], version: 2 })
  vi.mocked(putSystemPolicy).mockResolvedValue({ scope: 'system', rules: [], version: 3 })
  vi.mocked(getEffectivePolicy).mockResolvedValue({
    system_version: 2, override_version: 1, override_locked: false, rules: [], system_rules: [],
  })
  vi.mocked(putProjectPolicy).mockResolvedValue({ scope: 'project', rules: [], version: 2 })
  vi.mocked(listSystemAudit).mockResolvedValue({ entries: [auditEntry('system')] })
  vi.mocked(listProjectAudit).mockResolvedValue({ entries: [auditEntry('project')] })
  vi.mocked(revertSystemPolicy).mockResolvedValue(undefined)
  vi.mocked(revertProjectPolicy).mockResolvedValue(undefined)
})

describe('system crypto policy', () => {
  it('reloads the rules in the editor after a revert from the history', async () => {
    renderWithClient(<CryptoPolicyPage />)
    await revertFirstEntry()

    await waitFor(() => expect(revertSystemPolicy).toHaveBeenCalled())
    await waitFor(() => expect(getSystemPolicy).toHaveBeenCalledTimes(2))
  })

  it('lists the new version in the history after a save', async () => {
    renderWithClient(<CryptoPolicyPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Save' }))

    await waitFor(() => expect(putSystemPolicy).toHaveBeenCalled())
    await waitFor(() => expect(listSystemAudit).toHaveBeenCalledTimes(2))
  })

  it('names a failed save, which the error toast completes with the reason', async () => {
    const client = renderWithClient(<CryptoPolicyPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Save' }))

    await waitFor(() => expect(mutationMetas(client)).toEqual([{ errorTitle: 'Failed to save system policy' }]))
  })
})

describe('project crypto policy override', () => {
  it('reloads the effective rules after a revert from the history', async () => {
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)
    await revertFirstEntry()

    await waitFor(() => expect(revertProjectPolicy).toHaveBeenCalled())
    await waitFor(() => expect(getEffectivePolicy).toHaveBeenCalledTimes(2))
  })

  it('lists the new version in the history after a save', async () => {
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)
    fireEvent.click(await screen.findByRole('button', { name: 'Save' }))

    await waitFor(() => expect(putProjectPolicy).toHaveBeenCalled())
    await waitFor(() => expect(listProjectAudit).toHaveBeenCalledTimes(2))
  })

  it('names a failed save, which the error toast completes with the reason', async () => {
    const client = renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)
    fireEvent.click(await screen.findByRole('button', { name: 'Save' }))

    await waitFor(() => expect(mutationMetas(client)).toEqual([{ errorTitle: 'Failed to save override' }]))
  })

  it('names a reset that failed and why', async () => {
    vi.mocked(deleteProjectPolicy).mockRejectedValue(new Error('Network Error'))
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)

    fireEvent.click(await screen.findByRole('button', { name: 'Reset all overrides' }))

    await waitFor(() => expect(toast.error).toHaveBeenCalledWith('Failed to remove override', { description: 'Network Error' }))
  })
})

describe('globally enforced crypto policy', () => {
  const RULE: CryptoRule = {
    rule_id: 'weak-md5', name: 'MD5 is weak', description: '', finding_type: 'crypto_weak_algorithm',
    default_severity: 'HIGH', match_name_patterns: ['md5'], match_curves: [], match_protocol_versions: [],
    enabled: true, source: 'nist-sp-800-131a', references: [],
  }

  function mockEffective(patch: Partial<EffectivePolicy>) {
    vi.mocked(getEffectivePolicy).mockResolvedValue({
      system_version: 2, override_version: null, override_locked: true, rules: [RULE], system_rules: [RULE], ...patch,
    })
  }

  it('shows the managed-globally banner instead of the rules while the system policy is enforced', async () => {
    mockEffective({})
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit={false} />)

    expect(await screen.findByText(/project overrides are disabled/)).toBeInTheDocument()
    expect(screen.getByText('Managed Globally')).toBeInTheDocument()
    expect(screen.queryByText(/Saved override rules are kept/)).toBeNull()
    expect(screen.queryByRole('switch', { name: 'weak-md5: Enabled' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Show rules and audit history' })).toBeInTheDocument()
  })

  it('reveals the read-only rules and the history on demand', async () => {
    mockEffective({})
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)

    fireEvent.click(await screen.findByRole('button', { name: 'Show rules and audit history' }))

    expect(screen.getByRole('switch', { name: 'weak-md5: Enabled' })).toBeDisabled()
    expect(await screen.findByText('Added 1 rule')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
    expect(screen.queryByTitle('Revert to this version')).toBeNull()
    expect(screen.getByRole('button', { name: 'Hide rules and audit history' })).toBeInTheDocument()
  })

  it('shows members the expanded rules without the admin-rights hint', async () => {
    mockEffective({})
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit={false} />)

    fireEvent.click(await screen.findByRole('button', { name: 'Show rules and audit history' }))

    expect(screen.getByRole('switch', { name: 'weak-md5: Enabled' })).toBeDisabled()
    expect(screen.queryByText(/You need project admin rights/)).toBeNull()
  })

  it('says a stored override re-applies once global enforcement is disabled', async () => {
    mockEffective({ override_version: 2 })
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)

    expect(await screen.findByText(/Saved override rules are kept and re-apply automatically/)).toBeInTheDocument()
  })

  it('drops the edit instruction from the expanded read-only rules', async () => {
    mockEffective({})
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)

    fireEvent.click(await screen.findByRole('button', { name: 'Show rules and audit history' }))

    expect(screen.getByText('Every rule that applies when scanning this project.')).toBeInTheDocument()
    expect(screen.queryByText(/Edit a system rule to override it/)).toBeNull()
  })

  it('tells admins how to override a rule while projects may override', async () => {
    mockEffective({ override_locked: false })
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)

    expect(await screen.findByText(/Edit a system rule to override it/)).toBeInTheDocument()
  })

  it('leaves the edit instruction out for members while projects may override', async () => {
    mockEffective({ override_locked: false })
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit={false} />)

    expect(await screen.findByText('Every rule that applies when scanning this project.')).toBeInTheDocument()
    expect(screen.getByText(/You need project admin rights/)).toBeInTheDocument()
  })

  it('shows the rules directly and no banner while projects may override', async () => {
    mockEffective({ override_locked: false })
    renderWithClient(<CryptoPolicyOverridePage projectId={PROJECT_ID} canEdit />)

    expect(await screen.findByRole('switch', { name: 'weak-md5: Enabled' })).toBeEnabled()
    expect(screen.queryByText('Managed Globally')).toBeNull()
  })
})
