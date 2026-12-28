import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    pam: { listGrants: vi.fn(), addGrant: vi.fn(() => Promise.resolve({ id: 'g-2' })), removeGrant: vi.fn(() => Promise.resolve()) },
  },
}))
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }))

import { PamEntryAccessDialog } from './pam-entry-access-dialog'
import { api } from '../lib/api'

const open = () =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PamEntryAccessDialog entry={{ id: 'e-1', name: 'web-01' }} onOpenChange={vi.fn()} />
    </QueryClientProvider>,
  )

describe('PamEntryAccessDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(api.get).mockImplementation(((url: string) =>
      Promise.resolve(url.includes('/groups') ? [{ id: 'grp-1', name: 'operators' }] : [])) as typeof api.get)
    vi.mocked(api.pam.listGrants).mockResolvedValue({
      grants: [{ id: 'g-1', principal_type: 'group', principal_id: 'grp-1', actions: ['view'], created_at: '2026-01-01T00:00:00Z' }],
    })
  })

  it('names who has access and removes it', async () => {
    open()
    const remove = await screen.findByRole('button', { name: 'Remove the access of operators' })
    await userEvent.click(remove)
    await waitFor(() => expect(api.pam.removeGrant).toHaveBeenCalledWith('e-1', 'g-1'))
  })

  it('gives the chosen permissions until the chosen time, and nothing before a name is chosen', async () => {
    open()
    const give = await screen.findByRole('button', { name: 'Give access' })
    expect(give).toBeDisabled()
    fireEvent.keyDown(screen.getByLabelText('Name'), { key: 'ArrowDown' })
    fireEvent.click(await screen.findByRole('option', { name: 'operators' }))
    await userEvent.click(screen.getByLabelText('Open sessions'))
    fireEvent.change(screen.getByLabelText(/^Until/), { target: { value: '2027-01-02T10:00' } })
    await userEvent.click(give)
    await waitFor(() =>
      expect(api.pam.addGrant).toHaveBeenCalledWith('e-1', {
        principal_type: 'group',
        principal_id: 'grp-1',
        actions: ['view'],
        expires_at: new Date('2027-01-02T10:00').toISOString(),
      }),
    )
  })
})
