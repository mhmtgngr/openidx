import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({ api: { get: vi.fn(), post: vi.fn() } }))

import { AppRequestsSection } from './app-requests-section'
import { api } from '../lib/api'

const get = vi.mocked(api.get)
const post = vi.mocked(api.post)

const QUEUE = {
  requests: [
    {
      id: 'r1', name: '<b>Bordro</b>', url: 'javascript:alert(1)', status: 'pending', requester_count: 2,
      requested_at: '2026-11-29T10:00:00Z', outcome: {},
      requesters: [
        { user_id: 'u1', username: 'ada', reason: 'payslips', at: '2026-11-29T10:00:00Z' },
        { user_id: 'u2', username: 'bo', reason: '', at: '2026-11-29T11:00:00Z' },
      ],
    },
  ],
}

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <AppRequestsSection />
    </QueryClientProvider>,
  )
}

describe('AppRequestsSection', () => {
  beforeEach(() => {
    get.mockReset()
    post.mockReset()
  })

  it('lists what people asked for, as text, with who asked and why', async () => {
    get.mockImplementation(async (url: string) => (url.startsWith('/api/v1/access/app-requests') ? QUEUE : { applications: [] }) as never)
    mount()
    expect(await screen.findByText('<b>Bordro</b>')).toBeInTheDocument()
    expect(screen.getByText('2 people asked')).toBeInTheDocument()
    expect(screen.getByText(/ada: payslips/)).toBeInTheDocument()
    // The address someone typed is shown, never made a link.
    expect(screen.getByText('javascript:alert(1)').closest('a')).toBeNull()
  })

  it('rejects with a note', async () => {
    get.mockImplementation(async (url: string) => (url.startsWith('/api/v1/access/app-requests') ? QUEUE : { applications: [] }) as never)
    post.mockResolvedValue({ id: 'r1', status: 'rejected' } as never)
    mount()
    await screen.findByText('<b>Bordro</b>')
    await userEvent.type(screen.getByLabelText('Note for <b>Bordro</b>'), 'use the HR portal')
    await userEvent.click(screen.getByRole('button', { name: 'Reject <b>Bordro</b>' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/app-requests/r1/decide',
      { action: 'reject', note: 'use the HR portal' }))
  })

  it('resolves with an application of the organization', async () => {
    get.mockImplementation(async (url: string) => (url.startsWith('/api/v1/access/app-requests') ? QUEUE
      : { applications: [{ id: 'a1', name: 'Bordro' }] }) as never)
    post.mockResolvedValue({ id: 'r1', status: 'applied' } as never)
    mount()
    await screen.findByText('<b>Bordro</b>')
    await screen.findByRole('option', { name: 'Bordro' })
    await userEvent.selectOptions(screen.getByLabelText('Application for <b>Bordro</b>'), 'a1')
    await userEvent.click(screen.getByRole('button', { name: 'Resolve <b>Bordro</b>' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/app-requests/r1/decide',
      { action: 'resolve', application_id: 'a1', note: '' }))
  })

  it('shows nothing to someone who may not see the queue', async () => {
    get.mockRejectedValue(Object.assign(new Error('forbidden'), { response: { status: 403 } }))
    mount()
    await waitFor(() => expect(get).toHaveBeenCalled())
    expect(screen.queryByText('Requested applications')).not.toBeInTheDocument()
  })
})
