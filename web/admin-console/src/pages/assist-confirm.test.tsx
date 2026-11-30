import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

vi.mock('../lib/api', () => ({ api: { get: vi.fn(), post: vi.fn() } }))
vi.mock('../lib/pam-session-handoff', () => ({ openPamSessionWindow: vi.fn(() => true) }))

import { AssistConfirmPage } from './assist-confirm'
import { api } from '../lib/api'
import { openPamSessionWindow } from '../lib/pam-session-handoff'

const get = vi.mocked(api.get)
const post = vi.mocked(api.post)
const openSession = vi.mocked(openPamSessionWindow)

const CONNECT = {
  intent_id: 'i-1', kind: 'connect', target_id: 'pam:e1', status: 'offered', expires_at: '2026-11-30T10:00:00Z',
  acting_client: 'desktop-assistant', acting_client_name: 'Desktop assistant',
  card: { name: 'PRTG Server 1', what: 'remote_desktop', group: ['Servers', 'Türk Telekom'], action: { method: 'POST', path: '/api/v1/access/pam/entries/e1/connect' } },
}

function mount(id = 'i-1') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/assist/confirm/${id}`]}>
        <Routes>
          <Route path="/assist/confirm/:id" element={<AssistConfirmPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('AssistConfirmPage', () => {
  beforeEach(() => {
    get.mockReset()
    post.mockReset()
    openSession.mockClear()
  })

  it('shows what the card is for and which client prepared it', async () => {
    get.mockResolvedValue(CONNECT as never)
    mount()
    await waitFor(() => expect(get).toHaveBeenCalledWith('/api/v1/access/my/assist/intents/i-1'))
    expect(await screen.findByText('PRTG Server 1')).toBeInTheDocument()
    expect(screen.getByText('Servers / Türk Telekom')).toBeInTheDocument()
    expect(screen.getByText(/Desktop assistant/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument()
  })

  it('confirms through the endpoint a click uses, with the card attached', async () => {
    get.mockResolvedValue(CONNECT as never)
    post.mockResolvedValue({ launch_type: 'guacamole', connect_url: 'https://x/guac' } as never)
    mount()
    await userEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/pam/entries/e1/connect', {},
      { headers: { 'X-Assist-Intent': 'i-1' } }))
    expect(openSession).toHaveBeenCalled()
    expect(await screen.findByText(/Done/)).toBeInTheDocument()
  })

  it('sends an access request with the reason the person gave', async () => {
    get.mockResolvedValue({ ...CONNECT, kind: 'request_access',
      card: { ...CONNECT.card, action: { method: 'POST', path: '/api/v1/access/pam/entries/e1/request' }, body: { reason: 'month end' } } } as never)
    post.mockResolvedValue({} as never)
    mount()
    expect(await screen.findByText('month end')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/pam/entries/e1/request', { reason: 'month end' },
      { headers: { 'X-Assist-Intent': 'i-1' } }))
  })

  it('sends an application request in the person’s own words', async () => {
    get.mockResolvedValue({ ...CONNECT, kind: 'app_request', target_id: 'request:x',
      card: { name: 'Bordro', what: 'app_request', group: [], action: { method: 'POST', path: '/api/v1/access/my/app-requests' }, body: { name: 'Bordro', url: '', reason: 'payslips' } } } as never)
    post.mockResolvedValue({ status: 'received' } as never)
    mount()
    expect(await screen.findByText(/written by the assistant/)).toBeInTheDocument()
    await userEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/my/app-requests', { name: 'Bordro', url: '', reason: 'payslips' },
      { headers: { 'X-Assist-Intent': 'i-1' } }))
  })

  it('opens a web address through the card’s own open', async () => {
    const open = vi.spyOn(window, 'open').mockReturnValue(null)
    get.mockResolvedValue({ ...CONNECT, target_id: 'link:x',
      card: { name: 'Wiki', what: 'link', group: [], action: { method: 'GET', url: 'https://wiki.example.test/' } } } as never)
    post.mockResolvedValue({ url: 'https://wiki.example.test/' } as never)
    mount()
    await userEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/my/assist/intents/i-1/open', {}))
    expect(open).toHaveBeenCalledWith('https://wiki.example.test/', '_blank', 'noopener,noreferrer')
    open.mockRestore()
  })

  it('cancels', async () => {
    get.mockResolvedValue(CONNECT as never)
    post.mockResolvedValue({ status: 'declined' } as never)
    mount()
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/my/assist/intents/i-1/decline', {}))
    expect(await screen.findByText(/Cancelled/)).toBeInTheDocument()
  })

  it('says a card that is no longer open cannot be confirmed', async () => {
    get.mockResolvedValue({ ...CONNECT, status: 'expired' } as never)
    mount()
    expect(await screen.findByText(/no longer valid/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument()
  })

  it('says the same for a card that is not this person’s', async () => {
    get.mockRejectedValue({ response: { status: 404 } })
    mount()
    expect(await screen.findByText(/no longer valid/)).toBeInTheDocument()
  })

  it('a refused or failed load is said as such, never as a closed card', async () => {
    get.mockRejectedValue({ response: { status: 401 } })
    mount()
    expect(await screen.findByText(/session has expired/)).toBeInTheDocument()
    expect(screen.queryByText(/no longer valid/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument()
  })
})
