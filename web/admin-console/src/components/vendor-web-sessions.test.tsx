import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({ api: { get: vi.fn(), post: vi.fn() } }))
const toast = vi.fn()
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast }) }))

import { VendorWebSessions } from './vendor-web-sessions'
import { api } from '../lib/api'

function renderCard(isAdmin = false) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <VendorWebSessions isAdmin={isAdmin} />
    </QueryClientProvider>,
  )
}

const list = {
  retention_days: 90,
  requests_kept: 1000,
  sessions: [{
    id: 's-1', user_id: 'u-1', user: 'tech@supplier.test', client_ip: '192.0.2.7',
    started_at: '2026-10-12T08:00:00Z', last_active_at: '2026-10-12T08:05:00Z',
    recent_requests: [{
      at: '2026-10-12T08:05:00Z', method: 'GET', path: '/reports/q3', status: 200,
      application: 'ERP', client_ip: '192.0.2.7',
    }],
  }],
}

describe('VendorWebSessions', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(api.post).mockResolvedValue({})
  })

  it('renders nothing while there is no session', async () => {
    vi.mocked(api.get).mockResolvedValue({ sessions: [] })
    const { container } = renderCard()
    await waitFor(() => expect(api.get).toHaveBeenCalledWith('/api/v1/access/sponsored/web-sessions'))
    expect(container).toBeEmptyDOMElement()
  })

  it('shows the recent requests and ends the session', async () => {
    vi.mocked(api.get).mockResolvedValue(list)
    const user = userEvent.setup()
    renderCard()
    await user.click(await screen.findByRole('button', { name: /requests/i }))
    expect(screen.getByText(/GET \/reports\/q3/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /end/i }))
    await waitFor(() => expect(api.post).toHaveBeenCalledWith('/api/v1/access/sponsored/web-sessions/s-1/end', {}))
  })

  it('reads and ends through the administration routes for an administrator, and says why it was refused', async () => {
    vi.mocked(api.get).mockResolvedValue(list)
    vi.mocked(api.post).mockRejectedValue({ response: { data: { error_description: 'confirm a second factor first' } } })
    const user = userEvent.setup()
    renderCard(true)
    await user.click(await screen.findByRole('button', { name: /end/i }))
    await waitFor(() => expect(api.post).toHaveBeenCalledWith('/api/v1/access/vendor-web-sessions/s-1/end', {}))
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({
      description: 'confirm a second factor first', variant: 'destructive',
    })))
  })
})
