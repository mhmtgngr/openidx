import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(() => Promise.resolve({})),
    put: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
  },
}))

vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}))

import { RemoteSupportPage } from './remote-support'
import { api } from '../lib/api'

const activeSession = {
  id: 'sess-active-abcdef12',
  agent_id: 'agent-xxxxxxxx',
  mode: 'view',
  status: 'active',
  started_at: '2026-06-09T10:00:00Z',
  recording_enabled: true,
}

function routeGet(url: string) {
  if (url.includes('/remote-support/sessions')) {
    return Promise.resolve([activeSession])
  }
  if (url.includes('/recording-retention-policy')) {
    return Promise.resolve({ retention_days: 30 })
  }
  return Promise.resolve({})
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

describe('RemoteSupportPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation((url: string) => routeGet(url) as ReturnType<typeof api.get>)
  })

  it('renders the heading + subtitle + Start session button', async () => {
    render(<RemoteSupportPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('Remote support')).toBeInTheDocument()
    expect(
      screen.getByText(/live screen view and \(with consent\) control of enrolled android agents/i),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /start session/i }),
    ).toBeInTheDocument()
  })

  it('renders the Sessions card', async () => {
    render(<RemoteSupportPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('Sessions')).toBeInTheDocument()
  })

  it('lists session rows with their agent_id', async () => {
    render(<RemoteSupportPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('agent-xxxxxxxx')).toBeInTheDocument()
  })

  it('renders without crashing when a session omits numeric/optional fields', async () => {
    // Backend can serialize Go zero-values as null or drop keys entirely.
    // A row with a recording (triggers formatBytes + legal-hold buttons) but
    // no recording_size_bytes / recording_chunk_count / is_on_legal_hold must
    // still render rather than tripping the error boundary.
    const sparseSession = {
      id: 'sess-sparse-99887766',
      agent_id: 'agent-sparse',
      mode: 'view',
      status: 'ended',
      started_at: '2026-06-09T10:00:00Z',
      recording_url: '/rec/sess-sparse',
      // recording_size_bytes, recording_chunk_count, recording_enabled,
      // is_on_legal_hold intentionally omitted
    }
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/remote-support/sessions')) {
        return Promise.resolve([sparseSession]) as ReturnType<typeof api.get>
      }
      if (url.includes('/recording-retention-policy')) {
        return Promise.resolve({ retention_days: 30 }) as ReturnType<typeof api.get>
      }
      return Promise.resolve({}) as ReturnType<typeof api.get>
    })

    render(<RemoteSupportPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('Remote support')).toBeInTheDocument()
    expect(await screen.findByText('Sessions')).toBeInTheDocument()
    expect(await screen.findByText('agent-sparse')).toBeInTheDocument()
  })

  it('plays a session recording in the console player', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/remote-support/sessions')) {
        return Promise.resolve([{
          id: 'sess-rec-11223344', agent_id: 'agent-rec', mode: 'interactive', status: 'ended',
          started_at: '2026-06-09T10:00:00Z', recording_url: '/rec/sess-rec', recording_size_bytes: 2048,
        }]) as ReturnType<typeof api.get>
      }
      return routeGet(url) as ReturnType<typeof api.get>
    })
    const fetchMock = vi.fn(() => new Promise(() => {})) // stays loading; the player's own test covers playback
    vi.stubGlobal('fetch', fetchMock)
    try {
      render(<RemoteSupportPage />, { wrapper: createWrapper() })
      fireEvent.click(await screen.findByRole('button', { name: /play recording/i }))
      expect(await screen.findByText(/recording of session sess-rec/i)).toBeInTheDocument()
      expect(fetchMock).toHaveBeenCalledWith('/api/v1/access/remote-support/sessions/sess-rec-11223344/recording', expect.anything())
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('shows the empty "No sessions yet." state when the list is empty', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/remote-support/sessions')) {
        return Promise.resolve([]) as ReturnType<typeof api.get>
      }
      if (url.includes('/recording-retention-policy')) {
        return Promise.resolve({ retention_days: 30 }) as ReturnType<typeof api.get>
      }
      return Promise.resolve({}) as ReturnType<typeof api.get>
    })

    render(<RemoteSupportPage />, { wrapper: createWrapper() })

    expect(
      await screen.findByText(/no sessions yet/i),
    ).toBeInTheDocument()
  })

  describe('the session rules', () => {
    const agent = { agent_id: 'agent-1', hostname: 'pc-1', status: 'active', last_seen_at: new Date().toISOString() }
    const withPolicy = (policy: object) =>
      vi.mocked(api.get).mockImplementation((url: string) => {
        if (url.includes('/remote-support/policy')) return Promise.resolve(policy) as ReturnType<typeof api.get>
        if (url.endsWith('/access/agents')) return Promise.resolve([agent]) as ReturnType<typeof api.get>
        return routeGet(url) as ReturnType<typeof api.get>
      })
    const openDialog = async () => {
      // The answer never comes: these are about the request.
      vi.mocked(api.post).mockReturnValueOnce(new Promise(() => {}))
      render(<RemoteSupportPage />, { wrapper: createWrapper() })
      await screen.findByLabelText(/refuse a session that cannot be recorded/i)
      fireEvent.click(screen.getByRole('button', { name: /start session/i }))
      fireEvent.change(await screen.findByLabelText(/target device/i), { target: { value: '' } })
      fireEvent.change(screen.getByPlaceholderText(/type an agent id/i), { target: { value: 'agent-1' } })
      return screen.getByRole('button', { name: /^start$/i })
    }

    it('asks the person at the device unless told otherwise, and then wants a reason', async () => {
      withPolicy({ consent_required: true, recording_required: false, recording_problem: 'recording_unavailable' })
      const start = await openDialog()
      const ask = screen.getByLabelText(/ask the person at the device — /i) as HTMLInputElement
      expect(ask.checked).toBe(true)
      expect(start).toBeEnabled()

      fireEvent.click(ask)
      expect(screen.getByText(/administrators only/i)).toBeInTheDocument()
      expect(start).toBeDisabled()
      fireEvent.change(screen.getByPlaceholderText(/case ID/i), { target: { value: 'server restart' } })
      fireEvent.click(start)
      await vi.waitFor(() => expect(api.post).toHaveBeenCalled())
      expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({ consent_required: false, notes: 'server restart' })
    })

    it('leaves the connection to the server when it records', async () => {
      withPolicy({ consent_required: true, recording_required: true, recording_problem: '' })
      const start = await openDialog()
      expect(screen.queryByLabelText(/^connection$/i)).not.toBeInTheDocument()
      fireEvent.click(start)
      await vi.waitFor(() => expect(api.post).toHaveBeenCalled())
      expect(vi.mocked(api.post).mock.calls[0][1]).not.toHaveProperty('transport')
    })

    it('saves both rules together', async () => {
      withPolicy({ consent_required: true, recording_required: false, recording_problem: '' })
      render(<RemoteSupportPage />, { wrapper: createWrapper() })
      fireEvent.click(await screen.findByLabelText(/refuse a session that cannot be recorded/i))
      await vi.waitFor(() =>
        expect(api.put).toHaveBeenCalledWith('/api/v1/access/remote-support/policy', { consent_required: true, recording_required: true }))
    })
  })
})
