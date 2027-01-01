import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AxiosError, AxiosHeaders } from 'axios'

vi.mock('../lib/api', () => ({
  api: {
    windowsApps: {
      listMine: vi.fn(),
      launch: vi.fn(),
      iconURL: (id: string) => `/icon/${id}`,
    },
  },
}))
const { toast } = vi.hoisted(() => ({ toast: vi.fn() }))
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast }) }))

import { MyWindowsAppsSection } from './my-windows-apps-section'
import { api } from '../lib/api'

const wa = api.windowsApps as unknown as Record<string, ReturnType<typeof vi.fn>>

const app = {
  id: 'a1', display_name: 'SQL Server Management Studio', alias: 'SSMS',
  host_name: 'RDS01', has_icon: false, require_approval: false,
}

function renderSection() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter><MyWindowsAppsSection search="" /></MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('MyWindowsAppsSection', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    wa.listMine.mockResolvedValue({ apps: [app] })
    wa.launch.mockResolvedValue({ launch_type: 'guacamole', connect_url: 'https://guac/x', app_id: 'a1', host_entry_id: 'h1', host_name: 'RDS01', recorded: true })
    window.open = vi.fn()
  })

  it('renders launchable app tiles under the Windows apps heading', async () => {
    renderSection()
    expect(await screen.findByText('SQL Server Management Studio')).toBeInTheDocument()
    expect(screen.getByText('RDS01')).toBeInTheDocument()
    expect(screen.getByText('Windows apps')).toBeInTheDocument()
  })

  it('hides itself entirely when no apps are published to the user', async () => {
    wa.listMine.mockResolvedValue({ apps: [] })
    renderSection()
    // Once the empty list resolves the section returns null, so its heading
    // disappears (it shows briefly while loading).
    await waitFor(() => expect(screen.queryByText('Windows apps')).not.toBeInTheDocument())
  })

  it('launches an app and opens the connect URL', async () => {
    renderSection()
    fireEvent.click(await screen.findByRole('button', { name: /launch/i }))
    await waitFor(() => expect(wa.launch).toHaveBeenCalledWith('a1', undefined))
    await waitFor(() => expect(window.open).toHaveBeenCalledWith('https://guac/x', '_blank', 'noopener'))
  })

  it('opens the conflict dialog on a 409 and retries with the chosen session', async () => {
    const err = new AxiosError('conflict', 'ERR_BAD_REQUEST', undefined, undefined, {
      status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() },
      data: {
        reason: 'user_session_conflict',
        message: 'You already have a session on RDS01.',
        conflicts: [{ host_entry_id: 'h1', host_name: 'RDS01', session_id: 's1', app_name: 'Notepad', started_at: '2026-08-01T00:00:00Z' }],
      },
    })
    wa.launch.mockRejectedValueOnce(err)
    renderSection()
    fireEvent.click(await screen.findByRole('button', { name: /launch/i }))
    expect(await screen.findByText(/you have an active session/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /disconnect & launch here/i }))
    await waitFor(() => expect(wa.launch).toHaveBeenCalledWith('a1', 's1'))
  })

  it('says why a shared session could not be replaced, without a conflict dialog', async () => {
    const err = new AxiosError('conflict', 'ERR_BAD_REQUEST', undefined, undefined, {
      status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() },
      data: { error: 'shared', code: 'session_shared' },
    })
    wa.launch.mockRejectedValueOnce(err)
    renderSection()
    fireEvent.click(await screen.findByRole('button', { name: /launch/i }))
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({
      description: expect.stringMatching(/shares its connection/i),
    })))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })
})
