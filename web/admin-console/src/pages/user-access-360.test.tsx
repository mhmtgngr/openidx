import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Routes, Route } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(() => Promise.resolve({})),
    put: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
  },
}))

// One shared spy rather than a fresh vi.fn() per render: the revoke toast is
// the only place an admin is told what a revoke actually severed, so it has to
// be assertable.
const toastSpy = vi.fn()
vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: toastSpy }),
}))

import { UserAccess360Page } from './user-access-360'
import { api } from '../lib/api'

const accessMap = {
  user: {
    id: 'u-1',
    username: 'alice',
    email: 'alice@example.com',
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    last_login_at: '2026-07-01T09:00:00Z',
  },
  iam: {
    roles: [{ id: 'r-1', name: 'DBA' }],
    groups: [{ id: 'g-1', name: 'Platform' }],
    active_sessions: 2,
    active_api_keys: 1,
    pending_access_requests: 0,
  },
  pam: {
    vault_grants: [
      { secret_id: 's-1', secret_name: 'prod-db-root', secret_type: 'password', actions: ['use', 'reveal'], via: 'role:DBA' },
    ],
    active_checkouts: [
      { id: 'co-1', secret_name: 'prod-db-root', mode: 'reveal', leased_at: '2026-07-11T10:00:00Z', expires_at: '2026-07-11T11:00:00Z' },
    ],
    active_jit_grants: [
      { id: 'j-1', role_name: 'break-glass-admin', expires_at: '2026-07-11T12:00:00Z' },
    ],
    active_sessions: [
      { id: 'gs-1', route_name: 'prod-jumphost', protocol: 'ssh', started_at: '2026-07-11T10:30:00Z', over_ziti: true },
    ],
    sessions_30d: 12,
    pending_session_requests: 0,
    pending_credential_requests: 0,
  },
  ziti: {
    identity: { ziti_id: 'z-1', name: 'alice', enrolled: true, attributes: ['Platform', 'device-trusted'] },
    devices: [
      { agent_id: 'agent-xyz', platform: 'linux', status: 'active', compliance_status: 'compliant', ziti_identity_id: 'zd-1', last_seen_at: '2026-07-11T10:00:00Z' },
    ],
    dial_policies: [{ name: 'platform-dial', services: ['prod-jumphost', 'prod-db'] }],
    reachable_services: ['prod-db', 'prod-jumphost'],
    trusted_device: true,
  },
  activity: [
    { source: 'ziti', event_type: 'circuit.created', actor_ip: '10.0.0.5', created_at: '2026-07-11T10:30:00Z' },
    { source: 'guacamole', event_type: 'session.started', created_at: '2026-07-11T10:31:00Z' },
  ],
  generated_at: '2026-07-11T10:32:00Z',
}

const userDevices = {
  user_id: 'u-1',
  username: 'alice',
  devices: [
    {
      source: 'linked',
      iam: { known_device_id: 'kd-1', fingerprint: 'agent:device-1', name: 'Alice Laptop', device_type: 'agent', trusted: true },
      ziti: {
        agent_id: 'agent-1', ziti_identity_id: 'zid-1', status: 'active', platform: 'linux',
        management_mode: 'device_owner', compliance_status: 'non_compliant', compliance_score: 55,
        posture: [{ check_type: 'disk_encryption', status: 'fail', severity: 'high' }],
      },
    },
    {
      source: 'iam',
      iam: { known_device_id: 'kd-2', fingerprint: 'browserhash', name: 'Alice Browser', device_type: 'desktop', trusted: false },
    },
  ],
  generated_at: '2026-07-11T10:32:00Z',
}

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/users/u-1/access-360']}>
        <Routes>
          <Route path="/users/:id/access-360" element={<UserAccess360Page />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('UserAccess360Page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/access-map')) return Promise.resolve(accessMap) as ReturnType<typeof api.get>
      if (url.includes('/devices')) return Promise.resolve(userDevices) as ReturnType<typeof api.get>
      return Promise.resolve({}) as ReturnType<typeof api.get>
    })
  })

  it('renders the three pillars for the user', async () => {
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()

    // IAM
    expect(screen.getByText('Identity (IAM)')).toBeInTheDocument()
    expect(screen.getByText('DBA')).toBeInTheDocument()
    expect(screen.getByText('Platform')).toBeInTheDocument()

    // PAM
    expect(screen.getByText('Privileged (PAM)')).toBeInTheDocument()
    expect(screen.getAllByText('prod-db-root').length).toBeGreaterThan(0)
    expect(screen.getByText('break-glass-admin')).toBeInTheDocument()

    // Ziti
    expect(screen.getByText('Network (Ziti)')).toBeInTheDocument()
    expect(screen.getByText('prod-db')).toBeInTheDocument()
    expect(screen.getByText('agent-xyz')).toBeInTheDocument()
  })

  it('flags a privileged session that rides the Ziti overlay', async () => {
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()
    // The PAM⇄Ziti correlation: the ssh session is marked "over Ziti".
    expect(screen.getByText(/over ziti/i)).toBeInTheDocument()
  })

  it('shows cross-pillar activity from all sources', async () => {
    renderPage()
    expect(await screen.findByText('circuit.created')).toBeInTheDocument()
    expect(screen.getByText('session.started')).toBeInTheDocument()
  })

  it('correlates devices across IAM trust and Ziti compliance', async () => {
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()

    // The linked device shows the IAM+Ziti source badge, IAM trust, Ziti
    // compliance, and the failing posture check. ("IAM + Ziti" also appears in
    // the footnote, so assert at least one.)
    expect(screen.getAllByText('IAM + Ziti').length).toBeGreaterThan(0)
    expect(screen.getByText('Alice Laptop')).toBeInTheDocument()
    expect(screen.getByText('Trusted')).toBeInTheDocument()
    expect(screen.getByText('non compliant')).toBeInTheDocument()
    expect(screen.getByText(/disk_encryption: fail/)).toBeInTheDocument()

    // The IAM-only browser device is present with no revoke button of its own.
    expect(screen.getByText('IAM only')).toBeInTheDocument()
    expect(screen.getByText('Alice Browser')).toBeInTheDocument()
  })

  it('revokes a device via the device revoke endpoint', async () => {
    const user = userEvent.setup()
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()

    // Only the Ziti-backed (linked) device offers a Revoke trigger; clicking it
    // opens the confirm dialog, which requires a reason before it will fire.
    const revokeButtons = screen.getAllByRole('button', { name: /revoke/i })
    await user.click(revokeButtons[0])

    const reasonField = await screen.findByLabelText(/reason \(required\)/i)
    await user.type(reasonField, 'offboarding')

    const confirmButton = screen
      .getAllByRole('button', { name: /^revoke$/i })
      .find(b => !b.hasAttribute('disabled'))
    await user.click(confirmButton!)

    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/access/users/u-1/devices/agent-1/revoke',
      expect.objectContaining({ reason: 'offboarding' }),
    )
  })

  // Revoking a device severs the overlay AND the sign-in sessions bound to it.
  // Reporting only the network half is what made "Device revoked" read as more
  // than it was for as long as the token half did not exist.
  it('reports what the revoke did to the sign-in sessions on the device', async () => {
    const user = userEvent.setup()
    vi.mocked(api.post).mockResolvedValueOnce({
      agent_id: 'agent-1',
      agent_revoked: true,
      ziti_identity_deleted: true,
      ziti_edge_sessions_terminated: 1,
      ziti_api_sessions_terminated: 0,
      known_device_untrusted: true,
      iam_refresh_tokens_revoked: 2,
      iam_sessions_revoked: 2,
    })
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()

    await user.click(screen.getAllByRole('button', { name: /revoke/i })[0])
    await user.type(await screen.findByLabelText(/reason \(required\)/i), 'lost phone')
    await user.click(
      screen.getAllByRole('button', { name: /^revoke$/i }).find(b => !b.hasAttribute('disabled'))!,
    )

    await vi.waitFor(() => {
      const described = toastSpy.mock.calls.map(c => String(c[0]?.description ?? '')).join(' | ')
      expect(described).toMatch(/2 sign-in sessions on this device/i)
    })
  })

  it('says so when no sign-in session was bound to the device', async () => {
    const user = userEvent.setup()
    vi.mocked(api.post).mockResolvedValueOnce({
      agent_id: 'agent-1',
      agent_revoked: true,
      ziti_identity_deleted: true,
      ziti_edge_sessions_terminated: 0,
      ziti_api_sessions_terminated: 0,
      known_device_untrusted: true,
      iam_refresh_tokens_revoked: 0,
      iam_sessions_revoked: 0,
    })
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()

    await user.click(screen.getAllByRole('button', { name: /revoke/i })[0])
    await user.type(await screen.findByLabelText(/reason \(required\)/i), 'stolen')
    await user.click(
      screen.getAllByRole('button', { name: /^revoke$/i }).find(b => !b.hasAttribute('disabled'))!,
    )

    await vi.waitFor(() => {
      const described = toastSpy.mock.calls.map(c => String(c[0]?.description ?? '')).join(' | ')
      expect(described).toMatch(/no sign-in session was bound to this device/i)
    })
  })

  it('opens the kill switch dialog and posts to the kill-switch endpoint', async () => {
    const user = userEvent.setup()
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /kill switch/i }))
    // Dialog shows the live-severance summary.
    expect(await screen.findByText(/severs this user's live access across all three pillars/i)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /sever all access/i }))
    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/access/users/u-1/kill-switch',
      expect.objectContaining({ disable_user: false, quarantine_devices: false }),
    )
  })

  it('quarantines the devices without disabling the account when only that is ticked', async () => {
    const user = userEvent.setup()
    renderPage()
    expect(await screen.findByRole('heading', { name: 'alice' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /kill switch/i }))
    await user.click(await screen.findByRole('checkbox', { name: /quarantine the user's devices/i }))
    await user.click(screen.getByRole('button', { name: /sever all access/i }))
    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/access/users/u-1/kill-switch',
      expect.objectContaining({ disable_user: false, quarantine_devices: true }),
    )
  })

  // What the press could not close is listed and stays on the page; a press
  // that reached everything lists nothing.
  it.each([
    [['replica r-2 did not answer: closes by its own recheck within 5 seconds', 'route "wiki": the data path is at the edge; open connections not closed']],
    [[]],
  ])('lists what the kill switch could not reach: %j', async (notReached) => {
    vi.mocked(api.post).mockResolvedValueOnce({
      user_disabled: false,
      open_connections_closed: 1,
      open_connections_not_reached: notReached,
    } as never)
    const user = userEvent.setup()
    renderPage()
    await screen.findByRole('heading', { name: 'alice' })
    await user.click(screen.getByRole('button', { name: /kill switch/i }))
    await user.click(await screen.findByRole('button', { name: /sever all access/i }))
    await vi.waitFor(() => expect(toastSpy).toHaveBeenCalled())

    if (notReached.length === 0) {
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      return
    }
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(/not confirmed closed/i)
    for (const entry of notReached) expect(alert).toHaveTextContent(entry)
  })
})
