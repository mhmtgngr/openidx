import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(() => Promise.resolve([])),
    post: vi.fn(() => Promise.resolve({})),
    put: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
  },
}))

vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}))

import { AgentFleetPage } from './agent-fleet'
import { api } from '../lib/api'

const activeAgent = {
  agent_id: 'agt-001',
  device_id: 'dev-aaa-111',
  hostname: 'CMIT0601L-025',
  status: 'active',
  compliance_status: 'compliant',
  compliance_score: 95,
  last_seen_at: '2026-01-10T00:00:00Z',
  enrolled_at: '2026-01-01T00:00:00Z',
  platform: 'android',
  form_factor: 'phone',
}

const pendingAgent = {
  agent_id: 'agt-002',
  device_id: 'dev-bbb-222',
  status: 'pending',
  compliance_status: 'unknown',
  compliance_score: 0,
  last_seen_at: null,
  enrolled_at: '2026-01-11T00:00:00Z',
  platform: 'android',
  form_factor: 'phone',
}

const nonCompliantAgent = {
  agent_id: 'agt-003',
  device_id: 'dev-ccc-333',
  status: 'active',
  compliance_status: 'non_compliant',
  compliance_score: 35,
  last_seen_at: '2026-01-08T00:00:00Z',
  enrolled_at: '2026-01-02T00:00:00Z',
  platform: 'macos',
  form_factor: 'laptop',
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

// The page also lists the device agent checks (components/agent-checks-
// section.tsx, tested on its own); here they answer empty.
function routeFleet(agents: unknown[]) {
  return ((url: string) => {
    if (url.includes('/ziti/posture/check-types')) {
      return Promise.resolve({ ziti: [], agent: [], severities: [], platforms: [] })
    }
    if (url.includes('/ziti/posture/checks')) return Promise.resolve([])
    return Promise.resolve(agents)
  }) as typeof api.get
}

describe('AgentFleetPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation(routeFleet([activeAgent, pendingAgent, nonCompliantAgent]))
  })

  it('shows the device agent checks the fleet is configured with', async () => {
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Device agent checks')).toBeInTheDocument()
    expect(api.get).toHaveBeenCalledWith('/api/v1/access/ziti/posture/checks?kind=agent')
    expect(await screen.findByText(/no agent checks are configured/i)).toBeInTheDocument()
  })

  it('renders the page heading and Generate QR button', async () => {
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Agent Fleet')).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /generate android enrollment qr/i }),
    ).toBeInTheDocument()
  })

  it('shows the four summary cards (total / active / pending / non-compliant)', async () => {
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    await screen.findByText('Agent Fleet')
    expect(screen.getByText('Total agents')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
    expect(screen.getByText('Pending approval')).toBeInTheDocument()
    expect(screen.getByText('Non-compliant')).toBeInTheDocument()
  })

  it('lists the enrolled agents in the table', async () => {
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('agt-001')).toBeInTheDocument()
    expect(screen.getByText('agt-002')).toBeInTheDocument()
    expect(screen.getByText('agt-003')).toBeInTheDocument()
  })

  it('shows the human-readable hostname as the primary label and finds it by search', async () => {
    const user = userEvent.setup()
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    // The device reports its hostname in metadata; the row must surface it
    // (previously only agent_id/device_id showed, so an operator searching for
    // the machine name "CMIT0601L-025" found nothing even though it was enrolled).
    expect(await screen.findByText('CMIT0601L-025')).toBeInTheDocument()

    await user.type(screen.getByPlaceholderText(/search hostname/i), 'CMIT0601')
    expect(screen.getByText('CMIT0601L-025')).toBeInTheDocument()
    // The two agents without that hostname are filtered out.
    expect(screen.queryByText('agt-002')).not.toBeInTheDocument()
    expect(screen.queryByText('agt-003')).not.toBeInTheDocument()
  })

  it('filters by platform via the platform selector', async () => {
    const user = userEvent.setup()
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    await screen.findByText('agt-001')

    // The platform filter is a native <select>, so userEvent.selectOptions
    // is the supported path.
    await user.selectOptions(screen.getByDisplayValue(/all platforms/i), 'macos')
    // After filtering to macOS, the macOS row should remain and the two
    // Android rows should be gone.
    expect(screen.getByText('agt-003')).toBeInTheDocument()
    expect(screen.queryByText('agt-001')).not.toBeInTheDocument()
    expect(screen.queryByText('agt-002')).not.toBeInTheDocument()
  })

  it('renders an empty state when no agents are enrolled', async () => {
    vi.mocked(api.get).mockImplementation(routeFleet([]))
    render(<AgentFleetPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('Agent Fleet')).toBeInTheDocument()
    expect(screen.queryByText('agt-001')).not.toBeInTheDocument()
  })

  // A device enrolled with a fleet token belongs to no one until its user
  // enrols it again; one whose credential is refused is reaching the server
  // and being turned away. Neither is "offline", and the administrator needs
  // to find both.
  it('names the owner, flags an unclaimed device and a refused credential, and filters to them', async () => {
    const user = userEvent.setup()
    const owned = { ...activeAgent, owner_user_id: 'u-1', owner_username: 'mehmet' }
    const unclaimed = { ...nonCompliantAgent, live: false, last_report_at: null }
    const refused = {
      ...pendingAgent,
      agent_id: 'agt-004',
      status: 'active',
      owner_user_id: 'u-2',
      owner_username: 'ayse',
      credential_refused: true,
      credential_refused_at: '2026-11-04T08:16:52Z',
      live: false,
      last_report_at: '2026-09-08T06:55:21Z',
    }
    vi.mocked(api.get).mockImplementation(routeFleet([owned, unclaimed, refused]))
    render(<AgentFleetPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('mehmet')).toBeInTheDocument()
    const unclaimedBadge = screen.getByText('Unclaimed', { selector: 'div,span' })
    expect(unclaimedBadge.closest('[title]')).toHaveAttribute('title', expect.stringMatching(/fleet token/i))

    const refusedBadge = screen.getByText(/credential refused · enroll again/i)
    expect(refusedBadge.closest('[title]')).toHaveAttribute('title', expect.stringMatching(/not offline/i))
    // The refused device is not also called offline.
    expect(screen.getAllByText(/^offline ·/i)).toHaveLength(1)

    expect(screen.getByText('Unclaimed or refused')).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText(/filter by owner/i), 'unclaimed')
    expect(screen.getByText('agt-003')).toBeInTheDocument()
    expect(screen.queryByText('agt-001')).not.toBeInTheDocument()
    expect(screen.queryByText('agt-004')).not.toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText(/filter by owner/i), 'refused')
    expect(screen.getByText('agt-004')).toBeInTheDocument()
    expect(screen.queryByText('agt-003')).not.toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText(/filter by owner/i), 'all')
    await user.type(screen.getByPlaceholderText(/search hostname/i), 'ayse')
    expect(screen.getByText('agt-004')).toBeInTheDocument()
    expect(screen.queryByText('agt-001')).not.toBeInTheDocument()
  })

  it('opens the posture & tier dialog and shows tier + checks', async () => {
    const user = userEvent.setup()
    // Route the posture endpoint; the agents list uses the default array mock.
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/ziti/posture/')) return routeFleet([])(url)
      if (url.includes('/posture')) {
        return Promise.resolve({
          agent_id: 'agt-001',
          compliant: true,
          device_trusted: true,
          tier: 'tier2',
          results: [
            {
              check_type: 'screen_lock',
              status: 'pass',
              score: 100,
              severity: 'high',
              message: 'Device lock enrolled',
              enforced: false,
              enforcement_action: 'none',
              reported_at: '2026-01-10T00:00:00Z',
              expires_at: '2026-01-11T00:00:00Z',
            },
          ],
        }) as ReturnType<typeof api.get>
      }
      return Promise.resolve([activeAgent]) as ReturnType<typeof api.get>
    })
    render(<AgentFleetPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('agt-001')).toBeInTheDocument()
    // Open the row action menu, then the posture item.
    await user.click(screen.getByRole('button', { name: '' }) ?? screen.getAllByRole('button')[0])
    const menuItem = await screen.findByText(/view posture & tier/i)
    await user.click(menuItem)

    expect(await screen.findByText('Device posture & Ziti tier')).toBeInTheDocument()
    expect(await screen.findByText(/Tier 2 · device-trusted/i)).toBeInTheDocument()
    expect(screen.getByText('screen_lock')).toBeInTheDocument()
    expect(screen.getByText('Device lock enrolled')).toBeInTheDocument()
  })

  it('shows each device version, filters by it, and flags a failed update', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(routeFleet([
      { ...activeAgent, agent_version: '0.6.4' },
      { ...nonCompliantAgent, agent_version: '0.6.3', update_state: { state: 'failed', version: '0.6.4', error: 'msiexec 1603' } },
    ]))
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Update to 0.6.4 failed')).toBeInTheDocument()
    expect(screen.getAllByText('0.6.4').length).toBeGreaterThan(0)
    await user.selectOptions(screen.getByRole('combobox', { name: /filter by agent version/i }), '0.6.3')
    expect(screen.queryByText('agt-001')).not.toBeInTheDocument()
    expect(screen.getByText('agt-003')).toBeInTheDocument()
  })

  it('saves the update ring from the Updates card', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(((url: string) => {
      if (url.includes('/agent/settings')) {
        return Promise.resolve({ claim_mode: 'login', update_channel: 'stable', update_pin_version: '', update_rollout_percent: 100, update_paused: false })
      }
      return routeFleet([activeAgent])(url)
    }) as typeof api.get)
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    await user.selectOptions(await screen.findByLabelText('Channel'), 'beta')
    await user.click(screen.getByLabelText('Pause updates'))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/access/agent/settings', {
      update_channel: 'beta', update_pin_version: '', update_rollout_percent: 100, update_paused: true,
    })
  })

  it('shows each TPM attestation result and its reason, and says nothing is refused', async () => {
    vi.mocked(api.get).mockImplementation(routeFleet([
      { ...activeAgent, tpm_attestation: { status: 'verified', manufacturer: 'CN=Example TPM CA' } },
      { ...pendingAgent, tpm_attestation: { status: 'unverified', reason: 'no_trusted_roots' } },
      { ...nonCompliantAgent, tpm_attestation: { status: 'not_available', reason: 'no_tpm' } },
    ]))
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Verified')).toBeInTheDocument()
    expect(screen.getByText('CN=Example TPM CA')).toBeInTheDocument()
    expect(screen.getByText('Unverified')).toBeInTheDocument()
    expect(screen.getByText(/manufacturer not verified: no certificates configured/)).toBeInTheDocument()
    expect(screen.getByText('Not available')).toBeInTheDocument()
    expect(screen.getByText('No usable TPM')).toBeInTheDocument()
    expect(screen.getByText(/No device is refused because of it/)).toBeInTheDocument()
  })

  it('sends the trusted TPM certificates to be checked by the server', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(((url: string) => {
      if (url.includes('/agent/settings')) {
        return Promise.resolve({ claim_mode: 'login', update_channel: 'stable', update_pin_version: '', update_rollout_percent: 100, update_paused: false, tpm_ek_roots: '' })
      }
      return routeFleet([activeAgent])(url)
    }) as typeof api.get)
    vi.mocked(api.put).mockRejectedValueOnce(new Error('400'))
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    await user.type(await screen.findByLabelText('Trusted TPM manufacturer certificates (PEM)'), 'not a certificate')
    expect(screen.queryByText('Verified')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Save certificates' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/access/agent/settings', { tpm_ek_roots: 'not a certificate' })
  })

  it('queues an uninstall only with a reason, from the row Actions dialog', async () => {
    const user = userEvent.setup()
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('agt-001')).toBeInTheDocument()
    await user.click(screen.getAllByRole('button', { name: '' })[0])
    await user.click(await screen.findByText('Actions…'))
    await user.selectOptions(await screen.findByLabelText('Action'), 'uninstall')
    const send = screen.getByRole('button', { name: 'Send' })
    expect(send).toBeDisabled()
    await user.type(screen.getByLabelText(/Reason \(required/), 'laptop returned to IT')
    await user.click(send)
    expect(api.post).toHaveBeenCalledWith('/api/v1/access/agents/agt-001/commands', {
      kind: 'uninstall', reason: 'laptop returned to IT',
    })
  })

  it('shows device tags as chips, filters by tag and saves edited tags', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(routeFleet([
      { ...activeAgent, tags: ['finance'] },
      nonCompliantAgent,
    ]))
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findAllByText('#finance')).not.toHaveLength(0)
    await user.selectOptions(screen.getByRole('combobox', { name: /filter by tag/i }), 'finance')
    expect(screen.queryByText('agt-003')).not.toBeInTheDocument()
    await user.click(screen.getAllByRole('button', { name: '' })[0])
    await user.click(await screen.findByText('Edit tags…'))
    const input = await screen.findByLabelText('Tags (comma separated)')
    await user.clear(input)
    await user.type(input, 'Finance, kiosk')
    await user.click(screen.getByRole('button', { name: 'Save tags' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/access/agents/agt-001/tags', { tags: ['finance', 'kiosk'] })
  })

  it('marks a quarantined device and lifts the quarantine', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(
      routeFleet([{ ...activeAgent, status: 'suspended', quarantined: true }]) as never,
    )
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('quarantined')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '' }) ?? screen.getAllByRole('button')[0])
    await user.click(await screen.findByText('Lift quarantine'))
    expect(api.post).toHaveBeenCalledWith('/api/v1/access/agents/agt-001/reinstate')
  })

  it('says so when no Android agent is published, and does not offer the QR', async () => {
    const user = userEvent.setup()
    const fleet = routeFleet([activeAgent])
    vi.mocked(api.get).mockImplementation(((url: string) =>
      url.endsWith('/agent/apk-info')
        ? Promise.reject({ response: { status: 503 } })
        : fleet(url)) as never)
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    await user.click(await screen.findByRole('button', { name: /generate android enrollment qr/i }))
    expect(await screen.findByText(/no android agent is published/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Generate' })).toBeDisabled()
  })

  it('reinstates a revoked device only after confirming', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(routeFleet([{ ...activeAgent, status: 'revoked' }]) as never)
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    await screen.findByText('CMIT0601L-025')
    await user.click(screen.getByRole('button', { name: '' }))
    await user.click(await screen.findByText('Reinstate…'))
    expect(api.post).not.toHaveBeenCalled()
    await user.click(await screen.findByRole('button', { name: 'Reinstate' }))
    expect(api.post).toHaveBeenCalledWith('/api/v1/access/agents/agt-001/reinstate')
  })

  it('does not offer approval for a device waiting to enrol again', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(
      routeFleet([{ ...activeAgent, status: 'pending', awaiting_reenrolment: true }]) as never,
    )
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('awaiting re-enrolment')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '' }))
    expect(await screen.findByText('Edit tags…')).toBeInTheDocument()
    expect(screen.queryByText('Approve agent')).not.toBeInTheDocument()
    expect(screen.queryByText('Reinstate…')).not.toBeInTheDocument()
    await user.click(screen.getByText('Retire…'))
    expect(screen.queryByRole('button', { name: 'Reinstate' })).not.toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Retire and enrol as new' }))
    expect(api.post).toHaveBeenCalledWith('/api/v1/access/agents/agt-001/retire')
  })

  it('lists a single-use token only while it could still be used', async () => {
    const token = (name: string, extra: object) => ({
      id: name, name, description: '', created_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z',
      used_at: null, revoked: false, reusable: false, max_uses: null, uses: 0, default_tags: [], last_used_at: null, ...extra,
    })
    const fleet = routeFleet([activeAgent])
    vi.mocked(api.get).mockImplementation(((url: string) =>
      url.endsWith('/agent/tokens')
        ? Promise.resolve([token('live-qr', {}), token('spent-qr', { used_at: '2026-01-02T00:00:00Z' }),
            token('old-qr', { expires_at: '2020-01-01T00:00:00Z' })])
        : (fleet as (u: string) => unknown)(url)) as never)
    render(<AgentFleetPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('live-qr')).toBeInTheDocument()
    expect(screen.getByText('Single use')).toBeInTheDocument()
    expect(screen.queryByText('spent-qr')).not.toBeInTheDocument()
    expect(screen.queryByText('old-qr')).not.toBeInTheDocument()
  })
})
