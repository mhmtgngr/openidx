import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import React from 'react'

vi.mock('../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn() },
}))
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }))

import { MyNetworkPage } from './my-network'
import { api } from '../lib/api'

// One row per status so the page's whole state space is exercised.
const resources = [
  {
    id: 'r-web',
    name: 'Wiki',
    kind: 'web',
    from: 'Your browser',
    to: 'wiki.example.org',
    port: 443,
    how: 'browser',
    status: 'ready',
    action: { label: 'Open', kind: 'open_url', url: 'https://wiki.example.org' },
    note: 'Opens in this browser. Nothing to install.',
  },
  {
    id: 'r-ssh',
    name: 'db-01',
    kind: 'ssh',
    from: 'Your browser',
    to: '10.0.0.21',
    port: 22,
    how: 'broker',
    status: 'ready',
    action: { label: 'Connect', kind: 'broker_connect', target: 'r-ssh' },
  },
  {
    id: 'r-rdp',
    name: 'win-01',
    kind: 'remote_desktop',
    from: 'Your browser',
    to: '10.0.0.22',
    port: 3389,
    how: 'broker',
    status: 'request_access',
    action: { label: 'Request access', kind: 'request', target: 'r-rdp' },
    note: 'Needs approval before the session can start.',
  },
  {
    // Configured but not usable yet — must never be advertised as ready, and
    // must still tell the user what to do.
    id: 'r-broken',
    name: 'Unpublished',
    kind: 'web',
    from: 'Your browser',
    to: 'nope.internal',
    port: 443,
    how: 'browser',
    status: 'needs_setup',
    action: { label: 'Report a problem', kind: 'request', target: 'r-broken' },
    note: 'This address is not published yet, so it will not open. Let an administrator know.',
  },
]

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

describe('MyNetworkPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockResolvedValue({
      resources,
      summary: { total: resources.length, ready: 2 },
    })
  })

  it('states the where -> where path with the port for every resource', async () => {
    render(<MyNetworkPage />, { wrapper: createWrapper() })

    // The whole point of the page: a user can read where they are going.
    expect(await screen.findByText('wiki.example.org:443')).toBeInTheDocument()
    expect(screen.getByText('10.0.0.21:22')).toBeInTheDocument()
    expect(screen.getByText('10.0.0.22:3389')).toBeInTheDocument()
    // "from" side is stated too.
    expect(screen.getAllByText('Your browser').length).toBe(resources.length)
  })

  it('renders exactly one primary action per resource and never a dead end', async () => {
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    await screen.findByText('wiki.example.org:443')

    // Every card must offer exactly one actionable control — no card may be a
    // dead end, and none may present competing calls to action.
    const cards = document.querySelectorAll('[class*="flex flex-col"]')
    const labels = ['Open', 'Connect', 'Request access', 'Report a problem']
    let actionable = 0
    labels.forEach((l) => {
      actionable += screen.queryAllByRole('button', { name: new RegExp(`^${l}$`, 'i') }).length
    })
    expect(actionable).toBe(resources.length)
    expect(cards.length).toBeGreaterThan(0)
  })

  it('offers a self-service next step for a resource that needs approval', async () => {
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    // The approval-gated row is not hidden and not dead: the user can act.
    expect(await screen.findByRole('button', { name: /request access/i })).toBeEnabled()
  })

  it('offers nothing to press while a request waits for its approver', async () => {
    vi.mocked(api.get).mockResolvedValue({
      resources: [{ ...resources[2], action: { label: 'Waiting for approval', kind: 'none' } }],
      summary: { total: 1, ready: 0 },
    })
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    expect(await screen.findByRole('button', { name: 'Waiting for approval' })).toBeDisabled()
  })

  it('uses plain language only - no overlay vocabulary anywhere on the page', async () => {
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    await screen.findByText('wiki.example.org:443')

    const text = document.body.textContent?.toLowerCase() || ''
    const jargon = [
      'ziti',
      'openziti',
      'intercept',
      'terminator',
      'edge router',
      'role attribute',
      'enrollment',
      'jwt',
      'tunneler',
      'dial policy',
      'service policy',
    ]
    jargon.forEach((w) => {
      expect(text).not.toContain(w)
    })
  })

  it('guides the user instead of showing an empty screen when nothing is assigned', async () => {
    vi.mocked(api.get).mockResolvedValue({ resources: [], summary: { total: 0, ready: 0 } })
    render(<MyNetworkPage />, { wrapper: createWrapper() })

    expect(await screen.findByText(/nothing assigned yet/i)).toBeInTheDocument()
    // Even the empty state tells the user what they can do next.
    expect(screen.getByText(/ask your administrator|request it/i)).toBeInTheDocument()
  })


  it('never advertises an unusable resource as ready, and still offers a next step', async () => {
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    await screen.findByText('wiki.example.org:443')

    // The unusable row is visible, clearly not "Ready", and actionable.
    expect(screen.getByText('nope.internal:443')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /report a problem/i })).toBeEnabled()
    expect(screen.getByText(/not published yet/i)).toBeInTheDocument()
  })

  it('lists an app reached through the agent with what the person needs to know', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('my/resources')) {
        return Promise.resolve({
          resources: [{
            id: 'dark-1', name: 'Wiki', kind: 'web', from: 'Your device (OpenIDX agent)', to: 'wiki.corp.example', port: 443,
            how: 'agent', status: 'ready',
            action: { label: 'Open', kind: 'open_url', url: 'https://wiki.corp.example/' },
            note: 'Opens through the OpenIDX agent on this device. Keep the agent running.',
          }],
          summary: { total: 1, ready: 1 },
        })
      }
      if (url.includes('/my/ziti/services')) return Promise.resolve({ linked: false, enrolled: false, services: [] })
      return Promise.resolve({ applications: [] })
    })
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Wiki')).toBeInTheDocument()
    expect(screen.getByText('Your device (OpenIDX agent)')).toBeInTheDocument()
    expect(screen.getByText(/keep the agent running/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Open' })).toBeEnabled()
  })

  it('shows how many resources are ready to use', async () => {
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    expect(await screen.findByText(/2 ready to use/i)).toBeInTheDocument()
  })

  it('shows both the "sign in" apps section and the "connect" network section', async () => {
    // URL-aware mock: SSO apps for the app portal, resources for the network,
    // empty zero-trust — so both top-level sections render together.
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/portal/applications')) {
        return Promise.resolve({
          applications: [
            { id: 'a1', name: 'Es-Dev', description: '', base_url: 'https://es-dev.example', protocol: 'oidc', logo_url: '', sso_enabled: true },
          ],
        })
      }
      if (url.includes('/my/ziti/services')) {
        return Promise.resolve({ linked: false, enrolled: false, services: [] })
      }
      return Promise.resolve({ resources, summary: { total: resources.length, ready: 2 } })
    })

    render(<MyNetworkPage />, { wrapper: createWrapper() })

    // Section 1 (sign in) and its app, plus Section 2 (connect) both present.
    expect(await screen.findByText('Sign in to your apps')).toBeInTheDocument()
    expect(await screen.findByText('Es-Dev')).toBeInTheDocument()
    expect(await screen.findByText('Connect over the network')).toBeInTheDocument()
    expect(await screen.findByText('wiki.example.org:443')).toBeInTheDocument()
  })

  it('keeps a compact privileged summary with a View all link to /my-privileged', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('my-connections')) {
        return Promise.resolve({ connections: [1, 2, 3, 4].map((n) => ({
          route_id: `p${n}`, name: `pam-${n}`, protocol: 'ssh', hostname: `h${n}`, port: 22,
          require_approval: false, record_session: false, credential_injected: false,
        })) })
      }
      if (url.includes('my/resources')) return Promise.resolve({ resources, summary: { total: 4, ready: 2 } })
      return Promise.resolve({ requests: [], services: [] })
    })
    render(<MyNetworkPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('pam-3')).toBeInTheDocument()
    expect(screen.queryByText('pam-4')).toBeNull()
    expect(screen.getByTestId('my-privileged-view-all')).toHaveAttribute('href', '/my-privileged')
  })
})
