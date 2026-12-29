import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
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

const toast = vi.hoisted(() => vi.fn())
vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast }),
}))

const roles = vi.hoisted(() => ({ held: ['admin'] }))
vi.mock('../lib/auth', () => ({
  useAuth: () => ({ hasRole: (role: string) => roles.held.includes(role) }),
}))

import { AttestationCampaignsPage } from './attestation-campaigns'
import { api } from '../lib/api'

const campaignA = {
  id: 'cmp-1',
  name: 'Q1 Privileged Role Attestation',
  description: 'Quarterly review of admin-tier role assignments',
  campaign_type: 'role',
  scope: { resource_types: ['role'] },
  reviewer_strategy: 'manager',
  status: 'active',
  due_date: '2026-04-01T00:00:00Z',
  escalation_after_days: 7,
  auto_revoke_on_expiry: true,
  total_items: 20,
  certified_count: 12,
  revoked_count: 3,
  pending_count: 5,
  created_at: '2026-01-01T00:00:00Z',
  completed_at: null,
}

const campaignB = {
  id: 'cmp-2',
  name: 'Application access review — Sandbox',
  description: 'Sandbox-tier app assignments',
  campaign_type: 'application',
  scope: {},
  reviewer_strategy: 'owner',
  status: 'draft',
  due_date: null,
  escalation_after_days: 7,
  auto_revoke_on_expiry: false,
  total_items: 0,
  certified_count: 0,
  revoked_count: 0,
  pending_count: 0,
  created_at: '2026-01-02T00:00:00Z',
  completed_at: null,
}

function routeGet(url: string) {
  if (url.includes('/attestation-campaigns') && !url.includes('/items') && !url.includes('/progress')) {
    return Promise.resolve({ data: [campaignA, campaignB] })
  }
  if (url.includes('/items')) return Promise.resolve({ data: [] })
  if (url.includes('/progress')) {
    return Promise.resolve({ total: 0, certified: 0, revoked: 0, pending: 0, delegated: 0, completion_pct: 0 })
  }
  return Promise.resolve({ data: [] })
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

describe('AttestationCampaignsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation((url: string) => routeGet(url) as ReturnType<typeof api.get>)
  })

  it('renders the heading + subtitle + New Campaign button', async () => {
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Attestation Campaigns')).toBeInTheDocument()
    expect(
      screen.getByText(/certify user access through periodic review campaigns/i),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /new campaign/i })).toBeInTheDocument()
  })

  it('lists the campaigns with their type + status badges and progress percentage', async () => {
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Q1 Privileged Role Attestation')).toBeInTheDocument()
    expect(screen.getByText('Application access review — Sandbox')).toBeInTheDocument()

    // Status badges
    expect(screen.getByText('active')).toBeInTheDocument()
    expect(screen.getByText('draft')).toBeInTheDocument()

    // Progress: (12 certified + 3 revoked) / 20 = 75% for campaignA
    expect(screen.getByText('75% complete')).toBeInTheDocument()
    // CampaignB has total_items=0 — its progress bar is suppressed
  })

  it('renders without crashing when campaign numeric/string fields are omitted', async () => {
    // Backend may return rows with numeric/string fields absent — must not blow up
    // (e.g. c.total_items feeding pct.toFixed, or c.name/status rendering).
    const sparse = { id: 'cmp-sparse' } as Record<string, unknown>
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/attestation-campaigns') && !url.includes('/items') && !url.includes('/progress')) {
        return Promise.resolve({ data: [sparse] }) as ReturnType<typeof api.get>
      }
      return routeGet(url) as ReturnType<typeof api.get>
    })
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    // Heading + section render, no error boundary
    expect(await screen.findByText('Attestation Campaigns')).toBeInTheDocument()
    expect(await screen.findByText('Campaigns (1)')).toBeInTheDocument()
  })

  it('shows the campaign count in the section header', async () => {
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Campaigns (2)')).toBeInTheDocument()
  })

  it('creates a Specific User campaign only once a user is picked, and sends them', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation((url: string) =>
      (url.includes('/identity/users')
        ? Promise.resolve([{ id: 'u-1', username: 'rana', enabled: true }])
        : routeGet(url)) as ReturnType<typeof api.get>)
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Attestation Campaigns')
    await user.click(screen.getByRole('button', { name: /new campaign/i }))
    await user.type(screen.getByLabelText('Campaign Name'), 'Q3')
    await user.selectOptions(screen.getByLabelText('Reviewer Strategy'), 'specific_user')

    const create = screen.getByRole('button', { name: 'Create Campaign' })
    expect(create).toBeDisabled()
    await user.click(await screen.findByRole('combobox', { name: 'Reviewer' }))
    await user.click(await screen.findByRole('option', { name: 'rana' }))
    await user.click(create)
    expect(api.post).toHaveBeenCalledWith('/api/v1/attestation-campaigns',
      expect.objectContaining({ reviewer_strategy: 'specific_user', reviewer_id: 'u-1' }))
  })

  it('lets a reviewer who is no administrator decide, and offers them no campaign to create or launch', async () => {
    roles.held = ['user']
    try {
      const user = userEvent.setup()
      vi.mocked(api.get).mockImplementation(((url: string) => Promise.resolve(
        url.endsWith('/items')
          ? { data: [{ id: 'it-1', user_name: 'rana', resource_name: 'billing', resource_type: 'role', decision: 'pending' }] }
          : url.endsWith('/progress') ? { total: 1, pending: 1 } : { data: [campaignA, campaignB] })) as typeof api.get)
      render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
      await user.click(await screen.findByText(campaignA.name))
      await user.click(await screen.findByRole('button', { name: 'Certify' }))
      expect(api.post).toHaveBeenCalledWith('/api/v1/attestation-campaigns/cmp-1/items/it-1/decide',
        expect.objectContaining({ decision: 'certified' }))
      expect(screen.queryByRole('button', { name: /new campaign/i })).not.toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Launch' })).not.toBeInTheDocument()
    } finally {
      roles.held = ['admin']
    }
  })

  it('reads the items again after a refused decision, which may have moved one to another reviewer', async () => {
    const user = userEvent.setup()
    let items = [{ id: 'it-1', user_name: 'rana', resource_name: 'billing', resource_type: 'role', decision: 'pending' }]
    vi.mocked(api.get).mockImplementation(((url: string) => Promise.resolve(
      url.endsWith('/items') ? { data: items }
        : url.endsWith('/progress') ? { total: 1, pending: 1 } : { data: [campaignA] })) as typeof api.get)
    vi.mocked(api.post).mockImplementationOnce(() => {
      items = []
      return Promise.reject(new Error('refused'))
    })
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    await user.click(await screen.findByText(campaignA.name))
    await user.click(await screen.findByRole('button', { name: 'Certify' }))
    await vi.waitFor(() => expect(screen.queryByRole('button', { name: 'Certify' })).not.toBeInTheDocument())
    expect(toast).toHaveBeenCalledWith(expect.objectContaining({ variant: 'destructive' }))
  })

  it('says who decided an item and when, and nothing for an undecided one', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(((url: string) => Promise.resolve(
      url.endsWith('/items')
        ? { data: [
            { id: 'it-1', user_name: 'rana', resource_name: 'billing', resource_type: 'role', decision: 'certified', decided_by_name: 'omar', decided_at: '2026-03-04T10:00:00Z', comments: 'still needed' },
            { id: 'it-2', user_name: 'sam', resource_name: 'audit', resource_type: 'role', decision: 'pending', decided_at: null },
          ] }
        : url.endsWith('/progress') ? { total: 2, certified: 1, pending: 1 } : { data: [campaignA] })) as typeof api.get)
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    await user.click(await screen.findByText(campaignA.name))
    const when = new Date('2026-03-04T10:00:00Z').toLocaleString('en')
    expect(await screen.findByText(`Decided by omar on ${when}`)).toBeInTheDocument()
    expect(screen.getByText('still needed')).toBeInTheDocument()
    expect(screen.getAllByText(/^Decided /)).toHaveLength(1)
  })

  it('asks for a due date before auto-revoke and sends it with the reminder days', async () => {
    const user = userEvent.setup()
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Attestation Campaigns')
    await user.click(screen.getByRole('button', { name: /new campaign/i }))
    await user.type(screen.getByLabelText('Campaign Name'), 'Q3')
    const create = screen.getByRole('button', { name: 'Create Campaign' })
    await user.click(screen.getByLabelText(/auto-revoke uncertified access/i))
    expect(create).toBeDisabled()
    await user.type(screen.getByLabelText('Due date'), '2027-03-31')
    const reminders = screen.getByLabelText('Remind reviewers (days before the due date)')
    await user.clear(reminders)
    await user.type(reminders, '10, 2')
    await user.click(create)
    expect(api.post).toHaveBeenCalledWith('/api/v1/attestation-campaigns', expect.objectContaining({
      auto_revoke_on_expiry: true, reminder_days: [10, 2], due_date: new Date('2027-03-31T23:59:59').toISOString(),
    }))
  })

  it('offers no decision on a campaign its due date closed', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation(((url: string) => Promise.resolve(
      url.endsWith('/items')
        ? { data: [{ id: 'it-1', user_name: 'rana', resource_name: 'billing', resource_type: 'role', decision: 'pending' }] }
        : url.endsWith('/progress') ? { total: 1, pending: 1 } : { data: [{ ...campaignA, status: 'expired' }] })) as typeof api.get)
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    await user.click(await screen.findByText(campaignA.name))
    expect(await screen.findByText('Not decided')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Certify' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument()
  })

  it('toggles the create form when New Campaign is clicked', async () => {
    const user = userEvent.setup()
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Attestation Campaigns')

    // Form not visible initially
    expect(screen.queryByText('New Attestation Campaign')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /new campaign/i }))
    expect(await screen.findByText('New Attestation Campaign')).toBeInTheDocument()
    // The toggle button now reads "Cancel"
    expect(screen.getByRole('button', { name: /^cancel$/i })).toBeInTheDocument()

    // Click again — form closes
    await user.click(screen.getByRole('button', { name: /^cancel$/i }))
    expect(screen.queryByText('New Attestation Campaign')).not.toBeInTheDocument()
  })
})

describe('launching a campaign with items nobody can review', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation((url: string) => routeGet(url) as ReturnType<typeof api.get>)
  })

  const launch = async (unassigned: number) => {
    vi.mocked(api.post).mockResolvedValueOnce({ items_created: 3, items_unassigned: unassigned })
    render(<AttestationCampaignsPage />, { wrapper: createWrapper() })
    await userEvent.click(await screen.findByRole('button', { name: /launch/i }))
    await vi.waitFor(() => expect(api.post).toHaveBeenCalled())
  }

  it('says how many items have no reviewer', async () => {
    await launch(2)
    await vi.waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({
      description: expect.stringContaining('2 item(s) have no reviewer'),
    })))
  })

  it('says nothing when every item has one', async () => {
    await launch(0)
    expect(toast).not.toHaveBeenCalled()
  })
})
