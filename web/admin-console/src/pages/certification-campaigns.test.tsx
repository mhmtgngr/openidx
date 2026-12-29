import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(() => Promise.resolve([])),
    getWithHeaders: vi.fn(() => Promise.resolve({ data: [], headers: {} })),
    post: vi.fn(() => Promise.resolve({})),
    put: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
  },
}))

vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}))

import { CertificationCampaignsPage } from './certification-campaigns'
import { api } from '../lib/api'

const campaign = {
  id: 'cmp-1',
  name: 'Q1 User Access Review',
  description: 'Quarterly review of all user role assignments',
  type: 'user_access',
  schedule: 'quarterly',
  status: 'active',
  reviewer_strategy: 'manager',
  auto_revoke: true,
  grace_period_days: 7,
  duration_days: 30,
  last_run_at: '2026-01-01T00:00:00Z',
  next_run_at: '2026-04-01T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

const pausedCampaign = {
  ...campaign,
  id: 'cmp-2',
  name: 'On-hold Quarterly Review',
  status: 'paused',
  next_run_at: null,
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

describe('CertificationCampaignsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.getWithHeaders).mockResolvedValue({
      data: [campaign, pausedCampaign],
      headers: { 'x-total-count': '2' },
    })
  })

  it('renders the page heading and create button', async () => {
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Certification Campaigns')).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /create campaign/i }),
    ).toBeInTheDocument()
  })

  it('shows the active / paused / scheduled stats cards', async () => {
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    // The card values are derived from `campaigns.filter(...)`, so they
    // reflect the fixture: 1 active, 1 paused, 1 scheduled (the one with
    // next_run_at set).
    await screen.findByText('Certification Campaigns')
    expect(screen.getByText('Active Campaigns')).toBeInTheDocument()
    expect(screen.getByText('Paused')).toBeInTheDocument()
    expect(screen.getByText('Scheduled')).toBeInTheDocument()
  })

  it('lists the campaigns in the table', async () => {
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Q1 User Access Review')).toBeInTheDocument()
    expect(screen.getByText('On-hold Quarterly Review')).toBeInTheDocument()
  })

  it('opens the create-campaign modal when Create Campaign is clicked', async () => {
    const user = userEvent.setup()
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Q1 User Access Review')

    await user.click(screen.getByRole('button', { name: /create campaign/i }))
    // The modal renders a campaign-name input field; if it appears the
    // modal opened. Using the placeholder for stability across UI changes.
    expect(
      await screen.findByPlaceholderText(/q1 2026 access certification/i),
    ).toBeInTheDocument()
  })

  it('sends the role strategy under the name the server reads, with the role', async () => {
    const user = userEvent.setup()
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Q1 User Access Review')
    await user.click(screen.getByRole('button', { name: /create campaign/i }))
    await user.type(screen.getByPlaceholderText('Q1 2026 Access Certification'), 'Roles')
    // No role is asked for until the strategy needs one.
    expect(screen.queryByLabelText('Reviewer role name')).not.toBeInTheDocument()
    await user.click(screen.getByRole('combobox', { name: /reviewer strategy/i }))
    await user.click(await screen.findByRole('option', { name: /role-based/i }))
    await user.type(screen.getByLabelText('Reviewer role name'), 'auditor')
    await user.click(screen.getByPlaceholderText('Q1 2026 Access Certification').closest('form')!.querySelector('button[type="submit"]')!)
    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/governance/campaigns',
      expect.objectContaining({ reviewer_strategy: 'role', reviewer_role: 'auditor' }),
    )
  })

  it('sends no grace period when the administrator sets it to 0', async () => {
    const user = userEvent.setup()
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Q1 User Access Review')
    await user.click(screen.getByRole('button', { name: /create campaign/i }))
    await user.type(screen.getByPlaceholderText('Q1 2026 Access Certification'), 'Now')
    await user.click(screen.getByLabelText(/auto-revoke/i))
    fireEvent.change(screen.getByLabelText(/grace period/i), { target: { value: '0' } })
    await user.click(screen.getByPlaceholderText('Q1 2026 Access Certification').closest('form')!.querySelector('button[type="submit"]')!)
    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/governance/campaigns',
      expect.objectContaining({ auto_revoke: true, grace_period_days: 0 }),
    )
  })

  it('sends a vendor access campaign to sponsors, quarterly', async () => {
    const user = userEvent.setup()
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Q1 User Access Review')
    await user.click(screen.getByRole('button', { name: /create campaign/i }))
    await user.type(screen.getByPlaceholderText('Q1 2026 Access Certification'), 'Vendors')
    await user.click(screen.getByRole('combobox', { name: /review type/i }))
    await user.click(await screen.findByRole('option', { name: 'Vendor Access' }))
    // No strategy that the review would not act on is offered.
    await user.click(screen.getByRole('combobox', { name: /reviewer strategy/i }))
    expect(screen.queryByRole('option', { name: 'Manager' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('option', { name: /sponsor/i }))
    await user.click(screen.getByPlaceholderText('Q1 2026 Access Certification').closest('form')!.querySelector('button[type="submit"]')!)
    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/governance/campaigns',
      expect.objectContaining({ type: 'vendor_access', reviewer_strategy: 'sponsor', schedule: 'quarterly' }),
    )
  })

  it('creates a specific-user campaign only with a user picked, and sends who', async () => {
    vi.mocked(api.get).mockImplementation(((url: string) =>
      Promise.resolve(url.startsWith('/api/v1/identity/users')
        ? [
            { id: 'u-1', userName: 'deniz', enabled: true },
            { id: 'u-2', userName: 'vendor.tech', userType: 'external', enabled: true },
            { id: 'u-3', userName: 'gone', enabled: false },
          ]
        : [])) as typeof api.get)
    const user = userEvent.setup()
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    await screen.findByText('Q1 User Access Review')
    await user.click(screen.getByRole('button', { name: /create campaign/i }))
    await user.type(screen.getByPlaceholderText('Q1 2026 Access Certification'), 'One reviewer')
    const submit = () => screen.getByPlaceholderText('Q1 2026 Access Certification').closest('form')!.querySelector('button[type="submit"]') as HTMLButtonElement
    await user.click(screen.getByRole('combobox', { name: /reviewer strategy/i }))
    await user.click(await screen.findByRole('option', { name: 'Specific User' }))
    expect(submit()).toBeDisabled()
    await user.click(await screen.findByRole('combobox', { name: 'Reviewer' }))
    expect(screen.queryByRole('option', { name: 'vendor.tech' })).not.toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'gone' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('option', { name: 'deniz' }))
    await user.click(submit())
    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/governance/campaigns',
      expect.objectContaining({ reviewer_strategy: 'specific_user', reviewer_id: 'u-1' }),
    )
  })

  it('marks the run whose named reviewer was replaced, and no other', async () => {
    const run = { id: 'r-1', campaign_id: 'cmp-1', status: 'in_progress', started_at: '2026-02-01T00:00:00Z', deadline: '2026-03-01T00:00:00Z', total_items: 2, reviewed_items: 0, auto_revoked_items: 0, created_at: '2026-02-01T00:00:00Z' }
    vi.mocked(api.get).mockImplementation(((url: string) => Promise.resolve(
      url.endsWith('/runs') ? [{ ...run, reviewer_replaced: true }, { ...run, id: 'r-2', reviewer_replaced: false }] : [])) as typeof api.get)
    const user = userEvent.setup()
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })
    const row = (await screen.findByText('Q1 User Access Review')).closest('tr')!
    await user.click(row.querySelector('button[aria-haspopup="menu"]') as HTMLButtonElement)
    await user.click(await screen.findByRole('menuitem', { name: /runs/i }))
    expect(await screen.findAllByText('The named reviewer could not review; an administrator got it')).toHaveLength(1)
  })

  it('renders an empty state when no campaigns exist', async () => {
    vi.mocked(api.getWithHeaders).mockResolvedValue({ data: [], headers: {} })
    render(<CertificationCampaignsPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('No campaigns found')).toBeInTheDocument()
    expect(screen.queryByText('Q1 User Access Review')).not.toBeInTheDocument()
  })
})
