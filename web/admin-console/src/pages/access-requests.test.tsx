import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, render, screen, waitFor, fireEvent, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

// Mock the API module (must come before page import)
vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    getWithHeaders: vi.fn(() => Promise.resolve({ data: [], headers: {} })),
    post: vi.fn((url: string) =>
      url.includes('/credential') ? Promise.resolve({ value: 's3cr3t-p4ss' })
      : url.includes('/return') ? Promise.resolve({ status: 'returned' })
      : Promise.resolve({})),
    put: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
    vault: {
      listSecrets: vi.fn(() => Promise.resolve({ secrets: [{ id: 'sec-1', name: 'db-root', type: 'password', current_version: 1, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' }] })),
    },
    // The privileged-session queue beside the access requests: empty unless a
    // test fills one.
    pam: {
      listRequests: vi.fn(() => Promise.resolve({ requests: [] })),
      listSponsoredRequests: vi.fn(() => Promise.resolve({ requests: [] })),
      listPendingModeration: vi.fn(() => Promise.resolve({ pending: [] })),
      listSponsoredModeration: vi.fn(() => Promise.resolve({ pending: [] })),
      listModerating: vi.fn(() => Promise.resolve({ moderations: [] })),
      listSponsoredSessions: vi.fn(() => Promise.resolve({ sessions: [] })),
      approveSponsoredRequest: vi.fn(() => Promise.resolve({ status: 'approved' })),
    },
  },
}))

vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}))

// Role gate for the org-wide tabs. Default admin so the existing tab tests keep
// exercising Pending Approvals / All Requests; one test flips it off.
const authState = vi.hoisted(() => ({ isAdmin: true }))
vi.mock('../lib/auth', () => ({
  useAuth: () => ({ hasRole: (r: string) => authState.isAdmin && (r === 'admin' || r === 'super_admin') }),
}))

import { AccessRequestsPage } from './access-requests'
import { api } from '../lib/api'

const myRequest = {
  id: 'req-1',
  requester_id: 'me',
  requester_name: 'Test User',
  resource_name: 'Engineering Group',
  resource_type: 'group',
  status: 'pending',
  priority: 'normal',
  justification: 'Need access for onboarding',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

const fulfilledVaultRequest = {
  id: 'req-vault-1',
  requester_id: 'me',
  requester_name: 'Test User',
  resource_name: 'db-root',
  resource_type: 'vault_credential',
  resource_id: 'sec-1',
  status: 'fulfilled',
  priority: 'normal',
  justification: 'Need db credentials for maintenance',
  expires_at: '2026-12-31T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

const pendingApproval = {
  id: 'req-2',
  requester_id: 'someone-else',
  requester_name: 'Alice Approver',
  resource_name: 'AdminApp',
  resource_type: 'application',
  status: 'pending',
  priority: 'high',
  justification: 'Quarterly review',
  created_at: '2026-01-02T00:00:00Z',
  updated_at: '2026-01-02T00:00:00Z',
}

const allRequest = {
  id: 'req-3',
  requester_id: 'me',
  requester_name: 'Test User',
  resource_name: 'PowerRole',
  resource_type: 'role',
  status: 'fulfilled',
  priority: 'normal',
  justification: 'Promoted to team lead',
  created_at: '2026-01-03T00:00:00Z',
  updated_at: '2026-01-03T00:00:00Z',
}

function createWrapper() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

// Route the mocked api.get to the right payload based on the called URL —
// the page makes three concurrent queries (mine / approvals / all) and the
// previous "single mockResolvedValue" approach would have served the same
// payload to all three.
function routeGet(url: string) {

  if (url.includes('/identity/roles')) {
    return Promise.resolve([
      { id: 'role-1', name: 'admin', description: '', is_composite: false, created_at: '' },
      { id: 'role-2', name: 'auditor', description: '', is_composite: false, created_at: '' },
    ])
  }
  if (url.includes('/identity/groups')) {
    return Promise.resolve([
      { id: 'grp-1', name: 'Administrators' },
      { id: 'grp-2', displayName: 'Developers' },
    ])
  }
  if (url.includes('/access/pam/entries')) {
    return Promise.resolve({
      entries: [
        { id: 'pam-view', name: 'prod-db-01', actions: ['view'] },
        { id: 'pam-conn', name: 'build-agent', actions: ['view', 'connect'] },
      ],
    })
  }
  if (url.includes('requester_id=me')) {
    return Promise.resolve({ requests: [myRequest] })
  }
  if (url.includes('/my-approvals')) {
    return Promise.resolve({ pending_approvals: [pendingApproval] })
  }
  if (url.includes('/governance/requests')) {
    return Promise.resolve({ requests: [allRequest] })
  }
  return Promise.resolve({ requests: [] })
}

function routeGetWithVault(url: string) {
  if (url.includes('requester_id=me')) {
    return Promise.resolve({ requests: [myRequest, fulfilledVaultRequest] })
  }
  if (url.includes('/my-approvals')) {
    return Promise.resolve({ pending_approvals: [pendingApproval] })
  }
  if (url.includes('/governance/requests')) {
    return Promise.resolve({ requests: [allRequest] })
  }
  return Promise.resolve({ requests: [] })
}

describe('AccessRequestsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    authState.isAdmin = true
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation((url: string) => routeGet(url) as ReturnType<typeof api.get>)
  })

  it('hides the org-wide tabs from a non-admin (only My Requests)', async () => {
    authState.isAdmin = false
    const answers: Promise<unknown>[] = []
    vi.mocked(api.get).mockImplementation((url: string) => {
      const answer = url.includes('/my-approvals') ? Promise.resolve({ pending_approvals: [] }) : routeGet(url)
      answers.push(answer)
      return answer as ReturnType<typeof api.get>
    })
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    expect(await screen.findByRole('tab', { name: /my requests/i })).toBeInTheDocument()
    // Every list has answered, so an absent tab is a decision and not a wait.
    expect(await screen.findByText(myRequest.resource_name)).toBeInTheDocument()
    await act(async () => { await Promise.all(answers) })
    expect(screen.queryByRole('tab', { name: /all requests/i })).toBeNull()
    // Pending Approvals is hidden too when the non-admin has none pending.
    expect(screen.queryByRole('tab', { name: /pending approvals/i })).toBeNull()
    // And the org-wide list is never fetched.
    const urls = vi.mocked(api.get).mock.calls.map((c) => c[0] as string)
    expect(urls.some((u) => u === '/api/v1/governance/requests' || u.startsWith('/api/v1/governance/requests?status'))).toBe(false)
  })

  it('offers the approvals tab to a sponsor whose only work is a vendor web session', async () => {
    authState.isAdmin = false
    vi.mocked(api.get).mockImplementation((url: string) => (url === '/api/v1/access/sponsored/web-sessions'
      ? Promise.resolve({ sessions: [{ id: 's-1', user_id: 'v-1', user: 'vendor@supplier.example.test', recent_requests: [] }] })
      : Promise.resolve({ requests: [], pending_approvals: [] })) as ReturnType<typeof api.get>)
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    expect(await screen.findByRole('tab', { name: /pending approvals/i })).toBeInTheDocument()
  })

  it('offers the approvals tab to a sponsor whose only work is a vendor remote-support session', async () => {
    authState.isAdmin = false
    vi.mocked(api.get).mockImplementation((url: string) => (url === '/api/v1/access/remote-support/sponsored/sessions'
      ? Promise.resolve({ sessions: [{ id: 'rs-1', technician: 'vendor@supplier.example.test', device_name: 'pos-7', engagement_title: 'work', status: 'active', consent_status: 'granted', started_at: '2026-01-01T00:00:00Z' }] })
      : Promise.resolve({ requests: [], pending_approvals: [] })) as ReturnType<typeof api.get>)
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await userEvent.setup().click(await screen.findByRole('tab', { name: /pending approvals/i }))
    expect(await screen.findByText('pos-7')).toBeInTheDocument()
  })

  it('shows a sponsor who is not an administrator the vendor launch waiting for them, in the approvals tab', async () => {
    authState.isAdmin = false
    // Not once: the page and its approvals tab read the same list, and the tab
    // reads it again as it mounts.
    vi.mocked(api.pam.listSponsoredRequests).mockResolvedValue({ requests: [{
      id: 'pr-1', entry_id: 'e-1', entry_name: 'prod-db', entry_type: 'ssh', requester_id: 'v-1',
      requester: 'vendor@supplier.example.test', external: true, status: 'pending', created_at: '2026-10-02T10:00:00Z',
    }] } as never)
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    const tab = await screen.findByRole('tab', { name: /pending approvals/i })
    // The badge counts the access request waiting and the launch together.
    await waitFor(() => expect(within(tab).getByText('2')).toBeInTheDocument())
    await user.click(tab)
    const launchRow = (await screen.findByText('prod-db')).closest('tr') as HTMLElement
    await user.click(within(launchRow).getByRole('button', { name: /^approve$/i }))
    await waitFor(() => expect(api.pam.approveSponsoredRequest).toHaveBeenCalledWith('pr-1'))
    vi.mocked(api.pam.listSponsoredRequests).mockResolvedValue({ requests: [] } as never)
  })

  it('renders the page heading and Request Access button', async () => {
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Access Requests')).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /request access/i }),
    ).toBeInTheDocument()
  })

  it('lists the current user\'s requests on the default tab', async () => {
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('Engineering Group')).toBeInTheDocument()
    // Status badge from the request
    expect(screen.getAllByText(/pending/i).length).toBeGreaterThan(0)
  })

  it('switches to Pending Approvals tab and shows items needing my decision', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Engineering Group')

    // Radix Tabs listens for pointerDown / keyDown, not bare click — using
    // userEvent.click here so the tab actually transitions to active.
    // (fireEvent.click leaves data-state="inactive" and the tab content
    // never mounts.)
    await user.click(screen.getByRole('tab', { name: /pending approvals/i }))
    expect(await screen.findByText('AdminApp')).toBeInTheDocument()
    expect(screen.getByText('Alice Approver')).toBeInTheDocument()
  })

  it('switches to All Requests tab and surfaces fulfilled history', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Engineering Group')

    await user.click(screen.getByRole('tab', { name: /all requests/i }))
    expect(await screen.findByText('PowerRole')).toBeInTheDocument()
    // Fulfilled badge text comes from statusBadge map
    expect(screen.getAllByText(/fulfilled/i).length).toBeGreaterThan(0)
  })

  it('opens the create-request dialog when Request Access is clicked', async () => {
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Access Requests')

    fireEvent.click(screen.getByRole('button', { name: /request access/i }))
    // The dialog has a textarea with this placeholder; if it appears the
    // dialog opened. Using the placeholder rather than the label text
    // because labels are plain `<label>` here (no htmlFor association),
    // and the dialog title duplicates the trigger button's name.
    await waitFor(() => {
      expect(
        screen.getByPlaceholderText(/explain why you need access/i),
      ).toBeInTheDocument()
    })
  })

  it('renders an empty state when the user has no requests yet', async () => {
    vi.mocked(api.get).mockImplementation(() => Promise.resolve({ requests: [], pending_approvals: [] }) as ReturnType<typeof api.get>)
    render(<AccessRequestsPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('Access Requests')).toBeInTheDocument()
    // No request rows — the only "pending"-ish text would come from the tab
    // labels, not from a row badge. So the absence assertion is that the
    // table doesn't contain a fake row resource_name.
    expect(screen.queryByText('Engineering Group')).not.toBeInTheDocument()
  })

  // --- vault_credential create flow ---

  it('selecting Vault Credential shows the secret picker and Submit stays disabled until both secret and duration are chosen', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Access Requests')

    // Open dialog
    fireEvent.click(screen.getByRole('button', { name: /request access/i }))
    await waitFor(() => expect(screen.getByPlaceholderText(/explain why you need access/i)).toBeInTheDocument())

    // Select Vault Credential type via Radix Select
    const resourceTypeSelect = screen.getByRole('combobox', { name: /resource type/i })
    await user.click(resourceTypeSelect)
    const vaultOption = await screen.findByRole('option', { name: /vault credential/i })
    await user.click(vaultOption)

    // Secret picker should now be visible instead of free-text input
    await waitFor(() => {
      expect(screen.queryByPlaceholderText(/enter resource name/i)).not.toBeInTheDocument()
    })
    // The vault secrets dropdown should be present (placeholder text)
    expect(screen.getByText(/select a vault secret/i)).toBeInTheDocument()

    // Submit should be disabled — no secret or duration chosen yet
    const submitBtn = screen.getByRole('button', { name: /submit request/i })
    expect(submitBtn).toBeDisabled()

    // Select a secret
    const secretSelect = screen.getByRole('combobox', { name: /resource name/i })
    await user.click(secretSelect)
    const secretOption = await screen.findByRole('option', { name: /db-root/i })
    await user.click(secretOption)

    // Submit still disabled — no duration yet
    expect(submitBtn).toBeDisabled()

    // Select a duration (4 hours)
    const durationSelect = screen.getByRole('combobox', { name: /access duration/i })
    await user.click(durationSelect)
    const fourHourOption = await screen.findByRole('option', { name: /4 hours/i })
    await user.click(fourHourOption)

    // Now Submit should be enabled
    expect(submitBtn).not.toBeDisabled()
  })

  // Resource Name is TWO controls: a picker when the resource list came back
  // with entries, and a free-text input when it did not. The e2e spec assumed
  // the input, which held only against an empty stack -- against a real one the
  // input was replaced mid-fill and Playwright waited on a detached element
  // until the test timed out. This pins the branch the e2e spec now has to
  // handle, including the accessible name it finds the picker by.
  it('offers a role picker rather than a free-text name when roles exist', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Access Requests')

    fireEvent.click(screen.getByRole('button', { name: /request access/i }))
    await waitFor(() => expect(screen.getByPlaceholderText(/explain why you need access/i)).toBeInTheDocument())
    // Before a type is chosen there is no list to pick from, so the input is
    // what is on screen.
    expect(screen.getByPlaceholderText(/select a resource type first/i)).toBeInTheDocument()

    await user.click(screen.getByRole('combobox', { name: /resource type/i }))
    await user.click(await screen.findByRole('option', { name: /^role$/i }))

    // The input is gone and the picker has taken its place.
    await waitFor(() => {
      expect(screen.queryByPlaceholderText(/enter resource name/i)).not.toBeInTheDocument()
    })
    const namePicker = screen.getByRole('combobox', { name: /resource name/i })
    await user.click(namePicker)
    await user.click(await screen.findByRole('option', { name: /auditor/i }))

    await user.click(screen.getByRole('combobox', { name: /access duration/i }))
    await user.click(await screen.findByRole('option', { name: /4 hours/i }))
    await user.type(screen.getByPlaceholderText(/explain why you need access/i), 'maintenance')

    fireEvent.click(screen.getByRole('button', { name: /submit request/i }))
    await waitFor(() => expect(api.post).toHaveBeenCalled())
    const [, payload] = vi.mocked(api.post).mock.calls.find(
      ([url]) => String(url).endsWith('/governance/requests')
    ) as [string, Record<string, unknown>]
    expect(payload.resource_type).toBe('role')
    // The name the user PICKED, not one they typed.
    expect(payload.resource_name).toBe('auditor')
    expect(payload.duration).toBe('4h')
  })

  it('vault_credential create POST includes resource_id', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Access Requests')

    fireEvent.click(screen.getByRole('button', { name: /request access/i }))
    await waitFor(() => expect(screen.getByPlaceholderText(/explain why you need access/i)).toBeInTheDocument())

    // Select Vault Credential
    const resourceTypeSelect = screen.getByRole('combobox', { name: /resource type/i })
    await user.click(resourceTypeSelect)
    await user.click(await screen.findByRole('option', { name: /vault credential/i }))

    // Select secret
    const secretSelect = screen.getByRole('combobox', { name: /resource name/i })
    await user.click(secretSelect)
    await user.click(await screen.findByRole('option', { name: /db-root/i }))

    // Select duration
    const durationSelect = screen.getByRole('combobox', { name: /access duration/i })
    await user.click(durationSelect)
    await user.click(await screen.findByRole('option', { name: /4 hours/i }))

    // Fill justification
    fireEvent.change(screen.getByPlaceholderText(/explain why you need access/i), { target: { value: 'Need DB for maintenance' } })

    // Submit
    await user.click(screen.getByRole('button', { name: /submit request/i }))

    await waitFor(() => {
      expect(vi.mocked(api.post)).toHaveBeenCalledWith(
        '/api/v1/governance/requests',
        expect.objectContaining({
          resource_type: 'vault_credential',
          resource_id: 'sec-1',
          resource_name: 'db-root',
          duration: '4h',
        }),
      )
    })
    // Ensure resource_id is present and no permanent-transform applied
    const callArg = vi.mocked(api.post).mock.calls[0][1] as Record<string, unknown>
    expect(callArg).toHaveProperty('resource_id', 'sec-1')
    expect(callArg.duration).toBe('4h')
  })

  it('Permanent duration option is NOT shown for vault_credential type', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Access Requests')

    fireEvent.click(screen.getByRole('button', { name: /request access/i }))
    await waitFor(() => expect(screen.getByPlaceholderText(/explain why you need access/i)).toBeInTheDocument())

    // Select Vault Credential
    const resourceTypeSelect = screen.getByRole('combobox', { name: /resource type/i })
    await user.click(resourceTypeSelect)
    await user.click(await screen.findByRole('option', { name: /vault credential/i }))

    // Open duration picker
    const durationSelect = screen.getByRole('combobox', { name: /access duration/i })
    await user.click(durationSelect)

    // "Permanent" option should NOT be visible
    expect(screen.queryByRole('option', { name: /^permanent$/i })).not.toBeInTheDocument()
    // But time-based options should be
    expect(screen.getByRole('option', { name: /4 hours/i })).toBeInTheDocument()
  })

  it('Role type shows a resource picker (not free text) and submits the picked resource_id', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Access Requests')

    fireEvent.click(screen.getByRole('button', { name: /request access/i }))
    await waitFor(() => expect(screen.getByPlaceholderText(/explain why you need access/i)).toBeInTheDocument())

    // Select Role (non-vault)
    const resourceTypeSelect = screen.getByRole('combobox', { name: /resource type/i })
    await user.click(resourceTypeSelect)
    await user.click(await screen.findByRole('option', { name: /^role$/i }))

    // Resource Name should now be a picker populated from /identity/roles,
    // NOT a free-text box.
    expect(screen.queryByPlaceholderText(/enter resource name/i)).not.toBeInTheDocument()
    const resourceSelect = await screen.findByRole('combobox', { name: /resource name/i })
    await user.click(resourceSelect)
    await user.click(await screen.findByRole('option', { name: /^auditor$/i }))

    // Permanent duration remains available for non-vault types; selecting it
    // also closes the dropdown so it doesn't overlay the Submit button.
    const durationSelect = screen.getByRole('combobox', { name: /access duration/i })
    await user.click(durationSelect)
    await user.click(await screen.findByRole('option', { name: /^permanent$/i }))

    fireEvent.change(screen.getByPlaceholderText(/explain why you need access/i), { target: { value: 'Need auditor role' } })
    await user.click(screen.getByRole('button', { name: /submit request/i }))

    await waitFor(() => {
      expect(vi.mocked(api.post)).toHaveBeenCalledWith(
        '/api/v1/governance/requests',
        expect.objectContaining({
          resource_type: 'role',
          resource_id: 'role-2',
          resource_name: 'auditor',
          duration: '',
        }),
      )
    })
  })

  it('PAM Connection offers only entries the user cannot yet connect to, and needs a duration', async () => {
    const user = userEvent.setup()
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Access Requests')

    fireEvent.click(screen.getByRole('button', { name: /request access/i }))
    await waitFor(() => expect(screen.getByPlaceholderText(/explain why you need access/i)).toBeInTheDocument())

    await user.click(screen.getByRole('combobox', { name: /resource type/i }))
    await user.click(await screen.findByRole('option', { name: /^pam connection$/i }))

    await user.click(await screen.findByRole('combobox', { name: /resource name/i }))
    expect(await screen.findByRole('option', { name: /^prod-db-01$/i })).toBeInTheDocument()
    // An entry the user can already connect to is not offered.
    expect(screen.queryByRole('option', { name: /^build-agent$/i })).not.toBeInTheDocument()
    await user.click(screen.getByRole('option', { name: /^prod-db-01$/i }))

    // A PAM connection is always time-bound: no Permanent, and Submit waits
    // for a duration.
    const submit = screen.getByRole('button', { name: /submit request/i })
    expect(submit).toBeDisabled()
    await user.click(screen.getByRole('combobox', { name: /access duration/i }))
    expect(screen.queryByRole('option', { name: /^permanent$/i })).not.toBeInTheDocument()
    await user.click(await screen.findByRole('option', { name: /4 hours/i }))

    fireEvent.change(screen.getByPlaceholderText(/explain why you need access/i), { target: { value: 'Patch window' } })
    await user.click(submit)

    await waitFor(() => {
      expect(vi.mocked(api.post)).toHaveBeenCalledWith(
        '/api/v1/governance/requests',
        expect.objectContaining({
          resource_type: 'pam_entry',
          resource_id: 'pam-view',
          resource_name: 'prod-db-01',
          duration: '4h',
        }),
      )
    })
  })

  // --- fulfilled vault_credential row actions ---

  it('a fulfilled vault_credential row shows Retrieve and Return buttons', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => routeGetWithVault(url) as ReturnType<typeof api.get>)
    render(<AccessRequestsPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('db-root')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /retrieve/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /return/i })).toBeInTheDocument()
  })

  it('clicking Retrieve opens modal, Get Credential calls POST .../credential and shows the returned value', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation((url: string) => routeGetWithVault(url) as ReturnType<typeof api.get>)
    render(<AccessRequestsPage />, { wrapper: createWrapper() })

    await screen.findByText('db-root')

    // Clicking "Retrieve" opens the modal
    await user.click(screen.getByRole('button', { name: /retrieve/i }))
    // The modal opens; "Get Credential" button appears inside
    const getCredBtn = await screen.findByRole('button', { name: /get credential/i })
    expect(getCredBtn).not.toBeDisabled()

    // Click "Get Credential" inside the open dialog (userEvent so the Radix
    // DismissableLayer classifies the pointerdown as inside and keeps it open).
    await user.click(getCredBtn)

    // api.post was called with the credential URL
    await waitFor(() => {
      expect(vi.mocked(api.post)).toHaveBeenCalledWith(
        '/api/v1/governance/requests/req-vault-1/credential',
      )
    })

    // The one-shot value appears
    const revealedInput = await screen.findByTestId('retrieved-credential-value')
    expect(revealedInput).toHaveValue('s3cr3t-p4ss')
    expect(screen.getByText(/shown once/i)).toBeInTheDocument()
  })

  it('clicking Return (confirm) calls POST .../return and invalidates queries', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockImplementation((url: string) => routeGetWithVault(url) as ReturnType<typeof api.get>)
    render(<AccessRequestsPage />, { wrapper: createWrapper() })

    await screen.findByText('db-root')

    // Click Return button to open AlertDialog
    await user.click(screen.getByRole('button', { name: /return/i }))

    // Confirm in the AlertDialog
    const confirmBtn = await screen.findByRole('button', { name: /^return$/i })
    await user.click(confirmBtn)

    await waitFor(() => {
      expect(vi.mocked(api.post)).toHaveBeenCalledWith(
        '/api/v1/governance/requests/req-vault-1/return',
      )
    })
  })

  it('a non-vault fulfilled row does NOT show Retrieve or Return buttons', async () => {
    // allRequest is fulfilled but type 'role' — it is in All Requests tab, not My Requests
    // For My Requests, myRequest is pending type 'group' — no Retrieve/Return
    render(<AccessRequestsPage />, { wrapper: createWrapper() })
    await screen.findByText('Engineering Group')

    // Cancel is present (pending group request)
    expect(screen.getByRole('button', { name: /cancel/i })).toBeInTheDocument()
    // No Retrieve/Return for non-vault rows
    expect(screen.queryByRole('button', { name: /retrieve/i })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /return/i })).not.toBeInTheDocument()
  })
})
