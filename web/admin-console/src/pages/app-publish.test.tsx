import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within, waitFor } from '@testing-library/react'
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

const toastMock = vi.hoisted(() => vi.fn())
vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: toastMock }),
}))

import { AppPublishPage } from './app-publish'
import { api } from '../lib/api'

const discoveredApp = {
  id: 'app-1',
  name: 'HR Portal',
  description: 'Employee management system',
  target_url: 'http://hr.internal:8080',
  spec_url: 'http://hr.internal:8080/openapi.json',
  status: 'discovered',
  discovery_started_at: '2026-06-09T10:00:00Z',
  discovery_completed_at: '2026-06-09T10:05:00Z',
  discovery_error: null,
  discovery_strategies: ['openapi', 'crawl'],
  total_paths_discovered: 18,
  total_paths_published: 5,
  created_at: '2026-06-09T09:00:00Z',
  updated_at: '2026-06-09T10:05:00Z',
}

const erroredApp = {
  ...discoveredApp,
  id: 'app-2',
  name: 'Finance API',
  target_url: 'http://finance.internal:9000',
  status: 'error',
  discovery_error: 'spec_url unreachable',
  discovery_strategies: ['openapi'],
  total_paths_discovered: 0,
  total_paths_published: 0,
}

function routeGet(url: string) {
  if (url.endsWith('/access/apps')) {
    return Promise.resolve({ apps: [discoveredApp, erroredApp], total: 2 })
  }
  if (url.includes('/paths')) return Promise.resolve({ paths: [], total: 0 })
  if (url.includes('/access/apps/')) return Promise.resolve(discoveredApp)
  return Promise.resolve({ apps: [], total: 0 })
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

describe('AppPublishPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation((url: string) => routeGet(url) as ReturnType<typeof api.get>)
  })

  it('renders the heading + subtitle', async () => {
    render(<AppPublishPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('App Publish')).toBeInTheDocument()
    expect(
      screen.getByText(/register internal apps, discover endpoints, classify security levels, and publish as proxy routes/i),
    ).toBeInTheDocument()
  })

  it('shows all three tabs, with Paths and Published disabled until an app is selected', async () => {
    render(<AppPublishPage />, { wrapper: createWrapper() })
    // Wait for the Apps tab count to update so the queries have settled.
    expect(await screen.findByRole('tab', { name: /apps \(2\)/i })).toBeInTheDocument()

    // No selected app yet — Paths and Published tabs render in disabled state.
    const pathsTab = screen.getByRole('tab', { name: /^discovered paths/i })
    expect(pathsTab).toHaveAttribute('data-state', 'inactive')
    expect(pathsTab).toBeDisabled()

    const publishedTab = screen.getByRole('tab', { name: /^published/i })
    expect(publishedTab).toBeDisabled()
  })

  it('lists each registered app with name, target URL, status badge, and discovery counts', async () => {
    render(<AppPublishPage />, { wrapper: createWrapper() })
    // Names + target URLs from the fixture
    expect(await screen.findByText('HR Portal')).toBeInTheDocument()
    expect(screen.getByText('http://hr.internal:8080')).toBeInTheDocument()
    expect(screen.getByText('Finance API')).toBeInTheDocument()
    expect(screen.getByText('http://finance.internal:9000')).toBeInTheDocument()

    // Status badges
    expect(screen.getByText('discovered')).toBeInTheDocument()
    expect(screen.getByText('error')).toBeInTheDocument()

    // Discovery counts on the HR Portal card
    expect(screen.getByText('18 discovered')).toBeInTheDocument()
    expect(screen.getByText('5 published')).toBeInTheDocument()

    // Discovery strategies — "openapi" appears on both apps' cards, so
    // assert it's present at least once and that "crawl" (HR-only)
    // surfaces too.
    expect(screen.getAllByText('openapi').length).toBeGreaterThan(0)
    expect(screen.getByText('crawl')).toBeInTheDocument()
  })

  it('surfaces the discovery_error on the errored app card', async () => {
    render(<AppPublishPage />, { wrapper: createWrapper() })
    await screen.findByText('Finance API')
    expect(screen.getByText('spec_url unreachable')).toBeInTheDocument()
  })

  it('opens the Register App dialog when the Register App button is clicked', async () => {
    const user = userEvent.setup()
    render(<AppPublishPage />, { wrapper: createWrapper() })
    await screen.findByText('App Publish')

    await user.click(screen.getByRole('button', { name: /register app/i }))
    // The dialog body has a stable name placeholder; anchor on it rather
    // than the dialog title (which duplicates the trigger).
    expect(
      await screen.findByPlaceholderText(/my internal app/i),
    ).toBeInTheDocument()
    // The other form-field placeholders all render too.
    expect(screen.getByPlaceholderText('http://internal-app:8080')).toBeInTheDocument()
  })

  it('renders the empty state when no apps are registered', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.endsWith('/access/apps')) {
        return Promise.resolve({ apps: [], total: 0 }) as ReturnType<typeof api.get>
      }
      return routeGet(url) as ReturnType<typeof api.get>
    })
    render(<AppPublishPage />, { wrapper: createWrapper() })

    expect(
      await screen.findByText(/no apps registered yet/i),
    ).toBeInTheDocument()
  })

  it('leaves the public host to the server unless one is already published or typed', async () => {
    const published = { ...erroredApp, public_host: 'finance.apps.example.com' }
    vi.mocked(api.get).mockImplementation((url: string) =>
      (url.endsWith('/access/apps')
        ? Promise.resolve({ apps: [discoveredApp, published], total: 2 })
        : routeGet(url)) as ReturnType<typeof api.get>)
    const user = userEvent.setup()
    render(<AppPublishPage />, { wrapper: createWrapper() })

    // A published application opens with its own host.
    await user.click(await screen.findByRole('button', { name: /^published$/i }))
    expect(await screen.findByLabelText(/public host/i)).toHaveValue('finance.apps.example.com')
    await user.click(screen.getByRole('button', { name: /cancel/i }))

    // A new one opens empty, and the request carries no host: the server
    // refuses a bare label and builds the full name itself.
    await user.click(screen.getAllByRole('button', { name: /^publish app$/i })[0])
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByLabelText(/public host/i)).toHaveValue('')
    const buttons = within(dialog).getAllByRole('button', { name: /publish/i })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() => expect(api.post).toHaveBeenCalled())
    expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({ public_host: undefined, landing_path: '/' })
  })

  it('carries the BrowZer note in the publish dialog only while BrowZer is ticked (ADR 0005)', async () => {
    const user = userEvent.setup()
    const path = {
      id: 'p-1', app_id: 'app-1', path: '/reports', http_methods: ['GET'], classification: 'protected',
      classification_source: 'auto', discovery_strategy: 'openapi', suggested_policy: '', require_auth: true,
      allowed_roles: [], require_device_trust: false, published: false, route_id: null, metadata: {},
      created_at: '2026-06-09T10:00:00Z', updated_at: '2026-06-09T10:00:00Z',
    }
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/paths')) return Promise.resolve({ paths: [path], total: 1 }) as ReturnType<typeof api.get>
      return routeGet(url) as ReturnType<typeof api.get>
    })
    render(<AppPublishPage />, { wrapper: createWrapper() })
    await screen.findByText('HR Portal')
    // HR Portal is the only app with discovered paths, so its button is the enabled one.
    const open = screen.getAllByRole('button', { name: /^paths/i }).find((b) => !b.hasAttribute('disabled'))!
    await user.click(open)
    const row = (await screen.findByText('/reports')).closest('tr')!
    await user.click(within(row).getByRole('checkbox'))
    await user.click(screen.getByRole('button', { name: /publish selected/i }))

    const dialog = await screen.findByRole('dialog')
    const note = 'On this path OpenIDX does not decide per request; the kill switch removes only the Ziti sessions, and the Ziti identity when the account is closed.'
    expect(within(dialog).queryByText(note)).not.toBeInTheDocument()
    await user.click(within(dialog).getByRole('checkbox', { name: /browzer/i }))
    expect(within(dialog).getByText(note)).toBeInTheDocument()
  })

  it('shows the roles and device trust discovery suggests as suggestions, not as rules', async () => {
    const user = userEvent.setup()
    const path = {
      id: 'p-1', app_id: 'app-1', path: '/reports', http_methods: ['GET'], classification: 'sensitive',
      classification_source: 'auto', discovery_strategy: 'openapi', suggested_policy: '', require_auth: true,
      allowed_roles: ['manager'], require_device_trust: true, published: false, route_id: null, metadata: {},
      created_at: '2026-06-09T10:00:00Z', updated_at: '2026-06-09T10:00:00Z',
    }
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/paths')) return Promise.resolve({ paths: [path], total: 1 }) as ReturnType<typeof api.get>
      return routeGet(url) as ReturnType<typeof api.get>
    })
    render(<AppPublishPage />, { wrapper: createWrapper() })
    await screen.findByText('HR Portal')
    await user.click(screen.getAllByRole('button', { name: /^paths/i }).find((b) => !b.hasAttribute('disabled'))!)
    const row = (await screen.findByText('/reports')).closest('tr')!
    expect(within(row).getByText('Suggested, not enforced: manager, device trust')).toBeInTheDocument()
    expect(within(row).queryByText('(manager)')).not.toBeInTheDocument()
  })

  describe('refused registrations show the server sentence', () => {
    async function submitRegistration(user: ReturnType<typeof userEvent.setup>) {
      await user.click(screen.getByRole('button', { name: /register app/i }))
      const name = await screen.findByPlaceholderText(/my internal app/i)
      await user.type(name, 'wiki')
      await user.type(screen.getByPlaceholderText('http://internal-app:8080'), 'http://console.example.test')
      await user.click(screen.getByRole('button', { name: /^register$/i }))
    }

    it('a target_refused answer shows its error text as the server wrote it', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const sentence = 'target_url: the host is an address OpenIDX itself serves'
      vi.mocked(api.post).mockRejectedValueOnce({
        response: { status: 400, data: { error: sentence, code: 'target_refused', field: 'target_url', host: 'console.example.test' } },
      })
      render(<AppPublishPage />, { wrapper: createWrapper() })
      await screen.findByText('App Publish')
      await submitRegistration(user)

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: sentence, variant: 'destructive' })))
    })

    it('a 409 answer shows its message', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const sentence = 'an application with this target is already published'
      vi.mocked(api.post).mockRejectedValueOnce({ response: { status: 409, data: { error: sentence } } })
      render(<AppPublishPage />, { wrapper: createWrapper() })
      await screen.findByText('App Publish')
      await submitRegistration(user)

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: sentence })))
    })

    it('a 409 from publishing the whole app shows its message', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const sentence = 'this application is already published'
      vi.mocked(api.post).mockRejectedValueOnce({
        message: 'Request failed with status code 409',
        response: { status: 409, data: { error: sentence, code: 'already_published' } },
      })
      render(<AppPublishPage />, { wrapper: createWrapper() })
      await screen.findByText('HR Portal')
      await user.click(screen.getAllByRole('button', { name: /publish app/i })[0])
      const dialog = await screen.findByRole('dialog')
      await user.click(within(dialog).getByRole('button', { name: /^publish/i }))

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: sentence, variant: 'destructive' })))
      expect(api.post).toHaveBeenCalledWith('/api/v1/access/apps/app-1/publish-app', expect.anything())
    })

    it('a 409 from publishing selected paths shows its message', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const sentence = 'a route for this path already exists'
      const path = {
        id: 'p-1', app_id: 'app-1', path: '/reports', http_methods: ['GET'], classification: 'protected',
        classification_source: 'auto', discovery_strategy: 'openapi', suggested_policy: '', require_auth: true,
        allowed_roles: [], require_device_trust: false, published: false, route_id: null, metadata: {},
        created_at: '2026-06-09T10:00:00Z', updated_at: '2026-06-09T10:00:00Z',
      }
      vi.mocked(api.get).mockImplementation((url: string) => {
        if (url.includes('/paths')) return Promise.resolve({ paths: [path], total: 1 }) as ReturnType<typeof api.get>
        return routeGet(url) as ReturnType<typeof api.get>
      })
      vi.mocked(api.post).mockRejectedValueOnce({
        message: 'Request failed with status code 409',
        response: { status: 409, data: { error: sentence } },
      })
      render(<AppPublishPage />, { wrapper: createWrapper() })
      await screen.findByText('HR Portal')
      const open = screen.getAllByRole('button', { name: /^paths/i }).find((b) => !b.hasAttribute('disabled'))!
      await user.click(open)
      const row = (await screen.findByText('/reports')).closest('tr')!
      await user.click(within(row).getByRole('checkbox'))
      await user.click(screen.getByRole('button', { name: /publish selected/i }))
      const dialog = await screen.findByRole('dialog')
      await user.click(within(dialog).getByRole('button', { name: /^publish/i }))

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: sentence, variant: 'destructive' })))
      expect(api.post).toHaveBeenCalledWith('/api/v1/access/apps/app-1/publish', expect.anything())
    })

    it('an answer with no readable body keeps the error message of the request', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      vi.mocked(api.post).mockRejectedValueOnce({ message: 'Request failed with status code 502', response: { status: 502, data: '<html>bad gateway</html>' } })
      render(<AppPublishPage />, { wrapper: createWrapper() })
      await screen.findByText('App Publish')
      await submitRegistration(user)

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: 'Request failed with status code 502' })))
    })
  })
})
