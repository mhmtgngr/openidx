import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within, waitFor, fireEvent } from '@testing-library/react'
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

import { ProxyRoutesPage } from './proxy-routes'
import { api } from '../lib/api'

const activeRoute = {
  id: 'rt-1',
  name: 'jira',
  from_url: 'jira.example.com',
  to_url: 'http://jira-internal:8080',
  route_type: 'http',
  enabled: true,
  require_auth: true,
  description: 'Atlassian Jira',
}

const sshRoute = {
  id: 'rt-2',
  name: 'bastion',
  from_url: 'bastion.example.com',
  to_url: 'ssh://bastion-internal:22',
  route_type: 'ssh',
  enabled: false,
  require_auth: false,
  description: 'SSH bastion',
}

const appBackedRoute = {
  id: 'rt-3',
  name: 'confluence',
  from_url: 'confluence.example.com',
  to_url: 'http://confluence-internal:8090',
  route_type: 'http',
  enabled: true,
  require_auth: true,
  description: 'Atlassian Confluence',
  application_id: 'app-1',
  application_name: 'Confluence',
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
}

describe('ProxyRoutesPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockResolvedValue({
      routes: [activeRoute, sshRoute],
      total: 2,
    })
  })

  it('renders the heading + subtitle + Add Route / Quick Create buttons', async () => {
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('Proxy Routes')).toBeInTheDocument()
    expect(
      screen.getByText(/manage zero trust access proxy routes for internal applications/i),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /add route/i }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /quick create/i }),
    ).toBeInTheDocument()
  })

  it('shows the routes-count badge derived from the total', async () => {
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })

    expect(await screen.findByText(/2 routes/i)).toBeInTheDocument()
  })

  it('lists route rows with their name + Active/Disabled badge', async () => {
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('jira')).toBeInTheDocument()
    expect(screen.getByText('bastion')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
    expect(screen.getByText('Disabled')).toBeInTheDocument()
  })

  it('renders the SSH protocol badge (uppercase) for ssh routes', async () => {
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('SSH')).toBeInTheDocument()
  })

  it('shows the application-backed annotation and keeps roles/groups editable when application_id is set', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockResolvedValue({ routes: [appBackedRoute], total: 1 })

    render(<ProxyRoutesPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('confluence')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '' }))
    await user.click(await screen.findByText(/^edit$/i))

    expect(
      await screen.findByText(/this route is backed by the application/i),
    ).toBeInTheDocument()
    expect(screen.getByText('Confluence')).toBeInTheDocument()
    expect(
      screen.getByText(/once assignment enforcement is enabled/i),
    ).toBeInTheDocument()

    const rolesInput = screen.getByPlaceholderText('admin, developer')
    const groupsInput = screen.getByPlaceholderText('engineering, devops')
    expect(rolesInput).not.toBeDisabled()
    expect(groupsInput).not.toBeDisabled()
    expect(rolesInput).not.toHaveAttribute('readonly')
    expect(groupsInput).not.toHaveAttribute('readonly')
  })

  it('holds sign-in on for a published application and says why', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockResolvedValue({ routes: [{ ...appBackedRoute, requires_application: true }], total: 1 })
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })
    await screen.findByText('confluence')
    await user.click(screen.getByRole('button', { name: '' }))
    await user.click(await screen.findByRole('menuitem', { name: /edit/i }))
    const dialog = await screen.findByRole('dialog')
    const toggle = within(dialog).getByRole('switch', { name: /require authentication/i })
    expect(toggle).toBeChecked()
    expect(toggle).toBeDisabled()
    expect(within(dialog).getByText(/a published application always asks for sign-in/i)).toBeInTheDocument()
  })

  it('lets sign-in be switched off on a route no publish made', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockResolvedValue({ routes: [activeRoute], total: 1 })
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })
    await screen.findByText('jira')
    await user.click(screen.getByRole('button', { name: '' }))
    await user.click(await screen.findByRole('menuitem', { name: /edit/i }))
    const dialog = await screen.findByRole('dialog')
    const toggle = within(dialog).getByRole('switch', { name: /require authentication/i })
    expect(toggle).toBeEnabled()
    expect(within(dialog).queryByText(/always asks for sign-in/i)).not.toBeInTheDocument()

    // Switched off, the form says what is no longer enforced.
    expect(within(dialog).queryByText(/only the inline policy is enforced/i)).not.toBeInTheDocument()
    await user.click(toggle)
    expect(within(dialog).getByText(/only the inline policy is enforced/i)).toBeInTheDocument()
  })

  it('does not render the annotation, and keeps roles/groups editable, when application_id is absent', async () => {
    const user = userEvent.setup()
    vi.mocked(api.get).mockResolvedValue({ routes: [activeRoute], total: 1 })

    render(<ProxyRoutesPage />, { wrapper: createWrapper() })

    expect(await screen.findByText('jira')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '' }))
    await user.click(await screen.findByText(/^edit$/i))

    expect(await screen.findByPlaceholderText('admin, developer')).toBeInTheDocument()
    expect(
      screen.queryByText(/this route is backed by the application/i),
    ).not.toBeInTheDocument()

    const rolesInput = screen.getByPlaceholderText('admin, developer')
    const groupsInput = screen.getByPlaceholderText('engineering, devops')
    expect(rolesInput).not.toBeDisabled()
    expect(groupsInput).not.toBeDisabled()
    expect(rolesInput).not.toHaveAttribute('readonly')
    expect(groupsInput).not.toHaveAttribute('readonly')
  })

  // A route card carried the compact OpenZiti/BrowZer switches AND, once
  // expanded, ServiceFeaturePanel's switches for the same two features --
  // two live controls per feature on one card, sharing the
  // ['service-status', routeId] cache, so flipping either moved the other.
  it('never shows two controls for the same feature on one route card', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/status')) {
        return Promise.resolve({
          features: {
            ziti: { enabled: false, health_status: 'unknown' },
            browzer: { enabled: false, health_status: 'unknown' },
          },
        })
      }
      return Promise.resolve({ routes: [activeRoute], total: 1 })
    })

    render(<ProxyRoutesPage />, { wrapper: createWrapper() })
    expect(await screen.findByText('jira')).toBeInTheDocument()

    // Collapsed: the compact switch in the action bar.
    expect(await screen.findAllByRole('switch', { name: /openziti/i })).toHaveLength(1)

    // The page keeps a Radix Dialog mounted for "Add Route"; in jsdom its
    // body-level `pointer-events: none` outlives the closed state, and
    // user-event reads that as an unclickable element. Real browsers do not
    // reproduce it -- the Playwright suite drives this same button.
    const user = userEvent.setup({ pointerEventsCheck: 0 })
    await user.click(screen.getByRole('button', { name: /^features$/i }))

    // Expanded: the panel owns it, and there is still exactly one.
    expect(await screen.findByText(/enable or disable integration features/i)).toBeInTheDocument()
    expect(screen.getAllByRole('switch', { name: /openziti/i })).toHaveLength(1)
    expect(screen.getAllByRole('switch', { name: /browzer/i })).toHaveLength(1)
  })

  it('turns the purpose question on through its own endpoint and badges a route that asks', async () => {
    vi.mocked(api.get).mockResolvedValue({
      routes: [activeRoute, { ...appBackedRoute, require_justification: true }],
      total: 2,
    })
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })
    expect(await screen.findByTestId('justification-badge-rt-3')).toHaveTextContent(/asks why/i)
    expect(screen.queryByTestId('justification-badge-rt-1')).not.toBeInTheDocument()

    const user = userEvent.setup({ pointerEventsCheck: 0 })
    const menus = screen.getAllByRole('button').filter((b) => b.getAttribute('aria-haspopup') === 'menu')
    await user.click(menus[0])
    await user.click(await screen.findByRole('menuitem', { name: /ask why before opening/i }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/access/routes/rt-1/justification', { require_justification: true })
  })

  it('shows the empty state when no routes exist', async () => {
    vi.mocked(api.get).mockResolvedValue({ routes: [], total: 0 })

    render(<ProxyRoutesPage />, { wrapper: createWrapper() })

    expect(
      await screen.findByText(/no proxy routes found/i),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/create a proxy route to get started/i),
    ).toBeInTheDocument()
  })

  it('carries the BrowZer note in quick create only while its BrowZer switch is on (ADR 0005)', async () => {
    const user = userEvent.setup()
    render(<ProxyRoutesPage />, { wrapper: createWrapper() })
    await user.click(await screen.findByRole('button', { name: /quick create/i }))
    const dialog = await screen.findByRole('dialog')
    const note = 'On this path OpenIDX does not decide per request; the kill switch removes only the Ziti sessions, and the Ziti identity when the account is closed.'
    expect(within(dialog).queryByText(note)).not.toBeInTheDocument()
    await user.click(within(dialog).getByRole('switch', { name: /browzer/i }))
    expect(within(dialog).getByText(note)).toBeInTheDocument()
  })

  describe('route form: CORS preflight and header switches', () => {
    const openAddRoute = async (user: ReturnType<typeof userEvent.setup>) => {
      await user.click(await screen.findByRole('button', { name: /add route/i }))
      return screen.findByRole('dialog')
    }
    const fillRequired = (dialog: HTMLElement) => {
      fireEvent.change(within(dialog).getByPlaceholderText('My Internal App'), { target: { value: 'wiki' } })
      fireEvent.change(within(dialog).getByPlaceholderText('https://app.company.com'), { target: { value: 'wiki.example.test' } })
      fireEvent.change(within(dialog).getByPlaceholderText('http://internal-app:8080'), { target: { value: 'http://wiki.internal:8080' } })
    }
    const pickMode = async (user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, label: RegExp) => {
      await user.click(within(dialog).getByRole('combobox', { name: /cors preflight/i }))
      await user.click(await screen.findByRole('option', { name: label }))
    }

    beforeEach(() => {
      vi.mocked(api.get).mockResolvedValue({ routes: [activeRoute], total: 1 })
    })

    it('a new route defaults to refuse, no origins and both switches off, and sends those values', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      const dialog = await openAddRoute(user)

      expect(within(dialog).getByRole('combobox', { name: /cors preflight/i })).toHaveTextContent('Refuse')
      expect(within(dialog).getByPlaceholderText('https://app.example.test')).toHaveValue('')
      expect(within(dialog).getByRole('switch', { name: /frame.ancestors/i })).not.toBeChecked()
      expect(within(dialog).getByRole('switch', { name: /nosniff/i })).not.toBeChecked()

      await fillRequired(dialog)
      await user.click(within(dialog).getByRole('button', { name: /create route/i }))
      await waitFor(() => expect(api.post).toHaveBeenCalled())
      expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({
        cors_preflight_mode: 'refuse',
        cors_allowed_origins: [],
        frame_ancestors_off: false,
        nosniff_off: false,
      })
    }, 20000)

    it('a saved route shows the warning the server answered with, and the plain text without one', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const warning = 'these settings are not enforced: allowed_roles'
      vi.mocked(api.post).mockResolvedValueOnce({ id: 'new', warning })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      for (const description of [warning, 'Proxy route has been created successfully.']) {
        const dialog = await openAddRoute(user)
        await fillRequired(dialog)
        await user.click(within(dialog).getByRole('button', { name: /create route/i }))
        await waitFor(() => expect(toastMock).toHaveBeenLastCalledWith(expect.objectContaining({ description })))
      }
    }, 20000)

    it('a new route sends the chosen mode, its origins and the switches that are on', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      const dialog = await openAddRoute(user)

      await pickMode(user, dialog, /^proxy/i)
      fireEvent.change(within(dialog).getByPlaceholderText('https://app.example.test'), { target: { value: 'https://app.example.test, https://admin.example.test' } })
      await user.click(within(dialog).getByRole('switch', { name: /frame.ancestors/i }))
      await user.click(within(dialog).getByRole('switch', { name: /nosniff/i }))
      await fillRequired(dialog)
      await user.click(within(dialog).getByRole('button', { name: /create route/i }))

      await waitFor(() => expect(api.post).toHaveBeenCalled())
      expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({
        cors_preflight_mode: 'proxy',
        cors_allowed_origins: ['https://app.example.test', 'https://admin.example.test'],
        frame_ancestors_off: true,
        nosniff_off: true,
      })
    }, 20000)

    it('an edit shows the stored values and sends them back unchanged', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      vi.mocked(api.get).mockResolvedValue({
        routes: [{
          ...activeRoute,
          cors_preflight_mode: 'forward',
          cors_allowed_origins: ['https://app.example.test'],
          frame_ancestors_off: true,
          nosniff_off: false,
        }],
        total: 1,
      })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      expect(await screen.findByText('jira')).toBeInTheDocument()
      await user.click(screen.getByRole('button', { name: '' }))
      await user.click(await screen.findByText(/^edit$/i))
      const dialog = await screen.findByRole('dialog')

      expect(within(dialog).getByRole('combobox', { name: /cors preflight/i })).toHaveTextContent('Forward')
      expect(within(dialog).getByPlaceholderText('https://app.example.test')).toHaveValue('https://app.example.test')
      expect(within(dialog).getByRole('switch', { name: /frame.ancestors/i })).toBeChecked()
      expect(within(dialog).getByRole('switch', { name: /nosniff/i })).not.toBeChecked()

      await user.click(within(dialog).getByRole('button', { name: /save changes/i }))
      await waitFor(() => expect(api.put).toHaveBeenCalled())
      expect(vi.mocked(api.put).mock.calls[0][1]).toMatchObject({
        cors_preflight_mode: 'forward',
        cors_allowed_origins: ['https://app.example.test'],
        frame_ancestors_off: true,
        nosniff_off: false,
      })
    }, 20000)

    it('an edit of a route the answer left without the new fields shows the defaults', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      expect(await screen.findByText('jira')).toBeInTheDocument()
      await user.click(screen.getByRole('button', { name: '' }))
      await user.click(await screen.findByText(/^edit$/i))
      const dialog = await screen.findByRole('dialog')
      expect(within(dialog).getByRole('combobox', { name: /cors preflight/i })).toHaveTextContent('Refuse')
      expect(within(dialog).getByRole('switch', { name: /frame.ancestors/i })).not.toBeChecked()
    }, 20000)

    it('shows the server sentence when a proxy mode is saved without an origin', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const sentence = 'cors_preflight_mode proxy needs cors_allowed_origins'
      vi.mocked(api.post).mockRejectedValueOnce({ response: { status: 400, data: { error: sentence } } })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      const dialog = await openAddRoute(user)
      await pickMode(user, dialog, /^proxy/i)
      await fillRequired(dialog)
      await user.click(within(dialog).getByRole('button', { name: /create route/i }))

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: sentence, variant: 'destructive' })))
    }, 20000)
  })

  describe('refused saves show the server sentence', () => {
    beforeEach(() => {
      vi.mocked(api.get).mockResolvedValue({ routes: [activeRoute], total: 1 })
    })

    it('a target_refused answer shows its error text, not the generic message', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const sentence = 'to_url: the host is an address OpenIDX itself serves'
      vi.mocked(api.post).mockRejectedValueOnce({
        response: { status: 400, data: { error: sentence, code: 'target_refused', field: 'to_url', host: 'console.example.test' } },
      })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      await user.click(await screen.findByRole('button', { name: /add route/i }))
      const dialog = await screen.findByRole('dialog')
      fireEvent.change(within(dialog).getByPlaceholderText('My Internal App'), { target: { value: 'wiki' } })
      fireEvent.change(within(dialog).getByPlaceholderText('https://app.company.com'), { target: { value: 'wiki.example.test' } })
      fireEvent.change(within(dialog).getByPlaceholderText('http://internal-app:8080'), { target: { value: 'http://console.example.test' } })
      await user.click(within(dialog).getByRole('button', { name: /create route/i }))

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: sentence })))
      expect(toastMock).not.toHaveBeenCalledWith(expect.objectContaining({ description: 'Failed to create proxy route.' }))
    }, 20000)

    it('an answer with no readable body shows the generic message', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      vi.mocked(api.put).mockRejectedValueOnce({ response: { status: 502, data: '<html>bad gateway</html>' } })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      expect(await screen.findByText('jira')).toBeInTheDocument()
      await user.click(screen.getByRole('button', { name: '' }))
      await user.click(await screen.findByText(/^edit$/i))
      const dialog = await screen.findByRole('dialog')
      await user.click(within(dialog).getByRole('button', { name: /save changes/i }))

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: 'Failed to update proxy route.' })))
    }, 20000)

    it('a network failure with no answer shows the generic message', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      vi.mocked(api.post).mockRejectedValueOnce(new Error('Network Error'))
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      await user.click(await screen.findByRole('button', { name: /add route/i }))
      const dialog = await screen.findByRole('dialog')
      fireEvent.change(within(dialog).getByPlaceholderText('My Internal App'), { target: { value: 'wiki' } })
      fireEvent.change(within(dialog).getByPlaceholderText('https://app.company.com'), { target: { value: 'wiki.example.test' } })
      fireEvent.change(within(dialog).getByPlaceholderText('http://internal-app:8080'), { target: { value: 'http://wiki.internal:8080' } })
      await user.click(within(dialog).getByRole('button', { name: /create route/i }))

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: 'Failed to create proxy route.' })))
    }, 20000)

    it('a quick-create refusal shows the server sentence', async () => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      const sentence = 'target_url: the host is an address OpenIDX itself serves'
      vi.mocked(api.post).mockRejectedValueOnce({ response: { status: 400, data: { error: sentence, code: 'target_refused' } } })
      render(<ProxyRoutesPage />, { wrapper: createWrapper() })
      await user.click(await screen.findByRole('button', { name: /quick create/i }))
      const dialog = await screen.findByRole('dialog')
      fireEvent.change(within(dialog).getByPlaceholderText('my-internal-app'), { target: { value: 'wiki' } })
      fireEvent.change(within(dialog).getByPlaceholderText('http://internal-app:8080'), { target: { value: 'http://console.example.test' } })
      fireEvent.change(within(dialog).getByPlaceholderText('browzer.localtest.me'), { target: { value: 'wiki.example.test' } })
      await user.click(within(dialog).getByRole('button', { name: /create service/i }))

      await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ description: sentence })))
    }, 20000)
  })
})
