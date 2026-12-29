import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

// The pre-connect notice has its own tests (my-privileged, pam-clarity); here
// launches go straight through so the launch flow stays under test.
vi.mock('../hooks/use-session-notice', () => ({
  useSessionNotice: () => ({ guard: (_e: unknown, run: () => void) => run(), notice: null }),
}))

vi.mock('../lib/api', () => ({
  api: {
    pam: {
      listEntryTypes: vi.fn(),
      listFolders: vi.fn(),
      listEntries: vi.fn(),
      connect: vi.fn(),
      favorite: vi.fn(),
      unfavorite: vi.fn(),
      reveal: vi.fn(),
      requestAccess: vi.fn(),
      importRDM: vi.fn(),
      createEntry: vi.fn(),
      updateEntry: vi.fn(),
      readRdpCertificate: vi.fn(),
      deleteEntry: vi.fn(),
      createFolder: vi.fn(),
      brokerStatus: vi.fn(),
      enableZiti: vi.fn(),
      disableZiti: vi.fn(),
      requestModeration: vi.fn(),
      getModeration: vi.fn(),
    },
    vault: {
      listPolicies: vi.fn(),
      listSecrets: vi.fn(),
      createPolicy: vi.fn(),
      updatePolicy: vi.fn(),
    },
  },
}))
const toastSpy = vi.fn()
const roles = vi.hoisted(() => ({ held: ['admin'] }))
vi.mock('../lib/auth', () => ({ useAuth: () => ({ hasRole: (r: string) => roles.held.includes(r) }) }))
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast: toastSpy }) }))

import { PamConnectionsPage } from './pam-connections'
import { connectionPathSteps, ztnaRefusal } from '../lib/connection-path'
import { api, PamEntry } from '../lib/api'
import { fakeSessionWindow, takeHandoff } from '../test/pam-handoff'

const pam = api.pam as unknown as Record<string, ReturnType<typeof vi.fn>>
const vault = api.vault as unknown as Record<string, ReturnType<typeof vi.fn>>

const entryTypes = [
  { type: 'rdp', kind: 'session', label: 'RDP Session', protocol: 'rdp', secret_label: 'Password' },
  { type: 'ssh', kind: 'session', label: 'SSH Shell', protocol: 'ssh' },
  { type: 'credential', kind: 'credential', label: 'Credential' },
]

const rdpEntry = {
  id: 'e1', name: 'DC01', entry_type: 'rdp', kind: 'session',
  tags: [], hostname: 'dc01.corp', port: 3389, username: 'administrator',
  settings: {}, has_secret: true, allow_reveal: true,
  require_approval: false, record_session: true, favorite: false,
  reach_mode: 'direct', ziti_enabled: false,
  connect_count: 3, created_at: '2026-07-10T00:00:00Z', updated_at: '2026-07-10T00:00:00Z',
}

const gatedEntry = {
  ...rdpEntry, id: 'e2', name: 'prod-bastion', hostname: 'bastion.corp', username: 'root',
  require_approval: true, allow_reveal: false, favorite: true,
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter><PamConnectionsPage /></MemoryRouter>
    </QueryClientProvider>,
  )
}

let sessionWindow: ReturnType<typeof fakeSessionWindow>

describe('PamConnectionsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vault.listPolicies.mockResolvedValue({ policies: [] })
    vault.listSecrets.mockResolvedValue({ secrets: [] })
    pam.listEntryTypes.mockResolvedValue({ types: entryTypes })
    pam.listFolders.mockResolvedValue({ folders: [{ id: 'f1', name: 'Production', entry_count: 2, created_at: '', updated_at: '' }] })
    pam.listEntries.mockResolvedValue({ entries: [rdpEntry, gatedEntry] })
    pam.connect.mockResolvedValue({ launch_type: 'guacamole', connect_url: 'https://guac/x', entry_id: 'e1', credential_injected: true })
    pam.favorite.mockResolvedValue({ favorite: true })
    pam.unfavorite.mockResolvedValue({ favorite: false })
    pam.reveal.mockResolvedValue({ value: 'hunter2' })
    pam.requestAccess.mockResolvedValue({ request_id: 'r1' })
    pam.brokerStatus.mockResolvedValue({ available: true, reach_modes: ['direct', 'ziti'] })
    pam.enableZiti.mockResolvedValue({ reach_mode: 'ziti', ziti_service_name: 'openidx-pam-e1', ziti_intercept_port: 14000 })
    pam.disableZiti.mockResolvedValue({ reach_mode: 'direct' })
    window.open = vi.fn().mockReturnValue((sessionWindow = fakeSessionWindow()))
  })

  it('renders entries with type and host', async () => {
    renderPage()
    expect(await screen.findByText('DC01')).toBeInTheDocument()
    expect(screen.getByText('prod-bastion')).toBeInTheDocument()
    expect(screen.getByText(/administrator@dc01.corp:3389/)).toBeInTheDocument()
  })

  it('launches a session (passwordless) in its own /pam-session window via a single-use handoff', async () => {
    renderPage()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    fireEvent.click(within(card).getByRole('button', { name: /connect/i }))
    await waitFor(() => expect(pam.connect).toHaveBeenCalledWith('e1'))

    // Each connection opens its own chrome-less wrapper window (multi-window),
    // pointed at /pam-session — NOT the raw guac URL.
    await waitFor(() => expect(window.open).toHaveBeenCalled())
    const openArg = (window.open as ReturnType<typeof vi.fn>).mock.calls[0][0] as string
    expect(openArg).toMatch(/^\/pam-session\?k=/)
    expect(openArg).not.toContain('guac')

    // The token-bearing connect URL is handed to the opened window (not the
    // URL/history or web storage) when it asks for the same `k`.
    const handoff = takeHandoff(sessionWindow, openArg)
    expect(handoff).toMatchObject({ url: 'https://guac/x', title: 'DC01' })
  })

  // The session window shows a different failure card for an overlay launch —
  // "the OpenIDX client must be running" instead of "this may be temporary" —
  // and the only thing that tells it which it got is this flag in the handoff.
  // Drop the line that writes it and the window silently falls back to blaming
  // a temporary fault for a launch that will never succeed without a client;
  // nothing in either page's own tests would notice, which is why it is
  // asserted at the point it is written.
  it.each([
    ['ziti', true],
    ['direct', false],
    [undefined, false], // an older service that does not report reach_mode
  ])('records reach_mode=%s in the handoff as overlay=%s', async (reachMode, overlay) => {
    pam.connect.mockResolvedValue({
      launch_type: 'guacamole',
      connect_url: 'https://guac/x',
      entry_id: 'e1',
      ...(reachMode === undefined ? {} : { reach_mode: reachMode }),
    })
    renderPage()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    fireEvent.click(within(card).getByRole('button', { name: /connect/i }))

    await waitFor(() => expect(window.open).toHaveBeenCalled())
    const openArg = (window.open as ReturnType<typeof vi.fn>).mock.calls[0][0] as string
    expect(takeHandoff(sessionWindow, openArg)!.overlay).toBe(overlay)
  })

  it('shows a request-access button only for approval-gated entries', async () => {
    renderPage()
    await screen.findByText('prod-bastion')
    // Two entries; only the gated one exposes a request (Send) action alongside Connect.
    const sendButtons = screen.getAllByTitle('Request access')
    expect(sendButtons).toHaveLength(1)
  })

  it('offers Connect only on an entry whose grant allows connecting (#1010)', async () => {
    pam.listEntries.mockResolvedValue({
      entries: [
        { ...rdpEntry, actions: ['connect', 'view'] },
        { ...gatedEntry, require_approval: false, actions: ['view'] },
      ],
    })
    renderPage()
    const connectable = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    const viewOnly = screen.getByText('prod-bastion').closest('[class*="rounded"]') as HTMLElement
    expect(within(connectable).getByRole('button', { name: /connect/i })).toBeInTheDocument()
    // The view-only entry is still listed, without a Connect the API would refuse.
    expect(within(viewOnly).queryByRole('button', { name: /connect/i })).not.toBeInTheDocument()
  })

  it('lets only an administrator manage who has access', async () => {
    renderPage()
    expect((await screen.findAllByTitle('Manage access')).length).toBeGreaterThan(0)
    document.body.innerHTML = ''
    roles.held = ['operator']
    renderPage()
    expect((await screen.findAllByTitle('Edit')).length).toBeGreaterThan(0)
    expect(screen.queryByTitle('Manage access')).not.toBeInTheDocument()
    roles.held = ['admin']
  })

  it('renders the RDM import action', async () => {
    renderPage()
    expect(await screen.findByRole('button', { name: /import from rdm/i })).toBeInTheDocument()
  })

  it('imports an RDM export chosen as a file, XML included', async () => {
    pam.importRDM.mockResolvedValue({ folders_created: 1, entries_created: 2, secrets_stored: 0, by_type: { rdp: 2 }, skipped: [] })
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: /import from rdm/i }))
    const xml = '<?xml version="1.0"?><RDMExport><Connections><Connection><Name>a</Name></Connection></Connections></RDMExport>'
    const input = await screen.findByLabelText(/export file/i)
    await userEvent.upload(input, new File([xml], 'export.rdm', { type: 'text/xml' }))
    expect(await screen.findByText(/Loaded 1 KB/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Import' }))
    await waitFor(() => expect(pam.importRDM).toHaveBeenCalledWith(xml, undefined))
    expect(await screen.findByText('Import complete')).toBeInTheDocument()
  })

  it('shows a reveal button only when allowed', async () => {
    renderPage()
    await screen.findByText('DC01')
    // rdpEntry allows reveal; gatedEntry does not.
    expect(screen.getAllByTitle('Reveal secret')).toHaveLength(1)
  })

  it('enables Ziti reach on a session entry when the overlay is available', async () => {
    renderPage()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    fireEvent.click(within(card).getByTitle(/enable ziti reach/i))
    await waitFor(() => expect(pam.enableZiti).toHaveBeenCalledWith('e1'))
  })

  it('shows a via-Ziti badge and offers disable for ziti-enabled entries', async () => {
    pam.listEntries.mockResolvedValue({
      entries: [{ ...rdpEntry, reach_mode: 'ziti', ziti_enabled: true }],
    })
    renderPage()
    expect(await screen.findByText(/via ziti/i)).toBeInTheDocument()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    fireEvent.click(within(card).getByTitle(/disable ziti reach/i))
    await waitFor(() => expect(pam.disableZiti).toHaveBeenCalledWith('e1'))
  })

  it('does not offer to take an overlay entry off the overlay under ZTNA enforcement', async () => {
    pam.brokerStatus.mockResolvedValue({ available: true, reach_modes: ['direct', 'ziti'], require_ztna: 'enforce' })
    pam.listEntries.mockResolvedValue({
      entries: [{ ...rdpEntry, reach_mode: 'ziti', ziti_enabled: true }],
    })
    renderPage()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    const button = await within(card).findByTitle(/ziti reach stays on/i)
    expect(button).toBeDisabled()
    fireEvent.click(button)
    expect(pam.disableZiti).not.toHaveBeenCalled()
  })

  it('shows a RemoteApp badge for entries publishing a single app', async () => {
    pam.listEntries.mockResolvedValue({
      entries: [{ ...rdpEntry, name: 'SQL01 SSMS', settings: { 'remote-app': '||SSMS' } }],
    })
    renderPage()
    await screen.findByText('SQL01 SSMS')
    // Badge shows the alias without Guacamole's "||" prefix.
    expect(screen.getByText('app: SSMS')).toBeInTheDocument()
  })

  // A refusal's reason is in the axios error's response body. The handler
  // used to read e.body, which the client never sets, so a launch that needed
  // an approval reported a bare "Request failed with status code 403".
  const refused = (status: number, data: Record<string, unknown>) =>
    Object.assign(new Error(`Request failed with status code ${status}`), { response: { status, data } })

  it('asks for a moderator when the session waits for one, and connects once one joins', async () => {
    pam.connect.mockRejectedValueOnce(refused(428, { code: 'moderation_required', moderation_required: true, entry_id: 'e1' }))
    pam.requestModeration.mockResolvedValue({ id: 'm1', status: 'pending' })
    pam.getModeration.mockResolvedValue({ id: 'm1', status: 'active' })
    renderPage()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    fireEvent.click(within(card).getByRole('button', { name: /connect/i }))
    fireEvent.click(await screen.findByRole('button', { name: /ask for a moderator/i }))
    await waitFor(() => expect(pam.requestModeration).toHaveBeenCalledWith('e1', undefined))
    expect(await screen.findByText(/a moderator joined/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /^connect$/i }))
    await waitFor(() => expect(pam.connect).toHaveBeenCalledTimes(2))
  })

  it('says an approval is needed when the launch is refused for one', async () => {
    pam.connect.mockRejectedValueOnce(refused(403, { error: 'session requires approval', approval_required: true }))
    renderPage()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    fireEvent.click(within(card).getByRole('button', { name: /connect/i }))
    await waitFor(() => expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({ title: 'Approval required' })))
  })

  it('saves the moderator requirement, and shows what policy holds a vendor user to, locked', async () => {
    pam.createEntry.mockResolvedValue({ id: 'e9' })
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: /new entry/i }))
    fireEvent.change(screen.getByPlaceholderText('DC01 – Domain Controller'), { target: { value: 'jump' } })
    const policy = screen.getByLabelText('Enforced by policy for vendor users')
    for (const box of within(policy).getAllByRole('checkbox')) {
      expect(box).toBeDisabled()
    }
    fireEvent.click(screen.getByRole('checkbox', { name: /require a moderator/i }))
    fireEvent.click(screen.getByRole('button', { name: /create/i }))
    await waitFor(() => expect(pam.createEntry).toHaveBeenCalled())
    expect(pam.createEntry.mock.calls[0][0]).toMatchObject({ require_moderator: true })
  })

  it('does not offer the browser terminal for an entry that is recorded or moderated', async () => {
    pam.listEntries.mockResolvedValue({
      entries: [{ ...rdpEntry, id: 'e3', name: 'jump-ssh', entry_type: 'ssh', port: 22, renderer: 'wasm-ssh', record_session: false }],
    })
    renderPage()
    fireEvent.click((await screen.findAllByTitle('Edit'))[0])
    const terminal = screen.getByRole('checkbox', { name: /browser terminal/i })
    expect(terminal).toBeChecked()
    expect(terminal).toBeEnabled()
    // Recording rules the terminal out: ticking it switches the terminal off.
    fireEvent.click(screen.getByRole('checkbox', { name: /^record session$/i }))
    expect(terminal).not.toBeChecked()
    expect(terminal).toBeDisabled()
    // So does a moderator, once recording is off again.
    fireEvent.click(screen.getByRole('checkbox', { name: /^record session$/i }))
    expect(terminal).toBeEnabled()
    fireEvent.click(terminal)
    fireEvent.click(screen.getByRole('checkbox', { name: /require a moderator/i }))
    expect(terminal).not.toBeChecked()
    expect(terminal).toBeDisabled()
  })

  it('opens a browser-terminal entry through the broker where every session is recorded', async () => {
    pam.listEntries.mockResolvedValue({
      entries: [{ ...rdpEntry, id: 'e3', name: 'jump-ssh', entry_type: 'ssh', port: 22, renderer: 'wasm-ssh', record_session: false }],
    })
    pam.brokerStatus.mockResolvedValue({ available: true, reach_modes: ['direct'], records_every_session: true })
    renderPage()
    await waitFor(() => expect(pam.brokerStatus).toHaveBeenCalled())
    fireEvent.click(await screen.findByRole('button', { name: /^connect/i }))
    await waitFor(() => expect(pam.connect).toHaveBeenCalled())
  })

  it('marks an RDP entry whose certificate is not checked, and one that is pinned', async () => {
    pam.listEntries.mockResolvedValue({
      entries: [
        { ...rdpEntry, rdp_cert_mode: 'ignore', allow_copy: true, allow_paste: true, allow_file_transfer: false },
        { ...gatedEntry, rdp_cert_mode: 'pin', rdp_cert_fingerprints: ['sha256:aa:bb'], allow_copy: true, allow_paste: true, allow_file_transfer: true },
      ],
    })
    renderPage()
    expect(await screen.findByText('cert not checked')).toBeInTheDocument()
    expect(screen.getByText('cert pinned')).toBeInTheDocument()
    expect(screen.getByText('files')).toBeInTheDocument()
  })

  it('creates an entry that verifies the certificate, keeps the clipboard and has no file transfer', async () => {
    pam.createEntry.mockResolvedValue({ id: 'e9' })
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: /new entry/i }))
    fireEvent.change(screen.getByPlaceholderText('DC01 – Domain Controller'), { target: { value: 'dc02' } })
    expect(screen.getByRole('checkbox', { name: /copy out of the session/i })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: /paste into the session/i })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: /file transfer/i })).not.toBeChecked()
    // Reading a certificate needs a saved entry to read it for.
    expect(screen.queryByRole('button', { name: /read the target's certificate/i })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /create/i }))
    await waitFor(() => expect(pam.createEntry).toHaveBeenCalled())
    expect(pam.createEntry.mock.calls[0][0]).toMatchObject({
      rdp_cert_mode: 'verify', rdp_cert_fingerprints: [], allow_copy: true, allow_paste: true, allow_file_transfer: false,
    })
  })

  it('warns on ignore, reads the target certificate and pins it', async () => {
    const fp = 'sha256:eb:45:51:d6:9b:99:39:35:3d:29:f3:49:1b:39:75:8b:fc:2e:c0:83:5b:69:0b:c3:60:c6:65:cc:88:24:85:1b'
    pam.listEntries.mockResolvedValue({
      entries: [{ ...rdpEntry, rdp_cert_mode: 'ignore', rdp_cert_fingerprints: [], allow_copy: true, allow_paste: false, allow_file_transfer: false }],
    })
    pam.readRdpCertificate.mockResolvedValue({
      certificate: {
        fingerprint: fp, subject: 'CN=dc01', issuer: 'CN=dc01', dns_names: ['dc01'],
        not_before: '2026-01-01T00:00:00Z', not_after: '2027-01-01T00:00:00Z',
        self_signed: true, trusted: false, trust_error: 'x509: unknown authority', protocol: 'nla',
      },
    })
    pam.updateEntry.mockResolvedValue({ id: 'e1' })
    renderPage()
    fireEvent.click((await screen.findAllByTitle('Edit'))[0])
    expect(screen.getByRole('alert')).toHaveTextContent(/machine between the broker and the target/i)
    expect(screen.getByRole('checkbox', { name: /paste into the session/i })).not.toBeChecked()
    fireEvent.click(screen.getByRole('button', { name: /read the target's certificate/i }))
    await waitFor(() => expect(pam.readRdpCertificate).toHaveBeenCalledWith('e1'))
    const card = await screen.findByTestId('pam-read-certificate')
    expect(card).toHaveTextContent(fp)
    expect(card).toHaveTextContent(/not trusted by this server: self-signed/i)
    fireEvent.click(within(card).getByRole('button', { name: /pin this certificate/i }))
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.getByLabelText(/sha-256 fingerprints/i)).toHaveValue(fp)
    fireEvent.click(screen.getByRole('button', { name: /^save$/i }))
    await waitFor(() => expect(pam.updateEntry).toHaveBeenCalled())
    expect(pam.updateEntry.mock.calls[0][1]).toMatchObject({
      rdp_cert_mode: 'pin', rdp_cert_fingerprints: [fp], allow_paste: false,
    })
  })

  it('leaves the session policy out of an update when the service sends none', async () => {
    pam.updateEntry.mockResolvedValue({ id: 'e1' })
    renderPage()
    fireEvent.click((await screen.findAllByTitle('Edit'))[0])
    expect(screen.queryByLabelText('Session')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /^save$/i }))
    await waitFor(() => expect(pam.updateEntry).toHaveBeenCalled())
    const body = pam.updateEntry.mock.calls[0][1]
    for (const k of ['rdp_cert_mode', 'rdp_cert_fingerprints', 'allow_copy', 'allow_paste', 'allow_file_transfer']) {
      expect(body[k]).toBeUndefined()
    }
  })

  it('explains a save the service refuses an editor', async () => {
    for (const code of [
      'target_change_needs_credential', 'target_change_rotated_credential',
      'credential_link_admin_only', 'entry_policy_admin_only',
    ]) {
      toastSpy.mockClear()
      pam.updateEntry.mockRejectedValue({ message: 'Request failed', response: { data: { code, field: 'allow_reveal', error: 'refused by the service' } } })
      const view = renderPage()
      fireEvent.click((await screen.findAllByTitle('Edit'))[0])
      fireEvent.click(screen.getByRole('button', { name: /^save$/i }))
      await waitFor(() => expect(toastSpy).toHaveBeenCalled())
      expect(toastSpy.mock.calls[0][0].description).toMatch(/administrator/i)
      view.unmount()
    }
  })

  const protectedControls = [
    /allow password reveal/i, /require approval to connect/i, /record session/i, /require a moderator/i,
    'Copy out of the session', 'Paste into the session', 'File transfer',
  ]
  const guarded = {
    ...rdpEntry, folder_id: 'f1', tags: ['prod'], dual_control_required: true, exclusive_checkout: true,
    break_glass_enabled: true, require_moderator: false, rdp_cert_mode: 'verify', rdp_cert_fingerprints: [],
    allow_copy: true, allow_paste: true, allow_file_transfer: false,
  }

  async function openEditorOf(entry: Record<string, unknown>) {
    pam.listEntries.mockResolvedValue({ entries: [entry] })
    pam.updateEntry.mockResolvedValue({ id: 'e1' })
    renderPage()
    fireEvent.click((await screen.findAllByTitle('Edit'))[0])
    return screen.findByRole('dialog')
  }

  it('locks an entry\'s protection for an editor who is not an administrator, and says why', async () => {
    roles.held = ['operator']
    try {
      const dialog = within(await openEditorOf(guarded))
      expect(dialog.getByRole('note')).toHaveTextContent(/only an administrator/i)
      for (const name of protectedControls) expect(dialog.getByRole('checkbox', { name })).toBeDisabled()
      expect(dialog.getByPlaceholderText('SSMS')).toBeDisabled()
      expect(dialog.getByRole('combobox', { name: /security mode/i })).toBeDisabled()
      expect(dialog.getByLabelText('Description')).toBeEnabled()
      fireEvent.click(dialog.getByRole('button', { name: /^save$/i }))
      await waitFor(() => expect(pam.updateEntry).toHaveBeenCalled())
    } finally {
      roles.held = ['admin']
    }
  })

  it('leaves the protection open to an administrator', async () => {
    const dialog = within(await openEditorOf(guarded))
    expect(dialog.queryByRole('note')).not.toBeInTheDocument()
    for (const name of protectedControls) expect(dialog.getByRole('checkbox', { name })).toBeEnabled()
    expect(dialog.getByPlaceholderText('SSMS')).toBeEnabled()
  })

  it('sends back the folder and the controls the form does not show', async () => {
    const dialog = within(await openEditorOf(guarded))
    fireEvent.click(dialog.getByRole('button', { name: /^save$/i }))
    await waitFor(() => expect(pam.updateEntry).toHaveBeenCalled())
    expect(pam.updateEntry.mock.calls[0][1]).toMatchObject({
      folder_id: 'f1', tags: ['prod'],
      dual_control_required: true, exclusive_checkout: true, break_glass_enabled: true,
    })
  })

  it('sends stored secret settings back as it read them', async () => {
    const settings = { 'gateway-password': '__openidx_stored_secret__', 'color-depth': '16' }
    pam.listEntries.mockResolvedValue({ entries: [{ ...rdpEntry, settings }] })
    pam.updateEntry.mockResolvedValue({ id: 'e1' })
    renderPage()
    fireEvent.click((await screen.findAllByTitle('Edit'))[0])
    fireEvent.change(screen.getByPlaceholderText('SSMS'), { target: { value: 'SSMS' } })
    fireEvent.click(screen.getByRole('button', { name: /^save$/i }))
    await waitFor(() => expect(pam.updateEntry).toHaveBeenCalled())
    expect(pam.updateEntry.mock.calls[0][1].settings).toEqual({ ...settings, 'remote-app': '||SSMS' })
  })

  it('saves RemoteApp fields into entry settings with the || alias prefix', async () => {
    pam.createEntry.mockResolvedValue({ id: 'e9' })
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: /new entry/i }))
    fireEvent.change(screen.getByPlaceholderText('DC01 – Domain Controller'), { target: { value: 'SSMS' } })
    fireEvent.change(screen.getByPlaceholderText('SSMS'), { target: { value: 'SSMS' } })
    fireEvent.change(screen.getByPlaceholderText('-S sql01.corp.local -E'), { target: { value: '-E' } })
    fireEvent.click(screen.getByRole('button', { name: /create/i }))
    await waitFor(() => expect(pam.createEntry).toHaveBeenCalled())
    const body = pam.createEntry.mock.calls[0][0]
    expect(body.settings).toMatchObject({ 'remote-app': '||SSMS', 'remote-app-args': '-E' })
  })

  it('shows a used-by badge on credential entries that session entries link to', async () => {
    const cred = {
      ...rdpEntry, id: 'c1', name: 'svc-admin', entry_type: 'credential', kind: 'credential',
      hostname: '', username: 'svc-admin',
    }
    pam.listEntries.mockResolvedValue({
      entries: [cred, { ...rdpEntry, credential_entry_id: 'c1', credential_entry_name: 'svc-admin' }],
    })
    renderPage()
    await screen.findByText('svc-admin')
    expect(screen.getByText('used by 1')).toBeInTheDocument()
    expect(screen.getByTitle('Injected into: DC01')).toBeInTheDocument()
  })

  it('opens the connection path explainer from a session entry', async () => {
    renderPage()
    const card = (await screen.findByText('DC01')).closest('[class*="rounded"]') as HTMLElement
    fireEvent.click(within(card).getByTitle('Launch path'))
    expect(await screen.findByText(/how “DC01” connects/i)).toBeInTheDocument()
    // rdpEntry: no approval, own secret, plain RDP, recording on, direct reach.
    expect(screen.getByText('Vaulted secret')).toBeInTheDocument()
    expect(screen.getByText('Guacamole RDP session')).toBeInTheDocument()
    expect(screen.getByText('Session recording')).toBeInTheDocument()
    expect(screen.getByText('Direct reach')).toBeInTheDocument()
  })
})

describe('connectionPathSteps', () => {
  const base = rdpEntry as unknown as PamEntry

  it('tells the approval + linked-credential + RemoteApp + Ziti story', () => {
    const steps = connectionPathSteps({
      ...base,
      require_approval: true,
      credential_entry_id: 'c1', credential_entry_name: 'svc-admin',
      settings: { 'remote-app': '||SSMS' },
      ziti_enabled: true,
    })
    const titles = steps.map((s) => s.title)
    expect(titles).toEqual([
      'Approval gate',
      'Linked credential: svc-admin',
      'RemoteApp: SSMS',
      'Session recording',
      'Ziti overlay (zero-trust)',
      'dc01.corp:3389',
    ])
  })

  // Under PAM_REQUIRE_ZTNA=enforce a direct-reach entry cannot be launched at
  // all: the server refuses before resolving a credential. Drawing that hop as
  // a working route would describe a session nobody can open.
  it('draws a direct hop as refused when the ZTNA gate enforces', () => {
    const path = connectionPathSteps({ ...base, ziti_enabled: false }, 'enforce')
    expect(path.map((s) => s.title)).toContain('Refused: not on the overlay')
    expect(path.map((s) => s.title)).not.toContain('Direct reach')
  })

  it('still draws a direct hop as a route in observe and off', () => {
    for (const mode of ['observe', 'off', undefined]) {
      const path = connectionPathSteps({ ...base, ziti_enabled: false }, mode)
      expect(path.map((s) => s.title)).toContain('Direct reach')
    }
  })

  it('leaves an overlay entry alone under enforcement', () => {
    const path = connectionPathSteps({ ...base, ziti_enabled: true }, 'enforce')
    expect(path.map((s) => s.title)).toContain('Ziti overlay (zero-trust)')
    expect(path.map((s) => s.title)).not.toContain('Refused: not on the overlay')
  })

  it('describes the wasm-ssh renderer as a browser terminal', () => {
    const steps = connectionPathSteps({ ...base, entry_type: 'ssh', renderer: 'wasm-ssh', record_session: false })
    expect(steps.map((s) => s.title)).toContain('Browser terminal')
    expect(steps.map((s) => s.title)).not.toContain('Session recording')
  })
})

describe('ztnaRefusal', () => {
  const base = rdpEntry as unknown as PamEntry

  // The console must refuse exactly what the server refuses -- no more, no
  // less. Greying out a button the server would still honour is the same lie
  // as offering one it will reject.
  it('refuses only under enforce', () => {
    for (const mode of ['off', 'observe', undefined]) {
      expect(ztnaRefusal({ ...base, ziti_enabled: false }, mode)).toBeNull()
    }
    expect(ztnaRefusal({ ...base, ziti_enabled: false }, 'enforce')).toContain('directly')
  })

  it('allows an overlay entry and refuses a website entry', () => {
    expect(ztnaRefusal({ ...base, ziti_enabled: true }, 'enforce')).toBeNull()
    const website = { ...base, kind: 'website', ziti_enabled: true } as unknown as PamEntry
    expect(ztnaRefusal(website, 'enforce')).toContain('brokers no session')
  })

  it('shows rule chips per entry and says what a reveal audits', async () => {
    renderPage()
    await screen.findByText('DC01')
    expect(screen.getAllByTestId('pam-rule-recorded').length).toBeGreaterThan(0)
    fireEvent.click(screen.getAllByTitle('Reveal secret')[0])
    expect(await screen.findByTestId('pam-reveal-audit')).toHaveTextContent(/reason you give and the time.*30 seconds/)
  })

  describe('rotation', () => {
    const base = { ...rdpEntry, has_secret: true }
    const policy = (over: Record<string, unknown>) => ({
      id: 'p1', secret_id: 's1', connector_type: 'ssh', interval_seconds: 86400,
      enabled: true, last_status: 'succeeded', last_run_at: '2026-06-01T09:05:00Z', ...over,
    })

    it('shows the interval and last OK for a rotated secret', async () => {
      pam.listEntries.mockResolvedValue({ entries: [{ ...base, vault_secret_id: 's1' }] })
      vault.listPolicies.mockResolvedValue({ policies: [policy({})] })
      renderPage()
      expect(await screen.findByText(/Rotated every 24 h · last OK/)).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Enable rotation' })).toBeNull()
    })

    it('shows Rotation FAILED when the last run failed', async () => {
      pam.listEntries.mockResolvedValue({ entries: [{ ...base, vault_secret_id: 's1' }] })
      vault.listPolicies.mockResolvedValue({ policies: [policy({ last_status: 'failed' })] })
      renderPage()
      expect(await screen.findByText('Rotation FAILED')).toBeInTheDocument()
    })

    it('shows Not rotated and prefills an SSH policy from an ssh entry', async () => {
      pam.listEntries.mockResolvedValue({ entries: [{
        ...base, entry_type: 'ssh', hostname: 'bastion.local', port: 2222, username: 'ops', vault_secret_id: 's1',
      }] })
      vault.listPolicies.mockResolvedValue({ policies: [] })
      vault.listSecrets.mockResolvedValue({ secrets: [] })
      renderPage()
      expect(await screen.findByText('Not rotated')).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: 'Enable rotation' }))
      expect(await screen.findByTestId('cc-host')).toHaveValue('bastion.local')
      expect(screen.getByTestId('cc-port')).toHaveValue(2222)
      expect(screen.getByTestId('cc-username')).toHaveValue('ops')
      expect(screen.getByTestId('cc-admin_username')).toHaveValue('')
    })

    it('shows no chip for an entry without a vaulted secret', async () => {
      pam.listEntries.mockResolvedValue({ entries: [rdpEntry] })
      vault.listPolicies.mockResolvedValue({ policies: [] })
      renderPage()
      await screen.findByText(rdpEntry.name)
      expect(screen.queryByText('Not rotated')).toBeNull()
    })
  })
})
