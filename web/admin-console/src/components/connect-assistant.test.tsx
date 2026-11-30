import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({ api: { get: vi.fn(), post: vi.fn() } }))
vi.mock('../lib/pam-session-handoff', () => ({ openPamSessionWindow: vi.fn(() => true) }))

import { ConnectAssistant } from './connect-assistant'
import { api } from '../lib/api'
import { openPamSessionWindow } from '../lib/pam-session-handoff'

const get = vi.mocked(api.get)
const post = vi.mocked(api.post)
const openSession = vi.mocked(openPamSessionWindow)

const PRTG = { id: 'pam:e1', name: 'PRTG Server 1', kind: 'remote_desktop', group: ['Servers', 'Türk Telekom'], reach: 'broker', status: 'ready', score: 70 }
const APPROVAL = { id: 'pam:e2', name: 'Approval Server', kind: 'remote_desktop', group: [], reach: 'broker', status: 'request_access', score: 70 }

function mount(autoFocus = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <ConnectAssistant autoFocus={autoFocus} />
    </QueryClientProvider>,
  )
}

async function search(q: string) {
  await userEvent.type(screen.getByLabelText('Where do you want to go?'), q)
  await userEvent.click(screen.getByRole('button', { name: 'Find' }))
}

describe('ConnectAssistant', () => {
  beforeEach(() => {
    get.mockReset()
    post.mockReset()
    openSession.mockClear()
  })

  it('finds places on the person’s own map, with their folder and status', async () => {
    get.mockResolvedValue({ matches: [PRTG, APPROVAL], total_visible: 9 } as never)
    mount()
    await search('prtg sunucu')
    await waitFor(() => expect(get).toHaveBeenCalledWith('/api/v1/access/my/destinations?q=prtg%20sunucu'))
    expect(await screen.findByText('PRTG Server 1')).toBeInTheDocument()
    expect(screen.getByText('Servers / Türk Telekom')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Connect to PRTG Server 1' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Request access to Approval Server' })).toBeInTheDocument()
  })

  it('says plainly when nothing matches, the same way for anything it cannot see', async () => {
    get.mockResolvedValue({ matches: [], total_visible: 9 } as never)
    mount()
    await search('secret server')
    expect(await screen.findByText(/could not find a place by that name/i)).toBeInTheDocument()
  })

  it('opens a ready place through its card, sending the card with the click', async () => {
    get.mockResolvedValue({ matches: [PRTG], total_visible: 1 } as never)
    post.mockImplementation(async (url: string) => {
      if (url === '/api/v1/access/my/assist/cards') {
        return { cards: [{ intent_id: 'i-1', kind: 'connect', target_id: 'pam:e1', name: 'PRTG Server 1', what: 'remote_desktop', group: [], action: { method: 'POST', path: '/api/v1/access/pam/entries/e1/connect' }, expires_at: '' }] } as never
      }
      return { launch_type: 'guacamole', connect_url: 'https://x/guac' } as never
    })
    mount()
    await search('prtg')
    await userEvent.click(await screen.findByRole('button', { name: 'Connect to PRTG Server 1' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/pam/entries/e1/connect', {},
      { headers: { 'X-Assist-Intent': 'i-1' } }))
    expect(post).toHaveBeenCalledWith('/api/v1/access/my/assist/cards', { target: 'pam:e1', kind: 'connect' })
    await waitFor(() => expect(openSession).toHaveBeenCalledWith(expect.objectContaining({ connect_url: 'https://x/guac' }), 'PRTG Server 1'))
  })

  it('without shown cards (observe) still opens a privileged entry with a plain click', async () => {
    get.mockResolvedValue({ matches: [PRTG], total_visible: 1 } as never)
    post.mockImplementation(async (url: string) => {
      if (url === '/api/v1/access/my/assist/cards') return { cards: [], observe: true } as never
      return { launch_type: 'guacamole', connect_url: 'https://x/guac' } as never
    })
    mount()
    await search('prtg')
    await userEvent.click(await screen.findByRole('button', { name: 'Connect to PRTG Server 1' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/pam/entries/e1/connect', {}, undefined))
  })

  it('sends an access request through its card', async () => {
    get.mockResolvedValue({ matches: [APPROVAL], total_visible: 1 } as never)
    post.mockImplementation(async (url: string) => {
      if (url === '/api/v1/access/my/assist/cards') {
        return { cards: [{ intent_id: 'i-2', kind: 'request_access', target_id: 'pam:e2', name: 'Approval Server', what: 'remote_desktop', group: [], action: { method: 'POST', path: '/api/v1/access/pam/entries/e2/request' }, expires_at: '' }] } as never
      }
      return { request_id: 'r1' } as never
    })
    mount()
    await search('approval')
    await userEvent.click(await screen.findByRole('button', { name: 'Request access to Approval Server' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/pam/entries/e2/request',
      expect.objectContaining({ reason: expect.any(String) }), { headers: { 'X-Assist-Intent': 'i-2' } }))
    expect(await screen.findByText(/request was sent/i)).toBeInTheDocument()
  })

  it('walks the ladder for a place and names the first rung that fails', async () => {
    get.mockResolvedValue({ matches: [PRTG], total_visible: 1 } as never)
    post.mockResolvedValue({
      target: { id: 'pam:e1', name: 'PRTG Server 1' },
      first_failing_stage: 'service',
      verdict: {
        healthy: false,
        causes: [{ code: 'CREDENTIAL_MISSING', source: 'server', fixes: [] }],
        ladder: [
          { stage: 'network', state: 'pass', causes: [] },
          { stage: 'agent', state: 'pass', causes: [] },
          { stage: 'tunnel', state: 'advisory', causes: ['TUNNEL_DOWN'] },
          { stage: 'device_trust', state: 'pass', causes: [] },
          { stage: 'person', state: 'pass', causes: [] },
          { stage: 'entitlement', state: 'pass', causes: [] },
          { stage: 'service', state: 'fail', causes: ['CREDENTIAL_MISSING'] },
        ],
      },
    } as never)
    mount()
    await search('prtg')
    await userEvent.click(await screen.findByRole('button', { name: 'Why? PRTG Server 1' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/my/diagnose/target', { target: 'pam:e1' }))
    const ladder = await screen.findByRole('list', { name: 'Checks for PRTG Server 1' })
    expect(ladder).toHaveTextContent('Network')
    expect(screen.getByLabelText('The server: fails')).toBeInTheDocument()
    expect(screen.getByLabelText('Tunnel: worth fixing, not in the way')).toBeInTheDocument()
    // The first failing rung's cause, in words, not as a code.
    expect(screen.queryByText('CREDENTIAL_MISSING')).not.toBeInTheDocument()
  })

  it('summarises a folder: the device once, then each place', async () => {
    get.mockResolvedValue({ matches: [], groups: [{ path: ['Servers'], count: 3, ready: 2 }], total_visible: 3 } as never)
    post.mockResolvedValue({
      group: { path: ['Servers'], count: 3, ready: 2, truncated: false },
      device: { ladder: [{ stage: 'network', state: 'pass', causes: [] }] },
      targets: [
        { id: 'pam:a', name: 'A', first_failing_stage: '', causes: [] },
        { id: 'pam:b', name: 'B', first_failing_stage: 'service', causes: ['TARGET_PORT_CLOSED'] },
      ],
    } as never)
    mount()
    await search('servers')
    expect(await screen.findByText('Servers')).toBeInTheDocument()
    expect(screen.getByText('2 of 3 ready')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Check every place in Servers' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/my/diagnose/target', { group: ['Servers'] }))
    expect(await screen.findByText('1 place opens')).toBeInTheDocument()
    expect(screen.getByText('B')).toBeInTheDocument()
  })

  it('a card that expired between offer and click asks the person to try again', async () => {
    get.mockResolvedValue({ matches: [PRTG], total_visible: 1 } as never)
    post.mockImplementation(async (url: string) => {
      if (url === '/api/v1/access/my/assist/cards') {
        return { cards: [{ intent_id: 'i-3', kind: 'connect', target_id: 'pam:e1', name: 'PRTG Server 1', what: 'remote_desktop', group: [], action: { method: 'POST', path: '/api/v1/access/pam/entries/e1/connect' }, expires_at: '' }] } as never
      }
      throw Object.assign(new Error('conflict'), { response: { status: 409, data: { code: 'assist_intent_invalid' } } })
    })
    mount()
    await search('prtg')
    await userEvent.click(await screen.findByRole('button', { name: 'Connect to PRTG Server 1' }))
    expect(await screen.findByText(/no longer valid/i)).toBeInTheDocument()
  })

  it('never opens an address that is not http or https', async () => {
    const open = vi.spyOn(window, 'open').mockImplementation(() => null)
    get.mockResolvedValue({ matches: [{ ...PRTG, id: 'link:1', name: 'Bad link', reach: 'url' }], total_visible: 1 } as never)
    post.mockResolvedValue({ cards: [{ intent_id: 'i-4', kind: 'connect', target_id: 'link:1', name: 'Bad link', what: 'link', group: [], action: { method: 'GET', url: 'javascript:alert(1)' }, expires_at: '' }] } as never)
    mount()
    await search('bad')
    await userEvent.click(await screen.findByRole('button', { name: 'Connect to Bad link' }))
    expect(await screen.findByText(/cannot be opened from here/i)).toBeInTheDocument()
    expect(open).not.toHaveBeenCalled()
    open.mockRestore()
  })

  it('when nothing is found, asks IT for the application in the person’s own words', async () => {
    get.mockResolvedValue({ matches: [], total_visible: 3 } as never)
    post.mockResolvedValue({ status: 'received' } as never)
    mount()
    await search('bordro')
    await userEvent.click(await screen.findByRole('button', { name: 'Ask IT for it' }))
    expect(screen.getByLabelText('Application name')).toHaveValue('bordro')
    await userEvent.type(screen.getByLabelText('Why you need it'), 'payslips')
    await userEvent.click(screen.getByRole('button', { name: 'Send the request' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/access/my/app-requests',
      { name: 'bordro', url: '', reason: 'payslips' }))
    expect(await screen.findByText(/IT has your request/i)).toBeInTheDocument()
  })

  it('is ready to type into when opened from the tray', () => {
    mount(true)
    expect(screen.getByLabelText('Where do you want to go?')).toHaveFocus()
  })
})
