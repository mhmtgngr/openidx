import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({ api: { get: vi.fn(), post: vi.fn() } }))
vi.mock('../lib/pam-session-handoff', () => ({ openPamSessionWindow: vi.fn(() => true) }))

import { ConnectAssistant } from './connect-assistant'
import { RECHECK_LIMIT_MS, RECHECK_POLL_MS } from '../lib/wait-for-report'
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
  describe('check the device again from a place', () => {
    const T0 = '2026-12-01T10:00:00Z'
    const T1 = '2026-12-01T10:00:30Z'
    const rungs = (trust: 'pass' | 'fail') => [
      { stage: 'network', state: 'pass', causes: [] },
      { stage: 'device_trust', state: trust, causes: trust === 'fail' ? ['POSTURE_FAIL'] : [] },
      { stage: 'service', state: trust === 'fail' ? 'skipped' : 'pass', causes: [] },
    ]
    const place = (trust: 'pass' | 'fail', at: string, extra: Record<string, unknown> = {}) => ({
      target: { id: 'pam:e1', name: 'PRTG Server 1' },
      first_failing_stage: trust === 'fail' ? 'device_trust' : '',
      agent_id: 'agent-1',
      device_name: 'ADA-LAPTOP',
      reported_at: at,
      verdict: {
        healthy: trust === 'pass',
        causes: trust === 'fail' ? [{ code: 'POSTURE_FAIL', source: 'server', fixes: [] }] : [],
        ladder: rungs(trust),
      },
      ...extra,
    })
    const tick = async (ms: number) => {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(ms)
      })
    }
    const why = async (answer: unknown) => {
      get.mockResolvedValue({ matches: [PRTG], total_visible: 1 } as never)
      post.mockResolvedValueOnce(answer as never)
      mount()
      fireEvent.change(screen.getByLabelText('Where do you want to go?'), { target: { value: 'prtg' } })
      fireEvent.click(screen.getByRole('button', { name: 'Find' }))
      await tick(0)
      fireEvent.click(screen.getByRole('button', { name: 'Why? PRTG Server 1' }))
      await tick(0)
    }
    const targetCalls = () => post.mock.calls.filter(([url]) => url === '/api/v1/access/my/diagnose/target').length

    beforeEach(() => {
      vi.useFakeTimers()
    })
    afterEach(() => {
      vi.useRealTimers()
    })

    it('offers it, naming the device, only when the device failed a security check', async () => {
      await why(place('fail', T0))
      expect(screen.getByRole('button', { name: 'Check ADA-LAPTOP again' })).toBeInTheDocument()
    })

    it('says "my device" when the device has no name', async () => {
      await why(place('fail', T0, { device_name: undefined }))
      expect(screen.getByRole('button', { name: 'Check my device again' })).toBeInTheDocument()
    })

    it('is not offered for a cause a re-check does not fix', async () => {
      await why({
        ...place('pass', T0),
        first_failing_stage: 'service',
        verdict: { healthy: false, causes: [{ code: 'CREDENTIAL_MISSING', source: 'server', fixes: [] }], ladder: [{ stage: 'service', state: 'fail', causes: ['CREDENTIAL_MISSING'] }] },
      })
      expect(screen.queryByRole('button', { name: /again$/ })).not.toBeInTheDocument()
    })

    it('waits for the device’s next report and shows the ladder from it', async () => {
      await why(place('fail', T0))
      post.mockResolvedValueOnce(place('fail', T0) as never).mockResolvedValueOnce(place('pass', T1) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Check ADA-LAPTOP again' }))
      await tick(RECHECK_POLL_MS)
      expect(post).toHaveBeenLastCalledWith('/api/v1/access/my/diagnose/target', { target: 'pam:e1', agent_id: 'agent-1' })
      expect(screen.getByText(/being checked again/)).toBeInTheDocument()
      expect(screen.getByLabelText('Device trust: fails')).toBeInTheDocument()
      await tick(RECHECK_POLL_MS)
      expect(screen.getByLabelText('Device trust: passes')).toBeInTheDocument()
      expect(screen.queryByText(/being checked again/)).not.toBeInTheDocument()
      const calls = targetCalls()
      await tick(RECHECK_POLL_MS * 4)
      expect(targetCalls()).toBe(calls)
    })

    it('gives up after a minute and says the device has not reported', async () => {
      await why(place('fail', T0))
      post.mockResolvedValue(place('fail', T0) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Check ADA-LAPTOP again' }))
      await tick(RECHECK_LIMIT_MS + RECHECK_POLL_MS)
      expect(screen.getByText(/has not reported yet/)).toBeInTheDocument()
      const calls = targetCalls()
      await tick(RECHECK_POLL_MS * 4)
      expect(targetCalls()).toBe(calls)
    })

    it('asking "Why?" again ends the wait', async () => {
      await why(place('fail', T0))
      post.mockResolvedValue(place('fail', T0) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Check ADA-LAPTOP again' }))
      fireEvent.click(screen.getByRole('button', { name: 'Why? PRTG Server 1' }))
      await tick(0)
      const calls = targetCalls()
      await tick(RECHECK_POLL_MS * 4)
      expect(targetCalls()).toBe(calls)
      expect(screen.queryByText(/being checked again/)).not.toBeInTheDocument()
    })

    it('for a folder, checks the device again and shows its rungs from the new report', async () => {
      get.mockResolvedValue({ matches: [], groups: [{ path: ['Servers'], count: 1, ready: 0 }], total_visible: 1 } as never)
      const folder = (trust: 'pass' | 'fail', at: string) => ({
        group: { path: ['Servers'], count: 1, ready: 0, truncated: false },
        device: { ladder: rungs(trust).slice(0, 2), agent_id: 'agent-1', device_name: 'ADA-LAPTOP', reported_at: at },
        targets: [],
      })
      post.mockResolvedValueOnce(folder('fail', T0) as never).mockResolvedValueOnce(folder('pass', T1) as never)
      mount()
      fireEvent.change(screen.getByLabelText('Where do you want to go?'), { target: { value: 'servers' } })
      fireEvent.click(screen.getByRole('button', { name: 'Find' }))
      await tick(0)
      fireEvent.click(screen.getByRole('button', { name: 'Check every place in Servers' }))
      await tick(0)
      fireEvent.click(screen.getByRole('button', { name: 'Check ADA-LAPTOP again' }))
      await tick(RECHECK_POLL_MS)
      expect(post).toHaveBeenLastCalledWith('/api/v1/access/my/diagnose/target', { group: ['Servers'], agent_id: 'agent-1' })
      expect(screen.getByLabelText('Device trust: passes')).toBeInTheDocument()
    })
  })
})
