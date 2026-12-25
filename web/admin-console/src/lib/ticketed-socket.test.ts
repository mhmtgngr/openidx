import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { TicketedSocket } from './ticketed-socket'
import { api } from './api'

class FakeSocket {
  static CONNECTING = 0
  static OPEN = 1
  static CLOSED = 3
  static made: FakeSocket[] = []
  readyState = 0
  binaryType = 'blob'
  onopen: ((e: Event) => void) | null = null
  onmessage: ((e: MessageEvent) => void) | null = null
  onerror: ((e: Event) => void) | null = null
  onclose: ((e: CloseEvent) => void) | null = null
  send = vi.fn()
  close = vi.fn()
  constructor(public url: string, public protocols: string[]) {
    FakeSocket.made.push(this)
  }
}

describe('TicketedSocket', () => {
  beforeEach(() => {
    FakeSocket.made = []
    vi.stubGlobal('WebSocket', FakeSocket)
  })
  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('resolves a path against the page', async () => {
    const post = vi.spyOn(api, 'post').mockResolvedValue({ ticket: 't-0' })
    new TicketedSocket('/api/v1/access/remote-support/sessions/s1/ws?view=1')
    await vi.waitFor(() => expect(FakeSocket.made).toHaveLength(1))
    expect(post).toHaveBeenCalledWith('/api/v1/access/ws-tickets', { path: '/api/v1/access/remote-support/sessions/s1/ws' })
    expect(FakeSocket.made[0].url).toBe(
      `${window.location.origin.replace(/^http/, 'ws')}/api/v1/access/remote-support/sessions/s1/ws?view=1`,
    )
  })

  it('offers a ticket for the path it opens, and nothing else', async () => {
    const post = vi.spyOn(api, 'post').mockResolvedValue({ ticket: 't-1' })
    const socket = new TicketedSocket('wss://idp.test/api/v1/access/pam/entries/e1/ws?proto=ssh')
    socket.binaryType = 'arraybuffer'
    const opened = vi.fn()
    socket.onopen = opened
    expect(socket.readyState).toBe(0)
    await vi.waitFor(() => expect(FakeSocket.made).toHaveLength(1))

    expect(post).toHaveBeenCalledWith('/api/v1/access/ws-tickets', { path: '/api/v1/access/pam/entries/e1/ws' })
    const [real] = FakeSocket.made
    expect(real.url).toBe('wss://idp.test/api/v1/access/pam/entries/e1/ws?proto=ssh')
    expect(real.protocols).toEqual(['ticket.t-1'])
    expect(real.binaryType).toBe('arraybuffer')
    real.onopen!(new Event('open'))
    expect(opened).toHaveBeenCalledOnce()
    socket.send('x')
    expect(real.send).toHaveBeenCalledWith('x')
    socket.close(1000, 'done')
    expect(real.close).toHaveBeenCalledWith(1000, 'done')
  })

  it('asks the audit service for the audit stream', async () => {
    const post = vi.spyOn(api, 'post').mockResolvedValue({ ticket: 't-2' })
    new TicketedSocket('wss://idp.test/api/v1/audit/stream')
    await vi.waitFor(() => expect(FakeSocket.made).toHaveLength(1))
    expect(post).toHaveBeenCalledWith('/api/v1/audit/stream/ticket', { path: '/api/v1/audit/stream' })
  })

  it('reads as a failed connection when the ticket is refused', async () => {
    vi.spyOn(api, 'post').mockRejectedValue(new Error('403'))
    const socket = new TicketedSocket('wss://idp.test/api/v1/audit/stream')
    const failed = vi.fn()
    const closed = vi.fn()
    socket.onerror = failed
    socket.onclose = closed
    await vi.waitFor(() => expect(closed).toHaveBeenCalledOnce())
    expect(closed.mock.calls[0][0].code).toBe(1006)
    expect(failed).toHaveBeenCalledOnce()
    expect(socket.readyState).toBe(3)
    expect(FakeSocket.made).toHaveLength(0)
  })

  it('opens nothing when closed before the ticket arrives', async () => {
    let answer: (v: { ticket: string }) => void = () => {}
    vi.spyOn(api, 'post').mockReturnValue(new Promise((resolve) => { answer = resolve }))
    const socket = new TicketedSocket('wss://idp.test/api/v1/audit/stream')
    socket.close()
    answer({ ticket: 't-3' })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(FakeSocket.made).toHaveLength(0)
    expect(socket.readyState).toBe(3)
  })
})
