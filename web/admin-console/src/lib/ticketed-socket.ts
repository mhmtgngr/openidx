import { api, baseURL } from './api'

/** Where a service hands out tickets for the sockets under a path. */
function ticketEndpoint(path: string): string {
  return path.startsWith('/api/v1/audit/') ? '/api/v1/audit/stream/ticket' : '/api/v1/access/ws-tickets'
}

/** The ws(s):// address of an API path. */
export function socketURL(path: string): string {
  return new URL(path, baseURL || window.location.origin).toString().replace(/^http/, 'ws')
}

/**
 * A WebSocket authenticated by a one-use ticket.
 *
 * A browser cannot set an Authorization header on a WebSocket. This asks the
 * API for a ticket over an ordinary request and offers it as the subprotocol,
 * so the access token never appears in a handshake. The server spends the
 * ticket: to reconnect, make a new TicketedSocket.
 *
 * It takes handlers from the moment it is made, like a WebSocket. A refused
 * ticket reads as a connection that failed: onerror, then onclose with 1006.
 */
export class TicketedSocket {
  binaryType: BinaryType = 'blob'
  onopen: ((event: Event) => void) | null = null
  onmessage: ((event: MessageEvent) => void) | null = null
  onerror: ((event: Event) => void) | null = null
  onclose: ((event: CloseEvent) => void) | null = null
  private socket: WebSocket | null = null
  private closed = false

  constructor(url: string) {
    void this.connect(url)
  }

  get readyState(): number {
    if (this.socket) return this.socket.readyState
    return this.closed ? WebSocket.CLOSED : WebSocket.CONNECTING
  }

  send(data: string | ArrayBufferLike | Blob | ArrayBufferView<ArrayBuffer>): void {
    this.socket?.send(data)
  }

  close(code?: number, reason?: string): void {
    this.closed = true
    this.socket?.close(code, reason)
  }

  private async connect(url: string): Promise<void> {
    try {
      // The API gives some sockets as a path, which means this page's host.
      const target = new URL(url, window.location.origin.replace(/^http/, 'ws'))
      const path = target.pathname
      const { ticket } = await api.post<{ ticket: string }>(ticketEndpoint(path), { path })
      if (this.closed) return
      const socket = new WebSocket(target.toString(), [`ticket.${ticket}`])
      socket.binaryType = this.binaryType
      socket.onopen = (e) => this.onopen?.(e)
      socket.onmessage = (e) => this.onmessage?.(e)
      socket.onerror = (e) => this.onerror?.(e)
      socket.onclose = (e) => this.onclose?.(e)
      this.socket = socket
    } catch {
      if (this.closed) return
      this.closed = true
      this.onerror?.(new Event('error'))
      this.onclose?.(new CloseEvent('close', { code: 1006 }))
    }
  }
}
