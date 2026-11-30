import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: { put: vi.fn(() => Promise.resolve({})) },
}))
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }))

import { McpClientField } from './mcp-client-field'
import { api } from '../lib/api'

function renderField(current: string | null) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <McpClientField agentId="agent-1" current={current} />
    </QueryClientProvider>,
  )
}

describe('McpClientField', () => {
  beforeEach(() => vi.clearAllMocks())

  it('says no client is allowed when the agent names none', () => {
    renderField(null)
    expect(screen.getByText('No client may use the MCP endpoint through this agent.')).toBeInTheDocument()
  })

  it('names the client the agent allows, and clears it', async () => {
    renderField('desktop-assistant')
    expect(screen.getByText('desktop-assistant')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Stop allowing' }))
    await waitFor(() => expect(api.put).toHaveBeenCalledWith('/api/v1/ai-agents/agent-1', { oauth_client_id: '' }))
  })

  it('saves the client id typed in', async () => {
    renderField(null)
    fireEvent.change(screen.getByLabelText('OAuth client ID'), { target: { value: '  desktop-assistant ' } })
    fireEvent.click(screen.getByRole('button', { name: 'Allow' }))
    await waitFor(() => expect(api.put).toHaveBeenCalledWith('/api/v1/ai-agents/agent-1', { oauth_client_id: 'desktop-assistant' }))
  })

  it('does not save an empty id', () => {
    renderField(null)
    expect(screen.getByRole('button', { name: 'Allow' })).toBeDisabled()
  })
})
