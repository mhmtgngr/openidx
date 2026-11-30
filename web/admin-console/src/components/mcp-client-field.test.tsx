import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: { put: vi.fn(() => Promise.resolve({})) },
}))
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }))

import { McpClientField } from './mcp-client-field'
import { api } from '../lib/api'

function renderField(current: string | null, scopes: string[] = []) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <McpClientField agentId="agent-1" current={current} scopes={scopes} />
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

  it('lets the organization give an allowed client the operator tools, keeping other scopes', async () => {
    renderField('desktop-assistant', ['custom:x'])
    const read = screen.getByRole('checkbox', { name: /Operator reading/ })
    const propose = screen.getByRole('checkbox', { name: /Operator proposals/ })
    expect(read).not.toBeChecked()
    expect(propose).toBeDisabled()
    fireEvent.click(read)
    await waitFor(() => expect(api.put).toHaveBeenCalledWith('/api/v1/ai-agents/agent-1', { allowed_scopes: ['custom:x', 'operate:read'] }))
  })

  it('takes both operator scopes back when reading is turned off', async () => {
    renderField('desktop-assistant', ['operate:read', 'operate:propose'])
    expect(screen.getByRole('checkbox', { name: /Operator proposals/ })).toBeChecked()
    fireEvent.click(screen.getByRole('checkbox', { name: /Operator reading/ }))
    await waitFor(() => expect(api.put).toHaveBeenCalledWith('/api/v1/ai-agents/agent-1', { allowed_scopes: [] }))
  })

  it('offers no operator scopes before a client is named', () => {
    renderField(null)
    expect(screen.queryByRole('checkbox', { name: /Operator reading/ })).not.toBeInTheDocument()
  })
})
