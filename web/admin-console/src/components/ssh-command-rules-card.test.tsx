import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    pam: {
      listCommandRules: vi.fn(),
      createCommandRule: vi.fn(),
      updateCommandRule: vi.fn(),
      deleteCommandRule: vi.fn(),
      testCommandRules: vi.fn(),
      listEntries: vi.fn(),
      listFolders: vi.fn(),
    },
  },
}))
vi.mock('../hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }))

import { SshCommandRulesCard } from './ssh-command-rules-card'
import { api } from '../lib/api'

const pam = api.pam as unknown as Record<string, ReturnType<typeof vi.fn>>

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}><SshCommandRulesCard /></QueryClientProvider>)
}

describe('SshCommandRulesCard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    pam.listCommandRules.mockResolvedValue({
      rules: [{ id: 'r1', name: 'no reboot', scope_type: 'all', scope_value: '', subject_type: '', subject_value: '',
        match_type: 'prefix', pattern: 'reboot', action: 'block', priority: 10, enabled: true }],
      enforced_on: { browser_terminal: true, guacamole: false, guacamole_ziti: false },
    })
    pam.listEntries.mockResolvedValue({ entries: [] })
    pam.createCommandRule.mockResolvedValue({ id: 'r2' })
  })

  it('lists the rules and says where a launch is refused', async () => {
    renderCard()
    expect(await screen.findByText('no reboot')).toBeInTheDocument()
    expect(screen.getByTestId('enforced-guacamole').textContent).toContain('refused')
    expect(screen.getByTestId('enforced-browser_terminal').textContent).not.toContain('refused')
  })

  it('says it could not load instead of showing no rules', async () => {
    pam.listCommandRules.mockRejectedValue(new Error('down'))
    renderCard()
    expect(await screen.findByRole('alert')).toHaveTextContent('could not be loaded')
    expect(screen.queryByText(/Every command runs/)).not.toBeInTheDocument()
  })

  it('creates a rule', async () => {
    renderCard()
    fireEvent.click(await screen.findByText('Add rule'))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'approve restarts' } })
    fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'require_approval' } })
    fireEvent.change(screen.getByLabelText('Pattern'), { target: { value: 'systemctl restart' } })
    fireEvent.click(screen.getByText('Save rule'))
    await waitFor(() => expect(pam.createCommandRule).toHaveBeenCalledWith(expect.objectContaining({
      name: 'approve restarts', action: 'require_approval', pattern: 'systemctl restart', scope_type: 'all',
    })))
  })

  it('shows what the server says about a tested command, match or not', async () => {
    pam.testCommandRules.mockResolvedValueOnce({ action: 'block', rule_name: 'no reboot', matched_command: 'reboot', rules_considered: 1 })
    pam.testCommandRules.mockResolvedValueOnce({ action: '', rule_name: '', matched_command: '', rules_considered: 1 })
    renderCard()
    const box = await screen.findByLabelText('Command line')
    fireEvent.change(box, { target: { value: 'sudo reboot' } })
    fireEvent.click(screen.getByText('Test'))
    expect(await screen.findByRole('status')).toHaveTextContent('Block by rule no reboot: reboot')
    expect(pam.testCommandRules).toHaveBeenCalledWith({ command: 'sudo reboot', entry_id: undefined })
    fireEvent.change(box, { target: { value: 'ls' } })
    fireEvent.click(screen.getByText('Test'))
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('would run'))
  })
})
