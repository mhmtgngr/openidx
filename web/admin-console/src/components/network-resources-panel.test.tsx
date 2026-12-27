import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    put: vi.fn(() => Promise.resolve({})),
    post: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
  },
}))

vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}))

import { NetworkResourcesPanel } from './network-resources-panel'
import { draftFromTarget, targetFromDraft, formatPorts, EMPTY_DRAFT } from '../lib/network-target'
import { api } from '../lib/api'

function wrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
}

const resource = {
  id: 'app-1',
  name: 'File servers',
  description: '',
  enabled: true,
  service_name: 'openidx-net-app-1',
  sync_status: 'synced',
  target: {
    hosts: ['fs1.corp.example'],
    cidrs: ['10.0.0.0/16'],
    dns_names: [],
    port_ranges: [{ low: 445, high: 445 }],
    protocols: ['tcp'],
  },
}

describe('network target draft', () => {
  it('turns the form into a target', () => {
    const { target, error } = targetFromDraft({
      ...EMPTY_DRAFT,
      hosts: 'fs1.corp.example, fs2.corp.example',
      cidrs: '10.0.0.0/16\n192.168.0.0/16',
      ports: '445, 8000-8100',
      udp: false,
    })
    expect(error).toBeUndefined()
    expect(target).toEqual({
      hosts: ['fs1.corp.example', 'fs2.corp.example'],
      cidrs: ['10.0.0.0/16', '192.168.0.0/16'],
      dns_names: [],
      port_ranges: [{ low: 445, high: 445 }, { low: 8000, high: 8100 }],
      protocols: ['tcp'],
      forward_address: undefined,
      forward_port: undefined,
    })
  })

  it('refuses what a typo makes obvious', () => {
    expect(targetFromDraft(EMPTY_DRAFT).error).toBe('needAddress')
    expect(targetFromDraft({ ...EMPTY_DRAFT, hosts: 'a', ports: '70000' }).error).toBe('badPort')
    expect(targetFromDraft({ ...EMPTY_DRAFT, hosts: 'a', ports: '90-80' }).error).toBe('badPort')
    expect(targetFromDraft({ ...EMPTY_DRAFT, hosts: 'a', tcp: false, udp: false }).error).toBe('needProtocol')
    expect(targetFromDraft({ ...EMPTY_DRAFT, hosts: 'a', forward_port: '0' }).error).toBe('badPort')
  })

  it('round-trips a stored target, with every port shown as empty', () => {
    expect(formatPorts([{ low: 1, high: 65535 }])).toBe('')
    const d = draftFromTarget(resource.target)
    expect(d.ports).toBe('445')
    expect(d.tcp).toBe(true)
    expect(d.udp).toBe(false)
    expect(targetFromDraft(d).target?.cidrs).toEqual(['10.0.0.0/16'])
  })
})

describe('NetworkResourcesPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.endsWith('/network-resources')) return Promise.resolve({ resources: [resource], total: 1 })
      if (url.endsWith('/network-policy')) {
        return Promise.resolve({ always_on: false, tunnel_scope: 'tagged', tunnel_tags: ['eng'], split_tunnel: true, block_direct_corporate_cidrs: false })
      }
      if (url.endsWith('/agents')) return Promise.resolve([{ tags: ['eng', 'laptops'] }, { tags: null }])
      return Promise.resolve([])
    })
  })

  it('lists the resources with what they cover and the network policy', async () => {
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    expect(await screen.findByText('File servers')).toBeInTheDocument()
    expect(screen.getByText('fs1.corp.example, 10.0.0.0/16')).toBeInTheDocument()
    expect(screen.getByText('445 · TCP')).toBeInTheDocument()
    expect(screen.getByText('Synced')).toBeInTheDocument()
    expect(await screen.findByText('Network policy')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Split tunnel' })).toBeChecked())
    expect(screen.getByRole('radio', { name: 'Devices with these tags' })).toBeChecked()
  })

  it('creates a resource with its network target', async () => {
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    fireEvent.click(await screen.findByRole('button', { name: /Add network resource/ }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Lab' } })
    fireEvent.change(screen.getByLabelText('CIDRs'), { target: { value: '172.16.0.0/16' } })
    fireEvent.change(screen.getByLabelText('Ports'), { target: { value: '22' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.post).toHaveBeenCalled())
    const [url, body] = vi.mocked(api.post).mock.calls[0]
    expect(url).toBe('/api/v1/access/network-resources')
    expect(body).toMatchObject({
      name: 'Lab',
      target: { cidrs: ['172.16.0.0/16'], port_ranges: [{ low: 22, high: 22 }], protocols: ['tcp', 'udp'] },
    })
  })

  it('says what is wrong instead of saving a target with no address', async () => {
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    fireEvent.click(await screen.findByRole('button', { name: /Add network resource/ }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Empty' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('at least one host')
    expect(api.post).not.toHaveBeenCalled()
  })

  it('saves an edited target with PUT', async () => {
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    fireEvent.click(await screen.findByRole('button', { name: 'Edit target' }))
    fireEvent.change(screen.getByLabelText('Ports'), { target: { value: '445, 139' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.put).toHaveBeenCalled())
    const [url, body] = vi.mocked(api.put).mock.calls[0]
    expect(url).toBe('/api/v1/access/resources/app-1/network-target')
    expect(body).toMatchObject({ port_ranges: [{ low: 445, high: 445 }, { low: 139, high: 139 }] })
  })

  it('shows how far the policy has reached and what devices cannot enforce', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.endsWith('/network-resources')) return Promise.resolve({ resources: [resource], total: 1 })
      if (url.endsWith('/network-policy')) {
        return Promise.resolve({
          always_on: true, split_tunnel: false, block_direct_corporate_cidrs: true,
          version: '0123456789abcdef', devices: { applied: 3, applied_with_gaps: 4, pending: 1, unreported: 2 },
        })
      }
      return Promise.resolve([])
    })
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    expect(await screen.findByTestId('np-rollout')).toHaveTextContent(
      'Applied on 3 devices · in part on 4 · pending on 1 · 2 not reporting a tunnel',
    )
    expect(screen.getByTestId('np-rollout')).toHaveTextContent('0123456789abcdef')
    expect(screen.getByTestId('np-full-tunnel-gap')).toBeInTheDocument()
    expect(screen.getByTestId('np-block-scope')).toHaveTextContent('Linux')
  })

  it('says who answers the names of tunneled applications, tunnel by default', async () => {
    vi.mocked(api.put).mockResolvedValue({ always_on: false, tunnel_scope: 'tagged', tunnel_tags: ['eng'], split_tunnel: true, block_direct_corporate_cidrs: false, name_resolution: 'agent' })
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    // The policy answer above names no name_resolution: it is the tunnel.
    expect(await screen.findByRole('radio', { name: /The tunnel \(default\)/ })).toBeChecked()
    const agent = screen.getByRole('radio', { name: /The agent, with a pinned address/ })
    expect(agent).not.toBeChecked()
    fireEvent.click(agent)
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/v1/access/network-policy', { name_resolution: 'agent' }),
    )
  })

  it('shows the pin the server gave a resource, beside what it covers', async () => {
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.endsWith('/network-resources')) {
        return Promise.resolve({ resources: [{ ...resource, target: { ...resource.target, pin_ip: '100.127.0.10' } }], total: 1 })
      }
      if (url.endsWith('/network-policy')) {
        return Promise.resolve({ always_on: false, tunnel_scope: 'tagged', tunnel_tags: [], split_tunnel: true, block_direct_corporate_cidrs: false, name_resolution: 'agent' })
      }
      return Promise.resolve([])
    })
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    expect(await screen.findByText('fs1.corp.example, 10.0.0.0/16 (100.127.0.10)')).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: /The agent, with a pinned address/ })).toBeChecked()
  })

  it('sets who the tunnel turns on for', async () => {
    vi.mocked(api.put).mockResolvedValue({ always_on: true, tunnel_scope: 'all', tunnel_tags: [], split_tunnel: true, block_direct_corporate_cidrs: false })
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    expect(await screen.findByRole('radio', { name: 'Devices with these tags' })).toBeChecked()
    const laptops = await screen.findByRole('checkbox', { name: 'laptops' })
    expect(screen.getByRole('checkbox', { name: 'eng' })).toBeChecked()
    fireEvent.click(laptops)
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/v1/access/network-policy', { tunnel_tags: ['eng', 'laptops'] }),
    )
    fireEvent.click(await screen.findByRole('radio', { name: 'Nobody' }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/v1/access/network-policy', { tunnel_scope: 'off' }),
    )
  })
  it('opens the publish dialog from the button', async () => {
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    fireEvent.click(await screen.findByRole('button', { name: 'Publish an app' }))
    expect(await screen.findByLabelText('Address')).toBeInTheDocument()
  })

  it('opens the publish dialog straight away on ?publish=1', async () => {
    window.history.pushState({}, '', '/ziti-network?tab=network-resources&publish=1')
    try {
      render(<NetworkResourcesPanel />, { wrapper: wrapper() })
      expect(await screen.findByLabelText('Address')).toBeInTheDocument()
    } finally {
      window.history.pushState({}, '', '/')
    }
  })

  it('keeps the dialog closed without it', async () => {
    render(<NetworkResourcesPanel />, { wrapper: wrapper() })
    await screen.findByRole('button', { name: 'Publish an app' })
    expect(screen.queryByLabelText('Address')).toBeNull()
  })
})
