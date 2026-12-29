import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { NetworkPathPage, type PathResponse } from './network-path'
import { api } from '../lib/api'

vi.mock('../lib/api', () => ({ api: { get: vi.fn() } }))

const hops = (terminator: PathResponse['hops'][number]): PathResponse => ({
  application: { id: 'app-1', name: 'Finance share' },
  subject: { type: 'device', id: 'agent-1', name: 'laptop' },
  first_failing: terminator.status === 'fail' ? 'terminator' : '',
  hops: [
    { id: 'identity', status: 'ok', code: 'identity_valid' },
    terminator,
    { id: 'target', status: 'unknown', code: 'target_not_observable' },
  ],
})

function mount(trace: PathResponse | Error, coverage: unknown = { applications: [], total: 1, unchecked: 0 }) {
  vi.mocked(api.get).mockImplementation((url: string) => {
    if (url.includes('router-coverage')) return Promise.resolve(coverage)
    if (url.startsWith('/api/v1/access/network-path?')) {
      return trace instanceof Error ? Promise.reject(trace) : Promise.resolve(trace)
    }
    return Promise.resolve([])
  })
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={['/network-path?device=agent-1&app=app-1']}>
        <NetworkPathPage />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('NetworkPathPage', () => {
  beforeEach(() => {
    vi.mocked(api.get).mockReset()
  })

  it('names the first failing hop and what to do about it', async () => {
    mount(hops({ id: 'terminator', status: 'fail', code: 'no_terminator', count: 0, total: 0 }))
    expect(await screen.findByTestId('path-summary')).toHaveTextContent('First failing hop: The service is being served')
    expect(screen.getByTestId('path-hop-terminator')).toHaveTextContent('it has no terminator')
    expect(screen.getByTestId('path-hop-terminator')).toHaveTextContent('What to do')
    expect(screen.getByTestId('path-hop-identity')).not.toHaveTextContent('What to do')
    expect(api.get).toHaveBeenCalledWith('/api/v1/access/network-path?app=app-1&device=agent-1')
  })

  it('does not call a path with an unchecked hop working', async () => {
    mount(hops({ id: 'terminator', status: 'ok', code: 'terminator_present', count: 1, total: 2 }))
    expect(await screen.findByTestId('path-summary')).toHaveTextContent('1 could not be checked')
    expect(screen.getByTestId('path-hop-target')).toHaveTextContent('Unknown')
    expect(screen.queryByText('Every hop is in place')).not.toBeInTheDocument()
  })

  it('says which device a person is traced through', async () => {
    const trace = hops({ id: 'terminator', status: 'ok', code: 'terminator_present', count: 1, total: 1 })
    mount({ ...trace, subject: { type: 'user', id: 'u', name: 'ada', via: 'device', via_name: 'laptop-7' } })
    expect(await screen.findByTestId('path-via')).toHaveTextContent('laptop-7')
  })

  it('offers every application, not the first page', async () => {
    const page = (from: number, n: number) =>
      Array.from({ length: n }, (_, i) => ({ id: `a-${from + i}`, name: `App ${from + i}` }))
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('router-coverage')) return Promise.resolve({ applications: [], total: 0, unchecked: 0 })
      if (url === '/api/v1/applications?limit=100&offset=0') return Promise.resolve(page(0, 100))
      if (url === '/api/v1/applications?limit=100&offset=100') return Promise.resolve(page(100, 3))
      return Promise.resolve([])
    })
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter initialEntries={['/network-path?app=a-102']}>
          <NetworkPathPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByTestId('path-app')).toHaveTextContent('App 102')
  })

  it('says a trace that failed to load failed', async () => {
    mount(new Error('boom'))
    expect(await screen.findByText(/the path/)).toBeInTheDocument()
    expect(screen.queryByTestId('path-summary')).not.toBeInTheDocument()
  })

  it('warns about applications one router or none can carry, and is silent otherwise', async () => {
    mount(hops({ id: 'terminator', status: 'ok', code: 'terminator_present', count: 1, total: 1 }), {
      applications: [
        { application_id: 'a', name: 'Payroll', routers_online: 1 },
        { application_id: 'b', name: 'Archive', routers_online: 0 },
      ],
      total: 3,
      unchecked: 0,
    })
    const warning = await screen.findByTestId('router-coverage-warning')
    expect(warning).toHaveTextContent('Payroll: depends on one router')
    expect(warning).toHaveTextContent('Archive: no online router serves it')
  })

  it('shows no warning when every application has two routers', async () => {
    mount(hops({ id: 'terminator', status: 'ok', code: 'terminator_present', count: 1, total: 1 }))
    await screen.findByTestId('path-summary')
    expect(screen.queryByTestId('router-coverage-warning')).not.toBeInTheDocument()
  })
})
