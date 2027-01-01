import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    getWithHeaders: vi.fn(),
    patch: vi.fn(() => Promise.resolve({})),
    post: vi.fn(() => Promise.resolve({})),
    put: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
  },
}))

const toast = vi.fn()
vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast }),
}))

import { ReviewDetailPage } from './review-detail'
import { api } from '../lib/api'

const pendingReview = {
  id: 'rv-1',
  name: 'Q2 Access Review',
  description: 'Quarterly access review of admin roles',
  status: 'pending',
  start_date: '2026-04-01T00:00:00Z',
  end_date: '2026-06-30T00:00:00Z',
  created_at: '2026-04-01T00:00:00Z',
}

const items = [
  {
    id: 'it-1',
    user_email: 'alice@example.com',
    resource_name: 'admin role',
    resource_type: 'role',
    decision: 'pending',
    last_used_at: '2026-05-01T00:00:00Z',
  },
  {
    id: 'it-2',
    user_email: 'bob@example.com',
    resource_name: 'database access',
    resource_type: 'group',
    decision: 'approve',
    last_used_at: '2026-05-15T00:00:00Z',
  },
]

function routeGet(url: string) {
  if (url.match(/\/reviews\/rv-1\/items/)) return Promise.resolve(items)
  if (url.match(/\/reviews\/rv-1$/)) return Promise.resolve(pendingReview)
  return Promise.resolve({})
}

// The items endpoint as the service answers it: a page of the matching items,
// and how many match in X-Total-Count.
function serveItems(all: { decision: string }[]) {
  vi.mocked(api.getWithHeaders).mockImplementation(((url: string) => {
    const query = new URL(url, 'http://console.test').searchParams
    const matching = all.filter((i) => !query.get('decision') || i.decision === query.get('decision'))
    const offset = Number(query.get('offset') ?? 0)
    return Promise.resolve({
      data: matching.slice(offset, offset + Number(query.get('limit') ?? 50)),
      headers: { 'x-total-count': String(matching.length) },
    })
  }) as typeof api.getWithHeaders)
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/access-reviews/rv-1']}>
        <Routes>
          <Route path="/access-reviews/:id" element={children} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  )
}

describe('ReviewDetailPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    document.body.innerHTML = ''
    vi.mocked(api.get).mockImplementation((url: string) => routeGet(url) as ReturnType<typeof api.get>)
    serveItems(items)
  })

  it('renders the review heading + description', async () => {
    render(<ReviewDetailPage />, { wrapper: createWrapper() })

    expect(
      await screen.findByRole('heading', { name: 'Q2 Access Review', level: 1 }),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/quarterly access review of admin roles/i),
    ).toBeInTheDocument()
  })

  it('shows the Start Review button when the review is pending', async () => {
    render(<ReviewDetailPage />, { wrapper: createWrapper() })
    await screen.findByText('Q2 Access Review')

    // "Start Review" matches both the visible button and the
    // "Starting..." label variant during pending state.
    expect(
      screen.getAllByRole('button', { name: /start.*review|starting/i })
        .length,
    ).toBeGreaterThan(0)
  })

  it('renders the four summary cards (Status / Period / Progress / Pending)', async () => {
    render(<ReviewDetailPage />, { wrapper: createWrapper() })
    await screen.findByText('Q2 Access Review')

    expect(screen.getByText('Status')).toBeInTheDocument()
    expect(screen.getByText('Review Period')).toBeInTheDocument()
    expect(screen.getByText('Progress')).toBeInTheDocument()
    expect(screen.getByText('Pending Items')).toBeInTheDocument()

    // Progress = 1/2 reviewed.
    expect(await screen.findByText('1/2')).toBeInTheDocument()
  })

  it('offers a decision on a review in progress, and none on one that is over', async () => {
    const open = [{ id: 'it-1', user_id: 'user-0001', resource_name: 'admin role', resource_type: 'role', decision: 'pending' }]
    const show = (status: string) => {
      vi.mocked(api.get).mockImplementation(((() => Promise.resolve({ ...pendingReview, status })) as unknown) as typeof api.get)
      serveItems(open)
      return render(<ReviewDetailPage />, { wrapper: createWrapper() })
    }
    const page = show('in_progress')
    const row = (await screen.findByText('admin role')).closest('tr')!
    expect(row.querySelectorAll('button')).toHaveLength(3)
    screen.getAllByRole('checkbox').forEach((box) => expect(box).toBeEnabled())
    page.unmount()

    for (const status of ['completed', 'expired', 'canceled']) {
      const over = show(status)
      const closed = (await screen.findByText('admin role')).closest('tr')!
      // Only a deadline leaves an item that can no longer be decided.
      expect(closed.textContent?.includes('not decided')).toBe(status === 'expired')
      expect(closed.querySelectorAll('button')).toHaveLength(0)
      screen.getAllByRole('checkbox').forEach((box) => expect(box).toBeDisabled())
      over.unmount()
    }
  })

  it('says why a batch left some items undecided', async () => {
    vi.mocked(api.get).mockImplementation(((() =>
      Promise.resolve({ ...pendingReview, status: 'in_progress' })) as unknown) as typeof api.get)
    const open = [
      { id: 'it-1', user_id: 'user-0001', resource_name: 'admin role', resource_type: 'role', decision: 'pending' },
      { id: 'it-2', user_id: 'user-0002', resource_name: 'database access', resource_type: 'group', decision: 'pending' },
    ]
    serveItems(open)
    vi.mocked(api.post).mockResolvedValueOnce({ count: 1, refused: ['it-1'], refused_reason: 'you cannot review your own access' })
    render(<ReviewDetailPage />, { wrapper: createWrapper() })
    await screen.findByText('admin role')

    fireEvent.click(screen.getAllByRole('checkbox')[0])
    fireEvent.click(screen.getByRole('button', { name: /approve selected/i }))
    fireEvent.click(await screen.findByRole('button', { name: /approve 2 items/i }))

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({
        description: 'Recorded: 1. Not recorded: 1, because you cannot review your own access.',
        variant: 'destructive',
      })),
    )
  })

  it('pages through every item and offers completion only when none is left', async () => {
    const many = Array.from({ length: 51 }, (_, i) => ({
      id: `it-${i}`, user_id: 'user-0001', resource_name: `resource ${i}`, resource_type: 'role',
      decision: i === 50 ? 'pending' : 'approved',
    }))
    vi.mocked(api.get).mockImplementation(((() =>
      Promise.resolve({ ...pendingReview, status: 'in_progress' })) as unknown) as typeof api.get)
    serveItems(many)
    const page = render(<ReviewDetailPage />, { wrapper: createWrapper() })

    // The first page holds only decided items; the last one still waits.
    expect(await screen.findByText('resource 0')).toBeInTheDocument()
    expect(await screen.findByText('50/51')).toBeInTheDocument()
    expect(screen.queryByText('resource 50')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Complete Review' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('resource 50')).toBeInTheDocument()
    page.unmount()

    serveItems(many.map((i) => ({ ...i, decision: 'approved' })))
    render(<ReviewDetailPage />, { wrapper: createWrapper() })
    expect(await screen.findByRole('button', { name: 'Complete Review' })).toBeInTheDocument()
  })

  it('renders the "Review not found" fallback when the review query is empty', async () => {
    // Resolve a defined-but-null payload (a successful "no such review"),
    // not undefined — react-query treats an undefined resolve as an error,
    // which would hit the QueryError branch instead of the not-found fallback.
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.match(/\/reviews\/rv-1\/items/)) return Promise.resolve(items) as ReturnType<typeof api.get>
      return Promise.resolve(null) as ReturnType<typeof api.get>
    })

    render(<ReviewDetailPage />, { wrapper: createWrapper() })

    expect(
      await screen.findByText(/review not found/i),
    ).toBeInTheDocument()
  })
})
