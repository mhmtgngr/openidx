import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(() => Promise.resolve({})),
    put: vi.fn(() => Promise.resolve({})),
    delete: vi.fn(() => Promise.resolve({})),
  },
}))

vi.mock('../hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}))

import { BrowZerNote } from './BrowZerNote'
import { ServiceFeaturePanel } from './ServiceFeaturePanel'
import { RouteFeatureToggles } from './RouteFeatureToggles'
import { api } from '../lib/api'
import { setLanguage } from '../i18n'

// ADR 0005: every surface that lists or edits a route with BrowZer on carries
// the note. These tests pin the three components that show a route's switch,
// and the note's own two sides (shown for a BrowZer route, absent otherwise).
const NOTE_EN =
  'On this path OpenIDX does not decide per request; the kill switch removes only the Ziti sessions, and the Ziti identity when the account is closed.'
const NOTE_TR =
  'Bu yolda OpenIDX istek başına karar vermez; acil kesme yalnızca Ziti oturumlarını, hesap kapatılırsa Ziti kimliğini siler.'

function client() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } })
}

// A route whose BrowZer flag is on in proxy_routes but which has no
// service_features row for BrowZer: the shape a BrowZer route created through
// /ziti/browzer/services/:id/enable has.
function statusWithoutBrowZerRow() {
  return {
    route_id: 'rt-1',
    route_name: 'jira',
    route_type: 'http',
    overall_health: 'unknown',
    features: {
      ziti: { id: 'f1', route_id: 'rt-1', feature_name: 'ziti', enabled: true, status: 'enabled', health_status: 'unknown' },
    },
  }
}

describe('BrowZerNote', () => {
  beforeEach(async () => {
    await setLanguage('en')
  })
  afterEach(async () => {
    await setLanguage('en')
  })

  it('shows the note for a BrowZer route and nothing otherwise', () => {
    const { unmount } = render(<BrowZerNote show />)
    expect(screen.getByText(NOTE_EN)).toBeTruthy()
    unmount()
    render(<BrowZerNote show={false} />)
    expect(screen.queryByText(NOTE_EN)).toBeNull()
  })

  it('shows the Turkish note in Turkish', async () => {
    await setLanguage('tr')
    render(<BrowZerNote show />)
    expect(screen.getByText(NOTE_TR)).toBeTruthy()
    expect(screen.queryByText(NOTE_EN)).toBeNull()
  })
})

describe('the note on a route', () => {
  beforeEach(async () => {
    vi.mocked(api.get).mockReset()
    await setLanguage('en')
  })
  afterEach(async () => {
    await setLanguage('en')
  })

  it('the expanded panel shows the note from the route flag when no BrowZer feature row exists', async () => {
    vi.mocked(api.get).mockResolvedValue(statusWithoutBrowZerRow())
    render(
      <QueryClientProvider client={client()}>
        <ServiceFeaturePanel routeId="rt-1" routeType="http" browzerEnabled />
      </QueryClientProvider>,
    )
    expect(await screen.findByText(NOTE_EN)).toBeTruthy()
  })

  it('the expanded panel shows no note for a route without BrowZer', async () => {
    vi.mocked(api.get).mockResolvedValue(statusWithoutBrowZerRow())
    render(
      <QueryClientProvider client={client()}>
        <ServiceFeaturePanel routeId="rt-1" routeType="http" browzerEnabled={false} />
      </QueryClientProvider>,
    )
    await screen.findByText('OpenZiti Zero Trust')
    expect(screen.queryByText(NOTE_EN)).toBeNull()
  })

  it('the collapsed card shows the note under its BrowZer switch when the route has BrowZer on', async () => {
    vi.mocked(api.get).mockResolvedValue(statusWithoutBrowZerRow())
    render(
      <QueryClientProvider client={client()}>
        <RouteFeatureToggles routeId="rt-1" browzerEnabled />
      </QueryClientProvider>,
    )
    expect(await screen.findByText(NOTE_EN)).toBeTruthy()
  })

  it('the collapsed card shows no note when the route has no BrowZer', async () => {
    vi.mocked(api.get).mockResolvedValue(statusWithoutBrowZerRow())
    render(
      <QueryClientProvider client={client()}>
        <RouteFeatureToggles routeId="rt-1" browzerEnabled={false} />
      </QueryClientProvider>,
    )
    await screen.findByText('BrowZer')
    expect(screen.queryByText(NOTE_EN)).toBeNull()
  })
})
