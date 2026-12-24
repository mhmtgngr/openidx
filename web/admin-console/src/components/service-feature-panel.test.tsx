import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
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

import { ServiceFeaturePanel } from './ServiceFeaturePanel'
import { api } from '../lib/api'
import { setLanguage } from '../i18n'

// The note every BrowZer route carries in the console (ADR 0005, design Dilim
// 0). On this path OpenIDX does not decide per request; the panel must say so
// wherever a BrowZer route is shown.
const NOTE_EN =
  'On this path OpenIDX does not decide per request; the kill switch removes only the Ziti sessions, and the Ziti identity when the account is closed.'
const NOTE_TR =
  'Bu yolda OpenIDX istek başına karar vermez; acil kesme yalnızca Ziti oturumlarını, hesap kapatılırsa Ziti kimliğini siler.'

function statusWith(browzerOn: boolean) {
  return {
    route_id: 'rt-1',
    route_name: 'jira',
    route_type: 'http',
    overall_health: 'unknown',
    features: {
      ziti: { id: 'f1', route_id: 'rt-1', feature_name: 'ziti', enabled: true, status: 'enabled', health_status: 'unknown' },
      browzer: {
        id: 'f2',
        route_id: 'rt-1',
        feature_name: 'browzer',
        enabled: browzerOn,
        status: browzerOn ? 'enabled' : 'disabled',
        health_status: 'unknown',
      },
    },
  }
}

function renderPanel() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <ServiceFeaturePanel routeId="rt-1" routeType="http" />
    </QueryClientProvider>,
  )
}

describe('ServiceFeaturePanel: the BrowZer note', () => {
  beforeEach(async () => {
    vi.mocked(api.get).mockReset()
    await setLanguage('en')
  })
  afterEach(async () => {
    await setLanguage('en')
  })

  it('shows the note on a route that has BrowZer on', async () => {
    vi.mocked(api.get).mockResolvedValue(statusWith(true))
    renderPanel()
    const note = await screen.findByText(NOTE_EN)
    // Allowed side: the note sits in the BrowZer row, not somewhere else on the page.
    const row = note.closest('[data-feature="browzer"]') as HTMLElement | null
    expect(row).not.toBeNull()
    expect(within(row as HTMLElement).getByText(NOTE_EN)).toBeTruthy()
  })

  it('does not show the note on a route that has no BrowZer', async () => {
    vi.mocked(api.get).mockResolvedValue(statusWith(false))
    renderPanel()
    await screen.findByText('OpenZiti Zero Trust')
    expect(screen.queryByText(NOTE_EN)).toBeNull()
  })

  it('shows the Turkish note in Turkish', async () => {
    await setLanguage('tr')
    vi.mocked(api.get).mockResolvedValue(statusWith(true))
    renderPanel()
    expect(await screen.findByText(NOTE_TR)).toBeTruthy()
    expect(screen.queryByText(NOTE_EN)).toBeNull()
  })
})
