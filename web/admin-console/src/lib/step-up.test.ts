import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AxiosError, type AxiosAdapter, type InternalAxiosRequestConfig } from 'axios'
import { api } from './api'
import { setAccessToken } from './access-token'
import { setStepUpHandler } from './step-up'

const refusal = { error: 'step_up_required', error_description: 'this action requires a recently verified second factor' }

// A server that refuses until the factor is proved, and keeps what it was sent.
function server(options: { status?: number; body?: unknown } = {}) {
  const state = { proved: false, seen: [] as { method?: string; data: unknown; slug: unknown }[] }
  const adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
    state.seen.push({ method: config.method, data: config.data, slug: config.headers['X-Org-Slug'] ?? null })
    const answer = (status: number, data: unknown) => ({ data, status, statusText: '', headers: {}, config })
    if (state.proved) return answer(201, { ok: true })
    const response = answer(options.status ?? 403, options.body ?? refusal)
    throw new AxiosError('refused', 'ERR_BAD_REQUEST', config, null, response)
  }
  return { state, adapter }
}

describe('a change refused for want of a fresh second factor', () => {
  beforeEach(() => localStorage.clear())
  afterEach(() => {
    setStepUpHandler(null)
    setAccessToken(null)
    localStorage.clear()
  })

  it('is asked about and sent again as it was', async () => {
    const { state, adapter } = server()
    const ask = vi.fn(async () => (state.proved = true))
    setStepUpHandler(ask)
    await expect(api.post('/api/v1/identity/users', { username: 'ada' }, { adapter })).resolves.toEqual({ ok: true })
    expect(ask).toHaveBeenCalledTimes(1)
    expect(state.seen.map((r) => [r.method, r.data])).toEqual([
      ['post', '{"username":"ada"}'],
      ['post', '{"username":"ada"}'],
    ])
  })

  it('reaches the page when the person declines', async () => {
    const { state, adapter } = server()
    setStepUpHandler(async () => false)
    await expect(api.delete('/api/v1/identity/users/1', { adapter })).rejects.toMatchObject({ response: { data: refusal } })
    expect(state.seen).toHaveLength(1)
  })

  it('is asked about once, even if it is refused again', async () => {
    const { state, adapter } = server()
    const ask = vi.fn(async () => true)
    setStepUpHandler(ask)
    await expect(api.put('/api/v1/identity/users/1', {}, { adapter })).rejects.toMatchObject({ response: { status: 403 } })
    expect(ask).toHaveBeenCalledTimes(1)
    expect(state.seen).toHaveLength(2)
  })

  it('shares one question with the others refused meanwhile, and asks anew later', async () => {
    const { state, adapter } = server()
    let answer: (v: boolean) => void = () => {}
    const ask = vi.fn(() => new Promise<boolean>((resolve) => (answer = resolve)))
    setStepUpHandler(ask)
    const both = Promise.all([api.post('/a', {}, { adapter }), api.post('/b', {}, { adapter })])
    await vi.waitFor(() => expect(state.seen).toHaveLength(2))
    await new Promise((resolve) => setTimeout(resolve))
    state.proved = true
    answer(true)
    await both
    expect(ask).toHaveBeenCalledTimes(1)
    state.proved = false
    const later = api.post('/c', {}, { adapter })
    await vi.waitFor(() => expect(ask).toHaveBeenCalledTimes(2))
    state.proved = true
    answer(true)
    await later
  })

  it('is recognised in the answer to a download', async () => {
    const body = new Blob([JSON.stringify(refusal)], { type: 'application/json' })
    // jsdom's Blob has no text().
    body.text ??= () => new Response(JSON.stringify(refusal)).text()
    const { state, adapter } = server({ body })
    setStepUpHandler(async () => (state.proved = true))
    await api.get('/x', { adapter, responseType: 'blob' })
    expect(state.seen).toHaveLength(2)
  })

  it.each([
    ['another 403', { status: 403, body: { error: 'admin role required for this operation' } }],
    ['the same words under another status', { status: 400, body: refusal }],
  ])('is not %s', async (_what, options) => {
    const { adapter } = server(options)
    const ask = vi.fn(async () => true)
    setStepUpHandler(ask)
    await expect(api.post('/x', {}, { adapter })).rejects.toBeInstanceOf(AxiosError)
    expect(ask).not.toHaveBeenCalled()
  })

  it('leaves out the selected organization where the request is about the person themselves', async () => {
    const claims = btoa(JSON.stringify({ roles: ['super_admin'], org_id: '00000000-0000-0000-0000-000000000010' }))
    setAccessToken(`e30.${claims}.sig`)
    localStorage.setItem('selected_org_slug', 'globex')
    const { state, adapter } = server()
    state.proved = true
    await api.post('/oauth/stepup-challenge', {}, { adapter })
    await api.post('/oauth/stepup-challenge', {}, { adapter, ownOrganization: true } as never)
    expect(state.seen.map((r) => r.slug)).toEqual(['globex', null])
  })
})
