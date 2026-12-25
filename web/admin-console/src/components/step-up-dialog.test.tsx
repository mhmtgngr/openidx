import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../lib/api'
import { askForStepUp } from '../lib/step-up'
import { StepUpDialog } from './step-up-dialog'

vi.mock('../lib/api', () => ({ api: { get: vi.fn(), post: vi.fn() } }))

const get = vi.mocked(api.get)
const post = vi.mocked(api.post)

const refused = (error: string) => Object.assign(new Error(error), { response: { status: 401, data: { error } } })

// The server, by path. verify is what /oauth/stepup-verify does with a proof.
function serve(methods: string[], verify: (proof: { method: string; code: string }) => void = () => {}) {
  post.mockImplementation(async (url: string, body?: unknown) => {
    if (url === '/oauth/stepup-challenge') return { challenge_id: 'c-1', available_methods: methods }
    if (url === '/oauth/stepup-verify') {
      verify(body as { method: string; code: string })
      return { status: 'verified' }
    }
    if (url === '/api/v1/identity/mfa/push/challenge') return { challenge_id: 'p-1', challenge_code: '42' }
    if (url.endsWith('/challenge')) return { challenge_id: 'o-1' }
    throw new Error(`unexpected POST ${url}`)
  })
}

// The promise is wrapped, or awaiting open() would wait for the person too.
async function open() {
  let answer!: Promise<boolean>
  await act(async () => { answer = askForStepUp() })
  return { answer }
}

const sentTo = (url: string) => post.mock.calls.filter(([u]) => u === url)

describe('StepUpDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    render(<StepUpDialog />)
  })
  afterEach(cleanup)

  it('shows nothing until a change needs it', () => {
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(post).not.toHaveBeenCalled()
  })

  it('takes an authenticator code and answers yes', async () => {
    const proofs: unknown[] = []
    serve(['totp'], (p) => proofs.push(p))
    const { answer } = await open()
    fireEvent.change(await screen.findByLabelText('Code from your authenticator app'), { target: { value: '12 34 56' } })
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await expect(answer).resolves.toBe(true)
    expect(proofs).toEqual([{ challenge_id: 'c-1', method: 'totp', code: '123456' }])
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    // The person's own session and factors, whatever organization is selected.
    for (const [, , config] of post.mock.calls) expect(config).toMatchObject({ ownOrganization: true })
  })

  it('stays open on a wrong code and takes the next one', async () => {
    let tries = 0
    serve(['totp'], () => { if (++tries === 1) throw refused('invalid_mfa_code') })
    const { answer } = await open()
    const enter = async (value: string) => {
      fireEvent.change(await screen.findByLabelText('Code from your authenticator app'), { target: { value } })
      fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    }
    await enter('111111')
    expect((await screen.findByRole('alert')).textContent).toContain('not correct')
    await enter('222222')
    await expect(answer).resolves.toBe(true)
  })

  it('answers no when it is closed', async () => {
    serve(['totp'])
    const { answer } = await open()
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
    await expect(answer).resolves.toBe(false)
    expect(sentTo('/oauth/stepup-verify')).toHaveLength(0)
  })

  it('sends a code by text message only when that is chosen', async () => {
    serve(['totp', 'sms'])
    await open()
    fireEvent.click(await screen.findByRole('button', { name: 'Text message' }))
    expect(await screen.findByLabelText('Code sent to your phone')).toBeTruthy()
    expect(sentTo('/api/v1/identity/mfa/sms/challenge')).toHaveLength(1)
    expect(sentTo('/api/v1/identity/mfa/email/challenge')).toHaveLength(0)
  })

  it('shows the number to match and goes on when the phone approves', async () => {
    const proofs: unknown[] = []
    serve(['push'], (p) => proofs.push(p))
    get.mockResolvedValueOnce({ status: 'pending' }).mockResolvedValue({ status: 'approved' })
    const { answer } = await open()
    expect(await screen.findByText('42')).toBeTruthy()
    await expect(answer).resolves.toBe(true)
    expect(proofs).toEqual([{ challenge_id: 'c-1', method: 'push', code: 'p-1' }])
  }, 10_000)

  it('points an account without a factor at My Security, and looks again', async () => {
    serve([])
    await open()
    expect((await screen.findByRole('link', { name: 'Open My Security' })).getAttribute('href')).toBe('/my-security')
    serve(['totp'])
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByLabelText('Code from your authenticator app')).toBeTruthy()
  })

  it('starts over when the request expired', async () => {
    serve(['totp'], () => { throw refused('expired') })
    await open()
    fireEvent.change(await screen.findByLabelText('Code from your authenticator app'), { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Try again' }))
    expect(await screen.findByLabelText('Code from your authenticator app')).toBeTruthy()
    expect(sentTo('/oauth/stepup-challenge')).toHaveLength(2)
  })

  it('keeps what was typed when the page around it renders again', async () => {
    cleanup()
    const { rerender } = render(<StepUpDialog />)
    serve(['totp'])
    await open()
    const field = () => screen.findByLabelText<HTMLInputElement>('Code from your authenticator app')
    fireEvent.change(await field(), { target: { value: '123' } })
    rerender(<StepUpDialog />)
    expect((await field()).value).toBe('123')
    expect(sentTo('/oauth/stepup-challenge')).toHaveLength(1)
  })
})
