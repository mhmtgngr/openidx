import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('../lib/api', () => ({
  api: { post: vi.fn() },
}))

import { WhyCantIConnect, RECHECK_AFTER_MS, RECHECK_POLL_MS, RECHECK_LIMIT_MS, type MyDiagnosis } from './why-cant-i-connect'
import { api } from '../lib/api'

const post = vi.mocked(api.post)

function answer(causes: string[], extra: Partial<MyDiagnosis> = {}): MyDiagnosis {
  return {
    agent_id: 'agent-1',
    generated_at: '2026-11-16T14:05:00Z',
    verdict: {
      healthy: causes.length === 0,
      causes: causes.map((code) => ({ code, source: 'server', fixes: [] })),
    },
    ...extra,
  }
}

function mount(agentId?: string) {
  const client = new QueryClient({ defaultOptions: { mutations: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <WhyCantIConnect agentId={agentId} />
    </QueryClientProvider>,
  )
}

describe('WhyCantIConnect', () => {
  // Braces matter: a function returned from beforeEach is run as a teardown.
  beforeEach(() => {
    post.mockReset()
  })

  it('asks about the named device and words the causes, the leading one first', async () => {
    post.mockResolvedValue(answer(['CLOCK_SKEW', 'TUNNEL_DOWN']))
    mount('agent-1')
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))

    expect(post).toHaveBeenCalledWith('/api/v1/access/my/diagnose', { agent_id: 'agent-1' })
    const items = await screen.findAllByRole('listitem')
    expect(items).toHaveLength(2)
    expect(items[0]).toHaveTextContent("The device's clock is wrong by more than five minutes.")
    expect(items[0]).toHaveTextContent('Turn on automatic date and time')
    expect(items[1]).toHaveTextContent('The secure tunnel on the device is not working.')
    // No bundle from the device: the answer says how to get a more exact one.
    expect(screen.getByText(/openidx-agent doctor/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Check again' })).toBeInTheDocument()
  })

  it('says so when nothing is wrong, and asks about no device in particular by default', async () => {
    post.mockResolvedValue(answer([], { bundle_at: '2026-11-16T14:04:00Z' }))
    mount()
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))

    expect(post).toHaveBeenCalledWith('/api/v1/access/my/diagnose', {})
    expect(await screen.findByText('No problem found.')).toBeInTheDocument()
    expect(screen.queryByRole('listitem')).not.toBeInTheDocument()
    expect(screen.queryByText(/openidx-agent doctor/)).not.toBeInTheDocument()
  })

  it('never shows a raw code for a cause it has no words for', async () => {
    post.mockResolvedValue(answer(['SOMETHING_NEWER_THAN_THIS_BUILD']))
    mount()
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))

    expect(await screen.findByText('We could not tell what is wrong from here.')).toBeInTheDocument()
    expect(screen.queryByText(/SOMETHING_NEWER/)).not.toBeInTheDocument()
  })

  it('reports a failed check as a failure, not as good news', async () => {
    post.mockRejectedValue(new Error('500'))
    mount()
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('The check could not be completed.')
    expect(screen.queryByText('No problem found.')).not.toBeInTheDocument()
  })

  describe('when the device was just asked for a fresh report', () => {
    beforeEach(() => {
      vi.useFakeTimers()
    })
    afterEach(() => {
      vi.useRealTimers()
    })

    it('asks again once on its own, then stops', async () => {
      post
        .mockResolvedValueOnce(answer(['TUNNEL_DOWN'], { bundle_requested: true }))
        .mockResolvedValue(answer(['DNS_FAIL'], { bundle_requested: true }))
      mount()
      fireEvent.click(screen.getByRole('button', { name: 'Check my device' }))
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0)
      })
      expect(screen.getByText(/checking itself now/)).toBeInTheDocument()
      expect(post).toHaveBeenCalledTimes(1)

      await act(async () => {
        await vi.advanceTimersByTimeAsync(RECHECK_AFTER_MS)
      })
      expect(post).toHaveBeenCalledTimes(2)
      expect(screen.getByText('The device cannot find the OpenIDX server on its network.')).toBeInTheDocument()

      // The second answer also says "requested", and the card does not loop.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(RECHECK_AFTER_MS * 3)
      })
      expect(post).toHaveBeenCalledTimes(2)
      expect(screen.queryByText(/checking itself now/)).not.toBeInTheDocument()
    })
  })

  it('offers the assistant only when the organization has one, and shows what it says', async () => {
    post.mockImplementation((url: string) =>
      Promise.resolve(
        url.endsWith('/my/diagnose')
          ? answer(['TUNNEL_DOWN'], { assistant_available: true })
          : { session_id: 's1', reply: 'Restart the OpenIDX agent.', assistant: true },
      ) as never)
    mount('agent-1')
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))
    const box = await screen.findByLabelText('Ask the assistant')
    await userEvent.type(box, 'what now?')
    await userEvent.click(screen.getByRole('button', { name: 'Send' }))

    expect(await screen.findByText('Restart the OpenIDX agent.')).toBeInTheDocument()
    expect(post).toHaveBeenLastCalledWith('/api/v1/access/my/assist/messages',
      expect.objectContaining({ message: 'what now?', agent_id: 'agent-1' }))
    // The rule engine's wording is still there.
    expect(screen.getByText('The secure tunnel on the device is not working.')).toBeInTheDocument()
  })

  it('keeps the verdict and says so when the assistant could not answer', async () => {
    post.mockImplementation((url: string) =>
      Promise.resolve(
        url.endsWith('/my/diagnose')
          ? answer(['TUNNEL_DOWN'], { assistant_available: true })
          : { assistant: false, degraded: true },
      ) as never)
    mount()
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))
    await userEvent.type(await screen.findByLabelText('Ask the assistant'), 'hello')
    await userEvent.click(screen.getByRole('button', { name: 'Send' }))
    expect(await screen.findByText(/could not answer just now/)).toBeInTheDocument()
  })

  it('shows no chat when there is no assistant', async () => {
    post.mockResolvedValue(answer(['TUNNEL_DOWN']))
    mount()
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))
    await screen.findAllByRole('listitem')
    expect(screen.queryByLabelText('Ask the assistant')).not.toBeInTheDocument()
  })

  it('names the posture checks a device failed, in words, with what to do', async () => {
    post.mockResolvedValue({
      agent_id: 'agent-1', generated_at: '2026-11-16T14:05:00Z',
      verdict: {
        healthy: false,
        causes: [{ code: 'POSTURE_FAIL', source: 'server', fixes: [], details: [
          { check: 'antivirus', state: 'blocking' },
          { check: 'disk_encryption', state: 'grace' },
          { check: 'something_new', state: 'blocking' },
        ] }],
      },
    } as never)
    mount()
    await userEvent.click(screen.getByRole('button', { name: 'Check my device' }))
    const list = await screen.findByRole('list', { name: 'Checks this device failed' })
    expect(list).toHaveTextContent('No working antivirus')
    expect(list).toHaveTextContent('Turn on Windows Security or install your organisation')
    expect(list).toHaveTextContent('Disk encryption is off')
    expect(list).toHaveTextContent('fix soon')
    // A check this build has no words for is still listed, without a raw code.
    expect(list).toHaveTextContent('Another security check failed')
    expect(list).not.toHaveTextContent('something_new')
  })

  describe('check my device again', () => {
    const T0 = '2026-12-01T10:00:00Z'
    const T1 = '2026-12-01T10:00:30Z'
    const posture = (extra: Partial<MyDiagnosis> = {}) => answer(['POSTURE_FAIL'], { reported_at: T0, ...extra })
    const tick = async (ms: number) => {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(ms)
      })
    }
    const start = async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Check my device' }))
      await tick(0)
    }
    const recheck = async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Check my device again' }))
      await tick(0)
    }

    beforeEach(() => {
      vi.useFakeTimers()
    })
    afterEach(() => {
      vi.useRealTimers()
    })

    it('offers a re-check only for POSTURE_FAIL on a named device', async () => {
      post.mockResolvedValueOnce(posture())
      const first = mount()
      await start()
      expect(screen.getByRole('button', { name: 'Check my device again' })).toBeInTheDocument()
      first.unmount()

      post.mockResolvedValueOnce(answer(['TUNNEL_DOWN'], { reported_at: T0 }))
      const second = mount()
      await start()
      expect(screen.queryByRole('button', { name: 'Check my device again' })).not.toBeInTheDocument()
      second.unmount()

      post.mockResolvedValueOnce(posture({ agent_id: undefined }))
      mount()
      await start()
      expect(screen.queryByRole('button', { name: 'Check my device again' })).not.toBeInTheDocument()
    })

    it('waits for a newer report and shows its verdict', async () => {
      post
        .mockResolvedValueOnce(posture())
        .mockResolvedValueOnce(posture())
        .mockResolvedValue(answer([], { reported_at: T1 }))
      mount()
      await start()
      await recheck()
      expect(screen.getByText(/being checked again/)).toBeInTheDocument()

      // The re-check asks about the device the answer named.
      await tick(RECHECK_POLL_MS)
      expect(post).toHaveBeenLastCalledWith('/api/v1/access/my/diagnose', { agent_id: 'agent-1' })
      expect(screen.getByText(/being checked again/)).toBeInTheDocument()
      await tick(RECHECK_POLL_MS)
      expect(screen.getByText('No problem found.')).toBeInTheDocument()
      expect(screen.queryByText(/being checked again/)).not.toBeInTheDocument()
      const calls = post.mock.calls.length
      await tick(RECHECK_POLL_MS * 4)
      expect(post).toHaveBeenCalledTimes(calls)
    })

    it('a newer report that still fails is shown as it is', async () => {
      post
        .mockResolvedValueOnce(posture())
        .mockResolvedValue(posture({ reported_at: T1 }))
      mount()
      await start()
      await recheck()
      await tick(RECHECK_POLL_MS)
      expect(screen.queryByText(/being checked again/)).not.toBeInTheDocument()
      expect(screen.queryByText('No problem found.')).not.toBeInTheDocument()
      expect(screen.getAllByRole('listitem').length).toBeGreaterThan(0)
    })

    it('gives up after a minute', async () => {
      post.mockResolvedValue(posture())
      mount()
      await start()
      await recheck()
      await tick(RECHECK_LIMIT_MS)
      expect(screen.getByText(/has not reported yet/)).toBeInTheDocument()
      const calls = post.mock.calls.length
      await tick(RECHECK_POLL_MS * 4)
      expect(post).toHaveBeenCalledTimes(calls)
    })

    it('a device with no report time takes its first report', async () => {
      post
        .mockResolvedValueOnce(posture({ reported_at: undefined }))
        .mockResolvedValueOnce(posture({ reported_at: undefined }))
        .mockResolvedValue(answer([], { reported_at: T0 }))
      mount()
      await start()
      await recheck()
      await tick(RECHECK_POLL_MS)
      expect(screen.getByText(/being checked again/)).toBeInTheDocument()
      await tick(RECHECK_POLL_MS)
      expect(screen.getByText('No problem found.')).toBeInTheDocument()
    })

    it('unmounting stops the wait', async () => {
      post.mockResolvedValue(posture())
      const view = mount()
      await start()
      await recheck()
      const calls = post.mock.calls.length
      view.unmount()
      await tick(RECHECK_LIMIT_MS)
      expect(post).toHaveBeenCalledTimes(calls)
    })

    it('pressing Check again cancels the wait', async () => {
      post.mockResolvedValue(posture())
      mount()
      await start()
      await recheck()
      fireEvent.click(screen.getByRole('button', { name: 'Check again' }))
      await tick(0)
      expect(screen.queryByText(/being checked again/)).not.toBeInTheDocument()
      const calls = post.mock.calls.length
      await tick(RECHECK_POLL_MS * 3)
      expect(post).toHaveBeenCalledTimes(calls)
    })

    it('the follow-up answer after a re-check is the one shown', async () => {
      post
        .mockResolvedValueOnce(posture({ bundle_requested: true }))
        .mockResolvedValueOnce(answer([], { reported_at: T1 }))
        .mockResolvedValue(answer(['DNS_FAIL'], { reported_at: T1, bundle_at: T1 }))
      mount()
      await start()
      await recheck()
      await tick(RECHECK_POLL_MS)
      expect(screen.getByText('No problem found.')).toBeInTheDocument()
      await tick(RECHECK_AFTER_MS)
      expect(screen.getByText('The device cannot find the OpenIDX server on its network.')).toBeInTheDocument()
      expect(screen.queryByText('No problem found.')).not.toBeInTheDocument()
    })

    it('a refused poll stops the wait and says the check failed', async () => {
      post
        .mockResolvedValueOnce(posture())
        .mockRejectedValue({ response: { status: 401 } })
      mount()
      await start()
      await recheck()
      await tick(RECHECK_POLL_MS)
      expect(screen.queryByText(/being checked again/)).not.toBeInTheDocument()
      expect(screen.queryByText(/has not reported yet/)).not.toBeInTheDocument()
      expect(screen.getByText(/could not be completed/)).toBeInTheDocument()
      const calls = post.mock.calls.length
      await tick(RECHECK_POLL_MS * 3)
      expect(post).toHaveBeenCalledTimes(calls)
    })
  })
})
