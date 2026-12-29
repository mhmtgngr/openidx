import { describe, it, expect, vi, beforeEach } from 'vitest'
import { api } from './api'
import { listAllApplications } from './applications'

vi.mock('./api', () => ({ api: { get: vi.fn() } }))

const rows = (from: number, n: number) => Array.from({ length: n }, (_, i) => ({ id: `app-${from + i}` }))

describe('listAllApplications', () => {
  beforeEach(() => vi.mocked(api.get).mockReset())

  it('reads every page', async () => {
    vi.mocked(api.get).mockResolvedValueOnce(rows(0, 100)).mockResolvedValueOnce(rows(100, 30))
    const all = await listAllApplications<{ id: string }>()
    expect(all).toHaveLength(130)
    expect(api.get).toHaveBeenLastCalledWith('/api/v1/applications?limit=100&offset=100')
  })

  it('does not answer a part of the list when a page fails', async () => {
    vi.mocked(api.get).mockResolvedValueOnce(rows(0, 100)).mockRejectedValueOnce(new Error('no'))
    await expect(listAllApplications()).rejects.toThrow('no')
  })
})
