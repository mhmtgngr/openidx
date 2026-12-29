import { api } from './api'

const PAGE = 100 // the most GET /api/v1/applications answers at once

/** Every application of the organization, for a picker: the list is paged. */
export async function listAllApplications<T>(): Promise<T[]> {
  const all: T[] = []
  for (;;) {
    const res = await api.get<unknown>(`/api/v1/applications?limit=${PAGE}&offset=${all.length}`)
    const page = (Array.isArray(res) ? res : (res as { applications?: T[] } | null)?.applications ?? []) as T[]
    all.push(...page)
    if (page.length < PAGE) return all
  }
}
