import { useCallback, useEffect, useState } from 'react'

/** How often "check my device again" asks whether the device has reported since. */
export const RECHECK_POLL_MS = 5_000
/** How long it waits for that report. Devices report about every half minute. */
export const RECHECK_LIMIT_MS = 60_000

/** Whether `next` rests on a report newer than the one `since` named (server times only). */
export function reportedSince(next: { reported_at?: string }, since?: string): boolean {
  if (!next.reported_at) return false
  if (!since) return true
  return Date.parse(next.reported_at) > Date.parse(since)
}

interface Wait<T> {
  ask: () => Promise<T>
  since?: string
  deadline: number
}

/**
 * "Check my device again": a device re-checks itself every half minute anyway,
 * so this starts nothing. It asks the same question every RECHECK_POLL_MS
 * until the answer rests on a report newer than `since`, and keeps that
 * answer; after RECHECK_LIMIT_MS it gives up (noReport). A refused or failed
 * question is not a silent device: it stops and says so (failed). Unmounting,
 * or clear(), ends the wait with no further question.
 */
export function useWaitForReport<T extends { reported_at?: string }>() {
  const [wait, setWait] = useState<Wait<T> | null>(null)
  const [result, setResult] = useState<T | null>(null)
  const [noReport, setNoReport] = useState(false)
  const [failed, setFailed] = useState(false)

  const clear = useCallback(() => {
    setWait(null)
    setResult(null)
    setNoReport(false)
    setFailed(false)
  }, [])

  const start = useCallback((since: string | undefined, ask: () => Promise<T>) => {
    setNoReport(false)
    setFailed(false)
    setWait({ ask, since, deadline: Date.now() + RECHECK_LIMIT_MS })
  }, [])

  useEffect(() => {
    if (!wait) return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    const poll = async () => {
      if (Date.now() >= wait.deadline) {
        setWait(null)
        setNoReport(true)
        return
      }
      try {
        const next = await wait.ask()
        if (cancelled) return
        if (reportedSince(next, wait.since)) {
          setResult(next)
          setWait(null)
          return
        }
      } catch (e) {
        if (cancelled) return
        const status = (e as { response?: { status?: number } })?.response?.status
        if (status === undefined || status === 401 || status === 403 || status === 404 || status >= 500) {
          setWait(null)
          setFailed(true)
          return
        }
      }
      timer = setTimeout(poll, RECHECK_POLL_MS)
    }
    timer = setTimeout(poll, RECHECK_POLL_MS)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [wait])

  return { waiting: wait !== null, result, noReport, failed, start, clear }
}
