import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../lib/api'
import { apiErrorBody } from '../lib/api-error'
import { setStepUpHandler, type StepUpConfig } from '../lib/step-up'
import { decodeCredentialRequestOptions, serializeAssertionResponse, type PublicKeyCredentialRequestOptionsJSON } from '../lib/webauthn'
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from './ui/dialog'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Label } from './ui/label'

type Method = 'totp' | 'sms' | 'email' | 'push' | 'webauthn' | 'backup'
type Problem = 'start' | 'send' | 'wrongCode' | 'failed' | 'denied' | 'expired'

const known: Method[] = ['totp', 'webauthn', 'push', 'sms', 'email']
const own: StepUpConfig = { ownOrganization: true }
const PUSH_POLL_MS = 2000

/**
 * StepUpDialog asks for a second factor when the server refuses a change for
 * want of a recent one (lib/step-up.ts), so the person carries on where they
 * were instead of signing out and in. Mounted once, by the auth provider.
 */
export function StepUpDialog() {
  const [settle, setSettle] = useState<((verified: boolean) => void) | null>(null)

  useEffect(() => {
    let waiting: ((verified: boolean) => void) | null = null
    setStepUpHandler(() => new Promise<boolean>((resolve) => {
      waiting = resolve
      setSettle(() => resolve)
    }))
    return () => {
      setStepUpHandler(null)
      waiting?.(false)
    }
  }, [])

  // Stable while one question is open: the auth provider renders again when it
  // renews the token, and that must not start the question over.
  const finish = useCallback((verified: boolean) => {
    settle?.(verified)
    setSettle(null)
  }, [settle])
  const verified = useCallback(() => finish(true), [finish])

  const { t } = useTranslation()
  return (
    <Dialog open={settle !== null} onOpenChange={(next) => { if (!next) finish(false) }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('components.stepUp.title')}</DialogTitle>
          <DialogDescription>{t('components.stepUp.description')}</DialogDescription>
        </DialogHeader>
        {settle && <StepUpSteps onVerified={verified} onCancel={() => finish(false)} />}
      </DialogContent>
    </Dialog>
  )
}

function StepUpSteps({ onVerified, onCancel }: { onVerified: () => void; onCancel: () => void }) {
  const { t } = useTranslation()
  const [challenge, setChallenge] = useState<string | null>(null)
  const [methods, setMethods] = useState<Method[] | null>(null)
  const [method, setMethod] = useState<Method | null>(null)
  const [code, setCode] = useState('')
  const [pushCode, setPushCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  // Each start, and each choice of method, makes what was waiting stale.
  const turn = useRef(0)
  useEffect(() => () => { turn.current++ }, [])

  const verify = useCallback(
    async (challengeId: string, using: Method, proof: string) => {
      const mine = turn.current
      setBusy(true)
      setProblem(null)
      try {
        await api.post('/oauth/stepup-verify', { challenge_id: challengeId, method: using, code: proof }, own)
        if (turn.current === mine) onVerified()
      } catch (err) {
        if (turn.current !== mine) return
        setCode('')
        const refusal = apiErrorBody(err)?.error
        setProblem(refusal === 'expired' ? 'expired' : refusal === 'invalid_mfa_code' ? 'wrongCode' : 'failed')
      } finally {
        if (turn.current === mine) setBusy(false)
      }
    },
    [onVerified],
  )

  const choose = useCallback(
    async (challengeId: string, next: Method) => {
      const mine = ++turn.current
      const current = () => turn.current === mine
      setMethod(next)
      setCode('')
      setPushCode('')
      setProblem(null)
      setBusy(false)
      if (next !== 'sms' && next !== 'email' && next !== 'push') return
      setBusy(true)
      try {
        const sent = await api.post<{ challenge_id: string; challenge_code?: string }>(
          `/api/v1/identity/mfa/${next}/challenge`, {}, own)
        if (!current()) return
        if (next !== 'push') {
          setBusy(false)
          return
        }
        setPushCode(sent.challenge_code ?? '')
        for (;;) {
          await new Promise((resolve) => setTimeout(resolve, PUSH_POLL_MS))
          if (!current()) return
          const { status } = await api
            .get<{ status: string }>(`/api/v1/identity/mfa/push/challenge/${sent.challenge_id}`, own)
            .catch(() => ({ status: 'pending' }))
          if (!current()) return
          if (status === 'approved') return await verify(challengeId, 'push', sent.challenge_id)
          if (status === 'denied' || status === 'expired') {
            setBusy(false)
            setProblem(status)
            return
          }
        }
      } catch {
        if (!current()) return
        setBusy(false)
        setProblem('send')
      }
    },
    [verify],
  )

  const start = useCallback(async () => {
    const mine = ++turn.current
    try {
      const answer = await api.post<{ challenge_id: string; available_methods?: string[] }>(
        '/oauth/stepup-challenge', { reason: 'admin_write' }, own)
      if (turn.current !== mine) return
      const usable = known.filter((m) => answer.available_methods?.includes(m))
      setChallenge(answer.challenge_id)
      setMethods(usable)
      if (usable.length === 1) void choose(answer.challenge_id, usable[0])
    } catch {
      if (turn.current === mine) setProblem('start')
    }
  }, [choose])

  useEffect(() => { void start() }, [start])

  const restart = () => {
    setMethods(null)
    setMethod(null)
    setProblem(null)
    void start()
  }

  const confirmWithKey = async () => {
    if (!challenge) return
    const mine = turn.current
    setBusy(true)
    setProblem(null)
    try {
      const me = await api.get<{ username: string }>('/api/v1/identity/users/me', own)
      const options = await api.post<
        PublicKeyCredentialRequestOptionsJSON & { publicKey?: PublicKeyCredentialRequestOptionsJSON }
      >('/api/v1/identity/mfa/webauthn/authenticate/begin', { username: me.username }, own)
      const credential = (await navigator.credentials.get({
        publicKey: decodeCredentialRequestOptions(options.publicKey ?? options),
      })) as PublicKeyCredential | null
      if (turn.current !== mine) return
      if (!credential) throw new Error('no credential')
      await verify(challenge, 'webauthn', serializeAssertionResponse(credential))
    } catch {
      if (turn.current !== mine) return
      setBusy(false)
      setProblem('failed')
    }
  }

  const alert = problem && (
    <p role="alert" className="text-sm font-medium text-red-600">{t(`components.stepUp.problems.${problem}`)}</p>
  )
  const cancel = (
    <Button type="button" variant="outline" onClick={onCancel}>{t('common.cancel')}</Button>
  )
  const again = (
    <Button type="button" onClick={restart}>{t('components.stepUp.tryAgain')}</Button>
  )

  if (problem === 'start' || problem === 'expired') {
    return <div className="space-y-4">{alert}<DialogFooter>{cancel}{again}</DialogFooter></div>
  }
  if (!methods || !challenge) {
    return (
      <div className="space-y-4">
        <p role="status" className="text-sm text-muted-foreground">{t('components.stepUp.starting')}</p>
        <DialogFooter>{cancel}</DialogFooter>
      </div>
    )
  }
  if (methods.length === 0) {
    return (
      <div className="space-y-4">
        <p className="text-sm">
          {t('components.stepUp.noFactor')}{' '}
          {/* A new tab, so a half-filled form here is still here afterwards. */}
          <a className="underline" href="/my-security" target="_blank" rel="noopener noreferrer">
            {t('components.stepUp.enrol')}
          </a>
        </p>
        <DialogFooter>{cancel}{again}</DialogFooter>
      </div>
    )
  }

  const others = [...methods, 'backup' as const].filter((m) => m !== method)
  const typed = method === 'totp' || method === 'sms' || method === 'email' || method === 'backup'
  const ready = method === 'backup' ? code.trim() !== '' : code.length === 6

  return (
    <form
      className="space-y-4"
      onSubmit={(e) => {
        // The dialog is inside the page's React tree: a form there must not
        // take this one's submit for its own.
        e.preventDefault()
        e.stopPropagation()
        if (method && typed && ready && !busy) void verify(challenge, method, code.trim())
      }}
    >
      {alert}
      {typed && (
        <div className="space-y-2">
          <Label htmlFor="step-up-code">{t(`components.stepUp.codeLabel.${method}`)}</Label>
          <Input
            id="step-up-code"
            inputMode={method === 'backup' ? 'text' : 'numeric'}
            autoComplete="one-time-code"
            value={code}
            onChange={(e) =>
              setCode(method === 'backup' ? e.target.value : e.target.value.replace(/\D/g, '').slice(0, 6))}
            disabled={busy}
            autoFocus
          />
        </div>
      )}
      {method === 'push' && busy && (
        <div role="status" className="space-y-2 text-center">
          <p className="text-sm">{t('components.stepUp.pushWaiting')}</p>
          {pushCode && <p className="text-3xl font-bold tracking-widest">{pushCode}</p>}
        </div>
      )}
      {method === 'webauthn' && (
        <Button type="button" className="w-full" onClick={() => void confirmWithKey()} disabled={busy}>
          {t('components.stepUp.useSecurityKey')}
        </Button>
      )}
      <div className="flex flex-wrap gap-2" role="group" aria-label={t('components.stepUp.otherWays')}>
        {others.map((m) => (
          <Button key={m} type="button" size="sm" variant={method ? 'ghost' : 'outline'} onClick={() => void choose(challenge, m)}>
            {t(`components.stepUp.methods.${m}`)}
          </Button>
        ))}
        {(method === 'push' || method === 'sms' || method === 'email') && !busy && (
          <Button type="button" size="sm" variant="ghost" onClick={() => void choose(challenge, method)}>
            {t('components.stepUp.sendAgain')}
          </Button>
        )}
      </div>
      <DialogFooter>
        {cancel}
        {typed && <Button type="submit" disabled={!ready || busy}>{t('components.stepUp.confirm')}</Button>}
      </DialogFooter>
    </form>
  )
}
