import { useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { AlertTriangle } from 'lucide-react'
import { Button } from '../components/ui/button'
import { useGuacSessionPhase } from '../components/remote/guac-session-viewer'
import i18n from '../i18n'
import { requestPamHandoff, type PamHandoff } from '../lib/pam-session-handoff'

/**
 * Standalone, chrome-less window that hosts ONE Apache Guacamole session.
 *
 * PAM launches want the old multi-window behaviour (each connection in its own
 * OS window / monitor) WITHOUT ever exposing Guacamole's own chrome. So the
 * console opens `window.open('/pam-session?k=<key>')` instead of the raw guac
 * URL, and hands the (token-bearing) connect URL off out-of-band — the token
 * never touches the URL, history or web storage (lib/pam-session-handoff).
 *
 * On mount we ask the opener for the handoff of `<key>` (single use). If it
 * answers we frame the guac client full-window and reuse the shared phase
 * monitor (`useGuacSessionPhase`): while the frame sits on a `#/client/...`
 * route the session is live; the moment it leaves (or never reaches) that
 * route we unmount the iframe and paint an OpenIDX card — the user only ever
 * sees OpenIDX messaging, never guac's home/connection-manager.
 *
 * If there is no answer (double-open, reload, stale link, console tab gone) we
 * show an "expired" card telling the user to relaunch from the console.
 */
interface Handoff {
  url: string
  title: string
  /**
   * The launch reached its target over the OpenZiti overlay (reach_mode=ziti).
   *
   * This window is where the user→broker leg stops being theory. Under
   * `PAM_REQUIRE_ZTNA=enforce` an allowed launch returns a URL on the overlay
   * broker, which routes for a machine running the OpenIDX client and for
   * nothing else — so on a machine without one the frame never reaches a client
   * route and the phase monitor calls it `failed`. The generic card then offers
   * two guesses that are both wrong ("may be temporary", "may not have access")
   * and a Try again that will fail identically forever. Knowing the launch was
   * an overlay one lets the card name the actual cause and point at enrolment.
   *
   * Absent means not-overlay, which is what an opener that predates this field
   * and every direct launch are: the generic card is right for those.
   */
  overlay?: boolean
  /**
   * The text the server composed for the session's watermark (who, which
   * session, when), or absent when the policy asks for none. Drawn over the
   * frame as a deterrent to screenshots; never chosen by this page.
   */
  watermark?: string
}

function toHandoff(received: PamHandoff): Handoff {
  return {
    url: received.url,
    // Only a literal true is an overlay launch. Anything else gets the generic
    // card — which is the message this window has always shown.
    overlay: received.overlay === true,
    // The opener normally supplies the connection's own name.
    title:
      typeof received.title === 'string'
        ? received.title
        : i18n.t('pages.pamSessionWindow.defaultTitle'),
    watermark:
      typeof received.watermark === 'string' && received.watermark ? received.watermark : undefined,
  }
}

export function PamSessionWindow() {
  const { t } = useTranslation()
  const [params] = useSearchParams()
  const key = params.get('k') ?? ''

  // undefined while the opener has not answered, null when it will not.
  const [handoff, setHandoff] = useState<Handoff | null | undefined>(undefined)

  useEffect(() => {
    let mounted = true
    void requestPamHandoff(key).then((received) => {
      if (mounted) setHandoff(received && toHandoff(received))
    })
    return () => {
      mounted = false
    }
  }, [key])

  const iframeRef = useRef<HTMLIFrameElement | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const phase = useGuacSessionPhase(iframeRef, !!handoff, reloadKey)

  useEffect(() => {
    if (handoff) document.title = handoff.title
  }, [handoff])

  if (handoff === undefined) {
    return (
      <div role="status" className="fixed inset-0 flex items-center justify-center bg-background">
        <p className="text-sm text-muted-foreground">{t('pages.pamSessionWindow.phases.loading')}</p>
      </div>
    )
  }

  // No / expired handoff → OpenIDX "expired" card, never a guac frame.
  if (handoff === null) {
    return (
      <SessionCard
        heading={t('pages.pamSessionWindow.expiredHeading')}
        body={t('pages.pamSessionWindow.expiredBody')}
      />
    )
  }

  const showOverlay = phase === 'ended' || phase === 'failed'

  return (
    <div className="fixed inset-0 flex flex-col bg-black">
      <div className="flex items-center justify-between px-3 py-2 border-b bg-muted/40 shrink-0">
        <div className="flex items-center gap-2 text-sm min-w-0">
          {/* The connection's own name, as the launch supplied it. */}
          <span className="font-medium truncate">{handoff.title}</span>
          <span
            className={
              phase === 'active'
                ? 'text-green-600'
                : showOverlay
                  ? 'text-red-600'
                  : 'text-muted-foreground'
            }
          >
            ● {t(`pages.pamSessionWindow.phases.${phase}`, { defaultValue: phase })}
          </span>
        </div>
        <button
          className="text-sm px-3 py-1 rounded-md border hover:bg-muted"
          onClick={() => window.close()}
        >
          {t('pages.pamSessionWindow.disconnect')}
        </button>
      </div>

      <div className="relative flex-1 min-h-0 bg-black">
        {/* Only mount the guac frame while the session is (or may become) live.
            Once it's ended/failed we unmount it so the user can never glimpse
            Guacamole's home/manager chrome. */}
        {!showOverlay && (
          <iframe
            key={reloadKey}
            ref={iframeRef}
            src={handoff.url}
            title={handoff.title}
            className="w-full h-full border-0"
          />
        )}

        {!showOverlay && handoff.watermark && <SessionWatermark text={handoff.watermark} />}

        {showOverlay && (
          <SessionCard
            heading={
              phase === 'ended'
                ? t('pages.pamSessionWindow.endedHeading')
                : t('pages.pamSessionWindow.failedHeading', { target: handoff.title })
            }
            body={
              phase === 'ended'
                ? t('pages.pamSessionWindow.endedBody')
                : handoff.overlay
                  ? t('pages.pamSessionWindow.failedOverlayBody')
                  : t('pages.pamSessionWindow.failedBody')
            }
            actions={
              <>
                <Button variant="outline" onClick={() => window.close()}>
                  {t('pages.pamSessionWindow.closeWindow')}
                </Button>
                {/* An overlay session that never connected will not connect on
                    a retry either while the client is absent, so the primary
                    action is the thing that fixes it. Try again stays, demoted:
                    the client may have come up in the meantime. */}
                {phase === 'failed' && handoff.overlay && (
                  <Button onClick={() => window.open('/add-device', '_blank')}>
                    {t('pages.pamSessionWindow.setUpClient')}
                  </Button>
                )}
                <Button
                  variant={phase === 'failed' && handoff.overlay ? 'outline' : 'default'}
                  onClick={() => setReloadKey((k) => k + 1)}
                >
                  {t('pages.pamSessionWindow.tryAgain')}
                </Button>
              </>
            }
          />
        )}
      </div>
    </div>
  )
}

/** OpenIDX-branded full-window card — never Guacamole's own chrome. */
function SessionCard({
  heading,
  body,
  actions,
}: {
  heading: string
  body: string
  actions?: React.ReactNode
}) {
  const { t } = useTranslation()
  return (
    <div className="fixed inset-0 flex items-center justify-center bg-background p-6">
      <div className="max-w-md w-full rounded-lg border bg-card p-6 text-center shadow-xs">
        <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-red-100">
          <AlertTriangle className="h-5 w-5 text-red-600" />
        </div>
        <h2 className="text-lg font-semibold">{heading}</h2>
        <p className="mt-1 text-sm text-muted-foreground">{body}</p>
        <div className="mt-4 flex justify-center gap-2">
          {actions ?? (
            <Button onClick={() => window.close()}>
              {t('pages.pamSessionWindow.closeWindow')}
            </Button>
          )}
        </div>
      </div>
    </div>
  )
}

/**
 * A tiled, faint, rotated repetition of `text` over the session frame. It
 * does not take pointer events, so the session underneath works as before; it
 * is a deterrent to a screenshot or a photo leaving without a name on it, not
 * a control (the recording is the record).
 */
function SessionWatermark({ text }: { text: string }) {
  const tiles = Array.from({ length: 24 })
  return (
    <div
      aria-hidden="true"
      data-testid="session-watermark"
      className="pointer-events-none select-none absolute inset-0 overflow-hidden z-10"
    >
      <div className="absolute -inset-1/4 grid grid-cols-3 gap-y-24 gap-x-16 -rotate-[25deg] opacity-[0.14]">
        {tiles.map((_, i) => (
          <span key={i} className="whitespace-nowrap text-sm font-medium text-white mix-blend-difference">
            {text}
          </span>
        ))}
      </div>
    </div>
  )
}
