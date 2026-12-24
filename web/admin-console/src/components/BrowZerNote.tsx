import { useTranslation } from 'react-i18next'

/**
 * The note every BrowZer route carries (ADR 0005). On this path OpenIDX does
 * not decide per request; the kill switch reaches only the Ziti sessions, and
 * the Ziti identity when the account is closed. Rendered wherever a route with
 * BrowZer on is listed or edited, so an operator never reads the kill switch's
 * reach from the Ziti route alone. `show` is the route's own BrowZer flag.
 */
export function BrowZerNote({ show, className }: { show: boolean; className?: string }) {
  const { t } = useTranslation()
  if (!show) return null
  return (
    <p
      role="note"
      data-testid="browzer-note"
      className={className ?? 'mt-1 text-sm text-amber-700 dark:text-amber-400'}
    >
      {t('pages.proxyRoutes.serviceFeatures.browzerNote')}
    </p>
  )
}
