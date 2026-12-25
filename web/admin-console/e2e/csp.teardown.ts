import { CSP_PROBE, type CSPReport } from './csp'

/** Fails the run when a page did something the console's policy refuses. */
export default async function cspTeardown(): Promise<void> {
  const reports = (await (await fetch('http://localhost:3000/csp-report')).json()) as CSPReport[]
  const refused = reports.filter((r) => !r['blocked-uri'].startsWith(CSP_PROBE))
  if (refused.length === 0) return
  const lines = new Set(
    refused.map((r) => `  ${new URL(r['document-uri']).pathname}: ${r['effective-directive']} refused ${r['blocked-uri']}`),
  )
  throw new Error(`the console's Content-Security-Policy refused:\n${[...lines].join('\n')}`)
}
