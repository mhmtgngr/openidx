/** Where csp.spec.ts loads a script from, on purpose. */
export const CSP_PROBE = 'https://csp-probe.example.com/'

export interface CSPReport {
  'document-uri': string
  'effective-directive': string
  'blocked-uri': string
}
