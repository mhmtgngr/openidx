import { expect, test } from '@playwright/test'
import { CSP_PROBE, type CSPReport } from './csp'

// csp.teardown.ts fails the run on any refusal but this one. This shows that
// refusals reach it.
test('the policy refuses a script from elsewhere, and the refusal is reported', async ({ page, request }) => {
  test.skip(!process.env.CI, 'the development server sends no policy')
  await page.goto('/dashboard')
  const loaded = await page.evaluate(
    (src) =>
      new Promise((resolve) => {
        const script = Object.assign(document.createElement('script'), { src })
        script.onload = () => resolve(true)
        script.onerror = () => resolve(false)
        document.head.append(script)
      }),
    `${CSP_PROBE}x.js`,
  )
  expect(loaded).toBe(false)
  await expect
    .poll(async () => ((await (await request.get('/csp-report')).json()) as CSPReport[]).map((r) => r['blocked-uri']))
    .toContain(`${CSP_PROBE}x.js`)
})
