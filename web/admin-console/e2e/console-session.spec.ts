import { test, expect } from '@playwright/test'

// Signed in through the real flow (auth.setup.ts). What a script running in the
// page can and cannot reach is a property of the browser, so it is asked here.
test.describe('Console session', () => {
  test('no script can read a token, and a reload stays signed in', async ({ page, context }) => {
    await page.goto('/dashboard')
    await expect(page.locator('h1')).toBeVisible()

    const refresh = (await context.cookies()).find((c) => c.name.endsWith('openidx_console_refresh'))
    expect(refresh?.httpOnly).toBe(true)
    expect(refresh?.sameSite).toBe('Strict')

    const reachable = await page.evaluate(() =>
      [document.cookie, ...Object.values({ ...localStorage }), ...Object.values({ ...sessionStorage })].join('\n')
    )
    expect(reachable).not.toContain(refresh!.value)
    // A JWT, wherever it might have been put.
    expect(reachable).not.toMatch(/eyJ[\w-]+\.eyJ[\w-]+\./)

    await page.reload()
    await expect(page).toHaveURL(/\/dashboard/)
    await expect(page.locator('h1')).toBeVisible()
  })

  test('without the refresh cookie the console asks for a sign-in', async ({ page, context }) => {
    await context.clearCookies({ name: /openidx_console_refresh$/ })
    await page.goto('/dashboard')
    await expect(page).toHaveURL(/\/login/)
  })
})
