import { test, expect } from '@playwright/test'

// The CI stack does not enforce STEPUP_GATE, so the refusal and the factor are
// answered here. What is under test is the browser's part: the question opens
// over the form that was refused, can be typed into, and the change goes out
// again as it was. The server's part is in admin_stepup_testdb_test.go.
test('a change that needs a second factor asks for it and goes on', async ({ page }) => {
  let proved = false
  const sent: string[] = []
  await page.route('**/api/v1/identity/users', async (route) => {
    if (route.request().method() !== 'POST') return route.fallback()
    sent.push(route.request().postData() ?? '')
    await route.fulfill(
      proved
        ? { status: 201, json: { id: '00000000-0000-0000-0000-0000000000aa', userName: 'step-up' } }
        : { status: 403, json: { error: 'step_up_required', challenge_url: '/oauth/stepup-challenge' } }
    )
  })
  await page.route('**/oauth/stepup-challenge', (route) =>
    route.fulfill({ json: { challenge_id: 'c-1', available_methods: ['totp'] } })
  )
  await page.route('**/oauth/stepup-verify', (route) => {
    proved = route.request().postDataJSON().code === '123456'
    return route.fulfill(proved ? { json: { status: 'verified' } } : { status: 401, json: { error: 'invalid_mfa_code' } })
  })

  await page.goto('/users')
  await page.getByRole('button', { name: 'Add User' }).click()
  await page.locator('#username').fill('step-up')
  await page.locator('#email').fill('step-up@example.com')
  await page.locator('#first_name').fill('Step')
  await page.locator('#last_name').fill('Up')
  await page.getByRole('button', { name: 'Create User' }).click()

  const question = page.getByRole('dialog', { name: 'Confirm with your second factor' })
  const code = question.getByLabel('Code from your authenticator app')
  await code.fill('000000')
  await question.getByRole('button', { name: 'Confirm' }).click()
  await expect(question.getByRole('alert')).toContainText('not correct')
  await code.fill('123456')
  await code.press('Enter')

  await expect(question).toBeHidden()
  await expect.poll(() => sent.length).toBe(2)
  expect(sent[1]).toBe(sent[0])
  expect(sent[0]).toContain('step-up@example.com')
})
