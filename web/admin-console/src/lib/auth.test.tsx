import { render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { AuthProvider, useAuth } from './auth'
import { setAccessToken } from './access-token'

function Probe() {
  const { isLoading, isAuthenticated, user } = useAuth()
  return <p>{isLoading ? 'loading' : isAuthenticated ? `in as ${user?.name}` : 'out'}</p>
}

afterEach(() => {
  setAccessToken(null)
  vi.unstubAllGlobals()
})

// A page that has just loaded signs in from the cookie. Somebody with no role
// is a signed-in person too.
it.each([
  ['with a role', 200, { roles: ['admin'] }, 'in as Ada'],
  ['with no role', 200, {}, 'in as Ada'],
  ['nobody signed in', 204, {}, 'out'],
])('a loaded page restores the session: %s', async (_who, status, claims, shown) => {
  const token = `h.${btoa(JSON.stringify({ sub: 'u1', name: 'Ada', ...claims }))}.s`
  vi.stubGlobal('fetch', vi.fn(async () =>
    new Response(status === 200 ? JSON.stringify({ access_token: token }) : null, { status })))
  render(<AuthProvider><Probe /></AuthProvider>)
  await waitFor(() => expect(screen.getByText(shown)).toBeInTheDocument())
})
