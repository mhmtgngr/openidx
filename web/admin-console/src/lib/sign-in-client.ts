import { baseURL } from './api'

/**
 * Requests of the pages a person sees before they are signed in.
 *
 * They do not go through `api`: it attaches the current access token and the
 * selected organization, and takes a 401 for an expired session. Here there is
 * no session yet, and a 401 is an answer the page shows.
 */
export function signInPost(path: string, body: unknown): Promise<Response> {
  return fetch(`${baseURL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export function signInGet(path: string): Promise<Response> {
  return fetch(`${baseURL}${path}`)
}
