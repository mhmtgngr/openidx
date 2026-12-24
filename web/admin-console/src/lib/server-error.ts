// The sentence a refused request's answer carries: the "error" of a JSON body
// (the server's own words, such as a target_refused reason or a 409 message).
// Falls back to the given text when the answer has no readable body, for
// example a network failure or an HTML page from a proxy.
export function serverErrorText(err: unknown, fallback: string): string {
  const data = (err as { response?: { data?: unknown } } | null)?.response?.data
  if (data && typeof data === 'object') {
    const message = (data as { error?: unknown }).error
    if (typeof message === 'string' && message.trim() !== '') return message
  }
  return fallback
}
