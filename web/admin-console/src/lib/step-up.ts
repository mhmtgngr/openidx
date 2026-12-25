import type { AxiosError, AxiosRequestConfig } from 'axios'

// A change made with admin authority, and a privileged session, need a second
// factor verified recently (STEPUP_GATE). The server refuses one that has none
// with 403 step_up_required before it does anything, so the console asks for
// the factor and sends the same request again.

export interface StepUpConfig extends AxiosRequestConfig {
  // Set on the request that is sent again, which is not asked about twice.
  _steppedUp?: boolean
  // The signed-in person's own session and factors are in their own
  // organization, also while a platform administrator works in another one.
  ownOrganization?: boolean
}

type StepUpHandler = () => Promise<boolean>

let handler: StepUpHandler | null = null
let asking: Promise<boolean> | null = null

// setStepUpHandler registers what asks the person; it answers whether they
// proved a factor. Without one, refusals reach the page as they are.
export function setStepUpHandler(fn: StepUpHandler | null) {
  handler = fn
  asking = null
}

// isStepUpRefusal also reads a body that arrived as a file, which is what a
// failed download answers with.
export async function isStepUpRefusal(error: AxiosError): Promise<boolean> {
  if (error.response?.status !== 403) return false
  let data: unknown = error.response.data
  if (data instanceof Blob) {
    try {
      data = JSON.parse(await data.text())
    } catch {
      return false
    }
  }
  return (data as { error?: unknown } | null | undefined)?.error === 'step_up_required'
}

// askForStepUp asks once for all the requests refused while it asks.
export function askForStepUp(): Promise<boolean> {
  if (!handler) return Promise.resolve(false)
  if (asking) return asking
  const question = handler().finally(() => {
    if (asking === question) asking = null
  })
  asking = question
  return question
}
