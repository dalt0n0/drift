import { isAxiosError } from 'axios'

/** Turn an error into a message worth showing to the user. */
export function errorMessage(err: unknown, fallback = 'Something went wrong. Try again.'): string {
  if (!isAxiosError(err)) return fallback
  if (!err.response) return 'The server cannot be reached.'
  if (err.response.status === 429) return 'Too many attempts. Wait a minute and try again.'
  const detail = err.response.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    // Request validation errors: [{ loc: ['body', 'password'], msg: '...' }]
    const messages = detail.map(d => String(d?.msg ?? '').replace(/^Value error, /, '')).filter(Boolean)
    return messages.join('. ') || fallback
  }
  return typeof detail?.detail === 'string' ? detail.detail : fallback
}

export const errorTitle = (err: unknown): string | undefined =>
  isAxiosError(err) ? err.response?.data?.detail?.title : undefined
