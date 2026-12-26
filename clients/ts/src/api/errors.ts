/** Turn an API error into a message worth showing to the user. */
export function errorMessage(err: unknown, fallback: string): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    // Request validation errors: [{ loc: ['body', 'password'], msg: '...' }]
    const messages = detail
      .map(d => String(d?.msg ?? '').replace(/^Value error, /, ''))
      .filter(Boolean)
    return messages.length ? messages.join('. ') : fallback
  }
  const nested = (detail as { detail?: unknown } | undefined)?.detail
  return typeof nested === 'string' ? nested : fallback
}
