/** Dates without a time (start, end, expiry) are stored as midnight UTC, so they must be
 *  shown in UTC too. Otherwise everyone west of London sees the day before. */
export const day = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleDateString(undefined, { timeZone: 'UTC', dateStyle: 'medium' }) : '—'

export const moment = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—'

export const toDateInput = (iso: string | null | undefined) => iso?.slice(0, 10) ?? ''
export const fromDateInput = (value: string) => (value ? `${value}T00:00:00Z` : null)

const DAY = 24 * 60 * 60 * 1000
/** Whole days until the end of the given date. Negative once it has passed. */
export const daysLeft = (iso: string, now = Date.now()) =>
  Math.floor((Date.parse(iso) + DAY - now) / DAY)

/** "false_positive" → "False positive" */
export const label = (value: string) => {
  const text = value.replace(/[_-]/g, ' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export const plural = (n: number, noun: string, many = `${noun}s`) => `${n} ${n === 1 ? noun : many}`

/** "45 s", "4 min 12 s", "2 h 5 min" */
export function duration(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000))
  const [big, bigUnit, small, smallUnit] = s >= 3600
    ? [Math.floor(s / 3600), 'h', Math.floor((s % 3600) / 60), 'min']
    : [Math.floor(s / 60), 'min', s % 60, 's']
  return [big && `${big} ${bigUnit}`, (small || !big) && `${small} ${smallUnit}`].filter(Boolean).join(' ')
}
