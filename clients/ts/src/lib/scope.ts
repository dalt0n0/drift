import type { ScopeType } from '../types'

const IP = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]+)$/i

export function scopeType(value: string): ScopeType {
  if (value.includes('://')) return 'url'
  if (value.startsWith('*.')) return 'wildcard'
  const [address, prefix] = value.split('/')
  if (IP.test(address)) return prefix === undefined ? 'ip' : 'cidr'
  return 'domain'
}

/** Read a pasted list: one entry per line, "!" in front excludes it, "#" starts a comment. */
export function parseScope(text: string) {
  const entries = text
    .split(/[\n,]/)
    .map(line => line.replace(/(^|\s)#.*$/, '').trim())
    .filter(Boolean)
    .map(line => {
      const is_excluded = line.startsWith('!')
      const value = line.replace(/^!\s*/, '')
      return { value, type: scopeType(value), is_excluded }
    })
    .filter(entry => entry.value)
  return [...new Map(entries.map(entry => [`${entry.is_excluded} ${entry.value}`, entry])).values()]
}
