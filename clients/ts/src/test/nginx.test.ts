import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

const config = readFileSync('nginx.conf', 'utf8')
const block = (start: string) => {
  const from = config.indexOf(`location ${start} {`)
  return config.slice(from, config.indexOf('\n    }', from))
}

test('pages get security headers, also on errors', () => {
  const headers = [...block('/').matchAll(/add_header (\S+) "[^"]+" always;/g)].map(m => m[1])
  expect(headers).toEqual(['Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy'])
  expect(block('/')).toContain("script-src 'self';") // no inline scripts, no other servers
})

test('answers of the API keep only its own headers', () => {
  // Outside a location block, nginx would add them to every answer
  expect(config.match(/add_header/g)).toHaveLength(4)
  for (const proxied of ['/api/', '/ws/']) expect(block(proxied)).toContain('proxy_pass')
})
