import { describe, expect, it } from 'vitest'
import { atLeast, canManage } from '../lib/access'
import { daysLeft, day, fromDateInput, toDateInput } from '../lib/format'
import { parseScope } from '../lib/scope'
import { paramsOf, toRunParams } from '../lib/tools'
import { safeNext } from '../screens/Login'
import type { Engagement, Module, User } from '../types'

describe('dates', () => {
  it('shows the stored day west of London too', () => {
    expect(day('2027-03-05T00:00:00Z')).toContain('5')
    expect(toDateInput(fromDateInput('2027-03-05'))).toBe('2027-03-05')
  })
  it('counts the last day as remaining', () => {
    const end = '2027-03-05T00:00:00Z'
    expect(daysLeft(end, Date.parse('2027-03-05T23:00:00Z'))).toBe(0)
    expect(daysLeft(end, Date.parse('2027-03-06T01:00:00Z'))).toBe(-1)
  })
})

it('reads a pasted scope', () => {
  const text = 'example.com\n *.example.com, 10.0.0.0/8\n! pay.example.com # card data\nhttps://a.example/x\n\n2001:db8::1\n192.0.2.7\nexample.com'
  expect(parseScope(text)).toEqual([
    { value: 'example.com', type: 'domain', is_excluded: false },
    { value: '*.example.com', type: 'wildcard', is_excluded: false },
    { value: '10.0.0.0/8', type: 'cidr', is_excluded: false },
    { value: 'pay.example.com', type: 'domain', is_excluded: true },
    { value: 'https://a.example/x', type: 'url', is_excluded: false },
    { value: '2001:db8::1', type: 'ip', is_excluded: false },
    { value: '192.0.2.7', type: 'ip', is_excluded: false },
  ])
})

it('sends tool settings as the API expects them', () => {
  const tool = (name: string, params: string[]) => ({ name, params }) as Module
  const params = paramsOf([tool('zap', ['active_scan']), tool('feroxbuster', ['filter_codes', 'depth']), tool('netexec', ['password', 'protocol'])])
  expect(params.map(p => p.name)).toEqual(['active_scan', 'filter_codes', 'depth', 'protocol'])
  expect(toRunParams(params, { active_scan: 'no', filter_codes: '403, 404', depth: ' 2 ', protocol: '', other: 'x' }))
    .toEqual({ active_scan: false, filter_codes: ['403', '404'], depth: '2' })
})

it('follows only links into this app after sign-in', () => {
  expect(safeNext('/e/1/findings?status=open')).toBe('/e/1/findings?status=open')
  for (const bad of ['https://evil.example', '//evil.example', '/\\evil.example', null]) expect(safeNext(bad)).toBe('/')
})

it('knows who may manage an engagement', () => {
  const engagement = { owner_id: 'me' } as Engagement
  const user = (id: string, role: User['role']) => ({ id, role }) as User
  expect(canManage(user('me', 'tester'), engagement)).toBe(true)
  expect(canManage(user('other', 'tester'), engagement)).toBe(false)
  expect(canManage(user('other', 'lead'), engagement)).toBe(true)
  expect(atLeast(user('me', 'client_readonly'), 'viewer')).toBe(false)
})
