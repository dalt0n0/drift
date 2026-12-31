import { describe, expect, it } from 'vitest'
import { atLeast, canManage } from '../lib/access'
import { daysLeft, day, fromDateInput, toDateInput } from '../lib/format'
import { parseScope } from '../lib/scope'
import { currentStage, setupTodo } from '../lib/stages'
import { gentleRate, paramsOf, toggleGoal, toRunParams } from '../lib/tools'
import { safeNext } from '../screens/Login'
import type { Engagement, EngagementSummary, Module, ScopeItem, User } from '../types'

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

describe('stages', () => {
  const stage = (e: Partial<EngagementSummary>, scans: number) =>
    currentStage({ status: 'active', to_review: 0, active_runs: 0, ...e } as EngagementSummary, scans)
  it('opens where the work is', () => {
    expect(stage({}, 0)).toBe('setup')
    expect(stage({ active_runs: 1 }, 1)).toBe('scans')
    expect(stage({ active_runs: 1, to_review: 2 }, 1)).toBe('review')
    expect(stage({ to_review: 2 }, 0)).toBe('review') // imported results
    expect(stage({}, 3)).toBe('report')
    expect(stage({ status: 'archived', to_review: 2 }, 0)).toBe('report')
  })
  it('lists what setup still needs', () => {
    const ready = { authorization_filename: 'a.pdf', authorization_confirmed: true, end_date: '2999-01-01T00:00:00Z' } as Engagement
    const target = { is_excluded: false } as ScopeItem
    expect(setupTodo(ready, [target])).toEqual([])
    expect(setupTodo(ready, [{ is_excluded: true } as ScopeItem])).toEqual([expect.stringContaining('target')])
    expect(setupTodo({ ...ready, authorization_confirmed: false }, [target])).toEqual([expect.stringContaining('lead')])
    expect(setupTodo({ ...ready, authorization_expires_at: '2020-01-01T00:00:00Z' }, [target])).toEqual([expect.stringContaining('expired')])
  })
})

it('knows who may manage an engagement', () => {
  const engagement = { owner_id: 'me' } as Engagement
  const user = (id: string, role: User['role']) => ({ id, role }) as User
  expect(canManage(user('me', 'tester'), engagement)).toBe(true)
  expect(canManage(user('other', 'tester'), engagement)).toBe(false)
  expect(canManage(user('other', 'lead'), engagement)).toBe(true)
  expect(atLeast(user('me', 'client_readonly'), 'viewer')).toBe(false)
})

it('combines goals without losing tools that another goal still needs', () => {
  const both = toggleGoal(toggleGoal([], 'surface', true), 'services', true)
  expect(both).toEqual(['subfinder', 'assetfinder', 'dnsx', 'httpx', 'naabu', 'nmap'])
  expect(toggleGoal(both, 'services', false)).toEqual(['subfinder', 'assetfinder', 'dnsx', 'httpx'])
  expect(toggleGoal(['httpx', 'nikto'], 'web', false)).toEqual([])
})

it('keeps a gentle scan below the limit of the engagement', () => {
  expect([null, 100, 20, 5, 1].map(gentleRate)).toEqual([10, 10, 10, 2, 1])
})
