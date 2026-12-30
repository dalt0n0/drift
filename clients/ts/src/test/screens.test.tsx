import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { InternalAxiosRequestConfig } from 'axios'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, expect, it, vi } from 'vitest'
import App from '../App'
import { api } from '../api/client'
import { setToken } from '../api/session'

const engagement = {
  id: 'e1', title: 'Spring test', client_name: 'Acme', status: 'active', owner_id: 'u9', max_concurrent_runs: 2,
  authorization_confirmed: false, open_findings: { high: 2 }, to_review: 3, active_runs: 0,
}
const finding = (id: string, title: string) => ({
  id, title, engagement_id: 'e1', severity: 'high', status: 'suggested', affected_target: 'a.example', evidence: {}, retests: [],
  cve_ids: [], tags: [], times_seen: 1, description: 'Text',
})
let role = 'tester'
let requests: { method: string; url: string; body: unknown }[] = []
let filters: unknown[] = [] // of each request for findings
const answers: Record<string, unknown> = {
  '/engagements': { items: [engagement], pages: 1 },
  '/engagements/e1': engagement,
  '/engagements/e1/scope': [],
  '/engagements/e1/members': [],
  '/engagements/e1/runs': { items: [], pages: 1, total: 0 },
  '/engagements/e1/runs?active': { items: [], pages: 1, total: 0 },
  '/engagements/e1/assets': { items: [], pages: 1, total: 0, by_kind: {} },
  '/engagements/e1/credentials': [],
  '/engagements/e1/findings': { findings: [finding('f1', 'First'), finding('f2', 'Second')], pages: 1, total: 2, by_severity: {}, by_status: { suggested: 2 }, by_host: [{ host: 'shop.example.com', count: 2, worst: 'high' }], hosts: 1 },
  '/engagements/e1/findings/bulk': [],
  '/findings/f1/merge': finding('f1', 'First'),
  '/findings/f1': finding('f1', 'First'),
  '/findings/f2': finding('f2', 'Second'),
  '/users/': [],
  '/reports/released': [{ engagement_id: 'e1', title: 'Spring test', version: 1, signed_by: 'Lee', signed_at: '2027-01-01T10:00:00Z' }],
}

beforeEach(() => {
  role = 'tester'
  requests = []
  filters = []
  setToken('token')
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = config.url! + (config.params?.active ? '?active' : '')
    requests.push({ method: config.method!, url, body: config.data && JSON.parse(config.data) })
    if (url === '/engagements/e1/findings') filters.push(config.params)
    const data = url === '/auth/me' ? { id: 'u1', username: 'jane', full_name: 'Jane', role } : answers[url]
    if (data === undefined) throw new Error(`No answer for ${url}`)
    return { data, status: 200, statusText: '', headers: {}, config }
  }
})

const open = (path: string) => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter initialEntries={[path]}><App /></MemoryRouter>
  </QueryClientProvider>,
)

it('shows what needs attention on the start page', async () => {
  open('/')
  const row = (await screen.findByRole('link', { name: 'Spring test' })).closest('tr')!
  expect(within(row).getByText('2 high')).toBeTruthy()
  expect(within(row).getByText('3 to review')).toBeTruthy()
  expect(screen.queryByRole('link', { name: 'Users' })).toBeNull()
})

it('gives a client nothing but approved reports', async () => {
  role = 'client_readonly'
  open('/')
  expect(await screen.findByRole('button', { name: 'Download PDF' })).toBeTruthy()
  expect(requests.map(r => r.url)).toEqual(['/auth/me', '/reports/released'])
})

it('hides pages that the role may not open', async () => {
  open('/audit')
  expect(await screen.findByText('Page not found')).toBeTruthy()
})

it('opens an engagement at the stage the work is in', async () => {
  open('/e/e1')
  expect(await screen.findByRole('heading', { name: 'Findings' })).toBeTruthy()
  expect(screen.getByRole('button', { name: /^To review/ }).getAttribute('aria-pressed')).toBe('true')
  const stages = within(screen.getByRole('navigation', { name: 'Stages' }))
  expect(stages.getByRole('link', { name: 'Review 3 new' }).getAttribute('aria-current')).toBe('page')
  expect(await stages.findByRole('link', { name: 'Setup 3 to do' })).toBeTruthy()
})

it.each([
  ['/e/e1/findings/f2?status=suggested', 'Second'],
  ['/e/e1/assets', 'Targets'],
  ['/e/e1/vault', 'Logins'],
])('still opens the old address %s', async (path, heading) => {
  open(path)
  expect(await screen.findByRole('heading', { name: heading })).toBeTruthy()
})

it('shows what the scanner is doing on every page', async () => {
  const run = {
    id: 'r1', status: 'running', pipeline_config: { plugins: ['httpx', 'ffuf', 'nuclei'], params: {} },
    checkpoint: {
      completed_plugins: ['httpx', 'ffuf'], results: { httpx: { status: 'success' }, ffuf: { status: 'error' } },
      current_plugin: 'nuclei', current_started_at: new Date(Date.now() - 4.5 * 60_000).toISOString(),
    },
  }
  // Continued long after it was created, so it is not among the newest scans
  const before = answers['/engagements/e1/runs?active']
  answers['/engagements/e1/runs?active'] = { items: [run], pages: 1, total: 1 }
  try {
    open('/e/e1/targets')
    const status = await screen.findByRole('link', { name: 'nuclei running for 4 min, 2 of 3 tools done, 1 failed' })
    expect(status.getAttribute('href')).toBe('/e/e1/scans/r1')
    expect(screen.getByRole('link', { name: 'Scan running' })).toBeTruthy()
  } finally {
    answers['/engagements/e1/runs?active'] = before
  }
})

it('says why a scan cannot start', async () => {
  open('/e/e1/scans')
  expect(await screen.findByText(/Add a target to the scope first/)).toBeTruthy()
  expect(screen.getByRole<HTMLButtonElement>('button', { name: 'New scan' }).disabled).toBe(true)
})

it('triages with the keyboard and moves on to the next finding', async () => {
  open('/e/e1/review/f1?status=suggested')
  await screen.findByRole('heading', { name: 'First' })
  await userEvent.keyboard('c')
  expect(await screen.findByRole('heading', { name: 'Second' })).toBeTruthy()
  expect(requests.find(r => r.method === 'patch')).toEqual({ method: 'patch', url: '/findings/f1', body: { status: 'confirmed' } })
})

it('takes the last decision back', async () => {
  open('/e/e1/review/f1?status=suggested')
  await screen.findByRole('heading', { name: 'First' })
  await userEvent.click(screen.getByRole('button', { name: 'False positive' }))
  await screen.findByRole('heading', { name: 'Second' })
  expect(screen.getByText('First: false positive')).toBeTruthy()
  await userEvent.keyboard('u')
  expect(await screen.findByRole('heading', { name: 'First' })).toBeTruthy()
  expect(requests.find(r => r.url.endsWith('/bulk'))?.body).toEqual({ ids: ['f1'], status: 'suggested' })
  expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull()
})

it('cannot undo a decision about a finding that was merged since', async () => {
  open('/e/e1/review/f1?status=all')
  await screen.findByRole('heading', { name: 'First' })
  await userEvent.keyboard('f')
  await screen.findByRole('button', { name: 'Undo' })
  await userEvent.click(screen.getByRole('checkbox', { name: 'Select this page' }))
  await userEvent.click(screen.getByRole('button', { name: 'Merge' }))
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Merge' }))
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  expect(requests.some(r => r.url === '/findings/f1/merge')).toBe(true)
  expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull()
})

it('shows the findings of one host', async () => {
  open('/e/e1/review')
  const hosts = within(await screen.findByRole('navigation', { name: 'Hosts' }))
  await userEvent.click(await hosts.findByRole('button', { name: /shop\.example\.com/ }))
  await waitFor(() => expect(filters.at(-1)).toMatchObject({ host: 'shop.example.com' }))
  expect(hosts.getByRole('button', { name: /shop\.example\.com/ }).getAttribute('aria-pressed')).toBe('true')
})

it('loads findings again each time a tool ends', async () => {
  const run = (done: string[]) => ({
    items: [{ id: 'r1', status: 'pending', pipeline_config: { plugins: ['httpx', 'nuclei'], params: {} }, checkpoint: { results: Object.fromEntries(done.map(name => [name, { status: 'success' }])) } }],
    pages: 1, total: 1,
  })
  const before = answers['/engagements/e1/runs?active']
  answers['/engagements/e1/runs?active'] = run([])
  vi.useFakeTimers({ shouldAdvanceTime: true })
  try {
    open('/e/e1/review')
    await screen.findByRole('link', { name: 'First' })
    await vi.advanceTimersByTimeAsync(4100)
    expect(filters.length).toBe(1)
    answers['/engagements/e1/runs?active'] = run(['httpx'])
    await vi.advanceTimersByTimeAsync(4100)
    await waitFor(() => expect(filters.length).toBe(2))
  } finally {
    vi.useRealTimers()
    answers['/engagements/e1/runs?active'] = before
  }
})

it('does not triage while typing', async () => {
  open('/e/e1/review/f1?status=suggested')
  await screen.findByRole('heading', { name: 'First' })
  await userEvent.type(screen.getByRole('searchbox'), 'cof')
  await waitFor(() => expect(requests.filter(r => r.url === '/engagements/e1/findings').length).toBeGreaterThan(1))
  expect(requests.some(r => r.method === 'patch')).toBe(false)
})

it('asks before deleting', async () => {
  open('/e/e1/review/f1')
  await userEvent.click(await screen.findByRole('button', { name: 'Delete finding' }))
  expect(within(screen.getByRole('dialog')).getByText(/cannot be undone/)).toBeTruthy()
  expect(requests.some(r => r.method === 'delete')).toBe(false)
})
