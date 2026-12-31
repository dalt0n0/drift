import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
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

const failedRun = {
  id: 'r1', engagement_id: 'e1', status: 'failed', created_at: '2027-01-01T10:00:00Z', started_at: '2027-01-01T10:00:00Z',
  pipeline_config: { plugins: ['httpx', 'ffuf', 'nikto', 'nuclei'], params: { target: 'shop.example.com' } },
  error_message: 'ffuf: refused; nikto: broke',
  checkpoint: {
    completed_plugins: ['httpx', 'ffuf', 'nikto', 'nuclei'], current_plugin: null,
    results: {
      httpx: { status: 'success', started_at: '2027-01-01T10:00:00Z', finished_at: '2027-01-01T10:00:20Z', duration_seconds: 20 },
      ffuf: { status: 'error', cause: 'refused', error: 'The site refused 38 requests.', started_at: '2027-01-01T10:00:20Z', finished_at: '2027-01-01T10:01:20Z', duration_seconds: 60, artifacts: ['ffuf.jsonl'] },
      nikto: { status: 'error', cause: 'other', error: 'broke' },
      nuclei: { status: 'left_out' },
    },
  },
}

async function openScan(run: object = failedRun, path = '') {
  answers['/runs/r1'] = run
  answers['/runs/r1/resume'] = run
  answers['/modules'] = [{ name: 'ffuf', params: ['rate'] }, { name: 'nikto', params: [] }, { name: 'nuclei', params: ['rate'] }]
  vi.stubGlobal('WebSocket', class { close() { /* nothing to close */ } })
  open(`/e/e1/scans/r1${path}`)
  return within(await screen.findByRole('list', { name: 'Tools' }))
}

it('runs a refused tool again slower', async () => {
  const tools = await openScan()
  await userEvent.click(tools.getByRole('button', { name: /ffuf Site refused requests/ }))
  const panel = within(screen.getByRole('region', { name: 'Tool' }))
  expect(panel.getByText('The site refused 38 requests.')).toBeTruthy()
  await userEvent.click(panel.getByRole('button', { name: 'Run again slower' }))

  const dialog = within(screen.getByRole('dialog'))
  // A tool that also failed is not left out unnoticed; one that was left out stays out
  expect(dialog.getAllByRole<HTMLInputElement>('checkbox').map(box => box.checked)).toEqual([true, true, false])
  expect(await dialog.findByText('Cannot be slowed down: nikto.')).toBeTruthy()
  await userEvent.click(dialog.getByRole('checkbox', { name: /nikto/ }))
  await userEvent.click(dialog.getByRole('button', { name: 'Continue' }))
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  expect(requests.find(r => r.url === '/runs/r1/resume')?.body).toEqual({ tools: ['ffuf'], requests_per_second: 10 })
})

it('still shows what a tool found before it ran again', async () => {
  const { results } = failedRun.checkpoint
  // The second attempt found the same again, so none of it was new
  const again = { ...results, ffuf: { ...results.ffuf, status: 'success', cause: null, error: null, new_findings: 0 } }
  await openScan({ ...failedRun, status: 'completed', checkpoint: { ...failedRun.checkpoint, results: again } }, '?tool=ffuf')
  const panel = within(screen.getByRole('region', { name: 'Tool' }))
  expect(await panel.findByRole('heading', { name: '2 new findings' })).toBeTruthy()
  expect(panel.getByRole('link', { name: 'First' })).toBeTruthy()
  expect(filters.at(-1)).toMatchObject({ run_id: 'r1', tool: 'ffuf' })
})

it('finishes a scan without its failed tools', async () => {
  await openScan(failedRun, '?tool=nikto')
  await userEvent.click(screen.getByRole('button', { name: 'Leave it out' }))
  const dialog = within(screen.getByRole('dialog'))
  await userEvent.click(dialog.getByRole('checkbox', { name: /ffuf/ }))
  await userEvent.click(dialog.getByRole('button', { name: 'Finish scan' }))
  await waitFor(() => expect(requests.find(r => r.url === '/runs/r1/resume')?.body).toEqual({ tools: [], requests_per_second: 0 }))
})

it('offers no changes to a scan that is running, or to a viewer', async () => {
  await openScan({ ...failedRun, status: 'running' }, '?tool=ffuf')
  expect(screen.getByText('You can run it again when the scan has ended.')).toBeTruthy()
  expect(screen.queryByRole('button', { name: /Run again/ })).toBeNull()
  cleanup()
  role = 'viewer'
  await openScan(failedRun, '?tool=ffuf')
  expect(screen.queryByRole('button', { name: /Run again|Leave it out|Continue/ })).toBeNull()
  expect(screen.queryByRole('button', { name: 'ffuf.jsonl' })).toBeNull()
})

it('shows older scans without a timeline', async () => {
  const old = { httpx: { status: 'success', duration_seconds: 5 }, ffuf: { status: 'error', error: 'exit 1' } }
  const tools = await openScan({ ...failedRun, checkpoint: { ...failedRun.checkpoint, results: old } })
  expect(tools.getByRole('button', { name: 'httpx Done 5 s' })).toBeTruthy()
  expect(tools.getByRole('button', { name: /ffuf Failed/ })).toBeTruthy()
  expect(document.querySelector('.bar')).toBeNull()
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

const planned = (name: string, extra: object = {}) => ({ name, blocked: null, after_discovery: false, unusable_targets: [], own_speed: false, requests_per_second: null, ...extra })
async function openPlan(plugins: object[], path = '') {
  answers['/modules'] = [
    { name: 'httpx', category: 'recon', params: ['rate'], target_form: 'any' },
    { name: 'katana', category: 'web', params: ['depth', 'rate_limit'], target_form: 'url' },
    { name: 'nikto', category: 'web', params: [], target_form: 'url', is_intrusive: true },
  ]
  answers['/engagements/e1/runs/dry-run'] = { plugins, problems: [] }
  const before = answers['/engagements/e1/scope']
  answers['/engagements/e1/scope'] = [{ id: 's1', type: 'domain', value: 'example.com', is_excluded: false }, { id: 's2', type: 'cidr', value: '203.0.113.0/24', is_excluded: false }, { id: 's3', type: 'domain', value: 'pay.example.com', is_excluded: true }]
  open(`/e/e1/scans/new${path}`)
  await screen.findByRole('heading', { name: 'Plan a scan' })
  answers['/engagements/e1/scope'] = before
}

it('starts only the tools that the server says will run', async () => {
  await openPlan([
    planned('httpx', { requests_per_second: 10 }), planned('katana', { requests_per_second: 10, after_discovery: true }),
    planned('nikto', { blocked: { cause: 'speed_limit', text: 'nikto cannot keep to a limit.' } }),
  ])
  const start = screen.getByRole<HTMLButtonElement>('button', { name: 'Start scan' })
  expect(screen.getByText('Choose a target.')).toBeTruthy()
  expect(start.disabled).toBe(true)
  expect(screen.queryByRole('checkbox', { name: 'pay.example.com' })).toBeNull()

  await userEvent.click(screen.getByRole('checkbox', { name: 'example.com' }))
  await userEvent.type(screen.getByLabelText(/Add another target/), 'https://www.example.com/shop, 203.0.113.9{Enter}')
  await userEvent.click(screen.getByRole('button', { name: 'Remove 203.0.113.9' }))
  await userEvent.click(screen.getByLabelText(/Find what is exposed/))
  await userEvent.click(screen.getByLabelText(/Check web applications/))
  await userEvent.click(screen.getByLabelText(/^Gentle/))
  expect(within(await screen.findByRole('list', { name: 'Will not run' })).getByText('nikto cannot keep to a limit.')).toBeTruthy()
  expect(within(screen.getByRole('list', { name: 'Will run' })).getByText('At most 10 a second. Tests what the tools before it find.')).toBeTruthy()

  answers['/engagements/e1/runs'] = { items: [], pages: 1, total: 0, id: 'r1' }
  await waitFor(() => expect(start.disabled).toBe(false))
  await userEvent.click(start)
  await waitFor(() => expect(requests.find(r => r.method === 'post' && r.url === '/engagements/e1/runs')?.body).toEqual({
    plugin_names: ['httpx', 'katana'], targets: ['example.com', 'https://www.example.com/shop'],
    safe_mode: false, chain: true, requests_per_second: 10, credential_id: null, params: {},
  }))
})

it('opens with a target from the address', async () => {
  await openPlan([planned('httpx')], '?target=www.example.com')
  expect(screen.getByRole('button', { name: 'Remove www.example.com' })).toBeTruthy()
  expect(await screen.findByRole('heading', { name: 'Runs 1 tool in this order' })).toBeTruthy()
})
