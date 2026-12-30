import { useEffect, useRef } from 'react'
import { Link, NavLink, Outlet, useLocation, useMatch, useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { getMe, logout } from '../api'
import { clearToken } from '../api/session'
import { atLeast, ROLE_LABELS } from '../lib/access'
import { day, daysLeft, plural } from '../lib/format'
import { isClosed, setupTodo, useActiveRuns, useEngagements, useRuns, useScope } from '../lib/stages'
import type { EngagementSummary, Run } from '../types'
import { IconButton, Pending } from './ui'

export default function Shell() {
  const navigate = useNavigate()
  const client = useQueryClient()
  const engagementId = useMatch('/e/:id/*')?.params.id
  const me = useQuery({ queryKey: ['me'], queryFn: getMe })
  const user = me.data
  const staff = !!user && atLeast(user, 'viewer')
  const engagements = useEngagements(staff)
  if (!user) return <Pending query={me} />

  const signOut = async () => {
    await logout().catch(() => undefined) // the session may be over already
    clearToken()
    client.clear()
    navigate('/login', { replace: true })
  }
  const inside = staff && engagementId
  const engagement = engagements.data?.find(e => e.id === engagementId)

  return (
    <div className="shell">
      <header className="topbar">
        <Link to="/" className="brand">Drift</Link>
        {inside ? (
          <>
            <select
              className="input" aria-label="Engagement" value={engagementId}
              onChange={event => navigate(`/e/${event.target.value}`)}
            >
              {!engagement && <option value={engagementId}>…</option>}
              {engagements.data?.map(e => <option key={e.id} value={e.id}>{e.title}</option>)}
            </select>
            <Stages id={engagementId} engagement={engagement} />
          </>
        ) : (
          <nav className="nav" aria-label="Main">
            <NavLink to="/" end>{staff ? 'Engagements' : 'Reports'}</NavLink>
            {atLeast(user, 'tester') && <NavLink to="/clients">Clients</NavLink>}
            {atLeast(user, 'admin') && <NavLink to="/users">Users</NavLink>}
            {atLeast(user, 'admin') && <NavLink to="/audit">Audit log</NavLink>}
          </nav>
        )}
        <div className="who">
          <Link to="/account">{user.full_name || user.username}<span className="muted">, {ROLE_LABELS[user.role].toLowerCase()}</span></Link>
          <IconButton icon="logout" label="Sign out" onClick={signOut} />
        </div>
      </header>
      <main className="content"><Outlet context={{ user }} /></main>
      {inside && <StatusLine id={engagementId} engagement={engagement} />}
    </div>
  )
}

/** The four stages of the work, and the reference pages behind them. */
function Stages({ id, engagement: e }: { id: string; engagement?: EngagementSummary }) {
  const scope = useScope(id)
  const runs = useRuns(id)
  const todo = e && scope.data && !isClosed(e) ? setupTodo(e, scope.data).length : undefined
  const active = !!useActiveRuns(id).data?.total
  useFreshResults(id)
  const bar = useRef<HTMLDivElement>(null)
  const { pathname } = useLocation()
  // On a phone the current page may be outside the part of the bar that is in view
  useEffect(() => {
    const current = bar.current?.querySelector<HTMLElement>('[aria-current]')
    if (bar.current && current) bar.current.scrollLeft = current.offsetLeft + current.offsetWidth - bar.current.clientWidth
  }, [pathname, todo, active, e?.to_review])
  const link = (path: string, name: string, note?: string) => (
    <NavLink to={`/e/${id}/${path}`}>{name}{note && <>{' '}<span className="muted">{note}</span></>}</NavLink>
  )
  return (
    <div className="stages" ref={bar}>
      <nav className="nav" aria-label="Stages">
        {link('setup', 'Setup', todo === undefined ? undefined : todo ? `${todo} to do` : 'ready')}
        {link('scans', 'Scan', active ? 'running' : runs.data?.total ? String(runs.data.total) : undefined)}
        {link(e?.to_review ? 'review?status=suggested' : 'review', 'Review', e?.to_review ? `${e.to_review} new` : undefined)}
        {link('report', 'Report')}
      </nav>
      <nav className="nav apart" aria-label="Reference">{link('targets', 'Targets')}</nav>
    </div>
  )
}

function StatusLine({ id, engagement: e }: { id: string; engagement?: EngagementSummary }) {
  const active = useActiveRuns(id)
  if (!active.data) return null
  const { items, total } = active.data
  // The oldest one started first
  const run = items.filter(r => r.status === 'running').at(-1) ?? items.at(-1)
  return (
    <footer className="statusline" aria-label="Scan status">
      {run ? <Link className="link" to={`/e/${id}/scans/${run.id}`}>{progress(run)}</Link> : <span>No scan running</span>}
      {total > 1 && <span>{plural(total - 1, 'more scan')}</span>}
      {e?.max_requests_per_second && <span className="extra">At most {plural(e.max_requests_per_second, 'request')} a second</span>}
      {e && <span className="right">{testingDays(e)}</span>}
    </footer>
  )
}

/** Reloads what a scan adds to, each time one of its tools ends. */
function useFreshResults(id: string) {
  const client = useQueryClient()
  const runs = useActiveRuns(id).data?.items
  const done = runs?.map(r => `${r.id} ${Object.keys(r.checkpoint?.results ?? {})}`).join()
  const seen = useRef({ id, done })
  useEffect(() => {
    const before = seen.current
    seen.current = { id, done }
    if (before.id !== id || before.done === undefined || done === undefined || before.done === done) return
    for (const key of ['findings', 'assets', 'engagements', 'runs']) client.invalidateQueries({ queryKey: [key] })
  }, [client, id, done])
}

function testingDays(e: EngagementSummary) {
  if (isClosed(e)) return 'Closed'
  if (e.start_date && Date.parse(e.start_date) > Date.now()) return `Testing starts on ${day(e.start_date)}`
  if (!e.end_date) return 'No end date set'
  return daysLeft(e.end_date) < 0 ? `Testing ended on ${day(e.end_date)}` : `Testing allowed until ${day(e.end_date)}`
}

function progress(run: Run) {
  if (run.status === 'pending') return 'A scan is waiting to start'
  const { completed_plugins: done = [], current_plugin: tool, current_started_at: since, results = {} } = run.checkpoint ?? {}
  const failed = Object.values(results).filter(r => r.status === 'error').length
  const minutes = since ? Math.floor((Date.now() - Date.parse(since)) / 60_000) : 0
  return [
    `${tool ?? 'Scan'} running${minutes > 0 ? ` for ${minutes} min` : ''}`,
    `${done.length} of ${plural(run.pipeline_config?.plugins.length ?? 0, 'tool')} done`,
    ...(failed ? [`${failed} failed`] : []),
  ].join(', ')
}
