import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createEngagement, downloadReport, getEngagements, getOrganizations, getReleasedReports } from '../api'
import { Button, Empty, Field, FormDialog, Input, Pending, Pill, SearchBox, Select, useAction, ErrorNotice } from '../components/ui'
import { atLeast } from '../lib/access'
import { useUser } from '../lib/context'
import { day, daysLeft, fromDateInput, label, moment, plural } from '../lib/format'
import { SEVERITIES, type EngagementSummary, type ReleasedReport } from '../types'

export default function Home() {
  return atLeast(useUser(), 'viewer') ? <Portfolio /> : <ClientReports />
}

const GROUPS = { current: 'Current', closed: 'Closed' }
const isClosed = (e: EngagementSummary) => e.status === 'completed' || e.status === 'archived'

function Portfolio() {
  const user = useUser()
  const [adding, setAdding] = useState(false)
  const [q, setQ] = useState('')
  const [group, setGroup] = useState<keyof typeof GROUPS>('current')
  const list = useQuery({ queryKey: ['engagements'], queryFn: getEngagements, refetchInterval: 30_000 })
  if (!list.data) return <Pending query={list} />

  const shown = list.data.filter(e =>
    isClosed(e) === (group === 'closed') && `${e.title} ${e.client_name}`.toLowerCase().includes(q.toLowerCase()))

  return (
    <div className="page">
      <div className="head">
        <h1>Engagements</h1>
        {atLeast(user, 'tester') && <Button variant="primary" icon="plus" onClick={() => setAdding(true)}>New engagement</Button>}
      </div>
      {list.data.length === 0 ? (
        <Empty icon="folder" title="No engagements yet">
          <p>{atLeast(user, 'tester') ? 'Create one to set its scope and start testing.' : 'You will see an engagement here once you are added to it.'}</p>
        </Empty>
      ) : (
        <div className="stack">
          <div className="row">
            <div style={{ width: 280 }}><SearchBox value={q} onChange={setQ} placeholder="Search title or client" /></div>
            <div style={{ width: 130 }}><Select aria-label="Show" value={group} onChange={setGroup} options={GROUPS} /></div>
          </div>
          <div className="card flush table-wrap">
            <table>
              <thead><tr><th>Engagement</th><th>Status</th><th>Open findings</th><th>Needs attention</th><th>Ends</th></tr></thead>
              <tbody>
                {shown.map(e => <EngagementRow key={e.id} engagement={e} />)}
                {shown.length === 0 && <tr><td colSpan={5} className="muted">Nothing matches.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {adding && <NewEngagement onClose={() => setAdding(false)} />}
    </div>
  )
}

function EngagementRow({ engagement: e }: { engagement: EngagementSummary }) {
  const open = SEVERITIES.filter(s => e.open_findings[s])
  const left = e.end_date && !isClosed(e) ? daysLeft(e.end_date) : null
  return (
    <tr>
      <td><Link className="link" to={`/e/${e.id}`}>{e.title}</Link><div className="muted small">{e.client_name}</div></td>
      <td><Pill tone={e.status === 'active' ? 'ok' : undefined}>{label(e.status)}</Pill></td>
      <td>
        <div className="row">
          {open.map(s => <Pill key={s} tone={s}>{e.open_findings[s]} {s}</Pill>)}
          {open.length === 0 && <span className="muted">None</span>}
        </div>
      </td>
      <td>
        <div className="row">
          {e.active_runs > 0 && <Link to={`/e/${e.id}/scans`}><Pill tone="accent">{plural(e.active_runs, 'scan')} running</Pill></Link>}
          {e.to_review > 0 && <Link to={`/e/${e.id}/findings?status=suggested`}><Pill tone="medium">{e.to_review} to review</Pill></Link>}
          {!e.authorization_confirmed && !isClosed(e) && <Link to={`/e/${e.id}`}><Pill>No authorization</Pill></Link>}
        </div>
      </td>
      <td>
        {day(e.end_date)}
        {left !== null && left < 7 && <div className="small" style={{ color: 'var(--high)' }}>{left < 0 ? 'Over' : left === 0 ? 'Last day' : `${plural(left, 'day')} left`}</div>}
      </td>
    </tr>
  )
}

function NewEngagement({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate()
  const client = useQueryClient()
  const clients = useQuery({ queryKey: ['organizations'], queryFn: getOrganizations })
  const [title, setTitle] = useState('')
  const [name, setName] = useState('')
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const save = async () => {
    const known = clients.data?.find(c => c.name.toLowerCase() === name.trim().toLowerCase())
    const engagement = await createEngagement({
      title, client_name: known?.name ?? name.trim(), organization_id: known?.id ?? null,
      start_date: fromDateInput(start), end_date: fromDateInput(end),
    })
    await client.invalidateQueries({ queryKey: ['engagements'] })
    navigate(`/e/${engagement.id}`)
  }
  return (
    <FormDialog title="New engagement" submit="Create" onClose={onClose} onSubmit={save}>
      <Field label="Title"><Input value={title} onChange={setTitle} placeholder="External test, spring 2027" required autoFocus /></Field>
      <Field label="Client">
        <Input value={name} onChange={setName} list="clients" required />
      </Field>
      <datalist id="clients">{clients.data?.map(c => <option key={c.id} value={c.name} />)}</datalist>
      <div className="grid fields">
        <Field label="First day"><Input type="date" value={start} onChange={setStart} max={end || undefined} /></Field>
        <Field label="Last day"><Input type="date" value={end} onChange={setEnd} min={start || undefined} /></Field>
      </div>
      <p className="muted small">Dates are in UTC. Scans are refused outside them.</p>
    </FormDialog>
  )
}

function ClientReports() {
  const reports = useQuery({ queryKey: ['released'], queryFn: getReleasedReports })
  const get = useAction((r: ReleasedReport) => downloadReport(r.engagement_id, { report_type: 'client', format: 'pdf', version: r.version }))
  if (!reports.data) return <Pending query={reports} />
  return (
    <div className="page stack">
      <h1>Reports</h1>
      <ErrorNotice error={get.error} />
      {reports.data.length === 0
        ? <Empty icon="report" title="No reports yet"><p>A report shows up here once the testing team has approved it.</p></Empty>
        : (
          <div className="card flush table-wrap">
            <table>
              <thead><tr><th>Report</th><th>Version</th><th>Approved</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {reports.data.map(r => (
                  <tr key={`${r.engagement_id}${r.version}`}>
                    <td>{r.title}</td><td>{r.version}</td><td>{moment(r.signed_at)}, {r.signed_by}</td>
                    <td><Button size="sm" icon="download" disabled={get.isPending} onClick={() => get.mutate(r)}>Download PDF</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </div>
  )
}
