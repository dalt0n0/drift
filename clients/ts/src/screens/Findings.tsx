import { Fragment, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  bulkUpdateFindings, createFinding, deleteFinding, getFinding, getFindings, getMembers, getUsers, mergeFindings, retestFinding, updateFinding,
} from '../api'
import {
  Button, ConfirmButton, Empty, ErrorNotice, Field, FindingStatusPill, FormDialog, Input, Pager, Pending, Pill, SearchBox, Select, SeverityPill,
  Textarea, useAction,
} from '../components/ui'
import { OutputPanel } from '../components/Output'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { label, moment, plural } from '../lib/format'
import { useActiveRuns } from '../lib/stages'
import { FINDING_STATUSES, SEVERITIES, type Engagement, type Finding, type FindingStatus, type Severity } from '../types'

const VIEWS: Record<string, { name: string; status?: FindingStatus[] }> = {
  suggested: { name: 'To review', status: ['suggested'] },
  open: { name: 'Open', status: ['open', 'confirmed'] },
  closed: { name: 'Closed', status: ['remediated', 'accepted_risk', 'false_positive', 'duplicate'] },
  all: { name: 'All' },
}

/** Everyone a finding can be given to: the team, and those who see every engagement. */
function useAssignees(e: Engagement) {
  const { user } = useEngagement()
  const enabled = atLeast(user, 'tester')
  const members = useQuery({ queryKey: ['members', e.id], queryFn: () => getMembers(e.id), enabled })
  const users = useQuery({ queryKey: ['users'], queryFn: getUsers, enabled })
  return users.data?.filter(u => u.is_active && (atLeast(u, 'lead') || u.id === e.owner_id || members.data?.some(m => m.user_id === u.id))) ?? []
}

const NO_HOST = '-' // in the address: findings that belong to no single host

type Decision = { text: string; before: Pick<Finding, 'id' | 'status'>[] }

export default function Findings() {
  const { engagement } = useEngagement()
  return <Review key={engagement.id} />
}

/** The hosts, the findings on them, and the open finding, side by side. */
function Review() {
  const { user, engagement: e } = useEngagement()
  const { findingId } = useParams()
  const navigate = useNavigate()
  const client = useQueryClient()
  const [search, setSearch] = useSearchParams()
  const [picked, setPicked] = useState<string[]>([])
  const [adding, setAdding] = useState(false)
  // Merging or deleting ends this: undoing would bring a merged finding back
  const [last, setLast] = useState<Decision | null>(null)
  const tester = atLeast(user, 'tester')
  const run = useActiveRuns(e.id).data?.items.filter(r => r.status === 'running').at(-1)

  const wanted = search.get('status') ?? 'open'
  const view = wanted in VIEWS ? wanted : 'open'
  const severity = (search.get('severity') ?? '') as Severity | ''
  const host = search.get('host') ?? ''
  const q = search.get('q') ?? ''
  const page = Number(search.get('page') ?? 1)
  const mine = search.get('mine') === '1'
  const update = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(search)
    for (const [key, value] of Object.entries({ page: undefined, ...changes })) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    setPicked([])
    setSearch(next, { replace: true })
  }

  const list = useQuery({
    queryKey: ['findings', e.id, view, severity, host, q, page, mine],
    queryFn: () => getFindings(e.id, {
      status: VIEWS[view].status, severity: severity ? [severity] : undefined, q: q || undefined,
      host: host === NO_HOST ? '' : host || undefined, assignee_id: mine ? user.id : undefined, page,
    }),
    placeholderData: keepPreviousData,
  })
  const items = list.data?.findings ?? []
  const count = (name: string) => VIEWS[name].status?.reduce((sum, s) => sum + (list.data?.by_status[s] ?? 0), 0)
  const path = (id: string) => `/e/${e.id}/review/${id}?${search}`

  // Decisions can empty the last page
  const pages = list.data?.pages ?? page
  useEffect(() => {
    if (page > pages && !list.isPlaceholderData) update({ page: String(pages) })
  })

  const index = items.findIndex(f => f.id === findingId)
  const go = (step: number) => {
    const next = items[index < 0 ? 0 : index + step]
    if (next) navigate(path(next.id))
  }
  const reloads = [['findings', e.id], ['finding'], ['engagements']]
  const triage = useAction(({ id, status }: { id: string; status: FindingStatus }) => updateFinding(id, { status }), ...reloads)
  /** After a decision the finding leaves the list, so open the one after it. */
  const decide = (f: Finding, status: FindingStatus) => {
    if (f.status === status) return
    const at = items.findIndex(item => item.id === f.id)
    const next = at >= 0 && VIEWS[view].status && !VIEWS[view].status.includes(status) ? items[at + 1] ?? items[at - 1] : undefined
    triage.mutate({ id: f.id, status }, {
      onSuccess: () => {
        setLast({ text: `${f.title}: ${label(status).toLowerCase()}`, before: [{ id: f.id, status: f.status }] })
        if (next) navigate(path(next.id))
      },
    })
  }
  const undo = useAction(async ({ before }: Decision) => {
    for (const status of new Set(before.map(f => f.status))) {
      await bulkUpdateFindings(e.id, { ids: before.filter(f => f.status === status).map(f => f.id), status })
    }
  }, ...reloads)
  const takeBack = (decision: Decision) => undo.mutate(decision, {
    onSuccess: () => {
      setLast(null)
      if (decision.before.length === 1) navigate(path(decision.before[0].id))
    },
  })

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement
      if (event.ctrlKey || event.metaKey || event.altKey || target.closest('input:not([type=checkbox]), textarea, select, dialog')) return
      const status = ({ c: 'confirmed', o: 'open', f: 'false_positive', r: 'remediated' } as const)[event.key as 'c']
      const finding = client.getQueryData<Finding>(['finding', findingId])
      if (event.key === 'j') go(1)
      else if (event.key === 'k') go(-1)
      else if (event.key === 'u' && last && !undo.isPending) takeBack(last)
      else if (status && tester && finding && !triage.isPending) decide(finding, status)
      else return
      event.preventDefault()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  })

  const hosts = list.data?.by_host ?? []
  const everyHost = !list.data || list.data.hosts === hosts.length
  const choices: { value: string; name: string; count?: number; worst?: Severity }[] = [
    { value: '', name: 'All hosts', count: everyHost ? hosts.reduce((sum, h) => sum + h.count, 0) : undefined, worst: hosts[0]?.worst },
    ...hosts.map(h => ({ value: h.host || NO_HOST, name: h.host || 'No single host', count: h.count, worst: h.worst })),
  ]
  // The other filters can leave the chosen host without findings
  if (host && !choices.some(c => c.value === host)) choices.splice(1, 0, { value: host, name: host === NO_HOST ? 'No single host' : host, count: 0 })

  return (
    <div className="review">
      <div className={findingId ? 'panes has-detail' : 'panes'}>
        <nav className="hosts" aria-label="Hosts">
          <h2>{plural(list.data?.hosts ?? 0, 'host')}</h2>
          {choices.map(c => (
            <button key={c.value} aria-pressed={host === c.value} title={c.name} onClick={() => update({ host: c.value })}>
              <span className={c.value && c.value !== NO_HOST ? 'mono' : undefined}>{c.name}</span>
              <span className="tone" data-tone={c.worst}>{c.count}</span>
            </button>
          ))}
          {!everyHost && <p className="muted small">The {hosts.length} with the most serious findings. Search to find others.</p>}
        </nav>
        <section className="findings" aria-label="Findings">
          <div className="findings-head">
            <div className="row">
              <h1>Findings</h1>
              <div className="tabs" role="group" aria-label="Status">
                {Object.entries(VIEWS).map(([key, { name }]) => (
                  <button key={key} className={view === key ? 'active' : ''} aria-pressed={view === key} onClick={() => update({ status: key })}>{name} {count(key)}</button>
                ))}
              </div>
              {tester && <Button size="sm" icon="plus" className="right" onClick={() => setAdding(true)}>Add</Button>}
            </div>
            <div className="row">
              <div style={{ flex: '1 1 160px' }}><SearchBox value={q} onChange={value => update({ q: value })} placeholder="Search findings" /></div>
              <Select
                className="input host-choice" aria-label="Host" value={host} onChange={value => update({ host: value })}
                options={Object.fromEntries(choices.map(c => [c.value, c.count === undefined ? c.name : `${c.name} (${c.count})`])) as Record<string, string>}
              />
              <Select
                aria-label="Severity" value={severity} onChange={value => update({ severity: value })} style={{ width: 130 }}
                options={{ '': 'Any severity', ...Object.fromEntries(SEVERITIES.map(s => [s, `${label(s)} (${list.data?.by_severity[s] ?? 0})`])) } as Record<Severity | '', string>}
              />
              <label className="check small"><input type="checkbox" checked={mine} onChange={ev => update({ mine: ev.target.checked ? '1' : undefined })} />Assigned to me</label>
            </div>
          </div>
          {picked.length > 0 && <BulkBar engagement={e} picked={picked} items={items} onDone={() => setPicked([])} onDecided={setLast} onMerged={() => setLast(null)} />}
          <div className="findings-scroll">
            <Pending query={list}>
              {items.length === 0
                ? <Empty icon="bug" title={view === 'suggested' && !severity && !host && !q && !mine ? 'Nothing to review' : 'No findings here'} />
                : <Table items={items} current={findingId} path={path} picked={tester ? picked : undefined} onPick={setPicked} />}
              <Pager page={page} pages={pages} onChange={p => update({ page: String(p) })} />
            </Pending>
          </div>
          {run && <OutputPanel key={run.id} run={run} />}
        </section>
        <section key={findingId} className="detail" aria-label="Finding">
          {findingId
            ? <Detail id={findingId} back={`/e/${e.id}/review?${search}`} onDecide={decide} onDeleted={() => setLast(null)} busy={triage.isPending} error={triage.error ?? undo.error} />
            : <Empty icon="bug" title="Select a finding" />}
        </section>
      </div>
      {tester && (
        <div className="decisions">
          <div role="status">{last && <span>{last.text}</span>}</div>
          {last && <Button size="sm" disabled={undo.isPending} onClick={() => takeBack(last)}>Undo</Button>}
          <span className="keys right">Keys: J next, K previous, C confirm, O open, F false positive, R remediated, U undo</span>
        </div>
      )}
      {adding && <EditFinding engagement={e} onClose={() => setAdding(false)} onSaved={f => navigate(`/e/${e.id}/review/${f.id}`)} />}
    </div>
  )
}

/** Without "picked" the rows cannot be selected. */
function Table({ items, current, path, picked, onPick }: {
  items: Finding[]; current?: string; path: (id: string) => string; picked?: string[]; onPick: (ids: string[]) => void
}) {
  const navigate = useNavigate()
  const row = useRef<HTMLTableRowElement>(null)
  useEffect(() => {
    row.current?.scrollIntoView?.({ block: 'nearest' })
  }, [current])
  return (
    <table>
      <thead>
        <tr>
          {picked && (
            <th className="pick">
              <input type="checkbox" aria-label="Select this page" checked={picked.length === items.length} onChange={ev => onPick(ev.target.checked ? items.map(f => f.id) : [])} />
            </th>
          )}
          <th className="severity">Severity</th><th>Finding</th><th className="target">Target</th><th className="tool">Tool</th><th className="status">Status</th>
        </tr>
      </thead>
      <tbody>
        {items.map(f => (
          <tr
            key={f.id} ref={f.id === current ? row : undefined} className={f.id === current ? 'active' : undefined}
            // The link is for the keyboard; with a mouse the whole row works
            onClick={ev => { if (!(ev.target as HTMLElement).closest('a, input')) navigate(path(f.id)) }}
          >
            {picked && (
              <td className="pick">
                <input
                  type="checkbox" aria-label={`Select ${f.title}`} checked={picked.includes(f.id)}
                  onChange={ev => onPick(ev.target.checked ? [...picked, f.id] : picked.filter(id => id !== f.id))}
                />
              </td>
            )}
            <td className="severity tone" data-tone={f.severity}>{label(f.severity)}</td>
            <td>
              <Link to={path(f.id)} aria-current={f.id === current || undefined}>{f.title}</Link>
              <div className="also mono muted small">{f.affected_target}</div>
            </td>
            <td className="target mono" title={f.affected_target}>{f.affected_target}</td>
            <td className="tool mono">{f.discovered_by || 'manual'}</td>
            <td className="status muted">{f.status === 'suggested' ? 'To review' : label(f.status)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function BulkBar({ engagement: e, picked, items, onDone, onDecided, onMerged }: {
  engagement: Engagement; picked: string[]; items: Finding[]; onDone: () => void; onDecided: (decision: Decision) => void; onMerged: () => void
}) {
  const assignees = useAssignees(e)
  const [into, setInto] = useState<string | null>(null)
  const change = useAction((body: Parameters<typeof bulkUpdateFindings>[1]) => bulkUpdateFindings(e.id, body), ['findings', e.id], ['finding'], ['engagements'])
  const merge = useAction((id: string) => mergeFindings(id, picked.filter(p => p !== id)), ['findings', e.id], ['finding'], ['engagements'])
  const apply = (body: { status?: FindingStatus; severity?: Severity; assignee_id?: string }) => {
    const before = items.filter(f => picked.includes(f.id)).map(({ id, status }) => ({ id, status }))
    change.mutate({ ids: picked, ...body }, {
      onSuccess: () => {
        if (body.status) onDecided({ text: `${plural(before.length, 'finding')}: ${label(body.status).toLowerCase()}`, before })
        onDone()
      },
    })
  }
  return (
    <div className="findings-head" role="group" aria-label="Selected findings">
      <strong className="small">{picked.length} selected</strong>
      <div className="row">
        <select className="input" style={{ width: 'auto' }} aria-label="Set status" value="" onChange={ev => apply({ status: ev.target.value as FindingStatus })}>
          <option value="">Status…</option>
          {FINDING_STATUSES.filter(s => s !== 'suggested' && s !== 'duplicate').map(s => <option key={s} value={s}>{label(s)}</option>)}
        </select>
        <select className="input" style={{ width: 'auto' }} aria-label="Set severity" value="" onChange={ev => apply({ severity: ev.target.value as Severity })}>
          <option value="">Severity…</option>
          {SEVERITIES.map(s => <option key={s} value={s}>{label(s)}</option>)}
        </select>
        <select className="input" style={{ width: 'auto' }} aria-label="Assign to" value="" onChange={ev => apply({ assignee_id: ev.target.value })}>
          <option value="">Assign…</option>
          {assignees.map(u => <option key={u.id} value={u.id}>{u.full_name || u.username}</option>)}
        </select>
        {picked.length > 1 && <Button size="sm" onClick={() => setInto(picked[0])}>Merge</Button>}
      </div>
      <ErrorNotice error={change.error} />
      {into && (
        <FormDialog title={`Merge ${picked.length} findings`} submit="Merge" onClose={() => setInto(null)} onSubmit={async () => { await merge.mutateAsync(into); onMerged(); onDone() }}>
          <Field label="Keep this one" hint="The others are marked as its duplicates and leave the report.">
            <Select value={into} onChange={setInto} options={Object.fromEntries(items.filter(f => picked.includes(f.id)).map(f => [f.id, `${f.title} (${f.affected_target})`]))} />
          </Field>
        </FormDialog>
      )}
    </div>
  )
}

const RETESTS = { still_present: 'Still present', not_found: 'Not found again', inconclusive: 'No clear result' }

function Detail({ id, back, onDecide, onDeleted, busy, error }: {
  id: string; back: string; onDecide: (f: Finding, status: FindingStatus) => void; onDeleted: () => void; busy: boolean; error: unknown
}) {
  const { user, engagement: e } = useEngagement()
  const navigate = useNavigate()
  const tester = atLeast(user, 'tester')
  const assignees = useAssignees(e)
  const [editing, setEditing] = useState(false)
  const finding = useQuery({ queryKey: ['finding', id], queryFn: () => getFinding(id) })
  const keys = [['finding', id], ['findings', e.id]]
  const assign = useAction((assignee_id: string | null) => updateFinding(id, { assignee_id }), ...keys)
  const retest = useAction(() => retestFinding(id), ['runs', e.id], ['engagements'])
  const remove = useAction(() => deleteFinding(id), ['findings', e.id], ['engagements'])
  const f = finding.data
  if (!f) return <><Link className="btn ghost sm back" to={back}>Back to list</Link><Pending query={finding} /></>
  if (f.engagement_id !== e.id) return <Empty icon="search" title="Finding not found" />

  return (
    <article className="stack">
      <div className="back"><Link className="btn ghost sm" to={back}>Back to list</Link></div>
      <div>
        <h1>{f.title}</h1>
        <p className="mono muted">{f.affected_target}</p>
      </div>
      <div className="row">
        <SeverityPill severity={f.severity} />
        <FindingStatusPill status={f.status} />
        {f.cvss_score != null && <Pill>CVSS {f.cvss_score}</Pill>}
        {f.cisa_kev && <Pill tone="critical">Known to be exploited</Pill>}
        {f.cve_ids.map(cve => <Pill key={cve}>{cve}</Pill>)}
        {f.cwe && <Pill>{f.cwe}</Pill>}
        {f.tags.map(tag => <Pill key={tag}>{tag}</Pill>)}
      </div>
      {f.status === 'suggested' && <p className="muted small">A tool suggested this. It stays out of the report until someone reviews it.</p>}
      {tester && f.status === 'suggested' && (
        <div className="row">
          <Button variant="primary" disabled={busy} onClick={() => onDecide(f, 'confirmed')}>Confirm</Button>
          <Button disabled={busy} onClick={() => onDecide(f, 'false_positive')}>False positive</Button>
        </div>
      )}
      {tester && (
        <div className="row">
          <div style={{ width: 160 }}><Select aria-label="Status" value={f.status} options={FINDING_STATUSES} onChange={s => onDecide(f, s)} /></div>
          <div style={{ width: 180 }}>
            <Select
              aria-label="Assigned to" value={f.assignee_id ?? ''} onChange={value => assign.mutate(value || null)}
              options={{ '': 'Not assigned', ...Object.fromEntries(assignees.map(u => [u.id, u.full_name || u.username])) } as Record<string, string>}
            />
          </div>
          <Button size="sm" icon="edit" onClick={() => setEditing(true)}>Edit</Button>
          {f.run_id && (
            <Button size="sm" icon="refresh" disabled={retest.isPending} onClick={() => retest.mutate(undefined, { onSuccess: run => navigate(`/e/${e.id}/scans/${run.id}`) })}>Retest</Button>
          )}
          <ConfirmButton title="Delete finding" action="Delete" onConfirm={async () => { await remove.mutateAsync(undefined); onDeleted(); navigate(back) }}
            body={<>This deletes <strong>{f.title}</strong> with its evidence and cannot be undone. To keep a record, mark it as a false positive instead.</>} />
        </div>
      )}
      <ErrorNotice error={error ?? assign.error ?? retest.error} />
      <Section title="Description" text={f.description} />
      <section className="stack tight">
        <h2>Evidence</h2>
        <Evidence evidence={f.evidence} />
        {Object.keys(f.evidence).length === 0 && <p className="muted">None recorded.</p>}
      </section>
      <Section title="Remediation" text={f.remediation} empty="Not written yet. The report uses general advice for this kind of finding." />
      <Section title="Internal notes" text={f.notes} empty="None. Notes never reach the client." />
      {f.retests.length > 0 && (
        <section className="stack tight">
          <h2>Retests</h2>
          {f.retests.map(r => (
            <div key={r.run_id} className="row small">
              <Pill tone={r.outcome === 'still_present' ? 'high' : r.outcome === 'not_found' ? 'ok' : undefined}>{RETESTS[r.outcome]}</Pill>
              <Link className="link" to={`/e/${e.id}/scans/${r.run_id}`}>{moment(r.at)}</Link>
            </div>
          ))}
        </section>
      )}
      <p className="muted small">
        Found by {f.discovered_by || 'a person'} on {moment(f.created_at)}, seen {plural(f.times_seen, 'time')}.
        {f.run_id && <> <Link className="link" to={`/e/${e.id}/scans/${f.run_id}`}>Open the scan</Link></>}
      </p>
      {editing && <EditFinding engagement={e} finding={f} onClose={() => setEditing(false)} />}
    </article>
  )
}

/** The request and response first, then short values as a list, then other long ones. Leaves out what is empty. */
function Evidence({ evidence }: { evidence: Record<string, unknown> }) {
  const { raw, ...rest } = evidence
  const all = { ...rest, ...(raw && typeof raw === 'object' ? raw : { raw }) }
  const entries = Object.entries(all)
    .filter(([, value]) => value != null && value !== '' && !(Array.isArray(value) && value.length === 0))
    .map(([key, value]) => {
      const flat = Array.isArray(value) && value.every(v => typeof v !== 'object')
      return [key, flat ? value.join('\n') : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value)] as const
    })
  const exchange = (key: string) => key === 'request' || key === 'response'
  const long = (value: string) => value.length > 200 || value.includes('\n')
  const blocks = (some: typeof entries) => some.map(([key, value]) => <div key={key}><h3>{label(key)}</h3><pre className="block">{value}</pre></div>)
  return (
    <>
      {blocks(entries.filter(([key]) => exchange(key)).sort(([a], [b]) => a.localeCompare(b)))}
      <dl className="facts">
        {entries.filter(([key, value]) => !exchange(key) && !long(value)).map(([key, value]) => <Fragment key={key}><dt>{label(key)}</dt><dd className="mono">{value}</dd></Fragment>)}
      </dl>
      {blocks(entries.filter(([key, value]) => !exchange(key) && long(value)))}
    </>
  )
}

function Section({ title, text, empty = 'None.' }: { title: string; text: string | null; empty?: string }) {
  return <section className="stack tight"><h2>{title}</h2>{text ? <p className="pre">{text}</p> : <p className="muted">{empty}</p>}</section>
}

function EditFinding({ engagement: e, finding: f, onClose, onSaved }: { engagement: Engagement; finding?: Finding; onClose: () => void; onSaved?: (f: Finding) => void }) {
  const [form, setForm] = useState({
    title: f?.title ?? '', affected_target: f?.affected_target ?? '', severity: f?.severity ?? 'medium' as Severity,
    cvss_vector: f?.cvss_vector ?? '', cve_ids: f?.cve_ids.join(', ') ?? '', cwe: f?.cwe ?? '', tags: f?.tags.join(', ') ?? '',
    description: f?.description ?? '', remediation: f?.remediation ?? '', notes: f?.notes ?? '',
  })
  const set = (key: keyof typeof form) => (value: string) => setForm({ ...form, [key]: value })
  const list = (text: string) => text.split(',').map(s => s.trim()).filter(Boolean)
  const save = useAction(async () => {
    const body = {
      ...form, cve_ids: list(form.cve_ids), tags: list(form.tags),
      cvss_vector: form.cvss_vector.trim() || null, cwe: form.cwe.trim().toUpperCase() || null,
      remediation: form.remediation || null, notes: form.notes || null,
      // The score belongs to the vector
      ...(f?.cvss_vector && !form.cvss_vector.trim() && { cvss_score: null }),
    }
    const saved = f ? await updateFinding(f.id, body) : await createFinding(e.id, body)
    onSaved?.(saved)
  }, ['findings', e.id], ['finding'], ['engagements'])
  return (
    <FormDialog title={f ? 'Edit finding' : 'Add finding'} submit="Save" wide onClose={onClose} onSubmit={() => save.mutateAsync(undefined)}>
      <Field label="Title"><Input value={form.title} onChange={set('title')} maxLength={512} required autoFocus /></Field>
      <div className="grid fields">
        <Field label="Affected target"><Input value={form.affected_target} onChange={set('affected_target')} maxLength={512} /></Field>
        <Field label="Severity"><Select value={form.severity} onChange={set('severity')} options={SEVERITIES} /></Field>
      </div>
      <Field label="Description"><Textarea value={form.description} onChange={set('description')} rows={5} /></Field>
      <Field label="Remediation"><Textarea value={form.remediation} onChange={set('remediation')} /></Field>
      <Field label="Internal notes" hint="Never shown to the client."><Textarea value={form.notes} onChange={set('notes')} rows={2} /></Field>
      <div className="grid fields">
        <Field label="CVSS 3.1 vector"><Input value={form.cvss_vector} onChange={set('cvss_vector')} placeholder="CVSS:3.1/AV:N/…" /></Field>
        <Field label="CVEs"><Input value={form.cve_ids} onChange={set('cve_ids')} placeholder="CVE-2026-1234, …" /></Field>
        <Field label="CWE"><Input value={form.cwe} onChange={set('cwe')} placeholder="CWE-79" pattern="[Cc][Ww][Ee]-[0-9]{1,5}" /></Field>
        <Field label="Tags"><Input value={form.tags} onChange={set('tags')} /></Field>
      </div>
    </FormDialog>
  )
}
