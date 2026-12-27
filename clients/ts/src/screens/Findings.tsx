import { Fragment, useEffect, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import {
  bulkUpdateFindings, createFinding, deleteFinding, getFinding, getFindings, getMembers, getUsers, mergeFindings, retestFinding, updateFinding,
} from '../api'
import {
  Button, ConfirmButton, Empty, ErrorNotice, Field, FindingStatusPill, FormDialog, Input, Notice, Pager, Pending, Pill, SearchBox, Select, SeverityPill,
  Textarea, useAction,
} from '../components/ui'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { label, moment, plural } from '../lib/format'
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

export default function Findings() {
  const { user, engagement: e } = useEngagement()
  const { findingId } = useParams()
  const navigate = useNavigate()
  const [search, setSearch] = useSearchParams()
  const [picked, setPicked] = useState<string[]>([])
  const [adding, setAdding] = useState(false)
  const tester = atLeast(user, 'tester')

  const wanted = search.get('status') ?? 'open'
  const view = wanted in VIEWS ? wanted : 'open'
  const severity = (search.get('severity') ?? '') as Severity | ''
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
    queryKey: ['findings', e.id, view, severity, q, page, mine],
    queryFn: () => getFindings(e.id, {
      status: VIEWS[view].status, severity: severity ? [severity] : undefined, q: q || undefined,
      assignee_id: mine ? user.id : undefined, page,
    }),
    placeholderData: keepPreviousData,
  })
  const items = list.data?.findings ?? []
  const count = (name: string) => VIEWS[name].status?.reduce((sum, s) => sum + (list.data?.by_status[s] ?? 0), 0)
  const path = (id: string) => `/e/${e.id}/findings/${id}?${search}`

  const index = items.findIndex(f => f.id === findingId)
  const go = (step: number) => {
    const next = items[index < 0 ? 0 : index + step]
    if (next) navigate(path(next.id))
  }
  const triage = useAction(({ id, status }: { id: string; status: FindingStatus }) => updateFinding(id, { status }), ['findings', e.id], ['finding'], ['engagements'])
  /** After a decision the finding leaves the list, so open the one after it. */
  const decide = (id: string, status: FindingStatus) => {
    const at = items.findIndex(f => f.id === id)
    const next = at >= 0 && VIEWS[view].status && !VIEWS[view].status.includes(status) ? items[at + 1] ?? items[at - 1] : undefined
    triage.mutate({ id, status }, { onSuccess: () => { if (next) navigate(path(next.id)) } })
  }

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement
      if (event.ctrlKey || event.metaKey || event.altKey || target.closest('input, textarea, select, dialog')) return
      const status = ({ c: 'confirmed', o: 'open', f: 'false_positive', r: 'remediated' } as const)[event.key as 'c']
      if (event.key === 'j') go(1)
      else if (event.key === 'k') go(-1)
      else if (status && tester && findingId && !triage.isPending) decide(findingId, status)
      else return
      event.preventDefault()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  })

  return (
    <div className={findingId ? 'split has-detail' : 'split'}>
      <section className="split-list" aria-label="Findings">
        <div className="split-head">
          <div className="row">
            <h1>Findings</h1>
            {tester && <Button size="sm" icon="plus" className="right" onClick={() => setAdding(true)}>Add</Button>}
          </div>
          <div className="tabs" role="group" aria-label="Status">
            {Object.entries(VIEWS).map(([key, { name }]) => (
              <button key={key} className={view === key ? 'active' : ''} aria-pressed={view === key} onClick={() => update({ status: key })}>{name} {count(key)}</button>
            ))}
          </div>
          <div className="row" style={{ flexWrap: 'nowrap' }}>
            <SearchBox value={q} onChange={value => update({ q: value })} placeholder="Search findings" />
            <Select
              aria-label="Severity" value={severity} onChange={value => update({ severity: value })} style={{ width: 130 }}
              options={{ '': 'Any severity', ...Object.fromEntries(SEVERITIES.map(s => [s, `${label(s)} (${list.data?.by_severity[s] ?? 0})`])) } as Record<Severity | '', string>}
            />
          </div>
          <label className="check small"><input type="checkbox" checked={mine} onChange={ev => update({ mine: ev.target.checked ? '1' : undefined })} />Only assigned to me</label>
        </div>
        {picked.length > 0 && <BulkBar engagement={e} picked={picked} items={items} onDone={() => setPicked([])} />}
        <div className="split-scroll">
          <Pending query={list}>
            {items.length === 0 && <Empty icon="bug" title={view === 'suggested' ? 'Nothing to review' : 'No findings here'} />}
            {items.length > 0 && tester && (
              <label className="check small muted" style={{ padding: '8px 14px' }}>
                <input type="checkbox" checked={picked.length === items.length} onChange={ev => setPicked(ev.target.checked ? items.map(f => f.id) : [])} />Select this page
              </label>
            )}
            {items.map(f => (
              <div key={f.id} className={f.id === findingId ? 'item active' : 'item'}>
                {tester && (
                  <input
                    type="checkbox" aria-label={`Select ${f.title}`} checked={picked.includes(f.id)}
                    onChange={ev => setPicked(ev.target.checked ? [...picked, f.id] : picked.filter(id => id !== f.id))}
                  />
                )}
                <Link to={path(f.id)} aria-current={f.id === findingId || undefined}>
                  <span>{f.title}</span>
                  <span className="row small"><SeverityPill severity={f.severity} /><FindingStatusPill status={f.status} /></span>
                  <span className="mono muted small">{f.affected_target}</span>
                </Link>
              </div>
            ))}
            <Pager page={page} pages={list.data?.pages ?? 1} onChange={p => update({ page: String(p) })} />
          </Pending>
        </div>
        {tester && <p className="muted small" style={{ padding: '8px 14px', borderTop: '1px solid var(--line)' }}>Keys: j next, k previous, c confirm, o open, f false positive, r remediated</p>}
      </section>
      <section className="split-detail" aria-label="Finding">
        {findingId
          ? <Detail key={findingId} id={findingId} back={`/e/${e.id}/findings?${search}`} onDecide={decide} error={triage.error} />
          : <Empty icon="bug" title="Select a finding" />}
      </section>
      {adding && <EditFinding engagement={e} onClose={() => setAdding(false)} onSaved={f => navigate(`/e/${e.id}/findings/${f.id}`)} />}
    </div>
  )
}

function BulkBar({ engagement: e, picked, items, onDone }: { engagement: Engagement; picked: string[]; items: Finding[]; onDone: () => void }) {
  const assignees = useAssignees(e)
  const [into, setInto] = useState<string | null>(null)
  const change = useAction((body: Parameters<typeof bulkUpdateFindings>[1]) => bulkUpdateFindings(e.id, body), ['findings', e.id], ['finding'], ['engagements'])
  const merge = useAction((id: string) => mergeFindings(id, picked.filter(p => p !== id)), ['findings', e.id], ['finding'], ['engagements'])
  const apply = (body: { status?: FindingStatus; severity?: Severity; assignee_id?: string }) =>
    change.mutate({ ids: picked, ...body }, { onSuccess: onDone })
  return (
    <div className="split-head" role="group" aria-label="Selected findings">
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
        <FormDialog title={`Merge ${picked.length} findings`} submit="Merge" onClose={() => setInto(null)} onSubmit={async () => { await merge.mutateAsync(into); onDone() }}>
          <Field label="Keep this one" hint="The others are marked as its duplicates and leave the report.">
            <Select value={into} onChange={setInto} options={Object.fromEntries(items.filter(f => picked.includes(f.id)).map(f => [f.id, `${f.title} (${f.affected_target})`]))} />
          </Field>
        </FormDialog>
      )}
    </div>
  )
}

const RETESTS = { still_present: 'Still present', not_found: 'Not found again', inconclusive: 'No clear result' }

function Detail({ id, back, onDecide, error }: { id: string; back: string; onDecide: (id: string, status: FindingStatus) => void; error: unknown }) {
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
      <div><Link className="btn ghost sm back" to={back}>Back to list</Link></div>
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
      {tester && (
        <div className="row">
          <div style={{ width: 160 }}><Select aria-label="Status" value={f.status} options={FINDING_STATUSES} onChange={s => onDecide(id, s)} /></div>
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
          <ConfirmButton title="Delete finding" action="Delete" onConfirm={async () => { await remove.mutateAsync(undefined); navigate(back) }}
            body={<>This deletes <strong>{f.title}</strong> with its evidence and cannot be undone. To keep a record, mark it as a false positive instead.</>} />
        </div>
      )}
      <ErrorNotice error={error ?? assign.error ?? retest.error} />
      {f.status === 'suggested' && <Notice tone="medium">A tool suggested this. It stays out of the report until someone reviews it.</Notice>}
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

/** Short values as a list, and requests, responses and output in full. Leaves out what is empty. */
function Evidence({ evidence }: { evidence: Record<string, unknown> }) {
  const { raw, ...rest } = evidence
  const all = { ...rest, ...(raw && typeof raw === 'object' ? raw : { raw }) }
  const entries = Object.entries(all)
    .filter(([, value]) => value != null && value !== '' && !(Array.isArray(value) && value.length === 0))
    .map(([key, value]) => {
      const flat = Array.isArray(value) && value.every(v => typeof v !== 'object')
      return [key, flat ? value.join('\n') : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value)] as const
    })
  const long = (value: string) => value.length > 200 || value.includes('\n')
  return (
    <>
      <dl className="facts">
        {entries.filter(([, value]) => !long(value)).map(([key, value]) => <Fragment key={key}><dt>{label(key)}</dt><dd className="mono">{value}</dd></Fragment>)}
      </dl>
      {entries.filter(([, value]) => long(value)).map(([key, value]) => <div key={key}><h3>{label(key)}</h3><pre className="block">{value}</pre></div>)}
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
