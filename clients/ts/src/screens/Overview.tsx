import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  addMember, addScope, confirmAuthorization, deleteEngagement, deleteScopeItem, download, getMembers,
  getScope, getUsers, removeMember, updateEngagement, uploadLetter,
} from '../api'
import {
  Button, Check, ConfirmButton, ErrorNotice, Field, FormDialog, IconButton, Input, Notice, Pending, Pill, Select, Textarea, useAction,
} from '../components/ui'
import { atLeast, canManage, ROLE_LABELS } from '../lib/access'
import { useEngagement } from '../lib/context'
import { day, daysLeft, fromDateInput, label, moment, plural, toDateInput } from '../lib/format'
import { parseScope } from '../lib/scope'
import type { Engagement, EngagementStatus } from '../types'

const STATUSES: EngagementStatus[] = ['draft', 'active', 'paused', 'completed', 'archived']
const closes = (status: EngagementStatus) => status === 'completed' || status === 'archived'

export default function Overview() {
  const { user, engagement: e } = useEngagement()
  const navigate = useNavigate()
  const manage = canManage(user, e)
  const [editing, setEditing] = useState(false)
  const [next, setNext] = useState<EngagementStatus | null>(null)
  const scope = useQuery({ queryKey: ['scope', e.id], queryFn: () => getScope(e.id) })
  const setStatus = useAction((status: EngagementStatus) => updateEngagement(e.id, { status }), ['engagement', e.id], ['engagements'], ['credentials', e.id])
  const remove = useAction(() => deleteEngagement(e.id), ['engagements'])

  const todo = [
    scope.data && !scope.data.some(s => !s.is_excluded) && 'Add at least one target to the scope.',
    !e.authorization_filename && 'Upload the signed authorization letter. Without it, only passive tools can run.',
    e.authorization_filename && !e.authorization_confirmed && 'A lead has to confirm the authorization letter.',
    e.authorization_expires_at && daysLeft(e.authorization_expires_at) < 0 && 'The authorization letter has expired. Upload a new one.',
    !e.end_date && 'Set the dates that testing is allowed on.',
  ].filter(Boolean)

  return (
    <div className="page stack">
      <div className="head" style={{ marginBottom: 0 }}>
        <div><h1>{e.title}</h1><p className="muted">{e.client_name}</p></div>
        {manage
          ? <div style={{ width: 130 }}><Select aria-label="Status" value={e.status} options={STATUSES} onChange={s => (closes(s) && !closes(e.status) ? setNext(s) : setStatus.mutate(s))} /></div>
          : <Pill>{label(e.status)}</Pill>}
        {manage && <Button icon="edit" onClick={() => setEditing(true)}>Edit</Button>}
      </div>
      <ErrorNotice error={setStatus.error} />
      {todo.length > 0 && !closes(e.status) && (
        <Notice tone="medium">
          <strong>Before testing</strong>
          <ul>{todo.map(item => <li key={String(item)}>• {item}</li>)}</ul>
        </Notice>
      )}
      <div className="grid">
        <section className="card stack">
          <h2>Details</h2>
          <dl className="facts">
            <dt>Dates</dt><dd>{day(e.start_date)} to {day(e.end_date)}</dd>
            <dt>Scans at once</dt><dd>{e.max_concurrent_runs}</dd>
            <dt>Requests per second</dt><dd>{e.max_requests_per_second ?? 'Tool default'}</dd>
            <dt>Longest tool run</dt><dd>{e.max_tool_minutes ? `${e.max_tool_minutes} min` : 'Tool default'}</dd>
            <dt>Private addresses</dt><dd>{e.allow_private_targets ? 'Allowed' : 'Blocked'}</dd>
          </dl>
          {e.description && <p className="pre small">{e.description}</p>}
        </section>
        <Authorization engagement={e} />
        <Members engagement={e} />
      </div>
      <Scope engagement={e} query={scope} />
      {manage && (
        <div>
          <ConfirmButton
            title="Delete engagement" action="Delete everything" onConfirm={async () => { await remove.mutateAsync(undefined); navigate('/') }}
            body={<>This deletes <strong>{e.title}</strong> with its scans, findings, assets and reports. It cannot be undone. To keep the results, archive it instead.</>}
          >Delete engagement</ConfirmButton>
        </div>
      )}
      {next && (
        <FormDialog title={`Set to ${next}`} submit={`Set to ${next}`} onClose={() => setNext(null)} onSubmit={() => setStatus.mutateAsync(next)}>
          <p>No more scans can start, and <strong>all credentials stored for this engagement are deleted for good</strong>. Findings and reports stay.</p>
        </FormDialog>
      )}
      {editing && <EditEngagement engagement={e} onClose={() => setEditing(false)} />}
    </div>
  )
}

function EditEngagement({ engagement: e, onClose }: { engagement: Engagement; onClose: () => void }) {
  const { user } = useEngagement()
  const [form, setForm] = useState({
    title: e.title, client_name: e.client_name, description: e.description ?? '',
    start: toDateInput(e.start_date), end: toDateInput(e.end_date),
    runs: String(e.max_concurrent_runs), rate: String(e.max_requests_per_second ?? ''), minutes: String(e.max_tool_minutes ?? ''),
    privates: e.allow_private_targets,
  })
  const set = (key: keyof typeof form) => (value: string | boolean) => setForm({ ...form, [key]: value })
  const save = useAction(() => updateEngagement(e.id, {
    title: form.title, client_name: form.client_name, description: form.description || null,
    start_date: fromDateInput(form.start), end_date: fromDateInput(form.end),
    max_concurrent_runs: Number(form.runs),
    max_requests_per_second: form.rate ? Number(form.rate) : null,
    max_tool_minutes: form.minutes ? Number(form.minutes) : null,
    ...(form.privates !== e.allow_private_targets && { allow_private_targets: form.privates }),
  }), ['engagement', e.id], ['engagements'])
  return (
    <FormDialog title="Edit engagement" submit="Save" onClose={onClose} onSubmit={() => save.mutateAsync(undefined)}>
      <Field label="Title"><Input value={form.title} onChange={set('title')} required /></Field>
      <Field label="Client"><Input value={form.client_name} onChange={set('client_name')} /></Field>
      <Field label="Description"><Textarea value={form.description} onChange={set('description')} rows={3} /></Field>
      <div className="grid fields">
        <Field label="First day (UTC)"><Input type="date" value={form.start} onChange={set('start')} /></Field>
        <Field label="Last day (UTC)"><Input type="date" value={form.end} onChange={set('end')} min={form.start || undefined} /></Field>
      </div>
      <div className="grid fields">
        <Field label="Scans at once"><Input type="number" min={1} max={20} value={form.runs} onChange={set('runs')} required /></Field>
        <Field label="Requests per second"><Input type="number" min={1} max={10000} value={form.rate} onChange={set('rate')} placeholder="Tool default" /></Field>
        <Field label="Minutes per tool"><Input type="number" min={1} max={1440} value={form.minutes} onChange={set('minutes')} placeholder="Tool default" /></Field>
      </div>
      <Check checked={form.privates} onChange={set('privates')} disabled={!atLeast(user, 'lead')}>
        Allow private addresses, for an internal test{!atLeast(user, 'lead') && <span className="muted"> (a lead can change this)</span>}
      </Check>
    </FormDialog>
  )
}

function Authorization({ engagement: e }: { engagement: Engagement }) {
  const { user } = useEngagement()
  const [uploading, setUploading] = useState(false)
  const letter = useAction(() => download(`/engagements/${e.id}/authorization/letter`))
  const confirm = useAction(() => confirmAuthorization(e.id), ['engagement', e.id], ['engagements'])
  const expired = !!e.authorization_expires_at && daysLeft(e.authorization_expires_at) < 0
  return (
    <section className="card stack">
      <div className="row">
        <h2>Authorization</h2>
        {expired ? <Pill tone="critical">Expired</Pill>
          : e.authorization_confirmed ? <Pill tone="ok">Confirmed</Pill>
            : e.authorization_filename ? <Pill tone="medium">Waiting for a lead</Pill> : <Pill>Missing</Pill>}
      </div>
      {e.authorization_filename ? (
        <dl className="facts">
          <dt>Letter</dt><dd>{e.authorization_filename}</dd>
          <dt>Signed by</dt><dd>{e.authorization_signatory}</dd>
          <dt>Valid until</dt><dd>{e.authorization_expires_at ? day(e.authorization_expires_at) : 'No expiry'}</dd>
          {e.authorization_confirmed_at && <><dt>Confirmed</dt><dd>{moment(e.authorization_confirmed_at)}</dd></>}
        </dl>
      ) : <p className="muted small">Tools that touch the target need a signed letter from the client.</p>}
      <ErrorNotice error={letter.error ?? confirm.error} />
      <div className="row">
        {canManage(user, e) && <Button size="sm" icon="upload" onClick={() => setUploading(true)}>{e.authorization_filename ? 'Replace letter' : 'Upload letter'}</Button>}
        {e.authorization_filename && atLeast(user, 'tester') && <Button size="sm" icon="download" disabled={letter.isPending} onClick={() => letter.mutate(undefined)}>Open letter</Button>}
        {e.authorization_filename && !e.authorization_confirmed && atLeast(user, 'lead') && (
          <ConfirmButton title="Confirm authorization" action="Confirm" icon="check" onConfirm={() => confirm.mutateAsync(undefined)}
            body={<>You confirm that you have read <strong>{e.authorization_filename}</strong>, that {e.authorization_signatory} may sign for the client, and that it covers the scope. Your name is recorded.</>}
          >Confirm</ConfirmButton>
        )}
      </div>
      {uploading && <UploadLetter engagement={e} onClose={() => setUploading(false)} />}
    </section>
  )
}

function UploadLetter({ engagement: e, onClose }: { engagement: Engagement; onClose: () => void }) {
  const [file, setFile] = useState<File | null>(null)
  const [signatory, setSignatory] = useState('')
  const [expires, setExpires] = useState(toDateInput(e.end_date))
  const save = useAction(() => {
    const form = new FormData()
    form.append('file', file!)
    form.append('signatory', signatory)
    if (expires) form.append('expires_at', fromDateInput(expires)!)
    return uploadLetter(e.id, form)
  }, ['engagement', e.id], ['engagements'])
  return (
    <FormDialog title="Upload authorization letter" submit="Upload" onClose={onClose} onSubmit={() => save.mutateAsync(undefined)}>
      <Field label="Signed letter"><input className="input" type="file" required onChange={ev => setFile(ev.target.files?.[0] ?? null)} /></Field>
      <Field label="Signed by" hint="The person at the client, with their role."><Input value={signatory} onChange={setSignatory} minLength={2} maxLength={256} required /></Field>
      <Field label="Valid until (UTC)"><Input type="date" value={expires} onChange={setExpires} /></Field>
      <p className="muted small">A lead has to confirm the letter before intrusive tools can run.</p>
    </FormDialog>
  )
}

function Members({ engagement: e }: { engagement: Engagement }) {
  const { user } = useEngagement()
  const manage = canManage(user, e)
  const members = useQuery({ queryKey: ['members', e.id], queryFn: () => getMembers(e.id) })
  const users = useQuery({ queryKey: ['users'], queryFn: getUsers, enabled: manage })
  const add = useAction((id: string) => addMember(e.id, id), ['members', e.id])
  const remove = useAction((id: string) => removeMember(e.id, id), ['members', e.id])
  const others = users.data?.filter(u => u.is_active && u.id !== e.owner_id && !members.data?.some(m => m.user_id === u.id)) ?? []
  const owner = users.data?.find(u => u.id === e.owner_id)
  return (
    <section className="card stack">
      <h2>Team</h2>
      <p className="muted small">Leads and admins can see every engagement. Add everyone else who needs this one, including the client.</p>
      <ul className="stack tight">
        {owner && <li className="row small">{owner.full_name || owner.username}<Pill>Owner</Pill></li>}
        {members.data?.map(m => (
          <li key={m.user_id} className="row small">
            {m.full_name || m.username}<Pill>{ROLE_LABELS[m.role]}</Pill>
            {manage && <span className="right"><IconButton icon="close" label={`Remove ${m.username}`} onClick={() => remove.mutate(m.user_id)} /></span>}
          </li>
        ))}
      </ul>
      <ErrorNotice error={members.error ?? add.error ?? remove.error} />
      {manage && others.length > 0 && (
        <select className="input" aria-label="Add a person" value="" onChange={ev => add.mutate(ev.target.value)}>
          <option value="">Add a person…</option>
          {others.map(u => <option key={u.id} value={u.id}>{u.full_name || u.username} ({ROLE_LABELS[u.role]})</option>)}
        </select>
      )}
    </section>
  )
}

function Scope({ engagement: e, query }: { engagement: Engagement; query: ReturnType<typeof useQuery<Awaited<ReturnType<typeof getScope>>>> }) {
  const { user } = useEngagement()
  const edit = atLeast(user, 'tester')
  const [text, setText] = useState('')
  const parsed = parseScope(text)
  const add = useAction(() => addScope(e.id, parsed), ['scope', e.id])
  const remove = useAction((id: string) => deleteScopeItem(e.id, id), ['scope', e.id])
  const items = query.data ? [...query.data].sort((a, b) => Number(a.is_excluded) - Number(b.is_excluded)) : []
  return (
    <section className="card stack">
      <h2>Scope</h2>
      <Pending query={query}>
        {items.length === 0 ? <p className="muted">Nothing is in scope, so no scan can start.</p> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Target</th><th>Type</th><th>Rule</th>{edit && <th><span className="sr-only">Actions</span></th>}</tr></thead>
              <tbody>
                {items.map(item => (
                  <tr key={item.id}>
                    <td className="mono">{item.value}{item.notes && <div className="muted">{item.notes}</div>}</td>
                    <td>{label(item.type)}</td>
                    <td>{item.is_excluded ? <Pill tone="critical">Never test</Pill> : <Pill tone="ok">In scope</Pill>}</td>
                    {edit && (
                      <td style={{ textAlign: 'right' }}>
                        <ConfirmButton title={`Remove ${item.value}`} action="Remove" onConfirm={() => remove.mutateAsync(item.id)}
                          body={item.is_excluded
                            ? <><strong>{item.value}</strong> is off limits now. Without this rule it can be tested if another entry covers it.</>
                            : <>Scans can no longer reach <strong>{item.value}</strong>. Results already found stay.</>} />
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Pending>
      {edit && (
        <form className="stack tight" onSubmit={ev => { ev.preventDefault(); add.mutate(undefined, { onSuccess: () => setText('') }) }}>
          <Field label="Add targets" hint="One per line: a domain, *.domain, IP address, range such as 203.0.113.0/24, or URL. Put ! in front of anything that must never be tested.">
            <Textarea className="input mono" value={text} onChange={setText} rows={3} placeholder={'example.com\n*.example.com\n!payments.example.com'} />
          </Field>
          <ErrorNotice error={add.error} />
          {parsed.length > 0 && (
            <div className="row">
              <Button type="submit" variant="primary" size="sm" disabled={add.isPending}>Add {plural(parsed.length, 'target')}</Button>
              {parsed.slice(0, 8).map(p => <Pill key={`${p.is_excluded}${p.value}`} tone={p.is_excluded ? 'critical' : undefined}>{p.is_excluded && 'Never: '}{p.value} · {p.type}</Pill>)}
            </div>
          )}
        </form>
      )}
    </section>
  )
}
