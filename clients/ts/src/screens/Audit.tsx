import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { checkAudit, exportAudit, getAudit, type AuditFilter } from '../api'
import { Button, ErrorNotice, Field, Input, Notice, Pager, Pending, Pill, SearchBox, Select, useAction } from '../components/ui'
import { moment, plural } from '../lib/format'

export default function Audit() {
  const [filter, setFilter] = useState({ action: '', outcome: '', from: '', to: '' })
  const [page, setPage] = useState(1)
  const set = (key: keyof typeof filter) => (value: string) => { setFilter(old => ({ ...old, [key]: value })); setPage(1) }
  const query: AuditFilter = {
    action: filter.action || undefined,
    outcome: filter.outcome || undefined,
    from_time: filter.from ? new Date(`${filter.from}T00:00`).toISOString() : undefined,
    to_time: filter.to ? new Date(`${filter.to}T23:59:59.999`).toISOString() : undefined,
  }
  const list = useQuery({ queryKey: ['audit', query, page], queryFn: () => getAudit({ ...query, page }), placeholderData: keepPreviousData })
  const check = useAction(checkAudit)
  const save = useAction(() => exportAudit(query))

  return (
    <div className="page stack">
      <div className="head" style={{ marginBottom: 0 }}>
        <h1>Audit log</h1>
        <Button icon="shield" disabled={check.isPending} onClick={() => check.mutate(undefined)}>{check.isPending ? 'Checking…' : 'Check integrity'}</Button>
        <Button icon="download" disabled={save.isPending} onClick={() => save.mutate(undefined)}>Export CSV</Button>
      </div>
      {check.data && (
        <Notice tone={check.data.valid ? 'ok' : 'critical'}>
          {check.data.valid ? `Nothing was changed or removed. Checked ${plural(check.data.entries_checked, 'entry', 'entries')}.` : check.data.message}
        </Notice>
      )}
      <ErrorNotice error={check.error ?? save.error} />
      <div className="grid fields">
        <Field label="Action"><SearchBox value={filter.action} onChange={set('action')} placeholder="For example login" /></Field>
        <Field label="Outcome"><Select value={filter.outcome} onChange={set('outcome')} options={{ '': 'Any', success: 'Success', failure: 'Failure' }} /></Field>
        <Field label="From"><Input type="date" value={filter.from} onChange={set('from')} /></Field>
        <Field label="To"><Input type="date" value={filter.to} onChange={set('to')} /></Field>
      </div>
      <Pending query={list}>
        <div className="card flush table-wrap">
          <table>
            <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Outcome</th><th>Details</th></tr></thead>
            <tbody>
              {list.data?.items.map(entry => (
                <tr key={entry.id}>
                  <td className="small">{moment(entry.timestamp)}</td>
                  <td>{entry.actor_name ?? (entry.actor_id ? 'Deleted user' : 'System')}<div className="muted small mono">{entry.actor_ip}</div></td>
                  <td className="mono">{entry.action}</td>
                  <td><Pill tone={entry.outcome === 'success' ? 'ok' : 'critical'}>{entry.outcome}</Pill></td>
                  <td>
                    <details>
                      <summary className="small">{entry.resource_type ?? 'Show'}</summary>
                      <pre className="block">{JSON.stringify({ resource_id: entry.resource_id, before: entry.before_state, after: entry.after_state }, null, 2)}</pre>
                    </details>
                  </td>
                </tr>
              ))}
              {list.data?.items.length === 0 && <tr><td colSpan={5} className="muted">Nothing matches.</td></tr>}
            </tbody>
          </table>
          <Pager page={page} pages={list.data?.pages ?? 1} onChange={setPage} />
        </div>
      </Pending>
    </div>
  )
}
