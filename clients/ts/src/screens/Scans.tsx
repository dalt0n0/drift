import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Ic } from '../components/Icon'
import { Button, Empty, Pager, Pending, RunStatusPill } from '../components/ui'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { moment } from '../lib/format'
import { useRuns, useScope } from '../lib/stages'
import type { Run } from '../types'

export const runTitle = (run: Run) => {
  const tools = run.pipeline_config?.plugins ?? []
  const names = tools.length > 4 ? `${tools.slice(0, 4).join(', ')} and ${tools.length - 4} more` : tools.join(', ')
  return run.pipeline_config?.retest_finding_id ? `Retest with ${names}` : names || 'Scan'
}

export function targetsOf(run: Run) {
  const { targets, params } = run.pipeline_config ?? {}
  const all = targets ?? (params?.target ? [String(params.target)] : [])
  return all.length > 3 ? `${all.slice(0, 2).join(', ')} and ${all.length - 2} more` : all.join(', ')
}

export default function Scans() {
  const { user, engagement: e } = useEngagement()
  const [page, setPage] = useState(1)
  const scope = useScope(e.id)
  const runs = useRuns(e.id, page)
  const reason = e.status !== 'active' && e.status !== 'draft' ? `The engagement is ${e.status}.`
    : scope.data && !scope.data.some(s => !s.is_excluded) ? 'Add a target to the scope first.' : null

  return (
    <div className="page">
      <div className="head">
        <h1>Scans</h1>
        {atLeast(user, 'tester') && (
          <>
            {reason && <span className="muted small">{reason} <Link className="link" to={`/e/${e.id}/setup`}>Open setup</Link></span>}
            {reason || !scope.data
              ? <Button variant="primary" icon="play" disabled>New scan</Button>
              : <Link className="btn primary" to="new"><Ic name="play" size={13} />New scan</Link>}
          </>
        )}
      </div>
      <Pending query={runs}>
        {runs.data?.total === 0 ? <Empty icon="activity" title="No scans yet" /> : (
          <div className="card flush table-wrap">
            <table>
              <thead><tr><th>Scan</th><th>Target</th><th>Status</th><th>Started</th></tr></thead>
              <tbody>
                {runs.data?.items.map(run => (
                  <tr key={run.id}>
                    <td><Link className="link" to={run.id}>{runTitle(run)}</Link></td>
                    <td className="mono">{targetsOf(run) || '—'}</td>
                    <td><RunStatusPill status={run.status} /></td>
                    <td>{moment(run.started_at ?? run.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pager page={page} pages={runs.data?.pages ?? 1} onChange={setPage} />
          </div>
        )}
      </Pending>
    </div>
  )
}
