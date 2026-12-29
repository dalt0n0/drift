import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { getAssets, importResults } from '../api'
import { Button, Empty, Field, FormDialog, Notice, Pager, Pending, Pill, SearchBox, useAction } from '../components/ui'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { moment, plural } from '../lib/format'
import type { AssetKind } from '../types'

const KINDS: Record<AssetKind, string> = { host: 'Hosts', service: 'Services', web: 'Web servers', url: 'Pages' }

/** What a tool noted about an asset, on one line. */
export const facts = (data: Record<string, unknown>) =>
  Object.values(data).flat().filter(v => (typeof v === 'string' && v) || typeof v === 'number').join(' · ')

export default function Assets() {
  const { user, engagement: e } = useEngagement()
  const [search, setSearch] = useSearchParams()
  const [importing, setImporting] = useState(false)
  const kind = (search.get('kind') ?? undefined) as AssetKind | undefined
  const q = search.get('q') ?? ''
  const page = Number(search.get('page') ?? 1)
  const update = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(search)
    for (const [key, value] of Object.entries({ page: undefined, ...changes })) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    setSearch(next, { replace: true })
  }
  const assets = useQuery({
    queryKey: ['assets', e.id, kind, q, page],
    queryFn: () => getAssets(e.id, { kind, q: q || undefined, page }),
    placeholderData: keepPreviousData,
  })
  const counts = assets.data?.by_kind ?? {}

  return (
    <div className="page">
      <div className="head">
        <h1>Targets</h1>
        {atLeast(user, 'tester') && <Button icon="upload" onClick={() => setImporting(true)}>Import results</Button>}
      </div>
      <div className="stack">
        <div className="tabs" role="group" aria-label="Kind">
          <button className={kind ? '' : 'active'} aria-pressed={!kind} onClick={() => update({ kind: undefined })}>All</button>
          {(Object.keys(KINDS) as AssetKind[]).map(k => (
            <button key={k} className={kind === k ? 'active' : ''} aria-pressed={kind === k} onClick={() => update({ kind: k })}>{KINDS[k]} {counts[k] ?? 0}</button>
          ))}
        </div>
        <div style={{ maxWidth: 320 }}><SearchBox value={q} onChange={value => update({ q: value })} placeholder="Search targets" /></div>
        <Pending query={assets}>
          {assets.data?.total === 0
            ? <Empty icon="globe" title={q || kind ? 'Nothing matches' : 'No targets found yet'}>{!q && !kind && <p>Scans add what they discover. You can also import results from Nmap, Burp or Nessus.</p>}</Empty>
            : (
              <div className="card flush table-wrap">
                <table>
                  <thead><tr><th>Target</th><th>Details</th><th>Found by</th><th>Last seen</th></tr></thead>
                  <tbody>
                    {assets.data?.items.map(a => (
                      <tr key={a.id}>
                        <td className="mono">{a.value} {!a.in_scope && <Pill tone="medium">Out of scope</Pill>}</td>
                        <td className="small muted">{facts(a.data)}</td>
                        <td className="small">{a.sources.join(', ')}</td>
                        <td className="small">{moment(a.last_seen_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <Pager page={page} pages={assets.data?.pages ?? 1} onChange={p => update({ page: String(p) })} />
              </div>
            )}
        </Pending>
      </div>
      {importing && <ImportDialog id={e.id} onClose={() => setImporting(false)} />}
    </div>
  )
}

function ImportDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const [file, setFile] = useState<File | null>(null)
  const send = useAction(() => importResults(id, file!), ['assets', id], ['findings', id], ['engagements'])
  const done = send.data
  if (done) {
    return (
      <FormDialog title="Import finished" submit="Done" onClose={onClose} onSubmit={async () => undefined}>
        <Notice tone="ok">
          Read a file from {done.source}: {plural(done.new_assets, 'new target')} and {plural(done.new_findings, 'new finding')} to review. {done.known > 0 && `${done.known} were known already. `}
          {done.out_of_scope > 0 && `${done.out_of_scope} outside the scope were left out.`}
        </Notice>
      </FormDialog>
    )
  }
  return (
    <FormDialog title="Import results" submit="Import" keepOpen onClose={onClose} onSubmit={() => send.mutateAsync(undefined)}>
      <Field label="XML file" hint="Exported from Nmap (-oX), Burp Suite or Nessus. Anything outside the scope is left out.">
        <input className="input" type="file" accept=".xml,.nessus" required onChange={ev => setFile(ev.target.files?.[0] ?? null)} />
      </Field>
    </FormDialog>
  )
}
