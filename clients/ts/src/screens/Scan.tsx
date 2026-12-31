import { useEffect, useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { cancelRun, deleteRun, download, getFindings, getRun, retryRun } from '../api'
import ContinueDialog, { type Preset } from '../components/ContinueDialog'
import { Button, ConfirmButton, Empty, ErrorNotice, Notice, Pending, Pill, RunStatusPill, useAction } from '../components/ui'
import { Log } from '../components/Output'
import { atLeast } from '../lib/access'
import { CAUSES } from '../lib/causes'
import { useEngagement } from '../lib/context'
import { duration, label, moment, plural } from '../lib/format'
import { useRunStream } from '../lib/runStream'
import { isActive, useRuns } from '../lib/stages'
import { timelineOf, type Timeline } from '../lib/timeline'
import type { Run, StepResult } from '../types'
import { runTitle } from './Scans'

export default function Scan() {
  const { runId = '' } = useParams()
  const run = useQuery({ queryKey: ['run', runId], queryFn: () => getRun(runId) })
  const { engagement: e } = useEngagement()
  if (!run.data) return <Pending query={run} />
  if (run.data.engagement_id !== e.id) return <Empty icon="search" title="Scan not found" />
  return <Details key={runId} run={run.data} />
}

/** The time, moving once a second while something runs. */
function useNow(moving: boolean) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    if (!moving) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [moving])
  return now
}

/** The tools of a scan over time, its output, and the chosen tool. */
function Details({ run }: { run: Run }) {
  const { user, engagement: e } = useEngagement()
  const navigate = useNavigate()
  const [search, setSearch] = useSearchParams()
  const { events, connected } = useRunStream(run.id, run.status)
  const [preset, setPreset] = useState<Preset | null>(null)
  const runs = useRuns(e.id)
  const keys = [['run', run.id], ['runs', e.id], ['engagements']]
  const cancel = useAction(() => cancelRun(run.id), ...keys)
  const retry = useAction(() => retryRun(run.id), ...keys)
  const remove = useAction(() => deleteRun(run.id), ['runs', e.id], ['engagements'])

  const tester = atLeast(user, 'tester')
  const active = isActive(run)
  const now = useNow(run.status === 'running')
  const steps = run.pipeline_config?.plugins ?? []
  const results = run.checkpoint?.results ?? {}
  const wanted = search.get('tool')
  const tool = wanted && steps.includes(wanted) ? wanted : null
  const choose = (name: string | null) => setSearch(name ? { tool: name } : {}, { replace: true })
  const canContinue = tester && (run.status === 'failed' || run.status === 'cancelled')
  const lines = tool ? events.filter(line => line.step === tool) : events
  const explained = Object.values(results).some(r => r.status === 'error' || r.status === 'skipped')
  // The scan may be older than those on the first page of the list
  const others = runs.data?.items ?? []
  const choices = others.some(r => r.id === run.id) ? others : [run, ...others]

  return (
    <div className="scan">
      <div className="scan-head">
        <Link className="link small" to={`/e/${e.id}/scans`}>All scans</Link>
        <h1 className="sr-only">{runTitle(run)}</h1>
        <select className="input" aria-label="Scan" value={run.id} onChange={ev => navigate(`/e/${e.id}/scans/${ev.target.value}`)}>
          {choices.map(r => <option key={r.id} value={r.id}>{moment(r.started_at ?? r.created_at)}: {runTitle(r)}</option>)}
        </select>
        <span className="mono small">{String(run.pipeline_config?.params?.target ?? '')}</span>
        <RunStatusPill status={run.status} />
        <div className="row right">
          {!active && <Link className="link small" to={`/e/${e.id}/review?status=suggested`}>Review findings</Link>}
          {tester && active && (
            <ConfirmButton title="Stop scan" action="Stop" onConfirm={() => cancel.mutateAsync(undefined)} body="The running tool is stopped. Results found so far are kept, and you can continue later.">Stop</ConfirmButton>
          )}
          {canContinue && <Button size="sm" variant="primary" icon="play" onClick={() => setPreset({})}>Continue</Button>}
          {tester && !active && <Button size="sm" icon="refresh" disabled={retry.isPending} onClick={() => retry.mutate(undefined, { onSuccess: next => navigate(`/e/${e.id}/scans/${next.id}`) })}>New scan like this</Button>}
          {tester && !active && (
            <ConfirmButton title="Delete scan" action="Delete" onConfirm={async () => { await remove.mutateAsync(undefined); navigate(`/e/${e.id}/scans`) }} body="This deletes the scan's output and files. Its findings and targets stay. It cannot be undone." />
          )}
        </div>
      </div>
      <div className={tool ? 'panes has-detail' : 'panes'}>
        <div className="scan-main">
          <ErrorNotice error={cancel.error ?? retry.error} />
          {run.error_message && !explained && <Notice tone="critical">{run.error_message}</Notice>}
          {!connected && <div role="status"><Notice tone="medium">Connection lost. Trying again…</Notice></div>}
          <Rows run={run} now={now} chosen={tool} onChoose={choose} />
          <div className="output-head">
            <h2>Output{tool && ` of ${tool}`}</h2>
            {tool && <Button size="sm" variant="ghost" onClick={() => choose(null)}>Show all tools</Button>}
          </div>
          <Log lines={lines} />
        </div>
        <section key={tool} className="detail" aria-label={tool ? 'Tool' : 'About this scan'}>
          {tool
            ? <Tool run={run} name={tool} now={now} onClose={() => choose(null)} onContinue={canContinue ? setPreset : undefined} />
            : <About run={run} now={now} />}
        </section>
      </div>
      {preset && <ContinueDialog run={run} preset={preset} onClose={() => setPreset(null)} />}
    </div>
  )
}

type State = { text: string; tone?: 'ok' | 'critical' | 'accent' }

function stateOf(run: Run, name: string): State {
  const { results = {}, current_plugin: current, progress } = run.checkpoint ?? {}
  if (run.status === 'running' && current === name) {
    return { text: progress && progress.targets > 1 ? `Target ${progress.target} of ${progress.targets}` : 'Running', tone: 'accent' }
  }
  const result = results[name]
  if (!result) return { text: isActive(run) ? 'Waiting' : 'Did not run' }
  if (result.status === 'success') return { text: 'Done', tone: 'ok' }
  if (result.status === 'left_out') return { text: 'Left out' }
  const cause = result.cause && CAUSES[result.cause].name
  return result.status === 'error' ? { text: cause ?? 'Failed', tone: 'critical' } : { text: cause ?? 'Skipped' }
}

const took = (run: Run, name: string, now: number) => {
  const { results = {}, current_plugin: current, current_started_at: since } = run.checkpoint ?? {}
  if (run.status === 'running' && current === name) return since ? now - Date.parse(since) : null
  const seconds = results[name]?.duration_seconds
  return seconds == null ? null : seconds * 1000
}

function Rows({ run, now, chosen, onChoose }: { run: Run; now: number; chosen: string | null; onChoose: (name: string | null) => void }) {
  const steps = run.pipeline_config?.plugins ?? []
  const line = timelineOf(run, now)
  return (
    <div className={line ? 'timeline' : 'timeline plain'}>
      {line && <Scale line={line} />}
      <ul aria-label="Tools">
        {steps.map(name => {
          const state = stateOf(run, name)
          const time = took(run, name, now)
          const bar = line?.bars[name]
          return (
            <li key={name}>
              <button aria-pressed={chosen === name} onClick={() => onChoose(chosen === name ? null : name)}>
                <span className="mono">{name}</span>{' '}
                <span className="state tone" data-tone={state.tone}>{state.text}</span>{' '}
                {line && (
                  <span className="track" aria-hidden>
                    {bar && <span className="bar" data-tone={state.tone} style={{ left: `${bar.left * 100}%`, width: `${bar.width * 100}%` }} />}
                    {bar?.marks.map((m, i) => (
                      <span key={i} className="mark" data-tone={m.severity} style={{ left: `${m.left * 100}%` }} title={`${plural(m.count, 'new finding')}, worst: ${m.severity}`} />
                    ))}
                  </span>
                )}{' '}
                <span className="time">{time == null ? '' : duration(time)}</span>
              </button>
            </li>
          )
        })}
      </ul>
      {line?.shortened && <p className="muted small">The time between stopping and continuing is left out.</p>}
    </div>
  )
}

const Scale = ({ line }: { line: Timeline }) => (
  <div className="scale" aria-hidden>
    <span className="track">
      {line.ticks.map(t => <span key={t} style={{ left: `${(t / line.total) * 100}%` }}>{t ? duration(t) : '0'}</span>)}
    </span>
  </div>
)

/** Shown while no tool is chosen. */
function About({ run, now }: { run: Run; now: number }) {
  const { user, engagement: e } = useEngagement()
  const results = Object.entries(run.checkpoint?.results ?? {})
  const config = run.pipeline_config
  const targets = results.reduce((total, [, r]) => total + (r.new_assets ?? 0), 0)
  const findings = useRunFindings(run)
  const time = timelineOf(run, now)?.total
  const failed = results.filter(([, r]) => r.status === 'error' || r.status === 'skipped')
  return (
    <div className="stack">
      <h2>About this scan</h2>
      <dl className="facts">
        <dt>Started</dt><dd>{run.started_at ? moment(run.started_at) : 'Not yet'}</dd>
        {time != null && <><dt>Tools ran for</dt><dd>{duration(time)}</dd></>}
        <dt>New findings</dt><dd>{findings.data?.total ?? '…'}</dd>
        <dt>New targets</dt><dd>{targets}{atLeast(user, 'viewer') && <> <Link className="link" to={`/e/${e.id}/targets`}>See targets</Link></>}</dd>
        <dt>Speed</dt><dd>{speed(run, e.max_requests_per_second)}</dd>
        <dt>Discovered targets</dt><dd>{config?.chain === false ? 'Not tested' : 'Tested too, if in scope'}</dd>
      </dl>
      {failed.length > 0 && (
        <section className="stack tight">
          <h2>What did not work</h2>
          {failed.map(([name, r]) => (
            <p key={name} className="small"><Link className="link mono" to={`?tool=${name}`} replace>{name}</Link> <span className="muted">{r.cause ? CAUSES[r.cause].next : r.error}</span></p>
          ))}
        </section>
      )}
      <p className="muted small">Choose a tool to see its results and files.</p>
    </div>
  )
}

function speed(run: Run, limit: number | null) {
  const own = run.pipeline_config?.requests_per_second
  const lowest = Math.min(own || Infinity, limit || Infinity)
  return lowest === Infinity ? 'The default of each tool' : `At most ${plural(lowest, 'request')} a second`
}

function Tool({ run, name, now, onClose, onContinue }: {
  run: Run; name: string; now: number; onClose: () => void; onContinue?: (preset: Preset) => void
}) {
  const { user, engagement: e } = useEngagement()
  const result: StepResult | undefined = run.checkpoint?.results?.[name]
  const running = run.status === 'running' && run.checkpoint?.current_plugin === name
  const state = stateOf(run, name)
  const time = took(run, name, now)
  const fetchFile = useAction((file: string) => download(`/runs/${run.id}/artifacts/${file}`))
  const failed = result?.status === 'error' || result?.status === 'skipped'
  const cause = failed && result.cause ? CAUSES[result.cause] : undefined
  const fact = (title: string, value: ReactNode) => value != null && <><dt>{title}</dt><dd>{value}</dd></>
  return (
    <div className="stack">
      <div className="back"><Button size="sm" variant="ghost" onClick={onClose}>Back to scan</Button></div>
      <div className="row">
        <h2 className="mono">{name}</h2>
        <Pill tone={state.tone}>{state.text}</Pill>
      </div>
      {result?.error && <Notice tone={result.status === 'error' ? 'critical' : undefined}>{result.error}</Notice>}
      {cause && <p>{cause.next}{cause.setup && <> <Link className="link" to={`/e/${e.id}/setup`}>Open setup</Link></>}</p>}
      {failed && onContinue && (
        <div className="row">
          {result.cause !== 'speed_limit' && (
            <Button variant="primary" icon="refresh" onClick={() => onContinue({ slower: result.cause === 'refused' })}>{result.cause === 'refused' ? 'Run again slower' : 'Run again'}</Button>
          )}
          <Button onClick={() => onContinue({ without: name })}>Leave it out</Button>
        </div>
      )}
      {failed && isActive(run) && atLeast(user, 'tester') && <p className="muted small">You can run it again when the scan has ended.</p>}
      <dl className="facts">
        {fact('Started', running ? moment(run.checkpoint?.current_started_at) : result?.started_at && moment(result.started_at))}
        {fact('Worked for', time == null ? null : duration(time))}
        {fact('New targets', result?.new_assets)}
      </dl>
      {(result || running) && <Found run={run} tool={name} />}
      {!!result?.artifacts?.length && (
        <section className="stack tight">
          <h2>Files</h2>
          <ErrorNotice error={fetchFile.error} />
          {result.artifacts.map(file => (
            atLeast(user, 'tester')
              ? <div key={file}><button className="link small mono" onClick={() => fetchFile.mutate(file)}>{file}</button></div>
              : <div key={file} className="small mono">{file}</div>
          ))}
        </section>
      )}
    </div>
  )
}

const SHOWN = 20

/** The findings that a scan added. The results of a tool only count those of its last attempt. */
function useRunFindings(run: Run, tool?: string) {
  const { engagement: e } = useEngagement()
  return useQuery({
    queryKey: ['findings', e.id, 'run', run.id, tool],
    queryFn: () => getFindings(e.id, { run_id: run.id, tool, page_size: SHOWN }),
  })
}

/** The findings that this tool added. */
function Found({ run, tool }: { run: Run; tool: string }) {
  const { engagement: e } = useEngagement()
  const { data } = useRunFindings(run, tool)
  if (!data?.total) return null
  return (
    <section className="stack tight">
      <h2>{plural(data.total, 'new finding')}</h2>
      <ul className="stack tight small">
        {data.findings.map(f => (
          <li key={f.id}>
            <span className="tone" data-tone={f.severity}>{label(f.severity)}</span>{' '}
            <Link className="link" to={`/e/${e.id}/review/${f.id}?status=all`}>{f.title}</Link>
            <div className="mono muted">{f.affected_target}</div>
          </li>
        ))}
      </ul>
      {data.total > SHOWN && <p className="muted small">The {SHOWN} most severe of {data.total}. Review shows all.</p>}
    </section>
  )
}
