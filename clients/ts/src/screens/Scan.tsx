import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { cancelRun, deleteRun, download, getRun, resumeRun, retryRun } from '../api'
import { Button, ConfirmButton, ErrorNotice, Notice, Pending, Pill, RunStatusPill, useAction } from '../components/ui'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { moment } from '../lib/format'
import { useRunStream } from '../lib/runStream'
import { isActive } from '../lib/stages'
import type { Run, StepResult } from '../types'
import { runTitle } from './Scans'

export default function Scan() {
  const { runId = '' } = useParams()
  const run = useQuery({ queryKey: ['run', runId], queryFn: () => getRun(runId) })
  return run.data ? <Details key={runId} run={run.data} /> : <Pending query={run} />
}

function Details({ run }: { run: Run }) {
  const { user, engagement: e } = useEngagement()
  const navigate = useNavigate()
  const { events, connected } = useRunStream(run.id, run.status)
  const [step, setStep] = useState<string | null>(null)
  const keys = [['run', run.id], ['runs', e.id], ['engagements']]
  const cancel = useAction(() => cancelRun(run.id), ...keys)
  const resume = useAction(() => resumeRun(run.id), ...keys)
  const retry = useAction(() => retryRun(run.id), ...keys)
  const remove = useAction(() => deleteRun(run.id), ['runs', e.id], ['engagements'])
  const fetchFile = useAction((name: string) => download(`/runs/${run.id}/artifacts/${name}`))

  const tester = atLeast(user, 'tester')
  const active = isActive(run)
  const steps = run.pipeline_config?.plugins ?? []
  const results = run.checkpoint?.results ?? {}
  const lines = step ? events.filter(line => line.step === step) : events

  return (
    <div className="page stack">
      <div className="head" style={{ marginBottom: 0 }}>
        <div>
          <Link className="link small" to={`/e/${e.id}/scans`}>All scans</Link>
          <h1>{runTitle(run)}</h1>
          <p className="muted small"><span className="mono">{String(run.pipeline_config?.params?.target ?? '')}</span> {moment(run.started_at ?? run.created_at)}</p>
        </div>
        <RunStatusPill status={run.status} />
        {tester && active && (
          <ConfirmButton title="Stop scan" action="Stop" onConfirm={() => cancel.mutateAsync(undefined)} body="The running tool is stopped. Results found so far are kept, and you can continue later.">Stop</ConfirmButton>
        )}
        {tester && (run.status === 'failed' || run.status === 'cancelled') && <Button icon="play" disabled={resume.isPending} onClick={() => resume.mutate(undefined)}>Continue</Button>}
        {tester && !active && <Button icon="refresh" disabled={retry.isPending} onClick={() => retry.mutate(undefined, { onSuccess: next => navigate(`/e/${e.id}/scans/${next.id}`) })}>Run again</Button>}
        {tester && !active && (
          <ConfirmButton title="Delete scan" action="Delete" onConfirm={async () => { await remove.mutateAsync(undefined); navigate(`/e/${e.id}/scans`) }} body="This deletes the scan's output and files. Its findings and targets stay. It cannot be undone." />
        )}
      </div>
      <ErrorNotice error={cancel.error ?? resume.error ?? retry.error ?? fetchFile.error} />
      {run.error_message && <Notice tone="critical">{run.error_message}</Notice>}
      {!connected && <div role="status"><Notice tone="medium">Connection lost. Trying again…</Notice></div>}
      {!active && atLeast(user, 'viewer') && (
        <p className="row small">
          <Link className="link" to={`/e/${e.id}/review?status=suggested`}>Review findings</Link>
          <Link className="link" to={`/e/${e.id}/targets`}>See targets</Link>
        </p>
      )}
      <div className="card flush table-wrap">
        <table>
          <thead><tr><th>Tool</th><th>Result</th><th>Time</th><th>Files</th></tr></thead>
          <tbody>
            {steps.map(name => (
              <tr key={name}>
                <td><button className="link" aria-pressed={step === name} onClick={() => setStep(step === name ? null : name)}>{name}</button></td>
                <td><StepState result={results[name]} current={active && run.checkpoint?.current_plugin === name} active={active} /></td>
                <td>{results[name]?.duration_seconds != null ? `${Math.round(results[name].duration_seconds!)}s` : '—'}</td>
                <td>
                  <div className="row">
                    {results[name]?.artifacts?.map(file => (
                      tester ? <button key={file} className="link small mono" onClick={() => fetchFile.mutate(file)}>{file}</button> : <span key={file} className="small mono">{file}</span>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <section className="stack tight">
        <div className="row">
          <h2>Output{step && `: ${step}`}</h2>
          {step && <Button size="sm" variant="ghost" onClick={() => setStep(null)}>Show all</Button>}
        </div>
        <Log lines={lines} />
      </section>
    </div>
  )
}

function StepState({ result, current, active }: { result?: StepResult; current: boolean; active: boolean }) {
  if (current) return <Pill tone="accent">Running</Pill>
  if (!result) return <span className="muted">{active ? 'Waiting' : 'Did not run'}</span>
  return (
    <>
      <Pill tone={result.status === 'success' ? 'ok' : result.status === 'error' ? 'critical' : undefined}>
        {result.status === 'success' ? 'Done' : result.status === 'error' ? 'Failed' : 'Skipped'}
      </Pill>
      {result.error && <div className="small muted">{result.error}</div>}
    </>
  )
}

function Log({ lines }: { lines: { id: number; step: string | null; kind: string; text: string }[] }) {
  const ref = useRef<HTMLDivElement>(null)
  const follow = useRef(true)
  useEffect(() => {
    // Keep up with new lines, unless the reader has scrolled up
    if (follow.current && ref.current) ref.current.scrollTop = ref.current.scrollHeight
  }, [lines])
  return (
    <div
      ref={ref} className="log" tabIndex={0} role="log" aria-live="off" aria-label="Output"
      onScroll={({ currentTarget: el }) => { follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40 }}
    >
      {lines.length === 0 && <span className="muted">No output yet.</span>}
      {lines.map(line => <div key={line.id} className={line.kind}>{line.kind !== 'output' && line.step ? `[${line.step}] ` : ''}{line.text}</div>)}
    </div>
  )
}
