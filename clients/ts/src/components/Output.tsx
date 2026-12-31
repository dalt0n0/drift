import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useEngagement } from '../lib/context'
import { useRunStream } from '../lib/runStream'
import type { Run, RunEvent } from '../types'
import { Button } from './ui'

/** Lines that a scan wrote. Keeps up with new ones, unless the reader has scrolled up. */
export function Log({ lines }: { lines: RunEvent[] }) {
  const ref = useRef<HTMLDivElement>(null)
  const follow = useRef(true)
  useEffect(() => {
    if (follow.current && ref.current) ref.current.scrollTop = ref.current.scrollHeight
  }, [lines])
  return (
    <div
      ref={ref} className="log" tabIndex={0} role="log" aria-live="off" aria-label="Output"
      onScroll={({ currentTarget: el }) => { follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40 }}
    >
      {lines.length === 0 && <span className="muted">No output.</span>}
      {lines.map(line => <div key={line.id} className={line.kind}>{line.kind !== 'output' && line.step ? `[${line.step}] ` : ''}{line.text}</div>)}
    </div>
  )
}

/** The output of a running scan, below another screen. */
export function OutputPanel({ run }: { run: Run }) {
  // On a phone the findings need the room
  const [open, setOpen] = useState(() => window.innerWidth > 900)
  return (
    <section className="output-panel" aria-label="Scan output">
      {open ? <Lines run={run} onHide={() => setOpen(false)} /> : <Button size="sm" variant="ghost" onClick={() => setOpen(true)}>Show scan output</Button>}
    </section>
  )
}

function Lines({ run, onHide }: { run: Run; onHide: () => void }) {
  const { engagement: e } = useEngagement()
  const { events } = useRunStream(run.id, run.status)
  const [step, setStep] = useState<string | null>(null)
  const { current_plugin: current, results = {} } = run.checkpoint ?? {}
  const steps = (run.pipeline_config?.plugins ?? []).filter(name => name === current || (results[name] && !['skipped', 'left_out'].includes(results[name].status)))
  const tab = (name: string | null, text: string, failed = false) => (
    <button key={text} className={[step === name && 'active', failed && 'failed'].filter(Boolean).join(' ')} aria-pressed={step === name} onClick={() => setStep(name)}>{text}</button>
  )
  return (
    <>
      <div className="output-head">
        <div className="tabs" role="group" aria-label="Tool">
          {tab(null, 'All tools')}
          {steps.map(name => tab(name, name === current ? `${name}, running` : results[name]?.status === 'error' ? `${name}, failed` : name, results[name]?.status === 'error'))}
        </div>
        <Link className="link small" to={`/e/${e.id}/scans/${run.id}`}>Open scan</Link>
        <Button size="sm" variant="ghost" onClick={onHide}>Hide</Button>
      </div>
      <Log lines={step ? events.filter(line => line.step === step) : events} />
    </>
  )
}
