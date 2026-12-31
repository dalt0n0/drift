import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getModules, resumeRun } from '../api'
import { CAUSES } from '../lib/causes'
import { useEngagement } from '../lib/context'
import type { Run } from '../types'
import { Check, Field, FormDialog, Input, useAction } from './ui'

/** What the dialog starts with: a tool to leave out, or a lower speed. */
export type Preset = { without?: string; slower?: boolean }

/** Choose which unfinished tools run again, and how fast. */
export default function ContinueDialog({ run, preset, onClose }: { run: Run; preset: Preset; onClose: () => void }) {
  const { engagement: e } = useEngagement()
  const results = run.checkpoint?.results ?? {}
  const own = run.pipeline_config?.requests_per_second ?? null
  const limit = e.max_requests_per_second
  const now = Math.min(own || Infinity, limit || Infinity)
  const steps = (run.pipeline_config?.plugins ?? []).filter(name => results[name]?.status !== 'success')

  const [chosen, setChosen] = useState(() => steps.filter(name => name !== preset.without && results[name]?.status !== 'left_out'))
  const [speed, setSpeed] = useState(() => (preset.slower ? String(now === Infinity ? 10 : Math.max(1, Math.floor(now / 2))) : own ? String(own) : ''))
  const modules = useQuery({ queryKey: ['modules'], queryFn: getModules, staleTime: Infinity })
  const fixed = chosen.filter(name => modules.data?.some(m => m.name === name && !m.params.includes('rate') && !m.params.includes('rate_limit')))
  const resume = useAction(
    () => resumeRun(run.id, { tools: chosen, requests_per_second: Number(speed) || 0 }),
    ['run', run.id], ['runs', e.id], ['engagements'],
  )

  return (
    <FormDialog title="Continue scan" submit={chosen.length ? 'Continue' : 'Finish scan'} onClose={onClose} onSubmit={() => resume.mutateAsync(undefined)}>
      <fieldset style={{ border: 'none' }} className="stack tight">
        <legend className="small muted" style={{ marginBottom: 6 }}>Tools to run. The others are left out, and no longer count as failed.</legend>
        {steps.map(name => {
          const { status, cause } = results[name] ?? {}
          const why = !status ? 'has not run yet' : status === 'left_out' ? 'left out before' : cause && cause !== 'other' ? CAUSES[cause].name.toLowerCase() : 'failed'
          return (
            <Check key={name} checked={chosen.includes(name)} onChange={on => setChosen(steps.filter(n => (n === name ? on : chosen.includes(n))))}>
              <span className="mono">{name}</span> <span className="muted small">{why}</span>
            </Check>
          )
        })}
      </fieldset>
      {chosen.length > 0 && (
        <Field label="Requests per second" hint={`Empty means ${limit ? `the limit of the engagement, ${limit}` : 'the default of each tool'}.`}>
          <Input type="number" min={1} max={limit ?? 10_000} value={speed} onChange={setSpeed} />
        </Field>
      )}
      {speed && fixed.length > 0 && <p className="small muted">Cannot be slowed down: {fixed.join(', ')}.</p>}
      {!chosen.length && <p className="small muted">Nothing runs. The scan is marked as completed.</p>}
    </FormDialog>
  )
}
