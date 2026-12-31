import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { checkRun, createRun, getAssets, getCredentials, getModules } from '../api'
import { Button, Check, Empty, ErrorNotice, Field, IconButton, Input, Notice, Pending, Pill, Select, useAction } from '../components/ui'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { label, plural } from '../lib/format'
import { useScope } from '../lib/stages'
import { gentleRate, GOALS, paramsOf, toggleGoal, toRunParams } from '../lib/tools'
import type { Engagement, Module, PlannedTool, RunRequest, ScopeItem } from '../types'

/** Choose targets and goals, and see what will run before it does. */
export default function Plan() {
  const { user, engagement } = useEngagement()
  const modules = useQuery({ queryKey: ['modules'], queryFn: getModules, staleTime: Infinity, enabled: atLeast(user, 'tester') })
  const scope = useScope(engagement.id)
  if (!atLeast(user, 'tester')) return <Empty icon="search" title="Page not found" />
  if (!modules.data) return <Pending query={modules} />
  if (!scope.data) return <Pending query={scope} />
  return <Form engagement={engagement} modules={modules.data} scope={scope.data.filter(s => !s.is_excluded)} />
}

function Form({ engagement: e, modules, scope }: { engagement: Engagement; modules: Module[]; scope: ScopeItem[] }) {
  const navigate = useNavigate()
  const [search] = useSearchParams()
  const credentials = useQuery({ queryKey: ['credentials', e.id], queryFn: () => getCredentials(e.id) })

  const [targets, setTargets] = useState(() => {
    const asked = search.getAll('target')
    return asked.length ? asked : scope.length === 1 ? [scope[0].value] : []
  })
  const [tools, setTools] = useState(GOALS[0].tools)
  const [gentle, setGentle] = useState(false)
  const [safe, setSafe] = useState(false)
  const [chain, setChain] = useState(true)
  const [credential, setCredential] = useState('')
  const [values, setValues] = useState<Record<string, string>>({})

  const chosen = useMemo(() => modules.filter(m => tools.includes(m.name)), [modules, tools])
  const usesLogin = (list: Module[]) => list.some(m => m.params.includes('password'))
  const rate = gentleRate(e.max_requests_per_second)
  const requestFor = (list: Module[]): Partial<RunRequest> => ({
    plugin_names: list.map(m => m.name),
    targets,
    safe_mode: safe,
    chain,
    requests_per_second: gentle ? rate : null,
    credential_id: credential && usesLogin(list) ? credential : null,
    params: toRunParams(paramsOf(list), values),
  })
  const request = requestFor(chosen)
  const check = useQuery({
    queryKey: ['plan', e.id, request],
    queryFn: () => checkRun(e.id, request),
    enabled: chosen.length > 0,
    placeholderData: keepPreviousData,
    staleTime: 0,
  })
  const planned = chosen.length ? check.data?.plugins ?? [] : []
  const ready = planned.filter(t => !t.blocked)
  const blocked = planned.filter(t => t.blocked)
  const missing = !chosen.length ? 'Choose a goal.'
    : !targets.length && chosen.some(m => m.target_form !== 'none') ? 'Choose a target.'
      : check.data && !planned.length ? 'All of these tools need the letter.' : null
  const problems = check.data?.problems ?? []
  // Only the tools that can run, so that none of the others makes the scan count as failed
  const start = useAction(() => createRun(e.id, requestFor(chosen.filter(m => ready.some(t => t.name === m.name)))), ['runs', e.id], ['engagements'])

  const params = paramsOf(chosen)
  return (
    <div className="plan">
      <div className="plan-form">
        <div className="head">
          <h1>Plan a scan</h1>
          <Link className="link small" to={`/e/${e.id}/scans`}>All scans</Link>
        </div>
        <Targets id={e.id} scope={scope} chosen={targets} onChange={setTargets} />
        <fieldset>
          <legend>Goals</legend>
          {GOALS.map(g => (
            <Check key={g.id} checked={g.tools.every(t => tools.includes(t))} onChange={on => setTools(toggleGoal(tools, g.id, on))}>
              {g.name} <span className="muted">{g.about}</span>
            </Check>
          ))}
          <details>
            <summary>Choose single tools</summary>
            <ToolPicker modules={modules} chosen={tools} onChange={setTools} />
          </details>
        </fieldset>
        <fieldset>
          <legend>Speed</legend>
          <label className="check">
            <input type="radio" name="speed" checked={gentle} onChange={() => setGentle(true)} />
            <span>Gentle <span className="muted">At most {plural(rate, 'request')} a second for each tool. Takes much longer.</span></span>
          </label>
          <label className="check">
            <input type="radio" name="speed" checked={!gentle} onChange={() => setGentle(false)} />
            <span>Normal <span className="muted">{e.max_requests_per_second ? `The limit of the engagement, ${e.max_requests_per_second} a second for each tool.` : 'The default of each tool.'}</span></span>
          </label>
        </fieldset>
        <fieldset>
          <legend>Options</legend>
          <Check checked={chain} onChange={setChain}>Also test what earlier tools discover, as long as it is in scope</Check>
          <Check checked={safe} onChange={setSafe}>Leave out every tool that needs the authorization letter</Check>
          {usesLogin(chosen) && (
            <Field label="Sign in with">
              <Select value={credential} onChange={setCredential} options={{ '': 'No login', ...Object.fromEntries(credentials.data?.map(c => [c.id, `${c.name} (${c.username})`]) ?? []) } as Record<string, string>} />
            </Field>
          )}
          {params.length > 0 && (
            <details>
              <summary>Tool settings</summary>
              <div className="grid fields">
                {params.map(p => {
                  const set = (value: string) => setValues({ ...values, [p.name]: value })
                  const choices = p.kind === 'yesno' ? ['no', 'yes'] : p.choices
                  return (
                    <Field key={p.name} label={label(p.name)} hint={p.tools.join(', ')}>
                      {choices
                        ? <Select value={values[p.name] ?? ''} onChange={set} options={{ '': 'Default', ...Object.fromEntries(choices.map(c => [c, c.split('/').at(-1)!])) } as Record<string, string>} />
                        : <Input value={values[p.name] ?? ''} onChange={set} placeholder="Default" />}
                    </Field>
                  )
                })}
              </div>
            </details>
          )}
        </fieldset>
      </div>

      <section className="plan-check" aria-label="What will run" aria-busy={check.isFetching}>
        <h2>{ready.length ? `Runs ${plural(ready.length, 'tool')} in this order` : 'Nothing to run yet'}</h2>
        {missing && <Notice>{missing}</Notice>}
        {problems.length > 0 && <div role="alert"><Notice tone="critical"><ul>{problems.map(p => <li key={p}>{p}</li>)}</ul></Notice></div>}
        <ol aria-label="Will run">
          {ready.map(t => <li key={t.name}><span className="mono">{t.name}</span> <span className="muted">{about(t)}</span></li>)}
        </ol>
        {blocked.length > 0 && (
          <>
            <h2>Will not run</h2>
            <ul aria-label="Will not run">
              {blocked.map(t => <li key={t.name}><span className="mono">{t.name}</span> <span className="muted">{t.blocked!.text}</span></li>)}
            </ul>
            {blocked.some(t => t.blocked!.cause === 'needs_letter') && <Link className="link small" to={`/e/${e.id}/setup`}>Open setup</Link>}
          </>
        )}
        <ErrorNotice error={check.error ?? start.error} />
        <Button
          variant="primary" icon="play"
          disabled={!!missing || problems.length > 0 || !ready.length || check.isFetching || !!check.error || start.isPending}
          onClick={() => start.mutate(undefined, { onSuccess: run => navigate(`/e/${e.id}/scans/${run.id}`) })}
        >
          Start scan
        </Button>
      </section>
    </div>
  )
}

const about = (t: PlannedTool) => [
  t.requests_per_second ? `At most ${t.requests_per_second} a second.` : t.own_speed && 'Own speed, cannot be slowed down.',
  t.after_discovery ? 'Tests what the tools before it find.'
    : t.unusable_targets.length > 0 && `Cannot take ${t.unusable_targets.length > 2 ? `${t.unusable_targets.length} of the targets` : t.unusable_targets.join(' or ')} directly.`,
].filter(Boolean).join(' ')

function Targets({ id, scope, chosen, onChange }: { id: string; scope: ScopeItem[]; chosen: string[]; onChange: (targets: string[]) => void }) {
  const [text, setText] = useState('')
  const [q, setQ] = useState('')
  useEffect(() => {
    const timer = setTimeout(() => setQ(text.trim()), 300)
    return () => clearTimeout(timer)
  }, [text])
  const known = useQuery({
    queryKey: ['assets', id, 'known', q],
    queryFn: async () => (await Promise.all([getAssets(id, { kind: 'host', q }), getAssets(id, { kind: 'web', q })])).flatMap(page => page.items.map(a => a.value)),
    placeholderData: keepPreviousData,
  })
  const listed = scope.map(s => s.value)
  const add = () => {
    const values = text.split(/[\s,]+/).filter(Boolean)
    if (values.length) onChange([...new Set([...chosen, ...values])])
    setText('')
  }
  return (
    <fieldset>
      <legend>Targets</legend>
      {scope.map(s => (
        <Check key={s.id} checked={chosen.includes(s.value)} onChange={on => onChange(on ? [...chosen, s.value] : chosen.filter(t => t !== s.value))}>
          <span className="mono">{s.value}</span> {s.type === 'wildcard' && <span className="muted">Finds the subdomains and tests those</span>}
        </Check>
      ))}
      {chosen.filter(t => !listed.includes(t)).map(t => (
        <div key={t} className="added">
          <IconButton icon="close" label={`Remove ${t}`} onClick={() => onChange(chosen.filter(c => c !== t))} />
          <span className="mono">{t}</span>
        </div>
      ))}
      <Field label="Add another target" hint="A host, address, range or URL inside the scope.">
        <span className="row nowrap">
          <Input
            className="input mono" value={text} onChange={setText} list="known-targets" onBlur={add}
            onKeyDown={ev => { if (ev.key === 'Enter') { ev.preventDefault(); add() } }}
          />
          <Button onClick={add}>Add</Button>
        </span>
      </Field>
      <datalist id="known-targets">{known.data?.filter(v => !chosen.includes(v)).map(v => <option key={v} value={v} />)}</datalist>
    </fieldset>
  )
}

function ToolPicker({ modules, chosen, onChange }: { modules: Module[]; chosen: string[]; onChange: (names: string[]) => void }) {
  const categories = [...new Set(modules.map(m => m.category))]
  return (
    <div className="grid fields">
      {categories.map(category => (
        <div key={category} className="stack tight">
          <h3>{label(category)}</h3>
          {modules.filter(m => m.category === category).map(m => (
            <Check key={m.name} checked={chosen.includes(m.name)} onChange={on => onChange(on ? [...chosen, m.name] : chosen.filter(n => n !== m.name))}>
              {m.name} {m.is_intrusive && <Pill>Needs letter</Pill>} {m.experimental && <Pill tone="medium">Experimental</Pill>}
            </Check>
          ))}
        </div>
      ))}
    </div>
  )
}
