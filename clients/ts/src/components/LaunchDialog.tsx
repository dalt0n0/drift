import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { checkRun, createRun, getCredentials, getModules, getScope } from '../api'
import { label, plural } from '../lib/format'
import { GOALS, paramsOf, toRunParams } from '../lib/tools'
import type { Engagement, Module, RunRequest } from '../types'
import { Check, ErrorNotice, Field, FormDialog, Input, Notice, Pending, Pill, Select, useAction } from './ui'

export default function LaunchDialog({ engagement, onClose }: { engagement: Engagement; onClose: () => void }) {
  const navigate = useNavigate()
  const modules = useQuery({ queryKey: ['modules'], queryFn: getModules, staleTime: Infinity })
  const scope = useQuery({ queryKey: ['scope', engagement.id], queryFn: () => getScope(engagement.id) })
  const credentials = useQuery({ queryKey: ['credentials', engagement.id], queryFn: () => getCredentials(engagement.id) })

  const [goal, setGoal] = useState('surface')
  const [custom, setCustom] = useState<string[]>([])
  const [target, setTarget] = useState('')
  const [safe, setSafe] = useState(false)
  const [chain, setChain] = useState(true)
  const [credential, setCredential] = useState('')
  const [values, setValues] = useState<Record<string, string>>({})

  const chosen = useMemo(() => {
    const names = goal === 'custom' ? custom : GOALS.find(g => g.id === goal)!.tools
    return modules.data?.filter(m => names.includes(m.name)) ?? []
  }, [goal, custom, modules.data])
  const params = paramsOf(chosen)
  const usesLogin = chosen.some(m => m.params.includes('password'))
  const cleanTarget = target.trim()

  const request: Partial<RunRequest> = {
    plugin_names: chosen.map(m => m.name),
    safe_mode: safe,
    chain,
    credential_id: usesLogin && credential ? credential : null,
    params: { ...toRunParams(params, values), ...(cleanTarget && { target: cleanTarget }) },
  }
  const plan = useQuery({
    queryKey: ['plan', engagement.id, request],
    queryFn: () => checkRun(engagement.id, request),
    enabled: chosen.length > 0,
    placeholderData: keepPreviousData,
    staleTime: 0,
  })
  const launch = useAction(() => createRun(engagement.id, request), ['runs', engagement.id], ['engagements'])
  const blocked = [...(plan.data?.problems ?? []), ...(safe ? [] : plan.data?.authorization_issues ?? [])]
  const targets = scope.data?.filter(s => !s.is_excluded && s.type !== 'cidr') ?? []

  return (
    <FormDialog
      title="New scan" submit="Start scan" wide onClose={onClose}
      disabled={!chosen.length || !plan.data || plan.isFetching || blocked.length > 0 || plan.data.plugins.length === 0}
      onSubmit={async () => { const run = await launch.mutateAsync(undefined); navigate(`/e/${engagement.id}/scans/${run.id}`) }}
    >
      <Pending query={modules}>
        <Field label="Target" hint="A domain, address or URL inside the scope. *.example.com finds the subdomains and tests those.">
          <Input value={target} onChange={setTarget} list="targets" className="input mono" required autoFocus />
        </Field>
        <datalist id="targets">{targets.map(s => <option key={s.id} value={s.value} />)}</datalist>
        <fieldset style={{ border: 'none' }} className="stack tight">
          <legend className="small muted" style={{ marginBottom: 6 }}>Goal</legend>
          {[...GOALS, { id: 'custom', name: 'Choose tools', about: 'Pick any combination.' }].map(g => (
            <label key={g.id} className="check">
              <input type="radio" name="goal" checked={goal === g.id} onChange={() => setGoal(g.id)} />
              <span>{g.name} <span className="muted small">{g.about}</span></span>
            </label>
          ))}
        </fieldset>
        {goal === 'custom' && <ToolPicker modules={modules.data ?? []} chosen={custom} onChange={setCustom} />}
        <Check checked={chain} onChange={setChain}>Also test what earlier tools discover, as long as it is in scope</Check>
        <Check checked={safe} onChange={setSafe}>Passive tools only. Leaves out everything that needs the authorization letter</Check>
        {usesLogin && (
          <Field label="Sign in with">
            <Select value={credential} onChange={setCredential} options={{ '': 'No login', ...Object.fromEntries(credentials.data?.map(c => [c.id, `${c.name} (${c.username})`]) ?? []) } as Record<string, string>} />
          </Field>
        )}
        {params.length > 0 && (
          <details>
            <summary>Tool settings</summary>
            <div className="grid fields" style={{ marginTop: 10 }}>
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
        {plan.data && chosen.length > 0 && (
          <Notice tone={blocked.length ? 'critical' : undefined}>
            {blocked.length > 0
              ? <ul>{blocked.map(reason => <li key={reason}>{reason}</li>)}</ul>
              : plan.data.plugins.length === 0 ? 'None of these tools is passive.'
                : <>Runs {plural(plan.data.plugins.length, 'tool')} in this order: <span className="mono">{plan.data.plugins.map(p => String(p.name)).join(' → ')}</span></>}
          </Notice>
        )}
        <ErrorNotice error={plan.error} />
      </Pending>
    </FormDialog>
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
              {m.name} {m.is_intrusive && <Pill>Intrusive</Pill>} {m.experimental && <Pill tone="medium">Experimental</Pill>}
            </Check>
          ))}
        </div>
      ))}
    </div>
  )
}
