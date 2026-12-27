import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { confirmMfa, createApiKey, disableMfa, endSession, getApiKeys, getSessions, revokeApiKey, setupMfa } from '../api'
import { Button, ConfirmButton, ErrorNotice, Field, FormDialog, Input, Notice, Pending, Pill, Select, useAction } from '../components/ui'
import { ROLE_LABELS } from '../lib/access'
import { useUser } from '../lib/context'
import { moment } from '../lib/format'

export default function Account() {
  const user = useUser()
  return (
    <div className="page stack">
      <h1>Account</h1>
      <section className="card stack">
        <dl className="facts">
          <dt>Name</dt><dd>{user.full_name}</dd>
          <dt>Username</dt><dd>{user.username}</dd>
          <dt>Email</dt><dd>{user.email}</dd>
          <dt>Role</dt><dd>{ROLE_LABELS[user.role]}</dd>
        </dl>
        <div><Link className="btn" to="/change-password">Change password</Link></div>
      </section>
      <Mfa enabled={user.mfa_enabled} />
      <Sessions />
      <ApiKeys />
    </div>
  )
}

function Mfa({ enabled }: { enabled: boolean }) {
  const [open, setOpen] = useState(false)
  const [code, setCode] = useState('')
  const start = useAction(setupMfa)
  const confirm = useAction(() => confirmMfa(code.trim()), ['me'])
  const disable = useAction(() => disableMfa(code.trim()), ['me'])
  const close = () => { setOpen(false); setCode(''); start.reset() }
  const codeField = (
    <Field label="Code from the app"><Input value={code} onChange={setCode} inputMode="numeric" autoComplete="one-time-code" required /></Field>
  )
  return (
    <section className="card stack">
      <div className="row"><h2>Two-step sign-in</h2><Pill tone={enabled ? 'ok' : undefined}>{enabled ? 'On' : 'Off'}</Pill></div>
      <p className="muted small">Asks for a code from an authenticator app each time you sign in.</p>
      <ErrorNotice error={start.error} />
      <div>
        {enabled
          ? <Button variant="danger" onClick={() => setOpen(true)}>Turn off</Button>
          : <Button disabled={start.isPending} onClick={() => start.mutate(undefined, { onSuccess: () => setOpen(true) })}>Set up</Button>}
      </div>
      {open && enabled && (
        <FormDialog title="Turn off two-step sign-in" submit="Turn off" danger onClose={close} onSubmit={() => disable.mutateAsync(undefined)}>
          <p>Your password alone will be enough to sign in.</p>{codeField}
        </FormDialog>
      )}
      {open && !enabled && start.data && (
        <FormDialog title="Set up two-step sign-in" submit="Turn on" onClose={close} onSubmit={() => confirm.mutateAsync(undefined)}>
          <p>Add an account in your authenticator app and type in this key. On this phone, you can <a className="link" href={start.data.totp_uri}>open the app directly</a>.</p>
          <code className="mono notice">{start.data.secret.match(/.{1,4}/g)?.join(' ')}</code>
          {codeField}
        </FormDialog>
      )}
    </section>
  )
}

function Sessions() {
  const sessions = useQuery({ queryKey: ['sessions'], queryFn: getSessions })
  const end = useAction(endSession, ['sessions'])
  return (
    <section className="card stack">
      <h2>Signed-in devices</h2>
      <ErrorNotice error={end.error} />
      <Pending query={sessions}>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Browser</th><th>Address</th><th>Last used</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {sessions.data?.map(s => (
                <tr key={s.id}>
                  <td>{s.device_info || 'Unknown'}</td><td className="mono">{s.ip_address}</td><td>{moment(s.last_used_at)}</td>
                  <td>{s.current ? <Pill tone="ok">This one</Pill> : <Button size="sm" onClick={() => end.mutate(s.id)}>Sign out</Button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Pending>
    </section>
  )
}

function ApiKeys() {
  const keys = useQuery({ queryKey: ['api-keys'], queryFn: getApiKeys })
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [days, setDays] = useState('90')
  const create = useAction(() => createApiKey(name, Number(days)), ['api-keys'])
  const revoke = useAction(revokeApiKey, ['api-keys'])
  return (
    <section className="card stack">
      <div className="head" style={{ marginBottom: 0 }}><h2>API keys</h2><Button size="sm" icon="plus" onClick={() => setAdding(true)}>New key</Button></div>
      <p className="muted small">For scripts. A key can do what you can do.</p>
      {create.data && (
        <Notice tone="ok">
          <p>Copy the key now. It is not shown again.</p>
          <code className="mono">{create.data.raw_key}</code>
          <div><Button size="sm" onClick={() => create.reset()}>Done</Button></div>
        </Notice>
      )}
      <Pending query={keys}>
        {keys.data?.length ? (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Starts with</th><th>Last used</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {keys.data.map(k => (
                  <tr key={k.id}>
                    <td>{k.name}</td><td className="mono">{k.prefix}</td><td>{moment(k.last_used_at)}</td><td>{moment(k.expires_at)}</td>
                    <td><ConfirmButton title={`Revoke ${k.name}`} action="Revoke" onConfirm={() => revoke.mutateAsync(k.id)} body="Scripts that use this key stop working at once." /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Pending>
      {adding && (
        <FormDialog title="New API key" submit="Create" onClose={() => setAdding(false)} onSubmit={() => create.mutateAsync(undefined)}>
          <Field label="Name"><Input value={name} onChange={setName} required autoFocus /></Field>
          <Field label="Expires after"><Select value={days} onChange={setDays} options={{ '30': '30 days', '90': '90 days', '365': '1 year' }} /></Field>
        </FormDialog>
      )}
    </section>
  )
}
