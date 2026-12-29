import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { addCredential, deleteCredential, getCredentials, revealCredential } from '../api'
import { Button, ConfirmButton, Empty, ErrorNotice, Field, FormDialog, Input, Pending, Textarea, useAction } from '../components/ui'
import SetupTabs from '../components/SetupTabs'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { moment } from '../lib/format'
import { isClosed } from '../lib/stages'
import type { Credential } from '../types'

const SHOWN_MS = 30_000

export default function Vault() {
  const { user, engagement: e } = useEngagement()
  const allowed = atLeast(user, 'tester')
  const [adding, setAdding] = useState(false)
  const list = useQuery({ queryKey: ['credentials', e.id], queryFn: () => getCredentials(e.id), enabled: allowed })
  if (!allowed) return <Empty icon="lock" title="Only testers can see the logins" />
  return (
    <div className="page stack">
      <SetupTabs />
      <div className="head" style={{ marginBottom: 0 }}>
        <div>
          <h1>Logins</h1>
          <p className="muted">For the systems under test. They are stored encrypted, and deleted when the engagement is completed or archived.</p>
        </div>
        {!isClosed(e) && <Button variant="primary" icon="plus" onClick={() => setAdding(true)}>Add login</Button>}
      </div>
      <Pending query={list}>
        {list.data?.length === 0 ? <Empty icon="key" title="No logins stored" /> : (
          <div className="card flush table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Username</th><th>Secret</th><th>Added</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>{list.data?.map(c => <Row key={c.id} engagementId={e.id} credential={c} />)}</tbody>
            </table>
          </div>
        )}
      </Pending>
      {adding && <AddLogin id={e.id} onClose={() => setAdding(false)} />}
    </div>
  )
}

function Row({ engagementId, credential: c }: { engagementId: string; credential: Credential }) {
  const reveal = useAction(() => revealCredential(engagementId, c.id))
  const remove = useAction(() => deleteCredential(engagementId, c.id), ['credentials', engagementId])
  const { data: secret, reset } = reveal
  useEffect(() => {
    if (secret === undefined) return
    const timer = setTimeout(reset, SHOWN_MS)
    return () => clearTimeout(timer)
  }, [secret, reset])
  return (
    <tr>
      <td>{c.name}{c.notes && <div className="muted small pre">{c.notes}</div>}</td>
      <td className="mono">{c.username}</td>
      <td>
        {secret === undefined
          ? <Button size="sm" icon="eye" disabled={reveal.isPending} title="This is recorded in the audit log" onClick={() => reveal.mutate(undefined)}>Show</Button>
          : <div className="row"><code className="mono">{secret}</code><Button size="sm" onClick={reset}>Hide</Button></div>}
        <ErrorNotice error={reveal.error} />
      </td>
      <td className="small">{moment(c.created_at)}</td>
      <td><ConfirmButton title={`Delete ${c.name}`} action="Delete" onConfirm={() => remove.mutateAsync(undefined)} body={<>This deletes the login <strong>{c.name}</strong> for good.</>} /></td>
    </tr>
  )
}

function AddLogin({ id, onClose }: { id: string; onClose: () => void }) {
  const [name, setName] = useState('')
  const [username, setUsername] = useState('')
  const [secret, setSecret] = useState('')
  const [notes, setNotes] = useState('')
  const save = useAction(() => addCredential(id, { name, username, secret, notes: notes || null }), ['credentials', id])
  return (
    <FormDialog title="Add login" submit="Save" onClose={onClose} onSubmit={() => save.mutateAsync(undefined)}>
      <Field label="Name"><Input value={name} onChange={setName} placeholder="Domain user" maxLength={128} required autoFocus /></Field>
      <Field label="Username"><Input value={username} onChange={setUsername} maxLength={256} autoComplete="off" /></Field>
      <Field label="Password or key"><Input type="password" value={secret} onChange={setSecret} autoComplete="new-password" required /></Field>
      <Field label="Notes"><Textarea value={notes} onChange={setNotes} rows={2} maxLength={2000} /></Field>
    </FormDialog>
  )
}
