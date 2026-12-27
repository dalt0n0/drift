import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { createUser, deleteUser, getUsers, updateUser } from '../api'
import { Button, ConfirmButton, ErrorNotice, Field, FormDialog, Input, Pending, Pill, Select, useAction } from '../components/ui'
import { ROLE_LABELS } from '../lib/access'
import { useUser } from '../lib/context'
import { moment } from '../lib/format'
import type { Role, User } from '../types'

export default function Users() {
  const me = useUser()
  const [adding, setAdding] = useState(false)
  const users = useQuery({ queryKey: ['users'], queryFn: getUsers })
  const change = useAction(({ id, ...body }: { id: string; role?: Role; is_active?: boolean }) => updateUser(id, body), ['users'])
  const remove = useAction(deleteUser, ['users'])
  return (
    <div className="page stack">
      <div className="head" style={{ marginBottom: 0 }}><h1>Users</h1><Button variant="primary" icon="plus" onClick={() => setAdding(true)}>Add user</Button></div>
      <ErrorNotice error={change.error} />
      <Pending query={users}>
        <div className="card flush table-wrap">
          <table>
            <thead><tr><th>User</th><th>Role</th><th>Sign-in</th><th>Last seen</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {users.data?.map((u: User) => (
                <tr key={u.id}>
                  <td>{u.full_name || u.username}<div className="muted small">{u.username} · {u.email}</div></td>
                  <td>
                    {u.id === me.id ? ROLE_LABELS[u.role]
                      : <Select aria-label={`Role of ${u.username}`} value={u.role} options={ROLE_LABELS} onChange={role => change.mutate({ id: u.id, role })} />}
                  </td>
                  <td><div className="row">{!u.is_active && <Pill tone="critical">Blocked</Pill>}{u.mfa_enabled ? <Pill tone="ok">Two-step</Pill> : <Pill>Password only</Pill>}</div></td>
                  <td className="small">{moment(u.last_login_at)}</td>
                  <td>
                    {u.id !== me.id && (
                      <div className="row">
                        <Button size="sm" onClick={() => change.mutate({ id: u.id, is_active: !u.is_active })}>{u.is_active ? 'Block' : 'Unblock'}</Button>
                        <ConfirmButton title={`Delete ${u.username}`} action="Delete" onConfirm={() => remove.mutateAsync(u.id)} body={<>This deletes the account of <strong>{u.full_name || u.username}</strong> for good. Block it instead to keep it.</>} />
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Pending>
      {adding && <AddUser onClose={() => setAdding(false)} />}
    </div>
  )
}

function AddUser({ onClose }: { onClose: () => void }) {
  const [form, setForm] = useState({ full_name: '', username: '', email: '', password: '', role: 'tester' as Role })
  const set = (key: keyof typeof form) => (value: string) => setForm({ ...form, [key]: value })
  const save = useAction(() => createUser({ ...form, must_change_password: true }), ['users'])
  return (
    <FormDialog title="Add user" submit="Add" onClose={onClose} onSubmit={() => save.mutateAsync(undefined)}>
      <Field label="Full name"><Input value={form.full_name} onChange={set('full_name')} required autoFocus /></Field>
      <Field label="Username"><Input value={form.username} onChange={set('username')} autoComplete="off" required /></Field>
      <Field label="Email"><Input type="email" value={form.email} onChange={set('email')} required /></Field>
      <Field label="First password" hint="At least 12 characters. It has to be changed at the first sign-in."><Input type="password" value={form.password} onChange={set('password')} minLength={12} autoComplete="new-password" required /></Field>
      <Field label="Role"><Select value={form.role} onChange={set('role')} options={ROLE_LABELS} /></Field>
    </FormDialog>
  )
}
