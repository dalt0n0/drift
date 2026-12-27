import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { changePassword } from '../api'
import { clearToken } from '../api/session'
import { Button, ErrorNotice, Field, Input } from '../components/ui'

export default function ChangePassword() {
  const navigate = useNavigate()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const change = useMutation({
    mutationFn: () => changePassword({ current_password: current, new_password: next }),
    onSuccess: () => {
      // The server ends every session, this one included
      clearToken()
      navigate('/login?changed=1', { replace: true })
    },
  })
  const differs = repeat !== '' && repeat !== next
  const submit = (event: FormEvent) => { event.preventDefault(); if (!differs) change.mutate() }

  return (
    <main className="auth">
      <div className="stack">
        <h1>Choose a new password</h1>
        <p className="muted">This signs you out on every device.</p>
        <form className="card stack" onSubmit={submit}>
          <Field label="Current password"><Input type="password" value={current} onChange={setCurrent} autoComplete="current-password" required autoFocus /></Field>
          <Field label="New password" hint="At least 12 characters."><Input type="password" value={next} onChange={setNext} minLength={12} maxLength={128} autoComplete="new-password" required /></Field>
          <Field label="Repeat the new password"><Input type="password" value={repeat} onChange={setRepeat} autoComplete="new-password" required /></Field>
          <ErrorNotice error={differs ? 'The new passwords are not the same.' : change.error} />
          <Button type="submit" variant="primary" disabled={change.isPending || differs}>Change password</Button>
        </form>
      </div>
    </main>
  )
}
