import { useState, type FormEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { login } from '../api'
import { errorTitle } from '../api/errors'
import { setToken } from '../api/session'
import { Ic } from '../components/Icon'
import { Button, ErrorNotice, Field, Input, Notice } from '../components/ui'

/** Only paths inside this app, so that a link cannot send someone elsewhere after sign-in. */
export const safeNext = (next: string | null) => (next && /^\/(?![/\\])/.test(next) ? next : '/')

export default function Login() {
  const navigate = useNavigate()
  const client = useQueryClient()
  const [search] = useSearchParams()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [needsCode, setNeedsCode] = useState(false)

  const signIn = useMutation({
    mutationFn: () => login({ username, password, ...(needsCode && { totp_code: code.replace(/\s/g, '') }) }),
    onSuccess: ({ access_token, must_change_password }) => {
      client.clear() // nothing of an earlier user may show
      setToken(access_token)
      navigate(must_change_password ? '/change-password' : safeNext(search.get('next')), { replace: true })
    },
    onError: err => { if (errorTitle(err) === 'MFA Required') setNeedsCode(true) },
  })
  const submit = (event: FormEvent) => { event.preventDefault(); signIn.mutate() }
  const askedForCode = errorTitle(signIn.error) === 'MFA Required'

  return (
    <main className="auth">
      <div className="stack">
        <div className="row"><span className="brand-mark"><Ic name="shield" size={14} /></span><h1>Sign in to Drift</h1></div>
        {search.get('changed') && <Notice tone="ok">Password changed. Sign in with the new one.</Notice>}
        <form className="card stack" onSubmit={submit}>
          {needsCode ? (
            <Field label="Code from your authenticator app">
              <Input key="code" name="code" value={code} onChange={setCode} inputMode="numeric" autoComplete="one-time-code" autoFocus required />
            </Field>
          ) : (
            <>
              <Field label="Username"><Input name="username" value={username} onChange={setUsername} autoComplete="username" autoFocus required /></Field>
              <Field label="Password"><Input name="password" type="password" value={password} onChange={setPassword} autoComplete="current-password" required /></Field>
            </>
          )}
          {!askedForCode && <ErrorNotice error={signIn.error} />}
          <Button type="submit" variant="primary" disabled={signIn.isPending}>{signIn.isPending ? 'Signing in…' : 'Sign in'}</Button>
          {needsCode && <Button variant="ghost" onClick={() => { setNeedsCode(false); setCode(''); signIn.reset() }}>Use another account</Button>}
        </form>
      </div>
    </main>
  )
}
