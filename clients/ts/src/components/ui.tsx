import { useEffect, useId, useRef, useState, type ComponentProps, type ReactNode } from 'react'
import { useMutation, useQueryClient, type QueryKey } from '@tanstack/react-query'
import { errorMessage } from '../api/errors'
import { label } from '../lib/format'
import type { FindingStatus, Run, Severity } from '../types'
import { Ic } from './Icon'

type Tone = Severity | 'ok' | 'accent'

export function Button({ variant, size, icon, className = '', children, ...props }: ComponentProps<'button'> & {
  variant?: 'primary' | 'danger' | 'ghost'
  size?: 'sm'
  icon?: string
}) {
  return (
    <button type="button" className={['btn', variant, size, className].filter(Boolean).join(' ')} {...props}>
      {icon && <Ic name={icon} size={13} />}
      {children}
    </button>
  )
}

/** A button that only shows an icon. The label is for screen readers and the tooltip. */
export function IconButton({ icon, label, ...props }: ComponentProps<'button'> & { icon: string; label: string }) {
  return (
    <button type="button" className="icon-btn" aria-label={label} title={label} {...props}>
      <Ic name={icon} size={14} />
    </button>
  )
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <span className="muted small">{hint}</span>}
    </label>
  )
}

export function Input({ onChange, ...props }: Omit<ComponentProps<'input'>, 'onChange'> & { onChange?: (value: string) => void }) {
  return <input className="input" onChange={e => onChange?.(e.target.value)} {...props} />
}

export function Textarea({ onChange, ...props }: Omit<ComponentProps<'textarea'>, 'onChange'> & { onChange: (value: string) => void }) {
  return <textarea className="input" rows={4} onChange={e => onChange(e.target.value)} {...props} />
}

export function Select<T extends string>({ onChange, options, ...props }: Omit<ComponentProps<'select'>, 'onChange' | 'value'> & {
  value: T
  onChange: (value: T) => void
  options: readonly T[] | Record<T, string>
}) {
  const entries = Array.isArray(options)
    ? options.map((o: T) => [o, label(o)] as const)
    : (Object.entries(options) as [T, string][])
  return (
    <select className="input" onChange={e => onChange(e.target.value as T)} {...props}>
      {entries.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  )
}

export function Check({ checked, onChange, disabled, children }: {
  checked: boolean; onChange: (checked: boolean) => void; disabled?: boolean; children: ReactNode
}) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={e => onChange(e.target.checked)} />
      <span>{children}</span>
    </label>
  )
}

/** Runs onChange once typing stops. */
export function SearchBox({ value, onChange, placeholder }: {
  value: string; onChange: (value: string) => void; placeholder: string
}) {
  const [text, setText] = useState(value)
  useEffect(() => {
    if (text === value) return
    const timer = setTimeout(() => onChange(text), 300)
    return () => clearTimeout(timer)
  }, [text, value, onChange])
  return <Input type="search" aria-label={placeholder} placeholder={placeholder} value={text} onChange={setText} />
}

export function Pill({ tone, children }: { tone?: Tone; children: ReactNode }) {
  return <span className="pill" data-tone={tone}>{children}</span>
}

export const SeverityPill = ({ severity }: { severity: Severity }) => <Pill tone={severity}>{label(severity)}</Pill>

const FINDING_TONES: Partial<Record<FindingStatus, Tone>> = {
  suggested: 'accent', remediated: 'ok', // the other strong colours mean severity
}
export const FindingStatusPill = ({ status }: { status: FindingStatus }) =>
  <Pill tone={FINDING_TONES[status]}>{status === 'suggested' ? 'To review' : label(status)}</Pill>

const RUN_TONES: Partial<Record<Run['status'], Tone>> = { running: 'accent', completed: 'ok', failed: 'critical' }
export const RunStatusPill = ({ status }: { status: Run['status'] }) =>
  <Pill tone={RUN_TONES[status]}>{status === 'pending' ? 'Waiting' : label(status)}</Pill>

export function Notice({ tone, children }: { tone?: Tone; children: ReactNode }) {
  return <div className="notice" data-tone={tone}>{children}</div>
}

export function ErrorNotice({ error, fallback }: { error: unknown; fallback?: string }) {
  if (!error) return null
  return <div role="alert"><Notice tone="critical">{typeof error === 'string' ? error : errorMessage(error, fallback)}</Notice></div>
}

export const Spinner = () => <div className="spinner" role="status" aria-label="Loading" />

export function Empty({ icon, title, children }: { icon?: string; title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      {icon && <Ic name={icon} size={28} />}
      <h2>{title}</h2>
      {children}
    </div>
  )
}

/** What to show instead of content while a query has none. */
export function Pending({ query, children }: {
  query: { isPending: boolean; error: unknown; refetch: () => unknown }; children?: ReactNode
}) {
  if (query.error) return <div className="page stack"><ErrorNotice error={query.error} /><div><Button onClick={() => query.refetch()}>Try again</Button></div></div>
  return query.isPending ? <Spinner /> : children
}

export function Pager({ page, pages, onChange }: { page: number; pages: number; onChange: (page: number) => void }) {
  if (pages <= 1) return null
  return (
    <nav className="row small" aria-label="Pages" style={{ padding: 12 }}>
      <Button size="sm" disabled={page <= 1} onClick={() => onChange(page - 1)}>Previous</Button>
      <span className="muted">Page {page} of {pages}</span>
      <Button size="sm" disabled={page >= pages} onClick={() => onChange(page + 1)}>Next</Button>
    </nav>
  )
}

export function Dialog({ title, onClose, wide, children }: {
  title: string; onClose: () => void; wide?: boolean; children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const dialog = ref.current!
    // The browser keeps the focus inside, and closes on Escape
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return (
    <dialog ref={ref} className={wide ? 'wide' : undefined} aria-labelledby={id} onCancel={e => { e.preventDefault(); onClose() }}>
      <div className="dialog-head">
        <h2 id={id}>{title}</h2>
        <IconButton icon="close" label="Close" onClick={onClose} />
      </div>
      {children}
    </dialog>
  )
}

/** A dialog with one form. onSubmit returns a promise; its error is shown in the dialog. */
export function FormDialog({ title, submit, onClose, onSubmit, danger, disabled, wide, keepOpen, children }: {
  title: string
  submit: string
  onClose: () => void
  onSubmit: () => Promise<unknown>
  danger?: boolean
  disabled?: boolean
  wide?: boolean
  keepOpen?: boolean
  children: ReactNode
}) {
  const send = useMutation({ mutationFn: onSubmit, onSuccess: () => { if (!keepOpen) onClose() } })
  return (
    <Dialog title={title} onClose={onClose} wide={wide}>
      <form className="dialog-body" onSubmit={e => { e.preventDefault(); send.mutate() }}>
        {children}
        <ErrorNotice error={send.error} />
        <div className="dialog-foot">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant={danger ? 'danger' : 'primary'} disabled={disabled || send.isPending}>
            {send.isPending ? 'Working…' : submit}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

/** A button that asks first: before deleting something, or before a decision that is recorded. */
export function ConfirmButton({ title, body, action, onConfirm, icon, decision, size = 'sm', children }: {
  title: string; body: ReactNode; action: string; onConfirm: () => Promise<unknown>; icon?: string; decision?: boolean; size?: 'sm'; children?: ReactNode
}) {
  const [open, setOpen] = useState(false)
  return (
    <>
      {children
        ? <Button variant={decision ? 'primary' : 'danger'} size={size} icon={icon} onClick={() => setOpen(true)}>{children}</Button>
        : <IconButton icon={icon ?? 'trash'} label={title} onClick={() => setOpen(true)} />}
      {open && (
        <FormDialog title={title} submit={action} danger={!decision} onClose={() => setOpen(false)} onSubmit={onConfirm}>
          <div>{body}</div>
        </FormDialog>
      )}
    </>
  )
}

/** A mutation that reloads the given queries afterwards. */
export function useAction<T, R>(fn: (input: T) => Promise<R>, ...keys: QueryKey[]) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => Promise.all(keys.map(queryKey => client.invalidateQueries({ queryKey }))),
  })
}
