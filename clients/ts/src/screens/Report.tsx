import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { downloadReport, getReport, previewReport, saveReport, signReport } from '../api'
import { Button, ConfirmButton, ErrorNotice, Field, Notice, Pending, Select, Textarea, useAction } from '../components/ui'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'
import { moment, plural } from '../lib/format'
import type { ReportContent, ReportDraft, ReportRequest } from '../types'

const TYPES = { client: 'Client report', executive: 'Executive summary', technical: 'Technical report' }
const FORMATS = { pdf: 'PDF', html: 'HTML', json: 'JSON', csv: 'CSV', sarif: 'SARIF' }

export default function Report() {
  const { engagement: e } = useEngagement()
  const report = useQuery({
    queryKey: ['report', e.id], queryFn: () => getReport(e.id),
    // A reload would throw away what is being typed; saving checks for other people's changes
    refetchOnWindowFocus: false, refetchOnReconnect: false,
  })
  return report.data ? <Editor report={report.data} /> : <Pending query={report} />
}

function Editor({ report }: { report: ReportDraft }) {
  const { user, engagement: e } = useEngagement()
  const client = useQueryClient()
  const tester = atLeast(user, 'tester')
  const [text, setText] = useState<ReportContent>(report.content)
  const [base, setBase] = useState(report.updated_at)
  const [saved, setSaved] = useState<ReportContent>(report.content)
  const [preview, setPreview] = useState<string | null>(null)
  const [type, setType] = useState<ReportRequest['report_type']>('client')
  const [format, setFormat] = useState<ReportRequest['format']>('pdf')
  const [version, setVersion] = useState('')
  const dirty = JSON.stringify(text) !== JSON.stringify(saved)

  useEffect(() => {
    if (!dirty) return
    const warn = (event: BeforeUnloadEvent) => event.preventDefault()
    addEventListener('beforeunload', warn)
    return () => removeEventListener('beforeunload', warn)
  }, [dirty])

  const save = useAction(async () => {
    const result = await saveReport(e.id, text, base)
    setBase(result.updated_at)
    setSaved(text)
    client.setQueryData(['report', e.id], result)
  })
  const options = () => ({ report_type: type, ...(version && { version: Number(version) }) })
  const show = useAction(async () => {
    if (dirty && !version) await save.mutateAsync(undefined)
    setPreview(await previewReport(e.id, options()))
  })
  const get = useAction(async () => {
    if (dirty && !version) await save.mutateAsync(undefined)
    await downloadReport(e.id, { ...options(), format })
  })
  const sign = useAction(async () => {
    await signReport(e.id)
    const next = await getReport(e.id)
    setBase(next.updated_at)
    client.setQueryData(['report', e.id], next)
  }, ['released'])
  const set = (key: keyof ReportContent) => (value: string) => setText({ ...text, [key]: value })
  const versions = { '': 'Draft', ...Object.fromEntries(report.versions.map(v => [v.version, `Version ${v.version}`])) } as Record<string, string>

  return (
    <div className="page narrow stack">
      <div className="head" style={{ marginBottom: 0 }}>
        <h1>Report</h1>
        {tester && (
          <>
            <span className="muted small" role="status">{save.isPending ? 'Saving…' : dirty ? 'Not saved' : base ? `Saved ${moment(base)}` : ''}</span>
            <Button variant="primary" disabled={!dirty || save.isPending} onClick={() => save.mutate(undefined)}>Save</Button>
          </>
        )}
        {atLeast(user, 'lead') && (
          <ConfirmButton title="Approve report" action="Approve" icon="check" decision onConfirm={async () => { if (dirty || !base) await save.mutateAsync(undefined); await sign.mutateAsync(undefined) }}
            body={<>
              <p>This freezes the text, the scope and {plural(report.findings, 'finding')} as version {(report.versions[0]?.version ?? 0) + 1}, with your name. Clients who are on this engagement can download it at once, and it cannot be changed or withdrawn.</p>
              {report.to_review > 0 && <p style={{ marginTop: 10 }}><strong>{plural(report.to_review, 'suggested finding')} not reviewed yet will be missing.</strong></p>}
            </>}
          >Approve</ConfirmButton>
        )}
      </div>
      <Notice tone={report.to_review ? 'medium' : undefined}>
        The report includes {plural(report.findings, 'finding')}. {report.to_review > 0 && <Link className="link" to={`/e/${e.id}/review?status=suggested`}>{report.to_review} more to review</Link>}
      </Notice>
      <ErrorNotice error={save.error ?? show.error ?? get.error} />
      <section className="card stack">
        <Field label="Summary" hint="For readers who are not technical. Leave an empty line between paragraphs."><Textarea value={text.summary} onChange={set('summary')} rows={8} readOnly={!tester} /></Field>
        <Field label="Methodology"><Textarea value={text.methodology} onChange={set('methodology')} rows={5} readOnly={!tester} /></Field>
        <Field label="Conclusion"><Textarea value={text.conclusion} onChange={set('conclusion')} rows={4} readOnly={!tester} /></Field>
      </section>
      <section className="card stack">
        <h2>Preview and download</h2>
        <div className="grid fields">
          <Field label="Version"><Select value={version} onChange={v => { setVersion(v); setPreview(null) }} options={versions} /></Field>
          {tester && <Field label="Report"><Select value={type} onChange={v => { setType(v); setPreview(null) }} options={TYPES} /></Field>}
          <Field label="Format"><Select value={format} onChange={setFormat} options={FORMATS} /></Field>
        </div>
        <div className="row">
          <Button icon="eye" disabled={show.isPending || save.isPending} onClick={() => show.mutate(undefined)}>Preview</Button>
          <Button icon="download" disabled={get.isPending || save.isPending} onClick={() => get.mutate(undefined)}>{get.isPending ? 'Preparing…' : 'Download'}</Button>
        </div>
        {/* No scripts and no access to this app */}
        {preview !== null && <iframe className="preview" sandbox="" srcDoc={preview} title="Report preview" />}
      </section>
      {report.versions.length > 0 && (
        <section className="card stack tight">
          <h2>Approved versions</h2>
          {report.versions.map(v => <p key={v.version} className="small">Version {v.version}, {moment(v.signed_at)}, {v.signed_by}</p>)}
        </section>
      )}
    </div>
  )
}
