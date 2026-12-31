import { isAxiosError, type AxiosResponse } from 'axios'
import type {
  Asset, AssetKind, AuditEntry, Credential, DryRun, Engagement, EngagementSummary, Finding, FindingStatus,
  Member, Module, Organization, ReleasedReport, ReportContent, ReportDraft, ReportRequest, Role, Run, RunRequest,
  Schemas, ScopeItem, Severity, User,
} from '../types'
import { api } from './client'

const data = <T>(res: AxiosResponse<T>) => res.data
interface Page<T> { items: T[]; total: number; page: number; pages: number }

/** Every page of a list. For lists that a person can still look through. */
async function all<T>(url: string): Promise<T[]> {
  const items: T[] = []
  for (let page = 1, pages = 1; page <= pages; page++) {
    const { data } = await api.get<Page<T>>(url, { params: { page, page_size: 100 } })
    items.push(...data.items)
    pages = data.pages
  }
  return items
}

// ── Account ──────────────────────────────────────────────────────────
export const login = (body: { username: string; password: string; totp_code?: string }) =>
  api.post<Schemas['TokenResponse']>('/auth/login', body).then(data)
export const logout = () => api.post('/auth/logout')
export const getMe = () => api.get<User>('/auth/me').then(data)
export const changePassword = (body: Schemas['ChangePasswordRequest']) => api.post('/auth/change-password', body)
export const setupMfa = () => api.post<Schemas['MFASetupResponse']>('/auth/mfa/setup').then(data)
export const confirmMfa = (totp_code: string) => api.post('/auth/mfa/confirm', { totp_code })
export const disableMfa = (totp_code: string) => api.post('/auth/mfa/disable', { totp_code })
export const getSessions = () => api.get<Schemas['SessionResponse'][]>('/auth/sessions').then(data)
export const endSession = (id: string) => api.delete(`/auth/sessions/${id}`)
export const getApiKeys = () => api.get<Schemas['APIKeyResponse'][]>('/auth/api-keys').then(data)
export const createApiKey = (name: string, expires_days: number) =>
  api.post<Schemas['APIKeyCreatedResponse']>('/auth/api-keys', { name, expires_days }).then(data)
export const revokeApiKey = (id: string) => api.delete(`/auth/api-keys/${id}`)

// ── People ───────────────────────────────────────────────────────────
export const getUsers = () => api.get<User[]>('/users/').then(data)
export const createUser = (body: {
  username: string; email: string; password: string; full_name?: string; role: Role; must_change_password: boolean
}) => api.post<User>('/users/', body).then(data)
export const updateUser = (id: string, body: Partial<Schemas['AdminUserUpdateRequest']>) =>
  api.patch<User>(`/users/${id}`, body).then(data)
export const deleteUser = (id: string) => api.delete(`/users/${id}`)
export const getOrganizations = () => all<Organization>('/organizations')
export const createOrganization = (name: string) => api.post<Organization>('/organizations', { name }).then(data)
export const deleteOrganization = (id: string) => api.delete(`/organizations/${id}`)

// ── Engagements ──────────────────────────────────────────────────────
const e = (id: string) => `/engagements/${id}`
export const getEngagements = () => all<EngagementSummary>('/engagements')
export const getEngagement = (id: string) => api.get<Engagement>(e(id)).then(data)
export const createEngagement = (body: Partial<Schemas['EngagementCreateRequest']>) =>
  api.post<Engagement>('/engagements', body).then(data)
export const updateEngagement = (id: string, body: Partial<Schemas['EngagementUpdateRequest']>) =>
  api.patch<Engagement>(e(id), body).then(data)
export const deleteEngagement = (id: string) => api.delete(e(id))
export const getMembers = (id: string) => api.get<Member[]>(`${e(id)}/members`).then(data)
export const addMember = (id: string, user_id: string) => api.post(`${e(id)}/members`, { user_id })
export const removeMember = (id: string, userId: string) => api.delete(`${e(id)}/members/${userId}`)
export const uploadLetter = (id: string, form: FormData) =>
  api.post<Engagement>(`${e(id)}/authorization`, form).then(data)
export const confirmAuthorization = (id: string) =>
  api.post<Engagement>(`${e(id)}/authorization/confirm`).then(data)

// ── Scope and assets ─────────────────────────────────────────────────
export const getScope = (id: string) => api.get<ScopeItem[]>(`${e(id)}/scope`).then(data)
export const addScope = (id: string, items: Schemas['ScopeItemCreateRequest'][]) =>
  api.post<ScopeItem[]>(`${e(id)}/scope/batch`, { items }).then(data)
export const deleteScopeItem = (id: string, itemId: string) => api.delete(`${e(id)}/scope/${itemId}`)
export const getAssets = (id: string, params: { kind?: AssetKind; q?: string; page?: number }) =>
  api.get<Page<Asset> & { by_kind: Partial<Record<AssetKind, number>> }>(`${e(id)}/assets`, { params }).then(data)
export const importResults = (id: string, file: File) => {
  const form = new FormData()
  form.append('file', file)
  return api.post<Schemas['ImportResponse']>(`${e(id)}/imports`, form).then(data)
}

// ── Scans ────────────────────────────────────────────────────────────
export const getModules = () => api.get<Module[]>('/modules').then(data)
export const checkRun = (id: string, body: Partial<RunRequest>) =>
  api.post<DryRun>(`${e(id)}/runs/dry-run`, body).then(data)
export const createRun = (id: string, body: Partial<RunRequest>) => api.post<Run>(`${e(id)}/runs`, body).then(data)
export const getRuns = (id: string, page: number) =>
  api.get<Page<Run>>(`${e(id)}/runs`, { params: { page } }).then(data)
/** A continued scan keeps its place in the history, so it may be far from the first page there. */
export const getActiveRuns = (id: string) =>
  api.get<Page<Run>>(`${e(id)}/runs`, { params: { active: true, page_size: 100 } }).then(data)
export const getRun = (runId: string) => api.get<Run>(`/runs/${runId}`).then(data)
export const cancelRun = (runId: string) => api.post<Run>(`/runs/${runId}/cancel`).then(data)
export const resumeRun = (runId: string, body: Schemas['RunResumeRequest']) => api.post<Run>(`/runs/${runId}/resume`, body).then(data)
export const retryRun = (runId: string) => api.post<Run>(`/runs/${runId}/retry`).then(data)
export const deleteRun = (runId: string) => api.delete(`/runs/${runId}`)

// ── Findings ─────────────────────────────────────────────────────────
export interface FindingFilter { status?: FindingStatus[]; severity?: Severity[]; q?: string; host?: string; assignee_id?: string; run_id?: string; tool?: string; page?: number; page_size?: number }
export const getFindings = (id: string, params: FindingFilter) =>
  api.get<{
    findings: Finding[]; total: number; page: number; pages: number
    by_severity: Partial<Record<Severity, number>>; by_status: Partial<Record<FindingStatus, number>>
    by_host: Schemas['HostCount'][]; hosts: number
  }>(`${e(id)}/findings`, { params }).then(data)
export const getFinding = (findingId: string) => api.get<Finding>(`/findings/${findingId}`).then(data)
export const createFinding = (id: string, body: Partial<Schemas['FindingCreateRequest']>) =>
  api.post<Finding>(`${e(id)}/findings`, body).then(data)
export const updateFinding = (findingId: string, body: Partial<Schemas['FindingUpdateRequest']>) =>
  api.patch<Finding>(`/findings/${findingId}`, body).then(data)
export const deleteFinding = (findingId: string) => api.delete(`/findings/${findingId}`)
export const bulkUpdateFindings = (id: string, body: Partial<Schemas['FindingBulkRequest']> & { ids: string[] }) =>
  api.post(`${e(id)}/findings/bulk`, body)
export const mergeFindings = (into: string, duplicate_ids: string[]) =>
  api.post<Finding>(`/findings/${into}/merge`, { duplicate_ids }).then(data)
export const retestFinding = (findingId: string) => api.post<Run>(`/findings/${findingId}/retest`).then(data)

// ── Vault ────────────────────────────────────────────────────────────
export const getCredentials = (id: string) => api.get<Credential[]>(`${e(id)}/credentials`).then(data)
export const addCredential = (id: string, body: Schemas['CredentialCreateRequest']) =>
  api.post<Credential>(`${e(id)}/credentials`, body).then(data)
export const revealCredential = (id: string, credentialId: string) =>
  api.post<{ secret: string }>(`${e(id)}/credentials/${credentialId}/reveal`).then(r => r.data.secret)
export const deleteCredential = (id: string, credentialId: string) =>
  api.delete(`${e(id)}/credentials/${credentialId}`)

// ── Reports ──────────────────────────────────────────────────────────
const r = (id: string) => `/reports/engagements/${id}`
export const getReleasedReports = () => api.get<ReleasedReport[]>('/reports/released').then(data)
export const getReport = (id: string) => api.get<ReportDraft>(r(id)).then(data)
export const saveReport = (id: string, content: ReportContent, base_updated_at: string | null) =>
  api.put<ReportDraft>(r(id), { ...content, base_updated_at }).then(data)
export const signReport = (id: string) => api.post(`${r(id)}/sign`)
export const previewReport = (id: string, body: Partial<ReportRequest>) =>
  api.post<string>(`${r(id)}/reports`, { ...body, format: 'html', preview: true }, { responseType: 'text' }).then(data)
export const downloadReport = (id: string, body: Partial<ReportRequest>) =>
  download(`${r(id)}/reports`, { method: 'post', data: body })

// ── Audit ────────────────────────────────────────────────────────────
export interface AuditFilter { action?: string; resource_type?: string; outcome?: string; from_time?: string; to_time?: string; page?: number }
export const getAudit = (params: AuditFilter) => api.get<Page<AuditEntry>>('/audit', { params }).then(data)
export const checkAudit = () => api.get<Schemas['IntegrityCheckResponse']>('/audit/integrity').then(data)
export const exportAudit = (params: AuditFilter) =>
  download('/audit', { params: { ...params, export_format: 'csv' } })

// ── Downloads ────────────────────────────────────────────────────────
export async function download(
  url: string, options: { method?: 'get' | 'post'; data?: unknown; params?: object } = {},
): Promise<void> {
  let res: AxiosResponse<Blob>
  try {
    res = await api.request<Blob>({ url, ...options, responseType: 'blob' })
  } catch (err) {
    // The error is a file too; read it so that its message can be shown
    if (isAxiosError(err) && err.response?.data instanceof Blob) {
      err.response.data = JSON.parse(await err.response.data.text().catch(() => '{}') || '{}')
    }
    throw err
  }
  const name = /filename="?([^";]+)/.exec(res.headers['content-disposition'] ?? '')?.[1]
  const link = document.createElement('a')
  link.href = URL.createObjectURL(res.data)
  link.download = name ?? 'download'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000)
}
