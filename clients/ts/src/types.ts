/** Names for the API's types. The API itself is described in api/schema.ts, which is
 *  generated: run `npm run types` after the backend changes. */
import type { components } from './api/schema'

export type Schemas = components['schemas']

export type User = Schemas['UserResponse']
export type Role = User['role']
export type Engagement = Schemas['EngagementResponse']
export type EngagementSummary = Schemas['EngagementSummaryResponse']
export type EngagementStatus = Engagement['status']
export type Member = Schemas['MemberResponse']
export type Organization = Schemas['OrganizationResponse']
export type ScopeItem = Schemas['ScopeItemResponse']
export type ScopeType = ScopeItem['type']
export type Asset = Schemas['AssetResponse']
export type AssetKind = Schemas['AssetKind']
export type Module = Schemas['ModuleResponse']
export type DryRun = Schemas['DryRunResponse']
export type PlannedTool = Schemas['PlannedTool']
export type RunRequest = Schemas['RunCreateRequest']
export type RunEvent = Schemas['RunEventResponse']
export type Severity = Schemas['FindingSeverity']
export type FindingStatus = Schemas['FindingStatus']
export type AuditEntry = Schemas['AuditEntryResponse']
export type Credential = Schemas['CredentialResponse']
export type ReportDraft = Schemas['ReportDraftResponse']
export type ReportContent = Schemas['ReportContent']
export type ReleasedReport = Schemas['ReleasedReportResponse']
export type ReportRequest = Schemas['ReportRequest']

/** Free-form JSON in the API. */
export type Finding = Omit<Schemas['FindingResponse'], 'evidence' | 'retests'> & {
  evidence: Record<string, unknown>
  retests: { run_id: string; at: string; outcome: 'still_present' | 'not_found' | 'inconclusive' }[]
}

export type Cause = 'timed_out' | 'not_installed' | 'needs_letter' | 'speed_limit' | 'not_allowed' | 'refused' | 'other'
export type Mark = { at: string; count: number; severity: Severity }
export interface StepResult {
  status: 'success' | 'error' | 'skipped' | 'left_out'
  cause?: Cause | null // older scans have none
  error?: string | null
  new_findings?: number
  new_assets?: number
  marks?: Mark[] // when new findings were saved
  duration_seconds?: number
  started_at?: string // scans before these were recorded have none
  finished_at?: string
  artifacts?: string[]
}
export type Run = Omit<Schemas['RunResponse'], 'pipeline_config' | 'checkpoint'> & {
  pipeline_config: {
    plugins: string[]
    chain?: boolean
    targets?: string[] // older scans only have params.target
    retest_finding_id?: string
    requests_per_second?: number | null
    params: Record<string, unknown>
  } | null
  checkpoint: {
    completed_plugins: string[]
    current_plugin: string | null
    current_started_at?: string | null
    progress?: { target: number; targets: number; marks: Mark[] } | null
    results?: Record<string, StepResult>
  } | null
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
export const FINDING_STATUSES: FindingStatus[] = [
  'suggested', 'open', 'confirmed', 'accepted_risk', 'remediated', 'false_positive', 'duplicate',
]
