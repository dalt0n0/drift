import { useQuery } from '@tanstack/react-query'
import { getActiveRuns, getEngagements, getRuns, getScope } from '../api'
import type { Engagement, EngagementSummary, Run, ScopeItem } from '../types'
import { daysLeft } from './format'

export type Stage = 'setup' | 'scans' | 'review' | 'report'

export const isClosed = (e: Engagement) => e.status === 'completed' || e.status === 'archived'
export const isActive = (run: Run) => run.status === 'running' || run.status === 'pending'

/** What is still missing before every tool may run. */
export const setupTodo = (e: Engagement, scope: ScopeItem[]) => [
  !scope.some(s => !s.is_excluded) && 'Add at least one target to the scope.',
  !e.authorization_filename && 'Upload the signed authorization letter. Without it, only passive tools can run.',
  e.authorization_filename && !e.authorization_confirmed && 'A lead has to confirm the authorization letter.',
  e.authorization_expires_at && daysLeft(e.authorization_expires_at) < 0 && 'The authorization letter has expired. Upload a new one.',
  !e.end_date && 'Set the dates that testing is allowed on.',
].filter(item => typeof item === 'string')

/** Where the work is now. Every stage stays open all the time; this only picks the first one to show. */
export function currentStage(e: EngagementSummary, scans: number): Stage {
  if (isClosed(e)) return 'report'
  if (e.to_review > 0) return 'review'
  if (e.active_runs > 0) return 'scans'
  return scans === 0 ? 'setup' : 'report'
}

/** Follows the list closely only while something in it can change by itself. */
export const useEngagements = (enabled = true) => useQuery({
  queryKey: ['engagements'], queryFn: getEngagements, enabled,
  refetchInterval: query => (query.state.data?.some(e => e.active_runs > 0) ? 10_000 : false),
})

export const useScope = (id: string, enabled = true) =>
  useQuery({ queryKey: ['scope', id], queryFn: () => getScope(id), enabled })

export const useRuns = (id: string, page = 1, enabled = true) => useQuery({
  queryKey: ['runs', id, page], queryFn: () => getRuns(id, page), enabled,
  refetchInterval: query => (query.state.data?.items.some(isActive) ? 4000 : false),
})

export const useActiveRuns = (id: string) => useQuery({
  queryKey: ['runs', id, 'active'], queryFn: () => getActiveRuns(id),
  refetchInterval: query => (query.state.data?.total ? 4000 : false),
})
