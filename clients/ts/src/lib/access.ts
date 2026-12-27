import type { Engagement, Role, User } from '../types'

const RANK: Record<Role, number> = { client_readonly: 0, viewer: 1, tester: 2, lead: 3, admin: 4 }

/** What to show. The server decides what is allowed. */
export const atLeast = (user: User, role: Role) => RANK[user.role] >= RANK[role]

export const canManage = (user: User, engagement: Engagement) =>
  atLeast(user, 'lead') || (atLeast(user, 'tester') && engagement.owner_id === user.id)

export const ROLE_LABELS: Record<Role, string> = {
  client_readonly: 'Client',
  viewer: 'Viewer',
  tester: 'Tester',
  lead: 'Lead',
  admin: 'Admin',
}
