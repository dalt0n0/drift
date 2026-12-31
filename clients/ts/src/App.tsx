import type { ReactNode } from 'react'
import { generatePath, Navigate, Outlet, Route, Routes, useLocation, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { getEngagement } from './api'
import { getToken } from './api/session'
import Shell from './components/Shell'
import { Empty, Pending } from './components/ui'
import { atLeast } from './lib/access'
import { useUser } from './lib/context'
import { currentStage, useEngagements, useRuns } from './lib/stages'
import Account from './screens/Account'
import Assets from './screens/Assets'
import Audit from './screens/Audit'
import ChangePassword from './screens/ChangePassword'
import Clients from './screens/Clients'
import Findings from './screens/Findings'
import Home from './screens/Home'
import Login from './screens/Login'
import Overview from './screens/Overview'
import Plan from './screens/Plan'
import Report from './screens/Report'
import Scan from './screens/Scan'
import Scans from './screens/Scans'
import Users from './screens/Users'
import Vault from './screens/Vault'
import type { Role } from './types'

function SignedIn({ children }: { children: ReactNode }) {
  const { pathname, search } = useLocation()
  if (getToken()) return children
  return <Navigate to={`/login?next=${encodeURIComponent(pathname + search)}`} replace />
}

const Missing = () => <Empty icon="search" title="Page not found"><p>It may have been moved, or you may not have access to it.</p></Empty>

function Only({ role }: { role: Role }) {
  const user = useUser()
  return atLeast(user, role) ? <Outlet context={{ user }} /> : <Missing />
}

/** Loads the engagement in the address for the screens inside it. */
function InEngagement() {
  const { id = '' } = useParams()
  const user = useUser()
  const engagement = useQuery({ queryKey: ['engagement', id], queryFn: () => getEngagement(id) })
  if (!engagement.data) return <Pending query={engagement} />
  return <Outlet key={id} context={{ user, engagement: engagement.data }} />
}

/** Opens the stage that the work is in. */
function Start() {
  const { id = '' } = useParams()
  const engagements = useEngagements()
  const runs = useRuns(id)
  if (!engagements.data) return <Pending query={engagements} />
  if (!runs.data) return <Pending query={runs} />
  const engagement = engagements.data.find(e => e.id === id)
  const stage = engagement ? currentStage(engagement, runs.data.total) : 'setup'
  return <Navigate to={stage === 'review' ? 'review?status=suggested' : stage} replace />
}

/** Keeps links from before the stages working. */
function Moved({ to }: { to: string }) {
  const params = useParams()
  const { search } = useLocation()
  return <Navigate to={generatePath(to, params) + search} replace />
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/change-password" element={<SignedIn><ChangePassword /></SignedIn>} />
      <Route element={<SignedIn><Shell /></SignedIn>}>
        <Route index element={<Home />} />
        <Route path="account" element={<Account />} />
        <Route element={<Only role="tester" />}><Route path="clients" element={<Clients />} /></Route>
        <Route element={<Only role="admin" />}>
          <Route path="users" element={<Users />} />
          <Route path="audit" element={<Audit />} />
        </Route>
        <Route element={<Only role="viewer" />}>
          <Route path="e/:id" element={<InEngagement />}>
            <Route index element={<Start />} />
            <Route path="setup" element={<Overview />} />
            <Route path="setup/logins" element={<Vault />} />
            <Route path="scans" element={<Scans />} />
            <Route path="scans/new" element={<Plan />} />
            <Route path="scans/:runId" element={<Scan />} />
            <Route path="review/:findingId?" element={<Findings />} />
            <Route path="targets" element={<Assets />} />
            <Route path="report" element={<Report />} />
            <Route path="findings/:findingId?" element={<Moved to="/e/:id/review/:findingId?" />} />
            <Route path="assets" element={<Moved to="/e/:id/targets" />} />
            <Route path="vault" element={<Moved to="/e/:id/setup/logins" />} />
          </Route>
        </Route>
        <Route path="*" element={<Missing />} />
      </Route>
    </Routes>
  )
}
