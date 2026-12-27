import type { ReactNode } from 'react'
import { Navigate, Outlet, Route, Routes, useLocation, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { getEngagement } from './api'
import { getToken } from './api/session'
import Shell from './components/Shell'
import { Empty, Pending } from './components/ui'
import { atLeast } from './lib/access'
import { useUser } from './lib/context'
import Account from './screens/Account'
import Assets from './screens/Assets'
import Audit from './screens/Audit'
import ChangePassword from './screens/ChangePassword'
import Clients from './screens/Clients'
import Findings from './screens/Findings'
import Home from './screens/Home'
import Login from './screens/Login'
import Overview from './screens/Overview'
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
            <Route index element={<Overview />} />
            <Route path="scans" element={<Scans />} />
            <Route path="scans/:runId" element={<Scan />} />
            <Route path="findings/:findingId?" element={<Findings />} />
            <Route path="assets" element={<Assets />} />
            <Route path="report" element={<Report />} />
            <Route path="vault" element={<Vault />} />
          </Route>
        </Route>
        <Route path="*" element={<Missing />} />
      </Route>
    </Routes>
  )
}
