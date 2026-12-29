import { NavLink } from 'react-router-dom'
import { atLeast } from '../lib/access'
import { useEngagement } from '../lib/context'

export default function SetupTabs() {
  const { user, engagement: e } = useEngagement()
  if (!atLeast(user, 'tester')) return null
  return (
    <nav className="tabs" aria-label="Setup">
      <NavLink to={`/e/${e.id}/setup`} end>Scope and rules</NavLink>
      <NavLink to={`/e/${e.id}/setup/logins`}>Logins</NavLink>
    </nav>
  )
}
