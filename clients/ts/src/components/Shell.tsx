import { useEffect, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useMatch, useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { getEngagements, getMe, logout } from '../api'
import { clearToken } from '../api/session'
import { atLeast, ROLE_LABELS } from '../lib/access'
import { Ic } from './Icon'
import { IconButton, Pending } from './ui'

const Mark = () => (
  <span className="brand-mark"><Ic name="shield" size={14} /></span>
)

export default function Shell() {
  const [open, setOpen] = useState(false)
  const location = useLocation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const engagementId = useMatch('/e/:id/*')?.params.id
  const me = useQuery({ queryKey: ['me'], queryFn: getMe })
  const user = me.data
  const staff = !!user && atLeast(user, 'viewer')
  const engagements = useQuery({ queryKey: ['engagements'], queryFn: getEngagements, enabled: staff })

  useEffect(() => setOpen(false), [location.pathname])

  if (!user) return <Pending query={me} />

  const signOut = async () => {
    await logout().catch(() => undefined) // the session may be over already
    clearToken()
    client.clear()
    navigate('/login', { replace: true })
  }

  const links = engagementId && staff ? [
    ['', 'Overview', 'dashboard'],
    ['scans', 'Scans', 'activity'],
    ['findings', 'Findings', 'bug'],
    ['assets', 'Assets', 'globe'],
    ['report', 'Report', 'report'],
    ...(atLeast(user, 'tester') ? [['vault', 'Vault', 'key']] : []),
  ] : []

  return (
    <div className="shell">
      <header className="topbar">
        <Link to="/" className="brand"><Mark />Drift</Link>
        <IconButton icon="grid" label="Menu" aria-expanded={open} onClick={() => setOpen(!open)} />
      </header>
      <aside className={open ? 'sidebar open' : 'sidebar'}>
        <Link to="/" className="brand"><Mark />Drift</Link>
        <nav className="nav" aria-label="Main">
          <NavLink to="/" end><Ic name="folder" size={15} />{staff ? 'Engagements' : 'Reports'}</NavLink>
          {atLeast(user, 'tester') && <NavLink to="/clients"><Ic name="book" size={15} />Clients</NavLink>}
          {atLeast(user, 'admin') && <NavLink to="/users"><Ic name="users" size={15} />Users</NavLink>}
          {atLeast(user, 'admin') && <NavLink to="/audit"><Ic name="shield" size={15} />Audit log</NavLink>}
        </nav>
        {links.length > 0 && (
          <>
            <select
              className="input" aria-label="Engagement" value={engagementId}
              onChange={event => navigate(`/e/${event.target.value}`)}
            >
              {!engagements.data?.some(e => e.id === engagementId) && <option value={engagementId}>…</option>}
              {engagements.data?.map(e => <option key={e.id} value={e.id}>{e.title}</option>)}
            </select>
            <nav className="nav" aria-label="Engagement">
              {links.map(([path, name, icon]) => (
                <NavLink key={path} to={`/e/${engagementId}${path && `/${path}`}`} end={!path}>
                  <Ic name={icon} size={15} />{name}
                </NavLink>
              ))}
            </nav>
          </>
        )}
        <div className="row" style={{ marginTop: 'auto', flexWrap: 'nowrap' }}>
          <nav className="nav" aria-label="Account" style={{ flex: 1, minWidth: 0 }}>
            <NavLink to="/account">
              <Ic name="user" size={15} />
              <span>{user.full_name || user.username}<br /><span className="muted small">{ROLE_LABELS[user.role]}</span></span>
            </NavLink>
          </nav>
          <IconButton icon="logout" label="Sign out" onClick={signOut} />
        </div>
      </aside>
      <main className="content"><Outlet context={{ user }} /></main>
    </div>
  )
}
