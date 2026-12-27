import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { createOrganization, deleteOrganization, getOrganizations } from '../api'
import { Button, ConfirmButton, Empty, ErrorNotice, Input, Pending, useAction } from '../components/ui'
import { atLeast } from '../lib/access'
import { useUser } from '../lib/context'
import { moment } from '../lib/format'

export default function Clients() {
  const user = useUser()
  const [name, setName] = useState('')
  const clients = useQuery({ queryKey: ['organizations'], queryFn: getOrganizations })
  const add = useAction(() => createOrganization(name), ['organizations'])
  const remove = useAction(deleteOrganization, ['organizations'], ['engagements'])
  return (
    <div className="page stack">
      <h1>Clients</h1>
      <form className="row" onSubmit={ev => { ev.preventDefault(); add.mutate(undefined, { onSuccess: () => setName('') }) }}>
        <div style={{ width: 280 }}><Input aria-label="Client name" placeholder="Client name" value={name} onChange={setName} required /></div>
        <Button type="submit" icon="plus" disabled={add.isPending}>Add client</Button>
      </form>
      <ErrorNotice error={add.error} />
      <Pending query={clients}>
        {clients.data?.length === 0 ? <Empty icon="book" title="No clients yet" /> : (
          <div className="card flush table-wrap">
            <table>
              <thead><tr><th>Client</th><th>Added</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {clients.data?.map(c => (
                  <tr key={c.id}>
                    <td>{c.name}</td><td>{moment(c.created_at)}</td>
                    <td>{atLeast(user, 'lead') && <ConfirmButton title={`Delete ${c.name}`} action="Delete" onConfirm={() => remove.mutateAsync(c.id)} body={<>This deletes the client <strong>{c.name}</strong>. Its engagements stay.</>} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Pending>
    </div>
  )
}
