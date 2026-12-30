import { useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { getToken, refresh } from '../api/session'
import type { Run, RunEvent } from '../types'

const KEEP = 5000 // lines on screen; the full output is in the files of each step

type Message = { type: 'events'; events: RunEvent[] } | { type: 'run'; run: Run }

/** The output of a run, from its first line and then live until it ends. */
export function useRunStream(runId: string, status: Run['status'] | undefined) {
  const client = useQueryClient()
  const [events, setEvents] = useState<RunEvent[]>([])
  const [connected, setConnected] = useState(true)
  const active = status === 'pending' || status === 'running'
  const known = status !== undefined

  useEffect(() => {
    if (!known) return
    let socket: WebSocket | undefined
    let timer: ReturnType<typeof setTimeout> | undefined
    let stopped = false
    let last = 0
    let ended = false
    let failures = 0
    setEvents([])

    const connect = () => {
      const token = getToken()
      if (stopped || !token) return
      const base = location.origin.replace(/^http/, 'ws')
      // The token goes in a header, because addresses end up in log files
      socket = new WebSocket(`${base}/ws/runs/${runId}?after=${last}`, ['drift', token])
      socket.onopen = () => { failures = 0; setConnected(true) }
      socket.onmessage = ({ data }) => {
        const message = JSON.parse(data) as Message
        if (message.type === 'events') {
          const fresh = message.events.filter(e => e.id > last)
          last = fresh.at(-1)?.id ?? last
          setEvents(old => [...old, ...fresh].slice(-KEEP))
        } else {
          // Another screen may show the output without having loaded the run
          client.setQueryData(['run', runId], (old: Run | undefined) => old && { ...old, ...message.run })
          ended = message.run.status !== 'pending' && message.run.status !== 'running'
        }
      }
      socket.onclose = async () => {
        if (stopped) return
        if (ended) {
          // Its results are complete now
          for (const key of ['findings', 'assets', 'runs', 'engagements']) client.invalidateQueries({ queryKey: [key] })
          return
        }
        setConnected(false)
        failures += 1
        // The server also closes when the token has expired
        await refresh(token).catch(() => undefined)
        if (!stopped) timer = setTimeout(connect, Math.min(1000 * failures, 10_000))
      }
    }
    connect()
    return () => {
      stopped = true
      clearTimeout(timer)
      socket?.close()
    }
    // "active" starts a new connection when a stopped run is resumed
  }, [client, runId, known, active])

  return { events, connected: connected || !active }
}
