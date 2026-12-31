import { expect, it } from 'vitest'
import { duration } from '../lib/format'
import { timelineOf } from '../lib/timeline'
import type { Run } from '../types'

const at = (seconds: number) => new Date(Date.UTC(2027, 0, 1, 10) + seconds * 1000).toISOString()
const ran = (from: number, to: number, more = {}) => ({ status: 'success', started_at: at(from), finished_at: at(to), ...more })
const run = (results: object, checkpoint = {}, status = 'completed') =>
  ({ status, checkpoint: { completed_plugins: [], current_plugin: null, results, ...checkpoint } }) as unknown as Run
const now = Date.parse(at(400))

it('puts each tool after the one before it', () => {
  const line = timelineOf(run({ httpx: ran(0, 100), nuclei: ran(100, 400, { marks: [{ at: at(250), count: 2, severity: 'high' }] }) }), now)!
  expect(line.total).toBe(400_000)
  expect(line.bars.httpx).toEqual({ left: 0, width: 0.25, marks: [] })
  expect(line.bars.nuclei).toEqual({ left: 0.25, width: 0.75, marks: [{ left: 0.625, count: 2, severity: 'high' }] })
  expect(line.ticks).toEqual([0, 120_000, 240_000, 360_000])
  expect(line.shortened).toBe(false)
})

it('leaves out the days between stopping and continuing', () => {
  const line = timelineOf(run({ ffuf: ran(200_000, 200_100), httpx: ran(0, 100) }), now)!
  expect(line.total).toBe(200_000)
  expect(line.bars.ffuf.left).toBe(0.5)
  expect(line.shortened).toBe(true)
})

it('grows with the tool that is running', () => {
  const current = { current_plugin: 'nuclei', current_started_at: at(100), progress: { target: 2, targets: 3, marks: [{ at: at(250), count: 1, severity: 'low' }] } }
  const line = timelineOf(run({ httpx: ran(0, 100) }, current, 'running'), now)!
  expect(line.bars.nuclei).toMatchObject({ left: 0.25, width: 0.75, marks: [{ left: 0.625 }] })
  // The interrupted tool of a stopped scan has no end, so it gets no bar
  expect(timelineOf(run({ httpx: ran(0, 100) }, current, 'cancelled'), now)!.bars.nuclei).toBeUndefined()
})

it('does not guess the times of older scans', () => {
  expect(timelineOf(run({ httpx: { status: 'success', duration_seconds: 5 } }), now)).toBeNull()
  expect(timelineOf(run({}), now)).toBeNull()
  // A tool that was left out before it ran has no times either
  expect(timelineOf(run({ httpx: ran(0, 100), nikto: { status: 'left_out' } }), now)?.bars.nikto).toBeUndefined()
})

it('writes durations', () => {
  expect([0, 45_000, 60_000, 252_000, 7_500_000].map(duration)).toEqual(['0 s', '45 s', '1 min', '4 min 12 s', '2 h 5 min'])
})
