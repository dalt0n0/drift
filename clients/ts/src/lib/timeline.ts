import type { Run, StepResult } from '../types'

export type Bar = { left: number; width: number; marks: { left: number; count: number; severity: string }[] }
export type Timeline = { total: number; bars: Record<string, Bar>; ticks: number[]; shortened: boolean }

const MINUTE = 60_000
const STEPS = [10_000, 30_000, MINUTE, 2 * MINUTE, 5 * MINUTE, 10 * MINUTE, 30 * MINUTE, 60 * MINUTE, 120 * MINUTE, 360 * MINUTE, 1440 * MINUTE]

/**
 * Where each tool's bar goes, as parts of the total time. Tools run one after another, and
 * a scan can be continued days later, so longer waits between them are left out.
 *
 * Scans from before the times were recorded have no timeline.
 */
export function timelineOf(run: Run, now: number): Timeline | null {
  const { results = {}, current_plugin: current, current_started_at: since, progress } = run.checkpoint ?? {}
  const spans: { name: string; from: number; to: number; marks: NonNullable<StepResult['marks']> }[] = []
  for (const [name, r] of Object.entries(results)) {
    if (r.started_at && r.finished_at) spans.push({ name, from: Date.parse(r.started_at), to: Date.parse(r.finished_at), marks: r.marks ?? [] })
    else if (r.status !== 'left_out') return null
  }
  if (run.status === 'running' && current && since) {
    const from = Date.parse(since)
    // The clock of this computer may be behind the server's
    spans.push({ name: current, from, to: Math.max(now, from), marks: progress?.marks ?? [] })
  }
  if (!spans.length) return null
  spans.sort((a, b) => a.from - b.from)

  let total = 0
  let shortened = false
  let end = spans[0].from
  const starts = spans.map(span => {
    const wait = Math.max(0, span.from - end)
    if (wait > MINUTE) shortened = true
    else total += wait
    const start = total
    total += span.to - span.from
    end = Math.max(end, span.to)
    return start
  })
  total = Math.max(total, 1000)
  const bars = Object.fromEntries(spans.map((span, i) => [span.name, {
    left: starts[i] / total,
    width: (span.to - span.from) / total,
    marks: span.marks.map(m => ({
      left: Math.min(starts[i] + Math.max(0, Date.parse(m.at) - span.from), total) / total, count: m.count, severity: m.severity,
    })),
  }]))
  const step = STEPS.find(s => total / s <= 6) ?? total
  const ticks = Array.from({ length: Math.floor(total / step) + 1 }, (_, i) => i * step)
  return { total, bars, ticks, shortened }
}
