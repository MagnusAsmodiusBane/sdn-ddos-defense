// Paths, widths and rows the components draw with: plain functions, kept apart from the
// components so the page reloads in place while it's being edited.
import { firstAtOrAfter, lastAtOrBefore } from '../lib/derive'
import type { Linear } from '../lib/scale'
import type { RunStore } from '../lib/store'

// An SVG path through a series' points from `from` to `to` (and the one just before, so the
// line enters from the edge), broken where a value is missing or the points are more than
// `gap` seconds apart
export function linePath(
  t: number[],
  v: number[],
  from: number,
  to: number,
  x: Linear,
  y: (v: number) => number,
  gap: number,
): string {
  let d = ''
  let pen = false
  let prev = Number.NEGATIVE_INFINITY
  const end = lastAtOrBefore(t, to)
  for (let i = Math.max(0, firstAtOrAfter(t, from) - 1); i <= end; i++) {
    if (!Number.isFinite(v[i])) {
      pen = false
      continue
    }
    d += `${!pen || t[i] - prev > gap ? 'M' : 'L'}${x(t[i]).toFixed(1)},${y(v[i]).toFixed(1)}`
    pen = true
    prev = t[i]
  }
  return d
}

// The wash under a line: each unbroken run of the line, closed down to the baseline
export function areaPath(line: string, base: number): string {
  return line
    .split('M')
    .filter(Boolean)
    .map((run) => {
      const points = run.split('L')
      const first = points[0].split(',')[0]
      const last = points[points.length - 1].split(',')[0]
      return `M${first},${base}L${run}L${last},${base}Z`
    })
    .join('')
}

// Line width for packets/s: 1.25 px for an idle link, 10 px from 4,000 packets/s
export function linkWidth(rate: number): number {
  return 1.25 + 8.75 * Math.sqrt(Math.min(Math.max(rate, 0), 4000) / 4000)
}

// The switches as the traffic chart's rows: access switches, then the core, then the servers'
export function switchRows(store: RunStore): { dpid: number; name: string; note: string }[] {
  const order = (role?: string) => (role === 'access' ? 0 : role === 'core' ? 1 : 2)
  return store.topology.nodes
    .filter((n) => n.kind === 'switch')
    .sort((a, b) => order(a.role) - order(b.role) || (a.dpid ?? 0) - (b.dpid ?? 0))
    .map((n) => {
      const hosts = store.topology.nodes.filter((h) => h.switch === n.id && h.kind === 'host').map((h) => h.id)
      const note = n.role === 'core' ? 'core' : n.role === 'servers' ? 'servers' : `${hosts[0]}–${hosts[hosts.length - 1]}`
      return { dpid: n.dpid ?? 0, name: n.id, note }
    })
}
