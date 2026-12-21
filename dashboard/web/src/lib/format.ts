// Numbers, times and names as the page writes them.
import type { Settings, Topology } from './types'

const whole = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 })
const oneDecimal = new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 })

export function fmtInt(n: number): string {
  return Number.isFinite(n) ? whole.format(n) : '–'
}

// Axis ticks: in full under 10,000, compact (12K) from there
export function fmtTick(n: number, top: number): string {
  if (top < 10_000) return whole.format(n)
  return n === 0 ? '0' : `${oneDecimal.format(n / 1000)}K`
}

export function fmtPct(share: number): string {
  return Number.isFinite(share) ? `${Math.round(share * 100)}%` : '–'
}

export function fmtProb(p: number): string {
  return Number.isFinite(p) ? p.toFixed(2) : '–'
}

// m:ss from a run's start (negative before it)
export function fmtRunTime(t: number): string {
  const sign = t < 0 ? '−' : ''
  const s = Math.floor(Math.abs(t) + 1e-6)
  return `${sign}${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

// The wall-clock time of a live page time
export function fmtClock(t: number, t0: number): string {
  return new Date((t0 + t) * 1000).toLocaleTimeString('en-GB', { hour12: false })
}

export function fmtDuration(seconds: number): string {
  if (!Number.isFinite(seconds)) return '–'
  if (seconds < 10) return `${oneDecimal.format(seconds)} s`
  if (seconds < 90) return `${Math.round(seconds)} s`
  const m = Math.floor(seconds / 60)
  const s = Math.round(seconds - 60 * m)
  return s ? `${m} min ${s} s` : `${m} min`
}

// "h5", "h9 and h10", "h1, h3 and h5", "h1, h3, h5 and 3 more"
export function listNames(names: string[], most = 3): string {
  if (names.length <= 1) return names[0] ?? ''
  if (names.length <= most) return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`
  return `${names.slice(0, most).join(', ')} and ${names.length - most} more`
}

export function hostName(topology: Topology, ip: string): string {
  return topology.nodes.find((n) => n.ip === ip)?.id ?? ip
}

const PROTOCOLS: Record<string, string> = { tcp: 'TCP', udp: 'UDP', icmp: 'ICMP' }

// What a block drops (controller/mitigation.py's what()), in words: "TCP to web"
export function whatText(what: string, topology: Topology): string {
  if (what === 'everything') return 'everything it sends'
  if (what === 'ipv4') return 'all its IPv4 traffic'
  const m = /^(\S+) to (\S+)$/.exec(what)
  if (!m) return what
  return `${PROTOCOLS[m[1]] ?? m[1]} to ${hostName(topology, m[2])}`
}

// What the controller did, in words: a short name and the details (as export_run.py's defense_of)
export function defenseOf(s: Settings | null, topology?: Topology): { name: string; detail: string } {
  if (!s) return { name: 'Defense not recorded', detail: '' }
  const poll = s.poll || 2
  const name =
    s.respond === 'targeted'
      ? 'Detector and targeted blocking'
      : s.respond === 'block'
        ? 'Detector and blocking everything a host sends'
        : s.model
          ? 'Detector only, no blocking'
          : 'No defense'
  const details = [`Polls the switches every ${poll} s.`]
  if (s.respond) {
    const usual = s.usual_polls ? ` over the last ${Math.round(s.usual_polls * poll)} s` : ''
    details.push(`Blocks a host sending ${s.rise} packets/s more than its usual rate${usual}.`)
    const names = s.protect ? s.protect.split(',').map((ip) => (topology ? hostName(topology, ip) : ip)) : []
    if (names.length) details.push(`Never blocks ${names.join(' or ')}.`)
  }
  if (s.packet_in_cap) details.push(`Caps packet-ins at ${s.packet_in_cap}/s per switch.`)
  return { name, detail: details.join(' ') }
}
