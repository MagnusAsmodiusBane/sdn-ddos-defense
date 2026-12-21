// What the page shows at a moment, worked out from the store's series.
import type { RunStore, Session } from './store'
import type { ScenarioEvent, Service, TopoLink } from './types'
import { defenseOf, fmtDuration, fmtInt, fmtProb, hostName, listNames, whatText } from './format'

export function lastAtOrBefore(ts: number[], now: number): number {
  let lo = 0
  let hi = ts.length - 1
  let found = -1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (ts[mid] <= now) {
      found = mid
      lo = mid + 1
    } else hi = mid - 1
  }
  return found
}

export function firstAtOrAfter(ts: number[], from: number): number {
  let lo = 0
  let hi = ts.length
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (ts[mid] < from) lo = mid + 1
    else hi = mid
  }
  return lo
}

// The controller's settings in force at a time: its last start before then. A live page that
// connected after the controller started still gets that session, so the first one stands in.
export function sessionAt(store: RunStore, now: number): Session | null {
  let found: Session | null = null
  for (const s of store.sessions) {
    if (s.t <= now) found = s
    else break
  }
  return found ?? store.sessions[0] ?? null
}

export function pollAt(store: RunStore, now: number): number {
  const poll = sessionAt(store, now)?.poll
  return poll && poll > 0 ? poll : 1
}

// Data older than this at a moment is out of date: the switch stopped reporting
export function staleAfter(store: RunStore, now: number): number {
  return Math.max(3 * pollAt(store, now), 3)
}

export interface AlarmSpan {
  start: number
  end: number | null // null: still on at the latest row
  proba: number // the forest's attack probability and the anomaly score when it went off
  score: number
}

// The detector's alarms. One ends at the first window after it that isn't an alarm, or when
// the windows stop coming (the detector starts afresh on a window too quiet to judge).
export function alarmSpans(store: RunStore): AlarmSpan[] {
  const v = store.verdicts
  const spans: AlarmSpan[] = []
  let open: AlarmSpan | null = null
  let prev = Number.NEGATIVE_INFINITY
  for (let i = 0; i < v.t.length; i++) {
    const t = v.t[i]
    if (open && t - prev > staleAfter(store, t)) {
      open.end = prev + pollAt(store, prev)
      spans.push(open)
      open = null
    }
    if (v.alarm[i] === 1) {
      if (!open) open = { start: t, end: null, proba: v.proba[i], score: v.score[i] }
    } else if (open) {
      open.end = t
      spans.push(open)
      open = null
    }
    prev = t
  }
  if (open) {
    if (store.latest - prev > staleAfter(store, prev)) open.end = prev + pollAt(store, prev)
    spans.push(open)
  }
  return spans
}

export interface BlockSpan {
  key: string
  dpid: number
  port: number
  ip: string
  host: string
  start: number
  end: number | null // null: still on at the latest row
  what: string
  rate: number // the host's packets/s when blocked, and its usual rate before
  baseline: number
  endRate: number // its packets/s when the block was lifted
}

export function blockSpans(store: RunStore): BlockSpan[] {
  const open = new Map<string, BlockSpan>()
  const spans: BlockSpan[] = []
  for (const a of [...store.actions].sort((x, y) => x.t - y.t)) {
    const key = `${a.dpid}:${a.port}`
    const was = open.get(key)
    if (a.action === 'block') {
      if (was) {
        was.end = a.t
        spans.push(was)
      }
      open.set(key, {
        key,
        dpid: a.dpid,
        port: a.port,
        ip: a.ip,
        host: hostName(store.topology, a.ip),
        start: a.t,
        end: null,
        what: a.what,
        rate: a.rate,
        baseline: a.baseline,
        endRate: Number.NaN,
      })
    } else if (was) {
      was.end = a.t
      was.endRate = a.rate
      spans.push(was)
      open.delete(key)
    }
  }
  spans.push(...open.values())
  return spans.sort((a, b) => a.start - b.start)
}

// Something the scenario did: an attack or a flash crowd, in page time
export interface Happening {
  id: string
  start: number
  end: number
  kind: 'attack' | 'crowd'
  name: string // "SYN flood", "Flash crowd"
  hosts: string[]
  target: string
  event: ScenarioEvent
}

const ATTACK_NAMES = { syn: 'SYN flood', udp: 'UDP flood', icmp: 'ICMP flood' }

export function happenings(store: RunStore): Happening[] {
  const found: Happening[] = []
  for (const run of store.scenarios) {
    ;(run.scenario.events ?? []).forEach((e, i) => {
      const crowd = e.flash_crowd
      found.push({
        id: `${run.name}:${i}`,
        start: run.start + e.start,
        end: run.start + e.end,
        kind: crowd ? 'crowd' : 'attack',
        name: crowd ? 'Flash crowd' : (ATTACK_NAMES[e.attack ?? 'syn'] ?? 'Attack'),
        hosts: crowd ? crowd.hosts : (e.from ?? []),
        target: crowd ? 'web' : (e.target ?? ''),
        event: e,
      })
    })
  }
  return found.sort((a, b) => a.start - b.start)
}

// "SYN flood on web from h5, 1,000 packets/s each, spoofing 10.0.0.250"
export function describeHappening(h: Happening): string {
  const e = h.event
  if (h.kind === 'crowd') {
    const c = e.flash_crowd!
    return `${h.hosts.length} hosts join over ${c.ramp ?? Math.min(10, (e.end - e.start) / 2)} s, ${c.rate} web requests/s each (legitimate traffic)`
  }
  const spoof = e.spoof === 'random' ? ', a new fake source on every packet' : e.spoof ? `, spoofing ${e.spoof}` : ''
  const each = h.hosts.length > 1 ? ' each' : ''
  return `${listNames(h.hosts, 6)}, ${fmtInt(e.rate ?? Number.NaN)} packets/s${each}${spoof}`
}

export function activeAt<T extends { start: number; end: number | null }>(spans: T[], now: number): T[] {
  return spans.filter((s) => s.start <= now && (s.end === null || now < s.end))
}

// Everything worked out once per change of the store
export interface Derived {
  alarms: AlarmSpan[]
  blocks: BlockSpan[]
  happenings: Happening[]
  log: LogEntry[]
  links: Map<string, TopoLink>
}

export function derive(store: RunStore): Derived {
  const alarms = alarmSpans(store)
  const blocks = blockSpans(store)
  const happened = happenings(store)
  return {
    alarms,
    blocks,
    happenings: happened,
    log: eventLog(store, alarms, blocks, happened),
    links: new Map(store.topology.links.map((l) => [l.id, l])),
  }
}

export interface LinkState {
  rx: number // packets/s into the switch at the link's port
  tx: number
  total: number
  attack: boolean // carrying attack traffic, as far as the scenario says
}
export interface HostState {
  sent: number // packets/s from the host into its switch port
  attacking: Happening[]
  blocked: BlockSpan[]
}
export interface Picture {
  links: Map<string, LinkState>
  hosts: Map<string, HostState>
  alarm: AlarmSpan | null
  blocks: BlockSpan[]
  attacks: Happening[]
  crowds: Happening[]
}

// A port's rates at a moment: its last poll then, unless that's out of date
export function portAt(store: RunStore, dpid: number, port: number, now: number): { rx: number; tx: number } | null {
  const p = store.ports.get(`${dpid}:${port}`)
  if (!p) return null
  const i = lastAtOrBefore(p.t, now)
  if (i < 0 || now - p.t[i] > staleAfter(store, now)) return null
  return { rx: p.rx[i], tx: p.tx[i] }
}

export function pictureAt(store: RunStore, d: Derived, now: number): Picture {
  const blocks = activeAt(d.blocks, now)
  const live = activeAt(d.happenings, now)
  const attacks = live.filter((h) => h.kind === 'attack')
  const hostLink = new Map<string, TopoLink>()
  const uplink = new Map<string, TopoLink>()
  for (const l of store.topology.links) {
    if (l.a.startsWith('h')) hostLink.set(l.a, l)
    else if (l.b === 's1' && l.a !== 's5') uplink.set(l.a, l)
  }
  const switchOf = new Map(store.topology.nodes.map((n) => [n.id, n.switch ?? '']))
  // An attack's packets go host -> access switch -> s1 -> s5 -> target, unless a block drops
  // them at the host's own port
  const attackLinks = new Set<string>()
  for (const h of attacks) {
    for (const host of h.hosts) {
      const ip = store.topology.nodes.find((n) => n.id === host)?.ip
      const own = hostLink.get(host)
      if (own) attackLinks.add(own.id)
      if (blocks.some((b) => b.ip === ip)) continue
      const up = uplink.get(switchOf.get(host) ?? '')
      if (up) attackLinks.add(up.id)
      attackLinks.add('s1-s5')
      attackLinks.add(`s5-${h.target}`)
    }
  }
  const links = new Map<string, LinkState>()
  for (const l of store.topology.links) {
    const r = portAt(store, l.dpid, l.port, now) ?? { rx: 0, tx: 0 }
    links.set(l.id, { rx: r.rx, tx: r.tx, total: r.rx + r.tx, attack: attackLinks.has(l.id) })
  }
  const hosts = new Map<string, HostState>()
  for (const n of store.topology.nodes) {
    if (n.kind === 'switch') continue
    const link = links.get(hostLink.get(n.id)?.id ?? `s5-${n.id}`) // a server's link is s5-<name>
    hosts.set(n.id, {
      sent: link?.rx ?? 0,
      attacking: attacks.filter((h) => h.hosts.includes(n.id)),
      blocked: blocks.filter((b) => b.ip === n.ip),
    })
  }
  return {
    links,
    hosts,
    alarm: activeAt(d.alarms, now)[0] ?? null,
    blocks,
    attacks,
    crowds: live.filter((h) => h.kind === 'crowd'),
  }
}

export interface Status {
  level: 'waiting' | 'unjudged' | 'quiet' | 'alarm' | 'blocking' | 'holding' | 'off'
  title: string
  detail: string
  truth: string | null // what the scenario was doing, when the page knows
}

function dropped(blocks: BlockSpan[], store: RunStore): string {
  if (blocks.length === 1) {
    const b = blocks[0]
    return `${b.host}'s ${whatText(b.what, store.topology)} is dropped at s${b.dpid} port ${b.port}.`
  }
  return 'Their traffic is dropped at their own switch ports, before it reaches the core.'
}

export function statusAt(store: RunStore, pic: Picture, now: number): Status {
  const truth = truthAt(store, pic)
  if (store.latest === Number.NEGATIVE_INFINITY) {
    return {
      level: 'waiting',
      title: 'Waiting for the controller',
      detail: 'The page fills in as soon as the switches report to it.',
      truth,
    }
  }
  const session = sessionAt(store, now)
  const names = listNames([...new Set(pic.blocks.map((b) => b.host))])
  if (pic.blocks.length && pic.alarm) {
    const since = now - pic.alarm.start
    return {
      level: 'blocking',
      title: `Blocking ${names}`,
      detail: `${since < 1 ? 'The alarm just went off.' : `The alarm went off ${fmtDuration(since)} ago.`} ${dropped(pic.blocks, store)}`,
      truth,
    }
  }
  if (pic.blocks.length) {
    const one = new Set(pic.blocks.map((b) => b.host)).size === 1
    return {
      level: 'holding',
      title: `Keeping ${names} blocked`,
      detail: `The alarm is over, but ${one ? 'its traffic is' : 'their traffic is'} still far above ${one ? 'its usual rate' : 'their usual rates'}. A block lifts after 2 quiet polls in a row.`,
      truth,
    }
  }
  if (session && !session.model) {
    return {
      level: 'off',
      title: 'No detector running',
      detail: 'In this run the controller only records what the switches report. Nothing raises an alarm or blocks.',
      truth,
    }
  }
  if (pic.alarm) {
    const blocking = session?.respond
      ? `The blocker is looking for a host sending ${fmtInt(session.rise)} packets/s more than usual.`
      : 'Blocking is off in this run.'
    return {
      level: 'alarm',
      title: 'Alarm at the core switch',
      detail: `s1's traffic has looked like an attack for ${fmtDuration(now - pic.alarm.start)}. ${blocking}`,
      truth,
    }
  }
  const v = store.verdicts
  const i = lastAtOrBefore(v.t, now)
  if (i < 0 || now - v.t[i] > staleAfter(store, now)) {
    return {
      level: 'unjudged',
      title: 'Not judging yet',
      detail: "s1's traffic is quieter than any window the detector learned from, so it gets no verdict.",
      truth,
    }
  }
  return {
    level: 'quiet',
    title: 'All quiet',
    detail: `s1's latest window looks normal: attack probability ${fmtProb(v.proba[i])}, anomaly score ${fmtProb(v.score[i])}.`,
    truth,
  }
}

function truthAt(store: RunStore, pic: Picture): string | null {
  if (!store.scenarios.length) return null
  const parts = [...pic.attacks, ...pic.crowds].map((h) =>
    h.kind === 'crowd'
      ? `a flash crowd on web, ${h.hosts.length} hosts (legitimate traffic)`
      : `${h.name} on ${h.target} from ${describeHappening(h)}`,
  )
  return parts.length ? `In the scenario: ${parts.join('; ')}.` : 'In the scenario: normal traffic only.'
}

export interface LogEntry {
  t: number
  kind: 'attack' | 'attack-end' | 'crowd' | 'crowd-end' | 'alarm' | 'alarm-end' | 'block' | 'unblock' | 'session'
  title: string
  detail: string
}

export function eventLog(
  store: RunStore,
  alarms: AlarmSpan[],
  blocks: BlockSpan[],
  happened: Happening[],
): LogEntry[] {
  const log: LogEntry[] = []
  for (const h of happened) {
    const crowd = h.kind === 'crowd'
    log.push({
      t: h.start,
      kind: crowd ? 'crowd' : 'attack',
      title: crowd ? 'Flash crowd on web begins' : `${h.name} on ${h.target} begins`,
      detail: crowd ? describeHappening(h) : `From ${describeHappening(h)}.`,
    })
    log.push({
      t: h.end,
      kind: crowd ? 'crowd-end' : 'attack-end',
      title: crowd ? 'Flash crowd ends' : `${h.name} on ${h.target} ends`,
      detail: '',
    })
  }
  for (const a of alarms) {
    const cutoff = cutoffAt(store, a.start)
    log.push({
      t: a.start,
      kind: 'alarm',
      title: 'Alarm at s1',
      detail: `Attack probability ${fmtProb(a.proba)}, anomaly score ${fmtProb(a.score)}${cutoff === null ? '' : ` (cutoff ${fmtProb(cutoff)})`}, for the second window in a row.`,
    })
    if (a.end !== null) {
      log.push({ t: a.end, kind: 'alarm-end', title: `Alarm over after ${fmtDuration(a.end - a.start)}`, detail: '' })
    }
  }
  for (const b of blocks) {
    log.push({
      t: b.start,
      kind: 'block',
      title: `Blocked ${b.host} at s${b.dpid} port ${b.port}`,
      detail: `Dropping ${whatText(b.what, store.topology)}: ${fmtInt(b.rate)} packets/s, up from ${fmtInt(b.baseline)}.`,
    })
    if (b.end !== null) {
      log.push({
        t: b.end,
        kind: 'unblock',
        title: `Lifted the block on ${b.host} after ${fmtDuration(b.end - b.start)}`,
        detail: Number.isFinite(b.endRate) ? `${fmtInt(b.endRate)} packets/s now.` : '',
      })
    }
  }
  if (store.mode === 'live') {
    for (const s of store.sessions) {
      const { name, detail } = defenseOf(s, store.topology)
      log.push({ t: s.t, kind: 'session', title: `Controller started: ${name.toLowerCase()}`, detail })
    }
  }
  const order = ['attack-end', 'crowd-end', 'alarm-end', 'unblock', 'session', 'attack', 'crowd', 'alarm', 'block']
  return log.sort((a, b) => a.t - b.t || order.indexOf(a.kind) - order.indexOf(b.kind))
}

export function cutoffAt(store: RunStore, now: number): number | null {
  const model = sessionAt(store, now)?.model
  return model ? (store.models.get(model)?.cutoff ?? null) : null
}

// Requests answered out of those sent, in the seconds from `from` up to `to`
export function answered(store: RunStore, service: Service, from: number, to: number): { ok: number; all: number } {
  let ok = 0
  let all = 0
  for (let s = Math.floor(from); s < Math.ceil(to); s++) {
    const bin = store.requests[service].get(s)
    if (bin) {
      ok += bin[0]
      all += bin[1]
    }
  }
  return { ok, all }
}

// The share answered over the last `smooth` seconds, at the end of each second from `from` to `to`
export function answeredSeries(
  store: RunStore,
  service: Service,
  from: number,
  to: number,
  smooth = 5,
): { t: number[]; share: number[] } {
  const t: number[] = []
  const share: number[] = []
  for (let s = Math.floor(from); s <= Math.ceil(to) - 1; s++) {
    const { ok, all } = answered(store, service, s - smooth + 1, s + 1)
    t.push(s + 1)
    share.push(all ? ok / all : Number.NaN)
  }
  return { t, share }
}

export function hasRequests(store: RunStore): boolean {
  return store.requests.web.size > 0 || store.requests.udp.size > 0
}

// Spans packed into rows so none overlap: [row][span]
export function pack<T extends { start: number; end: number | null }>(spans: T[], latest: number, gap = 0): T[][] {
  const rows: T[][] = []
  const ends: number[] = []
  for (const s of [...spans].sort((a, b) => a.start - b.start)) {
    const end = s.end ?? latest
    const row = ends.findIndex((e) => e + gap <= s.start)
    if (row < 0) {
      rows.push([s])
      ends.push(end)
    } else {
      rows[row].push(s)
      ends[row] = end
    }
  }
  return rows
}
