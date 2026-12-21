// Everything the page shows, as time series in "page time": seconds from t0. A replay's t0 is
// its run's start; a live page's is when it connected, so earlier rows have negative times.
import type { Cell, ModelInfo, RunFile, Scenario, Service, Settings, Table, Tables, Topology } from './types'

export interface SwitchSeries {
  t: number[]
  pkts: number[] // packets received on all its ports, per second
  rules: number[] // IPv4 forwarding rules on it
  packetIns: number[]
  cpu: number[] // the controller's CPU use, as a share of one core
}
export interface PortSeries {
  t: number[]
  rx: number[] // packets/s into the switch at this port
  tx: number[] // packets/s out of it
}
export interface Verdicts {
  t: number[]
  flag: number[]
  proba: number[] // NaN where missing
  score: number[]
  alarm: number[]
}
export interface Action {
  t: number
  dpid: number
  port: number
  ip: string
  action: 'block' | 'unblock'
  rate: number
  baseline: number
  what: string
}
export interface Session extends Settings {
  t: number
}
// A scenario run's ground truth: its events happen at start + event.start
export interface ScenarioRun {
  name: string
  scenario: Scenario
  start: number
}

const KEEP_S = 3600 // a live page keeps the last hour

function columnReader(table: Table) {
  const at = new Map(table.columns.map((c, i) => [c, i]))
  return (row: Cell[], column: string): Cell => {
    const i = at.get(column)
    return i === undefined ? null : row[i]
  }
}
const num = (v: Cell): number => (typeof v === 'number' ? v : Number.NaN)
const text = (v: Cell): string => (typeof v === 'string' ? v : '')

function trimFront<T>(arrays: T[][], count: number) {
  for (const a of arrays) a.splice(0, count)
}

export class RunStore {
  readonly mode: 'live' | 'replay'
  t0 = 0
  topology: Topology = { nodes: [], links: [] }
  switches = new Map<number, SwitchSeries>()
  ports = new Map<string, PortSeries>()
  verdicts: Verdicts = { t: [], flag: [], proba: [], score: [], alarm: [] }
  actions: Action[] = []
  sessions: Session[] = []
  models = new Map<string, ModelInfo>()
  requests: Record<Service, Map<number, [number, number]>> = { web: new Map(), udp: new Map() }
  scenarios: ScenarioRun[] = []
  run: RunFile | null = null
  earliest = Number.POSITIVE_INFINITY
  latest = Number.NEGATIVE_INFINITY

  constructor(mode: 'live' | 'replay', t0 = 0) {
    this.mode = mode
    this.t0 = t0
  }

  static fromRun(run: RunFile): RunStore {
    const store = new RunStore('replay', run.start_time)
    store.run = run
    store.topology = run.topology
    store.ingest(run.tables, 0)
    if (run.model) store.models.set(run.model.path, run.model)
    for (const service of ['web', 'udp'] as const) {
      run.requests[service].forEach(([ok, all], second) => {
        if (all > 0) store.requests[service].set(second, [ok, all])
      })
    }
    store.scenarios = [{ name: run.name, scenario: run.scenario, start: 0 }]
    // The session in force at the start began before the run, so it isn't among the run's rows
    const s = run.settings
    if (s && !store.sessions.some((x) => Math.abs(x.t - (s.time - run.start_time)) < 1e-3)) {
      store.sessions.unshift({ ...s, t: s.time - run.start_time })
    }
    return store
  }

  get duration(): number | null {
    return this.run ? this.run.duration : null
  }

  // Rows from the service or a run file; shift turns their times into page time.
  ingest(tables: Tables, shift: number) {
    if (tables.features) {
      const get = columnReader(tables.features)
      for (const row of tables.features.rows) {
        const dpid = num(get(row, 'dpid'))
        let s = this.switches.get(dpid)
        if (!s) this.switches.set(dpid, (s = { t: [], pkts: [], rules: [], packetIns: [], cpu: [] }))
        const t = num(get(row, 'time')) + shift
        s.t.push(t)
        s.pkts.push(num(get(row, 'pkts_per_s')))
        s.rules.push(num(get(row, 'active_flows')))
        s.packetIns.push(num(get(row, 'packet_ins_per_s')))
        s.cpu.push(num(get(row, 'controller_cpu')))
        this.saw(t)
      }
    }
    if (tables.ports) {
      const get = columnReader(tables.ports)
      for (const row of tables.ports.rows) {
        const key = `${num(get(row, 'dpid'))}:${num(get(row, 'port'))}`
        let p = this.ports.get(key)
        if (!p) this.ports.set(key, (p = { t: [], rx: [], tx: [] }))
        const t = num(get(row, 'time')) + shift
        p.t.push(t)
        p.rx.push(num(get(row, 'rx_packets')))
        p.tx.push(num(get(row, 'tx_packets')))
        this.saw(t)
      }
    }
    if (tables.detections) {
      const get = columnReader(tables.detections)
      const v = this.verdicts
      for (const row of tables.detections.rows) {
        const t = num(get(row, 'time')) + shift
        v.t.push(t)
        v.flag.push(num(get(row, 'flag')))
        v.proba.push(num(get(row, 'forest_proba')))
        v.score.push(num(get(row, 'score')))
        v.alarm.push(num(get(row, 'alarm')))
        this.saw(t)
      }
    }
    if (tables.actions) {
      const get = columnReader(tables.actions)
      for (const row of tables.actions.rows) {
        const action = text(get(row, 'action'))
        if (action !== 'block' && action !== 'unblock') continue
        this.actions.push({
          t: num(get(row, 'time')) + shift,
          dpid: num(get(row, 'dpid')),
          port: num(get(row, 'port')),
          ip: text(get(row, 'ip')),
          action,
          rate: num(get(row, 'rate')),
          baseline: num(get(row, 'baseline')),
          what: text(get(row, 'what')) || 'everything', // blocks from before "what" was recorded took everything
        })
      }
    }
    if (tables.sessions) {
      const get = columnReader(tables.sessions)
      for (const row of tables.sessions.rows) {
        const t = num(get(row, 'time')) + shift
        if (this.sessions.some((s) => s.t === t)) continue
        this.sessions.push({
          t,
          time: num(get(row, 'time')),
          poll: num(get(row, 'poll')),
          model: text(get(row, 'model')) || null,
          switch: num(get(row, 'switch')),
          respond: text(get(row, 'respond')) || null,
          rise: num(get(row, 'rise')),
          protect: text(get(row, 'protect')) || null,
          packet_in_cap: num(get(row, 'packet_in_cap')),
          usual_polls: get(row, 'usual_polls') === null ? null : num(get(row, 'usual_polls')),
        })
        this.sessions.sort((a, b) => a.t - b.t)
      }
    }
    if (this.mode === 'live') this.prune()
  }

  private saw(t: number) {
    if (t > this.latest) this.latest = t
    if (t < this.earliest) this.earliest = t
  }

  // New requests of the live run going on: [time, service, 1 if answered]
  addRequests(rows: [number, Service, number][], shift: number) {
    for (const [time, service, ok] of rows) {
      const bins = this.requests[service]
      if (!bins) continue
      const second = Math.floor(time + shift)
      const bin = bins.get(second) ?? [0, 0]
      bin[0] += ok
      bin[1] += 1
      bins.set(second, bin)
    }
  }

  clearRequests() {
    this.requests = { web: new Map(), udp: new Map() }
  }

  // The live scenario run going on, from its started.json
  addScenario(name: string, scenario: Scenario, startTime: number) {
    if (this.scenarios.some((s) => s.name === name)) return
    this.scenarios.push({ name, scenario, start: startTime - this.t0 })
  }

  // Forget every row (a new database replaced the one read), keeping the map and the scenarios
  clearRows() {
    this.switches = new Map()
    this.ports = new Map()
    this.verdicts = { t: [], flag: [], proba: [], score: [], alarm: [] }
    this.actions = []
    this.sessions = []
    this.earliest = Number.POSITIVE_INFINITY
    this.latest = Number.NEGATIVE_INFINITY
  }

  // A live page keeps the last hour, plus a block that started earlier and may still be on
  private prune() {
    const from = this.latest - KEEP_S
    if (!(this.earliest < from - 300)) return
    const cut = (t: number[]) => {
      let i = 0
      while (i < t.length && t[i] < from) i++
      return i
    }
    for (const s of this.switches.values()) trimFront([s.t, s.pkts, s.rules, s.packetIns, s.cpu], cut(s.t))
    for (const p of this.ports.values()) trimFront([p.t, p.rx, p.tx], cut(p.t))
    const v = this.verdicts
    trimFront([v.t, v.flag, v.proba, v.score, v.alarm], cut(v.t))
    for (const service of ['web', 'udp'] as const) {
      for (const second of this.requests[service].keys()) if (second < from) this.requests[service].delete(second)
    }
    this.actions = this.actions.filter((a) => a.t >= from - 300)
    this.earliest = from
  }
}
