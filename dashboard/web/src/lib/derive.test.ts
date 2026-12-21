import { describe, expect, it } from 'vitest'
import lab from '../test/lab.json'
import {
  alarmSpans,
  answered,
  answeredSeries,
  blockSpans,
  derive,
  eventLog,
  firstAtOrAfter,
  lastAtOrBefore,
  pack,
  pictureAt,
  sessionAt,
  statusAt,
} from './derive'
import { defenseOf, fmtRunTime, listNames, whatText } from './format'
import { niceMax, niceTicks, timeTicks } from './scale'
import { RunStore } from './store'
import type { RunFile, Settings, Tables, Topology } from './types'

const topology = lab as Topology
const SESSION: Settings = {
  time: -50,
  poll: 1,
  model: 'data/models/v1.pkl',
  switch: 1,
  respond: 'targeted',
  rise: 100,
  protect: '10.0.0.100,10.0.0.101',
  packet_in_cap: 100,
  usual_polls: 14,
}
const SESSION_COLUMNS = Object.keys(SESSION)

// A replay store from rows given per table as objects, times in seconds from the run's start
function store(rows: {
  verdicts?: [number, number, number, number, number][] // t, flag, proba, score, alarm
  actions?: [number, string, number, number, string, number, number][] // t, action, dpid, port, ip, rate, baseline
  ports?: [number, number, number, number, number][] // t, dpid, port, rx, tx
  features?: [number, number, number][] // t, dpid, pkts
  events?: RunFile['scenario']['events']
  settings?: Settings | null
  requests?: RunFile['requests']
}): RunStore {
  const tables: Tables = {
    features: {
      columns: ['time', 'dpid', 'pkts_per_s', 'active_flows', 'packet_ins_per_s', 'controller_cpu'],
      rows: (rows.features ?? []).map(([t, dpid, pkts]) => [t, dpid, pkts, 10, 0, 0.02]),
    },
    ports: { columns: ['time', 'dpid', 'port', 'rx_packets', 'tx_packets'], rows: rows.ports ?? [] },
    detections: {
      columns: ['time', 'dpid', 'flag', 'forest_proba', 'score', 'alarm'],
      rows: (rows.verdicts ?? []).map(([t, flag, proba, score, alarm]) => [t, 1, flag, proba, score, alarm]),
    },
    actions: {
      columns: ['time', 'dpid', 'port', 'mac', 'ip', 'action', 'rate', 'baseline', 'what'],
      rows: (rows.actions ?? []).map(([t, action, dpid, port, ip, rate, baseline]) => [
        t, dpid, port, null, ip, action, rate, baseline, 'tcp to 10.0.0.100',
      ]),
    },
    sessions: { columns: SESSION_COLUMNS, rows: [] },
  }
  const run: RunFile = {
    format: 1,
    name: 'demo-seed1',
    title: 'Demo',
    scenario: { name: 'demo', duration: 600, seed: 1, events: rows.events ?? [] },
    start_time: 1_800_000_000,
    duration: 600,
    git: null,
    failed_processes: [],
    settings: rows.settings === undefined ? { ...SESSION, time: 1_800_000_000 - 50 } : rows.settings,
    defense: '',
    defense_detail: '',
    model: { path: 'data/models/v1.pkl', cutoff: 0.639, about: null },
    topology,
    tables,
    stretches: [],
    requests: rows.requests ?? { web: [], udp: [] },
  }
  return RunStore.fromRun(run)
}

const SYN = { start: 80, end: 130, attack: 'syn' as const, from: ['h5'], target: 'web', rate: 1000, spoof: '10.0.0.250' }

describe('binary search', () => {
  const ts = [1, 2, 2, 5]
  it('finds the last time at or before', () => {
    expect(lastAtOrBefore(ts, 0)).toBe(-1)
    expect(lastAtOrBefore(ts, 2)).toBe(2)
    expect(lastAtOrBefore(ts, 4.9)).toBe(2)
    expect(lastAtOrBefore(ts, 9)).toBe(3)
    expect(lastAtOrBefore([], 9)).toBe(-1)
  })
  it('finds the first time at or after', () => {
    expect(firstAtOrAfter(ts, 0)).toBe(0)
    expect(firstAtOrAfter(ts, 2)).toBe(1)
    expect(firstAtOrAfter(ts, 6)).toBe(4)
  })
})

describe('alarms', () => {
  it('start at the first alarm window and end at the first one after that is not', () => {
    const s = store({ verdicts: [[1, 0, 0.1, 0.2, 0], [2, 1, 0.9, 0.8, 0], [3, 1, 0.95, 0.85, 1], [4, 1, 0.9, 0.9, 1], [5, 0, 0.1, 0.3, 0]] })
    expect(alarmSpans(s)).toEqual([{ start: 3, end: 5, proba: 0.95, score: 0.85 }])
  })
  it('end when the windows stop coming, a poll after the last', () => {
    const s = store({ verdicts: [[1, 1, 0.9, 0.9, 1], [2, 1, 0.9, 0.9, 1], [20, 0, 0.1, 0.1, 0]] })
    expect(alarmSpans(s).map((a) => [a.start, a.end])).toEqual([[1, 3]])
  })
  it('are still on at the end of a live page that just got one', () => {
    const s = new RunStore('live')
    s.ingest(
      {
        sessions: { columns: SESSION_COLUMNS, rows: [Object.values(SESSION)] },
        detections: { columns: ['time', 'alarm', 'flag', 'forest_proba', 'score'], rows: [[10, 1, 1, 0.9, 0.9]] },
      },
      0,
    )
    expect(alarmSpans(s)[0].end).toBeNull()
  })
})

describe('blocks', () => {
  it('pair each block with the unblock of the same port', () => {
    const s = store({
      actions: [
        [10, 'block', 3, 2, '10.0.0.5', 1012, 2],
        [12, 'block', 4, 2, '10.0.0.9', 2000, 30],
        [13, 'block', 4, 3, '10.0.0.10', 2000, 0],
        [40, 'unblock', 3, 2, '10.0.0.5', 3, 2],
        [41, 'unblock', 4, 3, '10.0.0.10', 1, 0],
      ],
    })
    const spans = blockSpans(s)
    expect(spans.map((b) => [b.host, b.start, b.end, b.endRate])).toEqual([
      ['h5', 10, 40, 3],
      ['h9', 12, null, Number.NaN],
      ['h10', 13, 41, 1],
    ])
  })
})

describe('the picture at a moment', () => {
  const ports: [number, number, number, number, number][] = [
    [100, 3, 2, 1012, 0], // h5 -> s3
    [100, 3, 1, 5, 1010], // s3 -> s1
    [100, 5, 1, 1015, 3], // s1 -> s5
    [100, 5, 2, 3, 1015], // s5 -> web
  ]
  it('draws an attack all the way to its target while nothing blocks it', () => {
    const pic = pictureAt(store({ events: [SYN], ports }), derive(store({ events: [SYN], ports })), 100.5)
    const red = [...pic.links].filter(([, l]) => l.attack).map(([id]) => id)
    expect(red.sort()).toEqual(['h5-s3', 's1-s5', 's3-s1', 's5-web'])
    expect(pic.hosts.get('h5')?.sent).toBe(1012)
    expect(pic.hosts.get('h5')?.attacking.map((h) => h.name)).toEqual(['SYN flood'])
  })
  it('stops it at the attacker port once blocked', () => {
    const s = store({ events: [SYN], ports, actions: [[90, 'block', 3, 2, '10.0.0.5', 1012, 2]] })
    const pic = pictureAt(s, derive(s), 100.5)
    expect([...pic.links].filter(([, l]) => l.attack).map(([id]) => id)).toEqual(['h5-s3'])
    expect(pic.hosts.get('h5')?.blocked).toHaveLength(1)
  })
  it('shows no attack on a blocked bystander', () => {
    const s = store({ ports, actions: [[90, 'block', 2, 2, '10.0.0.1', 300, 100]] })
    const pic = pictureAt(s, derive(s), 100.5)
    expect([...pic.links.values()].some((l) => l.attack)).toBe(false)
    expect(pic.hosts.get('h1')?.blocked).toHaveLength(1)
  })
  it('counts rates out of date as nothing', () => {
    const s = store({ ports })
    expect(pictureAt(s, derive(s), 110).links.get('h5-s3')?.total).toBe(0)
  })
})

// A verdict every second from `from` to `to`, flagged from `flagged` on, an alarm from a second later
function verdictsEverySecond(from: number, to: number, flagged: number, calmAgain: number) {
  const rows: [number, number, number, number, number][] = []
  for (let t = from; t <= to; t++) {
    const flag = t >= flagged && t < calmAgain ? 1 : 0
    rows.push([t, flag, flag ? 0.97 : 0.02, flag ? 0.81 : 0.3, flag && t > flagged ? 1 : 0])
  }
  return rows
}

describe('the status line', () => {
  const verdicts = verdictsEverySecond(60, 140, 80, 130)
  it('says what the controller is doing and what the scenario did', () => {
    const s = store({ events: [SYN], verdicts, actions: [[82, 'block', 3, 2, '10.0.0.5', 1012, 2], [131, 'unblock', 3, 2, '10.0.0.5', 3, 2]] })
    const d = derive(s)
    const at = (t: number) => statusAt(s, pictureAt(s, d, t), t)
    expect(at(79.5)).toMatchObject({ level: 'quiet', title: 'All quiet' })
    expect(at(80.5).level).toBe('quiet') // one flagged window isn't an alarm
    expect(at(81.5)).toMatchObject({ level: 'alarm', title: 'Alarm at the core switch' })
    expect(at(82.5).detail).toMatch(/^The alarm went off 1\.5 s ago\. /)
    expect(at(90)).toMatchObject({ level: 'blocking', title: 'Blocking h5' })
    expect(at(90).detail).toMatch(/^The alarm went off 9 s ago\. /)
    expect(at(90).detail).toContain("h5's TCP to web is dropped at s3 port 2")
    expect(at(90).truth).toBe('In the scenario: SYN flood on web from h5, 1,000 packets/s, spoofing 10.0.0.250.')
    expect(at(130.5)).toMatchObject({ level: 'holding' })
    expect(at(130.5).truth).toBe('In the scenario: normal traffic only.')
    expect(at(131.5).level).toBe('quiet')
    expect(at(200).level).toBe('unjudged')
  })
  it('says when the block came with the alarm', () => {
    const s = store({ events: [SYN], verdicts, actions: [[81, 'block', 3, 2, '10.0.0.5', 1012, 2]] })
    const d = derive(s)
    expect(statusAt(s, pictureAt(s, d, 81.4), 81.4).detail).toMatch(/^The alarm just went off\. h5's TCP/)
  })
  it('says when nothing guards the network', () => {
    const s = store({ verdicts: [], settings: { ...SESSION, model: null, respond: null, time: 1_800_000_000 - 50 } })
    s.verdicts.t.push(1) // any row, so it isn't waiting
    s.latest = 1
    const d = derive(s)
    expect(statusAt(s, pictureAt(s, d, 5), 5).level).toBe('off')
  })
  it('waits for a live controller', () => {
    const s = new RunStore('live')
    const d = derive(s)
    expect(statusAt(s, pictureAt(s, d, 0), 0).level).toBe('waiting')
  })
})

describe('the event log', () => {
  it('lists what happened in time order, endings before beginnings at the same time', () => {
    const s = store({
      events: [SYN, { start: 130, end: 180, attack: 'udp', from: ['h9', 'h10'], target: 'udpsvc', rate: 2000 }],
      verdicts: verdictsEverySecond(70, 125, 80, 120),
      actions: [[82, 'block', 3, 2, '10.0.0.5', 1012, 2], [130, 'unblock', 3, 2, '10.0.0.5', 3, 2]],
    })
    const d = derive(s)
    const log = eventLog(s, d.alarms, d.blocks, d.happenings)
    expect(log.map((e) => `${e.t} ${e.kind}`)).toEqual([
      '80 attack', '81 alarm', '82 block', '120 alarm-end', '130 attack-end', '130 unblock', '130 attack', '180 attack-end',
    ])
    expect(log[1].detail).toBe('Attack probability 0.97, anomaly score 0.81 (cutoff 0.64), for the second window in a row.')
    expect(log[2].detail).toBe('Dropping TCP to web: 1,012 packets/s, up from 2.')
    expect(log[6].detail).toBe('From h9 and h10, 2,000 packets/s each.')
  })
})

describe('requests', () => {
  const s = store({ requests: { web: [[8, 8], [4, 8], [0, 8]], udp: [] } })
  it('adds up the seconds asked for', () => {
    expect(answered(s, 'web', 0, 2)).toEqual({ ok: 12, all: 16 })
    expect(answered(s, 'udp', 0, 2)).toEqual({ ok: 0, all: 0 })
  })
  it('gives a smoothed share at the end of each second, NaN with no requests', () => {
    expect(answeredSeries(s, 'web', 0, 3, 2)).toEqual({ t: [1, 2, 3], share: [1, 0.75, 0.25] })
    expect(answeredSeries(s, 'udp', 0, 1).share[0]).toBeNaN()
  })
})

describe('helpers', () => {
  it('packs spans into rows that do not overlap', () => {
    const rows = pack([{ start: 0, end: 10 }, { start: 5, end: 8 }, { start: 10, end: null }], 20)
    expect(rows.map((r) => r.map((s) => s.start))).toEqual([[0, 10], [5]])
  })
  it('finds the session in force, or the first one for a moment before any', () => {
    const s = store({})
    expect(sessionAt(s, 0)?.respond).toBe('targeted')
    expect(sessionAt(s, -100)?.t).toBe(-50)
  })
  it('writes times, names and blocks the way the page shows them', () => {
    expect(fmtRunTime(95.4)).toBe('1:35')
    expect(fmtRunTime(-3)).toBe('−0:03')
    expect(listNames(['h1', 'h3', 'h5', 'h9', 'h10'])).toBe('h1, h3, h5 and 2 more')
    expect(listNames(['h1', 'h3', 'h5'])).toBe('h1, h3 and h5')
    expect(whatText('udp to 10.0.0.101', topology)).toBe('UDP to udpsvc')
    expect(defenseOf(SESSION, topology)).toEqual({
      name: 'Detector and targeted blocking',
      detail:
        'Polls the switches every 1 s. Blocks a host sending 100 packets/s more than its usual rate over the last 14 s. Never blocks web or udpsvc. Caps packet-ins at 100/s per switch.',
    })
  })
  it('picks round ticks', () => {
    expect(niceTicks(0, 1, 2)).toEqual([0, 0.5, 1])
    expect(niceMax(4321)).toBe(5000)
    expect(timeTicks(0, 120, 5)).toEqual([0, 30, 60, 90, 120])
    expect(timeTicks(0, 100, 4, 1_800_000_015)).toEqual([15, 45, 75])
  })
})

describe('a live store', () => {
  it('keeps the last hour', () => {
    const s = new RunStore('live')
    const rows = Array.from({ length: 5000 }, (_, i) => [i, 1, 100])
    s.ingest({ features: { columns: ['time', 'dpid', 'pkts_per_s'], rows } }, 0)
    expect(s.switches.get(1)!.t[0]).toBeGreaterThanOrEqual(4999 - 3600)
    expect(s.switches.get(1)!.rules[0]).toBeNaN() // a column the table didn't have
  })
  it('bins requests by second', () => {
    const s = new RunStore('live', 1000)
    s.addRequests([[1001.2, 'web', 1], [1001.9, 'web', 0], [1003, 'udp', 1]], -1000)
    expect(s.requests.web.get(1)).toEqual([1, 2])
    expect(s.requests.udp.get(3)).toEqual([1, 1])
  })
})
