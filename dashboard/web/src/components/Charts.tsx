// The right-hand column: what happened when, each switch's traffic, what the detector saw and
// how many requests were answered, all on one time axis.
import type { ReactNode } from 'react'
import {
  activeAt,
  answered,
  answeredSeries,
  cutoffAt,
  type Derived,
  firstAtOrAfter,
  hasRequests,
  lastAtOrBefore,
  pack,
} from '../lib/derive'
import { fmtInt, fmtPct, fmtProb, listNames, whatText } from '../lib/format'
import type { Linear } from '../lib/scale'
import { linear, niceMax } from '../lib/scale'
import type { RunStore } from '../lib/store'
import { areaPath, linePath, switchRows } from './geometry'
import { ChartCard, GUTTER_LEFT, type Hover, Legend, Plot, type TableData, TipRow, TipTime } from './Plot'

export interface View {
  store: RunStore
  d: Derived
  x: Linear
  from: number
  to: number
  limit: number // rows after this aren't drawn: a replay doesn't show what's still to come
  width: number
  ticks: number[]
  cursor: number | null
  hover: Hover | null
  onHover: (h: Hover | null) => void
  fmtT: (t: number) => string
  gap: number // a line breaks where its points are further apart than this
  step: number
  snap: (t: number) => number
}

const SERIES_1 = 'var(--series-1)'
const SERIES_2 = 'var(--series-2)'

function plotProps(v: View, id: string, label: string, height: number, tooltip: (t: number) => ReactNode) {
  return {
    id,
    label,
    width: v.width,
    height,
    x: v.x,
    ticks: v.ticks,
    hover: v.hover,
    onHover: v.onHover,
    snap: v.snap,
    step: v.step,
    cursor: v.cursor,
    tooltip,
  }
}

// ---- What happened: the scenario's attacks, the alarm and the blocks, as spans of time

const ROW_H = 20
const BAR_H = 14
const CHAR_W = 6.4 // about how wide a character of the 11.5px labels is

interface LaneItem {
  start: number
  end: number
  kind: 'attack' | 'crowd' | 'alarm' | 'block'
  text: string
}

export function Lanes({ v }: { v: View }) {
  const { store, d, x, from, to, limit } = v
  const ends = (end: number | null) => Math.min(end ?? limit, limit)
  const shown = <T extends { start: number; end: number | null }>(s: T) =>
    s.start <= Math.min(to, limit) && ends(s.end) >= from
  const rows: { label: string; items: LaneItem[] }[] = []
  if (store.scenarios.length) {
    const packed = pack(d.happenings.filter(shown), limit)
    ;(packed.length ? packed : [[]]).forEach((row, i) =>
      rows.push({
        label: i ? '' : 'Scenario',
        items: row.map((h) => ({
          start: h.start,
          end: ends(h.end),
          kind: h.kind,
          text: h.kind === 'crowd' ? 'Flash crowd' : `${h.name} from ${listNames(h.hosts, 2)}`,
        })),
      }),
    )
  }
  rows.push({
    label: 'Alarm',
    items: d.alarms.filter(shown).map((a) => ({ start: a.start, end: ends(a.end), kind: 'alarm', text: 'Alarm' })),
  })
  const blocks = pack(d.blocks.filter(shown), limit, 1)
  ;(blocks.length ? blocks : [[]]).forEach((row, i) =>
    rows.push({
      label: i ? '' : 'Blocked',
      items: row.map((b) => ({ start: b.start, end: ends(b.end), kind: 'block', text: b.host })),
    }),
  )
  const height = rows.length * ROW_H + 4
  const tooltip = (t: number) => {
    const lines: ReactNode[] = []
    for (const h of activeAt(d.happenings, t).filter((h) => h.start <= limit)) {
      lines.push(<TipRow key={h.id} value={h.name} label={`on ${h.target} from ${listNames(h.hosts)}, in the scenario`} />)
    }
    for (const a of activeAt(d.alarms, t)) lines.push(<TipRow key={`a${a.start}`} value="Alarm" label={`since ${v.fmtT(a.start)}`} />)
    for (const b of activeAt(d.blocks, t)) {
      lines.push(
        <TipRow key={b.key + b.start} value={`${b.host} blocked`} label={`${whatText(b.what, store.topology)}, since ${v.fmtT(b.start)}`} />,
      )
    }
    return (
      <>
        <TipTime>{v.fmtT(t)}</TipTime>
        {lines.length ? lines : <TipRow value="Nothing" label="going on" />}
      </>
    )
  }
  const table = (): TableData => ({
    columns: ['What', 'From', 'To'],
    rows: rows.flatMap((r, i) =>
      r.items.map((item) => [
        `${rows.slice(0, i + 1).reverse().find((x) => x.label)?.label}: ${item.text}`,
        v.fmtT(item.start),
        Number.isFinite(item.end) && item.end < limit ? v.fmtT(item.end) : 'still on',
      ]),
    ),
  })
  return (
    <ChartCard title="What happened" table={table} legend={<LaneLegend scenario={store.scenarios.length > 0} />}>
      <Plot
        {...plotProps(v, 'lanes', 'When the scenario attacked, when the alarm was on, and which hosts were blocked', height, tooltip)}
        overlay={rows.map((row, i) => (
          <text key={i} className="row-label" x={0} y={2 + i * ROW_H + BAR_H / 2} dy="0.35em">
            {row.label}
          </text>
        ))}
      >
        {rows.map((row, i) =>
          row.items.map((item) => {
            const a = x(Math.max(item.start, from))
            const b = x(Math.min(item.end, to))
            const w = Math.max(2, b - a)
            const fits = w > item.text.length * CHAR_W + (item.kind === 'block' ? 26 : 12)
            const y = 2 + i * ROW_H
            return (
              <g key={`${i}-${item.kind}-${item.start}`}>
                <rect className={`span span-${item.kind}`} x={a} y={y} width={w} height={BAR_H} rx={3} />
                {item.kind === 'block' && w > 16 && <NoEntry cx={a + 8} cy={y + BAR_H / 2} r={5} ring />}
                {fits && (
                  <text className={`span-text span-text-${item.kind}`} x={a + (item.kind === 'block' ? 18 : 6)} y={y + BAR_H / 2} dy="0.35em">
                    {item.text}
                  </text>
                )}
              </g>
            )
          }),
        )}
      </Plot>
    </ChartCard>
  )
}

function LaneLegend({ scenario }: { scenario: boolean }) {
  return (
    <span className="legend">
      {scenario && (
        <span className="legend-item">
          <span className="swatch swatch-attack" aria-hidden="true" />
          Attack
        </span>
      )}
      {scenario && (
        <span className="legend-item">
          <span className="swatch swatch-crowd" aria-hidden="true" />
          Flash crowd
        </span>
      )}
      <span className="legend-item">
        <span className="swatch swatch-alarm" aria-hidden="true" />
        Alarm
      </span>
      <span className="legend-item">
        <span className="swatch swatch-block" aria-hidden="true" />
        Blocked
      </span>
    </span>
  )
}

// The no-entry sign: a block. ring: a surface-colored ring, for when it sits on a bar or line
export function NoEntry({ cx, cy, r, ring = false }: { cx: number; cy: number; r: number; ring?: boolean }) {
  return (
    <g className="no-entry" aria-hidden="true">
      <circle cx={cx} cy={cy} r={r} className={ring ? 'ringed' : ''} />
      <rect x={cx - r * 0.6} y={cy - r * 0.18} width={r * 1.2} height={r * 0.36} />
    </g>
  )
}

// ---- Traffic at each switch: one row per switch, all on the same scale

const FACET_H = 30
const FACET_GAP = 8

export function TrafficFacets({ v }: { v: View }) {
  const { store, x, from, to, limit } = v
  const rows = switchRows(store)
  const until = Math.min(to, limit)
  let top = 0
  for (const r of rows) {
    const s = store.switches.get(r.dpid)
    if (!s) continue
    const end = lastAtOrBefore(s.t, until)
    for (let i = Math.max(0, firstAtOrAfter(s.t, from) - 1); i <= end; i++) if (s.pkts[i] > top) top = s.pkts[i]
  }
  const max = niceMax(top)
  const height = rows.length * (FACET_H + FACET_GAP)
  const [x0, x1] = x.range
  const valueAt = (dpid: number, t: number) => {
    const s = store.switches.get(dpid)
    const i = s ? lastAtOrBefore(s.t, t) : -1
    return s && i >= 0 && t - s.t[i] <= v.gap ? s.pkts[i] : Number.NaN
  }
  const tooltip = (t: number) => (
    <>
      <TipTime>{v.fmtT(t)}, packets/s</TipTime>
      {rows.map((r) => (
        <TipRow key={r.dpid} value={fmtInt(valueAt(r.dpid, t))} label={`${r.name}, ${r.note}`} />
      ))}
    </>
  )
  const table = (): TableData => {
    const core = store.switches.get(1)
    const times = core ? core.t.filter((t) => t >= from && t <= until) : []
    return {
      columns: ['Time', ...rows.map((r) => `${r.name} (${r.note})`)],
      rows: times.map((t) => [v.fmtT(t), ...rows.map((r) => fmtInt(valueAt(r.dpid, t)))]),
    }
  }
  return (
    <ChartCard
      title="Traffic at each switch"
      note={`packets/s received, all rows on one scale from 0 to ${fmtInt(max)}`}
      table={table}
    >
      <Plot
        {...plotProps(v, 'traffic', 'Packets per second received by each switch over time', height, tooltip)}
        overlay={rows.map((r, i) => {
          const y0 = i * (FACET_H + FACET_GAP)
          const s = store.switches.get(r.dpid)
          const last = s ? lastAtOrBefore(s.t, until) : -1
          const fresh = s && last >= 0 && until - s.t[last] <= v.gap
          return (
            <g key={r.dpid}>
              <text className="row-label" x={0} y={y0 + FACET_H / 2} dy="0.35em">
                <tspan className="row-name">{r.name}</tspan>
                <tspan className="row-note" dx={6}>
                  {r.note}
                </tspan>
              </text>
              {fresh && (
                <text className="end-value" x={x1 + 8} y={y0 + FACET_H / 2} dy="0.35em">
                  {fmtInt(s.pkts[last])}
                </text>
              )}
            </g>
          )
        })}
      >
        {rows.map((r, i) => {
          const s = store.switches.get(r.dpid)
          const y0 = i * (FACET_H + FACET_GAP)
          const y = linear([0, max], [y0 + FACET_H, y0 + 1])
          const line = s ? linePath(s.t, s.pkts, from, until, x, y, v.gap) : ''
          return (
            <g key={r.dpid}>
              <line className="baseline" x1={x0} x2={x1} y1={y0 + FACET_H + 0.5} y2={y0 + FACET_H + 0.5} />
              <line className="grid" x1={x0} x2={x1} y1={y0 + 0.5} y2={y0 + 0.5} />
              <path className="area" d={areaPath(line, y0 + FACET_H)} style={{ fill: SERIES_1 }} />
              <path className="series" d={line} style={{ stroke: SERIES_1 }} />
            </g>
          )
        })}
      </Plot>
    </ChartCard>
  )
}

// ---- What the detector saw at s1

export function DetectorChart({ v }: { v: View }) {
  const { store, x, from, to, limit } = v
  const height = 128
  const y = linear([0, 1], [height - 6, 8])
  const [x0, x1] = x.range
  const until = Math.min(to, limit)
  const verdicts = store.verdicts
  if (!verdicts.t.length) {
    return (
      <ChartCard title="What the detector sees at s1" table={() => ({ columns: ['Time', 'Attack probability', 'Anomaly score', 'Verdict'], rows: [] })}>
        <p className="empty">
          {store.mode === 'live'
            ? 'No verdicts yet. The detector judges s1 once its traffic is as busy as the quietest window it learned from.'
            : 'No detector ran in this run, so nothing raised an alarm.'}
        </p>
      </ChartCard>
    )
  }
  const cutoff = cutoffAt(store, until)
  const proba = linePath(verdicts.t, verdicts.proba, from, until, x, y, v.gap)
  const score = linePath(verdicts.t, verdicts.score, from, until, x, y, v.gap)
  const at = (t: number) => {
    const i = lastAtOrBefore(verdicts.t, t)
    return i >= 0 && t - verdicts.t[i] <= v.gap ? i : -1
  }
  const last = at(until)
  const tooltip = (t: number) => {
    const i = at(t)
    return (
      <>
        <TipTime>{v.fmtT(t)}</TipTime>
        {i < 0 ? (
          <TipRow value="No verdict" label="too quiet to judge" />
        ) : (
          <>
            <TipRow value={fmtProb(verdicts.proba[i])} label="attack probability" color={SERIES_1} />
            <TipRow value={fmtProb(verdicts.score[i])} label="anomaly score" color={SERIES_2} />
            <TipRow value={verdicts.alarm[i] ? 'Alarm' : verdicts.flag[i] ? 'Flagged' : 'Normal'} label="verdict" />
          </>
        )}
      </>
    )
  }
  const table = (): TableData => {
    const rows: (string | number)[][] = []
    for (let i = firstAtOrAfter(verdicts.t, from); i < verdicts.t.length && verdicts.t[i] <= until; i++) {
      rows.push([
        v.fmtT(verdicts.t[i]),
        fmtProb(verdicts.proba[i]),
        fmtProb(verdicts.score[i]),
        verdicts.alarm[i] ? 'alarm' : verdicts.flag[i] ? 'flagged' : 'normal',
      ])
    }
    return { columns: ['Time', 'Attack probability', 'Anomaly score', 'Verdict'], rows }
  }
  const reference = (value: number, name: string) => (
    <g key={name}>
      <line className="reference" x1={x0} x2={x1} y1={y(value)} y2={y(value)} />
      <text className="reference-label" x={x0 + 4} y={y(value) - 4}>
        {name} {fmtProb(value)}
      </text>
    </g>
  )
  return (
    <ChartCard
      title="What the detector sees at s1"
      note="a window is flagged when either line crosses its threshold, and two in a row make an alarm"
      legend={
        <Legend
          items={[
            { label: 'Attack probability (forest)', color: SERIES_1 },
            { label: 'Anomaly score', color: SERIES_2 },
          ]}
        />
      }
      table={table}
    >
      <Plot
        {...plotProps(v, 'detector', "The detector's attack probability and anomaly score at s1 over time", height, tooltip)}
        overlay={
          <>
            <text className="tick-label" x={GUTTER_LEFT - 8} y={y(1)} dy="0.35em" textAnchor="end">
              1
            </text>
            <text className="tick-label" x={GUTTER_LEFT - 8} y={y(0)} dy="0.35em" textAnchor="end">
              0
            </text>
            {last >= 0 && (
              <EndValues
                x={x1 + 8}
                values={[
                  { y: y(verdicts.proba[last]), text: fmtProb(verdicts.proba[last]), color: SERIES_1 },
                  { y: y(verdicts.score[last]), text: fmtProb(verdicts.score[last]), color: SERIES_2 },
                ]}
              />
            )}
          </>
        }
      >
        <line className="baseline" x1={x0} x2={x1} y1={y(0) + 0.5} y2={y(0) + 0.5} />
        <line className="grid" x1={x0} x2={x1} y1={y(1)} y2={y(1)} />
        <path className="series" d={proba} style={{ stroke: SERIES_1 }} />
        <path className="series" d={score} style={{ stroke: SERIES_2 }} />
        {reference(0.5, 'forest threshold')}
        {cutoff !== null && reference(cutoff, 'anomaly cutoff')}
      </Plot>
    </ChartCard>
  )
}

// Values at the right end of lines, nudged apart when they'd overlap, each after a short
// stroke of its line's color
function EndValues({ x, values }: { x: number; values: { y: number; text: string; color: string }[] }) {
  const placed = values.map((v, i) => ({ ...v, i })).sort((a, b) => a.y - b.y)
  for (let k = 1; k < placed.length; k++) placed[k].y = Math.max(placed[k].y, placed[k - 1].y + 13)
  return (
    <>
      {placed.map((v) => (
        <g key={v.i}>
          <line x1={x} x2={x + 9} y1={v.y} y2={v.y} style={{ stroke: v.color }} className="end-key" />
          <text className="end-value" x={x + 13} y={v.y} dy="0.35em">
            {v.text}
          </text>
        </g>
      ))}
    </>
  )
}

// ---- How many requests the normal clients got answered

const SMOOTH_S = 5

export function RequestsChart({ v }: { v: View }) {
  const { store, x, from, to, limit } = v
  const height = 96
  const y = linear([0, 1], [height - 6, 8])
  const [x0, x1] = x.range
  const until = Math.min(to, limit)
  if (!hasRequests(store)) {
    return (
      <ChartCard title="Requests answered" table={() => ({ columns: ['Time', 'Web', 'UDP'], rows: [] })}>
        <p className="empty">
          {store.mode === 'live'
            ? 'No scenario run is going on. Start one and its clients’ requests show up here.'
            : 'This run has no request logs.'}
        </p>
      </ChartCard>
    )
  }
  const web = answeredSeries(store, 'web', from - SMOOTH_S, until, SMOOTH_S)
  const udp = answeredSeries(store, 'udp', from - SMOOTH_S, until, SMOOTH_S)
  const webLine = linePath(web.t, web.share, from - 1, until, x, y, 1.5)
  const udpLine = linePath(udp.t, udp.share, from - 1, until, x, y, 1.5)
  const lastOf = (s: { t: number[]; share: number[] }) => {
    for (let i = s.t.length - 1; i >= 0 && s.t[i] > until - 3; i--) if (Number.isFinite(s.share[i])) return s.share[i]
    return Number.NaN
  }
  const share = (service: 'web' | 'udp', t: number) => {
    const { ok, all } = answered(store, service, t - SMOOTH_S, t)
    return { ok, all, share: all ? ok / all : Number.NaN }
  }
  const tooltip = (t: number) => {
    const w = share('web', t)
    const u = share('udp', t)
    return (
      <>
        <TipTime>{v.fmtT(t)}, over the {SMOOTH_S} s before</TipTime>
        <TipRow value={fmtPct(w.share)} label={`web, ${w.ok} of ${w.all}`} color={SERIES_1} />
        <TipRow value={fmtPct(u.share)} label={`UDP, ${u.ok} of ${u.all}`} color={SERIES_2} />
      </>
    )
  }
  const table = (): TableData => {
    const rows: (string | number)[][] = []
    for (let t = Math.ceil(from); t <= until; t++) {
      const w = share('web', t)
      const u = share('udp', t)
      rows.push([v.fmtT(t), `${fmtPct(w.share)} (${w.ok} of ${w.all})`, `${fmtPct(u.share)} (${u.ok} of ${u.all})`])
    }
    return { columns: ['Time', `Web, last ${SMOOTH_S} s`, `UDP, last ${SMOOTH_S} s`], rows }
  }
  const webLast = lastOf(web)
  const udpLast = lastOf(udp)
  return (
    <ChartCard
      title="Requests answered"
      note={`share of the normal clients' requests, over the last ${SMOOTH_S} s`}
      legend={
        <Legend
          items={[
            { label: 'Web (HTTP)', color: SERIES_1 },
            { label: 'UDP service', color: SERIES_2 },
          ]}
        />
      }
      table={table}
    >
      <Plot
        {...plotProps(v, 'requests', "The share of the normal clients' web and UDP requests answered over time", height, tooltip)}
        overlay={
          <>
            <text className="tick-label" x={GUTTER_LEFT - 8} y={y(1)} dy="0.35em" textAnchor="end">
              100%
            </text>
            <text className="tick-label" x={GUTTER_LEFT - 8} y={y(0)} dy="0.35em" textAnchor="end">
              0%
            </text>
            <EndValues
              x={x1 + 8}
              values={[
                ...(Number.isFinite(webLast) ? [{ y: y(webLast), text: fmtPct(webLast), color: SERIES_1 }] : []),
                ...(Number.isFinite(udpLast) ? [{ y: y(udpLast), text: fmtPct(udpLast), color: SERIES_2 }] : []),
              ]}
            />
          </>
        }
      >
        <line className="baseline" x1={x0} x2={x1} y1={y(0) + 0.5} y2={y(0) + 0.5} />
        <line className="grid" x1={x0} x2={x1} y1={y(1)} y2={y(1)} />
        <path className="series" d={webLine} style={{ stroke: SERIES_1 }} />
        <path className="series" d={udpLine} style={{ stroke: SERIES_2 }} />
      </Plot>
    </ChartCard>
  )
}

// ---- The time axis under the column

export function TimeAxis({ v }: { v: View }) {
  return (
    <svg className="time-axis" width={v.width} height={22} aria-hidden="true">
      {v.ticks.map((t) => (
        <text key={t} className="tick-label" x={v.x(t)} y={14} textAnchor="middle">
          {v.fmtT(t)}
        </text>
      ))}
    </svg>
  )
}
