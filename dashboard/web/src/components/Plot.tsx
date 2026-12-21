// The pieces every time chart on the right shares: the card with its title and table view,
// and the plot with its gridlines, cursor, crosshair and tooltip.
import { type ReactNode, useId, useState } from 'react'
import type { Linear } from '../lib/scale'

export const GUTTER_LEFT = 92 // room for row and tick labels
export const GUTTER_RIGHT = 60 // room for the values at the lines' ends

export interface TableData {
  columns: string[]
  rows: (string | number)[][]
}

export function ChartCard(props: {
  title: string
  note?: ReactNode
  legend?: ReactNode
  table: () => TableData
  children: ReactNode
}) {
  const [asTable, setAsTable] = useState(false)
  return (
    <figure className="card">
      <figcaption className="card-head">
        <span className="card-title">{props.title}</span>
        {props.note && <span className="card-note">{props.note}</span>}
        <span className="card-legend">{props.legend}</span>
        <button type="button" className="text-button" aria-pressed={asTable} onClick={() => setAsTable((v) => !v)}>
          {asTable ? 'Show chart' : 'Show table'}
        </button>
      </figcaption>
      {asTable ? <TableView {...props.table()} /> : props.children}
    </figure>
  )
}

export function TableView({ columns, rows }: TableData) {
  return (
    <div className="table-wrap" tabIndex={0}>
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c} scope="col">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length}>Nothing in the time shown.</td>
            </tr>
          ) : (
            rows.map((row, i) => (
              <tr key={i}>
                {row.map((cell, j) => (
                  <td key={j} className={typeof cell === 'number' || /^[\d.,:−%-]+$/.test(String(cell)) ? 'num' : ''}>
                    {cell}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  )
}

// A short stroke of a series' color, the key for a line in legends and tooltips
export function LineKey({ color }: { color: string }) {
  return <span className="line-key" style={{ background: color }} aria-hidden="true" />
}

export function Legend({ items }: { items: { label: string; color: string }[] }) {
  return (
    <span className="legend">
      {items.map((i) => (
        <span key={i.label} className="legend-item">
          <LineKey color={i.color} />
          {i.label}
        </span>
      ))}
    </span>
  )
}

export function TipTime({ children }: { children: ReactNode }) {
  return <div className="tip-time">{children}</div>
}

export function TipRow({ value, label, color }: { value: ReactNode; label: ReactNode; color?: string }) {
  return (
    <div className="tip-row">
      {color ? <LineKey color={color} /> : <span className="line-key blank" aria-hidden="true" />}
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  )
}

export interface Hover {
  t: number
  chart: string // the chart the pointer or focus is on: only it shows a tooltip
}

export interface PlotProps {
  id: string
  label: string // what the chart shows, for screen readers
  width: number
  height: number
  x: Linear
  ticks: number[]
  hover: Hover | null // every chart draws the crosshair at the same time
  onHover: (h: Hover | null) => void
  snap: (t: number) => number // the nearest time with data, where the crosshair lands
  step: number // how far the arrow keys move the crosshair, in seconds
  cursor: number | null // the replay's position, when it isn't the right edge
  tooltip: (t: number) => ReactNode
  children: ReactNode // the marks, kept inside the plot
  overlay?: ReactNode // labels that may sit in the gutters
}

export function Plot(p: PlotProps) {
  const [x0, x1] = p.x.range
  const at = (t: number) => p.onHover({ t: p.snap(Math.min(Math.max(t, p.x.domain[0]), p.x.domain[1])), chart: p.id })
  const onMove = (e: React.PointerEvent<SVGRectElement>) => {
    const box = e.currentTarget.ownerSVGElement!.getBoundingClientRect()
    at(p.x.invert(e.clientX - box.left))
  }
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') return p.onHover(null)
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
    e.preventDefault()
    at((p.hover?.t ?? p.x.domain[1]) + (e.key === 'ArrowLeft' ? -p.step : p.step))
  }
  const hx = p.hover === null ? null : p.x(p.hover.t)
  const showing = hx !== null && hx >= x0 - 0.5 && hx <= x1 + 0.5
  const tip = showing && p.hover!.chart === p.id ? p.tooltip(p.hover!.t) : null
  const clip = useId()
  return (
    <div className="plot" style={{ height: p.height }}>
      <svg width={p.width} height={p.height} role="img" aria-label={p.label}>
        <clipPath id={clip}>
          <rect x={x0} y={-4} width={Math.max(0, x1 - x0)} height={p.height + 8} />
        </clipPath>
        {p.ticks.map((t) => (
          <line key={t} className="grid" x1={p.x(t)} x2={p.x(t)} y1={0} y2={p.height} />
        ))}
        <g clipPath={`url(#${clip})`}>{p.children}</g>
        {p.overlay}
        {p.cursor !== null && p.cursor >= p.x.domain[0] && p.cursor <= p.x.domain[1] && (
          <line className="cursor" x1={p.x(p.cursor)} x2={p.x(p.cursor)} y1={0} y2={p.height} />
        )}
        {showing && <line className="crosshair" x1={hx} x2={hx} y1={0} y2={p.height} />}
        <rect
          className="hit"
          x={x0 - 6}
          y={0}
          width={x1 - x0 + 12}
          height={p.height}
          tabIndex={0}
          aria-label={`${p.label}. Arrow keys move through time.`}
          onPointerMove={onMove}
          onPointerDown={onMove}
          onPointerLeave={() => p.onHover(null)}
          onFocus={() => p.hover === null && at(p.x.domain[1])}
          onBlur={() => p.onHover(null)}
          onKeyDown={onKey}
        />
      </svg>
      {tip && (
        <div
          className="tooltip"
          role="status"
          style={hx! > p.width * 0.6 ? { right: p.width - hx! + 10 } : { left: hx! + 10 }}
        >
          {tip}
        </div>
      )}
    </div>
  )
}
