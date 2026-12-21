// The lab network at the moment shown: each link as wide as its traffic, the scenario's attack
// traffic in red up to where a block drops it, and a no-entry sign at each blocked host's port.
import { type ReactNode, useRef, useState } from 'react'
import { answered, type Picture } from '../lib/derive'
import { fmtInt, fmtPct, whatText } from '../lib/format'
import type { RunStore } from '../lib/store'
import type { TopoLink, TopoNode } from '../lib/types'
import { NoEntry } from './Charts'
import { linkWidth } from './geometry'

const W = 624
const H = 412
const HOST_X = 82
const HOST_R = 12
const ACCESS_X = 206
const CORE_X = 334
const SERVER_SWITCH_X = 452
const SERVER_X = 548
const SWITCH_W = 44
const SWITCH_H = 28
const CORE_W = 52
const SERVER_W = 80
const SERVER_H = 38

interface Spot {
  x: number
  y: number
  node: TopoNode
}

// Where each node goes: hosts in a column by access switch, the traffic flowing left to right
function layout(nodes: TopoNode[]): Map<string, Spot> {
  const spots = new Map<string, Spot>()
  const access = nodes.filter((n) => n.role === 'access').sort((a, b) => (a.dpid ?? 0) - (b.dpid ?? 0))
  const pitch = (H - 64) / Math.max(1, access.length)
  const middle = 38 + (pitch * access.length) / 2
  access.forEach((sw, i) => {
    const cy = 38 + pitch * (i + 0.5)
    spots.set(sw.id, { x: ACCESS_X, y: cy, node: sw })
    const hosts = nodes.filter((n) => n.switch === sw.id).sort((a, b) => (a.port ?? 0) - (b.port ?? 0))
    hosts.forEach((h, j) => spots.set(h.id, { x: HOST_X, y: cy + (j - (hosts.length - 1) / 2) * 27, node: h }))
  })
  const servers = nodes.filter((n) => n.kind === 'server')
  for (const n of nodes) {
    if (n.role === 'core') spots.set(n.id, { x: CORE_X, y: middle, node: n })
    if (n.role === 'servers') spots.set(n.id, { x: SERVER_SWITCH_X, y: middle, node: n })
  }
  servers.forEach((s, i) => spots.set(s.id, { x: SERVER_X, y: middle + (i - (servers.length - 1) / 2) * 92, node: s }))
  return spots
}

function halfWidth(node: TopoNode): number {
  if (node.kind === 'host') return HOST_R
  if (node.kind === 'server') return SERVER_W / 2
  return (node.role === 'core' ? CORE_W : SWITCH_W) / 2
}

const ELBOW_X = 150 // a host's link runs level from the host to here, then turns into its switch

// The link from its left end to its right end, the way the attack traffic flows
function ends(link: TopoLink, spots: Map<string, Spot>) {
  const [p, q] = [spots.get(link.a)!, spots.get(link.b)!].sort((m, n) => m.x - n.x)
  return { x1: p.x + halfWidth(p.node), y1: p.y, x2: q.x - halfWidth(q.node), y2: q.y, host: p.node.kind === 'host' }
}

function linkPath(e: ReturnType<typeof ends>): string {
  return e.host ? `M${e.x1},${e.y1}H${ELBOW_X}L${e.x2},${e.y2}` : `M${e.x1},${e.y1}L${e.x2},${e.y2}`
}

interface Hover {
  x: number
  y: number
  width: number
  body: ReactNode
}

export function TopologyView({ store, pic, now }: { store: RunStore; pic: Picture; now: number }) {
  const spots = layout(store.topology.nodes)
  const box = useRef<HTMLDivElement>(null)
  const [hover, setHover] = useState<{ id: string; x: number; y: number; width: number } | null>(null)
  if (!spots.size) return <div className="topology empty-topology">Waiting for the lab map</div>
  const point = (e: React.PointerEvent, id: string) => {
    const r = box.current!.getBoundingClientRect()
    setHover({ id, x: e.clientX - r.left, y: e.clientY - r.top, width: r.width })
  }
  const focus = (id: string, spot: { x: number; y: number }) => {
    const r = box.current!.getBoundingClientRect()
    setHover({ id, x: (spot.x / W) * r.width, y: (spot.y / H) * r.height, width: r.width })
  }
  const pointer = (id: string) => ({
    onPointerEnter: (e: React.PointerEvent) => point(e, id),
    onPointerMove: (e: React.PointerEvent) => point(e, id),
    onPointerLeave: () => setHover(null),
  })
  // Nodes can be reached with the keyboard too; links only with the pointer
  const handlers = (id: string, spot: { x: number; y: number }) => ({
    ...pointer(id),
    onFocus: () => focus(id, spot),
    onBlur: () => setHover(null),
    tabIndex: 0,
  })
  const served = (name: string) => {
    const service = name === 'web' ? 'web' : name === 'udpsvc' ? 'udp' : null
    if (!service) return null
    const { ok, all } = answered(store, service, now - 10, now)
    return all ? ok / all : null
  }
  const describe = (id: string): ReactNode => {
    const link = store.topology.links.find((l) => l.id === id)
    if (link) {
      const s = pic.links.get(id)!
      const [a, b] = [link.a, link.b]
      return (
        <>
          <div className="tip-time">
            {a} to {b}
            {link.mbps ? `, a ${link.mbps} Mbps link` : ''}
          </div>
          <div className="tip-row"><strong>{fmtInt(s.rx)}</strong><span>packets/s into s{link.dpid} at port {link.port}</span></div>
          <div className="tip-row"><strong>{fmtInt(s.tx)}</strong><span>packets/s out of it</span></div>
          {s.attack && <div className="tip-note">Carrying attack traffic, as the scenario says</div>}
        </>
      )
    }
    const node = store.topology.nodes.find((n) => n.id === id)!
    if (node.kind === 'switch') {
      const series = store.switches.get(node.dpid ?? 0)
      const i = series ? series.t.findLastIndex((t) => t <= now) : -1
      return (
        <>
          <div className="tip-time">
            {node.id}, the {node.role === 'core' ? 'core switch' : node.role === 'servers' ? "servers' switch" : 'access switch'}
          </div>
          {i >= 0 && (
            <>
              <div className="tip-row"><strong>{fmtInt(series!.pkts[i])}</strong><span>packets/s received</span></div>
              <div className="tip-row"><strong>{fmtInt(series!.rules[i])}</strong><span>forwarding rules</span></div>
              <div className="tip-row"><strong>{fmtInt(series!.packetIns[i])}</strong><span>packets/s with no rule</span></div>
            </>
          )}
          {node.role === 'core' && <div className="tip-note">The detector judges this switch's traffic</div>}
        </>
      )
    }
    const h = pic.hosts.get(id)
    const share = served(id)
    return (
      <>
        <div className="tip-time">
          {node.id}, {node.ip} on {node.switch} port {node.port}
        </div>
        <div className="tip-row"><strong>{fmtInt(h?.sent ?? 0)}</strong><span>packets/s sent</span></div>
        {share !== null && <div className="tip-row"><strong>{fmtPct(share)}</strong><span>of requests answered, last 10 s</span></div>}
        {h?.attacking.map((a) => (
          <div key={a.id} className="tip-note">Attacking: {a.name} on {a.target}, as the scenario says</div>
        ))}
        {h?.blocked.map((b) => (
          <div key={b.key} className="tip-note">
            Blocked at {node.switch} port {b.port}: {whatText(b.what, store.topology)} dropped
          </div>
        ))}
      </>
    )
  }
  const hovered: Hover | null = hover && { ...hover, body: describe(hover.id) }
  const core = store.topology.nodes.find((n) => n.role === 'core')
  return (
    <div className="topology" ref={box}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="The lab network: twelve hosts on three access switches, a core switch, and a switch for the two servers">
        <text className="col-label" x={4} y={20}>
          packets/s sent
        </text>
        {store.topology.links.map((l) => {
          const e = ends(l, spots)
          const s = pic.links.get(l.id)
          return <path key={l.id} className="link" d={linkPath(e)} strokeWidth={linkWidth(s?.total ?? 0)} />
        })}
        {store.topology.links.map((l) => {
          const s = pic.links.get(l.id)
          if (!s?.attack) return null
          return <path key={`attack-${l.id}`} className="attack-flow" d={linkPath(ends(l, spots))} strokeWidth={Math.max(3, linkWidth(s.total))} />
        })}
        {store.topology.links
          .filter((l) => l.mbps)
          .map((l) => {
            const e = ends(l, spots)
            return (
              <text key={`mbps-${l.id}`} className="link-label" x={(e.x1 + e.x2) / 2} y={e.y1 - 12} textAnchor="middle">
                {l.mbps} Mbps
              </text>
            )
          })}
        {/* Hover targets for links, wider than the lines */}
        {store.topology.links.map((l) => {
          const e = ends(l, spots)
          return (
            <path
              key={`hit-${l.id}`}
              className="hit-line"
              d={linkPath(e)}
              {...pointer(l.id)}
            />
          )
        })}
        {[...spots.values()].map(({ x, y, node }) => {
          const h = pic.hosts.get(node.id)
          const label = `${node.id}${node.ip ? `, ${node.ip}` : ''}`
          if (node.kind === 'host') {
            const attacking = (h?.attacking.length ?? 0) > 0
            const loud = attacking || (h?.blocked.length ?? 0) > 0
            return (
              <g key={node.id} className="node" {...handlers(node.id, { x, y })} aria-label={label}>
                <text className={`host-rate${loud ? ' loud' : ''}`} x={x - HOST_R - 10} y={y} dy="0.35em" textAnchor="end">
                  {fmtInt(h?.sent ?? 0)}
                </text>
                <circle className={`host${attacking ? ' attacking' : ''}`} cx={x} cy={y} r={HOST_R} />
                <text className="node-name host-name" x={x} y={y} dy="0.35em" textAnchor="middle">
                  {node.id}
                </text>
                <circle className="hit-node" cx={x} cy={y} r={HOST_R + 5} />
              </g>
            )
          }
          if (node.kind === 'server') {
            const share = served(node.id)
            const level = share === null ? null : share >= 0.95 ? 'good' : share >= 0.8 ? 'warning' : 'critical'
            return (
              <g key={node.id} className="node" {...handlers(node.id, { x, y })} aria-label={label}>
                <rect className="server" x={x - SERVER_W / 2} y={y - SERVER_H / 2} width={SERVER_W} height={SERVER_H} rx={4} />
                <text className="node-name" x={x} y={y - 6} dy="0.35em" textAnchor="middle">
                  {node.id}
                </text>
                <text className="node-ip" x={x} y={y + 9} dy="0.35em" textAnchor="middle">
                  {node.ip}
                </text>
                {level && (
                  <g transform={`translate(${x}, ${y + SERVER_H / 2 + 14})`}>
                    <StatusIcon level={level} x={-36} y={0} />
                    <text className="health" x={-26} y={0} dy="0.35em">
                      {fmtPct(share!)} answered
                    </text>
                  </g>
                )}
              </g>
            )
          }
          const w = node.role === 'core' ? CORE_W : SWITCH_W
          const alarmed = node.id === core?.id && pic.alarm !== null
          return (
            <g key={node.id} className="node" {...handlers(node.id, { x, y })} aria-label={label}>
              <rect className={`switch${alarmed ? ' alarmed' : ''}`} x={x - w / 2} y={y - SWITCH_H / 2} width={w} height={SWITCH_H} rx={4} />
              <text className="node-name switch-name" x={x} y={y} dy="0.35em" textAnchor="middle">
                {node.id}
              </text>
              {node.role === 'core' &&
                (alarmed ? (
                  <g transform={`translate(${x}, ${y + SWITCH_H / 2 + 14})`}>
                    <StatusIcon level="critical-alarm" x={-22} y={0} />
                    <text className="caption" x={-12} y={0} dy="0.35em">
                      alarm
                    </text>
                  </g>
                ) : (
                  <text className="caption" x={x} y={y + SWITCH_H / 2 + 14} dy="0.35em" textAnchor="middle">
                    core
                  </text>
                ))}
            </g>
          )
        })}
        {pic.blocks.map((b) => {
          const host = store.topology.nodes.find((n) => n.ip === b.ip)
          const link = store.topology.links.find((l) => l.a === host?.id)
          if (!link) return null
          const e = ends(link, spots)
          return <NoEntry key={b.key} cx={ELBOW_X - 12} cy={e.y1} r={8} ring /> // on the host's own link
        })}
      </svg>
      {hovered && (
        <div className="tooltip" role="status" style={{ left: Math.min(hovered.x + 14, hovered.width - 250), top: hovered.y + 14 }}>
          {hovered.body}
        </div>
      )}
      <TopologyLegend scenario={store.scenarios.length > 0} />
    </div>
  )
}

export function StatusIcon({ level, x, y }: { level: string; x: number; y: number }) {
  if (level === 'good') {
    return (
      <g className="status-icon good" transform={`translate(${x}, ${y})`} aria-hidden="true">
        <circle r={6} />
        <path d="M-3,0.2 L-0.8,2.4 L3.2,-2" />
      </g>
    )
  }
  if (level === 'warning') {
    return (
      <g className="status-icon warning" transform={`translate(${x}, ${y})`} aria-hidden="true">
        <path className="shape" d="M0,-6.5 L6.5,5.5 L-6.5,5.5 Z" />
        <path d="M0,-2.5 L0,1.5 M0,3.4 L0,3.6" />
      </g>
    )
  }
  if (level === 'critical-alarm') {
    return (
      <g className="status-icon critical" transform={`translate(${x}, ${y})`} aria-hidden="true">
        <path className="shape" d="M0,-6.5 L6.5,5.5 L-6.5,5.5 Z" />
        <path d="M0,-2.5 L0,1.5 M0,3.4 L0,3.6" />
      </g>
    )
  }
  return (
    <g className="status-icon critical" transform={`translate(${x}, ${y})`} aria-hidden="true">
      <circle r={6} />
      <path d="M-2.4,-2.4 L2.4,2.4 M2.4,-2.4 L-2.4,2.4" />
    </g>
  )
}

function TopologyLegend({ scenario }: { scenario: boolean }) {
  return (
    <div className="topology-legend">
      {scenario && (
        <span className="legend-item">
          <svg width="26" height="10" aria-hidden="true">
            <line className="attack-flow still" x1="1" x2="25" y1="5" y2="5" strokeWidth={4} />
          </svg>
          Attack traffic, as the scenario says
        </span>
      )}
      <span className="legend-item">
        <svg width="18" height="18" aria-hidden="true">
          <NoEntry cx={9} cy={9} r={7} />
        </svg>
        Blocked at its own switch port
      </span>
      <span className="legend-item">
        <svg width="40" height="14" aria-hidden="true">
          {[0, 50, 4000].map((r, i) => (
            <line key={r} className="link" x1={2 + i * 13} x2={12 + i * 13} y1="7" y2="7" strokeWidth={linkWidth(r)} />
          ))}
        </svg>
        Line width: packets/s
      </span>
    </div>
  )
}
