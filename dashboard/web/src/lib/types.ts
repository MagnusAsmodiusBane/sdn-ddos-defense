// What the live service streams and the exporter writes (dashboard/api, dashboard/export_run.py).

export type Cell = number | string | null
export interface Table {
  columns: string[]
  rows: Cell[][]
}
export type TableName = 'features' | 'ports' | 'detections' | 'actions' | 'sessions'
export type Tables = Partial<Record<TableName, Table>>

export interface ModelInfo {
  path: string
  cutoff: number | null
  about: Record<string, string | number | boolean> | null
}

export interface TopoNode {
  id: string
  kind: 'host' | 'switch' | 'server'
  dpid?: number
  role?: 'core' | 'servers' | 'access'
  ip?: string
  switch?: string
  port?: number
}
export interface TopoLink {
  id: string
  a: string
  b: string
  dpid: number // the switch and port whose counters give the link's packets
  port: number
  mbps?: number
}
export interface Topology {
  nodes: TopoNode[]
  links: TopoLink[]
}

// The controller's settings when it started (the sessions table)
export interface Settings {
  time: number
  poll: number
  model: string | null
  switch: number
  respond: string | null
  rise: number
  protect: string | null
  packet_in_cap: number
  usual_polls: number | null
}

export interface ScenarioEvent {
  start: number
  end: number
  attack?: 'syn' | 'udp' | 'icmp'
  from?: string[]
  target?: string
  rate?: number
  spoof?: string
  size?: number
  flash_crowd?: { hosts: string[]; rate: number; ramp?: number }
}
export interface Scenario {
  name: string
  duration: number
  seed: number
  syn_cookies?: boolean
  events?: ScenarioEvent[]
}
export interface Stretch {
  start: number
  end: number
  label: string
  tag: string
}

export type Service = 'web' | 'udp'

// One exported run (dashboard/export_run.py): times are seconds from the run's start
export interface RunFile {
  format: number
  name: string
  title: string
  scenario: Scenario
  start_time: number
  duration: number
  git: { commit: string | null; uncommitted_changes: boolean | null } | null
  failed_processes: string[]
  settings: Settings | null
  defense: string
  defense_detail: string
  model: ModelInfo | null
  topology: Topology
  tables: Tables
  stretches: Stretch[]
  requests: Record<Service, [number, number][]> // [answered, sent] per second
}

// One line of runs/index.json
export interface RunEntry {
  file: string
  name: string
  title: string
  scenario: string
  seed: number
  duration: number
  defense: string
  recorded: string
  bytes: number
}
