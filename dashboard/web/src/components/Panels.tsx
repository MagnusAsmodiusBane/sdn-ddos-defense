// The page's header, playback controls, status, figures and event log.
import { type ReactNode, useRef } from 'react'
import { answered, type Derived, type Happening, lastAtOrBefore, type LogEntry, type Status, staleAfter } from '../lib/derive'
import { defenseOf, fmtInt, fmtPct } from '../lib/format'
import type { RunStore } from '../lib/store'
import type { RunEntry } from '../lib/types'
import type { FeedState, Playback, Source, Theme } from '../hooks'
import { NoEntry } from './Charts'
import { StatusIcon } from './Topology'

export function Header(props: {
  source: Source | null
  live: boolean
  runs: RunEntry[]
  onSource: (s: Source) => void
  theme: Theme
  onTheme: (t: Theme) => void
}) {
  const value = props.source?.kind === 'live' ? 'live' : (props.source?.entry.file ?? '')
  return (
    <header className="top">
      <div className="title-block">
        <h1>SDN DDoS defense</h1>
        <p className="lede">
          A Mininet lab network under attack. An online learner at the core switch raises the alarm, and the
          controller drops the attacker’s traffic at its own switch port.
        </p>
      </div>
      <div className="top-controls">
        <label className="picker">
          <span>Showing</span>
          <select
            value={value}
            onChange={(e) => {
              const v = e.target.value
              if (v === 'live') props.onSource({ kind: 'live' })
              else {
                const entry = props.runs.find((r) => r.file === v)
                if (entry) props.onSource({ kind: 'replay', entry })
              }
            }}
          >
            {props.live && <option value="live">Live from the controller</option>}
            {props.runs.map((r) => (
              <option key={r.file} value={r.file}>
                {r.title}
              </option>
            ))}
            {!props.live && !props.runs.length && <option value="">No recorded runs yet</option>}
          </select>
        </label>
        <button
          type="button"
          className="icon-button"
          onClick={() => props.onTheme(props.theme === 'dark' ? 'light' : 'dark')}
          aria-label={props.theme === 'dark' ? 'Switch to the light theme' : 'Switch to the dark theme'}
          title={props.theme === 'dark' ? 'Light theme' : 'Dark theme'}
        >
          {props.theme === 'dark' ? (
            <svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true">
              <circle r="3.6" className="icon-fill" />
              {[0, 45, 90, 135, 180, 225, 270, 315].map((a) => (
                <line key={a} x1="0" y1="-5.6" x2="0" y2="-7.6" transform={`rotate(${a})`} className="icon-stroke" />
              ))}
            </svg>
          ) : (
            <svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true">
              <path d="M3.5,-6.5 A7,7 0 1 0 6.8,2.8 A5.5,5.5 0 1 1 3.5,-6.5 Z" className="icon-fill" />
            </svg>
          )}
        </button>
      </div>
    </header>
  )
}

const SPEEDS = [1, 4, 16]

export function Transport(props: {
  store: RunStore
  d: Derived
  play: Playback
  fmtT: (t: number) => string
}) {
  const { store, d, play } = props
  const duration = store.duration ?? 0
  const chapters = d.happenings
  return (
    <div className="transport">
      <div className="transport-row">
        <button
          type="button"
          className="play-button"
          onClick={() => {
            if (!play.playing && play.now >= duration - 0.01) play.setNow(0)
            play.setPlaying(!play.playing)
          }}
          aria-label={play.playing ? 'Pause' : 'Play'}
        >
          {play.playing ? (
            <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
              <rect x="2" y="1" width="3.5" height="12" rx="1" />
              <rect x="8.5" y="1" width="3.5" height="12" rx="1" />
            </svg>
          ) : (
            <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
              <path d="M3,1.2 L12.5,7 L3,12.8 Z" />
            </svg>
          )}
          <span>{play.playing ? 'Pause' : 'Play'}</span>
        </button>
        <div className="segmented" role="group" aria-label="Playback speed">
          {SPEEDS.map((s) => (
            <button key={s} type="button" aria-pressed={play.speed === s} onClick={() => play.setSpeed(s)}>
              {s}×
            </button>
          ))}
        </div>
        <Scrubber store={store} d={d} play={play} fmtT={props.fmtT} />
        <span className="clock">
          <strong>{props.fmtT(play.now)}</strong> of {props.fmtT(duration)}
        </span>
      </div>
      {chapters.length > 0 && (
        <div className="chapters">
          <span className="chapters-label">Jump to</span>
          {chapters.map((h) => (
            <button
              key={h.id}
              type="button"
              className={`chip chip-${h.kind}`}
              onClick={() => play.setNow(Math.max(0, h.start - 10))}
            >
              {chapterName(h)} <span className="chip-time">{props.fmtT(h.start)}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function chapterName(h: Happening): string {
  if (h.kind === 'crowd') return 'Flash crowd'
  return h.hosts.length >= 4 ? `${h.name}, ${h.hosts.length} hosts` : h.name
}

// The run's timeline: drag or use the arrow keys to move through it. Above the track, the
// scenario's attacks; below, the alarm.
function Scrubber({ store, d, play, fmtT }: { store: RunStore; d: Derived; play: Playback; fmtT: (t: number) => string }) {
  const track = useRef<HTMLDivElement>(null)
  const duration = Math.max(store.duration ?? 1, 1)
  const pct = (t: number) => `${(100 * Math.min(Math.max(t, 0), duration)) / duration}%`
  const seek = (e: React.PointerEvent) => {
    const r = track.current!.getBoundingClientRect()
    play.setNow(((e.clientX - r.left) / r.width) * duration)
  }
  return (
    <div
      className="scrubber"
      ref={track}
      role="slider"
      tabIndex={0}
      aria-label="Time in the run"
      aria-valuemin={0}
      aria-valuemax={Math.round(duration)}
      aria-valuenow={Math.round(play.now)}
      aria-valuetext={fmtT(play.now)}
      onPointerDown={(e) => {
        e.currentTarget.setPointerCapture(e.pointerId)
        seek(e)
      }}
      onPointerMove={(e) => e.buttons === 1 && seek(e)}
      onKeyDown={(e) => {
        const steps: Record<string, number> = { ArrowLeft: -1, ArrowRight: 1, PageDown: -10, PageUp: 10 }
        if (e.key in steps) play.setNow(play.now + steps[e.key])
        else if (e.key === 'Home') play.setNow(0)
        else if (e.key === 'End') play.setNow(duration)
        else if (e.key === ' ') play.setPlaying(!play.playing)
        else return
        e.preventDefault()
      }}
    >
      {d.happenings.map((h) => (
        <span
          key={h.id}
          className={`scrub-mark scrub-${h.kind}`}
          style={{ left: pct(h.start), width: `calc(${pct(h.end)} - ${pct(h.start)})` }}
        />
      ))}
      <span className="scrub-track" />
      <span className="scrub-played" style={{ width: pct(play.now) }} />
      {d.alarms.map((a) => (
        <span
          key={a.start}
          className="scrub-mark scrub-alarm"
          style={{ left: pct(a.start), width: `calc(${pct(a.end ?? duration)} - ${pct(a.start)})` }}
        />
      ))}
      <span className="scrub-thumb" style={{ left: pct(play.now) }} />
    </div>
  )
}

export function LiveBar(props: { store: RunStore; play: Playback; state: FeedState; fmtT: (t: number) => string }) {
  const { play, state, store } = props
  const message: Record<string, [string, string]> = {
    connecting: ['waiting', 'Connecting to the dashboard service'],
    waiting: ['waiting', 'Waiting for the controller to create its database'],
    reconnecting: ['warning', 'Lost the connection to the dashboard service: trying again'],
    live: ['good', 'Showing the controller’s rows as it writes them'],
  }
  const [level, text] = message[state] ?? message.connecting
  return (
    <div className="transport live-bar">
      <span className={`live-dot ${level}`} aria-hidden="true" />
      <span className="live-text">
        <strong>{state === 'live' ? 'Live' : state === 'reconnecting' ? 'Reconnecting' : 'Not live yet'}</strong> {text}
      </span>
      {Number.isFinite(store.latest) && (
        <>
          <span className="clock">
            {play.following ? 'Latest row' : 'Paused at'} <strong>{props.fmtT(play.now)}</strong>
          </span>
          <button type="button" className="text-button strong" onClick={() => play.setFollowing(!play.following)}>
            {play.following ? 'Pause the view' : 'Follow live'}
          </button>
        </>
      )}
    </div>
  )
}

export function AboutRun({ store }: { store: RunStore }) {
  if (store.mode === 'live') {
    const latest = store.sessions[store.sessions.length - 1] ?? null
    const { name, detail } = defenseOf(latest, store.topology)
    return (
      <p className="about-run">
        {latest ? (
          <>
            <strong>{name}.</strong> {detail}
          </>
        ) : (
          'The controller hasn’t said how it’s set up yet.'
        )}
      </p>
    )
  }
  const run = store.run!
  const when = new Date(run.start_time * 1000).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })
  const commit = run.git?.commit ? ` from commit ${run.git.commit}${run.git.uncommitted_changes ? ' with uncommitted changes' : ''}` : ''
  return (
    <p className="about-run">
      <strong>{run.defense}.</strong> {run.defense_detail} The {run.scenario.name} scenario, seed {run.scenario.seed},
      recorded {when}
      {commit}.
    </p>
  )
}

export function StatusLine({ status }: { status: Status }) {
  const icon: Record<Status['level'], ReactNode> = {
    blocking: <NoEntry cx={13} cy={13} r={11} />,
    holding: <NoEntry cx={13} cy={13} r={11} />,
    alarm: <StatusIcon level="critical-alarm" x={13} y={14} />,
    quiet: <StatusIcon level="good" x={13} y={13} />,
    unjudged: <circle cx={13} cy={13} r={7} className="idle-icon" />,
    waiting: <circle cx={13} cy={13} r={7} className="idle-icon" />,
    off: <circle cx={13} cy={13} r={7} className="idle-icon" />,
  }
  return (
    <div className={`status status-${status.level}`}>
      <h2 className="status-title" aria-live="polite">
        <svg width="26" height="26" viewBox="0 0 26 26" className={status.level === 'alarm' ? 'big-icon' : ''} aria-hidden="true">
          {icon[status.level]}
        </svg>
        {status.title}
      </h2>
      <p className="status-detail">{status.detail}</p>
      {status.truth && <p className="status-truth">{status.truth}</p>}
    </div>
  )
}

// The figures under the map, at the moment shown
export function Tiles({ store, now }: { store: RunStore; now: number }) {
  const share = (service: 'web' | 'udp') => {
    const { ok, all } = answered(store, service, now - 10, now)
    return all ? ok / all : Number.NaN
  }
  let rules = Number.NaN
  let cpu = Number.NaN
  for (const [dpid, s] of store.switches) {
    const i = lastAtOrBefore(s.t, now)
    if (i < 0 || now - s.t[i] > staleAfter(store, now)) continue
    rules = (Number.isNaN(rules) ? 0 : rules) + s.rules[i]
    if (dpid === 1) cpu = s.cpu[i]
  }
  const noRequests = store.requests.web.size === 0 && store.requests.udp.size === 0
  return (
    <dl className="tiles">
      <Tile label="Web requests answered" value={fmtPct(share('web'))} sub={noRequests ? 'no request logs' : 'last 10 s'} />
      <Tile label="UDP requests answered" value={fmtPct(share('udp'))} sub={noRequests ? 'no request logs' : 'last 10 s'} />
      <Tile label="Rules on the switches" value={fmtInt(rules)} sub="forwarding rules, all five" />
      <Tile label="Controller CPU" value={fmtPct(cpu)} sub="of one core" />
    </dl>
  )
}

function Tile({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="tile">
      <dt>{label}</dt>
      <dd>
        <span className="tile-value">{value}</span>
        <span className="tile-sub">{sub}</span>
      </dd>
    </div>
  )
}

const LOG_ICONS: Record<LogEntry['kind'], string> = {
  attack: 'attack',
  'attack-end': 'end',
  crowd: 'crowd',
  'crowd-end': 'end',
  alarm: 'alarm',
  'alarm-end': 'end',
  block: 'block',
  unblock: 'unblock',
  session: 'session',
}

export function EventLog(props: {
  log: LogEntry[]
  now: number
  fmtT: (t: number) => string
  onJump: ((t: number) => void) | null
}) {
  const shown = props.log.filter((e) => e.t <= props.now + 1e-6).reverse()
  return (
    <section className="event-log" aria-labelledby="log-title">
      <h2 id="log-title" className="section-title">
        Event log <span className="card-note">newest first, up to the moment shown</span>
      </h2>
      {shown.length === 0 ? (
        <p className="empty">Nothing has happened yet.</p>
      ) : (
        <ol className="log">
          {shown.slice(0, 200).map((e, i) => (
            <li key={`${e.t}-${e.kind}-${i}`} className={`log-entry log-${LOG_ICONS[e.kind]}`}>
              {props.onJump ? (
                <button type="button" className="log-time" onClick={() => props.onJump!(e.t)} title="Show this moment">
                  {props.fmtT(e.t)}
                </button>
              ) : (
                <span className="log-time">{props.fmtT(e.t)}</span>
              )}
              <span className="log-mark" aria-hidden="true">
                <LogMark kind={LOG_ICONS[e.kind]} />
              </span>
              <span className="log-text">
                <strong>{e.title}</strong>
                {e.detail && <span> {e.detail}</span>}
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}

function LogMark({ kind }: { kind: string }) {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16">
      {kind === 'block' && <NoEntry cx={8} cy={8} r={6.5} />}
      {kind === 'alarm' && <StatusIcon level="critical-alarm" x={8} y={8.5} />}
      {kind === 'unblock' && <StatusIcon level="good" x={8} y={8} />}
      {kind === 'attack' && <rect className="mark-attack" x={2} y={5} width={12} height={6} rx={2} />}
      {kind === 'crowd' && <rect className="mark-crowd" x={2.5} y={5.5} width={11} height={5} rx={2} />}
      {kind === 'end' && <line className="mark-end" x1={3} x2={13} y1={8} y2={8} />}
      {kind === 'session' && <circle className="mark-session" cx={8} cy={8} r={4} />}
    </svg>
  )
}
