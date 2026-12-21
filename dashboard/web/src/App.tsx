import { useEffect, useMemo, useState } from 'react'
import { DetectorChart, Lanes, RequestsChart, TimeAxis, TrafficFacets, type View } from './components/Charts'
import { AboutRun, EventLog, Header, LiveBar, StatusLine, Tiles, Transport } from './components/Panels'
import { GUTTER_LEFT, GUTTER_RIGHT, type Hover } from './components/Plot'
import { TopologyView } from './components/Topology'
import { derive, lastAtOrBefore, pictureAt, pollAt, staleAfter, statusAt } from './lib/derive'
import { fmtClock, fmtRunTime } from './lib/format'
import { linear, timeTicks } from './lib/scale'
import type { RunEntry } from './lib/types'
import { checkLive, loadIndex, type Source, useFeed, usePlayback, useTheme, useWidth } from './hooks'

type WindowChoice = number | 'all'
const REPLAY_WINDOWS: WindowChoice[] = [60, 120, 300, 'all']
const LIVE_WINDOWS: WindowChoice[] = [60, 120, 300, 900]

function readAddress(): { run: string | null; live: boolean; t: number | null } {
  const q = new URLSearchParams(window.location.search)
  const t = Number.parseFloat(q.get('t') ?? '')
  return { run: q.get('run'), live: q.has('live'), t: Number.isFinite(t) ? t : null }
}

// On GitHub Pages (<owner>.github.io/<repo>/), the repository the site comes from
function repository(): string | null {
  const { hostname, pathname } = window.location
  const repo = pathname.split('/')[1]
  return hostname.endsWith('.github.io') && repo ? `https://github.com/${hostname.split('.')[0]}/${repo}` : null
}

export default function App() {
  const [theme, setTheme] = useTheme()
  const [live, setLive] = useState<boolean | null>(null)
  const [runs, setRuns] = useState<RunEntry[] | null>(null)
  const [source, setSource] = useState<Source | null>(null)
  const [start, setStart] = useState<number | null>(() => readAddress().t)
  // Open the run the address names, else live if this is the live service, else the first run
  useEffect(() => {
    Promise.all([checkLive(), loadIndex()]).then(([isLive, found]) => {
      setLive(isLive)
      setRuns(found)
      const asked = readAddress()
      const named = found.find((r) => r.name === asked.run || r.file === asked.run)
      if (named && !asked.live) setSource({ kind: 'replay', entry: named })
      else if (isLive) setSource({ kind: 'live' })
      else if (found[0]) setSource({ kind: 'replay', entry: found[0] })
    })
  }, [])
  useEffect(() => {
    if (!source) return
    const q = source.kind === 'live' ? 'live' : `run=${encodeURIComponent(source.entry.name)}`
    window.history.replaceState(null, '', `${window.location.pathname}?${q}`)
  }, [source])
  const choose = (s: Source) => {
    setStart(null)
    setSource(s)
  }

  const feed = useFeed(source)
  const { store } = feed
  // The store changes in place; the feed is a new object each time it does
  const d = useMemo(() => derive(feed.store), [feed])
  const play = usePlayback(feed, start)
  const [windowChoice, setWindowChoice] = useState<WindowChoice>(120)
  const [hover, setHover] = useState<Hover | null>(null)
  const [columnRef, width] = useWidth<HTMLDivElement>()

  const replay = store.mode === 'replay'
  const windows = replay ? REPLAY_WINDOWS : LIVE_WINDOWS
  const chosen = windows.includes(windowChoice) ? windowChoice : 120
  const now = play.now
  let from: number
  let to: number
  if (replay) {
    const duration = store.duration ?? 0
    const span = chosen === 'all' ? duration : Math.min(chosen as number, duration || (chosen as number))
    from = chosen === 'all' ? 0 : Math.max(0, now - span)
    to = from + span
  } else {
    from = now - (chosen as number)
    to = now
  }
  const fmtT = replay ? fmtRunTime : (t: number) => fmtClock(t, store.t0)
  const x = linear([from, to], [GUTTER_LEFT, Math.max(GUTTER_LEFT + 10, width - GUTTER_RIGHT)])
  const poll = pollAt(store, now)
  const core = store.switches.get(1)
  const limit = replay && chosen === 'all' ? Number.POSITIVE_INFINITY : now
  // The crosshair lands on the core switch's nearest poll, and never past what's drawn
  const snap = (t: number) => {
    let best = Math.round(t)
    if (core?.t.length) {
      const i = lastAtOrBefore(core.t, t)
      const j = Math.min(i + 1, core.t.length - 1)
      const k = i < 0 || Math.abs(core.t[j] - t) < Math.abs(core.t[i] - t) ? j : i
      best = Math.abs(core.t[k] - t) <= 2 * poll ? core.t[k] : t
    }
    return Math.min(best, limit)
  }
  const view: View = {
    store,
    d,
    x,
    from,
    to,
    limit,
    width,
    ticks: timeTicks(from, to, Math.max(2, Math.floor((width - GUTTER_LEFT - GUTTER_RIGHT) / 80)), replay ? 0 : store.t0),
    cursor: replay || !play.following ? now : null,
    hover,
    onHover: setHover,
    fmtT,
    gap: staleAfter(store, now),
    step: poll,
    snap,
  }
  const pic = pictureAt(store, d, now)
  const status = statusAt(store, pic, now)
  const repo = repository()
  const ready = source !== null && (feed.state === 'ready' || !replay)

  return (
    <div className="page">
      <Header source={source} live={live === true} runs={runs ?? []} onSource={choose} theme={theme} onTheme={setTheme} />
      {source === null && live === false && runs?.length === 0 && (
        <div className="notice">
          <h2>No recorded runs yet</h2>
          <p>
            Export one with <code>uv run python dashboard/export_run.py data/runs/&lt;run&gt;</code>, or start{' '}
            <code>run_dashboard.py</code> beside the controller to watch it live.
          </p>
        </div>
      )}
      {feed.state === 'error' && (
        <div className="notice">
          <h2>This run couldn’t be loaded</h2>
          <p>{feed.error}</p>
        </div>
      )}
      {source !== null && replay && feed.state === 'loading' && <p className="loading">Loading {source.kind === 'replay' ? source.entry.title : ''}…</p>}
      {ready && (
        <>
          {replay ? <Transport store={store} d={d} play={play} fmtT={fmtT} /> : <LiveBar store={store} play={play} state={feed.state} fmtT={fmtT} />}
          <AboutRun store={store} />
          <main className="main">
            <section className="left" aria-label="The network at the moment shown">
              <StatusLine status={status} />
              <TopologyView store={store} pic={pic} now={now} />
              <Tiles store={store} now={now} />
            </section>
            <section className="right" aria-label="Over time">
              <div className="window-row">
                <span className="window-label">Show</span>
                <div className="segmented" role="group" aria-label="How much time the charts show">
                  {windows.map((w) => (
                    <button key={String(w)} type="button" aria-pressed={chosen === w} onClick={() => setWindowChoice(w)}>
                      {w === 'all' ? 'Whole run' : `${(w as number) / 60} min`}
                    </button>
                  ))}
                </div>
              </div>
              <div className="charts" ref={columnRef}>
                {width > 0 && (
                  <>
                    <Lanes v={view} />
                    <TrafficFacets v={view} />
                    <DetectorChart v={view} />
                    <RequestsChart v={view} />
                    <TimeAxis v={view} />
                  </>
                )}
              </div>
            </section>
          </main>
          <EventLog log={d.log} now={now} fmtT={fmtT} onJump={replay ? play.setNow : null} />
        </>
      )}
      <footer className="foot">
        <p>
          Mininet and Open vSwitch run the lab, an os-ken controller polls the switches, and a river model judges the core
          switch’s traffic.{' '}
          {repo ? (
            <a href={repo}>The code, experiments and write-up are on GitHub.</a>
          ) : (
            'The code, experiments and write-up are in the repository’s README.'
          )}
        </p>
      </footer>
    </div>
  )
}
