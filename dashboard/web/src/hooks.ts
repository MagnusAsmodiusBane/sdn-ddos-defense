import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { happenings } from './lib/derive'
import { RunStore } from './lib/store'
import type { ModelInfo, RunEntry, RunFile, Scenario, Service, Tables, Topology } from './lib/types'

export type Source = { kind: 'live' } | { kind: 'replay'; entry: RunEntry }
export type FeedState = 'loading' | 'ready' | 'error' | 'connecting' | 'live' | 'reconnecting' | 'waiting'

export interface Feed {
  store: RunStore
  version: number // goes up whenever the store changes
  state: FeedState
  error: string | null
}

// Whether a live service is serving this page (run_dashboard.py), or it's the static replay site
export async function checkLive(): Promise<boolean> {
  if (window.location.hostname.endsWith('.github.io')) return false // GitHub Pages: replays only
  try {
    const r = await fetch('api/hello', { signal: AbortSignal.timeout(2000) })
    return r.ok && (await r.json()).live === true
  } catch {
    return false
  }
}

export async function loadIndex(): Promise<RunEntry[]> {
  try {
    const r = await fetch('runs/index.json', { cache: 'no-cache' })
    return r.ok ? ((await r.json()).runs ?? []) : []
  } catch {
    return []
  }
}

// The store for a source: a run file loaded once, or the live service's stream
export function useFeed(source: Source | null): Feed {
  const [feed, setFeed] = useState<Feed & { source: Source | null }>(() => ({ source: null, ...pending(null) }))
  useEffect(() => {
    if (!source) return
    let cancelled = false
    if (source.kind === 'replay') {
      fetch(`runs/${source.entry.file}`)
        .then((r) => {
          if (!r.ok) throw new Error(`runs/${source.entry.file}: ${r.status} ${r.statusText}`)
          return r.json() as Promise<RunFile>
        })
        .then((run) => {
          if (run.format !== 1) throw new Error(`runs/${source.entry.file} is in a format this page doesn't know`)
          if (!cancelled) setFeed({ source, store: RunStore.fromRun(run), version: 1, state: 'ready', error: null })
        })
        .catch((e: Error) => !cancelled && setFeed({ source, ...pending(source), state: 'error', error: e.message }))
      return () => {
        cancelled = true
      }
    }
    // Live: rows arrive about twice a second; the page redraws at most once a frame
    const store = new RunStore('live', Math.floor(Date.now() / 1000))
    let version = 0
    let frame = 0
    let state: FeedState = 'connecting'
    const changed = (next?: FeedState) => {
      version += 1
      if (next) state = next
      if (!frame) {
        frame = requestAnimationFrame(() => {
          frame = 0
          if (!cancelled) setFeed({ source, store, version, state, error: null })
        })
      }
    }
    const events = new EventSource('api/stream')
    const on = <T,>(event: string, handle: (data: T) => void) =>
      events.addEventListener(event, (e) => handle(JSON.parse((e as MessageEvent).data) as T))
    on<{ topology: Topology }>('hello', (data) => {
      store.topology = data.topology
      store.clearRequests() // the stream starts with all of the run's requests so far
      changed('live')
    })
    on<{ db: string }>('waiting', () => changed('waiting'))
    on<Record<string, never>>('reset', () => {
      store.clearRows()
      changed()
    })
    on<{ tables: Tables; models: Record<string, ModelInfo> }>('rows', (data) => {
      store.ingest(data.tables, -store.t0)
      for (const [path, info] of Object.entries(data.models)) store.models.set(path, info)
      changed('live')
    })
    on<{ name: string | null; scenario: Scenario | null; start_time: number | null }>('run', (data) => {
      if (data.name && data.scenario && data.start_time) store.addScenario(data.name, data.scenario, data.start_time)
      changed()
    })
    on<{ rows: [number, Service, number][] }>('requests', (data) => {
      store.addRequests(data.rows, -store.t0)
      changed()
    })
    events.onerror = () => changed('reconnecting') // EventSource tries again by itself
    changed()
    return () => {
      cancelled = true
      events.close()
      if (frame) cancelAnimationFrame(frame)
    }
  }, [source])
  // Until the new source's first data arrives, an empty store of its kind
  const empty = useMemo(() => pending(source), [source])
  return feed.source === source ? feed : empty
}

function pending(source: Source | null): Feed {
  const live = source?.kind === 'live'
  return { store: new RunStore(live ? 'live' : 'replay'), version: 0, state: live ? 'connecting' : 'loading', error: null }
}

export interface Playback {
  now: number
  playing: boolean
  speed: number
  following: boolean // live: the view keeps up with the newest rows
  setNow: (t: number) => void
  setPlaying: (on: boolean) => void
  setSpeed: (speed: number) => void
  setFollowing: (on: boolean) => void
}

// Where the page is in time. A replay plays at `speed` times real time; a live page shows the
// newest rows unless paused.
export function usePlayback(feed: Feed, start: number | null): Playback {
  const { store } = feed
  const [now, setNowState] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useState(4)
  const [following, setFollowingState] = useState(true)
  const [placed, setPlaced] = useState<RunStore | null>(null)
  const nowRef = useRef(0)
  const clamp = useCallback(
    (t: number) => Math.min(Math.max(t, store.mode === 'replay' ? 0 : -Infinity), store.duration ?? Infinity),
    [store],
  )
  // A new replay opens just before its first event, or where the link said
  if (store.mode === 'replay' && feed.state === 'ready' && placed !== store) {
    const first = happenings(store)[0]
    setPlaced(store)
    setPlaying(false)
    setNowState(clamp(start ?? (first ? Math.max(0, first.start - 20) : 0)))
  }
  const following_ = store.mode === 'live' && following
  const shown = following_ && Number.isFinite(store.latest) ? store.latest : now
  // While a replay plays, only its own frames move nowRef: a render of an older frame landing
  // late must not pull it back
  useEffect(() => {
    if (!playing) nowRef.current = shown
  })
  const setNow = useCallback(
    (t: number) => {
      nowRef.current = clamp(t)
      setNowState(nowRef.current)
    },
    [clamp],
  )
  const setFollowing = (on: boolean) => {
    if (!on) setNow(shown) // pause where the view is
    setFollowingState(on)
  }
  useEffect(() => {
    if (!playing || store.mode !== 'replay') return
    let last = performance.now()
    let frame = requestAnimationFrame(function step() {
      // At most a quarter second a frame: a tab in the background gets no frames, and coming
      // back to it shouldn't jump the replay ahead
      const time = performance.now()
      const next = clamp(nowRef.current + (Math.min(Math.max(time - last, 0), 250) / 1000) * speed)
      last = time
      setNow(next)
      if (next >= (store.duration ?? 0)) setPlaying(false)
      else frame = requestAnimationFrame(step)
    })
    return () => cancelAnimationFrame(frame)
  }, [playing, speed, store, clamp, setNow])
  return { now: shown, playing, speed, following: following_, setNow, setPlaying, setSpeed, setFollowing }
}

// An element's width in pixels, kept up to date. A callback ref, so it works for an element
// that appears later than the component.
export function useWidth<T extends HTMLElement>(): [(el: T | null) => void, number] {
  const [width, setWidth] = useState(0)
  const observer = useRef<ResizeObserver | null>(null)
  const ref = useCallback((el: T | null) => {
    observer.current?.disconnect()
    if (!el) return
    setWidth(el.clientWidth)
    observer.current = new ResizeObserver(([entry]) => setWidth(Math.floor(entry.contentRect.width)))
    observer.current.observe(el)
  }, [])
  return [ref, width]
}

export type Theme = 'light' | 'dark'

// The viewer's theme: their choice if they made one here, else their system's
export function useTheme(): [Theme, (t: Theme) => void] {
  const system = () => (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
  const [theme, setThemeState] = useState<Theme>(() => {
    try {
      const saved = localStorage.getItem('theme')
      if (saved === 'light' || saved === 'dark') return saved
    } catch {
      // storage can be off; the system's theme it is
    }
    return system()
  })
  useEffect(() => {
    document.documentElement.dataset.theme = theme
  }, [theme])
  const setTheme = (t: Theme) => {
    setThemeState(t)
    try {
      localStorage.setItem('theme', t)
    } catch {
      // not remembered, but still switched
    }
  }
  return [theme, setTheme]
}
