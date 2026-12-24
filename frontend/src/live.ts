// Day 18: live updates. One EventSource on /api/stream for the whole page; components subscribe to it.
import { useEffect, useState } from 'react'

export interface LiveEvent {
  type: 'hello' | 'case' | 'new_case' | 'monitor' | 'events'
  seq?: number
  at?: string
  case_id?: string
  status?: string
  source?: string
  running?: boolean
}

type Listener = (e: LiveEvent) => void
const listeners = new Set<Listener>()
const connectionListeners = new Set<(up: boolean) => void>()
let source: EventSource | null = null
let connected = false

function setConnected(up: boolean) {
  connected = up
  connectionListeners.forEach(l => l(up))
}

function ensureOpen() {
  if (source || typeof EventSource === 'undefined') return
  source = new EventSource('/api/stream') // the browser reconnects by itself if the backend restarts
  source.onopen = () => setConnected(true)
  source.onerror = () => setConnected(false)
  source.onmessage = msg => {
    let event: LiveEvent
    try { event = JSON.parse(msg.data) } catch { return }
    if (event.type === 'hello') setConnected(true)
    listeners.forEach(l => l(event))
  }
}

/** Call `onEvent` for every live event while the component is on screen. */
export function useLiveEvents(onEvent: Listener) {
  useEffect(() => {
    ensureOpen()
    listeners.add(onEvent)
    return () => { listeners.delete(onEvent) }
  }, [onEvent])
}

/** true while the dashboard is connected to the backend's live stream. */
export function useLiveConnection(): boolean {
  const [up, setUp] = useState(connected)
  useEffect(() => {
    ensureOpen()
    connectionListeners.add(setUp)
    return () => { connectionListeners.delete(setUp) }
  }, [])
  return up
}

/** Run `fn` at most once per `ms` (many events arrive together while a case is analysed). */
export function throttle(fn: () => void, ms = 400): () => void {
  let timer: ReturnType<typeof setTimeout> | null = null
  return () => {
    if (timer) return
    timer = setTimeout(() => { timer = null; fn() }, ms)
  }
}
