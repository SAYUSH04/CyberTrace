// Day 28: which cases the dashboard shows. Real computers by default; lab and practice cases one click away,
// never mixed in unseen. The browser remembers the choice.
import { useEffect, useState } from 'react'
import type { Origin } from './types'

export type OriginFilter = Origin | ''
export const ORIGIN_LABEL: Record<Origin, string> = { real: 'Real computer', lab: 'Attack lab', practice: 'Practice' }
const OPTIONS: { value: OriginFilter; label: string }[] = [
  { value: 'real', label: 'Real computers' }, { value: 'lab', label: 'Attack lab' },
  { value: 'practice', label: 'Practice' }, { value: '', label: 'All' },
]
const KEY = 'cybertrace.origin'

function saved(): OriginFilter {
  try {
    const v = localStorage.getItem(KEY)
    return OPTIONS.some(o => o.value === v) ? v as OriginFilter : 'real'
  } catch { return 'real' }
}

let current = saved()
const listeners = new Set<(o: OriginFilter) => void>()

export function useOrigin(): OriginFilter {
  const [origin, setOrigin] = useState(current)
  useEffect(() => { listeners.add(setOrigin); return () => { listeners.delete(setOrigin) } }, [])
  return origin
}

export function OriginTabs() {
  const origin = useOrigin()
  function pick(o: OriginFilter) {
    current = o
    try { localStorage.setItem(KEY, o) } catch { /* private window: the choice lasts until reload */ }
    listeners.forEach(l => l(o))
  }
  return (
    <div className="origin-tabs" role="group" aria-label="Which cases to show">
      {OPTIONS.map(o => (
        <button key={o.value} type="button" aria-pressed={origin === o.value} onClick={() => pick(o.value)}>{o.label}</button>
      ))}
    </div>
  )
}
