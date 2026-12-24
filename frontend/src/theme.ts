// Light or dark theme. The choice is a data-theme attribute on <html> (index.css has the colours for each)
// and is remembered in this browser. index.html applies the saved choice before the page first paints.
import { useCallback, useEffect, useState } from 'react'

export type Theme = 'light' | 'dark'
const KEY = 'cybertrace-theme' // also used in index.html

export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => (document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'))
  useEffect(() => { document.documentElement.dataset.theme = theme }, [theme])
  // Keep other open CyberTrace tabs in step.
  useEffect(() => {
    const onStorage = (e: StorageEvent) => { if (e.key === KEY) setTheme(e.newValue === 'light' ? 'light' : 'dark') }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])
  const toggle = useCallback(() => {
    const next = theme === 'light' ? 'dark' : 'light'
    setTheme(next)
    try { localStorage.setItem(KEY, next) } catch { /* storage blocked: the choice lasts until reload */ }
  }, [theme])
  return [theme, toggle]
}
