// The sun/moon switch in the top bar: left is light, right is dark.
import { useTheme } from '../theme'
import { Icon } from './Icons'

export function ThemeToggle() {
  const [theme, toggle] = useTheme()
  return (
    <button type="button" className="theme-toggle" role="switch" aria-checked={theme === 'dark'} aria-label="Dark mode"
      title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`} onClick={toggle}>
      {Icon.sun(15)}{Icon.moon(15)}
    </button>
  )
}
