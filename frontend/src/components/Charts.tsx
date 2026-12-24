// Day 26: small SVG charts with no chart library. One series each (no legend needed), recessive axes,
// a hover tooltip on every mark (native <title> plus a highlight), and the numbers also shown as text.
import type { ReactNode } from 'react'

export const SERIES = ['var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)'] // each theme sets its own values in index.css

export function Columns({ data, height = 140 }: { data: { label: string; value: number; tip: string }[]; height?: number }) {
  const max = Math.max(1, ...data.map(d => d.value))
  const w = 100 / data.length
  return (
    <svg className="chart" viewBox={`0 0 100 ${height / 4}`} preserveAspectRatio="none" style={{ height }} role="img"
      aria-label={data.map(d => `${d.label}: ${d.value}`).join(', ')}>
      <defs><linearGradient id="col-fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor={SERIES[0]} /><stop offset="1" stopColor={SERIES[0]} stopOpacity="0.35" /></linearGradient></defs>
      {[0.5, 1].map(f => <line key={f} x1="0" x2="100" y1={(height / 4) * (1 - f)} y2={(height / 4) * (1 - f)} className="grid" />)}
      {data.map((d, i) => {
        const h = ((height / 4) * d.value) / max
        return (
          <g key={d.label} className="mark">
            <rect x={i * w} y="0" width={w} height={height / 4} className="hit"><title>{d.tip}</title></rect>
            {d.value > 0 && <rect x={i * w + w * 0.15} y={height / 4 - h} width={w * 0.7} height={h} fill="url(#col-fill)" rx="0.6"><title>{d.tip}</title></rect>}
          </g>
        )
      })}
    </svg>
  )
}

export function HBars({ data, color = SERIES[0], render }: {
  data: { label: string; value: number; color?: string }[]; color?: string; render?: (label: string) => ReactNode
}) {
  const max = Math.max(1, ...data.map(d => d.value))
  if (!data.length) return <p className="muted small">No data yet.</p>
  return (
    <ul className="hbars">
      {data.map(d => (
        <li key={d.label} title={`${d.label}: ${d.value}`}>
          <span className="name">{render ? render(d.label) : d.label}</span>
          <span className="track"><span style={{ width: `${(100 * d.value) / max}%`, background: d.color ?? color }} /></span>
          <span className="num">{d.value}</span>
        </li>
      ))}
    </ul>
  )
}
