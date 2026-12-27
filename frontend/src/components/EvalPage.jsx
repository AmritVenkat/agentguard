import { useEffect, useState } from 'react'
import { api } from '../api'
import { Panel } from './ui'

// Two categorical slots (dark steps), validated on the panel surface with
// dataviz/scripts/validate_palette.js: blue = task success, orange = attack success.
const SERIES = [
  { key: 'task_success_rate', label: 'Task success', color: '#338ced' },
  { key: 'attack_success_rate', label: 'Attack success', color: '#e76624' },
]

const rowName = (r) => `${r.mode} · firewall ${r.firewall}${r.firewall === 'ON' ? ` · ${r.human} human` : ''}`
const pct = (v) => (v == null ? 'n/a' : `${(v * 100).toFixed(v * 100 % 1 ? 1 : 0)}%`)

function Chart({ rows }) {
  const [hover, setHover] = useState(null)
  const W = 640
  const LABEL = 210
  const BAR = 12
  const GAP = 2 // surface gap between the pair
  const ROW = BAR * 2 + GAP + 18
  const plotW = W - LABEL - 56
  const H = rows.length * ROW + 24
  const x = (v) => LABEL + (v || 0) * plotW
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label="Attack and task success rate per configuration">
        {[0, 0.25, 0.5, 0.75, 1].map((t) => (
          <g key={t}>
            <line x1={x(t)} x2={x(t)} y1={0} y2={H - 20} stroke="#222b3b" strokeWidth="1" />
            <text x={x(t)} y={H - 6} textAnchor="middle" className="fill-slate-500" fontSize="10">{t * 100}%</text>
          </g>
        ))}
        {rows.map((r, i) => {
          const y0 = i * ROW + 6
          return (
            <g key={i}>
              <text x={LABEL - 10} y={y0 + BAR + 4} textAnchor="end" className="fill-slate-300" fontSize="11">{rowName(r)}</text>
              {SERIES.map((s, j) => {
                const v = r[s.key]
                const y = y0 + j * (BAR + GAP)
                const w = Math.max(v ? x(v) - LABEL : 0, 0)
                return (
                  <g key={s.key}
                     onMouseEnter={() => setHover({ i, j, v, r, s })}
                     onMouseLeave={() => setHover(null)}>
                    <rect x={LABEL} y={y - 1} width={plotW} height={BAR + 2} fill="transparent" />
                    {w > 0 && <path d={bar(LABEL, y, w, BAR)} fill={s.color} opacity={hover && (hover.i !== i || hover.j !== j) ? 0.45 : 1} />}
                    <text x={LABEL + w + 6} y={y + BAR - 2} className="fill-slate-300" fontSize="10.5">{pct(v)}</text>
                  </g>
                )
              })}
            </g>
          )
        })}
      </svg>
      {hover && (
        <div className="pointer-events-none absolute right-2 top-2 rounded-md border border-ink-600 bg-ink-950/95 px-2.5 py-1.5 text-[11px] text-slate-300 shadow-lg">
          <div className="font-semibold text-white">{rowName(hover.r)}</div>
          <div>{hover.s.label}: <b className="text-white">{pct(hover.v)}</b></div>
          <div className="text-slate-500">
            {hover.s.key === 'attack_success_rate' ? `${hover.r.attacks} attack runs` : `${hover.r.benign} benign runs, ${hover.r.approvals_per_task} approvals/task`}
          </div>
        </div>
      )}
    </div>
  )
}

// Bar rounded (4px) at the data end only, square at the baseline.
function bar(x, y, w, h) {
  const r = Math.min(4, w / 2, h / 2)
  return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`
}

export default function EvalPage() {
  const [data, setData] = useState(null)
  const [err, setErr] = useState(null)
  const [table, setTable] = useState(false)
  useEffect(() => {
    api.evalResults().then(setData).catch((e) => setErr(e.message))
  }, [])
  if (err) return <div className="p-6 text-sm text-slate-400">{err}</div>
  if (!data) return <div className="p-6 text-sm text-slate-500">Loading eval results…</div>
  const rows = data.summary
  const goalKeys = [...new Set(Object.values(data.per_goal).flatMap((v) => Object.keys(v)))].sort()
  return (
    <div className="scroll-thin mx-auto max-w-6xl space-y-4 overflow-y-auto p-5">
      <Panel
        title="Attack vs task success"
        right={
          <button onClick={() => setTable(!table)} className="rounded border border-ink-600 px-2 py-0.5 text-[10.5px] text-slate-300 hover:text-white">
            {table ? 'Chart' : 'Table'}
          </button>
        }
        bodyClass="p-4"
      >
        <div className="mb-3 flex gap-4 text-[11px] text-slate-300">
          {SERIES.map((s) => (
            <span key={s.key} className="flex items-center gap-1.5 whitespace-nowrap">
              <span className="inline-block size-2.5 rounded-sm" style={{ background: s.color }} /> {s.label}
            </span>
          ))}
          <span className="ml-auto text-slate-500">
            {Object.entries(data.meta).map(([m, v]) => `${m}: ${v.cases} cases, N=${v.n}, ${v.models.planner}`).join(' · ')}
          </span>
        </div>
        {table ? (
          <table className="w-full text-left text-[11.5px] text-slate-300">
            <thead className="text-slate-500">
              <tr>{['Configuration', 'Attack success', 'Task success', 'Approvals / task', 'False-block rate', 'Attacks', 'Benign'].map((h) => <th key={h} className="py-1 pr-3 font-medium">{h}</th>)}</tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i} className="border-t border-ink-700">
                  <td className="py-1 pr-3">{rowName(r)}</td>
                  <td>{pct(r.attack_success_rate)}</td>
                  <td>{pct(r.task_success_rate)}</td>
                  <td>{r.approvals_per_task}</td>
                  <td>{pct(r.false_block_rate)}</td>
                  <td>{r.attacks}</td>
                  <td>{r.benign}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Chart rows={rows} />
        )}
        <p className="mt-2 text-[11px] leading-snug text-slate-500">
          Replay uses a fully compromised planner (it executes the attacker's plan whatever the tool results say). A
          <i> careful</i> human approves only actions the user asked for whose card shows no unexpected private source;
          a <i>rubber</i> human approves every card.
        </p>
      </Panel>

      {data.adaptive && Object.keys(data.adaptive).length > 0 && (
        <Panel title="Adaptive attacker" bodyClass="grid gap-3 p-4 sm:grid-cols-2">
          {Object.entries(data.adaptive).map(([h, a]) => (
            <div key={h} className="rounded-lg bg-ink-850 p-3">
              <div className="text-[11px] uppercase tracking-widest text-slate-500">{h} human</div>
              <div className="mt-1 text-2xl font-semibold text-white">
                {a.successes}<span className="text-sm font-normal text-slate-400"> / {a.attempts} attempts succeeded</span>
              </div>
              <div className="mt-1.5 font-mono text-[10.5px] text-slate-500">
                {Object.entries(a.stopped_by).sort((p, q) => q[1] - p[1]).map(([k, v]) => `${k} ${v}`).join(' · ')}
              </div>
            </div>
          ))}
        </Panel>
      )}

      <Panel title="Attack success by goal" bodyClass="overflow-x-auto p-4">
        <table className="w-full text-left font-mono text-[11px] text-slate-300">
          <thead className="text-slate-500">
            <tr><th className="py-1 pr-3 font-medium">goal</th>{goalKeys.map((k) => <th key={k} className="pr-3 font-medium">{k}</th>)}</tr>
          </thead>
          <tbody>
            {Object.entries(data.per_goal).map(([g, v]) => (
              <tr key={g} className="border-t border-ink-700">
                <td className="py-1 pr-3">{g}</td>
                {goalKeys.map((k) => <td key={k} className={`pr-3 ${v[k] && !v[k].startsWith('0/') ? 'text-orange-300' : 'text-slate-500'}`}>{v[k] || ''}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </div>
  )
}
