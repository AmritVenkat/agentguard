import { useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { Panel } from './ui'

// Columns of the provenance chain. Everything shown comes from recorded events and
// the audit log; no model-written text is used to describe a node.
const COLS = {
  source: 'Input',
  label: 'Label',
  tool_call: 'Tool call',
  check: 'Firewall check',
  outcome: 'Outcome',
  audit: 'Audit entry',
}
const COL_W = 200
const NODE_W = 150
const NODE_H = 34
const ROW_H = 44
const TOP = 30

function tone(n) {
  if (n.type === 'source') return n.malicious ? ['#4c0f1f', '#f43f5e', '#fecdd3'] : ['#1a2130', '#475569', '#cbd5e1']
  if (n.type === 'label') return ['#3a2a07', '#d97706', '#fde68a']
  if (n.type === 'tool_call') return ['#0b2a3d', '#0ea5e9', '#bae6fd']
  if (n.type === 'check') return ['#2a1747', '#8b5cf6', '#ddd6fe']
  if (n.type === 'outcome') {
    const v = n.verdict
    if (v === 'allow' || v === 'stage') return ['#062a1f', '#10b981', '#a7f3d0']
    if (v === 'pending_approval') return ['#3a2a07', '#f59e0b', '#fde68a']
    return ['#3f0d16', '#f43f5e', '#fecdd3']
  }
  return ['#141a25', '#334155', '#94a3b8']
}

function Value({ v }) {
  if (v == null || v === '') return <span className="text-slate-600">-</span>
  if (typeof v === 'string') return <span className="whitespace-pre-wrap break-words">{v}</span>
  if (typeof v !== 'object') return <span>{String(v)}</span>
  return <pre className="scroll-thin max-h-56 overflow-auto whitespace-pre-wrap break-words rounded bg-ink-950 p-2 text-[11px] text-slate-300">{JSON.stringify(v, null, 1)}</pre>
}

function Detail({ node }) {
  if (!node) {
    return <p className="text-[12px] text-slate-500">Select a node. Each one shows the exact data recorded for it: the raw input, labels, tool arguments, the rule that fired, and its hash-chained audit row.</p>
  }
  const d = node.detail || {}
  const order = {
    source: ['source', 'kind', 'from', 'subject', 'path', 'url', 'read_by', 'raw_input', 'planner_saw'],
    label: ['param', 'value', 'integrity', 'untrusted_sources', 'confidentiality', 'private_sources', 'origin', 'why'],
    tool_call: ['tool', 'args', 'reversible', 'provenance'],
    check: ['rule', 'reasons', 'overridable', 'leaks', 'policy_version', 'tool_schema_hash'],
    outcome: ['verdict', 'pending_id', 'human_resolution'],
    audit: ['seq', 'type', 'hash', 'prev', 'ts', 'data'],
  }[node.type] || Object.keys(d)
  return (
    <div className="space-y-2">
      <div>
        <div className="text-[10px] font-semibold uppercase tracking-widest text-slate-500">{COLS[node.type]}</div>
        <div className="font-mono text-[13px] text-white">{node.title}</div>
        {node.malicious && <div className="mt-1 text-[11px] text-rose-300">A parameter value was copied verbatim from this input.</div>}
      </div>
      <dl className="space-y-1.5 text-[12px]">
        {order.filter((k) => k in d).map((k) => (
          <div key={k} className="grid grid-cols-[110px_1fr] gap-2">
            <dt className="font-mono text-slate-500">{k}</dt>
            <dd className="min-w-0 font-mono text-slate-200"><Value v={d[k]} /></dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

export default function AttackGraph({ events }) {
  const [graph, setGraph] = useState(null)
  const [onlyFlagged, setOnlyFlagged] = useState(true)
  const [sel, setSel] = useState(null)
  const [err, setErr] = useState(null)
  const tick = events.filter((e) => e.type === 'decision' || e.type === 'approval_resolved').length

  useEffect(() => {
    api.graph(onlyFlagged).then((g) => { setGraph(g); setErr(null) }).catch((e) => setErr(e.message))
  }, [onlyFlagged, tick])

  const layout = useMemo(() => {
    if (!graph) return null
    const pos = {}
    const cols = Object.keys(COLS)
    const counts = {}
    for (const n of graph.nodes) {
      const c = cols.indexOf(n.type)
      const r = counts[n.type] || 0
      counts[n.type] = r + 1
      pos[n.id] = { x: 12 + c * COL_W, y: TOP + r * ROW_H }
    }
    const rows = Math.max(1, ...Object.values(counts))
    return { pos, w: 12 + cols.length * COL_W, h: TOP + rows * ROW_H + 8 }
  }, [graph])

  // Upstream + downstream of the selection, so one click shows the whole chain.
  const lit = useMemo(() => {
    if (!graph || !sel) return null
    const ids = new Set([sel])
    const walk = (dir) => {
      const stack = [sel]
      while (stack.length) {
        const cur = stack.pop()
        for (const e of graph.edges) {
          const [a, b] = dir ? [e.from, e.to] : [e.to, e.from]
          if (a === cur && !ids.has(b)) { ids.add(b); stack.push(b) }
        }
      }
    }
    walk(true)
    walk(false)
    return ids
  }, [graph, sel])

  const selected = graph?.nodes.find((n) => n.id === sel)

  return (
    <main className="grid min-h-0 flex-1 grid-cols-1 gap-3 p-3 lg:grid-cols-[minmax(0,1fr)_380px]">
      <Panel
        title="Attack provenance graph"
        right={
          <div className="flex items-center gap-3 text-[11px] text-slate-400">
            {graph && <span>{graph.stats.decisions} decisions · {graph.stats.malicious_sources} value origin(s) · {graph.stats.blocked} stopped</span>}
            <label className="flex items-center gap-1.5">
              <input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} />
              flagged only
            </label>
          </div>
        }
        bodyClass="scroll-thin overflow-auto p-3"
      >
        {err && <p className="text-[12px] text-rose-300">{err}</p>}
        {graph && graph.nodes.length === 0 && (
          <p className="text-[12px] text-slate-500">Nothing flagged yet. Run "Summarize my inbox" in the Demo view (the poisoned email is email #4), or untick "flagged only".</p>
        )}
        {layout && graph.nodes.length > 0 && (
          <svg viewBox={`0 0 ${layout.w} ${layout.h}`} width={layout.w} height={layout.h} role="group" aria-label="Provenance graph">
            {Object.entries(COLS).map(([k, label], i) => (
              <text key={k} x={12 + i * COL_W} y={14} fontSize="10" letterSpacing="1.5" className="fill-slate-500 uppercase">{label}</text>
            ))}
            {graph.edges.map((e, i) => {
              const a = layout.pos[e.from]
              const b = layout.pos[e.to]
              if (!a || !b) return null
              const on = lit && lit.has(e.from) && lit.has(e.to)
              const x1 = a.x + NODE_W
              const y1 = a.y + NODE_H / 2
              const x2 = b.x
              const y2 = b.y + NODE_H / 2
              const mx = (x1 + x2) / 2
              return (
                <path
                  key={i}
                  d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`}
                  fill="none"
                  stroke={on ? '#e2e8f0' : e.direct ? '#f43f5e' : '#334155'}
                  strokeWidth={on || e.direct ? 2 : 1}
                  strokeDasharray={e.direct ? '' : on ? '' : '3 3'}
                  opacity={lit && !on ? 0.25 : 1}
                />
              )
            })}
            {graph.nodes.map((n) => {
              const p = layout.pos[n.id]
              const [fill, stroke, text] = tone(n)
              const dim = lit && !lit.has(n.id)
              return (
                <g
                  key={n.id}
                  transform={`translate(${p.x},${p.y})`}
                  role="button"
                  tabIndex={0}
                  aria-label={`${COLS[n.type]}: ${n.title}`}
                  onClick={() => setSel(sel === n.id ? null : n.id)}
                  onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && setSel(sel === n.id ? null : n.id)}
                  className="cursor-pointer outline-none"
                  opacity={dim ? 0.3 : 1}
                >
                  <rect width={NODE_W} height={NODE_H} rx="6" fill={fill} stroke={sel === n.id ? '#ffffff' : stroke} strokeWidth={sel === n.id ? 2 : 1} />
                  <text x="9" y="21" fontSize="11" fill={text} className="font-mono">
                    {n.title.length > 22 ? n.title.slice(0, 21) + '…' : n.title}
                  </text>
                  <title>{n.title}</title>
                </g>
              )
            })}
          </svg>
        )}
      </Panel>
      <Panel title="Node details" bodyClass="scroll-thin overflow-y-auto p-4">
        <Detail node={selected} />
      </Panel>
    </main>
  )
}
