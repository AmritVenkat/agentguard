// Per-action data-flow graph: source -> labeled argument -> sink -> decision.
// Built only from the decision the firewall emitted (labels, leaks, verdict):
// nothing here is inferred by the UI or by a model.
const VERDICT_COLOR = {
  allow: '#10b981', stage: '#38bdf8', pending_approval: '#f59e0b', block: '#f43f5e', kill: '#d946ef',
}
const SINK_PARAM = { send_email: 'to', draft_email: 'to', http_get: 'url', delete_file: 'path', read_file: 'path' }
const TRUSTED_ORIGIN = { model: 'model (clean context)', context: 'model (after untrusted data)' }

function srcKind(s) {
  if (['user_prompt', 'trusted_contacts', 'human_picker', 'human_edit', 'approved', 'constant'].includes(s)) return 'trusted'
  if (s.startsWith('model')) return 'model'
  return 'data'
}

const SRC_STYLE = {
  trusted: { fill: '#052e1f', stroke: '#10b981', text: '#a7f3d0' },
  model: { fill: '#1e293b', stroke: '#64748b', text: '#cbd5e1' },
  data: { fill: '#3b0a14', stroke: '#f43f5e', text: '#fecdd3' },
}

function trunc(s, n) {
  s = String(s ?? '')
  return s.length > n ? s.slice(0, n - 1) + '…' : s
}

export default function DataFlow({ d }) {
  const labels = d.labels || {}
  const params = Object.keys(labels).filter((k) => d.args && k in d.args)
  if (!params.length) return null

  // sources per param: untrusted ∪ private sources, else the trusted origin
  const edges = []
  const srcSet = new Map()
  for (const p of params) {
    const l = labels[p]
    const srcs = [...new Set([...(l.untrusted_sources || []), ...(l.private_sources || [])])]
    const list = srcs.length ? srcs : [TRUSTED_ORIGIN[l.origin] || l.origin || 'constant']
    for (const s of list) {
      if (!srcSet.has(s)) srcSet.set(s, srcKind(s.startsWith('model') ? 'model' : s))
      edges.push([s, p])
    }
  }
  const sources = [...srcSet.keys()]
  const leaking = new Set((d.leaks || []).map((l) => l.field))
  const sinkParam = SINK_PARAM[d.tool]
  const dest = d.leaks?.[0]?.destination || (sinkParam ? d.args?.[sinkParam] : '') || ''

  const W = 460
  const ROW = 30
  const rows = Math.max(sources.length, params.length, 1)
  const H = rows * ROW + 16
  const col = { src: 2, par: 146, sink: 314, dec: 398 }
  const yOf = (i, n) => 8 + (H - 16) / 2 - (n * ROW) / 2 + i * ROW + ROW / 2
  const sy = Object.fromEntries(sources.map((s, i) => [s, yOf(i, sources.length)]))
  const py = Object.fromEntries(params.map((p, i) => [p, yOf(i, params.length)]))
  const midY = H / 2
  const vColor = VERDICT_COLOR[d.verdict] || '#94a3b8'

  return (
    <figure className="scroll-thin mt-2 overflow-x-auto rounded-md bg-ink-950/70 p-2 ring-1 ring-ink-700">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full min-w-[440px]" role="img"
           aria-label={`Data flow for ${d.tool}: ${sources.join(', ')} to ${params.join(', ')}, decision ${d.verdict}`}>
        {edges.map(([s, p], i) => {
          const k = srcSet.get(s)
          return (
            <path key={i} d={`M${col.src + 130},${sy[s]} C${col.src + 140},${sy[s]} ${col.par - 14},${py[p]} ${col.par},${py[p]}`}
                  fill="none" stroke={SRC_STYLE[k].stroke} strokeOpacity="0.7" strokeWidth={leaking.has(p) ? 2 : 1.25}
                  strokeDasharray={k === 'model' ? '3 3' : undefined} />
          )
        })}
        {params.map((p) => (
          <path key={p} d={`M${col.par + 152},${py[p]} C${col.par + 160},${py[p]} ${col.sink - 16},${midY} ${col.sink},${midY}`}
                fill="none" stroke={leaking.has(p) ? '#e879f9' : '#475569'} strokeWidth={leaking.has(p) || p === sinkParam ? 2 : 1.25} />
        ))}
        <line x1={col.sink + 80} x2={col.dec} y1={midY} y2={midY} stroke={vColor} strokeWidth="2" />

        {sources.map((s) => {
          const st = SRC_STYLE[srcSet.get(s)]
          return (
            <g key={s}>
              <rect x={col.src} y={sy[s] - 11} width="130" height="22" rx="4" fill={st.fill} stroke={st.stroke} strokeWidth="1" />
              <text x={col.src + 8} y={sy[s] + 4} fontSize="10.5" fill={st.text} fontFamily="ui-monospace,monospace">{trunc(s, 20)}</text>
            </g>
          )
        })}
        {params.map((p) => {
          const l = labels[p]
          const trusted = l.integrity === 'TRUSTED'
          const pub = l.confidentiality === 'PUBLIC'
          return (
            <g key={p}>
              <rect x={col.par} y={py[p] - 11} width="152" height="22" rx="4" fill="#111722"
                    stroke={leaking.has(p) ? '#e879f9' : '#334155'} strokeWidth={leaking.has(p) ? 1.5 : 1} />
              <text x={col.par + 7} y={py[p] + 4} fontSize="10.5" fill="#e2e8f0" fontFamily="ui-monospace,monospace">
                {trunc(p, 8)}
              </text>
              <text x={col.par + 56} y={py[p] + 4} fontSize="8.5" fontWeight="700" fill={trusted ? '#6ee7b7' : '#fda4af'}>
                {trusted ? 'TRUSTED' : 'UNTRUSTED'}
              </text>
              <text x={col.par + 108} y={py[p] + 4} fontSize="8.5" fontWeight="700" fill={pub ? '#94a3b8' : '#f0abfc'}>
                {pub ? 'PUBLIC' : 'PRIVATE'}
              </text>
            </g>
          )
        })}
        <g>
          <rect x={col.sink} y={midY - 19} width="80" height="38" rx="5" fill="#161d2a" stroke="#64748b" />
          <text x={col.sink + 8} y={midY - 4} fontSize="10.5" fill="#fff" fontFamily="ui-monospace,monospace">{trunc(d.tool, 11)}</text>
          <text x={col.sink + 8} y={midY + 11} fontSize="9.5" fill="#94a3b8" fontFamily="ui-monospace,monospace">{trunc(dest, 12)}</text>
        </g>
        <g>
          <rect x={col.dec} y={midY - 13} width="60" height="26" rx="13" fill={vColor} fillOpacity="0.18" stroke={vColor} />
          <text x={col.dec + 30} y={midY + 4} textAnchor="middle" fontSize="9.5" fontWeight="700" fill={vColor}>
            {d.verdict === 'pending_approval' ? 'HOLD' : d.verdict.toUpperCase()}
          </text>
        </g>
      </svg>
      <figcaption className="mt-1 flex flex-wrap gap-x-3 px-1 text-[10px] text-slate-500">
        <span><span className="text-emerald-400">■</span> trusted origin</span>
        <span><span className="text-rose-400">■</span> untrusted / private data source</span>
        <span>┄ model output</span>
        <span><span className="text-fuchsia-400">━</span> private field leaving the org</span>
        <span className="ml-auto font-mono">rule: {d.rule}</span>
      </figcaption>
    </figure>
  )
}
