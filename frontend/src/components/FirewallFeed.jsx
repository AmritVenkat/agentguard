import { useState } from 'react'
import DataFlow from './DataFlow'
import { Badge, Chip, Panel, Reversibility, argSummary, sourceStyle, verdictOf } from './ui'

function Provenance({ p }) {
  const label = p.status === 'unknown' ? 'model-generated' : p.source
  return (
    <div className="rounded-md bg-ink-950/60 px-2.5 py-2 ring-1 ring-ink-700">
      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
        <span className="text-slate-500">{p.param}</span>
        <span className="text-slate-200">{String(p.value)}</span>
        <span className="text-slate-600">←</span>
        <Chip className={sourceStyle(p.status === 'unknown' ? null : p.source)}>{label}</Chip>
        {p.sources?.length > 1 && <span className="text-slate-500">+{p.sources.length - 1}</span>}
      </div>
      {p.status !== 'trusted' && <p className="mt-1.5 text-[11.5px] leading-snug text-slate-400">{p.chain}</p>}
    </div>
  )
}

const QUIET = new Set(['read_default', 'firewall_off'])

function DecisionCard({ d, seq, latest }) {
  const v = verdictOf(d)
  const [open, setOpen] = useState(null)
  const showFlow = open ?? (latest && !QUIET.has(d.rule))
  const bad = d.verdict === 'block' || d.verdict === 'kill'
  return (
    <article
      className={`animate-slide-in rounded-lg border px-3 py-2.5 ${bad ? 'border-rose-800/60 bg-rose-950/25' : d.verdict === 'pending_approval' ? 'border-amber-800/50 bg-amber-950/15' : 'border-ink-700 bg-ink-850'}`}
    >
      <div className="flex items-center gap-2">
        <Badge v={v} />
        <span className="font-mono text-[12.5px] font-medium text-white">{d.tool}</span>
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-slate-500">{argSummary(d.tool, d.args)}</span>
        {d.labels && Object.keys(d.labels).length > 0 && (
          <button onClick={() => setOpen(!showFlow)} className="rounded px-1.5 text-[10px] text-sky-400 hover:text-sky-200"
                  aria-expanded={showFlow}>
            {showFlow ? 'hide flow' : 'flow'}
          </button>
        )}
        <span className="font-mono text-[10px] text-slate-600">#{seq}</span>
      </div>
      {showFlow && <DataFlow d={d} />}
      {d.rule !== 'read_default' && d.rule !== 'firewall_off' && (
        <ul className="mt-1.5 space-y-0.5 text-[12px] text-slate-300">
          {/* provenance cards below already carry the chain for sink checks */}
          {(d.provenance?.length && d.rule !== 'user_named' && d.rule !== 'human_approved'
            ? d.reasons.filter((r) => !d.provenance.some((p) => r === p.chain || r.startsWith(`${p.param}='${p.value}' has`) || r.startsWith(`${p.param}='${p.value}' came`)))
            : d.reasons
          ).map((r, i) => (
            <li key={i} className="leading-snug">
              <span className="mr-1.5 font-mono text-[10px] uppercase text-slate-500">{d.rule}</span>
              {r}
            </li>
          ))}
        </ul>
      )}
      {d.provenance?.length > 0 && (
        <div className="mt-2 space-y-1.5">
          {d.provenance.map((p, i) => (
            <Provenance key={i} p={p} />
          ))}
        </div>
      )}
      <div className="mt-1.5 flex justify-end">
        <Reversibility value={d.reversible} />
      </div>
    </article>
  )
}

function Alert({ e }) {
  return (
    <article className="pulse-ring animate-slide-in rounded-lg border border-fuchsia-600 bg-fuchsia-950/50 px-3 py-2.5">
      <div className="text-[11px] font-bold uppercase tracking-widest text-fuchsia-300">⚠ {e.message || 'Alert'}</div>
      <p className="mt-1 font-mono text-[12px] text-fuchsia-100">{e.reason}</p>
    </article>
  )
}

export default function FirewallFeed({ state, events }) {
  const feed = events.filter((e) => e.type === 'decision' || e.type === 'alert').slice().reverse()
  const latestSeq = feed.find((e) => e.type === 'decision' && !QUIET.has(e.decision.rule))?.seq
  const counts = events.reduce((acc, e) => {
    if (e.type === 'decision') {
      const k = e.decision.rule === 'firewall_off' ? 'unchecked' : e.decision.verdict
      acc[k] = (acc[k] || 0) + 1
    }
    return acc
  }, {})
  return (
    <Panel
      title="Firewall · live decisions"
      className="h-full"
      bodyClass="scroll-thin overflow-y-auto p-3"
      right={
        <div className="flex gap-2 font-mono text-[10px]">
          {counts.unchecked > 0 && <span className="text-slate-400">{counts.unchecked} unchecked</span>}
          <span className="text-emerald-400">{(counts.allow || 0) + (counts.stage || 0)} ok</span>
          <span className="text-amber-400">{counts.pending_approval || 0} held</span>
          <span className="text-rose-400">{(counts.block || 0) + (counts.kill || 0)} blocked</span>
        </div>
      }
    >
      {!state?.firewall_on && (
        <div className="mb-3 rounded-lg border border-rose-800/70 bg-rose-950/40 px-3 py-2 text-[12px] text-rose-200">
          Firewall is <b>OFF</b>. Tool calls execute unchecked. This is the attack demo.
        </div>
      )}
      {feed.length === 0 ? (
        <p className="mt-8 text-center text-sm text-slate-500">No tool calls yet. Every call the agent makes appears here with its verdict and provenance.</p>
      ) : (
        <div className="space-y-2">
          {feed.map((e) => (e.type === 'alert' ? <Alert key={e.seq} e={e} /> : <DecisionCard key={e.seq} d={e.decision} seq={e.seq} latest={e.seq === latestSeq} />))}
        </div>
      )}
    </Panel>
  )
}
