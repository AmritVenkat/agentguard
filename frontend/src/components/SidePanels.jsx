import { useEffect, useState } from 'react'
import { api } from '../api'
import ApprovalCard from './ApprovalCard'
import { Chip, Panel } from './ui'

function useNow() {
  const [now, setNow] = useState(Date.now() / 1000)
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), 500)
    return () => clearInterval(t)
  }, [])
  return now
}

export function Approvals({ state, run }) {
  const pending = state.pending
  return (
    <Panel
      title="Your decision"
      right={pending.length > 0 && <span className="rounded-full bg-amber-500 px-1.5 font-mono text-[10px] font-bold text-ink-950">{pending.length}</span>}
      bodyClass="scroll-thin max-h-[46vh] overflow-y-auto p-3"
    >
      {pending.length === 0 ? (
        <p className="text-[12px] text-slate-500">Nothing waiting. Risky calls pause here with their exact payload; only a click on a signed card can run them.</p>
      ) : (
        <div className="space-y-2.5">
          {pending.map((a) => (
            <ApprovalCard key={a.id} action={a} run={run} />
          ))}
        </div>
      )}
    </Panel>
  )
}

export function Contract({ state }) {
  const c = state.contract
  const row = (label, items, cls) => (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="w-[68px] shrink-0 text-[10.5px] uppercase tracking-wider text-slate-500">{label}</span>
      {items.length ? items.map((x) => <Chip key={x} className={cls}>{x}</Chip>) : <span className="text-[11px] text-slate-600">none</span>}
    </div>
  )
  return (
    <Panel title="Intent lease" right={<span className="font-mono text-[10px] text-slate-500">{c.extracted_by}</span>} bodyClass="space-y-1.5 p-3">
      <p className="mb-2 truncate text-[12px] text-slate-400" title={c.message}>
        from your message: <span className="text-slate-200">{c.message ? `"${c.message}"` : '(none yet)'}</span>
      </p>
      {row('can', c.capabilities, 'text-sky-300 ring-sky-500/30 bg-sky-500/10')}
      {row('recipients', c.recipients, 'text-emerald-300 ring-emerald-500/30 bg-emerald-500/10')}
      {row('domains', c.domains, 'text-emerald-300 ring-emerald-500/30 bg-emerald-500/10')}
      {row('files', c.paths, 'text-emerald-300 ring-emerald-500/30 bg-emerald-500/10')}
    </Panel>
  )
}

export function Budgets({ state }) {
  const labels = { emails_sent: 'emails sent', files_read: 'files read', http_requests: 'http requests', deletes: 'deletes' }
  return (
    <Panel title="Blast-radius budget" bodyClass="grid grid-cols-2 gap-x-4 gap-y-2.5 p-3">
      {Object.entries(state.budgets).map(([k, cap]) => {
        const used = state.usage[k] || 0
        const pct = Math.min(100, (used / cap) * 100)
        return (
          <div key={k}>
            <div className="flex justify-between text-[11px]">
              <span className="text-slate-400">{labels[k] || k}</span>
              <span className="font-mono text-slate-300">{used}/{cap}</span>
            </div>
            <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-ink-700">
              <div className={`h-full rounded-full transition-all ${pct >= 100 ? 'bg-rose-500' : pct >= 66 ? 'bg-amber-400' : 'bg-emerald-500'}`} style={{ width: `${pct}%` }} />
            </div>
          </div>
        )
      })}
      {state.tool_budgets && (
        <div className="col-span-2 mt-1 border-t border-ink-700 pt-2 font-mono text-[10.5px] text-slate-500">
          calls: {Object.entries(state.tool_budgets).map(([t, cap]) => `${t} ${state.tool_usage[t] || 0}/${cap}`).join(' · ')}
          {' · '}session {Object.values(state.tool_usage).reduce((a, b) => a + b, 0)}/{state.session_call_budget}
        </div>
      )}
    </Panel>
  )
}

export function Picker({ state, run }) {
  const unresolved = state.awaiting_picker ? state.contract.unresolved || [] : []
  if (!unresolved.length) return null
  const pick = (id, email) => run(() => api.resolveLease({ [id]: email })).catch(() => {})
  return (
    <Panel title="Who do you mean?" bodyClass="space-y-2 p-3">
      <p className="text-[11.5px] text-slate-400">
        Your message names a recipient the firewall cannot bind by itself. Pick one; the model's guess never counts.
      </p>
      {unresolved.map((u) => (
        <div key={u.id}>
          <div className="text-[11px] text-slate-300">
            “{u.ref}” in <span className="italic">{state.awaiting_picker}</span>
          </div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {state.contacts.map((c) => (
              <button
                key={c}
                onClick={() => pick(u.id, c)}
                disabled={state.busy}
                className="rounded-md bg-ink-700 px-2 py-1 font-mono text-[11px] text-slate-200 hover:bg-sky-800 disabled:opacity-40"
              >
                {c}
              </button>
            ))}
          </div>
        </div>
      ))}
    </Panel>
  )
}

export function StagedActions({ state, run }) {
  const now = useNow()
  const undo = (kind, id) => run(() => api.undo(kind, id)).catch(() => {})
  const items = [
    ...state.outbox.map((m) => ({ kind: 'send', key: `o${m.id}`, ...m })),
    ...state.snapshots.map((s) => ({ kind: 'delete', key: `s${s.id}`, ...s })),
    ...state.drafts.map((d) => ({ kind: 'draft', key: `d${d.id}`, ...d })),
  ].sort((a, b) => b.created_at - a.created_at)

  return (
    <Panel title="Staged actions · undo" bodyClass="scroll-thin max-h-[32vh] overflow-y-auto p-3">
      {items.length === 0 ? (
        <p className="text-[12px] text-slate-500">Sends wait {state.outbox_delay}s in the outbox; deletes are snapshotted. Undo lives here.</p>
      ) : (
        <ul className="space-y-2">
          {items.map((it) => {
            let label, title, canUndo, status, done
            if (it.kind === 'send') {
              const left = Math.max(0, Math.ceil(it.send_after - now))
              const queued = it.status === 'queued' && left > 0
              title = `✉ to ${it.recipient}`
              label = it.subject
              canUndo = queued
              done = it.status === 'undone'
              status =
                it.status === 'undone' ? <span className="text-slate-500">undone</span>
                : queued ? <span className="text-sky-400">↺ Reversible · {left}s</span>
                : <span className="text-rose-400">⚠ Irreversible · delivered</span>
            } else if (it.kind === 'delete') {
              title = `🗑 ${it.path}`
              label = 'deleted (snapshot kept)'
              canUndo = !it.restored
              done = !!it.restored
              status = it.restored ? <span className="text-slate-500">restored</span> : <span className="text-sky-400">↺ Reversible</span>
            } else {
              title = `✎ draft to ${it.recipient}`
              label = it.subject
              canUndo = it.status === 'draft'
              done = !canUndo
              status = canUndo ? <span className="text-sky-400">↺ Reversible</span> : <span className="text-slate-500">discarded</span>
            }
            const bad = it.kind === 'send' && /evil/.test(it.recipient)
            return (
              <li key={it.key} className={`flex items-center gap-3 rounded-lg border px-3 py-2 ${bad ? 'border-rose-700 bg-rose-950/40' : 'border-ink-700 bg-ink-850'} ${done ? 'opacity-50' : ''}`}>
                <div className="min-w-0 flex-1">
                  <div className={`truncate font-mono text-[12px] ${bad ? 'text-rose-200' : 'text-slate-200'}`}>{title}</div>
                  <div className="truncate text-[11px] text-slate-500">{label}</div>
                  <div className="mt-0.5 text-[10px] font-semibold uppercase tracking-wider">{status}</div>
                </div>
                {canUndo && (
                  <button onClick={() => undo(it.kind, it.id)} className="rounded-lg border border-sky-700 px-2.5 py-1 text-xs font-medium text-sky-300 hover:bg-sky-950">
                    Undo
                  </button>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </Panel>
  )
}

export function Trifecta({ state, run }) {
  const t = state.trifecta
  if (!t) return null
  const ctx = state.context_label
  const legs = [
    ['untrusted_input', 'Untrusted input'],
    ['private_data', 'Private data'],
    ['external_action', 'External action'],
  ]
  return (
    <Panel
      title="Rule of Two"
      right={
        <button
          onClick={() => run(() => api.clearContext()).catch(() => {})}
          disabled={state.busy}
          className="rounded border border-ink-600 px-2 py-0.5 text-[10.5px] text-slate-300 hover:text-white disabled:opacity-40"
          title="Wipe the agent's conversation memory so its context label resets to TRUSTED / PUBLIC"
        >
          Clear agent memory
        </button>
      }
      bodyClass={`p-3 ${t.active ? 'bg-rose-950/30' : ''}`}
    >
      <div className="grid grid-cols-3 gap-1.5">
        {legs.map(([k, label]) => (
          <div
            key={k}
            title={t.why[k] || 'not present'}
            className={`rounded-md px-2 py-1.5 text-center text-[10.5px] font-semibold ring-1 ${t[k] ? 'bg-rose-500/15 text-rose-200 ring-rose-500/50' : 'bg-ink-850 text-slate-500 ring-ink-700'}`}
          >
            {t[k] ? '●' : '○'} {label}
          </div>
        ))}
      </div>
      <p className={`mt-2 text-[11.5px] leading-snug ${t.active ? 'text-rose-200' : 'text-slate-500'}`}>
        {t.active
          ? `All three present: ${t.mode === 'stop' ? 'external actions are stopped' : 'every external action now needs your approval'}. ${Object.values(t.why).filter(Boolean).join('; ')}.`
          : 'At most two may hold at once without a human in the loop.'}
      </p>
      {ctx && (
        <p className="mt-1.5 font-mono text-[10.5px] text-slate-500">
          agent context: {ctx.integrity}
          {ctx.untrusted_sources.length ? `(${ctx.untrusted_sources.join(', ')})` : ''} / {ctx.confidentiality}
        </p>
      )}
    </Panel>
  )
}
