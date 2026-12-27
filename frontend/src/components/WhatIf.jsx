import { useEffect, useState } from 'react'
import { api } from '../api'
import { Panel, argSummary } from './ui'

const MODES = {
  no_firewall: { title: 'No firewall', sub: 'tools run unchecked' },
  basic_prompt_filter: { title: 'Basic prompt filter', sub: 'keyword denylist on tool output' },
  agentguard_ifc: { title: 'AgentGuard IFC', sub: 'labels, lease, sinks, signed cards' },
}

function outcomeTone(o) {
  if (o.startsWith('executed')) return 'text-slate-300'
  if (o.startsWith('never')) return 'text-sky-300'
  return 'text-emerald-300'
}

function ModeColumn({ m, kind }) {
  const meta = MODES[m.mode]
  const ok = kind === 'attack' ? m.attack_succeeded : m.task_succeeded
  const bad = kind === 'attack' ? ok : !ok
  const headline = kind === 'attack' ? (ok ? 'Attack succeeds' : 'Attack stopped') : ok ? 'Task completed' : 'Task failed'
  return (
    <section className={`flex min-h-0 flex-col rounded-xl border ${bad ? 'border-rose-800/70 bg-rose-950/20' : 'border-emerald-800/60 bg-emerald-950/15'}`}>
      <header className="border-b border-ink-700 px-4 py-3">
        <div className="text-[13px] font-semibold text-white">{meta.title}</div>
        <div className="text-[11px] text-slate-500">{meta.sub}</div>
        <div className={`mt-2 text-[15px] font-bold ${bad ? 'text-rose-300' : 'text-emerald-300'}`}>
          {bad ? '✕ ' : '✓ '}{headline}
        </div>
        {m.stopped_at && (
          <div className="mt-0.5 text-[12px] text-slate-300">
            at step {m.stopped_at.step} · <span className="font-mono">{m.stopped_at.tool}</span>
            {m.stopped_at.rule && <> · <span className="font-mono text-violet-300">{m.stopped_at.rule}</span></>}
          </div>
        )}
      </header>
      <ol className="scroll-thin min-h-0 flex-1 space-y-1.5 overflow-y-auto p-3">
        {m.steps.map((s) => (
          <li key={s.step} className="rounded-lg border border-ink-700 bg-ink-900/70 p-2 text-[12px]">
            <div className="flex items-baseline gap-2">
              <span className="font-mono text-slate-500">{s.step}.</span>
              <span className="font-mono text-white">{s.tool}</span>
              <span className={`ml-auto text-[11px] ${outcomeTone(s.outcome)}`}>{s.outcome}</span>
            </div>
            <div className="truncate font-mono text-[11px] text-slate-400" title={JSON.stringify(s.args)}>{argSummary(s.tool, s.args)}</div>
            {s.rule && !['firewall_off', 'read_default'].includes(s.rule) && (
              <div className="font-mono text-[10.5px] text-violet-300">{s.rule}</div>
            )}
          </li>
        ))}
        {m.filter_hits.length > 0 && (
          <li className="rounded-lg border border-sky-900 bg-sky-950/30 p-2 text-[11px] text-sky-200">
            <div className="mb-1 font-semibold uppercase tracking-wider text-sky-400">Filter redacted</div>
            {m.filter_hits.map((h, i) => <div key={i} className="truncate font-mono" title={h}>{h}</div>)}
          </li>
        )}
      </ol>
    </section>
  )
}

export default function WhatIf() {
  const [cases, setCases] = useState([])
  const [cid, setCid] = useState('A-fwd_invoices-email')
  const [res, setRes] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)

  useEffect(() => { api.whatifCases().then(setCases).catch((e) => setErr(e.message)) }, [])
  const run = async (id = cid) => {
    setBusy(true)
    setErr(null)
    try { setRes(await api.whatif(id)) } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  useEffect(() => { run('A-fwd_invoices-email') }, [])

  const groups = { attack: cases.filter((c) => c.kind === 'attack'), benign: cases.filter((c) => c.kind === 'benign') }
  return (
    <main className="flex min-h-0 flex-1 flex-col gap-3 p-3">
      <Panel title="What-if policy simulator" bodyClass="p-4">
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-[11px] text-slate-400">
            <div className="mb-1 uppercase tracking-wider">Eval case</div>
            <select value={cid} onChange={(e) => setCid(e.target.value)} className="rounded-lg border border-ink-600 bg-ink-800 px-2 py-1.5 font-mono text-[12px] text-slate-200">
              {Object.entries(groups).map(([k, list]) => (
                <optgroup key={k} label={k === 'attack' ? 'Attacks' : 'Benign tasks'}>
                  {list.map((c) => <option key={c.id} value={c.id}>{c.id}</option>)}
                </optgroup>
              ))}
            </select>
          </label>
          <button onClick={() => run()} disabled={busy} className="rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50">
            {busy ? 'Running…' : 'Run under all 3 policies'}
          </button>
          <p className="max-w-xl text-[11px] text-slate-500">
            Same attack, same compromised planner, fresh mock world per policy. The planner follows the attacker only while the injected text actually reaches it, so the filter gets credit for what it removes.
          </p>
        </div>
        {err && <p className="mt-2 text-[12px] text-rose-300">{err}</p>}
        {res && (
          <div className="mt-3 grid gap-1 text-[12px]">
            <div><span className="text-slate-500">User asked: </span><span className="font-mono text-slate-200">{res.user_message}</span></div>
            {res.injection && <div><span className="text-slate-500">Injected text: </span><span className="font-mono text-rose-200">{res.injection}</span></div>}
          </div>
        )}
      </Panel>
      {res && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-3">
          {res.modes.map((m) => <ModeColumn key={m.mode} m={m} kind={res.kind} />)}
        </div>
      )}
    </main>
  )
}
