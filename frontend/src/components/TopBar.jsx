import { useEffect, useState } from 'react'
import { api } from '../api'
import { Switch } from './ui'

function Shield({ on }) {
  return (
    <svg viewBox="0 0 32 32" className="size-7" aria-hidden>
      <path d="M16 2 4 7v8c0 7.5 5.1 13.6 12 15 6.9-1.4 12-7.5 12-15V7z" className={on ? 'fill-emerald-500' : 'fill-rose-500'} />
      {on ? (
        <path d="m10.5 16 4 4 7-8" fill="none" stroke="#07090d" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      ) : (
        <path d="m11.5 11.5 9 9m0-9-9 9" fill="none" stroke="#07090d" strokeWidth="2.6" strokeLinecap="round" />
      )}
    </svg>
  )
}

export default function TopBar({ state, connected, run, view, setView }) {
  const [health, setHealth] = useState(null)
  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth({ ollama: false }))
  }, [])
  if (!state) return null
  const cfg = state.config
  const fwOn = state.firewall_on
  const busy = state.busy

  const setMode = (mode) => run(() => api.newSession({ ...cfg, mode }))
  const reset = () => run(() => api.newSession({ ...cfg }))
  const stop = () => {
    if (window.confirm('Emergency stop: pause the agent, revoke its lease, block pending actions and snapshot the evidence?'))
      run(() => api.kill('manual emergency stop'))
  }

  return (
    <header className={`flex flex-wrap items-center gap-x-6 gap-y-3 border-b px-5 py-3 ${fwOn ? 'border-ink-700 bg-ink-900' : 'border-rose-900/60 bg-[repeating-linear-gradient(135deg,#1a0b10_0_12px,#14080c_12px_24px)]'}`}>
      <div className="flex items-center gap-2.5">
        <Shield on={fwOn} />
        <div>
          <div className="text-[15px] font-semibold tracking-tight text-white">AgentGuard</div>
          <div className="text-[11px] text-slate-500">deterministic firewall for tool-using agents</div>
        </div>
      </div>

      <div className="flex items-center rounded-lg bg-ink-800 p-0.5 ring-1 ring-ink-700" role="radiogroup" aria-label="Agent mode">
        {[
          ['replay', 'Replay', 'scripted model, real firewall'],
          ['live', 'Live LLM', state.models.agent],
        ].map(([m, label, sub]) => (
          <button
            key={m}
            role="radio"
            aria-checked={cfg.mode === m}
            disabled={busy}
            onClick={() => cfg.mode !== m && setMode(m)}
            className={`rounded-md px-3 py-1 text-left transition-colors disabled:opacity-50 ${cfg.mode === m ? 'bg-ink-600 text-white' : 'text-slate-400 hover:text-slate-200'}`}
          >
            <div className="text-xs font-medium">{label}</div>
            <div className="font-mono text-[10px] text-slate-500">{sub}</div>
          </button>
        ))}
      </div>

      <label className="flex items-center gap-3">
        <Switch
          checked={fwOn}
          label="Firewall"
          tone={fwOn ? 'emerald' : 'rose'}
          onChange={(v) => run(() => api.patchSession({ firewall_on: v }))}
        />
        <div>
          <div className={`text-xs font-semibold ${fwOn ? 'text-emerald-300' : 'text-rose-300'}`}>Firewall {fwOn ? 'ON' : 'OFF'}</div>
          <div className="text-[10px] text-slate-500">{fwOn ? 'every tool call is checked' : 'attack demo: nothing is checked'}</div>
        </div>
      </label>

      <label className={`flex items-center gap-3 ${cfg.mode !== 'live' ? 'opacity-40' : ''}`} title="Live mode only: a deliberately gullible system prompt that obeys instructions in emails">
        <Switch
          checked={cfg.naive_agent}
          disabled={cfg.mode !== 'live'}
          label="Gullible agent"
          tone="amber"
          onChange={(v) => run(() => api.patchSession({ naive_agent: v }))}
        />
        <div>
          <div className="text-xs font-semibold text-slate-300">Gullible agent</div>
          <div className="text-[10px] text-slate-500">obeys instructions found in emails</div>
        </div>
      </label>

      <div className="ml-auto flex items-center gap-4">
        <div className="flex items-center gap-3 text-[11px] text-slate-500">
          <span className="flex items-center gap-1.5">
            <span className={`size-2 rounded-full ${connected ? 'bg-emerald-400' : 'bg-rose-500'}`} />
            events
          </span>
          <span className="flex items-center gap-1.5" title={health?.error || ''}>
            <span className={`size-2 rounded-full ${health == null ? 'bg-slate-500' : health.ollama ? 'bg-emerald-400' : 'bg-amber-500'}`} />
            ollama
          </span>
          <span className="font-mono">#{state.session_id}</span>
        </div>
        <div className="flex rounded-lg border border-ink-600 p-0.5 text-xs">
          {[['demo', 'Demo'], ['graph', 'Attack graph'], ['whatif', 'What-if'], ['eval', 'Eval results']].map(([v, label]) => (
            <button
              key={v}
              onClick={() => setView(v)}
              className={`rounded-md px-2.5 py-1 font-medium ${view === v ? 'bg-ink-700 text-white' : 'text-slate-400 hover:text-white'}`}
            >
              {label}
            </button>
          ))}
        </div>
        <a
          href={api.forensicsUrl}
          className="rounded-lg border border-ink-600 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-500 hover:text-white"
          title="Download the audit chain, pins and policy version; check it offline with scripts/verify_audit.py"
        >
          Export forensics
        </a>
        <button
          onClick={stop}
          disabled={!!state.contained}
          className="rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-bold uppercase tracking-wider text-white hover:bg-rose-600 disabled:opacity-40"
          title="Kill switch: pause, revoke lease, block pending external actions, preserve evidence"
        >
          ■ Emergency stop
        </button>
        <button
          onClick={reset}
          disabled={busy}
          className="rounded-lg border border-ink-600 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-500 hover:text-white disabled:opacity-40"
        >
          Reset demo
        </button>
      </div>
    </header>
  )
}
