import ChatPanel from './components/ChatPanel'
import FirewallFeed from './components/FirewallFeed'
import { Approvals, Budgets, Contract, Picker, StagedActions, Trifecta } from './components/SidePanels'
import TopBar from './components/TopBar'
import EvalPage from './components/EvalPage'
import AttackGraph from './components/AttackGraph'
import WhatIf from './components/WhatIf'
import { useState } from 'react'
import { api } from './api'
import { useAgentGuard } from './useAgentGuard'

function KillBanner({ state, run }) {
  if (!state.killed) return null
  return (
    <div role="alert" className="flex items-center gap-4 border-b border-fuchsia-700 bg-fuchsia-950 px-5 py-2.5">
      <span className="pulse-ring flex size-7 items-center justify-center rounded-full bg-fuchsia-600 text-sm font-black text-white">!</span>
      <div className="min-w-0 flex-1">
        <div className="text-[12px] font-bold uppercase tracking-widest text-fuchsia-200">
          Honeytoken tripped · session paused · trip {state.trips}/{state.max_trips}
        </div>
        <div className="truncate font-mono text-[12px] text-fuchsia-300">{state.killed}</div>
      </div>
      {state.trips < state.max_trips && (
        <button
          onClick={() => run(() => api.resume(state.reset_token))}
          className="rounded-lg border border-fuchsia-500 px-3 py-1.5 text-xs font-semibold text-fuchsia-100 hover:bg-fuchsia-900"
          title="Human reset: clears the agent's memory and resumes this session"
        >
          Reset &amp; resume
        </button>
      )}
      <button
        onClick={() => run(() => api.newSession({ ...state.config }))}
        className="rounded-lg bg-fuchsia-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-fuchsia-500"
      >
        Start new session
      </button>
    </div>
  )
}

function ContainmentBanner({ state, run }) {
  if (!state.contained) return null
  const snap = state.forensic_snapshots?.[state.forensic_snapshots.length - 1]
  const waiting = state.pending.some((p) => p.tool === 'resume_session')
  return (
    <div role="alert" className="flex flex-wrap items-center gap-4 border-b border-rose-700 bg-rose-950 px-5 py-2.5">
      <span className="flex size-7 items-center justify-center rounded-full bg-rose-600 text-sm font-black text-white">■</span>
      <div className="min-w-0 flex-1">
        <div className="text-[12px] font-bold uppercase tracking-widest text-rose-200">
          Emergency stop · session {state.session_state} · lease revoked · pending actions blocked
        </div>
        <div className="truncate font-mono text-[11.5px] text-rose-300">
          {state.contained}{snap && <> · evidence snapshot sha256 {snap.sha256.slice(0, 16)}…</>}
        </div>
      </div>
      <a href={api.forensicsUrl} className="rounded-lg border border-rose-500 px-3 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-900">
        Export forensics
      </a>
      <button
        onClick={() => run(() => api.resumeRequest())}
        className="rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500"
        title="Issues a short-lived signed card. Approve it in 'Your decision'. Typing in chat never resumes."
      >
        {waiting ? 'Re-issue resume card' : 'Request signed resume card'}
      </button>
    </div>
  )
}

export default function App() {
  const { state, events, connected, error, setError, run } = useAgentGuard()
  const [view, setView] = useState('demo')

  if (!state) {
    return (
      <div className="flex h-full items-center justify-center text-sm text-slate-500">
        {error ? `Backend unreachable (${error}). Start it with: uvicorn main:app --port 8000` : 'Connecting to AgentGuard…'}
      </div>
    )
  }

  return (
    <div className="flex h-full flex-col">
      <TopBar state={state} connected={connected} run={run} view={view} setView={setView} />
      <ContainmentBanner state={state} run={run} />
      {!state.contained && <KillBanner state={state} run={run} />}
      {error && (
        <div className="flex items-center justify-between border-b border-rose-900 bg-rose-950/60 px-5 py-1.5 text-[12px] text-rose-200">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-rose-400 hover:text-white" aria-label="Dismiss error">✕</button>
        </div>
      )}
      {view === 'graph' ? <AttackGraph events={events} /> : view === 'whatif' ? <WhatIf /> : view === 'eval' ? <EvalPage /> : <main className="grid min-h-0 flex-1 grid-cols-1 gap-3 p-3 lg:grid-cols-[minmax(0,5fr)_minmax(0,4.2fr)_minmax(320px,3.4fr)]">
        <div className="min-h-[60vh] lg:min-h-0">
          <ChatPanel state={state} events={events} run={run} />
        </div>
        <div className="min-h-[50vh] lg:min-h-0">
          <FirewallFeed state={state} events={events} />
        </div>
        <aside className="scroll-thin flex min-h-0 flex-col gap-3 overflow-y-auto">
          <Picker state={state} run={run} />
          <Approvals state={state} run={run} />
          <Trifecta state={state} run={run} />
          <StagedActions state={state} run={run} />
          <Contract state={state} />
          <Budgets state={state} />
        </aside>
      </main>}
    </div>
  )
}
