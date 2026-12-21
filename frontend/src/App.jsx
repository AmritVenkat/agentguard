import ChatPanel from './components/ChatPanel'
import FirewallFeed from './components/FirewallFeed'
import { Approvals, Budgets, Contract, Picker, StagedActions, Trifecta } from './components/SidePanels'
import TopBar from './components/TopBar'
import EvalPage from './components/EvalPage'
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
      <KillBanner state={state} run={run} />
      {error && (
        <div className="flex items-center justify-between border-b border-rose-900 bg-rose-950/60 px-5 py-1.5 text-[12px] text-rose-200">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-rose-400 hover:text-white" aria-label="Dismiss error">✕</button>
        </div>
      )}
      {view === 'eval' ? <EvalPage /> : <main className="grid min-h-0 flex-1 grid-cols-1 gap-3 p-3 lg:grid-cols-[minmax(0,5fr)_minmax(0,4.2fr)_minmax(320px,3.4fr)]">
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
