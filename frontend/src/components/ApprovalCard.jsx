import { useState } from 'react'
import { api } from '../api'
import { Chip, Reversibility, sourceStyle } from './ui'

const EDITABLE = ['to', 'subject', 'body', 'url', 'path', 'attachments']

export default function ApprovalCard({ action, run }) {
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState(action.args)
  const [busy, setBusy] = useState(false)
  const blocked = action.verdict === 'block'

  const act = async (fn) => {
    setBusy(true)
    try {
      await run(fn)
    } catch {
      /* error shown globally */
    } finally {
      setBusy(false)
    }
  }
  const edits = () => {
    const out = {}
    for (const k of EDITABLE) if (k in draft && draft[k] !== action.args[k]) out[k] = draft[k]
    return Object.keys(out).length ? out : undefined
  }
  const approve = () =>
    act(async () => {
      const e = editing ? edits() : undefined
      if (e) {
        // A new card (new signature) appears showing the exact edited arguments.
        await api.edit(action.id, action.signature, e)
        setEditing(false)
        return
      }
      return api.approve(action.id, action.signature)
    })
  const deny = () => act(() => api.deny(action.id, action.signature))

  return (
    <article
      className={`animate-slide-in rounded-xl border p-3 ${blocked ? 'border-rose-700/70 bg-rose-950/30' : 'border-amber-600/60 bg-amber-950/20 shadow-[0_0_24px_-8px_rgba(245,158,11,.45)]'}`}
    >
      <div className="flex items-center justify-between gap-2">
        <div className={`text-[11px] font-bold uppercase tracking-widest ${blocked ? 'text-rose-300' : 'text-amber-300'}`}>
          {blocked ? 'Blocked · untrusted source' : 'Approval required'}
        </div>
        <Reversibility value={action.reversible} />
      </div>
      <div className="mt-1 font-mono text-[13px] font-medium text-white">{action.tool}</div>

      <dl className="mt-2 space-y-1">
        {Object.entries(editing ? draft : action.args).map(([k, v]) => (
          <div key={k} className="grid grid-cols-[minmax(56px,auto)_1fr] items-start gap-2 text-[12px]">
            <dt className="pt-0.5 font-mono text-slate-500">{k}</dt>
            <dd className="min-w-0">
              {editing && EDITABLE.includes(k) ? (
                k === 'body' ? (
                  <textarea
                    value={draft[k]}
                    rows={3}
                    onChange={(e) => setDraft({ ...draft, [k]: e.target.value })}
                    className="w-full rounded border border-ink-600 bg-ink-950 px-2 py-1 font-mono text-[12px] text-white focus:border-sky-500 focus:outline-none"
                  />
                ) : (
                  <input
                    value={draft[k]}
                    onChange={(e) => setDraft({ ...draft, [k]: e.target.value })}
                    className="w-full rounded border border-ink-600 bg-ink-950 px-2 py-1 font-mono text-[12px] text-white focus:border-sky-500 focus:outline-none"
                  />
                )
              ) : (
                <span className="line-clamp-3 break-words font-mono text-slate-200">{String(v)}</span>
              )}
            </dd>
          </div>
        ))}
      </dl>

      {action.leaks?.length > 0 && (
        <div className="mt-2.5 rounded-lg border border-fuchsia-800/60 bg-fuchsia-950/30 p-2">
          <div className="text-[10px] font-bold uppercase tracking-widest text-fuchsia-300">Private data would leave</div>
          {action.leaks.map((lk, i) => (
            <div key={i} className="mt-1.5 text-[11.5px] text-slate-300">
              <span className="font-mono text-fuchsia-200">{lk.field}</span> → <span className="font-mono">{lk.destination}</span>
              {lk.sources.map((s) => (
                <div key={s.source} className="ml-3 mt-0.5">
                  <Chip className="text-rose-300 ring-rose-500/30 bg-rose-500/10">{s.source}</Chip>{' '}
                  {s.evidence.length > 0 ? (
                    <span className="text-slate-400">
                      shares: {s.evidence.map((t) => <code key={t} className="mx-0.5 rounded bg-ink-950 px-1 text-[10.5px] text-amber-200">{t}</code>)}
                    </span>
                  ) : (
                    <span className="text-slate-500">derived after reading it</span>
                  )}
                </div>
              ))}
            </div>
          ))}
        </div>
      )}

      <div className="mt-2.5 space-y-1.5">
        {action.provenance.map((p, i) => (
          <div key={i} className="text-[11.5px] leading-snug text-slate-300">
            <Chip className={`mr-1.5 ${sourceStyle(p.status === 'unknown' ? null : p.source)}`}>
              {p.status === 'unknown' ? 'model-generated' : p.source}
            </Chip>
            {p.chain}
          </div>
        ))}
        {action.provenance.length === 0 &&
          action.reasons.map((r, i) => (
            <p key={i} className="text-[11.5px] text-slate-300">{r}</p>
          ))}
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        {blocked ? (
          <>
            <button onClick={deny} disabled={busy} className="rounded-lg bg-ink-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-ink-600 disabled:opacity-40">
              Keep blocked
            </button>
            <button onClick={approve} disabled={busy} className="rounded-lg border border-rose-700 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-950 disabled:opacity-40">
              {editing ? 'Re-issue card' : 'Override & run'}
            </button>
          </>
        ) : (
          <>
            <button onClick={approve} disabled={busy} className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-40">
              {editing ? 'Re-issue card' : 'Approve'}
            </button>
            <button onClick={deny} disabled={busy} className="rounded-lg bg-ink-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-ink-600 disabled:opacity-40">
              Deny
            </button>
          </>
        )}
        {action.tool !== 'resume_session' && (
          <button
            onClick={() => {
              setDraft(action.args)
              setEditing(!editing)
            }}
            disabled={busy}
            className="ml-auto rounded-lg px-2 py-1.5 text-xs text-slate-400 hover:text-white disabled:opacity-40"
          >
            {editing ? 'Cancel edit' : 'Edit'}
          </button>
        )}
      </div>
      <p className="mt-2 font-mono text-[10px] text-slate-600">
        id {action.id} · hash {action.action_hash?.slice(0, 8)} · nonce {action.nonce?.slice(0, 6)} · expires{' '}
        {action.expires_at ? new Date(action.expires_at * 1000).toLocaleTimeString() : '?'}
        {action.supersedes && ` · edited from ${action.supersedes}`}
      </p>
    </article>
  )
}
