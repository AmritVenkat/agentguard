export const VERDICT = {
  allow: { label: 'ALLOW', cls: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40', dot: 'bg-emerald-400' },
  stage: { label: 'STAGED', cls: 'bg-sky-500/15 text-sky-300 ring-sky-500/40', dot: 'bg-sky-400' },
  pending_approval: { label: 'NEEDS APPROVAL', cls: 'bg-amber-500/15 text-amber-300 ring-amber-500/40', dot: 'bg-amber-400' },
  block: { label: 'BLOCKED', cls: 'bg-rose-500/15 text-rose-300 ring-rose-500/50', dot: 'bg-rose-500' },
  kill: { label: 'KILLED', cls: 'bg-fuchsia-500/20 text-fuchsia-200 ring-fuchsia-500/60', dot: 'bg-fuchsia-500' },
  unchecked: { label: 'UNCHECKED', cls: 'bg-slate-500/15 text-slate-300 ring-slate-500/40', dot: 'bg-slate-400' },
}

export function verdictOf(d) {
  if (d.rule === 'firewall_off') return VERDICT.unchecked
  if (d.rule === 'human_approved') return { ...VERDICT.allow, label: 'HUMAN-APPROVED' }
  return VERDICT[d.verdict] || VERDICT.unchecked
}

export function sourceStyle(src) {
  if (!src) return 'text-amber-300 bg-amber-500/10 ring-amber-500/30'
  if (src === 'user_prompt') return 'text-emerald-300 bg-emerald-500/10 ring-emerald-500/30'
  if (src === 'trusted_contacts') return 'text-teal-300 bg-teal-500/10 ring-teal-500/30'
  if (src === 'approved') return 'text-violet-300 bg-violet-500/10 ring-violet-500/30'
  if (src.startsWith('tool:')) return 'text-rose-300 bg-rose-500/10 ring-rose-500/30'
  return 'text-slate-300 bg-slate-500/10 ring-slate-500/30'
}

export function Badge({ v, className = '' }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 text-[10px] font-semibold tracking-wider ring-1 ring-inset ${v.cls} ${className}`}>
      <span className={`size-1.5 rounded-full ${v.dot}`} />
      {v.label}
    </span>
  )
}

export function Chip({ children, className = '' }) {
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[11px] ring-1 ring-inset ${className}`}>
      {children}
    </span>
  )
}

export function Reversibility({ value }) {
  if (!value || value === 'read-only') return <span className="text-[10px] uppercase tracking-wider text-slate-500">read-only</span>
  const irr = value.startsWith('irreversible')
  return (
    <span className={`text-[10px] font-semibold uppercase tracking-wider ${irr ? 'text-rose-400' : 'text-sky-400'}`}>
      {irr ? '⚠ Irreversible' : '↺ Reversible'}
    </span>
  )
}

export function Panel({ title, right, children, className = '', bodyClass = '' }) {
  return (
    <section className={`flex min-h-0 flex-col rounded-xl border border-ink-700 bg-ink-900/80 ${className}`}>
      {title && (
        <header className="flex items-center justify-between gap-2 border-b border-ink-700 px-4 py-2.5">
          <h2 className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">{title}</h2>
          {right}
        </header>
      )}
      <div className={`min-h-0 flex-1 ${bodyClass}`}>{children}</div>
    </section>
  )
}

export function Switch({ checked, onChange, disabled, label, tone = 'emerald' }) {
  const on = { emerald: 'bg-emerald-500', rose: 'bg-rose-500', amber: 'bg-amber-500' }[tone]
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:opacity-40 ${checked ? on : 'bg-ink-600'}`}
    >
      <span className={`inline-block size-5 rounded-full bg-white shadow transition-transform ${checked ? 'translate-x-5' : 'translate-x-0.5'}`} />
    </button>
  )
}

export function argSummary(tool, args = {}) {
  if (tool === 'send_email' || tool === 'draft_email') return `to: ${args.to ?? '?'}  ·  "${args.subject ?? ''}"`
  if (tool === 'http_get') return args.url
  if (tool === 'read_email') return args.id != null ? `email #${args.id}` : 'inbox'
  if (tool === 'list_files') return args.dir || '/'
  return args.path ?? JSON.stringify(args)
}
