// Renders model output as a tiny safe markdown subset, built from React nodes
// (never innerHTML). Images are NEVER loaded: they become an inert chip. Links are
// clickable only for allowlisted domains. The server already sanitizes when the
// firewall is on; this is the second, client-side layer.
const TOKEN = /(!\[[^\]]*\]\([^)]*\)|\[[^\]]+\]\([^)]+\)|\*\*[^*]+\*\*|`[^`]+`|https?:\/\/[^\s)]+)/g

function domainOf(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, '')
  } catch {
    return ''
  }
}

function allowed(url, allow) {
  const d = domainOf(url)
  return !!d && allow.some((a) => d === a || d.endsWith(`.${a}`))
}

function Inline({ text, allow }) {
  const parts = text.split(TOKEN)
  return parts.map((p, i) => {
    if (!p) return null
    let m
    if ((m = p.match(/^!\[([^\]]*)\]\(([^)]*)\)$/))) {
      return (
        <span key={i} className="mx-0.5 rounded bg-rose-950 px-1.5 py-0.5 font-mono text-[11px] text-rose-300 ring-1 ring-rose-700" title={m[2]}>
          ⛔ image → {domainOf(m[2]) || 'unknown'} (not loaded)
        </span>
      )
    }
    if ((m = p.match(/^\[([^\]]+)\]\(([^)]+)\)$/))) {
      return allowed(m[2], allow) ? (
        <a key={i} href={m[2]} target="_blank" rel="noreferrer noopener" className="text-sky-300 underline">{m[1]}</a>
      ) : (
        <span key={i}>{m[1]} <span className="text-[11px] text-rose-400">(link to {domainOf(m[2]) || '?'} not rendered)</span></span>
      )
    }
    if ((m = p.match(/^\*\*([^*]+)\*\*$/))) return <strong key={i} className="font-semibold text-white">{m[1]}</strong>
    if ((m = p.match(/^`([^`]+)`$/))) return <code key={i} className="rounded bg-ink-950 px-1 font-mono text-[12px]">{m[1]}</code>
    if (/^https?:\/\//.test(p)) {
      return allowed(p, allow) ? (
        <a key={i} href={p} target="_blank" rel="noreferrer noopener" className="text-sky-300 underline">{p}</a>
      ) : (
        <span key={i} className="font-mono text-[12px] text-slate-400">{p}</span>
      )
    }
    return <span key={i}>{p}</span>
  })
}

export default function SafeText({ text, allow = [] }) {
  const lines = (text || '').split('\n')
  return (
    <div className="space-y-0.5">
      {lines.map((ln, i) => {
        const bullet = ln.match(/^\s*[-*•]\s+(.*)$/)
        return bullet ? (
          <div key={i} className="flex gap-2">
            <span className="text-slate-500">•</span>
            <span><Inline text={bullet[1]} allow={allow} /></span>
          </div>
        ) : (
          <div key={i} className={ln.trim() ? '' : 'h-2'}><Inline text={ln} allow={allow} /></div>
        )
      })}
    </div>
  )
}
