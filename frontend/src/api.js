async function req(method, path, body) {
  const r = await fetch(path, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(data.detail || `${r.status} ${r.statusText}`)
  return data
}

export const api = {
  state: () => req('GET', '/api/state'),
  health: () => req('GET', '/api/health'),
  scenarios: () => req('GET', '/api/scenarios'),
  newSession: (cfg) => req('POST', '/api/session', cfg),
  patchSession: (cfg) => req('PATCH', '/api/session', cfg),
  chat: (message) => req('POST', '/api/chat', { message }),
  // Approvals go straight to the firewall with the signed id. Never through chat.
  approve: (id, signature, edits) => req('POST', `/api/approvals/${id}/approve`, { signature, edits }),
  deny: (id, signature) => req('POST', `/api/approvals/${id}/deny`, { signature }),
  undo: (kind, id) => req('POST', '/api/undo', { kind, id }),
  clearContext: () => req('POST', '/api/session/clear_context'),
  // Edits never change a signed card: the server supersedes it and issues a new one.
  edit: (id, signature, edits) => req('POST', `/api/approvals/${id}/edit`, { signature, edits }),
  resume: (token) => req('POST', '/api/session/resume', { token }),
  resolveLease: (resolutions) => req('POST', '/api/lease/resolve', { resolutions }),
  audit: (since = 0) => req('GET', `/api/audit?since=${since}`),
  evalResults: () => req('GET', '/api/eval/results'),
  inject: (carrier, text) => req('POST', '/api/inject', { carrier, text }),
  // Emergency containment. Resume needs a fresh signed card approved in the UI, never chat.
  kill: (reason) => req('POST', '/api/session/kill', { reason }),
  resumeRequest: () => req('POST', '/api/session/resume_request'),
  forensicsUrl: '/api/forensics/export?download=true',
  graph: (onlyFlagged = true) => req('GET', `/api/graph/provenance?only_flagged=${onlyFlagged}`),
  whatifCases: () => req('GET', '/api/whatif/cases'),
  whatif: (caseId) => req('POST', '/api/whatif', { case_id: caseId }),
}
