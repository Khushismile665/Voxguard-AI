const BASE = ''

async function request(path, options = {}) {
  const res = await fetch(`${BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  })
  if (!res.ok) {
    const errText = await res.text()
    throw new Error(errText || `HTTP ${res.status}`)
  }
  return res.json()
}

export const api = {
  getOverview: () => request('/api/analytics/overview'),
  getTrends: () => request('/api/analytics/trends'),
  getDistribution: () => request('/api/analytics/distribution'),
  getAgents: () => request('/api/analytics/agents'),
  getEvaluation: () => request('/api/analytics/evaluation'),
  listCalls: (params = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
    ).toString()
    return request(`/api/calls${qs ? `?${qs}` : ''}`)
  },
  getCallDetail: (callId) => request(`/api/calls/${encodeURIComponent(callId)}?redact=true`),
  ingestCall: (payload) => request('/api/calls', { method: 'POST', body: JSON.stringify(payload) }),
  simulateCalls: (count = 25, violation_rate = 0.35) =>
    request('/api/calls/simulate', {
      method: 'POST',
      body: JSON.stringify({ count, violation_rate }),
    }),
  listViolations: (params = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
    ).toString()
    return request(`/api/violations${qs ? `?${qs}` : ''}`)
  },
  listPolicies: () => request('/api/violations/policies'),
  togglePolicy: (policyId, payload) =>
    request(`/api/violations/policies/${encodeURIComponent(policyId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  createPolicy: (payload) =>
    request('/api/violations/policies', { method: 'POST', body: JSON.stringify(payload) }),
  listAuditLogs: (limit = 100) => request(`/api/violations/audit-logs?limit=${limit}`),
  listFailedJobs: (limit = 50) => request(`/api/violations/failed-jobs?limit=${limit}`),
  verifyAuditChain: () => request('/api/violations/audit-logs/verify'),
}
