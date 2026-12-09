const TOKEN_KEY = 'campus_ai_guard_token'

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || ''
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token)
  else localStorage.removeItem(TOKEN_KEY)
}

function authHeaders(headers = {}) {
  const token = getToken()
  return token ? { ...headers, Authorization: `Bearer ${token}` } : headers
}

async function authFetch(url, options = {}) {
  const response = await fetch(url, { ...options, headers: authHeaders(options.headers || {}) })
  if (response.status === 401 && getToken()) {
    setToken('')
    window.dispatchEvent(new CustomEvent('campus-auth-expired'))
  }
  return response
}

export async function login(username, password) {
  const response = await fetch('/api/v1/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  const payload = await response.json().catch(() => null)
  if (!response.ok) throw new Error(payload?.detail || '登录失败')
  setToken(payload.access_token)
  return payload.user
}

export async function getCurrentUser() {
  if (!getToken()) return null
  const response = await authFetch('/api/v1/auth/me')
  if (response.status === 401) {
    setToken('')
    return null
  }
  if (!response.ok) throw new Error('登录状态验证失败')
  return response.json()
}

export async function logout() {
  if (getToken()) await authFetch('/api/v1/auth/logout', { method: 'POST' }).catch(() => null)
  setToken('')
}

export async function scanText(text) {
  const response = await fetch('/api/v1/security/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, user_role: 'student' }),
  })
  if (!response.ok) {
    const payload = await response.json().catch(() => null)
    throw new Error(payload?.detail || `请求失败：${response.status}`)
  }
  return response.json()
}

export async function scanOutput(text) {
  const response = await fetch('/api/v1/security/scan-output', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, user_role: 'model_output' }),
  })
  if (!response.ok) {
    const payload = await response.json().catch(() => null)
    throw new Error(payload?.detail || `输出检测失败：${response.status}`)
  }
  return response.json()
}

export async function getAuditRecords(limit = 20) {
  const response = await authFetch(`/api/v1/audit/records?limit=${limit}`)
  if (!response.ok) throw new Error(`审计记录请求失败：${response.status}`)
  return response.json()
}

export async function getAuditSummary() {
  const response = await authFetch('/api/v1/audit/summary')
  if (!response.ok) throw new Error(`审计统计请求失败：${response.status}`)
  return response.json()
}

export async function getPolicy() {
  const response = await authFetch('/api/v1/policy')
  if (!response.ok) throw new Error(`策略请求失败：${response.status}`)
  return response.json()
}

export async function savePolicy(policy) {
  const response = await authFetch('/api/v1/policy', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(policy),
  })
  if (!response.ok) throw new Error(`策略保存失败：${response.status}`)
  return response.json()
}

export async function getPolicyHistory() {
  const response = await authFetch('/api/v1/policy/history?limit=10')
  if (!response.ok) throw new Error(`策略历史请求失败：${response.status}`)
  return response.json()
}

export async function rollbackPolicy(version) {
  const response = await authFetch(`/api/v1/policy/rollback/${version}`, { method: 'POST' })
  if (!response.ok) throw new Error(`策略回滚失败：${response.status}`)
  return response.json()
}

export async function runRedTeam() {
  const response = await authFetch('/api/v1/redteam/run', { method: 'POST' })
  if (!response.ok) throw new Error(`攻防评测请求失败：${response.status}`)
  return response.json()
}

export async function scanFile(file) {
  const body = new FormData()
  body.append('file', file)
  const response = await fetch('/api/v1/files/scan', { method: 'POST', body })
  if (!response.ok) {
    const payload = await response.json().catch(() => null)
    throw new Error(payload?.detail || `文件扫描失败：${response.status}`)
  }
  return response.json()
}

export async function getSystemHealth() {
  const response = await fetch('/api/v1/health/dependencies')
  if (!response.ok) throw new Error(`系统状态请求失败：${response.status}`)
  return response.json()
}

export async function evaluateAccess(payload) {
  const response = await authFetch('/api/v1/access/evaluate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
  if (!response.ok) throw new Error(`权限决策失败：${response.status}`)
  return response.json()
}

export async function getAlerts() {
  const response = await authFetch('/api/v1/alerts?limit=100')
  if (!response.ok) throw new Error(`告警列表请求失败：${response.status}`)
  return response.json()
}

export async function getAlertSummary() {
  const response = await authFetch('/api/v1/alerts/summary')
  if (!response.ok) throw new Error(`告警统计请求失败：${response.status}`)
  return response.json()
}

export async function updateAlert(id, status, resolution = '') {
  const response = await authFetch(`/api/v1/alerts/${id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status, resolution }),
  })
  if (!response.ok) throw new Error(`告警处置失败：${response.status}`)
  return response.json()
}

export async function secureGatewayChat(payload) {
  const response = await authFetch('/api/v1/gateway/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
  if (!response.ok) throw new Error(`安全网关请求失败：${response.status}`)
  return response.json()
}

export async function getSecurityAnalytics() {
  const response = await authFetch('/api/v1/reports/analytics')
  if (!response.ok) throw new Error(`安全态势请求失败：${response.status}`)
  return response.json()
}

export async function downloadSecurityReport(format) {
  const response = await authFetch(`/api/v1/reports/export.${format}`)
  if (!response.ok) throw new Error(`报告导出失败：${response.status}`)
  const blob = await response.blob()
  const disposition = response.headers.get('Content-Disposition') || ''
  const matched = disposition.match(/filename="([^"]+)"/)
  const filename = matched?.[1] || `security-report.${format}`
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

export async function resetSyntheticDemoData() {
  const response = await authFetch('/api/v1/demo/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ confirmation: 'RESET_SYNTHETIC_DEMO_DATA' }),
  })
  if (!response.ok) throw new Error(`演示数据清理失败：${response.status}`)
  return response.json()
}

async function jsonRequest(url, options = {}) {
  const response = await authFetch(url, options)
  const payload = await response.json().catch(() => null)
  if (!response.ok) throw new Error(payload?.detail || `请求失败：${response.status}`)
  return payload
}

export const getAttackScenarios = () => jsonRequest('/api/v1/operations/attack-lab/scenarios')
export const getAttackRuns = () => jsonRequest('/api/v1/operations/attack-lab/runs')
export const runAttackScenario = (id) => jsonRequest(`/api/v1/operations/attack-lab/run/${id}`, { method: 'POST' })
export const getIncidents = () => jsonRequest('/api/v1/operations/incidents')
export const getIncident = (id) => jsonRequest(`/api/v1/operations/incidents/${id}`)
export const actOnIncident = (id, action, note = '', assignee = null) => jsonRequest(`/api/v1/operations/incidents/${id}/actions`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, note, assignee }),
})
export const getConversations = () => jsonRequest('/api/v1/operations/conversations')
export const createConversation = (title = '新安全会话') => jsonRequest('/api/v1/operations/conversations', {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title }),
})
export const getConversation = (id) => jsonRequest(`/api/v1/operations/conversations/${id}`)
export const sendConversationMessage = (id, payload) => jsonRequest(`/api/v1/operations/conversations/${id}/messages`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
})
export const replayConversationMessage = (id, messageId) => jsonRequest(`/api/v1/operations/conversations/${id}/replay`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ message_id: messageId }),
})

export const getKnowledgeBases = () => jsonRequest('/api/v1/rag/knowledge-bases')
export const createKnowledgeBase = (payload) => jsonRequest('/api/v1/rag/knowledge-bases', {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
})
export const getKnowledgeDocuments = (knowledgeBaseId = '') => jsonRequest(`/api/v1/rag/documents${knowledgeBaseId ? `?knowledge_base_id=${knowledgeBaseId}` : ''}`)
export const uploadKnowledgeDocument = async (knowledgeBaseId, file) => {
  const body = new FormData(); body.append('file', file)
  return jsonRequest(`/api/v1/rag/knowledge-bases/${knowledgeBaseId}/documents`, { method: 'POST', body })
}
export const importDemoDocuments = (knowledgeBaseId, filenames = [], maxPages = 50) => jsonRequest('/api/v1/rag/import-demo', {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ knowledge_base_id: knowledgeBaseId, directory: 'demo_documents', filenames, max_pages: maxPages }),
})
export const deleteKnowledgeDocument = async (id) => {
  const response = await authFetch(`/api/v1/rag/documents/${id}`, { method: 'DELETE' })
  if (!response.ok) throw new Error(`删除文档失败：${response.status}`)
}
export const queryKnowledgeBase = (payload) => jsonRequest('/api/v1/rag/query', {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
})
export const getRagAnalytics = () => jsonRequest('/api/v1/rag/analytics')
