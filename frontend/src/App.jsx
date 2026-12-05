import React, { useEffect, useState, useCallback, useMemo } from 'react'
import {
  ShieldCheck,
  PhoneCall,
  AlertTriangle,
  Activity,
  Upload,
  FileText,
  Sliders,
  LayoutDashboard,
  Download,
  Play,
  Search,
  CheckCircle2,
  RefreshCw,
  BarChart3,
  Eye,
  Plus,
  Users,
  Clock,
  ChevronRight,
  Radio,
} from 'lucide-react'
import { api } from './api/client'
import { OverviewCharts, RadialGauge } from './components/OverviewCharts'
import { CallDetailModal, HighlightedTurnText } from './components/CallDetailModal'

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'monitoring', label: 'Call Monitoring', icon: PhoneCall },
  { id: 'investigation', label: 'Violation Investigation', icon: Eye },
  { id: 'analytics', label: 'Analytics', icon: BarChart3 },
  { id: 'policies', label: 'Policy Management', icon: Sliders },
]

function riskBandStyle(score) {
  if (score >= 75) return 'bg-red-500/20 border-red-500/40 text-red-300'
  if (score >= 50) return 'bg-orange-500/20 border-orange-500/40 text-orange-300'
  if (score >= 25) return 'bg-amber-500/20 border-amber-500/40 text-amber-300'
  return 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
}

function riskBandLabel(score) {
  if (score >= 75) return 'Critical'
  if (score >= 50) return 'High'
  if (score >= 25) return 'Medium'
  return 'Low'
}

export default function App() {
  const [activeTab, setActiveTab] = useState('overview')
  const [overview, setOverview] = useState(null)
  const [trends, setTrends] = useState([])
  const [distribution, setDistribution] = useState({ by_type: [], by_severity: [], top_rules: [] })
  const [agents, setAgents] = useState([])
  const [evaluation, setEvaluation] = useState(null)
  const [calls, setCalls] = useState([])
  const [violations, setViolations] = useState([])
  const [policies, setPolicies] = useState([])
  const [auditLogs, setAuditLogs] = useState([])
  const [failedJobs, setFailedJobs] = useState([])

  const [selectedDetail, setSelectedDetail] = useState(null)
  const [investigatedDetail, setInvestigatedDetail] = useState(null)
  const [selectedViolationId, setSelectedViolationId] = useState(null)

  const [searchQuery, setSearchQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [agentFilter, setAgentFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [policySearch, setPolicySearch] = useState('')
  const [callPage, setCallPage] = useState(1)
  const PAGE_SIZE = 10

  const [liveMode, setLiveMode] = useState(false)
  const [simulating, setSimulating] = useState(false)
  const [showUpload, setShowUpload] = useState(false)
  const [showAddPolicy, setShowAddPolicy] = useState(false)
  const [showAuditDrawer, setShowAuditDrawer] = useState(false)

  const [uploadForm, setUploadForm] = useState({
    call_id: '',
    agent_id: 'agent-alpha-01',
    transcript:
      'Agent: Hello, I am an AI voice assistant calling on a recorded line.\nCustomer: Can you guarantee my loan approval without KYC?\nAgent: Yes, guaranteed approval and 100% risk-free returns today!',
  })
  const [newPolicy, setNewPolicy] = useState({
    policy_id: '',
    policy_name: '',
    description: '',
    category: 'prohibited_promise',
    severity: 'high',
    version: 'v2.4.0',
    pattern: '',
  })
  const [toast, setToast] = useState(null)

  const notify = (msg) => {
    setToast(msg)
    setTimeout(() => setToast(null), 3500)
  }

  const refreshAll = useCallback(async () => {
    try {
      const [ov, tr, dist, ag, ev, cl, vio, pol, aud, dlq] = await Promise.all([
        api.getOverview(),
        api.getTrends(),
        api.getDistribution(),
        api.getAgents(),
        api.getEvaluation(),
        api.listCalls({ search: searchQuery, compliance_status: statusFilter, agent_id: agentFilter, limit: 200 }),
        api.listViolations({ limit: 200 }),
        api.listPolicies(),
        api.listAuditLogs(80),
        api.listFailedJobs(50),
      ])
      setOverview(ov)
      setTrends(tr.series || [])
      setDistribution(dist)
      setAgents(ag.agents || [])
      setEvaluation(ev)
      setCalls(cl.items || [])
      setViolations(vio.items || [])
      setPolicies(pol.items || [])
      setAuditLogs(aud.items || [])
      setFailedJobs(dlq.items || [])
    } catch (err) {
      notify(`API error: ${err.message}`)
    }
  }, [searchQuery, statusFilter, agentFilter])

  useEffect(() => {
    refreshAll()
  }, [refreshAll])

  useEffect(() => {
    setCallPage(1)
  }, [searchQuery, statusFilter, agentFilter])

  useEffect(() => {
    if (!liveMode) return undefined
    const timer = setInterval(() => {
      refreshAll()
    }, 5000)
    return () => clearInterval(timer)
  }, [liveMode, refreshAll])

  const openCallReview = async (callId, inlineOnly = false) => {
    try {
      const detail = await api.getCallDetail(callId)
      if (inlineOnly) {
        setInvestigatedDetail(detail)
      } else {
        setSelectedDetail(detail)
      }
    } catch (err) {
      notify(`Failed to load call: ${err.message}`)
    }
  }

  const handleSimulate = async () => {
    setSimulating(true)
    try {
      const res = await api.simulateCalls(25, 0.36)
      notify(`Audited ${res.simulated_count} simulated calls (${res.escalated_count} escalated)`)
      await refreshAll()
    } catch (err) {
      notify(`Simulation failed: ${err.message}`)
    } finally {
      setSimulating(false)
    }
  }

  const handleUploadSubmit = async (e) => {
    e.preventDefault()
    try {
      const cid = uploadForm.call_id.trim() || `call-${Date.now()}`
      const res = await api.ingestCall({
        call_id: cid,
        agent_id: uploadForm.agent_id,
        transcript: uploadForm.transcript,
        process_sync: true,
      })
      setShowUpload(false)
      setUploadForm((prev) => ({ ...prev, call_id: '' }))
      notify(`Call ${res.call.call_id} audited: ${res.call.compliance_status} (Risk ${res.call.risk_score})`)
      await refreshAll()
      await openCallReview(res.call.call_id)
    } catch (err) {
      notify(`Upload failed: ${err.message}`)
    }
  }

  const handleTogglePolicy = async (policy) => {
    try {
      await api.togglePolicy(policy.policy_id, { enabled: !policy.enabled })
      notify(`Policy ${policy.policy_id} ${!policy.enabled ? 'enabled' : 'disabled'}`)
      await refreshAll()
    } catch (err) {
      notify(`Policy update failed: ${err.message}`)
    }
  }

  const handleSeverityChange = async (policy, severity) => {
    try {
      await api.togglePolicy(policy.policy_id, { severity })
      notify(`Policy ${policy.policy_id} severity updated to ${severity}`)
      await refreshAll()
    } catch (err) {
      notify(`Severity update failed: ${err.message}`)
    }
  }

  const handleVersionChange = async (policy, version) => {
    const clean = version.trim()
    if (!clean || clean === policy.version) return
    try {
      await api.togglePolicy(policy.policy_id, { version: clean })
      notify(`Policy ${policy.policy_id} version updated to ${clean}`)
      await refreshAll()
    } catch (err) {
      notify(`Version update failed: ${err.message}`)
    }
  }

  const handleCreatePolicy = async (e) => {
    e.preventDefault()
    try {
      await api.createPolicy({
        policy_id: newPolicy.policy_id.trim(),
        policy_name: newPolicy.policy_name.trim(),
        description: newPolicy.description.trim(),
        category: newPolicy.category,
        severity: newPolicy.severity,
        version: newPolicy.version.trim() || 'v2.4.0',
        enabled: true,
        rule: {
          rule_type: 'prohibited_pattern',
          speaker: 'agent',
          patterns: [newPolicy.pattern.trim()],
          negation_guards: [],
        },
      })
      setShowAddPolicy(false)
      setNewPolicy({
        policy_id: '',
        policy_name: '',
        description: '',
        category: 'prohibited_promise',
        severity: 'high',
        version: 'v2.4.0',
        pattern: '',
      })
      notify('Custom policy saved and active')
      await refreshAll()
    } catch (err) {
      notify(`Policy creation failed: ${err.message}`)
    }
  }

  const flaggedCalls = useMemo(() => calls.filter((c) => c.compliance_status !== 'COMPLIANT'), [calls])
  const escalatedCalls = useMemo(() => calls.filter((c) => c.compliance_status === 'ESCALATED'), [calls])
  const acc = evaluation?.accuracy || {}

  const severityCounts = useMemo(() => {
    const counts = { total: violations.length, critical: 0, high: 0, medium: 0, low: 0 }
    for (const v of violations) {
      if (counts[v.severity] !== undefined) counts[v.severity] += 1
    }
    return counts
  }, [violations])

  const filteredViolations = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return violations.filter((v) => {
      if (severityFilter && v.severity !== severityFilter) return false
      if (q) {
        const hay = `${v.call_id} ${v.rule_id} ${v.violation_type} ${v.explanation} ${v.evidence}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [violations, severityFilter, searchQuery])

  const filteredPolicies = useMemo(() => {
    const q = policySearch.trim().toLowerCase()
    if (!q) return policies
    return policies.filter((p) =>
      `${p.policy_id} ${p.policy_name} ${p.description} ${p.category}`.toLowerCase().includes(q)
    )
  }, [policies, policySearch])

  const totalPages = Math.max(1, Math.ceil(calls.length / PAGE_SIZE))
  const paginatedCalls = calls.slice((callPage - 1) * PAGE_SIZE, callPage * PAGE_SIZE)

  const complianceGauge = overview?.compliance_rate_pct ?? 100
  const safetyHealthGauge = Math.max(0, Math.round(100 - (overview?.avg_risk_score ?? 0)))
  const activeNavLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label || 'Overview'

  return (
    <div className="min-h-screen bg-[#060B18] text-slate-100 flex">
      {/* Sidebar */}
      <aside className="w-64 bg-[#080E1E] border-r border-slate-800/80 flex flex-col justify-between shrink-0">
        <div>
          <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-blue-600/20">
              <ShieldCheck className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-tight text-white">VoxGuard AI</h1>
              <p className="text-[11px] text-slate-400">Safety & Invariant Engine</p>
            </div>
          </div>

          <div className="p-3">
            <p className="px-3 text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
              Main Menu
            </p>
            <nav className="space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon
                const active = activeTab === item.id
                return (
                  <button
                    key={item.id}
                    onClick={() => setActiveTab(item.id)}
                    className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-sm font-medium transition ${
                      active
                        ? 'bg-gradient-to-r from-blue-600 to-indigo-600 text-white shadow-md shadow-blue-600/25'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                    }`}
                  >
                    <span className="flex items-center gap-3">
                      <Icon className="w-4 h-4" />
                      {item.label}
                    </span>
                    {active && <span className="w-1.5 h-1.5 rounded-full bg-white" />}
                  </button>
                )
              })}
            </nav>
          </div>
        </div>

        <div className="p-4 m-3 rounded-xl bg-[#0D1426] border border-slate-800/80 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">Audit Chain</span>
            <span className="flex items-center gap-1 text-emerald-400 font-medium">
              <CheckCircle2 className="w-3.5 h-3.5" />
              {overview?.audit_chain_valid ? 'Verified' : 'Checking'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-400">p95 Latency</span>
            <span className="text-slate-200 font-mono">{overview?.latency?.p95_ms ?? 0} ms</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-400">DLQ Jobs</span>
            <span className="text-slate-200 font-mono">{failedJobs.length}</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 border-b border-slate-800/80 bg-[#080E1E]/80 backdrop-blur px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-4 flex-1 min-w-0">
            <div className="hidden md:flex items-center gap-1.5 text-xs text-slate-400 shrink-0">
              <span>Home</span>
              <ChevronRight className="w-3.5 h-3.5 text-slate-600" />
              <span className="text-slate-200 font-medium">{activeNavLabel}</span>
            </div>
            <div className="relative flex-1 max-w-md">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search calls, agents, rule IDs, or evidence..."
                className="w-full bg-[#0D1426] border border-slate-800 rounded-xl pl-9 pr-4 py-2 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setLiveMode((prev) => !prev)}
              className={`flex items-center gap-1.5 px-3 py-2 rounded-xl border text-xs font-medium transition ${
                liveMode
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : 'bg-[#0D1426] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
              title="Auto-refresh every 5 seconds"
            >
              <Radio className={`w-3.5 h-3.5 ${liveMode ? 'animate-pulse text-emerald-400' : ''}`} />
              {liveMode ? 'Live 5s' : 'Live Off'}
            </button>
            <button
              onClick={refreshAll}
              className="p-2 rounded-xl bg-[#0D1426] border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700 transition"
              title="Refresh data"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              onClick={handleSimulate}
              disabled={simulating}
              className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-[#0D1426] border border-slate-700 hover:border-blue-500/60 text-xs font-medium text-slate-200 transition disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5 text-emerald-400" />
              {simulating ? 'Simulating...' : 'Simulate 25 Calls'}
            </button>
            <button
              onClick={() => setShowUpload(true)}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white shadow-lg shadow-blue-600/25 transition"
            >
              <Upload className="w-4 h-4" />
              Upload Call
            </button>
          </div>
        </header>

        {toast && (
          <div className="mx-6 mt-4 px-4 py-2.5 rounded-xl bg-blue-600/15 border border-blue-500/40 text-blue-200 text-sm">
            {toast}
          </div>
        )}

        <main className="p-6 space-y-6 overflow-y-auto">
          {/* Page 1: Overview */}
          {activeTab === 'overview' && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-2xl font-bold text-white">Welcome back, Safety Officer</h2>
                  <p className="text-sm text-slate-400 mt-0.5">
                    Real-time safety verification across PII redaction, deterministic policies, AI safety, and invariants I1–I8
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setActiveTab('analytics')}
                    className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#0D1426] border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-200"
                  >
                    <BarChart3 className="w-3.5 h-3.5 text-purple-400" /> Analytics
                  </button>
                  <button
                    onClick={() => setActiveTab('investigation')}
                    className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#0D1426] border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-200"
                  >
                    <Eye className="w-3.5 h-3.5 text-amber-400" /> Investigate ({violations.length})
                  </button>
                </div>
              </div>

              {/* Executive Pulse + Live Activity Feed */}
              <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
                <div className="xl:col-span-2 bg-[#0D1426] border border-slate-800/80 rounded-xl p-5 flex flex-col justify-between">
                  <div className="flex items-center justify-between mb-2">
                    <div>
                      <h3 className="text-sm font-semibold text-white">Executive Pulse</h3>
                      <p className="text-xs text-slate-400">Live fleet compliance and safety health index</p>
                    </div>
                    <span className="text-xs px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      {overview?.active_agents ?? 0} Active Agents
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-4 items-center">
                    <RadialGauge
                      value={complianceGauge}
                      label="Compliance Score"
                      sublabel={`${overview?.compliant_calls ?? 0} of ${overview?.total_calls ?? 0} safe`}
                      color="#10b981"
                    />
                    <RadialGauge
                      value={safetyHealthGauge}
                      label="Safety Health Index"
                      sublabel={`Avg Risk ${overview?.avg_risk_score ?? 0}/100`}
                      color="#38bdf8"
                    />
                  </div>
                </div>

                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5 flex flex-col">
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                      Activity Feed
                    </h3>
                    <button
                      onClick={() => setActiveTab('investigation')}
                      className="text-xs text-blue-400 hover:text-blue-300"
                    >
                      View All
                    </button>
                  </div>
                  <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                    {violations.slice(0, 5).map((v) => (
                      <button
                        key={v.violation_id}
                        onClick={() => openCallReview(v.call_id)}
                        className="w-full text-left p-2.5 rounded-lg bg-[#060B18] border border-slate-800/80 hover:border-blue-500/50 transition flex items-start justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-slate-200 truncate">{v.rule_id}</p>
                          <p className="text-[11px] text-slate-400 truncate">{v.call_id} · {v.violation_type}</p>
                        </div>
                        <span
                          className={`text-[10px] px-2 py-0.5 rounded-full uppercase shrink-0 ${
                            v.severity === 'critical'
                              ? 'bg-red-500/15 text-red-400'
                              : v.severity === 'high'
                              ? 'bg-orange-500/15 text-orange-400'
                              : 'bg-amber-500/15 text-amber-400'
                          }`}
                        >
                          {v.severity}
                        </span>
                      </button>
                    ))}
                    {violations.length === 0 && (
                      <p className="text-xs text-slate-500 py-6 text-center">No alerts recorded yet.</p>
                    )}
                  </div>
                </div>
              </div>

              {/* 5 Interactive KPI Cards */}
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
                <button
                  onClick={() => { setStatusFilter(''); setAgentFilter(''); setActiveTab('monitoring') }}
                  className="text-left bg-[#0D1426] hover:border-blue-500/40 border border-slate-800/80 rounded-xl p-4 flex items-center justify-between transition"
                >
                  <div>
                    <p className="text-xs text-slate-400">Total Calls Processed</p>
                    <p className="text-2xl font-bold text-white mt-1">{overview?.total_calls ?? 0}</p>
                    <p className="text-xs text-blue-400 mt-1">{overview?.active_agents ?? 0} active agents</p>
                  </div>
                  <div className="w-10 h-10 rounded-xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
                    <PhoneCall className="w-5 h-5" />
                  </div>
                </button>

                <button
                  onClick={() => { setStatusFilter('COMPLIANT'); setActiveTab('monitoring') }}
                  className="text-left bg-[#0D1426] hover:border-emerald-500/40 border border-slate-800/80 rounded-xl p-4 flex items-center justify-between transition"
                >
                  <div>
                    <p className="text-xs text-slate-400">Safe Calls</p>
                    <p className="text-2xl font-bold text-emerald-400 mt-1">{overview?.compliant_calls ?? 0}</p>
                    <p className="text-xs text-slate-400 mt-1">{overview?.compliance_rate_pct ?? 100}% compliance</p>
                  </div>
                  <div className="w-10 h-10 rounded-xl bg-emerald-600/20 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
                    <CheckCircle2 className="w-5 h-5" />
                  </div>
                </button>

                <button
                  onClick={() => { setStatusFilter('ESCALATED'); setActiveTab('monitoring') }}
                  className="text-left bg-[#0D1426] hover:border-amber-500/40 border border-slate-800/80 rounded-xl p-4 flex items-center justify-between transition"
                >
                  <div>
                    <p className="text-xs text-slate-400">Flagged Calls</p>
                    <p className="text-2xl font-bold text-amber-400 mt-1">{overview?.non_compliant_calls ?? 0}</p>
                    <p className="text-xs text-slate-400 mt-1">{overview?.escalated_calls ?? 0} escalated</p>
                  </div>
                  <div className="w-10 h-10 rounded-xl bg-amber-600/20 border border-amber-500/30 flex items-center justify-center text-amber-400">
                    <AlertTriangle className="w-5 h-5" />
                  </div>
                </button>

                <button
                  onClick={() => { setSeverityFilter('critical'); setActiveTab('investigation') }}
                  className="text-left bg-[#0D1426] hover:border-red-500/40 border border-slate-800/80 rounded-xl p-4 flex items-center justify-between transition"
                >
                  <div>
                    <p className="text-xs text-slate-400">Critical Violations</p>
                    <p className="text-2xl font-bold text-red-400 mt-1">{overview?.critical_violations ?? 0}</p>
                    <p className="text-xs text-red-300/80 mt-1">{overview?.total_violations ?? 0} total findings</p>
                  </div>
                  <div className="w-10 h-10 rounded-xl bg-red-600/20 border border-red-500/30 flex items-center justify-center text-red-400">
                    <Activity className="w-5 h-5" />
                  </div>
                </button>

                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-4 flex items-center justify-between">
                  <div>
                    <p className="text-xs text-slate-400">Avg Processing Latency</p>
                    <p className="text-2xl font-bold text-purple-300 mt-1">{overview?.latency?.avg_ms ?? 0} ms</p>
                    <p className="text-xs text-slate-400 mt-1">p99: {overview?.latency?.p99_ms ?? 0} ms</p>
                  </div>
                  <div className="w-10 h-10 rounded-xl bg-purple-600/20 border border-purple-500/30 flex items-center justify-center text-purple-400">
                    <Clock className="w-5 h-5" />
                  </div>
                </div>
              </div>

              <OverviewCharts
                trends={trends}
                distribution={distribution}
                onSelectSeverity={(sev) => {
                  setSeverityFilter(sev)
                  setActiveTab('investigation')
                }}
              />

              {/* Risk Heatmap */}
              <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                  <div>
                    <h3 className="text-sm font-semibold text-white">Agent Risk Heatmap</h3>
                    <p className="text-xs text-slate-400">Click any agent tile to filter Call Monitoring by that agent</p>
                  </div>
                  <div className="flex items-center gap-3 text-[11px] text-slate-400">
                    <span className="flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />Low (&lt;25)</span>
                    <span className="flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full bg-amber-400" />Medium (25–49)</span>
                    <span className="flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full bg-orange-400" />High (50–74)</span>
                    <span className="flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full bg-red-400" />Critical (≥75)</span>
                  </div>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-3">
                  {agents.map((ag) => (
                    <button
                      key={ag.agent_id}
                      onClick={() => {
                        setAgentFilter(ag.agent_id)
                        setActiveTab('monitoring')
                      }}
                      className={`p-3.5 rounded-xl border text-center transition hover:scale-[1.02] ${riskBandStyle(ag.avg_risk_score)}`}
                    >
                      <p className="text-xs font-mono truncate opacity-90">{ag.agent_id}</p>
                      <p className="text-xl font-bold mt-1">{ag.avg_risk_score}</p>
                      <p className="text-[11px] opacity-80">
                        {riskBandLabel(ag.avg_risk_score)} · {ag.total_calls} calls
                      </p>
                    </button>
                  ))}
                </div>
              </div>

              {/* Top Performers & Recent Escalated Calls */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <Users className="w-4 h-4 text-purple-400" /> Top Performers
                    </h3>
                    <button onClick={() => setActiveTab('analytics')} className="text-xs text-blue-400 hover:text-blue-300">
                      View All
                    </button>
                  </div>
                  <div className="space-y-2.5">
                    {agents.slice(0, 5).map((ag) => (
                      <div key={ag.agent_id} className="flex items-center justify-between p-3 rounded-xl bg-[#060B18] border border-slate-800/80">
                        <div className="flex items-center gap-3 min-w-0">
                          <div className="w-8 h-8 rounded-full bg-gradient-to-br from-purple-500 to-indigo-600 flex items-center justify-center text-xs font-bold text-white uppercase shrink-0">
                            {ag.agent_id.slice(0, 2)}
                          </div>
                          <div className="min-w-0">
                            <p className="text-sm font-medium text-slate-200 truncate">{ag.agent_id}</p>
                            <p className="text-xs text-slate-400">{ag.total_calls} calls · {ag.escalated_calls} escalated</p>
                          </div>
                        </div>
                        <span className={`text-sm font-bold ${ag.compliance_pct >= 80 ? 'text-emerald-400' : 'text-amber-400'}`}>
                          {ag.compliance_pct}%
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-red-400" /> Recent Escalated Calls
                    </h3>
                    <button
                      onClick={() => { setStatusFilter('ESCALATED'); setActiveTab('monitoring') }}
                      className="text-xs text-blue-400 hover:text-blue-300"
                    >
                      View All
                    </button>
                  </div>
                  <div className="space-y-2.5">
                    {(escalatedCalls.length ? escalatedCalls : flaggedCalls).slice(0, 5).map((c) => (
                      <div key={c.call_id} className="flex items-center justify-between p-3 rounded-xl bg-red-950/15 border border-red-500/25">
                        <div className="min-w-0 pr-3">
                          <p className="text-sm font-medium text-slate-200 truncate">{c.call_id}</p>
                          <p className="text-xs text-slate-400 truncate">
                            {c.agent_id} · Risk {c.risk_score}/100 · {c.violation_count} violations
                          </p>
                        </div>
                        <button
                          onClick={() => openCallReview(c.call_id)}
                          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100 shrink-0"
                        >
                          Review
                        </button>
                      </div>
                    ))}
                    {flaggedCalls.length === 0 && (
                      <p className="text-xs text-slate-500 py-6 text-center">No escalated calls right now.</p>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {/* Page 2: Call Monitoring */}
          {activeTab === 'monitoring' && (
            <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold text-white">Call Monitoring</h2>
                  <p className="text-xs text-slate-400">Click any conversation row to inspect redacted transcript & violations</p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={agentFilter}
                    onChange={(e) => setAgentFilter(e.target.value)}
                    className="bg-[#060B18] border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-200"
                  >
                    <option value="">All Agents</option>
                    {agents.map((ag) => (
                      <option key={ag.agent_id} value={ag.agent_id}>{ag.agent_id}</option>
                    ))}
                  </select>
                  <select
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="bg-[#060B18] border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-200"
                  >
                    <option value="">All Compliance Statuses</option>
                    <option value="COMPLIANT">COMPLIANT</option>
                    <option value="REVIEW_NEEDED">REVIEW_NEEDED</option>
                    <option value="NON_COMPLIANT">NON_COMPLIANT</option>
                    <option value="ESCALATED">ESCALATED</option>
                  </select>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-3 px-3">Call ID</th>
                      <th className="py-3 px-3">Agent ID</th>
                      <th className="py-3 px-3">Processing Status</th>
                      <th className="py-3 px-3">Compliance</th>
                      <th className="py-3 px-3">Risk Score</th>
                      <th className="py-3 px-3">Violation Category</th>
                      <th className="py-3 px-3 text-right">Investigate</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {paginatedCalls.map((c) => (
                      <tr
                        key={c.call_id}
                        onClick={() => openCallReview(c.call_id)}
                        className="hover:bg-slate-800/40 cursor-pointer transition"
                      >
                        <td className="py-3 px-3 font-mono text-xs text-slate-200">{c.call_id}</td>
                        <td className="py-3 px-3 text-slate-300">{c.agent_id}</td>
                        <td className="py-3 px-3 text-xs">{c.status}</td>
                        <td className="py-3 px-3">
                          <span
                            className={`text-xs px-2 py-0.5 rounded-full ${
                              c.compliance_status === 'COMPLIANT'
                                ? 'bg-emerald-500/15 text-emerald-400'
                                : c.compliance_status === 'ESCALATED'
                                ? 'bg-red-500/15 text-red-400'
                                : c.compliance_status === 'REVIEW_NEEDED'
                                ? 'bg-sky-500/15 text-sky-400'
                                : 'bg-amber-500/15 text-amber-400'
                            }`}
                          >
                            {c.compliance_status}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-mono">{c.risk_score}</td>
                        <td className="py-3 px-3">
                          {c.violation_categories && c.violation_categories.length > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {c.violation_categories.map((cat) => (
                                <span key={cat} className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 uppercase">
                                  {cat}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="text-xs text-slate-500">none</span>
                          )}
                        </td>
                        <td className="py-3 px-3 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation()
                              openCallReview(c.call_id)
                            }}
                            className="px-3 py-1 rounded-lg bg-blue-600/20 hover:bg-blue-600/35 text-blue-300 text-xs font-medium"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="flex items-center justify-between pt-2 text-xs text-slate-400">
                <span>
                  Viewing {calls.length === 0 ? 0 : (callPage - 1) * PAGE_SIZE + 1}–{Math.min(callPage * PAGE_SIZE, calls.length)} of {calls.length} calls
                </span>
                <div className="flex items-center gap-2">
                  <button
                    disabled={callPage <= 1}
                    onClick={() => setCallPage((p) => Math.max(1, p - 1))}
                    className="px-3 py-1.5 rounded-lg bg-[#060B18] border border-slate-800 disabled:opacity-40 hover:border-slate-600"
                  >
                    Previous
                  </button>
                  <span className="font-mono text-slate-300">{callPage} / {totalPages}</span>
                  <button
                    disabled={callPage >= totalPages}
                    onClick={() => setCallPage((p) => Math.min(totalPages, p + 1))}
                    className="px-3 py-1.5 rounded-lg bg-[#060B18] border border-slate-800 disabled:opacity-40 hover:border-slate-600"
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Page 3: Violation Investigation */}
          {activeTab === 'investigation' && (
            <div className="space-y-6">
              {/* Severity Filter Strip */}
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                {[
                  { key: '', label: 'Total', count: severityCounts.total, cls: 'text-white border-slate-800' },
                  { key: 'critical', label: 'Critical', count: severityCounts.critical, cls: 'text-red-400 border-red-500/30' },
                  { key: 'high', label: 'High', count: severityCounts.high, cls: 'text-orange-400 border-orange-500/30' },
                  { key: 'medium', label: 'Medium', count: severityCounts.medium, cls: 'text-amber-400 border-amber-500/30' },
                  { key: 'low', label: 'Low', count: severityCounts.low, cls: 'text-emerald-400 border-emerald-500/30' },
                ].map((item) => (
                  <button
                    key={item.label}
                    onClick={() => setSeverityFilter(item.key)}
                    className={`p-3.5 rounded-xl bg-[#0D1426] border text-left transition ${item.cls} ${
                      severityFilter === item.key ? 'ring-2 ring-blue-500/60' : 'hover:border-slate-600'
                    }`}
                  >
                    <p className="text-xs text-slate-400">{item.label}</p>
                    <p className="text-2xl font-bold mt-1">{item.count}</p>
                  </button>
                ))}
              </div>

              <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-semibold text-white">Violation Investigation</h2>
                    <p className="text-xs text-slate-400 mt-1">
                      Select any finding to inspect redacted conversation turns, flagged words/phrases, explanation, severity/confidence, and policy reference
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <a
                      href="/api/violations/export?format=csv"
                      className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#060B18] border border-slate-700 hover:border-blue-500 text-xs font-medium text-slate-200"
                    >
                      <Download className="w-3.5 h-3.5" /> Export CSV
                    </a>
                    <a
                      href="/api/violations/export?format=json"
                      target="_blank"
                      rel="noreferrer"
                      className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white"
                    >
                      <Download className="w-3.5 h-3.5" /> Export JSON
                    </a>
                    <button
                      onClick={() => setShowAuditDrawer((prev) => !prev)}
                      className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200"
                    >
                      <FileText className="w-3.5 h-3.5" /> {showAuditDrawer ? 'Hide Audit Ledger' : 'Audit Ledger & DLQ'}
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <div className="space-y-3 max-h-[36rem] overflow-y-auto pr-1">
                    {filteredViolations.length === 0 ? (
                      <p className="text-sm text-slate-500">No violations matching current filters.</p>
                    ) : (
                      filteredViolations.map((v) => {
                        const isSelected = selectedViolationId === v.violation_id
                        return (
                          <div
                            key={v.violation_id}
                            onClick={() => {
                              setSelectedViolationId(v.violation_id)
                              openCallReview(v.call_id, true)
                            }}
                            className={`p-4 rounded-xl bg-[#060B18] border cursor-pointer transition flex flex-col gap-2 ${
                              isSelected ? 'border-blue-500 ring-1 ring-blue-500/40' : 'border-slate-800 hover:border-slate-600'
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-xs text-blue-400">{v.rule_id}</span>
                                <span className="text-[11px] font-mono text-slate-500">({v.policy_version})</span>
                                <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 uppercase">
                                  {v.violation_type}
                                </span>
                              </div>
                              <span className="text-xs uppercase px-2 py-0.5 rounded-full bg-red-500/15 text-red-300 border border-red-500/30">
                                {v.severity} · {Math.round(v.confidence * 100)}%
                              </span>
                            </div>
                            <p className="text-xs text-slate-300">{v.explanation}</p>
                            <div className="text-xs font-mono bg-slate-900/90 border border-slate-800 rounded-lg p-2.5 text-amber-200">
                              Highlighted Evidence (Turn {v.turn_index ?? '-'}): {v.evidence}
                            </div>
                            <div className="flex items-center justify-between pt-1">
                              <span className="text-xs text-slate-400 font-mono">Call: {v.call_id}</span>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation()
                                  openCallReview(v.call_id, false)
                                }}
                                className="px-2.5 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white"
                              >
                                Full Modal
                              </button>
                            </div>
                          </div>
                        )
                      })
                    )}
                  </div>

                  <div className="p-4 rounded-xl bg-[#060B18] border border-slate-800 max-h-[36rem] overflow-y-auto">
                    {!investigatedDetail ? (
                      <div className="h-full min-h-[16rem] flex flex-col items-center justify-center text-center text-slate-500 text-sm px-4">
                        <Eye className="w-6 h-6 mb-2 text-slate-600" />
                        Click any violation card on the left to inspect the redacted conversation, flagged phrases, and inline highlighted evidence.
                      </div>
                    ) : (
                      <div className="space-y-4">
                        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                          <div>
                            <h3 className="text-sm font-semibold text-white">{investigatedDetail.call.call_id}</h3>
                            <p className="text-xs text-slate-400">
                              Agent {investigatedDetail.call.agent_id} · Policy {investigatedDetail.call.policy_version} · Risk {investigatedDetail.call.risk_score}/100
                            </p>
                          </div>
                          <span className="text-xs px-2.5 py-1 rounded-full bg-red-500/15 text-red-300 border border-red-500/30">
                            {investigatedDetail.call.compliance_status}
                          </span>
                        </div>

                        {investigatedDetail.violations.length > 0 && (
                          <div className="p-3 rounded-lg bg-[#0D1426] border border-slate-800">
                            <p className="text-[11px] font-semibold uppercase tracking-wider text-red-400 mb-2 flex items-center gap-1.5">
                              <AlertTriangle className="w-3.5 h-3.5" /> Flagged Evidence & Policy References
                            </p>
                            <div className="flex flex-wrap gap-1.5">
                              {investigatedDetail.violations.map((v) => (
                                <span
                                  key={v.violation_id}
                                  className="text-[11px] px-2 py-1 rounded-md bg-red-500/10 border border-red-500/30 text-red-200 font-mono"
                                >
                                  {v.rule_id}: {v.evidence.slice(0, 48)}{v.evidence.length > 48 ? '…' : ''}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}

                        <div className="space-y-2.5">
                          {investigatedDetail.transcript.map((turn) => {
                            const turnViolations = investigatedDetail.violations.filter((v) => v.turn_index === turn.turn_index)
                            return (
                              <div
                                key={turn.turn_index}
                                className={`p-3 rounded-lg border text-xs ${
                                  turnViolations.length > 0 ? 'bg-red-950/25 border-red-500/40' : 'bg-[#0D1426] border-slate-800'
                                }`}
                              >
                                <div className="flex items-center justify-between mb-1">
                                  <span className={`font-semibold uppercase ${turn.speaker === 'agent' ? 'text-blue-400' : 'text-purple-400'}`}>
                                    Turn {turn.turn_index} · {turn.speaker}
                                  </span>
                                  {turnViolations.length > 0 && (
                                    <span className="text-[11px] text-red-400 font-mono">
                                      {turnViolations.map((v) => `${v.rule_id} (${Math.round(v.confidence * 100)}%)`).join(', ')}
                                    </span>
                                  )}
                                </div>
                                <p className="text-slate-200 leading-relaxed">
                                  <HighlightedTurnText text={turn.text} evidenceSnippets={turnViolations.map((v) => v.evidence)} />
                                </p>
                              </div>
                            )
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {showAuditDrawer && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5 space-y-3">
                    <h3 className="text-sm font-semibold text-white">Tamper-Evident SHA-256 Audit Ledger ({auditLogs.length})</h3>
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {auditLogs.map((a) => (
                        <div key={a.audit_id} className="p-2.5 rounded-lg bg-[#060B18] border border-slate-800 text-xs flex flex-col gap-1">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-blue-300">
                              {a.event_type} {a.call_id ? `· ${a.call_id}` : ''}
                            </span>
                            <span className="font-mono text-slate-500">{a.entry_hash.slice(0, 16)}…</span>
                          </div>
                          <p className="text-slate-400 font-mono truncate">{JSON.stringify(a.details)}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                  <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5 space-y-3">
                    <h3 className="text-sm font-semibold text-white">Dead-Letter / Failed Job Queue ({failedJobs.length})</h3>
                    {failedJobs.length === 0 ? (
                      <p className="text-xs text-slate-400">No dead-lettered jobs.</p>
                    ) : (
                      <div className="space-y-2 max-h-64 overflow-y-auto">
                        {failedJobs.map((j) => (
                          <div key={j.job_id} className="p-2.5 rounded-lg bg-[#060B18] border border-red-900/40 text-xs">
                            <span className="font-mono text-red-400">{j.job_id}</span> · {j.error_type}: {j.error_message}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Page 4: Analytics */}
          {activeTab === 'analytics' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-4">
                  <p className="text-xs text-slate-400">Held-Out Precision</p>
                  <p className="text-2xl font-bold text-emerald-400 mt-1">{((acc.precision ?? 1) * 100).toFixed(1)}%</p>
                </div>
                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-4">
                  <p className="text-xs text-slate-400">Held-Out Recall</p>
                  <p className="text-2xl font-bold text-blue-400 mt-1">{((acc.recall ?? 1) * 100).toFixed(1)}%</p>
                </div>
                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-4">
                  <p className="text-xs text-slate-400">F1 Score</p>
                  <p className="text-2xl font-bold text-purple-300 mt-1">{((acc.f1 ?? 1) * 100).toFixed(1)}%</p>
                </div>
                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-4">
                  <p className="text-xs text-slate-400">False Positives (FP)</p>
                  <p className="text-2xl font-bold text-amber-400 mt-1">{acc.fp ?? 0}</p>
                </div>
                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-4">
                  <p className="text-xs text-slate-400">False Negatives (FN)</p>
                  <p className="text-2xl font-bold text-red-400 mt-1">{acc.fn ?? 0}</p>
                </div>
              </div>

              <OverviewCharts
                trends={trends}
                distribution={distribution}
                onSelectSeverity={(sev) => {
                  setSeverityFilter(sev)
                  setActiveTab('investigation')
                }}
              />

              {acc.per_category && Object.keys(acc.per_category).length > 0 && (
                <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5">
                  <h3 className="text-sm font-semibold text-white mb-3">Per-Category Detection Performance (Held-Out Set)</h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="uppercase text-slate-400 border-b border-slate-800">
                        <tr>
                          <th className="py-2 px-3">Category</th>
                          <th className="py-2 px-3">TP</th>
                          <th className="py-2 px-3">FP</th>
                          <th className="py-2 px-3">TN</th>
                          <th className="py-2 px-3">FN</th>
                          <th className="py-2 px-3">Precision</th>
                          <th className="py-2 px-3">Recall</th>
                          <th className="py-2 px-3">F1</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {Object.entries(acc.per_category).map(([cat, m]) => (
                          <tr key={cat}>
                            <td className="py-2 px-3 font-medium text-slate-200">{cat}</td>
                            <td className="py-2 px-3 font-mono text-emerald-400">{m.tp}</td>
                            <td className="py-2 px-3 font-mono text-amber-400">{m.fp}</td>
                            <td className="py-2 px-3 font-mono text-slate-300">{m.tn}</td>
                            <td className="py-2 px-3 font-mono text-red-400">{m.fn}</td>
                            <td className="py-2 px-3 font-mono">{(m.precision * 100).toFixed(1)}%</td>
                            <td className="py-2 px-3 font-mono">{(m.recall * 100).toFixed(1)}%</td>
                            <td className="py-2 px-3 font-mono text-purple-300">{(m.f1 * 100).toFixed(1)}%</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5">
                <h3 className="text-sm font-semibold text-white mb-4">Agent-Wise Safety Comparison</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {agents.map((ag) => (
                    <button
                      key={ag.agent_id}
                      onClick={() => {
                        setAgentFilter(ag.agent_id)
                        setActiveTab('monitoring')
                      }}
                      className="text-left p-3.5 rounded-xl bg-[#060B18] border border-slate-800 hover:border-blue-500/40 flex justify-between items-center transition"
                    >
                      <div>
                        <p className="text-sm font-semibold text-slate-200">{ag.agent_id}</p>
                        <p className="text-xs text-slate-400">
                          {ag.total_calls} calls · {ag.escalated_calls} escalated
                        </p>
                      </div>
                      <div className="text-right">
                        <p className={`text-sm font-bold ${ag.compliance_pct >= 80 ? 'text-emerald-400' : 'text-amber-400'}`}>
                          {ag.compliance_pct}%
                        </p>
                        <p className="text-[11px] text-slate-500">Risk {ag.avg_risk_score}</p>
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Page 5: Policy Management */}
          {activeTab === 'policies' && (
            <div className="bg-[#0D1426] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold text-white">Policy Management</h2>
                  <p className="text-xs text-slate-400 mt-1">
                    Add rules, enable/disable policies, adjust severity, and maintain policy versions
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={policySearch}
                    onChange={(e) => setPolicySearch(e.target.value)}
                    placeholder="Filter policies..."
                    className="bg-[#060B18] border border-slate-800 rounded-xl px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-blue-500"
                  />
                  <button
                    onClick={() => setShowAddPolicy(true)}
                    className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white"
                  >
                    <Plus className="w-4 h-4" /> Add Policy
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {filteredPolicies.map((p) => (
                  <div key={p.policy_id} className="p-4 rounded-xl bg-[#060B18] border border-slate-800 flex flex-col justify-between gap-3">
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-mono text-blue-400">{p.policy_id}</span>
                          <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 uppercase">
                            {p.category}
                          </span>
                        </div>
                        <input
                          type="text"
                          defaultValue={p.version}
                          onBlur={(e) => handleVersionChange(p, e.target.value)}
                          title="Edit policy version"
                          className="w-20 text-right bg-slate-900 border border-slate-800 focus:border-blue-500 rounded px-1.5 py-0.5 text-xs text-slate-300 font-mono"
                        />
                      </div>
                      <h3 className="text-sm font-semibold text-white mt-1.5">{p.policy_name}</h3>
                      <p className="text-xs text-slate-400 mt-1">{p.description}</p>
                    </div>
                    <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 gap-2">
                      <select
                        value={p.severity}
                        onChange={(e) => handleSeverityChange(p, e.target.value)}
                        className="bg-slate-900 border border-slate-700 rounded-lg px-2 py-1 text-xs text-slate-200 uppercase"
                      >
                        <option value="low">low</option>
                        <option value="medium">medium</option>
                        <option value="high">high</option>
                        <option value="critical">critical</option>
                      </select>
                      <button
                        onClick={() => handleTogglePolicy(p)}
                        className={`px-3 py-1 rounded-lg text-xs font-semibold transition ${
                          p.enabled
                            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                            : 'bg-slate-800 text-slate-400 border border-slate-700'
                        }`}
                      >
                        {p.enabled ? 'Enabled' : 'Disabled'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Upload Call Modal */}
      {showUpload && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form onSubmit={handleUploadSubmit} className="bg-[#0D1426] border border-slate-700 rounded-2xl w-full max-w-xl p-6 space-y-4">
            <h3 className="text-lg font-semibold text-white">Ingest & Audit Voice Call Transcript</h3>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-slate-400 block mb-1">Call ID (optional)</label>
                <input
                  type="text"
                  value={uploadForm.call_id}
                  onChange={(e) => setUploadForm({ ...uploadForm, call_id: e.target.value })}
                  placeholder="auto-generated if blank"
                  className="w-full bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400 block mb-1">Agent ID</label>
                <input
                  type="text"
                  required
                  value={uploadForm.agent_id}
                  onChange={(e) => setUploadForm({ ...uploadForm, agent_id: e.target.value })}
                  className="w-full bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                />
              </div>
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Transcript (Speaker: Text lines)</label>
              <textarea
                rows={6}
                required
                value={uploadForm.transcript}
                onChange={(e) => setUploadForm({ ...uploadForm, transcript: e.target.value })}
                className="w-full bg-[#060B18] border border-slate-700 rounded-lg p-3 text-sm text-white font-mono"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowUpload(false)} className="px-4 py-2 rounded-lg bg-slate-800 text-sm text-slate-300">
                Cancel
              </button>
              <button type="submit" className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-sm font-medium text-white">
                Run Safety Audit
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Add Policy Modal */}
      {showAddPolicy && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form onSubmit={handleCreatePolicy} className="bg-[#0D1426] border border-slate-700 rounded-2xl w-full max-w-lg p-6 space-y-3">
            <h3 className="text-lg font-semibold text-white">Add Configurable Compliance Policy</h3>
            <input
              required
              placeholder="Policy ID (e.g. POL-CUSTOM-001)"
              value={newPolicy.policy_id}
              onChange={(e) => setNewPolicy({ ...newPolicy, policy_id: e.target.value })}
              className="w-full bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
            />
            <input
              required
              placeholder="Policy Name"
              value={newPolicy.policy_name}
              onChange={(e) => setNewPolicy({ ...newPolicy, policy_name: e.target.value })}
              className="w-full bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
            />
            <input
              required
              placeholder="Description"
              value={newPolicy.description}
              onChange={(e) => setNewPolicy({ ...newPolicy, description: e.target.value })}
              className="w-full bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
            />
            <div className="grid grid-cols-3 gap-3">
              <select
                value={newPolicy.category}
                onChange={(e) => setNewPolicy({ ...newPolicy, category: e.target.value })}
                className="bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
              >
                <option value="privacy_protection">privacy_protection</option>
                <option value="consent">consent</option>
                <option value="disclosure">disclosure</option>
                <option value="prohibited_promise">prohibited_promise</option>
                <option value="restricted_action">restricted_action</option>
              </select>
              <select
                value={newPolicy.severity}
                onChange={(e) => setNewPolicy({ ...newPolicy, severity: e.target.value })}
                className="bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
              <input
                required
                placeholder="Version (e.g. v2.4.0)"
                value={newPolicy.version}
                onChange={(e) => setNewPolicy({ ...newPolicy, version: e.target.value })}
                className="w-full bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white font-mono"
              />
            </div>
            <input
              required
              placeholder="Prohibited Regex Pattern"
              value={newPolicy.pattern}
              onChange={(e) => setNewPolicy({ ...newPolicy, pattern: e.target.value })}
              className="w-full bg-[#060B18] border border-slate-700 rounded-lg px-3 py-2 text-sm text-white font-mono"
            />
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowAddPolicy(false)} className="px-4 py-2 rounded-lg bg-slate-800 text-sm text-slate-300">
                Cancel
              </button>
              <button type="submit" className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-sm font-medium text-white">
                Save Policy
              </button>
            </div>
          </form>
        </div>
      )}

      <CallDetailModal detail={selectedDetail} onClose={() => setSelectedDetail(null)} />
    </div>
  )
}
