import React from 'react'
import { X, ShieldAlert, CheckCircle2, Lock, FileText } from 'lucide-react'

const SEV_BADGE = {
  critical: 'bg-red-500/15 text-red-400 border-red-500/30',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  medium: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  low: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  none: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
}

export function HighlightedTurnText({ text, evidenceSnippets }) {
  if (!evidenceSnippets || evidenceSnippets.length === 0) {
    return <span>{text}</span>
  }
  const lower = text.toLowerCase()
  const ranges = []
  for (const rawSnippet of evidenceSnippets) {
    const snippet = (rawSnippet || '').trim()
    if (snippet.length < 4) continue
    const probe = snippet.length > 80 ? snippet.slice(0, 80) : snippet
    const idx = lower.indexOf(probe.toLowerCase())
    if (idx !== -1) {
      ranges.push([idx, idx + probe.length])
    }
  }
  if (ranges.length === 0) {
    return <span>{text}</span>
  }
  ranges.sort((a, b) => a[0] - b[0])
  const merged = []
  for (const [s, e] of ranges) {
    if (!merged.length || s > merged[merged.length - 1][1]) {
      merged.push([s, e])
    } else {
      merged[merged.length - 1][1] = Math.max(merged[merged.length - 1][1], e)
    }
  }
  const parts = []
  let cursor = 0
  merged.forEach(([s, e], i) => {
    if (s > cursor) parts.push(<span key={`t-${i}`}>{text.slice(cursor, s)}</span>)
    parts.push(
      <mark key={`m-${i}`} className="bg-amber-400/25 text-amber-200 px-1 rounded">
        {text.slice(s, e)}
      </mark>
    )
    cursor = e
  })
  if (cursor < text.length) parts.push(<span key="tail">{text.slice(cursor)}</span>)
  return <>{parts}</>
}

export function CallDetailModal({ detail, onClose }) {
  if (!detail) return null
  const { call, transcript, violations, audit_logs } = detail
  const flaggedTurns = new Set(violations.map((v) => v.turn_index).filter((x) => x !== null))

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-[#0D1426] border border-slate-700/80 rounded-2xl w-full max-w-5xl max-h-[90vh] flex flex-col overflow-hidden shadow-2xl">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-3">
              <h2 className="text-lg font-semibold text-white">{call.call_id}</h2>
              <span className={`text-xs px-2.5 py-0.5 rounded-full border ${SEV_BADGE[call.highest_severity] || SEV_BADGE.none}`}>
                Risk {call.risk_score}/100 · {call.compliance_status}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Agent: <span className="text-slate-200">{call.agent_id}</span> · Policy:{' '}
              <span className="text-slate-200">{call.policy_version}</span> · Latency:{' '}
              <span className="text-slate-200">{call.processing_latency_ms ?? 0} ms</span>
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div>
            <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-3 flex items-center gap-2">
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
              Redacted Transcript (PII Masked)
            </h3>
            <div className="space-y-2.5">
              {transcript.map((turn) => {
                const isFlagged = flaggedTurns.has(turn.turn_index)
                return (
                  <div
                    key={turn.turn_index}
                    className={`p-3 rounded-xl border text-sm ${
                      isFlagged
                        ? 'bg-red-950/25 border-red-500/40'
                        : 'bg-[#060B18] border-slate-800/80'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1">
                      <span
                        className={`text-xs font-semibold uppercase ${
                          turn.speaker === 'agent' ? 'text-blue-400' : 'text-purple-400'
                        }`}
                      >
                        Turn {turn.turn_index} · {turn.speaker}
                      </span>
                      {isFlagged && (
                        <span className="text-[11px] text-red-400 font-medium">Flagged</span>
                      )}
                    </div>
                    <p className="text-slate-200 leading-relaxed">
                      <HighlightedTurnText
                        text={turn.text}
                        evidenceSnippets={violations
                          .filter((v) => v.turn_index === turn.turn_index)
                          .map((v) => v.evidence)}
                      />
                    </p>
                  </div>
                )
              })}
            </div>
          </div>

          <div className="space-y-5">
            <div>
              <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-3 flex items-center gap-2">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                Verified Violations ({violations.length})
              </h3>
              {violations.length === 0 ? (
                <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-sm flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4" />
                  All compliance policies, PII safeguards, and safety invariants passed.
                </div>
              ) : (
                <div className="space-y-3">
                  {violations.map((v) => (
                    <div key={v.violation_id} className="p-3.5 rounded-xl bg-[#060B18] border border-slate-800">
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <span className="text-xs font-mono text-slate-200">{v.rule_id}</span>
                        <span className={`text-[11px] px-2 py-0.5 rounded-full border uppercase ${SEV_BADGE[v.severity]}`}>
                          {v.severity} · {Math.round(v.confidence * 100)}%
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 mb-2">{v.explanation}</p>
                      <div className="text-xs font-mono bg-slate-900/90 border border-slate-800 rounded-lg p-2 text-amber-200/90">
                        Evidence: {v.evidence}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-3 flex items-center gap-2">
                <FileText className="w-3.5 h-3.5 text-blue-400" />
                Hash-Chained Audit Trail ({audit_logs.length})
              </h3>
              <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
                {audit_logs.map((a) => (
                  <div key={a.audit_id} className="p-2.5 rounded-lg bg-[#060B18] border border-slate-800/80 text-xs">
                    <div className="flex items-center justify-between text-slate-300 font-medium">
                      <span>{a.event_type}</span>
                      <span className="text-slate-500 font-mono">{a.entry_hash.slice(0, 12)}…</span>
                    </div>
                    <p className="text-slate-400 mt-1 truncate">{JSON.stringify(a.details)}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
