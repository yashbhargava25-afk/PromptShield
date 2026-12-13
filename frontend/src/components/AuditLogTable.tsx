import React, { useMemo, useState } from "react";
import { ChevronDown, ChevronRight, FileSearch, Lock } from "lucide-react";
import { EventAction, SecurityEvent } from "../api/client";

interface AuditLogTableProps {
  events: SecurityEvent[];
}

const ACTION_BADGE: Record<EventAction, string> = {
  ALLOWED: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  BLOCKED: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  REDACTED: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  FLAGGED: "border-sky-500/30 bg-sky-500/10 text-sky-300",
};

export const AuditLogTable: React.FC<AuditLogTableProps> = ({ events }) => {
  const [actionFilter, setActionFilter] = useState<string>("ALL");
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const filteredEvents = useMemo(() => {
    if (actionFilter === "ALL") return events;
    return events.filter((e) => e.action_taken === actionFilter);
  }, [events, actionFilter]);

  return (
    <div className="rounded-xl border border-gray-800 bg-[#111827] shadow-lg shadow-black/20">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-800 px-5 py-4">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg border border-purple-500/20 bg-purple-500/10 p-2 text-purple-400">
            <FileSearch className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Cryptographic Security Audit Feed
            </h2>
            <p className="text-xs text-slate-400">
              Hash-chained PostgreSQL ledger (click any row to inspect SHA-256 linkage)
            </p>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {(["ALL", "BLOCKED", "REDACTED", "FLAGGED", "ALLOWED"] as const).map((action) => (
            <button
              key={action}
              type="button"
              onClick={() => setActionFilter(action)}
              className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-medium transition ${
                actionFilter === action
                  ? "bg-slate-700 text-white"
                  : "border border-gray-800 bg-[#090D16] text-slate-400 hover:text-slate-200"
              }`}
            >
              {action}
            </button>
          ))}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-gray-800 bg-[#090D16]/60 font-mono text-[11px] uppercase tracking-wider text-slate-400">
              <th className="px-4 py-3">ID</th>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Dir</th>
              <th className="px-4 py-3">OWASP Category</th>
              <th className="px-4 py-3">Risk</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Latency</th>
              <th className="px-4 py-3">Event Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-800/80">
            {filteredEvents.map((ev) => {
              const isExpanded = expandedId === ev.id;
              const riskPct = Math.round(ev.risk_score * 100);
              const riskBarColor =
                ev.risk_score >= 0.7
                  ? "bg-rose-500"
                  : ev.risk_score >= 0.45
                    ? "bg-amber-500"
                    : "bg-emerald-500";

              return (
                <React.Fragment key={ev.id}>
                  <tr
                    onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                    className="cursor-pointer transition hover:bg-[#161F30]"
                  >
                    <td className="px-4 py-3 font-mono text-slate-300">
                      <span className="inline-flex items-center gap-1">
                        {isExpanded ? (
                          <ChevronDown className="h-3.5 w-3.5 text-slate-500" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-slate-500" />
                        )}
                        #{ev.id}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-400">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                          ev.direction === "INPUT"
                            ? "border-sky-500/30 bg-sky-500/10 text-sky-300"
                            : "border-indigo-500/30 bg-indigo-500/10 text-indigo-300"
                        }`}
                      >
                        {ev.direction}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">
                      {ev.owasp_category}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-16 overflow-hidden rounded-full bg-gray-800">
                          <div
                            className={`h-full ${riskBarColor}`}
                            style={{ width: `${riskPct}%` }}
                          />
                        </div>
                        <span className="font-mono text-slate-300">
                          {ev.risk_score.toFixed(2)}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          ACTION_BADGE[ev.action_taken]
                        }`}
                      >
                        {ev.action_taken}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {ev.latency_ms.toFixed(2)} ms
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">
                      <span className="inline-flex items-center gap-1" title={ev.event_hash}>
                        <Lock className="h-3 w-3 text-emerald-500/80" />
                        {ev.event_hash.slice(0, 12)}…
                      </span>
                    </td>
                  </tr>

                  {isExpanded && (
                    <tr className="bg-[#090D16]/90">
                      <td colSpan={8} className="px-6 py-4">
                        <div className="grid grid-cols-1 gap-3 text-xs lg:grid-cols-2">
                          <div className="space-y-1.5">
                            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                              Sanitized Payload Snippet
                            </div>
                            <pre className="whitespace-pre-wrap break-words rounded-lg border border-gray-800 bg-[#111827] p-3 font-mono text-[11px] text-slate-200">
                              {ev.payload_snippet || "(empty)"}
                            </pre>
                          </div>
                          <div className="space-y-2 font-mono text-[11px]">
                            <div>
                              <span className="text-slate-500">Scanner: </span>
                              <span className="text-slate-200">
                                {ev.scanner_triggered || "NONE"}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">Prev Hash: </span>
                              <span className="break-all text-slate-400">{ev.prev_hash}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Event Hash: </span>
                              <span className="break-all text-emerald-400">{ev.event_hash}</span>
                            </div>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}

            {filteredEvents.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-10 text-center text-xs text-slate-500">
                  No security events match the selected filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
