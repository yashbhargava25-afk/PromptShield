import React from "react";
import { Activity, EyeOff, Gauge, ShieldAlert } from "lucide-react";
import { SecurityEvent } from "../api/client";

interface TelemetryCardsProps {
  events: SecurityEvent[];
  totalEventsCount: number;
}

export const TelemetryCards: React.FC<TelemetryCardsProps> = ({
  events,
  totalEventsCount,
}) => {
  const sampleCount = events.length;
  const blockedCount = events.filter((e) => e.action_taken === "BLOCKED").length;
  const redactedCount = events.filter((e) => e.action_taken === "REDACTED").length;
  const blockedPct =
    sampleCount > 0 ? ((blockedCount / sampleCount) * 100).toFixed(1) : "0.0";

  const meanLatencyMs =
    sampleCount > 0
      ? events.reduce((acc, item) => acc + item.latency_ms, 0) / sampleCount
      : 0;

  const isLowLatency = meanLatencyMs < 50;
  const latencyColorClass =
    sampleCount === 0
      ? "text-slate-300"
      : isLowLatency
        ? "text-emerald-400"
        : meanLatencyMs < 150
          ? "text-amber-400"
          : "text-rose-400";

  return (
    <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <div className="rounded-xl border border-gray-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Total Inspected
          </span>
          <div className="rounded-lg border border-sky-500/20 bg-sky-500/10 p-2 text-sky-400">
            <Activity className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="font-mono text-3xl font-bold text-slate-100">
            {totalEventsCount.toLocaleString()}
          </span>
          <span className="text-xs text-slate-400">
            ({sampleCount} in window)
          </span>
        </div>
        <p className="mt-2 text-xs text-slate-400">
          Bidirectional prompt &amp; completion inspections
        </p>
      </div>

      <div className="rounded-xl border border-gray-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Threats Blocked (403)
          </span>
          <div className="rounded-lg border border-rose-500/20 bg-rose-500/10 p-2 text-rose-400">
            <ShieldAlert className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2.5">
          <span className="font-mono text-3xl font-bold text-rose-400">
            {blockedCount}
          </span>
          <span className="rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-xs font-medium text-rose-300">
            {blockedPct}%
          </span>
        </div>
        <p className="mt-2 text-xs text-slate-400">
          OWASP LLM01 / LLM05 / LLM07 policy blocks
        </p>
      </div>

      <div className="rounded-xl border border-gray-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            PII / Secrets Redacted
          </span>
          <div className="rounded-lg border border-amber-500/20 bg-amber-500/10 p-2 text-amber-400">
            <EyeOff className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="font-mono text-3xl font-bold text-amber-400">
            {redactedCount}
          </span>
          <span className="text-xs text-slate-400">outbound DLP</span>
        </div>
        <p className="mt-2 text-xs text-slate-400">
          API keys, AWS creds, JWTs, SSNs &amp; Luhn cards
        </p>
      </div>

      <div className="rounded-xl border border-gray-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Mean Inspection Latency
          </span>
          <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/10 p-2 text-emerald-400">
            <Gauge className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className={`font-mono text-3xl font-bold ${latencyColorClass}`}>
            {meanLatencyMs.toFixed(2)}
          </span>
          <span className="font-mono text-sm text-slate-400">ms</span>
          {sampleCount > 0 && isLowLatency && (
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
              &lt; 50ms SLA
            </span>
          )}
        </div>
        <p className="mt-2 text-xs text-slate-400">
          Deterministic Layer A/B + DLP scan overhead
        </p>
      </div>
    </section>
  );
};
