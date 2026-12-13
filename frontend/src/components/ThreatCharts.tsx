import React, { useMemo } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { BarChart3 } from "lucide-react";
import { SecurityEvent } from "../api/client";

interface ThreatChartsProps {
  events: SecurityEvent[];
}

interface CategoryDatum {
  category: string;
  shortLabel: string;
  count: number;
  avgRisk: number;
  color: string;
}

const CATEGORY_META: Record<string, { shortLabel: string; color: string }> = {
  LLM01_PROMPT_INJECTION: { shortLabel: "LLM01 Injection", color: "#F43F5E" },
  LLM02_SENSITIVE_INFO_DISCLOSURE: { shortLabel: "LLM02 DLP / PII", color: "#F59E0B" },
  LLM07_SYSTEM_PROMPT_LEAKAGE: { shortLabel: "LLM07 Prompt Leak", color: "#FB923C" },
  LLM05_IMPROPER_OUTPUT_HANDLING: { shortLabel: "LLM05 Output", color: "#E11D48" },
  CLEAN: { shortLabel: "CLEAN", color: "#10B981" },
};

const ORDERED_CATEGORIES = [
  "LLM01_PROMPT_INJECTION",
  "LLM02_SENSITIVE_INFO_DISCLOSURE",
  "LLM07_SYSTEM_PROMPT_LEAKAGE",
  "LLM05_IMPROPER_OUTPUT_HANDLING",
  "CLEAN",
];

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: CategoryDatum }>;
}

const ChartTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload || payload.length === 0) {
    return null;
  }
  const item = payload[0].payload;
  return (
    <div className="rounded-lg border border-gray-700 bg-[#090D16] px-3 py-2 text-xs shadow-xl">
      <p className="font-mono font-semibold text-slate-100">{item.category}</p>
      <div className="mt-1 space-y-0.5 text-slate-300">
        <p>
          Events: <span className="font-mono font-bold text-white">{item.count}</span>
        </p>
        <p>
          Avg Risk:{" "}
          <span className="font-mono font-bold text-amber-300">
            {item.avgRisk.toFixed(2)}
          </span>
        </p>
      </div>
    </div>
  );
};

export const ThreatCharts: React.FC<ThreatChartsProps> = ({ events }) => {
  const chartData = useMemo<CategoryDatum[]>(() => {
    const grouped = new Map<string, { count: number; riskSum: number }>();

    for (const cat of ORDERED_CATEGORIES) {
      grouped.set(cat, { count: 0, riskSum: 0 });
    }

    for (const event of events) {
      const existing = grouped.get(event.owasp_category) ?? { count: 0, riskSum: 0 };
      existing.count += 1;
      existing.riskSum += event.risk_score;
      grouped.set(event.owasp_category, existing);
    }

    return Array.from(grouped.entries()).map(([category, stats]) => {
      const meta = CATEGORY_META[category] ?? {
        shortLabel: category.slice(0, 14),
        color: "#38BDF8",
      };
      return {
        category,
        shortLabel: meta.shortLabel,
        count: stats.count,
        avgRisk: stats.count > 0 ? stats.riskSum / stats.count : 0,
        color: meta.color,
      };
    });
  }, [events]);

  const actionCounts = useMemo(() => {
    const counts = { ALLOWED: 0, BLOCKED: 0, REDACTED: 0, FLAGGED: 0 };
    for (const event of events) {
      counts[event.action_taken] = (counts[event.action_taken] ?? 0) + 1;
    }
    return counts;
  }, [events]);

  return (
    <div className="flex h-full flex-col rounded-xl border border-gray-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-800 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg border border-indigo-500/20 bg-indigo-500/10 p-2 text-indigo-400">
            <BarChart3 className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              OWASP LLM Threat Breakdown
            </h2>
            <p className="text-xs text-slate-400">
              Classification distribution across recent inspected transactions
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
            ALLOWED: {actionCounts.ALLOWED}
          </span>
          <span className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-rose-300">
            BLOCKED: {actionCounts.BLOCKED}
          </span>
          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-amber-300">
            REDACTED: {actionCounts.REDACTED}
          </span>
          <span className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-sky-300">
            FLAGGED: {actionCounts.FLAGGED}
          </span>
        </div>
      </div>

      <div className="mt-4 h-72 w-full flex-1">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1F2937" vertical={false} />
            <XAxis
              dataKey="shortLabel"
              tick={{ fill: "#94A3B8", fontSize: 11 }}
              axisLine={{ stroke: "#374151" }}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: "#94A3B8", fontSize: 11 }}
              axisLine={{ stroke: "#374151" }}
              tickLine={false}
            />
            <Tooltip content={<ChartTooltip />} cursor={{ fill: "rgba(30, 41, 59, 0.45)" }} />
            <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={56}>
              {chartData.map((entry) => (
                <Cell key={entry.category} fill={entry.color} fillOpacity={0.9} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
};
