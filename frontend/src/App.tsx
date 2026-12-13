import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  RefreshCw,
  Shield,
  ShieldCheck,
} from "lucide-react";
import {
  AuditVerifyResult,
  fetchHealth,
  fetchPolicies,
  fetchSecurityEvents,
  HealthStatus,
  PolicyProfile,
  PolicyUpdatePayload,
  SecurityEvent,
  updatePolicy,
  verifyAuditChain,
} from "./api/client";
import { AuditLogTable } from "./components/AuditLogTable";
import { PlaygroundPanel } from "./components/PlaygroundPanel";
import { PolicyPanel } from "./components/PolicyPanel";
import { TelemetryCards } from "./components/TelemetryCards";
import { ThreatCharts } from "./components/ThreatCharts";

export const App: React.FC = () => {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [backendOnline, setBackendOnline] = useState<boolean>(false);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [totalEventsCount, setTotalEventsCount] = useState<number>(0);
  const [auditResult, setAuditResult] = useState<AuditVerifyResult | null>(null);
  const [verifyingChain, setVerifyingChain] = useState<boolean>(false);
  const [profiles, setProfiles] = useState<Record<string, PolicyProfile>>({});
  const [refreshing, setRefreshing] = useState<boolean>(false);

  const loadDashboardData = useCallback(async () => {
    setRefreshing(true);
    try {
      const [healthRes, eventsRes, auditRes, policiesRes] = await Promise.allSettled([
        fetchHealth(),
        fetchSecurityEvents(50),
        verifyAuditChain(),
        fetchPolicies(),
      ]);

      if (healthRes.status === "fulfilled") {
        setHealth(healthRes.value);
        setBackendOnline(healthRes.value.status === "healthy");
      } else {
        setHealth(null);
        setBackendOnline(false);
      }

      if (eventsRes.status === "fulfilled") {
        setEvents(eventsRes.value.items);
        setTotalEventsCount(eventsRes.value.total);
      }

      if (auditRes.status === "fulfilled") {
        setAuditResult(auditRes.value);
      }

      if (policiesRes.status === "fulfilled") {
        setProfiles(policiesRes.value.profiles);
      }
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboardData();
    const interval = window.setInterval(() => {
      void loadDashboardData();
    }, 15000);
    return () => window.clearInterval(interval);
  }, [loadDashboardData]);

  const [auditError, setAuditError] = useState<string | null>(null);

  const handleVerifyChain = async () => {
    setVerifyingChain(true);
    setAuditError(null);
    try {
      const result = await verifyAuditChain();
      setAuditResult(result);
    } catch (err) {
      setAuditError(
        err instanceof Error ? err.message : "Unable to reach audit verification endpoint"
      );
    } finally {
      setVerifyingChain(false);
    }
  };

  const handleUpdatePolicy = async (
    profileName: string,
    updates: PolicyUpdatePayload
  ) => {
    const updated = await updatePolicy(profileName, updates);
    setProfiles((prev) => ({ ...prev, [profileName]: updated }));
  };

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100">
      {/* Top Security Operations Status Bar */}
      <header className="sticky top-0 z-30 border-b border-gray-800 bg-[#090D16]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-base font-bold tracking-tight text-white">
                  PromptShield Gateway
                </h1>
                <span
                  title={
                    health
                      ? `Postgres: ${health.dependencies.postgres} | Redis: ${health.dependencies.redis}`
                      : "Gateway unreachable"
                  }
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                    backendOnline
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-rose-500/30 bg-rose-500/10 text-rose-300"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      backendOnline ? "animate-pulse bg-emerald-400" : "bg-rose-400"
                    }`}
                  />
                  {backendOnline ? "ONLINE" : "OFFLINE"}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                AI Security Operations Center &amp; Bidirectional Prompt Firewall
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {auditResult && (
              <div
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 font-mono text-xs font-semibold ${
                  auditResult.valid
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                }`}
              >
                {auditResult.valid ? (
                  <>
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    <span>CHAIN VERIFIED ({auditResult.total_events} events)</span>
                  </>
                ) : (
                  <>
                    <AlertTriangle className="h-4 w-4 text-rose-400" />
                    <span>
                      TAMPER DETECTED (Event #{auditResult.corrupted_event_id ?? "?"})
                    </span>
                  </>
                )}
              </div>
            )}

            <button
              type="button"
              onClick={handleVerifyChain}
              disabled={verifyingChain}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {verifyingChain ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              Verify Chain
            </button>

            <button
              type="button"
              onClick={() => void loadDashboardData()}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-gray-700 bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-gray-600 hover:text-white disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        {auditError && (
          <div className="flex items-center justify-between rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
            <span>Audit verification failed: {auditError}</span>
            <button
              type="button"
              onClick={() => setAuditError(null)}
              className="font-mono text-rose-200 hover:text-white"
            >
              DISMISS
            </button>
          </div>
        )}
        {/* Section 1: Telemetry KPI Row */}
        <TelemetryCards events={events} totalEventsCount={totalEventsCount} />

        {/* Section 2: Threat Analytics (2/3) & Policy Control (1/3) */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <ThreatCharts events={events} />
          </div>
          <div className="lg:col-span-1">
            <PolicyPanel profiles={profiles} onUpdatePolicy={handleUpdatePolicy} />
          </div>
        </section>

        {/* Section 3: Live Gateway Playground & Hash-Chained Audit Log */}
        <PlaygroundPanel onTransactionComplete={loadDashboardData} />
        <AuditLogTable events={events} />
      </main>
    </div>
  );
};

export default App;
