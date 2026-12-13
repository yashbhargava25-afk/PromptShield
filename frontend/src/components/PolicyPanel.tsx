import React, { useEffect, useMemo, useState } from "react";
import { Check, Loader2, Save, Sliders } from "lucide-react";
import { PolicyProfile, PolicyUpdatePayload } from "../api/client";

interface PolicyPanelProps {
  profiles: Record<string, PolicyProfile>;
  onUpdatePolicy: (profileName: string, updates: PolicyUpdatePayload) => Promise<void>;
}

const PROFILE_ORDER = ["strict", "balanced", "audit_only"];

export const PolicyPanel: React.FC<PolicyPanelProps> = ({
  profiles,
  onUpdatePolicy,
}) => {
  const availableNames = useMemo(
    () => [
      ...PROFILE_ORDER.filter((name) => name in profiles),
      ...Object.keys(profiles).filter((name) => !PROFILE_ORDER.includes(name)),
    ],
    [profiles]
  );

  const [selectedName, setSelectedName] = useState<string>("balanced");
  const [draft, setDraft] = useState<PolicyProfile | null>(null);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (availableNames.length === 0) return;
    const targetName = profiles[selectedName] ? selectedName : availableNames[0];
    if (targetName !== selectedName) {
      setSelectedName(targetName);
    }
    setDraft(profiles[targetName] ? { ...profiles[targetName] } : null);
  }, [availableNames, profiles, selectedName]);

  const handleSelectProfile = (name: string) => {
    setSelectedName(name);
    setSavedNotice(null);
    setErrorMsg(null);
    if (profiles[name]) {
      setDraft({ ...profiles[name] });
    }
  };

  const handleSave = async () => {
    if (!draft) return;
    setSaving(true);
    setErrorMsg(null);
    setSavedNotice(null);
    try {
      await onUpdatePolicy(draft.name, {
        input_block_threshold: draft.input_block_threshold,
        output_redact_pii: draft.output_redact_pii,
        output_block_secrets: draft.output_block_secrets,
        block_on_output_leak: draft.block_on_output_leak,
        max_prompt_chars: draft.max_prompt_chars,
      });
      setSavedNotice(`Saved '${draft.name}' to policies.yaml`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to update policy");
    } finally {
      setSaving(false);
    }
  };

  const toggleFields: Array<{
    key: "output_redact_pii" | "output_block_secrets" | "block_on_output_leak";
    label: string;
    hint: string;
  }> = [
    {
      key: "output_redact_pii",
      label: "Redact Outbound PII & Keys",
      hint: "Replace matched entities with [REDACTED_*] tags",
    },
    {
      key: "output_block_secrets",
      label: "Block on Secret Leak (403)",
      hint: "Reject response if API/AWS/JWT/PEM secrets appear",
    },
    {
      key: "block_on_output_leak",
      label: "Block on Any Output Leak",
      hint: "Strict DLP halt when PII or secrets are detected",
    },
  ];

  return (
    <div className="flex h-full flex-col rounded-xl border border-gray-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between border-b border-gray-800 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/10 p-2 text-emerald-400">
            <Sliders className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Policy-as-Code Control</h2>
            <p className="text-xs text-slate-400">Hot-reloaded YAML enforcement profiles</p>
          </div>
        </div>
      </div>

      <div className="mt-4 flex gap-1.5 rounded-lg border border-gray-800 bg-[#090D16] p-1">
        {availableNames.map((name) => {
          const isActive = name === selectedName;
          return (
            <button
              key={name}
              type="button"
              onClick={() => handleSelectProfile(name)}
              className={`flex-1 rounded-md px-2.5 py-1.5 font-mono text-xs font-medium transition ${
                isActive
                  ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/40"
                  : "text-slate-400 hover:bg-gray-800/60 hover:text-slate-200"
              }`}
            >
              {name}
            </button>
          );
        })}
      </div>

      {draft ? (
        <div className="mt-4 flex flex-1 flex-col justify-between space-y-4">
          <div className="space-y-4">
            <p className="text-xs text-slate-400">{draft.description}</p>

            <div>
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-300">Input Block Threshold</span>
                <span className="font-mono font-semibold text-emerald-400">
                  {draft.input_block_threshold.toFixed(2)}
                </span>
              </div>
              <input
                type="range"
                min={0}
                max={1.01}
                step={0.01}
                value={draft.input_block_threshold}
                onChange={(e) =>
                  setDraft({ ...draft, input_block_threshold: parseFloat(e.target.value) })
                }
                className="mt-2 h-1.5 w-full cursor-pointer appearance-none rounded-lg bg-gray-700 accent-emerald-500"
              />
              <div className="mt-1 flex justify-between font-mono text-[10px] text-slate-500">
                <span>0.00 (Paranoid)</span>
                <span>0.70 (Balanced)</span>
                <span>1.01 (Audit)</span>
              </div>
            </div>

            <div>
              <label className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-300">Max Prompt Chars</span>
                <input
                  type="number"
                  min={100}
                  max={500000}
                  step={500}
                  value={draft.max_prompt_chars}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      max_prompt_chars: Math.max(100, Number(e.target.value) || 100),
                    })
                  }
                  className="w-28 rounded-md border border-gray-700 bg-[#090D16] px-2.5 py-1 text-right font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                />
              </label>
            </div>

            <div className="space-y-2.5 pt-1">
              {toggleFields.map(({ key, label, hint }) => {
                const enabled = draft[key];
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setDraft({ ...draft, [key]: !enabled })}
                    className="flex w-full items-center justify-between rounded-lg border border-gray-800 bg-[#090D16]/70 px-3 py-2 text-left transition hover:border-gray-700"
                  >
                    <div className="pr-3">
                      <p className="text-xs font-medium text-slate-200">{label}</p>
                      <p className="text-[11px] text-slate-500">{hint}</p>
                    </div>
                    <span
                      className={`inline-flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition ${
                        enabled ? "bg-emerald-500" : "bg-gray-700"
                      }`}
                    >
                      <span
                        className={`h-4 w-4 rounded-full bg-white transition-transform ${
                          enabled ? "translate-x-4" : "translate-x-0"
                        }`}
                      />
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-2 pt-2">
            {errorMsg && (
              <p className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs text-rose-300">
                {errorMsg}
              </p>
            )}
            {savedNotice && (
              <p className="flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-xs text-emerald-300">
                <Check className="h-3.5 w-3.5" />
                {savedNotice}
              </p>
            )}
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {saving ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Save className="h-3.5 w-3.5" />
              )}
              {saving ? "Applying Policy..." : `Update '${draft.name}' Policy`}
            </button>
          </div>
        </div>
      ) : (
        <div className="flex flex-1 items-center justify-center py-8 text-xs text-slate-500">
          Loading policy profiles...
        </div>
      )}
    </div>
  );
};
