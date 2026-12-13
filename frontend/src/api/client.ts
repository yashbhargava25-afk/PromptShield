export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/+$/, "") || "http://localhost:8000";

export const DEFAULT_DEMO_API_KEY =
  import.meta.env.VITE_DEMO_API_KEY || "ps-demo-key-2026";

export type EventDirection = "INPUT" | "OUTPUT";
export type EventAction = "ALLOWED" | "BLOCKED" | "REDACTED" | "FLAGGED";

export interface SecurityEvent {
  id: number;
  timestamp: string;
  api_key_id: string | null;
  direction: EventDirection;
  owasp_category: string;
  risk_score: number;
  action_taken: EventAction;
  scanner_triggered: string | null;
  payload_snippet: string;
  latency_ms: number;
  prev_hash: string;
  event_hash: string;
}

export interface PaginatedSecurityEvents {
  items: SecurityEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_events: number;
  corrupted_event_id: number | null;
  latest_hash: string;
}

export interface HealthStatus {
  status: "healthy" | "degraded" | string;
  version: string;
  environment: string;
  dependencies: {
    postgres: string;
    redis: string;
  };
}

export interface PolicyProfile {
  name: string;
  description: string;
  input_block_threshold: number;
  output_redact_pii: boolean;
  output_block_secrets: boolean;
  block_on_output_leak: boolean;
  max_prompt_chars: number;
}

export interface PoliciesListResult {
  policy_file: string;
  last_modified_ns: number;
  profiles: Record<string, PolicyProfile>;
}

export type PolicyUpdatePayload = Partial<Omit<PolicyProfile, "name">>;

export interface ChatMessageInput {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface ProxyChatRequest {
  model: string;
  messages: ChatMessageInput[];
  temperature?: number;
  max_tokens?: number;
}

export interface PromptShieldHeaders {
  latencyMs: string | null;
  riskScore: string | null;
  auditHash: string | null;
  rateLimitRemaining: string | null;
  rateLimitLimit: string | null;
}

export interface OpenAIChoice {
  index: number;
  message: {
    role: string;
    content: string;
  };
  finish_reason: string;
}

export interface ProxySecurityError {
  code: string;
  message: string;
  owasp_category?: string;
  risk_score?: number;
  scanner_triggered?: string;
  matched_patterns?: string[];
  detections?: Array<{
    type: string;
    category: string;
    tag: string;
    count: number;
  }>;
  event_hash?: string;
}

export interface ProxyChatResponse {
  ok: boolean;
  status: number;
  headers: PromptShieldHeaders;
  data: {
    id?: string;
    model?: string;
    choices?: OpenAIChoice[];
    usage?: {
      prompt_tokens: number;
      completion_tokens: number;
      total_tokens: number;
    };
    error?: ProxySecurityError;
    detail?: {
      error?: ProxySecurityError;
    };
  };
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const errBody = await response.json();
      message = errBody?.detail?.error?.message || errBody?.detail || errBody?.error?.message || message;
    } catch {
      // Ignore JSON parse errors on error bodies
    }
    throw new Error(message);
  }

  return (await response.json()) as T;
}

export async function fetchHealth(): Promise<HealthStatus> {
  const response = await fetch(`${API_BASE_URL}/health`);
  const body = (await response.json()) as HealthStatus;
  return body;
}

export async function fetchSecurityEvents(limit = 50): Promise<PaginatedSecurityEvents> {
  return requestJson<PaginatedSecurityEvents>(`/api/v1/events?limit=${limit}`);
}

export async function verifyAuditChain(): Promise<AuditVerifyResult> {
  return requestJson<AuditVerifyResult>("/api/v1/audit/verify");
}

export async function fetchPolicies(): Promise<PoliciesListResult> {
  return requestJson<PoliciesListResult>("/api/v1/policies");
}

export async function updatePolicy(
  profile: string,
  updates: PolicyUpdatePayload
): Promise<PolicyProfile> {
  return requestJson<PolicyProfile>(`/api/v1/policies/${encodeURIComponent(profile)}`, {
    method: "PATCH",
    body: JSON.stringify(updates),
  });
}

export async function sendProxyChatCompletion(
  apiKey: string,
  payload: ProxyChatRequest
): Promise<ProxyChatResponse> {
  const response = await fetch(`${API_BASE_URL}/v1/chat/completions`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify(payload),
  });

  const headers: PromptShieldHeaders = {
    latencyMs: response.headers.get("X-PromptShield-Latency-Ms"),
    riskScore: response.headers.get("X-PromptShield-Risk-Score"),
    auditHash: response.headers.get("X-PromptShield-Audit-Hash"),
    rateLimitRemaining: response.headers.get("X-RateLimit-Remaining"),
    rateLimitLimit: response.headers.get("X-RateLimit-Limit"),
  };

  let data: ProxyChatResponse["data"] = {};
  try {
    data = (await response.json()) as ProxyChatResponse["data"];
  } catch {
    data = {
      error: {
        code: "invalid_response",
        message: `Gateway returned non-JSON HTTP ${response.status}`,
      },
    };
  }

  return {
    ok: response.ok,
    status: response.status,
    headers,
    data,
  };
}
