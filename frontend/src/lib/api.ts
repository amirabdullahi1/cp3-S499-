/**
 * Typed client for the ACIRO backend.
 *
 * One function per endpoint, mirroring docs/sprint-2/devops-red-team/
 * open_api_endpoints.yaml as implemented on the backend. Routes are mounted
 * under /api (except /health at the root). The base URL comes from
 * NEXT_PUBLIC_API_BASE_URL and defaults to the local FastAPI dev server.
 */

const BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, "") ??
  "http://localhost:8000";

// ---------------------------------------------------------------------------
// Shared types (mirror backend/api/models/responses.py)
// ---------------------------------------------------------------------------

export type AttackType =
  | "brute_force_authentication"
  | "data_exfiltration"
  | "lateral_movement"
  | "privilege_escalation";

export type Severity = "low" | "medium" | "high" | "critical";

export interface IncidentListItem {
  incident_id: string;
  attack_type: string;
  severity: string;
  detected_at: string;
  source_ip: string;
  target_user: string;
  summary: string;
  status: string;
}

export interface IncidentListResponse {
  incidents: IncidentListItem[];
  total_count: number;
  limit: number;
  offset: number;
  detection_in_progress: boolean;
}

export interface IocItem {
  event_id: string;
  field: string;
  value: string;
  timestamp: string;
}

export interface PlaybookCitation {
  section: string;
  title: string;
  page: number;
  url: string;
  /** Cosine similarity of the retrieved chunk; null on the static-fallback
   * path (no RAG store registered). */
  score?: number | null;
  /** Source playbook stem, for deep-linking into the served PDF at `page`. */
  pdf_name?: string | null;
  /** The retrieved chunk verbatim — the exact sentences the citation rests on. */
  excerpt?: string | null;
}

export interface ContextualMetadata {
  target_user_department: string;
  target_user_seniority: string;
  note: string;
}

export interface TracingCitingResponse {
  incident_id: string;
  detected_at: string;
  attack_type: string;
  triggering_iocs: IocItem[];
  playbook_citation: PlaybookCitation;
  recommended_action: string;
  confidence: number;
  plain_language_summary: string;
  bias_check_passed: boolean;
  contextual_metadata: ContextualMetadata | Record<string, never>;
}

export interface MatchedLogEvent {
  event_id: string;
  timestamp: string;
  source_ip: string;
  user_id: string;
}

export interface MatchedIncident {
  attack_type: string;
  severity: string;
  source_ip: string | null;
  target_user: string | null;
  event_count: number;
  event_ids: string[];
  window_start: string | null;
  window_end: string | null;
  detail: string | null;
  recommended_action: string | null;
}

export interface QueryResponse {
  summary: string;
  matched_events: MatchedLogEvent[];
  playbook_section: string | null;
  playbook_page?: number | null;
  playbook_pdf_name?: string | null;
  /** Tier-3 correlation steps (optional — proposed to AI Orchestration for
   * the causal-chain demo; rendered only when present and well-formed). */
  chain?: CausalChainStep[];
  tool_trace?: ToolTraceEntry[];
  total_elapsed_ms?: number;
  /** Incident-level groupings for Tier 2/3 queries. When present, the
   *  frontend renders an incidents table instead of the flat events table. */
  incidents?: MatchedIncident[];
}

export interface ToolTraceEntry {
  tool: string;
  args?: Record<string, unknown>;
  result?: unknown;
  elapsed_ms?: number;
}

export interface CausalChainStep {
  step: number;
  description: string;
  event_ids: string[];
}

export interface BiasProxyListResponse {
  department: string;
  seniority: string;
  job_title: string;
  location: string;
  nationality: string;
}

export interface EventDetail {
  event_id: string;
  /** The underlying raw-log fields (user_id bias-sanitised). */
  fields: Record<string, string | null>;
  /** Protected attributes — shown for transparency, never a detection signal. */
  context: Record<string, string | null>;
  context_note: string;
}

export interface StatusMessageResponse {
  status: string;
  message: string;
}

export interface ChaosEngineLiveTriggerResponse {
  status: string;
  message: string;
  seed: number;
  event_count: number;
  generated_at: string;
}

export interface HealthResponse {
  status: string;
}

// Request shapes (mirror backend/api/models/requests.py — note the backend
// currently takes seed/event_set_size as strings).
export interface ChaosConfigurationRequest {
  configuration: string;
  seed: string;
  event_set_size: string;
}

// ---------------------------------------------------------------------------
// Fetch wrapper
// ---------------------------------------------------------------------------

export class ApiError extends Error {
  status: number;
  body: unknown;
  constructor(status: number, message: string, body: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.body = body;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE_URL}${path}`, {
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
      ...init,
    });
  } catch (cause) {
    throw new ApiError(
      0,
      `Cannot reach the API at ${BASE_URL}. Is the backend running?`,
      cause,
    );
  }

  return parseResponse<T>(res);
}

/** Shared response handling: tolerant of non-JSON bodies, and surfaces a
 * plain-string `detail` verbatim (stringifying it showed literal JSON quotes). */
async function parseResponse<T>(res: Response): Promise<T> {
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    // Non-JSON error bodies (e.g. a proxy's HTML 502) must not crash here.
    data = text;
  }

  if (!res.ok) {
    const rawDetail =
      data && typeof data === "object" && "detail" in data
        ? (data as { detail: unknown }).detail
        : null;
    const detail =
      (typeof rawDetail === "string"
        ? rawDetail
        : rawDetail != null
          ? JSON.stringify(rawDetail)
          : res.statusText) || `HTTP ${res.status}`;
    throw new ApiError(res.status, detail, data);
  }
  return data as T;
}

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const usable = Object.entries(params).filter(([, v]) => v !== undefined && v !== "");
  if (usable.length === 0) return "";
  const sp = new URLSearchParams();
  for (const [k, v] of usable) sp.set(k, String(v));
  return `?${sp.toString()}`;
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

export interface IncidentFilters {
  limit?: number;
  offset?: number;
  attack_type?: AttackType;
  severity?: Severity;
}

export function listIncidents(filters: IncidentFilters = {}): Promise<IncidentListResponse> {
  return request<IncidentListResponse>(`/api/incidents${qs({ ...filters })}`);
}

/**
 * The five elements verification Item 4.1 grades, plus the fields the trace
 * page reads without a guard. Checked rather than assumed because a 200 whose
 * body is missing them is worse than an error: the page either crashes on
 * `undefined.length` — Next then replaces the whole document, losing the
 * layout, the nav and the theme — or, worse for an explainability product,
 * renders a confident-looking trace with silently empty evidence.
 */
const TRACE_REQUIRED = [
  "incident_id",
  "attack_type",
  "triggering_iocs",
  "playbook_citation",
  "plain_language_summary",
  "recommended_action",
] as const;

export async function getIncidentTrace(
  incidentId: string,
  includeContext = true,
): Promise<TracingCitingResponse> {
  const res = await request<TracingCitingResponse>(
    `/api/incidents/${encodeURIComponent(incidentId)}/trace${qs({
      include_context: includeContext,
    })}`,
  );
  const body = res as unknown as Record<string, unknown> | null;
  const missing = TRACE_REQUIRED.filter((k) => body?.[k] == null);
  if (!res || typeof res !== "object" || missing.length > 0) {
    throw new ApiError(
      502,
      `The trace for ${incidentId} is incomplete — the backend omitted ${missing.join(", ")}.`,
      res,
    );
  }
  if (!Array.isArray(res.triggering_iocs)) {
    throw new ApiError(502, `The trace for ${incidentId} has a malformed IoC list.`, res);
  }
  return res;
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export function queryLogs(
  text: string,
  history?: ChatMessage[],
): Promise<QueryResponse> {
  return request<QueryResponse>(`/api/query`, {
    method: "POST",
    body: JSON.stringify({ text, history: history?.length ? history : undefined }),
  });
}

export function getBiasProxyList(): Promise<BiasProxyListResponse> {
  return request<BiasProxyListResponse>(`/api/bias-proxy-list`);
}

export function getEvent(eventId: string): Promise<EventDetail> {
  return request<EventDetail>(`/api/events/${encodeURIComponent(eventId)}`);
}

export function configureChaosEngine(
  cfg: ChaosConfigurationRequest,
): Promise<StatusMessageResponse> {
  return request<StatusMessageResponse>(`/api/chaos-engine`, {
    method: "POST",
    body: JSON.stringify(cfg),
  });
}

/** Chaos Engine v2 — Live Trigger (Sprint 3). Takes no input: the seed is
 * drawn server-side at request time so this can never replay a pre-staged
 * run. See docs/sprint-3/data-simulation/chaos_engine_v2_live_trigger.md. */
export function triggerChaosEngineV2(): Promise<ChaosEngineLiveTriggerResponse> {
  return request<ChaosEngineLiveTriggerResponse>(`/api/chaos-engine/live-trigger`, {
    method: "POST",
  });
}

export function updateDetectorThreshold(
  confidenceThreshold: number,
): Promise<StatusMessageResponse> {
  return request<StatusMessageResponse>(`/api/detectors`, {
    method: "POST",
    body: JSON.stringify({ confidence_threshold: confidenceThreshold }),
  });
}

export function health(): Promise<HealthResponse> {
  return request<HealthResponse>(`/health`);
}

// --- Admin: uploads + system config ---------------------------------------

export interface SystemConfig {
  llmEndpoint: string;
  refreshInterval: number;
  enableNotifications: boolean;
}

/** Multipart upload helper — must NOT set Content-Type (the browser adds the
 * multipart boundary itself). */
async function upload<T>(path: string, form: FormData): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE_URL}${path}`, { method: "POST", body: form });
  } catch (cause) {
    throw new ApiError(0, `Cannot reach the API at ${BASE_URL}.`, cause);
  }
  return parseResponse<T>(res);
}

export function uploadPlaybook(
  file: File,
  name?: string,
): Promise<StatusMessageResponse> {
  const form = new FormData();
  form.append("file", file);
  if (name) form.append("name", name);
  return upload<StatusMessageResponse>(`/api/playbooks`, form);
}

export function uploadLogs(
  file: File,
): Promise<{ message: string; status: "success" | "error" }> {
  const form = new FormData();
  form.append("file", file);
  return upload(`/api/logs/load`, form);
}

export function getSystemConfig(): Promise<SystemConfig> {
  return request<SystemConfig>(`/api/system-config`);
}

export function updateSystemConfig(cfg: SystemConfig): Promise<SystemConfig> {
  return request<SystemConfig>(`/api/system-config`, {
    method: "PUT",
    body: JSON.stringify(cfg),
  });
}

export { BASE_URL };
