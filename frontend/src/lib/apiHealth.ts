/**
 * Spec-driven health checks for the Admin panel's API Health card.
 *
 * Fetches the backend's live OpenAPI document (the same one that powers
 * /docs) and probes every operation listed in it:
 *
 *  - GET/HEAD operations are executed for real. Path parameters are filled
 *    with live exemplars (a real incident/event id) when one can be resolved
 *    read-only, otherwise with a sentinel value — a handler 404 for the
 *    sentinel still proves the route is registered, while FastAPI's bare
 *    `{"detail": "Not Found"}` means the path itself is missing.
 *  - Mutating operations whose docs mark the request body as required are
 *    probed with an empty request. FastAPI rejects that with 422 *before*
 *    the handler runs, confirming route, method, and validation contract
 *    with zero side effects. A 2xx here is itself contract drift: the docs
 *    demand a body the backend doesn't actually require.
 *  - Mutating operations with no required input (e.g. the chaos-engine live
 *    trigger, which regenerates the whole corpus) cannot be probed without
 *    executing them, so they are left to an explicit manual run.
 */

import { BASE_URL, getIncidentTrace, listIncidents } from "./api";

export const PROBE_TIMEOUT_MS = 15_000;
export const MANUAL_RUN_TIMEOUT_MS = 120_000;

/** Path-parameter placeholder when no live exemplar could be resolved. */
export const SENTINEL = "ACIRO-PROBE-SENTINEL";

const HTTP_METHODS = ["get", "head", "post", "put", "patch", "delete"] as const;

export interface OpenApiOperation {
  summary?: string;
  requestBody?: { required?: boolean };
}

export interface OpenApiSpec {
  info?: { title?: string; version?: string };
  paths?: Record<string, Record<string, OpenApiOperation>>;
}

export type ProbeKind = "execute" | "validate" | "manual";

export interface PlannedProbe {
  /** Stable row key, e.g. "GET /api/incidents". */
  id: string;
  method: string;
  path: string;
  summary: string;
  kind: ProbeKind;
}

export type Verdict = "pass" | "drift" | "error" | "down";

export interface ProbeOutcome {
  verdict: Verdict;
  note: string;
  status?: number;
  latencyMs?: number;
}

export async function fetchSpec(baseUrl: string = BASE_URL): Promise<OpenApiSpec> {
  const res = await fetch(`${baseUrl}/openapi.json`, {
    signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`GET /openapi.json returned HTTP ${res.status}`);
  return (await res.json()) as OpenApiSpec;
}

export function planProbes(spec: OpenApiSpec): PlannedProbe[] {
  const plans: PlannedProbe[] = [];
  for (const [path, operations] of Object.entries(spec.paths ?? {})) {
    for (const method of HTTP_METHODS) {
      const op = operations[method];
      if (!op) continue;
      const kind: ProbeKind =
        method === "get" || method === "head"
          ? "execute"
          : op.requestBody?.required
            ? "validate"
            : "manual";
      plans.push({
        id: `${method.toUpperCase()} ${path}`,
        method: method.toUpperCase(),
        path,
        summary: op.summary ?? "",
        kind,
      });
    }
  }
  return plans.sort(
    (a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method),
  );
}

export function fillPathParams(
  path: string,
  exemplars: Record<string, string>,
): { url: string; usedSentinel: boolean } {
  let usedSentinel = false;
  const url = path.replace(/\{([^}]+)\}/g, (_, name: string) => {
    const value = exemplars[name];
    if (value === undefined) {
      usedSentinel = true;
      return SENTINEL;
    }
    return encodeURIComponent(value);
  });
  return { url, usedSentinel };
}

export function playbookFilenameFromUrl(url: string): string | undefined {
  const match = /\/api\/playbooks\/([^/?#]+)/.exec(url);
  return match ? decodeURIComponent(match[1]) : undefined;
}

/**
 * Resolve live values for the spec's path parameters via read-only calls:
 * a real incident id from the listing, then an event id and playbook filename
 * from that incident's trace. Best-effort — anything unresolved falls back to
 * the sentinel probe.
 */
export async function resolveExemplars(): Promise<Record<string, string>> {
  const exemplars: Record<string, string> = {};
  try {
    const { incidents } = await listIncidents({ limit: 1 });
    const incidentId = incidents[0]?.incident_id;
    if (!incidentId) return exemplars;
    exemplars.incident_id = incidentId;

    const trace = await getIncidentTrace(incidentId);
    const eventId = trace.triggering_iocs?.[0]?.event_id;
    if (eventId) exemplars.event_id = eventId;
    const filename = playbookFilenameFromUrl(trace.playbook_citation?.url ?? "");
    if (filename) exemplars.filename = filename;
  } catch {
    // Unresolved parameters degrade to sentinel probes, not failures.
  }
  return exemplars;
}

export function classify(args: {
  kind: ProbeKind;
  status: number;
  detail?: string;
  usedSentinel?: boolean;
}): { verdict: Verdict; note: string } {
  const { kind, status, detail, usedSentinel } = args;
  const routeMissing =
    status === 404 && (detail === "Not Found" || detail === undefined);
  const withDetail = (base: string): string =>
    detail ? `${base}: ${detail.length > 140 ? `${detail.slice(0, 140)}…` : detail}` : `${base}.`;

  if (kind === "validate") {
    if (status === 422 || status === 400) {
      return {
        verdict: "pass",
        note: "Route and request validation match the docs (nothing executed).",
      };
    }
    if (status === 404) {
      return { verdict: "drift", note: "Path is not registered on the backend." };
    }
    if (status === 405) {
      return {
        verdict: "drift",
        note: "Method not allowed — backend methods disagree with the docs.",
      };
    }
    if (status >= 200 && status < 300) {
      return {
        verdict: "drift",
        note: "Accepted an empty body although the docs require one — request schema has drifted.",
      };
    }
    if (status >= 500) {
      return { verdict: "error", note: `Server error (HTTP ${status}).` };
    }
    return { verdict: "error", note: `Unexpected HTTP ${status}.` };
  }

  // "execute" probes, and manual runs once the user fires them.
  if (status >= 200 && status < 300) {
    return { verdict: "pass", note: "Responded as documented." };
  }
  if (status === 404 && routeMissing) {
    return { verdict: "drift", note: "Path is not registered on the backend." };
  }
  if (status === 404 || status === 422) {
    if (usedSentinel) {
      return {
        verdict: "pass",
        note: "Route reachable (sentinel id rejected, as expected).",
      };
    }
    if (kind === "manual") {
      return {
        verdict: "error",
        note: withDetail(`Executed but failed (HTTP ${status})`),
      };
    }
    return {
      verdict: "error",
      note: withDetail(`Live exemplar was rejected (HTTP ${status})`),
    };
  }
  if (status === 405) {
    return {
      verdict: "drift",
      note: "Method not allowed — backend methods disagree with the docs.",
    };
  }
  if (status >= 500) {
    return { verdict: "error", note: withDetail(`Server error (HTTP ${status})`) };
  }
  return { verdict: "error", note: `Unexpected HTTP ${status}.` };
}

export async function runProbe(
  probe: PlannedProbe,
  exemplars: Record<string, string>,
  baseUrl: string = BASE_URL,
  timeoutMs: number = PROBE_TIMEOUT_MS,
): Promise<ProbeOutcome> {
  const { url, usedSentinel } = fillPathParams(probe.path, exemplars);
  const started = performance.now();
  let res: Response;
  try {
    // Deliberately body-less: for "validate" probes the missing required body
    // is the whole point (FastAPI answers 422 before any handler code runs).
    res = await fetch(`${baseUrl}${url}`, {
      method: probe.method,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return {
      verdict: "down",
      note: "No response — backend unreachable, timed out, or blocked by CORS.",
      latencyMs: Math.round(performance.now() - started),
    };
  }
  const latencyMs = Math.round(performance.now() - started);

  let detail: string | undefined;
  if (!res.ok) {
    try {
      const body: unknown = await res.json();
      if (body && typeof body === "object" && "detail" in body) {
        const d = (body as { detail: unknown }).detail;
        detail = typeof d === "string" ? d : JSON.stringify(d);
      }
    } catch {
      // Non-JSON error body; classification falls back to the status code.
    }
  } else {
    // Don't download success payloads (playbook PDFs can be large).
    try {
      await res.body?.cancel();
    } catch {
      // Cancelling is best-effort.
    }
  }

  const { verdict, note } = classify({
    kind: probe.kind,
    status: res.status,
    detail,
    usedSentinel,
  });
  return { verdict, note, status: res.status, latencyMs };
}

/** Run probes through a small worker pool, reporting each result as it lands. */
export async function runProbes(
  probes: PlannedProbe[],
  exemplars: Record<string, string>,
  onResult: (id: string, outcome: ProbeOutcome) => void,
  baseUrl: string = BASE_URL,
  concurrency = 4,
): Promise<void> {
  const queue = [...probes];
  async function worker(): Promise<void> {
    for (let probe = queue.shift(); probe; probe = queue.shift()) {
      onResult(probe.id, await runProbe(probe, exemplars, baseUrl));
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(concurrency, probes.length) }, worker),
  );
}
