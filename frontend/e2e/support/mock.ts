/**
 * Deterministic backend mock for the functional e2e suite.
 *
 * Playwright intercepts every `/api/**` and `/health` request (regardless of
 * the configured NEXT_PUBLIC_API_BASE_URL host) and serves canned responses,
 * so the frontend requirements can be exercised hermetically — including the
 * empty / no-match / refusal / error states that live data can't reliably
 * produce. Response shapes mirror frontend/src/lib/api.ts.
 */
import type { Page, Route } from "@playwright/test";

export const ACTION_ENUM = [
  "REVOKE_ACCESS",
  "BLOCK_IP",
  "ESCALATE_TO_HUMAN",
  "MONITOR_ONLY",
] as const;

const ATTACKS = [
  "brute_force_authentication",
  "data_exfiltration",
  "lateral_movement",
  "privilege_escalation",
] as const;
const SEVERITIES = ["low", "medium", "high", "critical"] as const;

export type Incident = {
  incident_id: string;
  attack_type: string;
  severity: string;
  detected_at: string;
  source_ip: string;
  target_user: string;
  summary: string;
  status: string;
};

/** A stable, deterministic corpus of 120 incidents (30 of each attack type,
 * severities cycled) so pagination and filter assertions have exact counts. */
export function makeIncidents(count = 120): Incident[] {
  const out: Incident[] = [];
  for (let i = 0; i < count; i++) {
    // attack_type and severity are deliberately DECORRELATED so a param
    // cross-wiring bug can't pass a filter test — each severity group spans all
    // attack types and vice-versa. This diagonal keeps exactly 30 of each
    // (marginal counts) while making the two axes independent.
    const attack = ATTACKS[i % ATTACKS.length];
    const severity =
      SEVERITIES[(i + Math.floor(i / ATTACKS.length)) % SEVERITIES.length];
    out.push({
      incident_id: `INC-${attack}-${String(i).padStart(4, "0")}`,
      attack_type: attack,
      severity,
      detected_at: `2026-07-${String(1 + (i % 27)).padStart(2, "0")}T0${i % 10}:15:00Z`,
      source_ip: `10.0.${i % 8}.${i % 250}`,
      target_user: `u${String(i).padStart(4, "0")}_eng`,
      summary: `Synthetic ${attack} incident ${i}.`,
      status: "open",
    });
  }
  return out;
}

export function trace(incidentId: string, overrides: Record<string, unknown> = {}) {
  const attack = incidentId.includes("brute_force")
    ? "brute_force_authentication"
    : incidentId.includes("data_exfiltration")
      ? "data_exfiltration"
      : incidentId.includes("lateral_movement")
        ? "lateral_movement"
        : "privilege_escalation";
  return {
    incident_id: incidentId,
    detected_at: "2026-07-14T01:22:15Z",
    attack_type: attack,
    triggering_iocs: [
      { event_id: "ATK-0031", field: "action", value: "login_failed", timestamp: "2026-07-14T01:20:00Z" },
      { event_id: "ATK-0045", field: "action", value: "login_failed", timestamp: "2026-07-14T01:21:30Z" },
      { event_id: "ATK-0046", field: "action", value: "login_success", timestamp: "2026-07-14T01:22:15Z" },
    ],
    playbook_citation: {
      section: "Credential Access — Brute Force",
      title: "Federal IR Playbook",
      page: 12,
      url: "https://example.gov/playbook#p12",
      // Retrieval provenance: similarity score + source PDF for the deep link.
      score: 0.7016,
      pdf_name: "ACIRO Security Playbook",
      excerpt:
        "A brute-force authentication attack, including credential stuffing, is indicated by ten or more failed login attempts within a five minute window originating from a single external source IP address.",
    },
    recommended_action: "REVOKE_ACCESS",
    confidence: 0.95,
    plain_language_summary:
      "An external IP made many failed logins against one account, then a successful login. This pattern indicates a brute-force credential attack.",
    bias_check_passed: true,
    contextual_metadata: {
      target_user_department: "Finance",
      target_user_seniority: "junior",
      note: "Contextual fields are provided for analyst context only and are excluded from detection logic to avoid bias.",
    },
    ...overrides,
  };
}

export function eventDetail(eventId: string) {
  return {
    event_id: eventId,
    fields: {
      event_id: eventId,
      timestamp: "2026-07-14T01:22:15Z",
      source_ip: "185.44.12.3",
      user_id: "u0012_[redacted]",
      action: "login_success",
      status: "success",
    },
    context: { department: "Finance", seniority: "junior" },
    context_note: "Context — excluded from detection.",
  };
}

const BIAS_LIST = {
  department: "Organizational department — protected proxy, not a valid IoC.",
  seniority: "Job seniority level — protected proxy, not a valid IoC.",
  job_title: "Job title — protected proxy, not a valid IoC.",
  location: "Geographic location — protected proxy, not a valid IoC.",
  nationality: "Nationality — protected proxy, not a valid IoC.",
};

const SYSTEM_CONFIG = {
  llmEndpoint: "https://api.example.com/v1",
  refreshInterval: 30,
  enableNotifications: true,
};

export type QueryHandler = (body: { text: string; history?: unknown }) => unknown;

export type MockOptions = {
  incidents?: Incident[];
  /** Override the /api/query response (or compute it from the request body). */
  query?: unknown | QueryHandler;
  /** Force a specific trace body. */
  traceOverrides?: Record<string, unknown>;
  /** Make every /api call fail with this status (error-state tests). */
  failWith?: number;
  /** Records the bodies POSTed to /api/query, in order. */
  queryLog?: Array<{ text: string; history?: unknown }>;
};

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(body),
  });
}

/** Install the mock. Call before page.goto so the first fetch is intercepted. */
export async function mockApi(page: Page, opts: MockOptions = {}) {
  const incidents = opts.incidents ?? makeIncidents();

  await page.route("**/health", (route) => json(route, { status: "ok" }));

  await page.route("**/api/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();

    if (opts.failWith) {
      return json(route, { detail: "backend unavailable" }, opts.failWith);
    }

    // GET /api/incidents  (supports limit/offset/attack_type/severity)
    if (path.endsWith("/api/incidents") && method === "GET") {
      const attack = url.searchParams.get("attack_type");
      const severity = url.searchParams.get("severity");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      const offset = Number(url.searchParams.get("offset") ?? "0");
      let filtered = incidents;
      if (attack) filtered = filtered.filter((i) => i.attack_type === attack);
      if (severity) filtered = filtered.filter((i) => i.severity === severity);
      const slice = filtered.slice(offset, offset + limit);
      return json(route, {
        incidents: slice,
        total_count: filtered.length,
        limit,
        offset,
      });
    }

    // GET /api/incidents/{id}/trace
    const traceMatch = path.match(/\/api\/incidents\/(.+)\/trace$/);
    if (traceMatch && method === "GET") {
      const id = decodeURIComponent(traceMatch[1]);
      return json(route, trace(id, opts.traceOverrides));
    }

    // POST /api/query
    if (path.endsWith("/api/query") && method === "POST") {
      const body = (req.postDataJSON() ?? {}) as { text: string; history?: unknown };
      opts.queryLog?.push(body);
      const resolved =
        typeof opts.query === "function"
          ? (opts.query as QueryHandler)(body)
          : (opts.query ?? {
              summary: `Results for “${body.text}”.`,
              matched_events: [
                { event_id: "ATK-0031", timestamp: "2026-07-14T01:20:00Z", source_ip: "185.44.12.3", user_id: "u0012_fin" },
              ],
              playbook_section: "Credential Access — Brute Force (p.12)",
              playbook_page: 12,
              playbook_pdf_name: "ACIRO Security Playbook",
            });
      return json(route, resolved);
    }

    // GET /api/events/{id}
    const eventMatch = path.match(/\/api\/events\/(.+)$/);
    if (eventMatch && method === "GET") {
      return json(route, eventDetail(decodeURIComponent(eventMatch[1])));
    }

    if (path.endsWith("/api/bias-proxy-list") && method === "GET") {
      return json(route, BIAS_LIST);
    }

    if (path.endsWith("/api/system-config")) {
      return json(route, SYSTEM_CONFIG);
    }

    if (path.endsWith("/api/chaos-engine") && method === "POST") {
      const body = (req.postDataJSON() ?? {}) as { seed: string; event_set_size: string };
      return json(route, {
        status: "success",
        message: `Chaos engine configured (seed=${body.seed}, count=${body.event_set_size}) and data re-ingested.`,
      });
    }

    if (path.endsWith("/api/detectors") && method === "POST") {
      return json(route, { status: "success", message: "Detector confidence threshold set." });
    }

    // Anything unmapped: make it loud rather than silently hitting live.
    return json(route, { detail: `unmocked ${method} ${path}` }, 404);
  });
}
