/** Probe planning + classification for the Admin API Health card. */
import { describe, expect, it } from "vitest";
import {
  classify,
  fillPathParams,
  planProbes,
  playbookFilenameFromUrl,
  SENTINEL,
  type OpenApiSpec,
} from "@/lib/apiHealth";

const spec: OpenApiSpec = {
  info: { title: "ACIRO API", version: "0.1.0" },
  paths: {
    "/health": { get: { summary: "Health" } },
    "/api/query": {
      post: { summary: "Query", requestBody: { required: true } },
    },
    "/api/chaos-engine/live-trigger": {
      post: { summary: "Trigger Chaos Engine V2" },
    },
    "/api/incidents/{incident_id}/trace": { get: { summary: "Get Trace" } },
    "/api/system-config": {
      get: { summary: "Get System Config" },
      put: { summary: "Update System Config", requestBody: { required: true } },
    },
  },
};

describe("planProbes", () => {
  const plans = planProbes(spec);

  it("plans one probe per documented operation, sorted by path", () => {
    expect(plans.map((p) => p.id)).toEqual([
      "POST /api/chaos-engine/live-trigger",
      "GET /api/incidents/{incident_id}/trace",
      "POST /api/query",
      "GET /api/system-config",
      "PUT /api/system-config",
      "GET /health",
    ]);
  });

  it.each([
    ["GET /health", "execute"],
    ["GET /api/incidents/{incident_id}/trace", "execute"],
    ["POST /api/query", "validate"],
    ["PUT /api/system-config", "validate"],
    ["POST /api/chaos-engine/live-trigger", "manual"],
  ])("%s is a %s probe", (id, kind) => {
    expect(plans.find((p) => p.id === id)?.kind).toBe(kind);
  });
});

describe("fillPathParams", () => {
  it("substitutes and URL-encodes resolved exemplars", () => {
    expect(
      fillPathParams("/api/playbooks/{filename}", { filename: "Federal IR.pdf" }),
    ).toEqual({ url: "/api/playbooks/Federal%20IR.pdf", usedSentinel: false });
  });

  it("falls back to the sentinel for unresolved parameters", () => {
    expect(fillPathParams("/api/events/{event_id}", {})).toEqual({
      url: `/api/events/${SENTINEL}`,
      usedSentinel: true,
    });
  });
});

describe("playbookFilenameFromUrl", () => {
  it("extracts the filename, dropping page fragments", () => {
    expect(
      playbookFilenameFromUrl("/api/playbooks/Federal%20IR.pdf#page=12"),
    ).toBe("Federal IR.pdf");
  });

  it("returns undefined for non-playbook citations", () => {
    expect(playbookFilenameFromUrl("Playbook TBD")).toBeUndefined();
  });
});

describe("classify", () => {
  it.each([
    // Read-only executions.
    [{ kind: "execute", status: 200 }, "pass"],
    [{ kind: "execute", status: 404, detail: "Not Found" }, "drift"],
    [{ kind: "execute", status: 404 }, "drift"],
    [
      { kind: "execute", status: 404, detail: "Playbook not found", usedSentinel: true },
      "pass",
    ],
    [
      { kind: "execute", status: 404, detail: "Incident X not found", usedSentinel: false },
      "error",
    ],
    [{ kind: "execute", status: 422, usedSentinel: true }, "pass"],
    [{ kind: "execute", status: 405 }, "drift"],
    [{ kind: "execute", status: 500 }, "error"],
    // Empty-body validation probes of mutating endpoints.
    [{ kind: "validate", status: 422 }, "pass"],
    [{ kind: "validate", status: 400 }, "pass"],
    [{ kind: "validate", status: 404, detail: "Not Found" }, "drift"],
    [{ kind: "validate", status: 405 }, "drift"],
    [{ kind: "validate", status: 200 }, "drift"],
    [{ kind: "validate", status: 500 }, "error"],
    // Manual runs classify like executions once fired.
    [{ kind: "manual", status: 200 }, "pass"],
    [{ kind: "manual", status: 422 }, "error"],
  ] as const)("classifies %o as %s", (args, verdict) => {
    expect(classify({ ...args }).verdict).toBe(verdict);
  });
});
