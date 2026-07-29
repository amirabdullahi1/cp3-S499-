"use client";

/**
 * Admin panel card that mirrors the backend's live Swagger contract
 * (/openapi.json — the document behind /docs) and probes every operation in
 * it, so a dev/admin watching this dashboard sees immediately when an
 * endpoint stops answering the way its docs say it should.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { BASE_URL } from "@/lib/api";
import {
  fetchSpec,
  MANUAL_RUN_TIMEOUT_MS,
  planProbes,
  resolveExemplars,
  runProbe,
  runProbes,
  type PlannedProbe,
  type ProbeOutcome,
  type Verdict,
} from "@/lib/apiHealth";
import { Button, Panel, Spinner, StateBlock } from "@/components/ui";

const AUTO_INTERVAL_MS = 60_000;

const METHOD_COLORS: Record<string, string> = {
  GET: "var(--color-low)",
  POST: "var(--color-accent)",
  PUT: "var(--color-medium)",
  PATCH: "var(--color-high)",
  DELETE: "var(--color-critical)",
  HEAD: "var(--color-faint)",
};

const VERDICT_STYLE: Record<Verdict, { label: string; color: string }> = {
  pass: { label: "OK", color: "var(--color-low)" },
  drift: { label: "Drift", color: "var(--color-high)" },
  error: { label: "Error", color: "var(--color-critical)" },
  down: { label: "Down", color: "var(--color-critical)" },
};

type Row = {
  probe: PlannedProbe;
  outcome?: ProbeOutcome;
  checking: boolean;
};

function MethodBadge({ method }: { method: string }) {
  const color = METHOD_COLORS[method] ?? "var(--color-faint)";
  return (
    <span
      className="inline-flex w-14 justify-center rounded-[3px] px-1.5 py-0.5 font-mono text-[0.6875rem] font-semibold"
      style={{
        color,
        background: `color-mix(in oklab, ${color} var(--chip-tint), transparent)`,
        border: `1px solid color-mix(in oklab, ${color} var(--chip-edge), transparent)`,
      }}
    >
      {method}
    </span>
  );
}

function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const { label, color } = VERDICT_STYLE[verdict];
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-[3px] px-2 py-0.5 font-mono text-[0.6875rem] font-semibold uppercase tracking-[0.08em]"
      style={{
        color,
        background: `color-mix(in oklab, ${color} var(--chip-tint-strong), transparent)`,
        border: `1px solid color-mix(in oklab, ${color} var(--chip-edge), transparent)`,
      }}
    >
      <span
        className="h-1.5 w-1.5 rounded-full"
        style={{ background: color, boxShadow: `0 0 7px 0 ${color}` }}
      />
      {label}
    </span>
  );
}

export default function ApiHealthCard({
  onResult,
}: {
  onResult: (t: { kind: "ok" | "err"; message: string }) => void;
}) {
  const [specInfo, setSpecInfo] = useState<{ title: string; version: string } | null>(
    null,
  );
  const [specError, setSpecError] = useState<string | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const [auto, setAuto] = useState(true);
  const [lastRun, setLastRun] = useState<Date | null>(null);
  const runningRef = useRef(false);
  const [running, setRunning] = useState(false);

  const runChecks = useCallback(async () => {
    if (runningRef.current) return;
    runningRef.current = true;
    setRunning(true);
    setSpecError(null);
    try {
      // Re-fetch the spec every run so a redeploy shows up without a reload.
      const spec = await fetchSpec();
      setSpecInfo({
        title: spec.info?.title ?? "API",
        version: spec.info?.version ?? "",
      });
      const probes = planProbes(spec);
      setRows((prev) => {
        const outcomes = new Map(prev.map((r) => [r.probe.id, r.outcome]));
        return probes.map((probe) => ({
          probe,
          outcome: outcomes.get(probe.id),
          checking: probe.kind !== "manual",
        }));
      });
      const exemplars = await resolveExemplars();
      await runProbes(
        probes.filter((p) => p.kind !== "manual"),
        exemplars,
        (id, outcome) =>
          setRows((prev) =>
            prev.map((r) =>
              r.probe.id === id ? { ...r, outcome, checking: false } : r,
            ),
          ),
      );
      setLastRun(new Date());
    } catch (e) {
      setSpecError(
        e instanceof Error
          ? e.message
          : "Failed to load the OpenAPI document from the backend.",
      );
      setRows([]);
    } finally {
      runningRef.current = false;
      setRunning(false);
    }
  }, []);

  useEffect(() => {
    // Deferred a tick: runChecks flips state synchronously, which effects
    // must not do directly (react-hooks/set-state-in-effect).
    const id = window.setTimeout(() => void runChecks(), 0);
    return () => window.clearTimeout(id);
  }, [runChecks]);

  useEffect(() => {
    if (!auto) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) void runChecks();
    }, AUTO_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [auto, runChecks]);

  async function runManual(probe: PlannedProbe) {
    const confirmed = window.confirm(
      `${probe.id} has side effects and cannot be checked passively.\n` +
        "Execute it for real, exactly as documented?",
    );
    if (!confirmed) return;
    setRows((prev) =>
      prev.map((r) => (r.probe.id === probe.id ? { ...r, checking: true } : r)),
    );
    const outcome = await runProbe(probe, {}, BASE_URL, MANUAL_RUN_TIMEOUT_MS);
    setRows((prev) =>
      prev.map((r) =>
        r.probe.id === probe.id ? { ...r, outcome, checking: false } : r,
      ),
    );
    onResult(
      outcome.verdict === "pass"
        ? { kind: "ok", message: `${probe.id} executed and responded as documented.` }
        : { kind: "err", message: `${probe.id}: ${outcome.note}` },
    );
  }

  const counts = rows.reduce(
    (acc, r) => {
      if (r.outcome) acc[r.outcome.verdict] += 1;
      else if (r.probe.kind === "manual") acc.manual += 1;
      return acc;
    },
    { pass: 0, drift: 0, error: 0, down: 0, manual: 0 },
  );
  const broken = counts.drift + counts.error + counts.down;

  return (
    <Panel
      label="API Health · Swagger Contract"
      className="rise"
      style={{ ["--d" as string]: "420ms" }}
      right={
        <a
          href={`${BASE_URL}/docs`}
          target="_blank"
          rel="noreferrer"
          className="text-xs font-semibold text-accent hover:underline"
        >
          Swagger ↗
        </a>
      }
    >
      <div className="flex flex-col gap-4 px-4 py-4">
        <p className="text-sm text-muted">
          Every endpoint from the backend&apos;s live OpenAPI doc, probed as
          documented. Mutating endpoints are verified through their validation
          layer without being executed.
        </p>

        <div className="flex flex-wrap items-center gap-3">
          <Button
            onClick={() => void runChecks()}
            disabled={running}
            variant="ghost"
            className="!px-3 !py-1.5 text-xs"
          >
            {running ? "Checking…" : "Re-run Checks"}
          </Button>
          <label className="flex items-center gap-2 text-xs text-muted">
            <input
              type="checkbox"
              checked={auto}
              onChange={(e) => setAuto(e.target.checked)}
              className="h-3.5 w-3.5 accent-[var(--color-accent)]"
            />
            Auto every {AUTO_INTERVAL_MS / 1000}s
          </label>
          <span role="status" className="mono ml-auto text-xs text-faint">
            {running && <Spinner className="mr-2 inline-block h-3 w-3 align-middle" />}
            {specInfo && `${specInfo.title} v${specInfo.version}`}
            {lastRun && ` · checked ${lastRun.toLocaleTimeString()}`}
          </span>
        </div>

        {specError ? (
          <StateBlock
            state="error"
            title="Cannot load the OpenAPI document"
            message={`${specError} — is the backend running at ${BASE_URL}?`}
            action={
              <Button onClick={() => void runChecks()} className="w-fit">
                Retry
              </Button>
            }
          />
        ) : rows.length === 0 ? (
          <StateBlock state="loading" />
        ) : (
          <>
            {broken > 0 && (
              <p
                role="alert"
                className="rounded-[4px] border px-3 py-2 text-xs font-medium"
                style={{
                  color: "var(--color-high)",
                  borderColor: "color-mix(in oklab, var(--color-high) 40%, transparent)",
                  background: "color-mix(in oklab, var(--color-high) 10%, transparent)",
                }}
              >
                {broken} endpoint{broken === 1 ? "" : "s"} disagree with the
                Swagger contract — compare the backend routes against{" "}
                <span className="mono">/docs</span> and update whichever is stale.
              </p>
            )}
            <ul className="divide-y divide-line/60 overflow-x-auto">
              {rows.map(({ probe, outcome, checking }) => (
                <li
                  key={probe.id}
                  className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2"
                >
                  <MethodBadge method={probe.method} />
                  <span
                    className="mono min-w-0 flex-1 break-all text-sm text-text"
                    title={probe.summary}
                  >
                    {probe.path}
                  </span>
                  {outcome?.status !== undefined && (
                    <span className="mono text-xs tabular-nums text-faint">
                      {outcome.status} · {outcome.latencyMs}ms
                    </span>
                  )}
                  {checking ? (
                    <Spinner className="h-4 w-4" />
                  ) : outcome ? (
                    <VerdictBadge verdict={outcome.verdict} />
                  ) : (
                    <Button
                      variant="ghost"
                      onClick={() => void runManual(probe)}
                      title="Cannot be checked passively — executes the endpoint for real."
                      className="!px-2.5 !py-1 text-xs"
                    >
                      Execute
                    </Button>
                  )}
                  {outcome && (
                    <span className="w-full pl-[4.25rem] text-xs text-faint">
                      {outcome.note}
                    </span>
                  )}
                </li>
              ))}
            </ul>
            <p aria-live="polite" className="mono text-xs text-faint">
              {counts.pass} ok · {counts.drift} drift · {counts.error + counts.down}{" "}
              failing · {counts.manual} manual
            </p>
          </>
        )}
      </div>
    </Panel>
  );
}
