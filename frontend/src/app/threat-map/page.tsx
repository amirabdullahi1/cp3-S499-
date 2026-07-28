"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  getSystemConfig,
  listIncidents,
  type AttackType,
  type IncidentListItem,
  type Severity,
} from "@/lib/api";
import {
  AttackTypeBadge,
  Button,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
  StateBlock,
} from "@/components/ui";
import {
  attackLabel,
  formatTimestamp,
  severityColor,
  SEVERITY_ORDER,
} from "@/lib/format";

const ATTACK_OPTIONS: AttackType[] = [
  "brute_force_authentication",
  "data_exfiltration",
  "lateral_movement",
  "privilege_escalation",
];
const SEVERITY_OPTIONS: Severity[] = ["low", "medium", "high", "critical"];
const PAGE_SIZE = 50;
// The tallies/timeline corpus view is bounded to keep the marker count sane.
const CORPUS_VIEW_LIMIT = 500;

export default function ThreatMapPage() {
  // Full set (for severity tallies + timeline) and the filtered table view.
  const [all, setAll] = useState<IncidentListItem[] | null>(null);
  const [corpusTotal, setCorpusTotal] = useState(0);
  const [rows, setRows] = useState<IncidentListItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const [attackType, setAttackType] = useState<AttackType | "">("");
  const [severity, setSeverity] = useState<Severity | "">("");

  const [announcement, setAnnouncement] = useState("");
  const [refreshSec, setRefreshSec] = useState(15);
  const [paused, setPaused] = useState(false);
  const knownIds = useRef<Set<string> | null>(null);

  // Severity tallies + timeline come from the unfiltered corpus.
  useEffect(() => {
    let alive = true;
    listIncidents({ limit: CORPUS_VIEW_LIMIT })
      .then((res) => {
        if (!alive) return;
        knownIds.current = new Set(res.incidents.map((i) => i.incident_id));
        setAll(res.incidents);
        setCorpusTotal(res.total_count);
      })
      .catch(
        (e: unknown) =>
          alive &&
          setError(e instanceof ApiError ? e.message : "Failed to load incidents."),
      );
    return () => {
      alive = false;
    };
  }, []);

  // The admin-configurable refresh cadence; keep the default when unavailable.
  useEffect(() => {
    let alive = true;
    getSystemConfig()
      .then((cfg) => {
        if (alive && Number.isFinite(cfg.refreshInterval) && cfg.refreshInterval > 0) {
          setRefreshSec(cfg.refreshInterval);
        }
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  // Background refresh so new detections appear without a reload. Prior data
  // stays on screen while refetching (no loading flash); ticks are skipped
  // while the tab is hidden; transient poll failures keep the last good data.
  useEffect(() => {
    if (paused) return;
    // Guards an in-flight tick from applying after the effect is torn down by
    // a filter/offset change (clearInterval stops future ticks but not a
    // promise already awaiting).
    let alive = true;
    const id = setInterval(() => {
      if (document.hidden) return;
      listIncidents({ limit: CORPUS_VIEW_LIMIT })
        .then((res) => {
          if (!alive) return;
          const known = knownIds.current;
          const fresh = known
            ? res.incidents.filter((i) => !known.has(i.incident_id)).length
            : 0;
          knownIds.current = new Set(res.incidents.map((i) => i.incident_id));
          setAll(res.incidents);
          setCorpusTotal(res.total_count);
          setError(null);
          if (fresh > 0) {
            setAnnouncement(
              `${fresh} new incident${fresh === 1 ? "" : "s"} detected, ${res.total_count} in corpus`,
            );
          }
        })
        .catch(() => {});
      listIncidents({
        limit: PAGE_SIZE,
        offset,
        attack_type: attackType || undefined,
        severity: severity || undefined,
      })
        .then((res) => {
          if (!alive) return;
          // Same snap-back as the filter effect: if the corpus shrank (a fresh
          // corpus was generated) while we're on a later page, return to page 1
          // instead of stranding the user on a false "no matching incidents".
          if (res.incidents.length === 0 && offset > 0 && res.total_count > 0) {
            setOffset(0);
            return;
          }
          setRows(res.incidents);
          setTotal(res.total_count);
        })
        .catch(() => {});
    }, refreshSec * 1000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [refreshSec, attackType, severity, offset, paused]);

  // Table view honours the active filters (server-side).
  useEffect(() => {
    let alive = true;
    // Reset to the loading state while the filtered view refetches.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setRows(null);
    listIncidents({
      limit: PAGE_SIZE,
      offset,
      attack_type: attackType || undefined,
      severity: severity || undefined,
    })
      .then((res) => {
        if (!alive) return;
        // A shrunken result set (e.g. corpus regenerated) can strand the
        // offset past the end — snap back to the first page.
        if (res.incidents.length === 0 && offset > 0 && res.total_count > 0) {
          setOffset(0);
          return;
        }
        setRows(res.incidents);
        setTotal(res.total_count);
      })
      .catch(
        (e: unknown) =>
          alive &&
          setError(e instanceof ApiError ? e.message : "Failed to load incidents."),
      );
    return () => {
      alive = false;
    };
  }, [attackType, severity, offset]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const i of all ?? []) {
      const k = i.severity.toLowerCase();
      if (k in c) c[k] += 1;
    }
    return c;
  }, [all]);

  return (
    <div className="flex flex-col gap-6">
      <p role="status" className="sr-only">
        {announcement}
      </p>
      <PageHeader
        label="Operations / Live"
        title="Threat Map"
        right={
          <div className="flex flex-col items-end gap-2">
            <p className="mono text-sm text-muted">
              {all
                ? `${corpusTotal || all.length} incidents detected in corpus${
                    corpusTotal > CORPUS_VIEW_LIMIT
                      ? ` · timeline shows first ${CORPUS_VIEW_LIMIT}`
                      : ""
                  }`
                : "loading…"}
            </p>
            <Button
              variant="ghost"
              className="px-3 py-1 text-xs"
              aria-pressed={paused}
              onClick={() => setPaused((p) => !p)}
            >
              {paused ? "Resume live updates" : "Pause live updates"}
            </Button>
          </div>
        }
      />

      {error && (
        <Panel className="rise" style={{ ["--d" as string]: "40ms" }}>
          <StateBlock state="error" title="Cannot reach the backend" message={error} />
        </Panel>
      )}

      {/* Severity tally cards */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {SEVERITY_ORDER.map((sev, idx) => {
          const color = severityColor(sev);
          return (
            <div
              key={sev}
              className="rise panel relative overflow-hidden px-4 py-3.5"
              style={{ ["--d" as string]: `${80 + idx * 60}ms` }}
            >
              <span
                aria-hidden
                className="absolute inset-y-0 left-0 w-0.5"
                style={{ background: color, boxShadow: `0 0 12px 0 ${color}` }}
              />
              <p
                className="font-mono text-[0.625rem] font-semibold uppercase tracking-[0.16em]"
                style={{ color }}
              >
                {sev}
              </p>
              <p className="mono mt-1 text-3xl font-extrabold tabular-nums text-text">
                {all ? counts[sev] : "—"}
              </p>
            </div>
          );
        })}
      </div>

      {/* Timeline */}
      <Panel label="Incident Timeline" className="rise" style={{ ["--d" as string]: "320ms" }}>
        <Timeline incidents={all} />
      </Panel>

      {/* Incident index */}
      <Panel
        label="Incident Index"
        className="rise"
        style={{ ["--d" as string]: "380ms" }}
        right={
          <span className="mono text-xs text-faint">
            {rows ? `${total} match${total === 1 ? "" : "es"}` : ""}
          </span>
        }
      >
        <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3">
          <div className="flex items-center gap-2">
            <span className="panel-label">Type</span>
            <Select
              aria-label="Filter by attack type"
              value={attackType}
              onChange={(e) => {
                setAttackType(e.target.value as AttackType | "");
                setOffset(0);
              }}
              className="w-48"
            >
              <option value="">All</option>
              {ATTACK_OPTIONS.map((a) => (
                <option key={a} value={a}>
                  {attackLabel(a)}
                </option>
              ))}
            </Select>
          </div>
          <div className="flex items-center gap-2">
            <span className="panel-label">Severity</span>
            <Select
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value as Severity | "");
                setOffset(0);
              }}
              className="w-36"
            >
              <option value="">All</option>
              {SEVERITY_OPTIONS.map((s) => (
                <option key={s} value={s}>
                  {s[0].toUpperCase() + s.slice(1)}
                </option>
              ))}
            </Select>
          </div>
        </div>

        {rows === null ? (
          error ? null : <StateBlock state="loading" />
        ) : rows.length === 0 ? (
          <StateBlock
            state="empty"
            title="No matching incidents"
            message="Adjust the filters, or generate a fresh corpus from the Admin panel."
          />
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">
                Detected incidents matching the active filters
              </caption>
              <thead>
                <tr className="border-b border-line text-left">
                  {["Incident ID", "Type", "Severity", "Detected", "Source IP", "Target"].map(
                    (h) => (
                      <th
                        key={h}
                        scope="col"
                        className="px-4 py-2.5 col-head"
                      >
                        {h}
                      </th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {rows.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    className="group border-b border-line/60 transition-colors hover:bg-surface-2"
                  >
                    <td className="px-4 py-2.5">
                      <Link
                        href={`/reasoning/${encodeURIComponent(inc.incident_id)}`}
                        className="mono font-medium text-accent hover:underline"
                      >
                        {inc.incident_id}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5">
                      <AttackTypeBadge attackType={inc.attack_type} />
                    </td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="mono px-4 py-2.5 text-xs text-muted">
                      {formatTimestamp(inc.detected_at)}
                    </td>
                    <td className="mono px-4 py-2.5 text-xs text-muted">{inc.source_ip}</td>
                    <td className="mono px-4 py-2.5 text-xs text-muted">{inc.target_user}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {rows && total > PAGE_SIZE && (
          <nav
            aria-label="Incident index pages"
            className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2.5"
          >
            <span className="mono text-xs text-muted">
              Showing {offset + 1}–{offset + rows.length} of {total}
            </span>
            <div className="flex gap-2">
              <Button
                variant="ghost"
                className="px-3 py-1 text-xs"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              >
                ‹ Prev
              </Button>
              <Button
                variant="ghost"
                className="px-3 py-1 text-xs"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
              >
                Next ›
              </Button>
            </div>
          </nav>
        )}
      </Panel>
    </div>
  );
}

/* --- Timeline ------------------------------------------------------------- */

function Timeline({ incidents }: { incidents: IncidentListItem[] | null }) {
  // Esc hides the hover/focus tooltips without moving focus (1.4.13);
  // moving the pointer or refocusing a marker brings them back.
  const [tipsDismissed, setTipsDismissed] = useState(false);
  // Lane assignment needs the track's real pixel width: WCAG 2.5.8 is a
  // pixel rule, and percentage positions alone can't tell us whether two
  // markers' 24px targets overlap (they always do at 320px, never at 1400px).
  const [trackWidth, setTrackWidth] = useState(0);
  const observerRef = useRef<ResizeObserver | null>(null);
  // Callback ref, not useRef+useEffect: the track only mounts once incidents
  // have loaded (the component returns a StateBlock before then), so a
  // mount-time effect would find a null ref and never measure anything.
  const setTrackRef = useCallback((el: HTMLDivElement | null) => {
    observerRef.current?.disconnect();
    observerRef.current = null;
    if (!el) return;
    setTrackWidth(el.getBoundingClientRect().width);
    const ro = new ResizeObserver(([entry]) => setTrackWidth(entry.contentRect.width));
    ro.observe(el);
    observerRef.current = ro;
  }, []);
  const points = useMemo(() => {
    if (!incidents || incidents.length === 0) return [];
    const times = incidents
      .map((i) => new Date(i.detected_at).getTime())
      .filter((t) => !Number.isNaN(t));
    if (times.length === 0) return [];
    const min = Math.min(...times);
    const max = Math.max(...times);
    const span = max - min || 1;
    return incidents
      .map((i) => {
        const t = new Date(i.detected_at).getTime();
        if (Number.isNaN(t)) return null;
        return {
          id: i.incident_id,
          x: ((t - min) / span) * 100,
          color: severityColor(i.severity),
          severity: i.severity,
          attack_type: i.attack_type,
          detected_at: i.detected_at,
        };
      })
      .filter(Boolean) as {
      id: string;
      x: number;
      color: string;
      severity: string;
      attack_type: string;
      detected_at: string;
    }[];
  }, [incidents]);

  // Markers closer together than the 24px minimum target size are stacked into
  // additional rows instead of overlapping (WCAG 2.5.8). Stacking keeps every
  // marker at its true timestamp -- nudging them apart horizontally would
  // misrepresent when the incident happened.
  const TARGET_PX = 24;
  // Lane pitch must exceed the marker height (h-8 = 32px) or vertically
  // adjacent targets still intersect.
  const LANE_PX = 34;
  // Distance from the top of the track to the time axis. Leader lines measure
  // back to it, so it has to be shared rather than hard-coded in two places.
  const AXIS_Y = 16;
  // Cap the stack: an extreme burst (25 incidents inside a minute on a
  // day-long axis) would otherwise grow the track to ~850px. Past the cap
  // markers may overlap again; the incident table below is the equivalent
  // access path for those (WCAG 2.5.8 "Equivalent" exception).
  const MAX_LANES = 6;
  const laned = laneAssign(points, trackWidth, TARGET_PX, MAX_LANES);
  const laneCount = laned.reduce((n, p) => Math.max(n, p.lane + 1), 1);

  if (!incidents) return <StateBlock state="loading" />;
  if (points.length === 0)
    return (
      <div className="px-4 py-8 text-center text-sm text-muted">
        No timestamped incidents to plot.
      </div>
    );

  return (
    <div
      className="overflow-x-clip px-4 pb-6 pt-24"
      onKeyDown={(e) => {
        if (e.key === "Escape") setTipsDismissed(true);
      }}
      onMouseMove={() => tipsDismissed && setTipsDismissed(false)}
      onFocusCapture={() => tipsDismissed && setTipsDismissed(false)}
    >
      <div
        ref={setTrackRef}
        className="relative"
        style={{ height: Math.max(48, laneCount * LANE_PX + 16) }}
      >
        <div className="absolute inset-x-0 h-px bg-line-bright" style={{ top: AXIS_Y }} />
        {laned.map((p, i) => {
          // Keep the tooltip inside the card near the edges.
          const align = p.x < 14 ? "left" : p.x > 86 ? "right" : "center";
          const tipPos =
            align === "left"
              ? "left-0"
              : align === "right"
                ? "right-0"
                : "left-1/2 -translate-x-1/2";
          return (
            <Link
              key={`${p.id}-${i}`}
              href={`/reasoning/${encodeURIComponent(p.id)}`}
              aria-label={`${p.id}, ${attackLabel(p.attack_type)}, ${p.severity}, ${formatTimestamp(p.detected_at)}`}
              className="group absolute z-0 flex -translate-x-1/2 items-center justify-center px-3 hover:z-20 focus-visible:z-20"
              style={{ left: `${p.x}%`, top: p.lane * LANE_PX }}
            >
              {/* Leader line: stacked markers sit below the axis, so a faint
                  vertical rule ties each one back to its actual point in time.
                  Lane 0 already straddles the axis and needs none. */}
              {p.lane > 0 && (
                <span
                  aria-hidden
                  className="pointer-events-none absolute bottom-full left-1/2 w-px -translate-x-1/2 bg-line-bright opacity-40 transition-opacity group-hover:opacity-90 group-focus-visible:opacity-90"
                  style={{ height: p.lane * LANE_PX - AXIS_Y }}
                />
              )}
              {/* Marker */}
              <span
                className="block w-0.75 rounded-full transition-transform duration-150 group-hover:scale-y-125"
                style={{
                  height: 32,
                  background: p.color,
                  boxShadow: `0 0 10px -1px ${p.color}`,
                }}
              />
              {/* Styled, clickable tooltip — revealed on hover/focus */}
              <span
                role="tooltip"
                className={`absolute bottom-full z-30 w-max max-w-60 origin-bottom scale-95 pb-2.5 opacity-0 transition duration-150 group-hover:scale-100 group-hover:opacity-100 group-focus-visible:scale-100 group-focus-visible:opacity-100 ${tipPos} ${
                  tipsDismissed ? "hidden" : ""
                }`}
              >
                <span className="relative block rounded-sm border border-line-bright bg-surface px-3 py-2 shadow-xl backdrop-blur-md">
                <span className="flex items-center gap-2">
                  <span
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ background: p.color, boxShadow: `0 0 7px 0 ${p.color}` }}
                  />
                  <span className="mono text-xs font-semibold text-accent">{p.id}</span>
                  <span
                    className="mono text-[0.625rem] font-semibold uppercase tracking-[0.08em]"
                    style={{ color: p.color }}
                  >
                    {p.severity}
                  </span>
                </span>
                <span className="mono mt-1 block text-[0.6875rem] text-muted">
                  {formatTimestamp(p.detected_at)}
                </span>
                <span className="mt-1.5 block text-[0.6875rem] font-semibold text-accent">
                  View reasoning trace ›
                </span>
                {/* Caret */}
                <span
                  aria-hidden
                  className={`absolute top-full h-2 w-2 -translate-y-1 rotate-45 border-b border-r border-line-bright bg-surface ${
                    align === "left"
                      ? "left-3"
                      : align === "right"
                        ? "right-3"
                        : "left-1/2 -translate-x-1/2"
                  }`}
                />
                </span>
              </span>
            </Link>
          );
        })}
      </div>
      <div className="mt-2 flex justify-between font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
        <span>earliest</span>
        <span>latest</span>
      </div>
    </div>
  );
}


/** Greedy lane packing: walk markers left-to-right and drop each into the
 * first row whose previous marker is at least `minPx` away, so no two
 * targets overlap (WCAG 2.5.8 spacing). Falls back to a single lane before
 * the track has been measured. */
function laneAssign<T extends { x: number }>(
  points: T[],
  trackWidth: number,
  minPx: number,
  maxLanes: number,
): (T & { lane: number })[] {
  const order = points
    .map((p, i) => ({ p, i }))
    .sort((a, b) => a.p.x - b.p.x);
  const lastXByLane: number[] = [];
  const lanes = new Array<number>(points.length).fill(0);
  for (const { p, i } of order) {
    if (!trackWidth) break;
    const px = (p.x / 100) * trackWidth;
    let lane = lastXByLane.findIndex((last) => px - last >= minPx);
    if (lane === -1) lane = lastXByLane.length;
    if (lane >= maxLanes) {
      // Out of rows: reuse the emptiest (oldest) lane rather than growing.
      lane = lastXByLane.indexOf(Math.min(...lastXByLane));
    }
    lastXByLane[lane] = px;
    lanes[i] = lane;
  }
  return points.map((p, i) => ({ ...p, lane: lanes[i] }));
}
