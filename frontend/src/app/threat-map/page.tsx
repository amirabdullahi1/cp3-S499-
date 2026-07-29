"use client";

import type { ReactNode } from "react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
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
import {
  applyFilters,
  ATTACK_OPTIONS,
  DEFAULT_PAGE_SIZE,
  dayCountsOf,
  type DayRange,
  IncidentFilterBar,
  nextSort,
  Pager,
  SortableTh,
  type SortKey,
  type SortState,
} from "@/components/incident-filters";

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: "incident_id", label: "Incident ID" },
  { key: "attack_type", label: "Type" },
  { key: "severity", label: "Severity" },
  { key: "detected_at", label: "Detected" },
  { key: "source_ip", label: "Source IP" },
  { key: "target_user", label: "Target" },
];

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
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [sort, setSort] = useState<SortState>(null);
  // `/api/incidents` has no date parameter, so a chosen span is applied on the
  // client over the corpus view the tallies and timeline already load.
  const [dayRange, setDayRange] = useState<DayRange | null>(null);

  // Month shown on the timeline. Held here (not in Timeline) so the controls
  // can sit in the panel header, on the same line as the title.
  const [monthIdx, setMonthIdx] = useState<number | null>(null);
  const [announcement, setAnnouncement] = useState("");
  const [refreshSec, setRefreshSec] = useState(15);
  const [paused, setPaused] = useState(false);
  const [detecting, setDetecting] = useState(false);
  const knownIds = useRef<Set<string> | null>(null);

  const dayCounts = useMemo(() => dayCountsOf(all), [all]);

  // `/api/incidents` offers neither a date nor a sort parameter, so either one
  // switches the table onto the corpus view and pages it here. Sorting only
  // the fetched page would reorder 25 rows and call it "sorted by severity",
  // which is worse than not offering it.
  const clientSide = dayRange !== null || sort !== null;
  const clientRows = useMemo(
    () =>
      clientSide && all ? applyFilters(all, { attackType, severity, dayRange, sort }) : null,
    [all, clientSide, dayRange, attackType, severity, sort],
  );

  const viewRows = clientSide
    ? clientRows
      ? clientRows.slice(offset, offset + pageSize)
      : null
    : rows;
  const viewTotal = clientSide ? (clientRows?.length ?? 0) : total;
  // Sorting/date filtering span only what the corpus view holds; say so rather
  // than implying the whole corpus was ordered.
  const partialView = clientSide && corpusTotal > (all?.length ?? 0);

  const toggleSort = useCallback((key: SortKey) => {
    setOffset(0);
    setSort((cur) => nextSort(cur, key));
  }, []);

  // Severity tallies + timeline come from the unfiltered corpus.
  useEffect(() => {
    let alive = true;
    listIncidents({ limit: CORPUS_VIEW_LIMIT })
      .then((res) => {
        if (!alive) return;
        knownIds.current = new Set(res.incidents.map((i) => i.incident_id));
        setAll(res.incidents);
        setCorpusTotal(res.total_count);
        setDetecting(res.detection_in_progress);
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
  //
  // Adaptive polling: while detection_in_progress is true, poll every 3s so
  // incidents stream onto the dashboard as they're classified. Once detection
  // completes, revert to the configured refreshSec (default 15s).
  const pollMs = detecting ? 3000 : refreshSec * 1000;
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
          setDetecting(res.detection_in_progress);
          setError(null);
          if (fresh > 0) {
            setAnnouncement(
              `${fresh} new incident${fresh === 1 ? "" : "s"} detected, ${res.total_count} in corpus`,
            );
          }
        })
        .catch(() => {});
      listIncidents({
        limit: pageSize,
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
    }, pollMs);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [pollMs, attackType, severity, offset, pageSize, paused]);

  // Table view honours the active filters (server-side).
  useEffect(() => {
    let alive = true;
    // Reset to the loading state while the filtered view refetches.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setRows(null);
    listIncidents({
      limit: pageSize,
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
  }, [attackType, severity, offset, pageSize]);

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
      <Panel
        label="Incident Timeline"
        className="rise"
        style={{ ["--d" as string]: "320ms" }}
        right={
          <TimelineMonthNav
            incidents={all}
            monthIdx={monthIdx}
            onChange={setMonthIdx}
          />
        }
      >
        <Timeline incidents={all} monthIdx={monthIdx} />
      </Panel>

      {/* Incident index */}
      <Panel
        label="Incident Index"
        className="rise"
        style={{ ["--d" as string]: "380ms" }}
        right={
          <span className="mono text-xs text-faint">
            {viewRows ? `${viewTotal} match${viewTotal === 1 ? "" : "es"}` : ""}
          </span>
        }
      >
        <IncidentFilterBar
          attackType={attackType}
          onAttackType={(v) => {
            setAttackType(v);
            setOffset(0);
          }}
          severity={severity}
          onSeverity={(v) => {
            setSeverity(v);
            setOffset(0);
          }}
          dayRange={dayRange}
          onDayRange={(v) => {
            setDayRange(v);
            setOffset(0);
          }}
          dayCounts={dayCounts}
          pageSize={pageSize}
          onPageSize={(v) => {
            setPageSize(v);
            setOffset(0);
          }}
        />

        {partialView && (
          <p role="status" className="border-b border-line px-4 py-2 text-[0.6875rem] text-faint">
            Sorting and date filtering cover the {all?.length ?? 0} incidents loaded
            for this view, of {corpusTotal} in the corpus.
          </p>
        )}

        {viewRows === null ? (
          error ? null : <StateBlock state="loading" />
        ) : viewRows.length === 0 ? (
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
                  {COLUMNS.map((col) => (
                    <SortableTh
                      key={col.key}
                      label={col.label}
                      sortKey={col.key}
                      sort={sort}
                      onToggle={toggleSort}
                    />
                  ))}
                </tr>
              </thead>
              <tbody>
                {viewRows.map((inc) => (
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
        {viewRows && (
          <Pager
            offset={offset}
            shown={viewRows.length}
            total={viewTotal}
            pageSize={pageSize}
            onOffset={setOffset}
          />
        )}
      </Panel>
    </div>
  );
}

/* --- Timeline ------------------------------------------------------------- */

/** One incident plotted on the timeline. */
type TimelinePoint = {
  id: string;
  at: number; // epoch ms
  x: number; // 0-100 within its own day column
  color: string;
  severity: string;
  attack_type: string;
  detected_at: string;
};

/** Several incidents too close together to be separate targets. */
type Cluster = { x: number; points: TimelinePoint[] };

const LANE_H = 36; // fits a wrapped two-line label
/** Marker footprint: a 26px disc + 2px gap + up to two digits. Fixed so a mark
 * can be clamped inside its day column without measuring every one. */
const MARK_DISC = 26;
const MARK_W = MARK_DISC + 2 + 12;
const MIN_TARGET_PX = MARK_W; // WCAG 2.5.8 minimum target size
const HIDE_DELAY_MS = 320; // generous enough to cross from a marker onto its card

/** Severity is encoded by SHAPE as well as colour, so the chart never relies
 * on colour alone (WCAG 1.4.1). Shapes escalate in visual weight. */
/** Marker fill = severity. Shape is no longer a severity code: the marker
 * draws the lane's own attack icon, so a mark is identified by the same glyph
 * that titles its row. Severity stays colour here and is carried as *text* by
 * the hover card, the four severity tallies above the chart, and the incident
 * index below it — the same "equivalent mechanism" argument already documented
 * for this chart's 2.5.8 target sizing (WCAG 1.4.1).
 */

/** Vector icons. Solid silhouettes, not line art: at 16px on a dark panel a
 * filled shape reads instantly where thin strokes turn to mush. */
function AttackIcon({ type, size = 18 }: { type: string; size?: number }) {
  const p = {
    viewBox: "0 0 16 16",
    fill: "currentColor",
    width: size,
    height: size,
    className: "shrink-0",
    "aria-hidden": true,
  };
  // Four deliberately different SILHOUETTES, not four variations on
  // block-plus-arrow: at 18px an outline is all you get, so a document-and-arrow
  // and a host-and-arrow read as the same mark. Rounded block / stacked bands /
  // barbell / chevrons stay apart from each other at a glance.
  switch (type) {
    case "brute_force_authentication": // padlock — repeated attempts at a lock
      return (
        <svg {...p}>
          <path d="M5 7V5.5a3 3 0 0 1 6 0V7h.5A1.5 1.5 0 0 1 13 8.5v4A1.5 1.5 0 0 1 11.5 14h-7A1.5 1.5 0 0 1 3 12.5v-4A1.5 1.5 0 0 1 4.5 7zm1.5 0h3V5.5a1.5 1.5 0 0 0-3 0z" />
        </svg>
      );
    case "data_exfiltration": // datastore with records leaving it
      return (
        <svg {...p}>
          <ellipse cx="6" cy="3.3" rx="4.5" ry="1.8" />
          <path d="M1.5 5.1v2.4c0 1 2 1.8 4.5 1.8s4.5-.8 4.5-1.8V5.1C9.4 5.9 7.8 6.2 6 6.2s-3.4-.3-4.5-1.1z" />
          <path d="M1.5 9.1v2.4c0 1 2 1.8 4.5 1.8h.6v-1.6H6c-1.8 0-3.4-.4-4.5-1.1z" />
          <path d="M11.7 9.4 15.2 12l-3.5 2.6v-1.8H8.4v-1.6h3.3z" />
        </svg>
      );
    case "lateral_movement": // one host reached from another
      return (
        <svg {...p}>
          <circle cx="3.3" cy="8" r="2.7" />
          <circle cx="12.7" cy="8" r="2.7" />
          <path d="M6.2 7.2h3.6v1.6H6.2z" />
        </svg>
      );
    case "privilege_escalation": // climbing to higher rights
      return (
        <svg {...p}>
          <path d="M8 1.6 14.4 8l-1.7 1.7L8 5l-4.7 4.7L1.6 8z" />
          <path d="M8 7.3l6.4 6.4-1.7 1.7L8 10.7l-4.7 4.7-1.7-1.7z" />
        </svg>
      );
    default:
      return null;
  }
}

const MS_DAY = 86_400_000;
const dayKey = (t: number) => {
  const d = new Date(t);
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
};
const monthKey = (t: number) => {
  const d = new Date(t);
  return `${d.getFullYear()}-${d.getMonth()}`;
};

/** Months that actually contain incidents — the picker only offers periods
 * with something to show. Shared by the header control and the chart so they
 * can never disagree about which month index means what. */
function monthsWithIncidents(incidents: IncidentListItem[] | null) {
  const seen = new Map<string, number>();
  for (const i of incidents ?? []) {
    const at = new Date(i.detected_at).getTime();
    if (Number.isNaN(at)) continue;
    if (!seen.has(monthKey(at))) seen.set(monthKey(at), at);
  }
  return [...seen.entries()]
    .sort((a, b) => a[1] - b[1])
    .map(([key, at]) => ({
      key,
      at,
      label: new Date(at).toLocaleDateString(undefined, {
        month: "long",
        year: "numeric",
      }),
    }));
}

/** ‹ month › — lives in the panel header, on the title's line. */
function TimelineMonthNav({
  incidents,
  monthIdx,
  onChange,
}: {
  incidents: IncidentListItem[] | null;
  monthIdx: number | null;
  onChange: (i: number) => void;
}) {
  const months = useMemo(() => monthsWithIncidents(incidents), [incidents]);
  if (months.length === 0) return null;
  const idx = Math.min(monthIdx ?? months.length - 1, months.length - 1);
  return (
    <div className="flex items-center gap-1">
      <Button
        variant="ghost"
        className="px-2 py-1 text-sm leading-none"
        aria-label="Previous month"
        disabled={idx <= 0}
        onClick={() => onChange(Math.max(0, idx - 1))}
      >
        ‹
      </Button>
      <Select
        aria-label="Month shown on the timeline"
        className="w-40"
        value={String(idx)}
        onChange={(e) => onChange(Number(e.target.value))}
      >
        {months.map((m, i) => (
          <option key={m.key} value={i}>
            {m.label}
          </option>
        ))}
      </Select>
      <Button
        variant="ghost"
        className="px-2 py-1 text-sm leading-none"
        aria-label="Next month"
        disabled={idx >= months.length - 1}
        onClick={() => onChange(Math.min(months.length - 1, idx + 1))}
      >
        ›
      </Button>
    </div>
  );
}

/** A timeline hover/click card, rendered into <body> rather than into the
 * chart.
 *
 * The day row scrolls horizontally, and CSS makes that a vertical scroll
 * container too: per CSS Overflow 3 §3.1 a `visible` value computes to `auto`
 * when the other axis is not visible. A card parented inside that row both
 * grew its scrollHeight past its 204px clientHeight — the phantom second
 * scrollbar — and got clipped at the same edge, which is why capping and
 * flipping the card only ever moved the symptom. Portalling removes the card
 * from the scroll container, so its height stops mattering entirely.
 */
function FloatingCard({
  anchor,
  onMouseEnter,
  onMouseLeave,
  focusOnMount = false,
  className = "",
  children,
}: {
  anchor: DOMRect | null;
  onMouseEnter?: () => void;
  onMouseLeave?: () => void;
  focusOnMount?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);

  // Measure once mounted, then place: above the marker when there is room,
  // below otherwise, clamped into the viewport on both axes.
  useEffect(() => {
    const el = ref.current;
    if (!el || !anchor) return;
    const { width: w, height: h } = el.getBoundingClientRect();
    const GAP = 8;
    let top = anchor.top - h - GAP;
    if (top < GAP) top = Math.min(anchor.bottom + GAP, window.innerHeight - h - GAP);
    setPos({
      top: Math.max(GAP, top),
      left: Math.min(
        Math.max(GAP, anchor.left + anchor.width / 2 - w / 2),
        window.innerWidth - w - GAP,
      ),
    });
  }, [anchor]);

  // Opening a cluster list moves focus into it and returns focus to the
  // marker on close — the card is no longer in tab order where it is drawn.
  useEffect(() => {
    if (!focusOnMount) return;
    const previous = document.activeElement as HTMLElement | null;
    ref.current?.querySelector<HTMLElement>("a, button")?.focus();
    return () => previous?.focus?.();
  }, [focusOnMount]);

  if (typeof document === "undefined" || !anchor) return null;
  return createPortal(
    <div
      ref={ref}
      role="tooltip"
      data-timeline-card
      onMouseEnter={onMouseEnter}
      onMouseLeave={onMouseLeave}
      style={{ position: "fixed", top: pos?.top ?? 0, left: pos?.left ?? 0 }}
      className={`z-[60] flex max-h-[min(20rem,60vh)] w-max max-w-80 flex-col rounded-sm border border-line-bright bg-surface text-left shadow-xl ${
        pos ? "" : "invisible"
      } ${className}`}
    >
      {children}
    </div>,
    document.body,
  );
}

function Timeline({
  incidents,
  monthIdx,
}: {
  incidents: IncidentListItem[] | null;
  monthIdx: number | null;
}) {
  const [tipsDismissed, setTipsDismissed] = useState(false);
  const [activeTip, setActiveTip] = useState<string | null>(null);
  // Cards are placed from the anchor's viewport rect, so any scroll makes the
  // rect stale — see the scroll listener below.
  const [anchor, setAnchor] = useState<DOMRect | null>(null);
  const [openCluster, setOpenCluster] = useState<string | null>(null);
  const [colWidth, setColWidth] = useState(0);

  // Closing is delayed so the pointer can cross from a marker onto its card;
  // entering the card cancels the pending close (WCAG 1.4.13 hoverable).
  const closeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const showTipFor = useCallback((key: string, el?: HTMLElement | null) => {
    if (closeTimer.current) clearTimeout(closeTimer.current);
    if (el) setAnchor(el.getBoundingClientRect());
    setActiveTip(key);
  }, []);
  const scheduleHide = useCallback(() => {
    if (closeTimer.current) clearTimeout(closeTimer.current);
    closeTimer.current = setTimeout(() => setActiveTip(null), HIDE_DELAY_MS);
  }, []);
  useEffect(
    () => () => {
      if (closeTimer.current) clearTimeout(closeTimer.current);
    },
    [],
  );

  // Column width drives clustering, which is a pixel rule. Callback ref: the
  // track only mounts once incidents load, so a mount-time effect would
  // measure a null ref.
  const observerRef = useRef<ResizeObserver | null>(null);
  const setColRef = useCallback((el: HTMLDivElement | null) => {
    observerRef.current?.disconnect();
    observerRef.current = null;
    if (!el) return;
    setColWidth(el.getBoundingClientRect().width);
    const ro = new ResizeObserver(([e]) => setColWidth(e.contentRect.width));
    ro.observe(el);
    observerRef.current = ro;
  }, []);

  useEffect(() => {
    if (!openCluster) return;
    const close = (e: MouseEvent) => {
      const t = e.target as HTMLElement;
      if (!t.closest("[data-cluster]") && !t.closest("[data-timeline-card]"))
        setOpenCluster(null);
    };
    const onEsc = (e: KeyboardEvent) => e.key === "Escape" && setOpenCluster(null);
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", onEsc);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", onEsc);
    };
  }, [openCluster]);

  // Scroll the timeline OR read a card, never both: scrolling anywhere but
  // inside the card itself dismisses it at once, so a fixed card can never
  // drift away from the marker it describes. The card's own list is exempt
  // (and `overscroll-contain` stops it chaining into the timeline row).
  useEffect(() => {
    if (!activeTip && !openCluster) return;
    const dismiss = (e: Event) => {
      const t = e.target as HTMLElement | null;
      if (t?.closest?.("[data-timeline-card]")) return;
      if (closeTimer.current) clearTimeout(closeTimer.current);
      setActiveTip(null);
      setOpenCluster(null);
    };
    window.addEventListener("scroll", dismiss, { capture: true, passive: true });
    window.addEventListener("resize", dismiss);
    return () => {
      window.removeEventListener("scroll", dismiss, { capture: true });
      window.removeEventListener("resize", dismiss);
    };
  }, [activeTip, openCluster]);

  const newestAt = useMemo(
    () => points_newest(incidents),
    [incidents],
  );

  const points = useMemo(() => {
    if (!incidents) return [] as TimelinePoint[];
    return incidents
      .map((i) => {
        const at = new Date(i.detected_at).getTime();
        if (Number.isNaN(at)) return null;
        const d = new Date(at);
        const midnight = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
        return {
          id: i.incident_id,
          at,
          x: ((at - midnight) / MS_DAY) * 100, // position within its own day
          color: severityColor(i.severity),
          severity: i.severity,
          attack_type: i.attack_type,
          detected_at: i.detected_at,
        };
      })
      .filter(Boolean) as TimelinePoint[];
  }, [incidents]);

  const months = useMemo(() => monthsWithIncidents(incidents), [incidents]);

  // Default to the most recent month with data.
  const activeMonth = months.length
    ? months[Math.min(monthIdx ?? months.length - 1, months.length - 1)]
    : null;

  // One column per day that has incidents in the selected month.
  const columns = useMemo(() => {
    if (!activeMonth) return [] as { key: string; at: number; points: TimelinePoint[] }[];
    const inMonth = points.filter((p) => monthKey(p.at) === activeMonth.key);
    const byDay = new Map<string, TimelinePoint[]>();
    for (const p of inMonth) {
      const k = dayKey(p.at);
      const list = byDay.get(k);
      if (list) list.push(p);
      else byDay.set(k, [p]);
    }
    return [...byDay.entries()]
      .map(([key, pts]) => ({ key, at: Math.min(...pts.map((p) => p.at)), points: pts }))
      .sort((a, b) => a.at - b.at);
  }, [points, activeMonth]);

  if (!incidents) return <StateBlock state="loading" />;
  if (points.length === 0 || !activeMonth)
    return (
      <div className="px-4 py-8 text-center text-sm text-muted">
        No timestamped incidents to plot.
      </div>
    );

  return (
    <div
      className="px-4 pb-3 pt-3"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          setTipsDismissed(true);
          setOpenCluster(null);
        }
      }}
      onMouseMove={() => tipsDismissed && setTipsDismissed(false)}
      onFocusCapture={() => tipsDismissed && setTipsDismissed(false)}
    >
      <div className="flex">
        {/* Lane labels — the category encoding, always visible. */}
        <div className="w-44 shrink-0">
          <div className="h-9 border-b-2 border-line-bright" />
          {ATTACK_OPTIONS.map((type) => (
            <div
              key={type}
              className="relative flex items-center gap-2 border-b border-line/50 pr-3"
              style={{ height: LANE_H }}
            >
              {/* Left accent bar: the same device the severity tally cards
                  use, so the timeline reads as part of the console rather than
                  as a generic zebra-striped table. */}
              <span
                aria-hidden
                className="absolute inset-y-1 left-0 w-0.5 rounded-full bg-line-bright"
              />
              <span className="pl-2 text-muted">
                <AttackIcon type={type} />
              </span>
              {/* Wraps rather than truncating: "Privilege Escalation" must
                  stay readable (and is the label AT users hear). */}
              <span className="flex-1 text-xs leading-tight text-muted">
                {attackLabel(type)}
              </span>
              <span className="mono text-[0.6875rem] tabular-nums text-faint">
                {points.filter((p) => p.attack_type === type && monthKey(p.at) === activeMonth.key).length}
              </span>
            </div>
          ))}
          <div className="h-6 border-t border-line/50" />
        </div>

        {/* One column per day */}
        {/* Days far apart stay adjacent columns (no empty filler), so a gap
            marker is drawn between non-consecutive days. Columns keep a
            minimum width and the row scrolls rather than squeezing markers
            below their 24px target. */}
        <div className="flex flex-1 overflow-x-auto">
          {columns.map((col, colIdx) => {
            const dayLabel = new Date(col.at).toLocaleDateString(undefined, {
              weekday: "short",
              day: "numeric",
            });
            const dayKeyStr = `day:${col.key}`;
            const dayTipOpen = activeTip === dayKeyStr && !tipsDismissed;
            const prev = columns[colIdx - 1];
            const gapDays = prev
              ? Math.round(
                  (new Date(col.at).setHours(0, 0, 0, 0) -
                    new Date(prev.at).setHours(0, 0, 0, 0)) /
                    MS_DAY,
                ) - 1
              : 0;
            return (
              <div
                key={col.key}
                ref={colIdx === 0 ? setColRef : undefined}
                className={`relative min-w-[220px] flex-1 ${
                  gapDays > 0
                    ? "border-l-2 border-dashed border-accent-dim"
                    : "border-l-2 border-line-bright"
                }`}
                title={
                  gapDays > 0
                    ? `${gapDays} day${gapDays === 1 ? "" : "s"} with no incidents before this column`
                    : undefined
                }
              >
                {gapDays > 0 && (
                  <span className="mono absolute -left-px top-0 z-10 -translate-x-1/2 rounded-sm border border-line-bright bg-surface px-1 text-[0.625rem] text-faint">
                    +{gapDays}d
                  </span>
                )}
                {/* Date column header — hover for the whole day's tally. */}
                <div
                  className="flex h-9 items-center justify-center border-b-2 border-line-bright"
                  onMouseEnter={(e) => showTipFor(dayKeyStr, e.currentTarget)}
                  onMouseLeave={scheduleHide}
                >
                  <button
                    type="button"
                    onFocus={(e) => showTipFor(dayKeyStr, e.currentTarget)}
                    onBlur={scheduleHide}
                    aria-label={`${dayLabel}: ${col.points.length} incidents`}
                    className="mono rounded-[3px] px-2 py-1 text-xs font-semibold text-muted underline decoration-line-bright decoration-dotted underline-offset-4 transition-colors hover:text-text hover:decoration-accent focus-visible:text-text"
                  >
                    {dayLabel}
                    <span className="ml-1 text-[0.625rem] text-faint">({col.points.length})</span>
                  </button>
                  {dayTipOpen && (
                    <FloatingCard
                      anchor={anchor}
                      onMouseEnter={() => showTipFor(dayKeyStr)}
                      onMouseLeave={scheduleHide}
                      className="p-2"
                    >
                      <span className="panel-label mb-1 block shrink-0 px-1">
                        {col.points.length} incidents ·{" "}
                        {new Date(col.at).toLocaleDateString(undefined, {
                          month: "short",
                          day: "numeric",
                        })}
                      </span>
                      <span className="block min-h-0 flex-1 overflow-y-auto overscroll-contain">
                        {[...col.points]
                          .sort((a, b) => a.at - b.at)
                          .map((cp) => (
                            <Link
                              key={cp.id}
                              href={`/reasoning/${encodeURIComponent(cp.id)}`}
                              className="flex items-center gap-2 rounded-[2px] px-1 py-1 hover:bg-surface-2"
                            >
                              <span
                                aria-hidden
                                className={"h-2 w-2 shrink-0 rounded-full"}
                                style={{ background: cp.color }}
                              />
                              <span className="mono flex-1 truncate text-[0.6875rem] text-accent">
                                {cp.id}
                              </span>
                              <span className="mono text-[0.625rem] text-muted">
                                {formatTimestamp(cp.detected_at)}
                              </span>
                            </Link>
                          ))}
                      </span>
                    </FloatingCard>
                  )}
                </div>

                {/* Lanes */}
                {ATTACK_OPTIONS.map((type) => {
                  const clusters = clusterPoints(
                    col.points.filter((p) => p.attack_type === type),
                    colWidth,
                    MIN_TARGET_PX,
                  );
                  return (
                    <div
                      key={type}
                      className="relative border-b border-line/50"
                      style={{ height: LANE_H }}
                    >
                      {clusters.length === 0 && (
                        <span className="mono absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 text-[0.625rem] text-faint">
                          none
                        </span>
                      )}
                      {clusters.map((cluster, i) => {
                        const lead = cluster.points[0];
                        const isCluster = cluster.points.length > 1;
                        const key = `${col.key}:${type}:${i}`;
                        const isOpen = openCluster === key;
                        const showTip = activeTip === key && !tipsDismissed && !isOpen;
                        const windowLabel = `${formatTimestamp(cluster.points[0].detected_at)} – ${formatTimestamp(
                          cluster.points[cluster.points.length - 1].detected_at,
                        )}`;
                        const isNewest = cluster.points.some((cp) => cp.at === newestAt);
                        const worst = cluster.points.reduce((a, b) =>
                          SEVERITY_ORDER.indexOf(a.severity.toLowerCase() as Severity) <=
                          SEVERITY_ORDER.indexOf(b.severity.toLowerCase() as Severity)
                            ? a
                            : b,
                        );
                        const handlers = {
                          onMouseEnter: (e: { currentTarget: HTMLElement }) =>
                            showTipFor(key, e.currentTarget),
                          onMouseLeave: scheduleHide,
                          onFocus: (e: { currentTarget: HTMLElement }) =>
                            showTipFor(key, e.currentTarget),
                          onBlur: scheduleHide,
                        };
                        // Centred on the incident's own start time, but never
                        // allowed past either border of the day it belongs to.
                        const markerStyle = {
                          left: `clamp(0px, calc(${cluster.x}% - ${MARK_W / 2}px), calc(100% - ${MARK_W}px))`,
                        };
                        const markerClass = `group absolute top-1/2 flex h-6 -translate-y-1/2 items-center justify-center ${
                          showTip || isOpen ? "z-40" : "z-0"
                        }`;

                        const glyphColor = (isCluster ? worst : lead).color;
                        // A cluster is the SAME mark as a single incident —
                        // same shape, colour and halo — just stacked, so it
                        // reads as "more of this" rather than as a different
                        // kind of object. The count sits inside either way.
                        const glyph = (
                          <span
                            className="flex items-center gap-[2px] transition-transform duration-150 group-hover:scale-110"
                            style={{ color: glyphColor }}
                          >
                            {/* The disc gives each mark a defined edge against
                                the lane, which a bare glyph lacked. A drawn
                                ring, not a glow — a soft halo read as a smudge
                                behind the icon. The fill is the page ground
                                rather than the lane, so the circle reads as an
                                object sitting on the row. */}
                            <span
                              className="flex shrink-0 items-center justify-center rounded-full"
                              style={{
                                height: MARK_DISC,
                                width: MARK_DISC,
                                background: "var(--color-bg)",
                                border: `1.5px solid ${glyphColor}`,
                              }}
                            >
                              <AttackIcon type={type} size={16} />
                            </span>
                            <span className="mono w-[12px] text-left text-[0.6875rem] font-bold leading-none tabular-nums">
                              {cluster.points.length}
                            </span>
                            {isNewest && (
                              // Decorative only — must never intercept the
                              // pointer, or the newest marker loses its card.
                              <span
                                aria-hidden
                                className="live-dot pointer-events-none absolute -left-[3px] h-8 w-8 rounded-full"
                                style={{ boxShadow: `0 0 0 1.5px ${glyphColor}55` }}
                              />
                            )}
                          </span>
                        );

                        // Hover card. Rendered only while active so an
                        // invisible box can never swallow a neighbour's
                        // pointer events, and it keeps itself open on hover.
                        const card = showTip && (
                          <FloatingCard
                            anchor={anchor}
                            onMouseEnter={() => showTipFor(key)}
                            onMouseLeave={scheduleHide}
                            className="px-3 py-2"
                          >
                            <span className="panel-label block">{attackLabel(type)}</span>
                              {isCluster ? (
                                <>
                                  <span className="mono mt-1 block text-xs text-muted">
                                    {cluster.points.length} incidents · {windowLabel}
                                  </span>
                                  {/* The list is right here on hover — no click
                                      needed; each row goes to its own trace. */}
                                  <span className="mt-1.5 block min-h-0 flex-1 overflow-y-auto overscroll-contain">
                                    {cluster.points.map((cp) => (
                                      <Link
                                        key={cp.id}
                                        href={`/reasoning/${encodeURIComponent(cp.id)}`}
                                        className="flex items-center gap-2 rounded-[2px] px-1 py-1 hover:bg-surface-2"
                                      >
                                        <span
                                          aria-hidden
                                          className={"h-2 w-2 shrink-0 rounded-full"}
                                          style={{ background: cp.color }}
                                        />
                                        <span className="mono flex-1 truncate text-xs text-accent">
                                          {cp.id}
                                        </span>
                                        <span className="mono text-[0.6875rem] text-muted">
                                          {formatTimestamp(cp.detected_at)}
                                        </span>
                                      </Link>
                                    ))}
                                  </span>
                                </>
                              ) : (
                                // Portalled out of the marker's <Link>, so the
                                // card carries its own link to the trace.
                                <Link
                                  href={`/reasoning/${encodeURIComponent(lead.id)}`}
                                  className="block"
                                >
                                  <span className="mono mt-1 block text-xs font-semibold text-accent">
                                    {lead.id}
                                  </span>
                                  <span
                                    className="mono mt-0.5 block text-[0.625rem] font-semibold uppercase tracking-[0.08em]"
                                    style={{ color: lead.color }}
                                  >
                                    {lead.severity}
                                  </span>
                                  <span className="mono mt-1 block text-[0.6875rem] text-muted">
                                    {formatTimestamp(lead.detected_at)}
                                  </span>
                                  <span className="mt-1.5 block text-[0.6875rem] font-semibold text-accent">
                                    View reasoning trace ›
                                  </span>
                                </Link>
                              )}
                          </FloatingCard>
                        );

                        if (!isCluster) {
                          return (
                            <Link
                              key={`${lead.id}-${i}`}
                              href={`/reasoning/${encodeURIComponent(lead.id)}`}
                              aria-label={`${lead.id}, ${attackLabel(lead.attack_type)}, ${lead.severity}, ${formatTimestamp(lead.detected_at)}`}
                              className={markerClass}
                              style={{ ...markerStyle, width: MARK_W }}
                              {...handlers}
                            >
                              {glyph}
                              {card}
                            </Link>
                          );
                        }

                        return (
                          <span
                            key={`${lead.id}-${i}`}
                            data-cluster
                            className={markerClass}
                            style={{ ...markerStyle, width: MARK_W }}
                            {...handlers}
                          >
                            <button
                              type="button"
                              aria-expanded={isOpen}
                              aria-label={`${cluster.points.length} ${attackLabel(type)} incidents between ${windowLabel}. Show the list.`}
                              onClick={() => setOpenCluster(isOpen ? null : key)}
                              className="flex h-6 min-w-6 items-center justify-center"
                            >
                              {glyph}
                            </button>
                            {card}
                            {isOpen && (
                              <FloatingCard anchor={anchor} focusOnMount className="p-2">
                                <span className="panel-label mb-1 block px-1">
                                  {cluster.points.length} incidents · {windowLabel}
                                </span>
                                <span className="block min-h-0 flex-1 overflow-y-auto overscroll-contain">
                                  {cluster.points.map((cp) => (
                                    <Link
                                      key={cp.id}
                                      href={`/reasoning/${encodeURIComponent(cp.id)}`}
                                      className="flex items-center gap-2 rounded-[2px] px-1 py-1 hover:bg-surface-2"
                                    >
                                      <span
                                        aria-hidden
                                        className={"h-2 w-2 shrink-0 rounded-full"}
                                        style={{ background: cp.color }}
                                      />
                                      <span className="mono flex-1 truncate text-[0.6875rem] text-accent">
                                        {cp.id}
                                      </span>
                                      <span className="mono text-[0.625rem] text-muted">
                                        {formatTimestamp(cp.detected_at)}
                                      </span>
                                    </Link>
                                  ))}
                                </span>
                              </FloatingCard>
                            )}
                          </span>
                        );
                      })}
                    </div>
                  );
                })}

                {/* Per-column hour ticks: each column is its own 24h day. */}
                {/* Each column is one whole day, 00:00 -> 24:00. Ticks were
                    9px (the smallest text in the app); 10px matches the rest
                    of the numeric chrome and stays legible. */}
                <div className="relative h-6 border-t border-line/50">
                  {/* No 24:00 tick: it would collide with the next column's
                      00:00 (they are the same instant). */}
                  {[0, 6, 12, 18].map((h) => (
                    <span
                      key={h}
                      aria-hidden
                      className="mono absolute top-1 text-[0.625rem] tabular-nums text-faint"
                      style={{
                        left: `${(h / 24) * 100}%`,
                        transform: h === 0 ? "translateX(0)" : "translateX(-50%)",
                      }}
                    >
                      {String(h).padStart(2, "0")}
                    </span>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

/** Timestamp of the most recent incident, so the live console can privilege it. */
function points_newest(incidents: IncidentListItem[] | null): number {
  let max = -Infinity;
  for (const i of incidents ?? []) {
    const t = new Date(i.detected_at).getTime();
    if (!Number.isNaN(t) && t > max) max = t;
  }
  return max;
}

/** Group markers closer together than `minPx` so no two targets overlap
 * (WCAG 2.5.8 spacing) — the same threshold Grafana clusters annotations at. */
function clusterPoints(
  points: TimelinePoint[],
  trackWidth: number,
  minPx: number,
): Cluster[] {
  if (points.length === 0) return [];
  const sorted = [...points].sort((a, b) => a.x - b.x);
  if (!trackWidth) return sorted.map((p) => ({ x: p.x, points: [p] }));
  const out: Cluster[] = [];
  for (const p of sorted) {
    const last = out[out.length - 1];
    const lastPx = last ? (last.x / 100) * trackWidth : -Infinity;
    if (last && (p.x / 100) * trackWidth - lastPx < minPx) last.points.push(p);
    else out.push({ x: p.x, points: [p] });
  }
  return out;
}
