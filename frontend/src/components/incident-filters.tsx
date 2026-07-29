"use client";

/**
 * Shared filtering, sorting and paging for the two incident listings — the
 * Threat Map's Incident Index and the Reasoning Dashboard's picker.
 *
 * `/api/incidents` accepts only `limit`, `offset`, `attack_type` and
 * `severity`; it has no date or sort parameter. Both of those therefore run
 * over the rows already loaded rather than on the server. Sorting just the
 * fetched page would reorder the visible rows and call it "sorted by
 * severity", which is worse than not offering it at all.
 */

import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { type AttackType, type IncidentListItem, type Severity } from "@/lib/api";
import { Button, Select } from "@/components/ui";
import { attackLabel, SEVERITY_ORDER } from "@/lib/format";

export const ATTACK_OPTIONS: AttackType[] = [
  "brute_force_authentication",
  "data_exfiltration",
  "lateral_movement",
  "privilege_escalation",
];
export const SEVERITY_OPTIONS: Severity[] = ["low", "medium", "high", "critical"];

/** The API's own default is 50 (SRS §API `limit`), but these tables are read
 * on a projector during the demo, so they open at 25 and the reader can
 * raise it. */
export const PAGE_SIZE_OPTIONS = [25, 50, 100];
export const DEFAULT_PAGE_SIZE = 25;

/** A chosen span. `start === end` is the single-day case. */
export type DayRange = { start: string; end: string };

export type SortKey =
  | "incident_id"
  | "attack_type"
  | "severity"
  | "detected_at"
  | "source_ip"
  | "target_user";

export type SortDir = "asc" | "desc";
export type SortOn<K extends string> = { key: K; dir: SortDir } | null;
export type SortState = SortOn<SortKey>;

/** Local calendar day of an ISO timestamp, as YYYY-MM-DD. */
export function isoDay(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(
    d.getDate(),
  ).padStart(2, "0")}`;
}

/** Numeric-aware address ordering, so 10.0.2.9 precedes 10.0.2.10 instead of
 * sorting between 10.0.2.1 and 10.0.2.2 as text would. */
function ipRank(ip: string): number {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((v) => !Number.isFinite(v))) return -1;
  return ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3];
}

export function compareBy(
  key: SortKey,
  a: IncidentListItem,
  b: IncidentListItem,
): number {
  switch (key) {
    case "severity":
      // By rank, not alphabet — "critical" must not sort under "high" because
      // of its first letter. SEVERITY_ORDER runs worst-first, so ascending
      // severity is descending index.
      return (
        SEVERITY_ORDER.indexOf(b.severity.toLowerCase() as Severity) -
        SEVERITY_ORDER.indexOf(a.severity.toLowerCase() as Severity)
      );
    case "detected_at":
      return new Date(a.detected_at).getTime() - new Date(b.detected_at).getTime();
    case "source_ip":
      return ipRank(a.source_ip) - ipRank(b.source_ip);
    case "attack_type":
      return attackLabel(a.attack_type).localeCompare(attackLabel(b.attack_type));
    default:
      return a[key].localeCompare(b[key]);
  }
}

/** Incidents per calendar day, for the picker's availability. */
export function dayCountsOf(rows: IncidentListItem[] | null): Map<string, number> {
  const m = new Map<string, number>();
  for (const i of rows ?? []) {
    const k = isoDay(i.detected_at);
    if (k) m.set(k, (m.get(k) ?? 0) + 1);
  }
  return m;
}

/** Apply the active filters, then the active sort. */
export function applyFilters(
  rows: IncidentListItem[],
  opts: {
    attackType: AttackType | "";
    severity: Severity | "";
    dayRange: DayRange | null;
    sort: SortState;
  },
): IncidentListItem[] {
  const { attackType, severity, dayRange, sort } = opts;
  const out = rows.filter(
    (i) =>
      (!dayRange ||
        (isoDay(i.detected_at) >= dayRange.start &&
          isoDay(i.detected_at) <= dayRange.end)) &&
      (!attackType || i.attack_type === attackType) &&
      (!severity || i.severity.toLowerCase() === severity),
  );
  if (!sort) return out;
  const dir = sort.dir === "asc" ? 1 : -1;
  return out.sort((a, b) => dir * compareBy(sort.key, a, b));
}

/** asc → desc → cleared, so a third click restores the original ordering. */
export function nextSort<K extends string>(cur: SortOn<K>, key: K): SortOn<K> {
  if (cur?.key !== key) return { key, dir: "asc" };
  return cur.dir === "asc" ? { key, dir: "desc" } : null;
}

/** Numeric-aware text ordering, so EVT-9 precedes EVT-10. */
export function compareText(a: string, b: string): number {
  return a.localeCompare(b, undefined, { numeric: true });
}

const fmtDay = (d: string) =>
  new Date(`${d}T00:00:00`).toLocaleDateString(undefined, {
    day: "numeric",
    month: "short",
  });

/**
 * Date filter.
 *
 * Progressive selection rather than a mode switch: the first click picks a
 * single day and filters immediately, a second click extends that into a
 * range, a third starts over. Picking one day — the common case — stays one
 * click, and there is no Apply button to forget. While a range is half-made,
 * hovering previews the band, which teaches the second click without copy.
 *
 * Days the corpus has no incidents for are `aria-disabled` rather than
 * `disabled`, so arrow-key roving still crosses them (WAI-ARIA date picker
 * pattern) while clicks stay inert.
 */
export function DateRangeFilter({
  value,
  onChange,
  counts,
}: {
  value: DayRange | null;
  onChange: (v: DayRange | null) => void;
  counts: Map<string, number>;
}) {
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [month, setMonth] = useState("");
  const [focusDay, setFocusDay] = useState("");
  // Ref on the wrapper, not the Button: `Button` is a plain function component
  // that does not forward refs, and the trigger is its first child button.
  const rootRef = useRef<HTMLSpanElement | null>(null);
  const gridRef = useRef<HTMLDivElement | null>(null);

  const days = useMemo(() => [...counts.keys()].sort(), [counts]);
  const latest = days[days.length - 1] ?? "";
  // Derived from the data, never from `new Date()`, so SSR and the client agree.
  const activeMonth = month || (value?.start ?? latest).slice(0, 7);

  const cells = useMemo(() => {
    if (!activeMonth) return [];
    const [y, m] = activeMonth.split("-").map(Number);
    const lead = new Date(y, m - 1, 1).getDay();
    const len = new Date(y, m, 0).getDate();
    return [
      ...Array<string | null>(lead).fill(null),
      ...Array.from(
        { length: len },
        (_, i) => `${activeMonth}-${String(i + 1).padStart(2, "0")}`,
      ),
    ];
  }, [activeMonth]);

  const shiftMonth = useCallback(
    (delta: number) => {
      setMonth((cur) => {
        const base = cur || activeMonth;
        if (!base) return cur;
        const [y, m] = base.split("-").map(Number);
        const d = new Date(y, m - 1 + delta, 1);
        return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
      });
    },
    [activeMonth],
  );

  const close = useCallback(() => {
    setOpen(false);
    setPending(null);
    setHover(null);
    rootRef.current?.querySelector("button")?.focus();
  }, []);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!(e.target as HTMLElement).closest("[data-datepicker]")) {
        setOpen(false);
        setPending(null);
      }
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  // Roving focus: the grid is one tab stop and arrows move inside it.
  useEffect(() => {
    if (!open || !focusDay) return;
    gridRef.current?.querySelector<HTMLElement>(`[data-day="${focusDay}"]`)?.focus();
  }, [open, focusDay]);

  const pick = (d: string) => {
    if (!counts.get(d)) return;
    if (pending) {
      onChange(pending <= d ? { start: pending, end: d } : { start: d, end: pending });
      setPending(null);
      setHover(null);
    } else {
      setPending(d);
      onChange({ start: d, end: d });
    }
  };

  const step = (from: string, delta: number) => {
    const t = new Date(`${from}T00:00:00`);
    t.setDate(t.getDate() + delta);
    const next = `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, "0")}-${String(
      t.getDate(),
    ).padStart(2, "0")}`;
    if (next.slice(0, 7) !== activeMonth) setMonth(next.slice(0, 7));
    setFocusDay(next);
  };

  const onKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const from = focusDay || value?.start || latest;
    const moves: Record<string, number> = {
      ArrowLeft: -1,
      ArrowRight: 1,
      ArrowUp: -7,
      ArrowDown: 7,
    };
    if (e.key in moves) {
      e.preventDefault();
      step(from, moves[e.key]);
    } else if (e.key === "PageUp") {
      e.preventDefault();
      shiftMonth(-1);
    } else if (e.key === "PageDown") {
      e.preventDefault();
      shiftMonth(1);
    } else if (e.key === "Escape") {
      e.preventDefault();
      close();
    }
  };

  // The band the pointer is proposing while a range is half-made.
  const preview =
    pending && hover
      ? pending <= hover
        ? { start: pending, end: hover }
        : { start: hover, end: pending }
      : null;
  const within = (d: string, r: DayRange | null) => !!r && d >= r.start && d <= r.end;

  const label = value
    ? value.start === value.end
      ? fmtDay(value.start)
      : `${fmtDay(value.start)} – ${fmtDay(value.end)}`
    : "All dates";
  const tabStop = focusDay || value?.start || latest;

  return (
    <span
      ref={rootRef}
      data-datepicker
      className="relative inline-flex items-center gap-1.5"
    >
      <button
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={`Filter by date, currently ${label}`}
        disabled={days.length === 0}
        // Height is pinned rather than derived: `text-sm` sets line-height
        // 20px on a button, while a <select> resolves to the UA's `normal`
        // (~17px), so identical padding utilities yield a 38px button beside a
        // 35px select. 35px is the box `fieldClasses` produces in ui.tsx.
        className="flex h-[35px] w-36 items-center gap-2 rounded-[3px] border border-line bg-bg-2 px-3 text-sm text-text outline-none transition-colors hover:border-line-bright focus:border-accent-dim disabled:opacity-50"
        onClick={() => {
          setOpen((o) => !o);
          setFocusDay(value?.start || latest);
        }}
      >
        <svg viewBox="0 0 16 16" width={14} height={14} fill="currentColor" aria-hidden>
          <path d="M5 1v1.5h6V1h1.5v1.5H14a1 1 0 0 1 1 1V14a1 1 0 0 1-1 1H2a1 1 0 0 1-1-1V3.5a1 1 0 0 1 1-1h1.5V1zM2.5 6.5V13.5h11V6.5zm0-2.5v1h11V4z" />
        </svg>
        <span className="truncate">{label}</span>
      </button>
      {value && (
        <Button
          variant="ghost"
          aria-label="Clear the date filter"
          className="h-[35px] shrink-0 px-2.5 text-sm"
          onClick={() => {
            onChange(null);
            setPending(null);
          }}
        >
          ×
        </Button>
      )}

      {open && (
        <div
          role="dialog"
          aria-label="Filter incidents by date"
          className="absolute left-0 top-full z-50 mt-2 w-64 rounded-sm border border-line-bright bg-surface p-3 shadow-xl"
        >
          <div className="mb-2 flex items-center justify-between gap-2">
            <Button
              variant="ghost"
              aria-label="Previous month"
              className="px-2 py-1 text-xs"
              onClick={() => shiftMonth(-1)}
            >
              ‹
            </Button>
            <span className="mono text-xs font-semibold text-text">
              {activeMonth &&
                new Date(`${activeMonth}-01T00:00:00`).toLocaleDateString(undefined, {
                  month: "long",
                  year: "numeric",
                })}
            </span>
            <Button
              variant="ghost"
              aria-label="Next month"
              className="px-2 py-1 text-xs"
              onClick={() => shiftMonth(1)}
            >
              ›
            </Button>
          </div>

          <div aria-hidden className="mb-1 grid grid-cols-7 gap-0.5 text-center">
            {["S", "M", "T", "W", "T", "F", "S"].map((d, i) => (
              <span key={i} className="mono text-[0.625rem] text-faint">
                {d}
              </span>
            ))}
          </div>

          <div
            ref={gridRef}
            role="grid"
            aria-label={activeMonth}
            className="grid grid-cols-7 gap-0.5"
            onKeyDown={onKeyDown}
            onMouseLeave={() => setHover(null)}
          >
            {cells.map((d, i) =>
              d === null ? (
                <span key={`blank-${i}`} />
              ) : (
                <button
                  key={d}
                  type="button"
                  data-day={d}
                  role="gridcell"
                  tabIndex={d === tabStop ? 0 : -1}
                  aria-disabled={!counts.get(d)}
                  aria-current={within(d, value) ? "date" : undefined}
                  aria-label={`${new Date(`${d}T00:00:00`).toLocaleDateString(undefined, {
                    weekday: "long",
                    day: "numeric",
                    month: "long",
                    year: "numeric",
                  })}, ${counts.get(d) ?? 0} incidents`}
                  onClick={() => pick(d)}
                  onMouseEnter={() => setHover(d)}
                  onFocus={() => setFocusDay(d)}
                  className={`mono flex h-8 items-center justify-center rounded-[3px] text-xs tabular-nums transition-colors ${
                    within(d, value)
                      ? "bg-accent font-semibold text-on-accent"
                      : within(d, preview)
                        ? "bg-accent/25 text-text"
                        : counts.get(d)
                          ? "text-text hover:bg-surface-2"
                          : "text-faint"
                  }`}
                >
                  {Number(d.slice(-2))}
                </button>
              ),
            )}
          </div>

          <p className="mt-2 text-[0.6875rem] leading-snug text-faint">
            {pending
              ? "Pick a second day to extend this into a range."
              : "Pick a day, then a second one to make it a range."}
          </p>
        </div>
      )}
    </span>
  );
}

/**
 * The filter row shared by both listings.
 *
 * An even four-column grid rather than a left-packed flex row: each control
 * gets the same share of the width, so the group reads as one bar instead of
 * a cluster on the left with the row-count stranded on the right.
 */
export function IncidentFilterBar({
  attackType,
  onAttackType,
  severity,
  onSeverity,
  dayRange,
  onDayRange,
  dayCounts,
  pageSize,
  onPageSize,
}: {
  attackType: AttackType | "";
  onAttackType: (v: AttackType | "") => void;
  severity: Severity | "";
  onSeverity: (v: Severity | "") => void;
  dayRange: DayRange | null;
  onDayRange: (v: DayRange | null) => void;
  dayCounts: Map<string, number>;
  pageSize: number;
  onPageSize: (v: number) => void;
}) {
  const uid = useId();
  return (
    // Controls sized to their own content and spread across the bar, rather
    // than each stretched to an equal share: a two-character row count has no
    // business being as wide as the attack-type list. Labels sit directly
    // above their control, so the pairing survives the wide gaps between
    // groups — side by side, a label reads as easily with its neighbour.
    // `items-end` keeps the controls on one baseline if a label ever wraps.
    <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-3 border-b border-line px-4 py-3">
      <div className="flex flex-col gap-1.5">
        {/* Real label/htmlFor pairs, so clicking the word focuses the control.
            The descriptive `aria-label` stays as the accessible name and
            contains the visible word (WCAG 2.5.3 Label in Name). */}
        <label htmlFor={`${uid}-type`} className="field-label">
          Type
        </label>
        <Select
          id={`${uid}-type`}
          aria-label="Filter by attack type"
          value={attackType}
          onChange={(e) => onAttackType(e.target.value as AttackType | "")}
          className="w-44"
        >
          <option value="">All</option>
          {ATTACK_OPTIONS.map((a) => (
            <option key={a} value={a}>
              {attackLabel(a)}
            </option>
          ))}
        </Select>
      </div>

      <div className="flex flex-col gap-1.5">
        <label htmlFor={`${uid}-severity`} className="field-label">
          Severity
        </label>
        <Select
          id={`${uid}-severity`}
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => onSeverity(e.target.value as Severity | "")}
          className="w-32"
        >
          <option value="">All</option>
          {SEVERITY_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {s[0].toUpperCase() + s.slice(1)}
            </option>
          ))}
        </Select>
      </div>

      <div className="flex flex-col gap-1.5">
        {/* A span, not a label: the control is a button, and a label pointing
            at one would open the calendar on a stray click of the word. */}
        <span className="field-label">Date</span>
        <DateRangeFilter value={dayRange} counts={dayCounts} onChange={onDayRange} />
      </div>

      <div className="flex flex-col gap-1.5">
        <label htmlFor={`${uid}-rows`} className="field-label">
          Rows
        </label>
        <Select
          id={`${uid}-rows`}
          aria-label="Rows per page"
          value={String(pageSize)}
          onChange={(e) => onPageSize(Number(e.target.value))}
          className="w-20"
        >
          {PAGE_SIZE_OPTIONS.map((size) => (
            <option key={size} value={size}>
              {size}
            </option>
          ))}
        </Select>
      </div>
    </div>
  );
}

/** A sortable column header. `aria-sort` on the `th` is what assistive tech
 * reads; the caret is the sighted equivalent. */
export function SortableTh<K extends string>({
  label,
  sortKey,
  sort,
  onToggle,
  className = "",
}: {
  label: string;
  sortKey: K;
  sort: SortOn<K>;
  onToggle: (k: K) => void;
  className?: string;
}) {
  const active = sort?.key === sortKey;
  return (
    <th
      scope="col"
      className={`col-head p-0 ${className}`}
      aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
    >
      <button
        type="button"
        onClick={() => onToggle(sortKey)}
        className="flex w-full items-center gap-1.5 px-4 py-2.5 text-left transition-colors hover:text-text focus-visible:text-text"
      >
        {label}
        {/* Not /50: at half alpha this glyph measured 2.06:1 (light) and
            2.44:1 (dark), and it is the only thing marking a column as
            sortable, so 1.4.11 applies to it. */}
        <span aria-hidden className={active ? "text-accent" : "text-faint"}>
          {active ? (sort.dir === "asc" ? "▲" : "▼") : "↕"}
        </span>
      </button>
    </th>
  );
}

export function Pager({
  offset,
  shown,
  total,
  pageSize,
  onOffset,
}: {
  offset: number;
  shown: number;
  total: number;
  pageSize: number;
  onOffset: (v: number) => void;
}) {
  if (total === 0) return null;
  const onlyPage = total <= pageSize;
  return (
    // Shown even when everything fits on one page, with both arrows disabled.
    // Hiding it entirely made the control look lost whenever the corpus was
    // small, and moved the table's bottom edge as the result count changed.
    <nav
      aria-label="Incident index pages"
      className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2.5"
    >
      <span className="mono text-xs text-muted">
        Showing {offset + 1}–{offset + shown} of {total}
        {onlyPage ? " · one page" : ""}
      </span>
      <div className="flex gap-2">
        <Button
          variant="ghost"
          className="px-3 py-1 text-xs"
          disabled={offset === 0}
          onClick={() => onOffset(Math.max(0, offset - pageSize))}
        >
          ‹ Prev
        </Button>
        <Button
          variant="ghost"
          className="px-3 py-1 text-xs"
          disabled={offset + pageSize >= total}
          onClick={() => onOffset(offset + pageSize)}
        >
          Next ›
        </Button>
      </div>
    </nav>
  );
}
