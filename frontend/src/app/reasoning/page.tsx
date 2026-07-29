"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ApiError,
  listIncidents,
  type AttackType,
  type IncidentListItem,
  type Severity,
} from "@/lib/api";
import {
  AttackTypeBadge,
  PageHeader,
  Panel,
  SeverityBadge,
  StateBlock,
} from "@/components/ui";
import { formatTimestamp } from "@/lib/format";
import {
  applyFilters,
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

/** Kept in step with the Threat Map's index so the two listings behave alike;
 * this one has no source-IP or target column, so it sorts on four keys. */
const COLUMNS: { key: SortKey; label: string }[] = [
  { key: "incident_id", label: "Incident ID" },
  { key: "attack_type", label: "Type" },
  { key: "severity", label: "Severity" },
  { key: "detected_at", label: "Detected" },
];

/** Matches the Threat Map's corpus view. Filtering and sorting run over these
 * rows rather than the server, which exposes neither a date nor a sort
 * parameter. */
const VIEW_LIMIT = 500;

export default function ReasoningIndexPage() {
  const [all, setAll] = useState<IncidentListItem[] | null>(null);
  const [corpusTotal, setCorpusTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const [attackType, setAttackType] = useState<AttackType | "">("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [dayRange, setDayRange] = useState<DayRange | null>(null);
  const [sort, setSort] = useState<SortState>(null);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [offset, setOffset] = useState(0);

  useEffect(() => {
    let alive = true;
    listIncidents({ limit: VIEW_LIMIT })
      .then((res) => {
        if (!alive) return;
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

  const dayCounts = useMemo(() => dayCountsOf(all), [all]);
  const filtered = useMemo(
    () => (all ? applyFilters(all, { attackType, severity, dayRange, sort }) : null),
    [all, attackType, severity, dayRange, sort],
  );
  const rows = filtered ? filtered.slice(offset, offset + pageSize) : null;
  const total = filtered?.length ?? 0;
  const partialView = corpusTotal > (all?.length ?? 0);

  const toggleSort = useCallback((key: SortKey) => {
    setOffset(0);
    setSort((cur) => nextSort(cur, key));
  }, []);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        label="Explainability"
        title="Reasoning Dashboard"
        subtitle="Select an incident to inspect its full reasoning trace — triggering IoCs, the cited playbook section, the recommended action, and the bias check that confirms the detection used technical evidence only."
        right={
          <p className="mono text-sm text-muted">
            {all ? `${corpusTotal} incident${corpusTotal === 1 ? "" : "s"}` : "loading…"}
          </p>
        }
      />

      <Panel
        label="Select an Incident"
        className="rise"
        style={{ ["--d" as string]: "60ms" }}
        right={
          <span className="mono text-xs text-faint">
            {filtered ? `${total} match${total === 1 ? "" : "es"}` : ""}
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
            Filtering and sorting cover the {all?.length ?? 0} incidents loaded for this
            view, of {corpusTotal} in the corpus.
          </p>
        )}

        {error ? (
          <StateBlock state="error" title="Cannot reach the backend" message={error} />
        ) : rows === null ? (
          <StateBlock state="loading" />
        ) : rows.length === 0 ? (
          <StateBlock
            state="empty"
            title="No matching incidents"
            message="Adjust the filters, or generate a corpus from the Admin panel to populate the engine."
          />
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">
                Incidents available for reasoning-trace inspection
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
                  <th scope="col" className="px-4 py-2.5 col-head">
                    <span className="sr-only">Open reasoning trace</span>
                  </th>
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
                    <td className="px-4 py-2.5 text-right">
                      <Link
                        href={`/reasoning/${encodeURIComponent(inc.incident_id)}`}
                        aria-label={`Open reasoning trace for ${inc.incident_id}`}
                        className="text-faint transition-colors group-hover:text-accent"
                      >
                        ›
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {rows && (
          <Pager
            offset={offset}
            shown={rows.length}
            total={total}
            pageSize={pageSize}
            onOffset={setOffset}
          />
        )}
      </Panel>
    </div>
  );
}
