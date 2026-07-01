"use client";

import { Fragment, useEffect, useState } from "react";
import { ApiError, getEvent, type EventDetail } from "@/lib/api";
import { Spinner } from "@/components/ui";

/**
 * A clickable event-id cell that toggles a detail row. Render it as the first
 * cell of a row; pair it with <EventDetailRow> for the expanded panel.
 */
export function EventIdButton({
  eventId,
  open,
  onToggle,
  className = "",
}: {
  eventId: string;
  open: boolean;
  onToggle: () => void;
  className?: string;
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-expanded={open}
      className={`mono inline-flex items-center gap-1.5 text-accent transition-colors hover:text-text ${className}`}
      title={open ? "Hide raw log record" : "Show raw log record"}
    >
      <span
        aria-hidden
        className="inline-block text-[0.7em] text-faint transition-transform duration-200"
        style={{ transform: open ? "rotate(90deg)" : "rotate(0deg)" }}
      >
        ▶
      </span>
      {eventId}
    </button>
  );
}

/**
 * Expanded detail for a single event id: fetches the raw log record on open and
 * renders its fields, plus the protected context (department/seniority) shown
 * for transparency only and flagged as excluded from detection (Bias Proxy
 * List). Meant to live inside a <td colSpan> in an expandable table row.
 */
export function EventDetailPanel({ eventId }: { eventId: string }) {
  const [data, setData] = useState<EventDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    // A fresh panel mounts each time a row is expanded, so initial null state
    // already represents "loading" — no synchronous reset needed here.
    let alive = true;
    getEvent(eventId)
      .then((d) => alive && setData(d))
      .catch(
        (e: unknown) =>
          alive &&
          setError(e instanceof ApiError ? e.message : "Failed to load event."),
      );
    return () => {
      alive = false;
    };
  }, [eventId]);

  if (error) {
    return (
      <p className="px-4 py-3 text-sm" style={{ color: "var(--color-critical)" }}>
        {error}
      </p>
    );
  }

  if (!data) {
    return (
      <div className="flex items-center gap-2 px-4 py-3 text-sm text-muted">
        <Spinner className="h-4 w-4" /> Loading raw record…
      </div>
    );
  }

  const fields = Object.entries(data.fields).filter(([k]) => k !== "event_id");
  const context = Object.entries(data.context);

  return (
    <div className="space-y-3 px-4 py-3.5">
      <div>
        <p className="panel-label mb-2">Raw log record</p>
        <dl className="grid grid-cols-[7.5rem_1fr] gap-x-4 gap-y-1.5 text-sm sm:grid-cols-[9rem_1fr]">
          {fields.map(([k, v]) => (
            <Fragment key={k}>
              <dt className="mono text-xs uppercase tracking-[0.08em] text-faint">
                {k}
              </dt>
              <dd className="mono break-all text-text">{v ?? "—"}</dd>
            </Fragment>
          ))}
        </dl>
      </div>

      {context.length > 0 && (
        <div
          className="rounded-[3px] border px-3 py-2.5"
          style={{
            borderColor: "color-mix(in oklab, var(--color-low) 32%, transparent)",
            background: "color-mix(in oklab, var(--color-low) 7%, transparent)",
          }}
        >
          <p className="panel-label mb-1.5">Context — excluded from detection</p>
          <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
            {context.map(([k, v]) => (
              <div key={k} className="flex items-baseline gap-2">
                <dt className="mono text-xs uppercase tracking-[0.08em] text-faint">
                  {k}
                </dt>
                <dd className="text-text">{v ?? "—"}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-1.5 text-xs leading-relaxed text-muted">
            {data.context_note}
          </p>
        </div>
      )}
    </div>
  );
}
