"use client";

import type { MouseEvent as ReactMouseEvent } from "react";
import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ApiError, getEvent, type EventDetail } from "@/lib/api";
import { Button, Spinner } from "@/components/ui";

type Record_ = {
  id: string;
  data: EventDetail | null;
  error: string | null;
};

/**
 * Raw log records in a console view, as a modal.
 *
 * The records are what the detection actually consumed, so they read best in
 * the shape they were ingested in — a terminal transcript rather than a
 * definition list. Opened for one event it shows that event; opened from the
 * panel header it shows every event behind the incident, one block per
 * record, separated by a rule.
 *
 * Rendered through a portal: the trigger sits inside a table with
 * `overflow-x-auto`, which would clip a dialog positioned within it.
 */
export function RawLogDialog({
  eventIds,
  onClose,
}: {
  eventIds: string[];
  onClose: () => void;
}) {
  const [records, setRecords] = useState<Record_[] | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  // Array identity changes every render; the joined key does not, so the
  // fetch effect does not loop.
  const idsKey = eventIds.join(",");

  useEffect(() => {
    let alive = true;
    const ids = idsKey ? idsKey.split(",") : [];
    Promise.all(
      ids.map((id) =>
        getEvent(id)
          .then((data): Record_ => ({ id, data, error: null }))
          .catch(
            (e: unknown): Record_ => ({
              id,
              data: null,
              error:
                e instanceof ApiError ? e.message : "Could not load this record.",
            }),
          ),
      ),
    ).then((rs) => alive && setRecords(rs));
    return () => {
      alive = false;
    };
  }, [idsKey]);

  // Esc closes, focus starts inside the dialog and returns to whatever opened
  // it, and Tab is kept within the dialog while it is open.
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    dialogRef.current?.querySelector("button")?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key !== "Tab" || !dialogRef.current) return;
      const focusable = dialogRef.current.querySelectorAll<HTMLElement>(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
      );
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      previous?.focus?.();
    };
  }, [onClose]);

  const onBackdrop = useCallback(
    (e: ReactMouseEvent) => {
      if (e.target === e.currentTarget) onClose();
    },
    [onClose],
  );

  if (typeof document === "undefined") return null;

  const many = eventIds.length > 1;
  const heading = many
    ? `Raw log records (${eventIds.length} events)`
    : `Raw log record — ${eventIds[0] ?? ""}`;

  return createPortal(
    <div
      className="fixed inset-0 z-[80] flex items-center justify-center bg-bg/85 p-4 backdrop-blur-sm"
      onMouseDown={onBackdrop}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label={heading}
        className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-[3px] border border-line-bright bg-bg shadow-2xl"
      >
        <header className="flex items-center justify-between gap-3 border-b border-line-bright px-4 py-2.5">
          <h2 className="panel-title">{heading}</h2>
          <Button
            variant="ghost"
            className="px-2.5 py-1 text-xs"
            onClick={onClose}
          >
            Close
          </Button>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 py-3">
          {records === null ? (
            <p className="flex items-center gap-2 py-4 text-sm text-muted">
              <Spinner className="h-4 w-4" /> Loading raw records…
            </p>
          ) : (
            records.map((r, i) => (
              <Fragment key={r.id}>
                {/* One rule per boundary, so consecutive records read as
                    separate transcripts rather than one long dump. */}
                {i > 0 && <hr className="my-3 border-line-bright" />}
                <section>
                  <p className="mono text-xs text-accent">
                    <span aria-hidden>$ </span>
                    aciro logs --event {r.id}
                  </p>
                  {r.error ? (
                    <p
                      className="mono mt-1.5 text-xs"
                      style={{ color: "var(--color-critical)" }}
                    >
                      {r.error}
                    </p>
                  ) : (
                    <>
                      <pre className="mono mt-1.5 whitespace-pre-wrap break-words text-xs leading-relaxed text-text">
                        {JSON.stringify(r.data?.fields ?? {}, null, 2)}
                      </pre>
                      {r.data && Object.keys(r.data.context).length > 0 && (
                        // Kept as comment lines: present in the record, never a
                        // detection signal, and visibly marked as such.
                        <pre className="mono mt-1.5 whitespace-pre-wrap break-words text-xs leading-relaxed text-faint">
                          {`# context — excluded from detection\n`}
                          {Object.entries(r.data.context)
                            .map(([k, v]) => `#   ${k}: ${v ?? "—"}`)
                            .join("\n")}
                          {r.data.context_note ? `\n# ${r.data.context_note}` : ""}
                        </pre>
                      )}
                    </>
                  )}
                </section>
              </Fragment>
            ))
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
}
