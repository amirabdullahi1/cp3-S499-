"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Fragment, useEffect, useMemo, useState } from "react";
import {
  ApiError,
  BASE_URL,
  getIncidentTrace,
  type TracingCitingResponse,
} from "@/lib/api";
import {
  ActionChip,
  AttackTypeBadge,
  BiasBadge,
  Button,
  ConfidenceMeter,
  Panel,
  StateBlock,
} from "@/components/ui";
import {
  compareText,
  nextSort,
  SortableTh,
  type SortOn,
} from "@/components/incident-filters";
import { EventDetailPanel, EventIdButton } from "@/components/EventDetail";
import { TextToSpeechButton } from "@/components/TextToSpeech";
import { RawLogDialog } from "@/components/RawLogDialog";
import { formatTimestamp } from "@/lib/format";

/** First sentence (or 180 chars) of the retrieved chunk — enough to verify the
 * citation without dumping a whole page of playbook into the panel. */
function excerptSnippet(text: string): string {
  const clean = text.replace(/\s+/g, " ").trim();
  const stop = clean.indexOf(". ");
  const cut = stop > 60 ? stop + 1 : Math.min(clean.length, 180);
  return clean.slice(0, cut) + (cut < clean.length ? "…" : "");
}

/** Link into the in-app PDF.js viewer, which opens the served playbook at the
 * cited page AND highlights the retrieved passage. Chrome's built-in PDF
 * viewer ignores `#search=`, so routing through /playbook is what makes the
 * highlight actually appear. The PDF url itself stays absolute (BASE_URL):
 * there is no /api rewrite, so a relative one would hit the Next server. */
function playbookHref(c: {
  pdf_name?: string | null;
  page?: number | null;
  excerpt?: string | null;
}): string {
  const pdf = `${BASE_URL}/api/playbooks/${encodeURIComponent((c.pdf_name ?? "") + ".pdf")}`;
  const q = new URLSearchParams({ file: pdf });
  if (c.page) q.set("page", String(c.page));
  if (c.excerpt) {
    // The whole retrieved passage, so the viewer highlights the section rather
    // than its opening words. Long phrases can miss when the PDF's text layer
    // hyphenates or breaks lines, so the viewer falls back to shorter prefixes
    // on a miss — see PlaybookViewer. Capped to keep the URL sane.
    const phrase = c.excerpt.replace(/\s+/g, " ").trim().slice(0, 600);
    if (phrase) q.set("search", phrase);
  }
  return `/playbook?${q.toString()}`;
}

type IocSortKey = "event_id" | "field" | "value" | "timestamp";

const IOC_COLUMNS: { key: IocSortKey; label: string }[] = [
  { key: "event_id", label: "Event ID" },
  { key: "field", label: "Field" },
  { key: "value", label: "Value" },
  { key: "timestamp", label: "Timestamp" },
];

/** decodeURIComponent that never throws on a malformed %-sequence. */
function safeDecode(v: string): string {
  try {
    return decodeURIComponent(v);
  } catch {
    return v;
  }
}

export default function ReasoningDetailPage() {
  const params = useParams<{ id: string }>();
  const id = safeDecode(params.id);

  const [trace, setTrace] = useState<TracingCitingResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  // Rows expanded to their raw record inline, keyed stably so re-sorting does
  // not shuffle which panels are open.
  const [openIocs, setOpenIocs] = useState<Set<string>>(new Set());
  // Every distinct event id, opened together in the console dialog from the
  // panel header. Individual rows stay inline — the dialog is for reading the
  // whole incident's logs end to end.
  const [rawLogFor, setRawLogFor] = useState<string[] | null>(null);
  const [iocSort, setIocSort] = useState<SortOn<IocSortKey>>(null);

  useEffect(() => {
    let alive = true;
    // Reset to the loading state when navigating to a different incident id.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setTrace(null);
    setError(null);
    setNotFound(false);
    getIncidentTrace(id)
      .then((res) => alive && setTrace(res))
      .catch((e: unknown) => {
        if (!alive) return;
        if (e instanceof ApiError && e.status === 404) setNotFound(true);
        else setError(e instanceof ApiError ? e.message : "Failed to load trace.");
      });
    return () => {
      alive = false;
    };
  }, [id]);

  // Sorted view of the IoC table. The key is bound to the original position,
  // so a row keeps its expanded state when the order changes.
  const iocRows = useMemo(() => {
    const rows = (trace?.triggering_iocs ?? []).map((ioc, i) => ({
      ioc,
      key: `${ioc.event_id}-${i}`,
    }));
    if (!iocSort) return rows;
    const dir = iocSort.dir === "asc" ? 1 : -1;
    return rows.sort((a, b) => {
      if (iocSort.key === "timestamp") {
        return (
          dir *
          (new Date(a.ioc.timestamp).getTime() - new Date(b.ioc.timestamp).getTime())
        );
      }
      return dir * compareText(a.ioc[iocSort.key], b.ioc[iocSort.key]);
    });
  }, [trace, iocSort]);

  // One fetch per distinct event, so the count is what expanding actually costs.
  const distinctEvents = useMemo(
    () => [...new Set(iocRows.map((r) => r.ioc.event_id))],
    [iocRows],
  );
  const ctx = trace?.contextual_metadata;
  const hasCtx = ctx && "target_user_department" in ctx;

  return (
    <div className="flex flex-col gap-6">
      {rawLogFor && (
        <RawLogDialog eventIds={rawLogFor} onClose={() => setRawLogFor(null)} />
      )}
      <Link
        href="/reasoning"
        className="mono w-fit text-xs text-muted transition-colors hover:text-text"
      >
        ‹ All incidents
      </Link>

      {notFound ? (
        <Panel>
          <StateBlock
            state="error"
            title="Incident not found"
            message={`No reasoning trace exists for ${id}.`}
            action={
              <Link href="/threat-map" className="mono mt-1 text-sm text-accent hover:underline">
                Back to Threat Map
              </Link>
            }
          />
        </Panel>
      ) : error ? (
        <Panel>
          <StateBlock state="error" title="Cannot load reasoning trace" message={error} />
        </Panel>
      ) : !trace ? (
        <Panel>
          <StateBlock state="loading" />
        </Panel>
      ) : (
        <>
          {/* Header */}
          <Panel className="rise">
            <div className="flex flex-col gap-4 px-5 py-4">
              <div className="flex flex-wrap items-center gap-3">
                <AttackTypeBadge attackType={trace.attack_type} />
                <BiasBadge passed={trace.bias_check_passed} />
              </div>
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <p className="panel-label mb-1">Reasoning Trace</p>
                  {/* break-anywhere: an incident id has no spaces, so at 320px (WCAG
                      1.4.10) its min-content width was 373px and widened the whole
                      page, pushing the trace off-screen sideways. */}
                  <h1 className="mono text-2xl font-extrabold tracking-tight wrap-anywhere text-text">
                    {trace.incident_id}
                  </h1>
                  <p className="mono mt-1 text-xs text-faint">
                    detected {formatTimestamp(trace.detected_at)}
                  </p>
                </div>
                <div className="flex flex-col items-start gap-2.5 sm:items-end">
                  <div className="flex items-center gap-2">
                    <span className="panel-label">Recommended</span>
                    <ActionChip action={trace.recommended_action} />
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="panel-label">Confidence</span>
                    <ConfidenceMeter value={trace.confidence} />
                  </div>
                </div>
              </div>
            </div>
          </Panel>

          {/* Summary */}
          <Panel
            label="Plain-Language Summary"
            right={<TextToSpeechButton text={trace.plain_language_summary} />}
            className="rise"
            style={{ ["--d" as string]: "60ms" }}
          >
            <p className="px-4 py-4 text-[0.95rem] leading-relaxed text-text">
              {trace.plain_language_summary}
            </p>
          </Panel>

          {/* minmax(0,…) rather than a bare fraction: a grid item defaults to
              min-width:auto, so the IoC table's min-content width (~411px) set
              the column width and the whole page scrolled sideways at 320px
              (WCAG 1.4.10). With a zero floor the column shrinks and the table
              scrolls inside its own overflow-x-auto box, which is where the
              scrolling belongs. */}
          <div className="grid grid-cols-[minmax(0,1fr)] gap-6 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
            {/* Triggering IoCs */}
            <Panel
              label={`Triggering IoCs (${trace.triggering_iocs.length})`}
              className="rise"
              style={{ ["--d" as string]: "120ms" }}
              right={
                iocRows.length > 0 ? (
                  <Button
                    variant="ghost"
                    aria-haspopup="dialog"
                    className="px-2.5 py-1 text-xs"
                    onClick={() => setRawLogFor(distinctEvents)}
                  >
                    {`View raw logs (${distinctEvents.length} event${
                      distinctEvents.length === 1 ? "" : "s"
                    })`}
                  </Button>
                ) : undefined
              }
            >
              {trace.triggering_iocs.length === 0 ? (
                <StateBlock state="empty" message="No IoCs recorded for this incident." />
              ) : (
                <div className="relative overflow-x-auto">
                  <table className="w-full border-collapse text-sm">
                    <caption className="sr-only">
                      Indicators of compromise that triggered this detection
                    </caption>
                    <thead>
                      <tr className="border-b border-line text-left">
                        {IOC_COLUMNS.map((col) => (
                          <SortableTh
                            key={col.key}
                            label={col.label}
                            sortKey={col.key}
                            sort={iocSort}
                            onToggle={(k) => setIocSort((cur) => nextSort(cur, k))}
                          />
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {iocRows.map(({ ioc, key: rowKey }) => {
                        return (
                          <Fragment key={rowKey}>
                            <tr
                              className={`border-b border-line/60 transition-colors hover:bg-surface-2 ${
                                openIocs.has(rowKey) ? "bg-surface-2" : ""
                              }`}
                            >
                              <td className="px-4 py-2.5 text-xs">
                                <EventIdButton
                                  eventId={ioc.event_id}
                                  open={openIocs.has(rowKey)}
                                  onToggle={() =>
                                    setOpenIocs((cur) => {
                                      const next = new Set(cur);
                                      if (!next.delete(rowKey)) next.add(rowKey);
                                      return next;
                                    })
                                  }
                                />
                              </td>
                              <td className="mono px-4 py-2.5 text-xs text-muted">
                                {ioc.field}
                              </td>
                              <td className="mono px-4 py-2.5 text-xs text-text">
                                {ioc.value}
                              </td>
                              <td className="mono px-4 py-2.5 text-xs text-muted">
                                {formatTimestamp(ioc.timestamp)}
                              </td>
                            </tr>
                            {openIocs.has(rowKey) && (
                              <tr className="border-b border-line/60 bg-bg-2/40">
                                <td colSpan={4} className="p-0">
                                  <EventDetailPanel eventId={ioc.event_id} />
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            <div className="flex flex-col gap-6">
              {/* Playbook citation */}
              <Panel
                label="Playbook Citation"
                className="rise"
                style={{ ["--d" as string]: "180ms" }}
              >
                <div className="flex flex-col gap-2 px-4 py-4">
                  <p className="text-sm font-semibold text-text">
                    {trace.playbook_citation.title || "—"}
                  </p>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-muted">
                    <span>§ {trace.playbook_citation.section || "—"}</span>
                    <span>page {trace.playbook_citation.page || "—"}</span>
                    {/* Retrieval provenance: proves the citation was retrieved
                        (similarity score) rather than hardcoded. */}
                    {typeof trace.playbook_citation.score === "number" && (
                      <span>
                        similarity {trace.playbook_citation.score.toFixed(2)}
                        {/* Spelled out for AT rather than a title attribute:
                            title tooltips are not keyboard reachable and are
                            inconsistently announced. */}
                        <span className="sr-only">
                          {" "}
                          (cosine similarity of the retrieved playbook chunk)
                        </span>
                      </span>
                    )}
                  </div>
                  {trace.playbook_citation.pdf_name && (
                    <a
                      href={playbookHref(trace.playbook_citation)}
                      className="mono w-fit text-xs text-accent hover:underline"
                    >
                      Open playbook at page {trace.playbook_citation.page || "—"}, passage highlighted ›
                    </a>
                  )}
                  {trace.playbook_citation.excerpt && (
                    <figure className="mt-1 border-l-2 border-accent-dim pl-3">
                      <figcaption className="panel-label mb-1">
                        Retrieved text
                      </figcaption>
                      {/* The exact chunk the citation rests on, so the claim is
                          verifiable in-page — and clicking it opens the PDF at
                          that passage, so the reader can check it at source in
                          one step. <mark> keeps the highlight semantic rather
                          than colour-only (WCAG 1.4.1), and the wrapping link
                          keeps it keyboard reachable. */}
                      <blockquote className="text-xs leading-relaxed text-muted">
                        {trace.playbook_citation.pdf_name ? (
                          <a
                            href={playbookHref(trace.playbook_citation)}
                            className="group rounded-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                          >
                            <mark className="rounded-xs bg-highlight box-decoration-clone px-1 py-0.5 text-on-highlight transition-colors group-hover:bg-highlight-strong">
                              {excerptSnippet(trace.playbook_citation.excerpt)}
                            </mark>
                            <span className="sr-only">
                              {" "}
                              — open this passage in the playbook at page{" "}
                              {trace.playbook_citation.page || "unknown"}
                            </span>
                          </a>
                        ) : (
                          <mark className="rounded-xs bg-highlight box-decoration-clone px-1 py-0.5 text-on-highlight">
                            {excerptSnippet(trace.playbook_citation.excerpt)}
                          </mark>
                        )}
                      </blockquote>
                    </figure>
                  )}
                  {trace.playbook_citation.url && (
                    <p className="mono break-all text-xs text-faint">
                      {trace.playbook_citation.url}
                    </p>
                  )}
                </div>
              </Panel>

              {/* Contextual metadata — explicitly excluded from detection */}
              <Panel
                label="Contextual Metadata"
                className="rise"
                style={{ ["--d" as string]: "240ms" }}
              >
                {hasCtx ? (
                  <div className="flex flex-col gap-3 px-4 py-4">
                    <dl className="grid grid-cols-2 gap-3">
                      <div>
                        <dt className="panel-label">Department</dt>
                        <dd className="mono mt-1 text-sm text-text">
                          {ctx.target_user_department}
                        </dd>
                      </div>
                      <div>
                        <dt className="panel-label">Seniority</dt>
                        <dd className="mono mt-1 text-sm text-text">
                          {ctx.target_user_seniority}
                        </dd>
                      </div>
                    </dl>
                    {/* Same callout as the inline event expansion: both say
                        "present in the record, excluded from detection". */}
                    <p className="context-callout rounded-[3px] px-3 py-2 text-xs leading-relaxed text-muted">
                      {ctx.note}
                    </p>
                  </div>
                ) : (
                  <div className="px-4 py-4 text-sm text-muted">
                    Contextual metadata was excluded from this response.
                  </div>
                )}
              </Panel>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
