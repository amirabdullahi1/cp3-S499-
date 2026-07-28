"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Fragment, useEffect, useState } from "react";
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
  ConfidenceMeter,
  Panel,
  StateBlock,
} from "@/components/ui";
import { EventDetailPanel, EventIdButton } from "@/components/EventDetail";
import { formatTimestamp } from "@/lib/format";

/** First sentence (or 180 chars) of the retrieved chunk — enough to verify the
 * citation without dumping a whole page of playbook into the panel. */
function excerptSnippet(text: string): string {
  const clean = text.replace(/\s+/g, " ").trim();
  const stop = clean.indexOf(". ");
  const cut = stop > 60 ? stop + 1 : Math.min(clean.length, 180);
  return clean.slice(0, cut) + (cut < clean.length ? "…" : "");
}

/** Deep link into the served playbook PDF.
 *
 * `#page=` is honoured by every viewer including Chrome's built-in one.
 * `&search=` is honoured by PDF.js and Acrobat, which then highlight the
 * phrase in the page; Chrome ignores the parameter and simply lands on the
 * right page, so adding it can only improve the result. Absolute via BASE_URL:
 * there is no /api rewrite, so a relative URL would resolve against the Next
 * server and 404. */
function playbookHref(c: {
  pdf_name?: string | null;
  page?: number | null;
  excerpt?: string | null;
}): string {
  const base = `${BASE_URL}/api/playbooks/${encodeURIComponent((c.pdf_name ?? "") + ".pdf")}`;
  const frag: string[] = [];
  if (c.page) frag.push(`page=${c.page}`);
  if (c.excerpt) {
    // A short, distinctive phrase matches more reliably than a long one.
    const phrase = c.excerpt.replace(/\s+/g, " ").trim().split(" ").slice(0, 8).join(" ");
    if (phrase) frag.push(`search=${encodeURIComponent(phrase)}`);
  }
  return frag.length ? `${base}#${frag.join("&")}` : base;
}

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
  const [openIoc, setOpenIoc] = useState<string | null>(null);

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

  const ctx = trace?.contextual_metadata;
  const hasCtx = ctx && "target_user_department" in ctx;

  return (
    <div className="flex flex-col gap-6">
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
                  <h1 className="mono text-2xl font-extrabold tracking-tight text-text">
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
            className="rise"
            style={{ ["--d" as string]: "60ms" }}
          >
            <p className="px-4 py-4 text-[0.95rem] leading-relaxed text-text">
              {trace.plain_language_summary}
            </p>
          </Panel>

          <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr]">
            {/* Triggering IoCs */}
            <Panel
              label={`Triggering IoCs (${trace.triggering_iocs.length})`}
              className="rise"
              style={{ ["--d" as string]: "120ms" }}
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
                        {["Event ID", "Field", "Value", "Timestamp"].map((h) => (
                          <th
                            key={h}
                            scope="col"
                            className="px-4 py-2.5 col-head"
                          >
                            {h}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {trace.triggering_iocs.map((ioc, i) => {
                        const rowKey = `${ioc.event_id}-${i}`;
                        const open = openIoc === rowKey;
                        return (
                          <Fragment key={rowKey}>
                            <tr
                              className={`border-b border-line/60 transition-colors hover:bg-surface-2 ${
                                open ? "bg-surface-2" : ""
                              }`}
                            >
                              <td className="px-4 py-2.5 text-xs">
                                <EventIdButton
                                  eventId={ioc.event_id}
                                  open={open}
                                  onToggle={() => setOpenIoc(open ? null : rowKey)}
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
                            {open && (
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
                      <span title="Cosine similarity of the retrieved playbook chunk">
                        similarity {trace.playbook_citation.score.toFixed(2)}
                      </span>
                    )}
                  </div>
                  {trace.playbook_citation.pdf_name && (
                    <a
                      href={playbookHref(trace.playbook_citation)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mono w-fit text-xs text-accent hover:underline"
                    >
                      Open playbook at page {trace.playbook_citation.page || "—"} ›
                    </a>
                  )}
                  {trace.playbook_citation.excerpt && (
                    <figure className="mt-1 border-l-2 border-accent-dim pl-3">
                      <figcaption className="panel-label mb-1">
                        Retrieved text
                      </figcaption>
                      {/* The exact chunk the citation rests on, so the claim is
                          verifiable in-page. <mark> carries the highlight
                          semantically, not by colour alone (WCAG 1.4.1). */}
                      <blockquote className="text-xs leading-relaxed text-muted">
                        <mark className="bg-transparent text-text underline decoration-accent-dim decoration-2 underline-offset-2">
                          {excerptSnippet(trace.playbook_citation.excerpt)}
                        </mark>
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
                    <p
                      className="rounded-[3px] border px-3 py-2 text-xs leading-relaxed text-muted"
                      style={{
                        borderColor:
                          "color-mix(in oklab, var(--color-low) 35%, transparent)",
                        background:
                          "color-mix(in oklab, var(--color-low) 8%, transparent)",
                      }}
                    >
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
