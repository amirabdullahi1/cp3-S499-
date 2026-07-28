"use client";

import { Fragment, useEffect, useId, useRef, useState } from "react";
import {
  ApiError,
  BASE_URL,
  queryLogs,
  type ChatMessage,
  type QueryResponse,
} from "@/lib/api";
import { PageHeader, Spinner } from "@/components/ui";
import { EventDetailPanel, EventIdButton } from "@/components/EventDetail";
import { formatTimestamp, toolLabel } from "@/lib/format";

type Turn =
  | { role: "user"; text: string }
  | { role: "system"; data: QueryResponse }
  | { role: "error"; text: string };

const EXAMPLES = [
  "Show failed logins for user u0012",
  "Brute force attempts from external IPs",
  "File downloads to external destinations",
  "Privilege escalation via sudo",
];

const STORAGE_KEY = "aciro.chat-query.turns";

/** Link into the in-app PDF.js viewer so the cited passage is highlighted --
 * Chrome's built-in PDF viewer ignores #search=. The PDF url stays absolute
 * (BASE_URL): there is no /api rewrite, so a relative one would hit Next. */
function playbookViewerHref(
  pdfName: string,
  page: number | null | undefined,
  section: string | null | undefined,
): string {
  const pdf = `${BASE_URL}/api/playbooks/${encodeURIComponent(pdfName + ".pdf")}`;
  const q = new URLSearchParams({ file: pdf });
  if (page) q.set("page", String(page));
  // The chat response carries the section label rather than the chunk text;
  // it is still a distinctive phrase to highlight on the page.
  if (section) q.set("search", section.replace(/\s*\(p\.\s*\d+\)\s*$/i, "").trim());
  return `/playbook?${q.toString()}`;
}

// Restored history is untrusted: a stale or hand-edited entry must not be
// able to crash the render, so every turn is shape-checked on load.
function isTurn(t: unknown): t is Turn {
  if (!t || typeof t !== "object") return false;
  const turn = t as Record<string, unknown>;
  if (turn.role === "user" || turn.role === "error") {
    return typeof turn.text === "string";
  }
  if (turn.role === "system") {
    const data = turn.data as Record<string, unknown> | undefined;
    if (!data || typeof data.summary !== "string" || !Array.isArray(data.matched_events)) {
      return false;
    }
    // The table dereferences ev.event_id/timestamp/source_ip/user_id, so every
    // element must be an object — a corrupt [null] array would crash the render.
    return data.matched_events.every(
      (ev) => ev && typeof ev === "object" && typeof (ev as Record<string, unknown>).event_id === "string",
    );
  }
  return false;
}

export default function ChatQueryPage() {
  const [turns, setTurns] = useState<Turn[]>([]);
  const [input, setInput] = useState("");
  const [pending, setPending] = useState(false);
  const [validation, setValidation] = useState<string | null>(null);
  const [clearNotice, setClearNotice] = useState("");
  const validationId = useId();
  // Gate persistence until the initial load has run, so the empty first render
  // does not overwrite a saved conversation before we read it back.
  const [loaded, setLoaded] = useState(false);
  const scrollerRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  // Restore the conversation on mount (client only -- reading localStorage
  // during render would cause an SSR/hydration mismatch).
  useEffect(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed: unknown = JSON.parse(raw);
        if (Array.isArray(parsed)) setTurns(parsed.filter(isTurn));
      }
    } catch {
      // ignore corrupt/unavailable storage; start with an empty chat
    }
    setLoaded(true);
  }, []);

  // Persist on every change so a refresh or tab switch keeps the history.
  useEffect(() => {
    if (!loaded) return;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(turns));
    } catch {
      // storage full/unavailable -- non-fatal, the chat just won't persist
    }
  }, [turns, loaded]);

  useEffect(() => {
    scrollerRef.current?.scrollTo({
      top: scrollerRef.current.scrollHeight,
      behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches
        ? "auto"
        : "smooth",
    });
  }, [turns, pending]);

  async function send(text: string) {
    const q = text.trim();
    if (pending) return;
    if (!q) {
      setValidation("Enter a query before sending.");
      return;
    }
    setValidation(null);
    setClearNotice("");
    setInput("");
    // Build conversation history from prior turns for multi-turn context.
    const history: ChatMessage[] = turns.flatMap((t): ChatMessage[] => {
      if (t.role === "user") return [{ role: "user", content: t.text }];
      if (t.role === "system") return [{ role: "assistant", content: t.data.summary }];
      return [];
    });
    setTurns((t) => [...t, { role: "user", text: q }]);
    setPending(true);
    // Example chips unmount on first send — keep keyboard focus in the flow.
    textareaRef.current?.focus();
    try {
      const data = await queryLogs(q, history);
      setTurns((t) => [...t, { role: "system", data }]);
    } catch (e) {
      // Keep the failed query in the composer so retrying is one keypress.
      setInput((cur) => cur || q);
      setTurns((t) => [
        ...t,
        {
          role: "error",
          text: e instanceof ApiError ? e.message : "Query failed.",
        },
      ]);
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex h-[calc(100dvh-13rem)] min-h-112 flex-col gap-4">
      <div className="flex items-start justify-between gap-4">
        <PageHeader label="Natural Language Discovery" title="Chat Query" />
        {turns.length > 0 && (
          <button
            onClick={() => {
              setTurns([]);
              setClearNotice("Chat cleared.");
              // The button removes itself — don't strand keyboard focus.
              textareaRef.current?.focus();
            }}
            className="mt-1 shrink-0 rounded-[3px] border border-line-bright bg-surface-2 px-3 py-1.5 text-xs text-muted transition-colors hover:border-accent-dim hover:text-text"
          >
            Clear chat
          </button>
        )}
      </div>
      <span role="status" className="sr-only">
        {clearNotice}
      </span>

      <div
        className="rise panel flex-1 overflow-hidden"
        style={{ ["--d" as string]: "60ms" }}
      >
       <div ref={scrollerRef} className="h-full overflow-y-auto px-4 py-5">
        {turns.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-5 text-center">
            <div className="max-w-md">
              <p className="text-sm font-semibold text-text">
                Ask the log corpus in plain English
              </p>
              <p className="mt-1.5 text-sm text-muted">
                Queries are matched against the log corpus and cited against the
                uploaded playbooks. Set an LLM endpoint in Admin for generated
                summaries. Try one of these:
              </p>
            </div>
            <div className="flex flex-wrap justify-center gap-2">
              {EXAMPLES.map((ex) => (
                <button
                  key={ex}
                  onClick={() => send(ex)}
                  className="rounded-[3px] border border-line-bright bg-surface-2 px-3 py-1.5 text-xs text-muted transition-colors hover:border-accent-dim hover:text-text"
                >
                  {ex}
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div role="log" aria-label="Conversation" className="flex flex-col gap-4">
            {turns.map((turn, i) => {
              const prev = turns[i - 1];
              return (
                <TurnBubble
                  key={i}
                  turn={turn}
                  queryText={prev?.role === "user" ? prev.text : undefined}
                />
              );
            })}
            {pending && (
              <div className="flex items-center gap-2 text-sm text-muted">
                <Spinner className="h-4 w-4" /> retrieving…
              </div>
            )}
          </div>
        )}
       </div>
      </div>

      {validation && (
        <p
          id={validationId}
          role="alert"
          className="-mb-2 text-xs font-medium"
          style={{ color: "var(--color-critical)" }}
        >
          {validation}
        </p>
      )}
      <form
        className="rise flex items-end gap-2"
        style={{ ["--d" as string]: "120ms" }}
        onSubmit={(e) => {
          e.preventDefault();
          send(input);
        }}
      >
        <textarea
          ref={textareaRef}
          value={input}
          onChange={(e) => {
            setInput(e.target.value);
            if (validation) setValidation(null);
          }}
          aria-describedby={validation ? validationId : undefined}
          onKeyDown={(e) => {
            // isComposing: don't submit mid-IME-composition (e.g. CJK input).
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              send(input);
            }
          }}
          rows={1}
          placeholder="Enter query…  (Enter to send, Shift+Enter for newline)"
          aria-label="Query the log corpus"
          className="max-h-40 min-h-11 flex-1 resize-none rounded-[3px] border border-line bg-bg-2 px-3.5 py-3 text-sm text-text outline-none transition-colors focus:border-accent-dim"
        />
        <button
          type="submit"
          disabled={pending || !input.trim()}
          className="h-11 shrink-0 rounded-[3px] bg-accent px-5 text-sm font-semibold text-bg transition-[filter] hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Send
        </button>
      </form>
    </div>
  );
}

function TurnBubble({ turn, queryText }: { turn: Turn; queryText?: string }) {
  const [openId, setOpenId] = useState<string | null>(null);
  const [traceOpen, setTraceOpen] = useState(false);

  if (turn.role === "user") {
    return (
      <div className="flex justify-end">
        <div className="max-w-[80%] rounded-[4px] rounded-tr-none border border-accent-dim bg-[color-mix(in_oklab,var(--color-accent)_12%,transparent)] px-3.5 py-2.5 text-sm text-text">
          <span className="sr-only">You said: </span>
          {turn.text}
        </div>
      </div>
    );
  }

  if (turn.role === "error") {
    return (
      <div className="flex justify-start">
        <div
          className="max-w-[80%] rounded-[4px] rounded-tl-none border px-3.5 py-2.5 text-sm"
          style={{
            borderColor: "color-mix(in oklab, var(--color-critical) 45%, transparent)",
            background: "color-mix(in oklab, var(--color-critical) 10%, transparent)",
            color: "var(--color-critical)",
          }}
        >
          <span className="sr-only">Error: </span>
          {turn.text}
        </div>
      </div>
    );
  }

  const { data } = turn;
  return (
    <>
      <div className="flex justify-start">
        <div className="max-w-[88%] rounded-[4px] rounded-tl-none border border-line bg-surface-2 px-3.5 py-3 text-sm">
          <p className="leading-relaxed text-text">
            <span className="sr-only">Response: </span>
            {data.summary}
          </p>

          {data.matched_events.length === 0 && (
            <p className="mt-2 text-xs text-muted">
              No matching events were identified for this query.
            </p>
          )}

          {data.matched_events.length > 0 && (
            <div className="relative mt-3 overflow-x-auto rounded-[3px] border border-line">
              <table className="w-full border-collapse text-xs">
                <caption className="sr-only">
                  {queryText
                    ? `Log events matching “${queryText.slice(0, 80)}”`
                    : "Log events matching this query"}
                </caption>
                <thead>
                  <tr className="border-b border-line text-left">
                    {["Event ID", "Timestamp", "Source IP", "User"].map((h) => (
                      <th
                        key={h}
                        scope="col"
                        className="px-3 py-2 col-head text-[0.5625rem]"
                      >
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.matched_events.slice(0, 12).map((ev, i) => {
                    const rowKey = `${ev.event_id}-${i}`;
                    const open = openId === rowKey;
                    return (
                      <Fragment key={rowKey}>
                        <tr
                          className={`border-b border-line/60 transition-colors hover:bg-bg-2/50 ${
                            open ? "bg-bg-2/50" : ""
                          }`}
                        >
                          <td className="px-3 py-1.5">
                            <EventIdButton
                              eventId={ev.event_id}
                              open={open}
                              onToggle={() => setOpenId(open ? null : rowKey)}
                            />
                          </td>
                          <td className="mono px-3 py-1.5 text-muted">
                            {formatTimestamp(ev.timestamp)}
                          </td>
                          <td className="mono px-3 py-1.5 text-muted">{ev.source_ip}</td>
                          <td className="mono px-3 py-1.5 text-muted">{ev.user_id}</td>
                        </tr>
                        {open && (
                          <tr className="border-b border-line/60 bg-bg-2/30">
                            <td colSpan={4} className="p-0">
                              <EventDetailPanel eventId={ev.event_id} />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
              {data.matched_events.length > 12 && (
                <p className="px-3 py-1.5 text-[0.625rem] text-faint">
                  +{data.matched_events.length - 12} more events
                </p>
              )}
            </div>
          )}

          {Array.isArray(data.chain) &&
            (() => {
              const steps = data.chain.filter(
                (s) => s && typeof s.description === "string",
              );
              if (steps.length === 0) return null;
              return (
                <div className="mt-3 rounded-[3px] border border-line px-3 py-2.5">
                  <p className="panel-label mb-1.5">Reasoning Chain</p>
                  <ol role="list" className="flex flex-col gap-1.5">
                    {steps.map((s, i) => (
                      <li key={i} className="flex gap-2 text-xs leading-relaxed">
                        <span className="mono shrink-0 font-semibold text-accent">
                          {i + 1}.
                        </span>
                        <span className="text-text">
                          {s.description}
                          {Array.isArray(s.event_ids) && s.event_ids.length > 0 && (
                            <span className="mono text-muted">
                              {" "}
                              [{s.event_ids.join(", ")}]
                            </span>
                          )}
                        </span>
                      </li>
                    ))}
                  </ol>
                </div>
              );
            })()}

          {data.playbook_section ? (
            <p className="mt-2.5 flex items-center gap-1.5 text-xs text-muted">
              <span className="panel-label">Playbook</span>
              {/* Deep-link into the served PDF at the cited page. Absolute via
                  BASE_URL: there is no /api rewrite, so a relative URL would
                  resolve against the Next server and 404. */}
              {data.playbook_pdf_name ? (
                <a
                  href={playbookViewerHref(
                    data.playbook_pdf_name,
                    data.playbook_page,
                    data.playbook_section,
                  )}
                  className="text-text underline decoration-dotted hover:decoration-solid"
                >
                  {data.playbook_section}
                </a>
              ) : (
                <span className="text-text">{data.playbook_section}</span>
              )}
            </p>
          ) : (
            <p className="mt-2.5 flex items-center gap-1.5 text-xs text-muted">
              <span className="panel-label">Playbook</span>
              <span>No matching playbook section found.</span>
            </p>
          )}
        </div>
      </div>

      {typeof data.total_elapsed_ms === "number" && (
        <div className="flex justify-start">
          <div className="max-w-[88%] text-sm">
            <button
              type="button"
              onClick={() => setTraceOpen((o) => !o)}
              aria-expanded={traceOpen}
              className="inline-flex items-center gap-1.5 leading-relaxed text-text"
            >
              <span
                aria-hidden
                className="inline-block text-[0.7em] text-faint transition-transform duration-200"
                style={{ transform: traceOpen ? "rotate(90deg)" : "rotate(0deg)" }}
              >
                ▶
              </span>
              Responded in ~{Math.round(data.total_elapsed_ms)} ms
            </button>

            {traceOpen &&
              data.tool_trace?.map((t, i) => (
                <p key={i} className="mt-2 text-xs text-muted">
                  {toolLabel(t.tool)} ~{Math.round(t.elapsed_ms ?? 0)} ms
                </p>
              ))}
          </div>
        </div>
      )}
    </>
  );
}
