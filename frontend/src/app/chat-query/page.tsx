"use client";

import { Fragment, useEffect, useId, useRef, useState } from "react";
import {
  ApiError,
  BASE_URL,
  queryLogs,
  type ChatMessage,
  type QueryResponse,
} from "@/lib/api";
import { PageHeader, SeverityBadge, Spinner } from "@/components/ui";
import { EventDetailPanel, EventIdButton } from "@/components/EventDetail";
import { AutoReadToggle, TextToSpeechButton } from "@/components/TextToSpeech";
import {
  ChatHistoryButton,
  ChatHistoryDialog,
  SaveChatButton,
  SaveChatDialog,
} from "@/components/ChatHistory";
import {
  deriveTitle,
  loadConversations,
  newId,
  readActiveId,
  saveConversations,
  writeActiveId,
  type Conversation,
} from "@/lib/conversations";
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
  const [conversations, setConversations] = useState<Conversation[]>([]);
  // Always holds an id, even before the conversation has any turns worth
  // saving — so the persist effect below only ever has to update-or-insert.
  const [activeId, setActiveId] = useState<string | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [savePromptOpen, setSavePromptOpen] = useState(false);
  const scrollerRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  // Restore on mount (client only -- reading localStorage during render would
  // cause an SSR/hydration mismatch). `loadConversations` also migrates the
  // old single-conversation key, so an in-progress chat survives the upgrade.
  useEffect(() => {
    const list = loadConversations(isTurn);
    const stored = readActiveId();
    const active = list.find((c) => c.id === stored) ?? list[0] ?? null;
    setConversations(list);
    setActiveId(active?.id ?? newId());
    setTurns((active?.turns ?? []) as Turn[]);
    setLoaded(true);
  }, []);

  // Persist on every change so a refresh or tab switch keeps the history. An
  // empty chat is not written: otherwise merely visiting the page would leave
  // a blank entry in the list.
  useEffect(() => {
    if (!loaded || !activeId || turns.length === 0) return;
    const now = Date.now();
    const title = deriveTitle(turns);
    setConversations((prev) => {
      const next = prev.some((c) => c.id === activeId)
        ? prev.map((c) =>
            c.id === activeId
              ? { ...c, turns, updatedAt: now, title: c.named ? c.title : title }
              : c,
          )
        : [{ id: activeId, title, createdAt: now, updatedAt: now, turns }, ...prev];
      saveConversations(next);
      return next;
    });
    writeActiveId(activeId);
  }, [turns, loaded, activeId]);

  function resumeChat(id: string) {
    const c = conversations.find((x) => x.id === id);
    if (!c) return;
    setActiveId(id);
    writeActiveId(id);
    setTurns(c.turns as Turn[]);
    setHistoryOpen(false);
    setClearNotice(`Resumed chat: ${c.title}.`);
  }

  function deleteChat(id: string) {
    const gone = conversations.find((x) => x.id === id);
    const next = conversations.filter((x) => x.id !== id);
    setConversations(next);
    saveConversations(next);
    // Deleting the chat you are reading has to move you somewhere coherent:
    // the next most recent, or a fresh empty one.
    if (id === activeId) {
      const fallback = next[0] ?? null;
      const nextId = fallback?.id ?? newId();
      setActiveId(nextId);
      writeActiveId(fallback ? nextId : null);
      setTurns((fallback?.turns ?? []) as Turn[]);
    }
    setClearNotice(`Deleted chat: ${gone?.title ?? "chat"}.`);
  }

  /** Name the current chat, then open a blank one.
   *
   * Conversations already autosave, so this is really "name and close off":
   * without a name they are all titled by their first message, which is a poor
   * way to find one later. Disabled on an empty chat. */
  function confirmSave(name: string) {
    const title = name.trim() || deriveTitle(turns);
    const next = conversations.map((c) =>
      c.id === activeId ? { ...c, title, named: true, updatedAt: Date.now() } : c,
    );
    setConversations(next);
    saveConversations(next);
    setSavePromptOpen(false);
    startNewChat();
    setClearNotice(`Saved "${title}". Started a new chat.`);
  }

  function startNewChat() {
    const id = newId();
    setActiveId(id);
    writeActiveId(null); // nothing to point at until it has turns
    setTurns([]);
    setHistoryOpen(false);
    setClearNotice("Started a new chat.");
    textareaRef.current?.focus();
  }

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
      {/* Controls live in the header card's own `right` slot rather than in a
          flex row beside it: as a sibling the card shrank to its own text and
          the buttons floated in the gutter. */}
      <PageHeader
        label="Natural Language Discovery"
        title="Chat Query"
        right={
          <div className="flex items-center gap-2">
            {/* Same store as the Admin switch, so the two cannot disagree —
                and it belongs here, where the answers it reads appear. */}
            <AutoReadToggle />
            <SaveChatButton
              onSave={() => setSavePromptOpen(true)}
              disabled={turns.length === 0}
            />
            <ChatHistoryButton
              count={conversations.length}
              onOpen={() => setHistoryOpen(true)}
            />
            {turns.length > 0 && (
              <button
                onClick={() => {
                  setTurns([]);
                  setClearNotice("Chat cleared.");
                  // The button removes itself — don't strand keyboard focus.
                  textareaRef.current?.focus();
                }}
                className="rounded-[3px] border border-line-bright bg-surface-2 px-3 py-1.5 text-xs text-muted transition-colors hover:border-accent-dim hover:text-text"
              >
                Clear chat
              </button>
            )}
          </div>
        }
      />

      {savePromptOpen && (
        <SaveChatDialog
          defaultName={deriveTitle(turns)}
          onConfirm={confirmSave}
          onCancel={() => setSavePromptOpen(false)}
        />
      )}

      {historyOpen && (
        <ChatHistoryDialog
          conversations={conversations}
          activeId={activeId}
          onResume={resumeChat}
          onDelete={deleteChat}
          onNew={startNewChat}
          onClose={() => setHistoryOpen(false)}
        />
      )}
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
                  isLatest={i === turns.length - 1}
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
          className="h-11 shrink-0 rounded-[3px] bg-accent px-5 text-sm font-semibold text-on-accent transition-[filter] hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Send
        </button>
      </form>
    </div>
  );
}

function TurnBubble({
  turn,
  queryText,
  isLatest = false,
}: {
  turn: Turn;
  queryText?: string;
  /** Only the newest answer may auto-read; replaying the whole thread would
   * be unusable. */
  isLatest?: boolean;
}) {
  const [openId, setOpenId] = useState<string | null>(null);
  const [openEventId, setOpenEventId] = useState<string | null>(null);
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
          {/* Read-aloud on the answer itself, not only on the reasoning
              trace: this is the other place the system writes prose, and it
              is where a reader arrives first. */}
          <div className="flex items-start justify-between gap-3">
            <p className="leading-relaxed text-text">
              <span className="sr-only">Response: </span>
              {data.summary}
            </p>
            <TextToSpeechButton text={data.summary} autoPlay={isLatest} />
          </div>

          {data.incidents && data.incidents.length > 0 ? (
            <div className="relative mt-3 overflow-x-auto rounded-[3px] border border-line">
              <table className="w-full border-collapse text-xs">
                <caption className="sr-only">Detected incidents</caption>
                <thead>
                  <tr className="border-b border-line text-left">
                    {["Attack Type", "Severity", "Source IP", "Target User", "Events", "Time Window"].map((h) => (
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
                  {data.incidents.slice(0, 20).map((inc, i) => {
                    const rowKey = `inc-${i}`;
                    const open = openId === rowKey;
                    const window =
                      inc.window_start && inc.window_end
                        ? `${formatTimestamp(inc.window_start)} - ${formatTimestamp(inc.window_end)}`
                        : inc.window_start
                          ? formatTimestamp(inc.window_start)
                          : "-";
                    return (
                      <Fragment key={rowKey}>
                        <tr
                          onClick={() => {
                            setOpenId(open ? null : rowKey);
                            if (open) setOpenEventId(null);
                          }}
                          className={`cursor-pointer border-b border-line/60 transition-colors hover:bg-bg-2/50 ${
                            open ? "bg-bg-2/50" : ""
                          }`}
                        >
                          <td className="px-3 py-1.5 capitalize">
                            {inc.attack_type.replace(/_/g, " ")}
                          </td>
                          <td className="px-3 py-1.5">
                            <SeverityBadge severity={inc.severity} />
                          </td>
                          <td className="mono px-3 py-1.5 text-muted">
                            {inc.source_ip ?? "\u2014"}
                          </td>
                          <td className="mono px-3 py-1.5 text-muted">
                            {inc.target_user ?? "\u2014"}
                          </td>
                          <td className="px-3 py-1.5">{inc.event_count}</td>
                          <td className="mono px-3 py-1.5 text-muted">{window}</td>
                        </tr>
                        {open && (
                          <tr className="border-b border-line/60 bg-bg-2/30">
                            <td colSpan={6} className="px-3 py-2.5">
                              {inc.detail && (
                                <p className="mb-2 text-xs text-text">{inc.detail}</p>
                              )}
                              {inc.recommended_action && (
                                <p className="mb-2 text-xs text-muted">
                                  Recommended: {inc.recommended_action.replace(/_/g, " ")}
                                </p>
                              )}
                              {inc.event_ids.length > 0 && (
                                <>
                                  <p className="mb-1 text-[0.625rem] text-faint">
                                    Constituent events ({inc.event_ids.length}):
                                  </p>
                                  <div className="flex flex-wrap gap-1">
                                    {inc.event_ids.slice(0, 20).map((eid) => (
                                      <EventIdButton
                                        key={eid}
                                        eventId={eid}
                                        open={openEventId === eid}
                                        onToggle={() =>
                                          setOpenEventId(openEventId === eid ? null : eid)
                                        }
                                      />
                                    ))}
                                    {inc.event_ids.length > 20 && (
                                      <span className="text-[0.625rem] text-faint">
                                        +{inc.event_ids.length - 20} more
                                      </span>
                                    )}
                                  </div>
                                  {openEventId &&
                                    inc.event_ids.includes(openEventId) && (
                                      <div className="mt-2">
                                        <EventDetailPanel eventId={openEventId} />
                                      </div>
                                    )}
                                </>
                              )}
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
              {data.incidents.length > 20 && (
                <p className="px-3 py-1.5 text-[0.625rem] text-faint">
                  +{data.incidents.length - 20} more incidents
                </p>
              )}
            </div>
          ) : data.matched_events.length === 0 ? (
            <p className="mt-2 text-xs text-muted">
              No matching events were identified for this query.
            </p>
          ) : (
            <div className="relative mt-3 overflow-x-auto rounded-[3px] border border-line">
              <table className="w-full border-collapse text-xs">
                <caption className="sr-only">
                  {queryText
                    ? `Log events matching "${queryText.slice(0, 80)}"` 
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
