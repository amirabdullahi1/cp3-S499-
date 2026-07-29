"use client";

import type { MouseEvent as ReactMouseEvent } from "react";
import { useCallback, useEffect, useId, useRef } from "react";
import { createPortal } from "react-dom";
import { Button, Input } from "@/components/ui";
import { relativeTime, type Conversation } from "@/lib/conversations";

/** Checkpoint the current conversation and begin a fresh one. */
export function SaveChatButton({
  onSave,
  disabled,
}: {
  onSave: () => void;
  disabled: boolean;
}) {
  return (
    <Button
      variant="ghost"
      disabled={disabled}
      aria-label="Save this chat and start a new one"
      className="flex shrink-0 items-center gap-2 px-2.5 py-1.5 text-xs disabled:opacity-40"
      onClick={onSave}
    >
      <svg viewBox="0 0 16 16" width={14} height={14} fill="currentColor" aria-hidden>
        {/* floppy: save */}
        <path d="M2.5 1.5h8.7L14.5 4.8v9.7a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1v-12a1 1 0 0 1 1-1m1.5 1.5v3.5h6V3zm-.5 6v5h9v-5z" />
      </svg>
      Save
    </Button>
  );
}

/**
 * Name the chat before closing it off.
 *
 * Pre-filled with the derived title so confirming is one keystroke, but
 * editable — without a name every conversation is titled by its first message,
 * which is a poor way to pick one out of a list later.
 */
export function SaveChatDialog({
  defaultName,
  onConfirm,
  onCancel,
}: {
  defaultName: string;
  onConfirm: (name: string) => void;
  onCancel: () => void;
}) {
  const labelId = useId();
  const fieldId = `${labelId}-name`;

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    // Queried rather than held on a ref: `Input` is a plain function component
    // that does not forward refs, and changing a shared primitive for one
    // dialog is not worth it.
    const el = document.getElementById(fieldId) as HTMLInputElement | null;
    el?.focus();
    el?.select();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onCancel();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      previous?.focus?.();
    };
  }, [onCancel, fieldId]);

  if (typeof document === "undefined") return null;

  return createPortal(
    <div
      className="fixed inset-0 z-[80] flex items-center justify-center bg-bg/85 p-4 backdrop-blur-sm"
      onMouseDown={(e) => e.target === e.currentTarget && onCancel()}
    >
      <form
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelId}
        onSubmit={(e) => {
          e.preventDefault();
          const value = new FormData(e.currentTarget).get("name");
          onConfirm(typeof value === "string" ? value : defaultName);
        }}
        className="flex w-full max-w-md flex-col gap-3 rounded-[3px] border border-line-bright bg-surface p-4 shadow-2xl"
      >
        <h2 id={labelId} className="panel-title">
          Name this chat
        </h2>
        <label htmlFor={fieldId} className="field-label">
          Chat name
        </label>
        <Input
          id={fieldId}
          name="name"
          defaultValue={defaultName}
          maxLength={80}
          placeholder="e.g. Brute force triage"
        />
        <div className="flex justify-end gap-2">
          <Button variant="ghost" type="button" className="px-3 py-1.5 text-xs" onClick={onCancel}>
            Cancel
          </Button>
          <Button type="submit" className="px-3 py-1.5 text-xs">
            Save and start new
          </Button>
        </div>
      </form>
    </div>,
    document.body,
  );
}

/** Trigger for the saved-chat list. Its own component so the chat header keeps
 * one control and the dialog owns everything else. */
export function ChatHistoryButton({
  count,
  onOpen,
}: {
  count: number;
  onOpen: () => void;
}) {
  return (
    <Button
      variant="ghost"
      aria-haspopup="dialog"
      aria-label={`Saved chats (${count})`}
      className="flex shrink-0 items-center gap-2 px-2.5 py-1.5 text-xs"
      onClick={onOpen}
    >
      <svg viewBox="0 0 16 16" width={14} height={14} fill="currentColor" aria-hidden>
        {/* clock-with-arrow: history */}
        <path d="M8 1.5a6.5 6.5 0 1 0 6.28 8.16l-1.45-.38A5 5 0 1 1 8 3v2.2l3-2.6-3-2.6z" />
        <path d="M7.25 5h1.5v3.2l2.2 1.3-.75 1.3-2.95-1.75z" />
      </svg>
      History
      <span className="mono tabular-nums opacity-70">{count}</span>
    </Button>
  );
}

/**
 * Saved conversations: resume one, delete one, or start a new chat.
 *
 * Portalled to <body> — the trigger sits inside the chat column, which is a
 * height-constrained flex layout that would clip a dialog rendered in place.
 */
export function ChatHistoryDialog({
  conversations,
  activeId,
  onResume,
  onDelete,
  onNew,
  onClose,
}: {
  conversations: Conversation[];
  activeId: string | null;
  onResume: (id: string) => void;
  onDelete: (id: string) => void;
  onNew: () => void;
  onClose: () => void;
}) {
  const dialogRef = useRef<HTMLDivElement | null>(null);

  // Esc closes, focus starts inside and returns to the trigger, and Tab stays
  // within the dialog while it is open.
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    dialogRef.current?.querySelector<HTMLElement>("button")?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key !== "Tab" || !dialogRef.current) return;
      const f = dialogRef.current.querySelectorAll<HTMLElement>(
        'button, [href], [tabindex]:not([tabindex="-1"])',
      );
      if (!f.length) return;
      const first = f[0];
      const last = f[f.length - 1];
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

  return createPortal(
    <div
      className="fixed inset-0 z-[80] flex items-center justify-center bg-bg/85 p-4 backdrop-blur-sm"
      onMouseDown={onBackdrop}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label="Saved chats"
        className="flex max-h-[80vh] w-full max-w-lg flex-col rounded-[3px] border border-line-bright bg-surface shadow-2xl"
      >
        <header className="flex items-center justify-between gap-3 border-b border-line-bright px-4 py-2.5">
          <h2 className="panel-title">Saved chats</h2>
          <div className="flex items-center gap-2">
            <Button className="px-2.5 py-1 text-xs" onClick={onNew}>
              New chat
            </Button>
            <Button variant="ghost" className="px-2.5 py-1 text-xs" onClick={onClose}>
              Close
            </Button>
          </div>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain">
          {conversations.length === 0 ? (
            <p className="px-4 py-8 text-center text-sm text-muted">
              No saved chats yet. Ask something and it will appear here.
            </p>
          ) : (
            <ul>
              {conversations.map((c) => {
                const active = c.id === activeId;
                return (
                  <li
                    key={c.id}
                    className={`flex items-center gap-2 border-b border-line/60 px-2 py-1.5 ${
                      active ? "bg-surface-2" : ""
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => onResume(c.id)}
                      aria-current={active ? "true" : undefined}
                      className="flex min-w-0 flex-1 flex-col items-start gap-0.5 rounded-[2px] px-2 py-1.5 text-left transition-colors hover:bg-surface-2"
                    >
                      <span className="w-full truncate text-sm text-text">{c.title}</span>
                      <span className="mono text-[0.6875rem] text-faint">
                        {relativeTime(c.updatedAt)} · {c.turns.length} message
                        {c.turns.length === 1 ? "" : "s"}
                        {active ? " · current" : ""}
                      </span>
                    </button>
                    <Button
                      variant="ghost"
                      aria-label={`Delete chat: ${c.title}`}
                      className="shrink-0 px-2.5 py-1.5 text-xs"
                      onClick={() => onDelete(c.id)}
                    >
                      Delete
                    </Button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <p className="border-t border-line px-4 py-2 text-[0.6875rem] leading-snug text-faint">
          Saved in this browser only — the console has no accounts, so chats do
          not follow you to another machine.
        </p>
      </div>
    </div>,
    document.body,
  );
}
