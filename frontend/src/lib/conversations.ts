/**
 * Saved chat conversations.
 *
 * Storage is `localStorage`, which is where the single-conversation history
 * already lived. That is a deliberate limit worth being clear about: these are
 * **this browser's** conversations, not a user's. The app has no auth, and
 * `/api/query` is stateless — it takes a `history` array per request and
 * stores nothing — so there is no server-side identity to attach them to.
 * Clearing site data or moving machine loses them.
 */

export type Conversation = {
  id: string;
  title: string;
  createdAt: number;
  updatedAt: number;
  /** Opaque here: the chat page owns the turn shape and validates it. */
  turns: unknown[];
  /** True once the user has named it. Autosave must then stop re-deriving the
   * title from the first message, or their name is silently overwritten on
   * the next reply. */
  named?: boolean;
};

export const CONVERSATIONS_KEY = "aciro.chat-query.conversations";
export const ACTIVE_KEY = "aciro.chat-query.active";
/** The pre-existing single-conversation key, migrated on first load. */
export const LEGACY_TURNS_KEY = "aciro.chat-query.turns";

/**
 * Budgets. A single answer carries its whole matched-events table, so a busy
 * session reaches megabytes quickly, and `localStorage` throws
 * QuotaExceededError on write — which would surface mid-query, right when the
 * user is least able to do anything about it. Oldest conversations are dropped
 * before that can happen.
 */
export const MAX_CONVERSATIONS = 25;
export const MAX_BYTES = 2_000_000;

export function newId(): string {
  return typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `c-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

/** First thing the user actually asked, which is what they will recognise the
 * conversation by. Falls back for a conversation that only holds an error. */
export function deriveTitle(turns: unknown[]): string {
  for (const t of turns) {
    const turn = t as { role?: unknown; text?: unknown };
    if (turn?.role === "user" && typeof turn.text === "string" && turn.text.trim()) {
      const clean = turn.text.replace(/\s+/g, " ").trim();
      return clean.length > 60 ? `${clean.slice(0, 59)}…` : clean;
    }
  }
  return "Untitled chat";
}

export function newConversation(turns: unknown[] = []): Conversation {
  const now = Date.now();
  return { id: newId(), title: deriveTitle(turns), createdAt: now, updatedAt: now, turns };
}

function isConversation(v: unknown): v is Conversation {
  if (!v || typeof v !== "object") return false;
  const c = v as Record<string, unknown>;
  return (
    typeof c.id === "string" &&
    typeof c.title === "string" &&
    typeof c.createdAt === "number" &&
    typeof c.updatedAt === "number" &&
    Array.isArray(c.turns)
  );
}

/**
 * Drop oldest-first until both budgets are met.
 *
 * Returns the kept list plus how many were dropped, so the caller can say so
 * rather than letting history silently disappear.
 */
export function prune(list: Conversation[]): { kept: Conversation[]; dropped: number } {
  const sorted = [...list].sort((a, b) => b.updatedAt - a.updatedAt);
  let kept = sorted.slice(0, MAX_CONVERSATIONS);
  while (kept.length > 1 && JSON.stringify(kept).length > MAX_BYTES) kept = kept.slice(0, -1);
  return { kept, dropped: list.length - kept.length };
}

/**
 * Load, migrating the old single-conversation key on first run so a chat in
 * progress is not thrown away by the upgrade.
 *
 * `validateTurn` is injected rather than imported: the turn shape belongs to
 * the chat page, and restored history is untrusted — a stale or hand-edited
 * entry must not be able to crash the render.
 */
export function loadConversations(
  validateTurn: (t: unknown) => boolean,
): Conversation[] {
  try {
    const raw = localStorage.getItem(CONVERSATIONS_KEY);
    if (raw) {
      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed
        .filter(isConversation)
        .map((c) => ({ ...c, turns: c.turns.filter(validateTurn) }))
        .sort((a, b) => b.updatedAt - a.updatedAt);
    }
    const legacy = localStorage.getItem(LEGACY_TURNS_KEY);
    if (legacy) {
      const parsed: unknown = JSON.parse(legacy);
      if (Array.isArray(parsed)) {
        const turns = parsed.filter(validateTurn);
        if (turns.length) return [newConversation(turns)];
      }
    }
  } catch {
    // corrupt or unavailable storage — start empty rather than crash
  }
  return [];
}

export function saveConversations(list: Conversation[]): { dropped: number } {
  const { kept, dropped } = prune(list);
  try {
    localStorage.setItem(CONVERSATIONS_KEY, JSON.stringify(kept));
    // The migration is only complete once the new shape has been written.
    localStorage.removeItem(LEGACY_TURNS_KEY);
  } catch {
    // storage full/unavailable — non-fatal, the chat just will not persist
  }
  return { dropped };
}

export function readActiveId(): string | null {
  try {
    return localStorage.getItem(ACTIVE_KEY);
  } catch {
    return null;
  }
}

export function writeActiveId(id: string | null): void {
  try {
    if (id) localStorage.setItem(ACTIVE_KEY, id);
    else localStorage.removeItem(ACTIVE_KEY);
  } catch {
    /* non-fatal */
  }
}

/** Compact relative age for the list ("just now", "4h ago", "2d ago"). */
export function relativeTime(ts: number, now: number = Date.now()): string {
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}
