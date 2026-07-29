"use client";

import { useCallback, useRef, useSyncExternalStore } from "react";
import {
  applyTheme,
  DEFAULT_THEME,
  readChoice,
  writeChoice,
  type ThemeChoice,
} from "@/lib/theme";

/**
 * One module-level store, so the Navbar toggle and the Admin appearance
 * control are the same state rather than two copies that can disagree.
 *
 * Deliberately NOT part of the Admin panel's system-config payload: that saves
 * to the backend and applies to everyone, whereas a colour theme is a personal
 * accessibility preference. It applies on change and never waits for a Save.
 */
let choice: ThemeChoice | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): ThemeChoice {
  choice ??= readChoice();
  return choice;
}

/** The server cannot know the stored choice; the inline boot script has
 * already painted the right polarity, and this reconciles after hydration. */
const getServerSnapshot = (): ThemeChoice => DEFAULT_THEME;

export function setThemeChoice(next: ThemeChoice) {
  choice = next;
  writeChoice(next);
  applyTheme(next);
  emit();
}

/** The polarity in force, for the few components that must branch in JS
 * rather than CSS (the WebGL backdrop). */
export function useResolvedTheme(): ThemeChoice {
  return useThemeChoice();
}

export function useThemeChoice() {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

const OPTIONS: { value: ThemeChoice; label: string; icon: React.ReactNode }[] = [
  {
    value: "light",
    label: "Light",
    icon: (
      <path d="M8 4.5A3.5 3.5 0 1 0 8 11.5 3.5 3.5 0 0 0 8 4.5m0 1.5a2 2 0 1 1 0 4 2 2 0 0 1 0-4M7.25 0h1.5v2.5h-1.5zm0 13.5h1.5V16h-1.5zM16 7.25v1.5h-2.5v-1.5zM2.5 7.25v1.5H0v-1.5zm10.81-5.62 1.06 1.06-1.77 1.77-1.06-1.06zM3.4 11.54l1.06 1.06-1.77 1.77-1.06-1.06zm9.91 2.83-1.77-1.77 1.06-1.06 1.77 1.77zM4.46 3.4 2.69 1.63 1.63 2.69 3.4 4.46z" />
    ),
  },
  {
    value: "dark",
    label: "Dark",
    icon: (
      <path d="M6.2 1.4a6.6 6.6 0 1 0 8.4 8.4A5.6 5.6 0 0 1 6.2 1.4" />
    ),
  },
];

/**
 * Light/dark control. Dark is the default; light is opt-in and remembered.
 *
 * A radiogroup rather than a bare switch so both states are named and visible
 * — "the other one" is exactly the thing a user who cannot read the current
 * polarity should not have to infer. Roving tabindex keeps it a single tab
 * stop with arrow keys inside, per the WAI-ARIA radiogroup pattern.
 */
export function ThemeToggle({ showLabels = false }: { showLabels?: boolean }) {
  const current = useThemeChoice();
  const groupRef = useRef<HTMLDivElement | null>(null);

  const onKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      const step =
        e.key === "ArrowRight" || e.key === "ArrowDown"
          ? 1
          : e.key === "ArrowLeft" || e.key === "ArrowUp"
            ? -1
            : 0;
      if (!step) return;
      e.preventDefault();
      const i = OPTIONS.findIndex((o) => o.value === current);
      const next = OPTIONS[(i + step + OPTIONS.length) % OPTIONS.length];
      setThemeChoice(next.value);
      groupRef.current
        ?.querySelector<HTMLElement>(`[data-choice="${next.value}"]`)
        ?.focus();
    },
    [current],
  );

  return (
    <div
      ref={groupRef}
      role="radiogroup"
      aria-label="Colour theme"
      onKeyDown={onKeyDown}
      className="flex items-center gap-0.5 rounded-[3px] border border-line p-0.5"
    >
      {OPTIONS.map((o) => {
        const active = current === o.value;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            data-choice={o.value}
            aria-checked={active}
            tabIndex={active ? 0 : -1}
            onClick={() => setThemeChoice(o.value)}
            className={`flex h-6 min-w-6 items-center gap-1.5 rounded-[2px] px-1.5 text-xs transition-colors ${
              active
                ? "bg-surface-2 text-text"
                : "text-faint hover:text-muted"
            }`}
          >
            <svg viewBox="0 0 16 16" width={13} height={13} fill="currentColor" aria-hidden>
              {o.icon}
            </svg>
            {showLabels ? o.label : <span className="sr-only">{o.label}</span>}
          </button>
        );
      })}
    </div>
  );
}
