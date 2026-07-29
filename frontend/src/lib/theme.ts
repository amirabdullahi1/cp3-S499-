/**
 * Colour theme preference.
 *
 * Light mode is an accessibility feature — light-on-dark is unreadable for
 * many users with low vision, astigmatism or light sensitivity.
 *
 * Dark is the product's default and the authored default in `globals.css`;
 * light is opt-in via the toggle and remembered per browser. The OS
 * `prefers-color-scheme` is deliberately NOT consulted: the console ships dark
 * and stays dark until someone asks otherwise.
 */

export type ThemeChoice = "light" | "dark";

export const DEFAULT_THEME: ThemeChoice = "dark";
export const THEME_STORAGE_KEY = "aciro-theme";

export function isThemeChoice(v: unknown): v is ThemeChoice {
  return v === "light" || v === "dark";
}

/** Stored choice, or the default when absent/corrupt. Never throws:
 * private-mode Safari and blocked-storage settings make `localStorage` access
 * itself raise. */
export function readChoice(): ThemeChoice {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    return isThemeChoice(raw) ? raw : DEFAULT_THEME;
  } catch {
    return DEFAULT_THEME;
  }
}

export function writeChoice(choice: ThemeChoice): void {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, choice);
  } catch {
    /* storage unavailable — the theme still applies for this session */
  }
}

/**
 * Stamp the polarity onto <html>.
 *
 * `color-scheme` is set alongside `data-theme` because it is what makes the
 * *browser's own* surfaces follow: native <select> popups, the file input's
 * "Choose File" button, form-control accents, scrollbars and the PDF viewer.
 * Tokens alone cannot reach those.
 */
export function applyTheme(choice: ThemeChoice): void {
  const root = document.documentElement;
  root.dataset.theme = choice;
  root.style.colorScheme = choice;
}

/**
 * Runs in <head> before first paint, inlined as a string.
 *
 * Without this the server-rendered HTML carries no polarity and the browser
 * paints dark before hydration, so a light-mode user gets a flash of the exact
 * high-contrast dark screen this feature exists to spare them. Deliberately
 * dependency-free and wrapped in try/catch: a throw here blocks rendering.
 */
export const THEME_BOOT_SCRIPT = `(function(){try{
var c=localStorage.getItem(${JSON.stringify(THEME_STORAGE_KEY)});
if(c!=="light"&&c!=="dark")c=${JSON.stringify(DEFAULT_THEME)};
var e=document.documentElement;e.dataset.theme=c;e.style.colorScheme=c;
}catch(_){}})();`;
