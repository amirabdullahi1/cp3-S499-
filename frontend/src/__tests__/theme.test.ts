import { describe, expect, it } from "vitest";
import {
  DEFAULT_THEME,
  isThemeChoice,
  THEME_BOOT_SCRIPT,
  THEME_STORAGE_KEY,
} from "@/lib/theme";

describe("theme preference", () => {
  it("defaults to dark — the product's shipped polarity", () => {
    expect(DEFAULT_THEME).toBe("dark");
  });

  it("accepts only the two real polarities", () => {
    expect(isThemeChoice("light")).toBe(true);
    expect(isThemeChoice("dark")).toBe(true);
    // A corrupt or stale value must fall back rather than leave the page
    // unthemed. "system" is called out because an earlier build stored it.
    expect(isThemeChoice("system")).toBe(false);
    expect(isThemeChoice(null)).toBe(false);
    expect(isThemeChoice("purple")).toBe(false);
  });

  it("boot script cannot throw and needs no module system", () => {
    // It blocks first paint; an uncaught throw there leaves a blank page, and
    // it runs before any bundle has loaded.
    expect(THEME_BOOT_SCRIPT).toContain("try{");
    expect(THEME_BOOT_SCRIPT).toContain("catch");
    expect(THEME_BOOT_SCRIPT).not.toMatch(/\bimport\b|\brequire\(/);
  });

  it("boot script agrees with the module on key and fallback", () => {
    // These values are duplicated into an inlined string, so drift is silent
    // and would surface only as a flash of the wrong theme.
    expect(THEME_BOOT_SCRIPT).toContain(JSON.stringify(THEME_STORAGE_KEY));
    expect(THEME_BOOT_SCRIPT).toContain(JSON.stringify(DEFAULT_THEME));
  });

  it("boot script sets both data-theme and color-scheme", () => {
    // color-scheme is what makes native selects, file buttons and scrollbars
    // follow the theme; without it they render in the OS polarity.
    expect(THEME_BOOT_SCRIPT).toContain("dataset.theme");
    expect(THEME_BOOT_SCRIPT).toContain("colorScheme");
  });
});
