/**
 * WCAG 1.4.4 (Resize text), 1.4.10 (Reflow) and 1.4.12 (Text Spacing) —
 * the three success criteria axe cannot evaluate, because all three are about
 * what happens when the *user* changes the presentation.
 *
 * Long prose is what breaks them, and the longest string in the product is the
 * Reasoning Dashboard subtitle ("Select an incident to inspect its full
 * reasoning trace — triggering IoCs, the cited playbook section, the
 * recommended action, and the bias check that confirms the detection used
 * technical evidence only."). It is checked explicitly on every axis below:
 * a single-line-clamped or fixed-height subtitle passes an axe scan and still
 * loses its last clause at 200% zoom.
 *
 * Both themes, because the light palette changes font rendering weight and the
 * panel edges — not the metrics, but a regression could land in either.
 */
import { expect, test, type Page } from "@playwright/test";
import { mockApi } from "./support/mock";

const THEMES = ["dark", "light"] as const;

const ROUTES = [
  { path: "/threat-map", heading: "Threat Map" },
  { path: "/reasoning", heading: "Reasoning Dashboard" },
  { path: "/reasoning/INC-brute_force_authentication-0000", heading: null },
  { path: "/chat-query", heading: "Chat Query" },
  { path: "/admin", heading: "Admin Panel" },
];

/** The exact subtitle under scrutiny, matched loosely enough to survive an
 * editorial tweak but tightly enough to still be *that* sentence. */
const SUBTITLE = /Select an incident to inspect its full reasoning trace/;

/**
 * The WCAG 1.4.12 text-spacing override, verbatim from the SC's own metrics.
 * `!important` on every declaration because this simulates a user stylesheet,
 * which is exactly what the criterion is about.
 */
const TEXT_SPACING_CSS = `
  * {
    line-height: 1.5 !important;
    letter-spacing: 0.12em !important;
    word-spacing: 0.16em !important;
  }
  p, li, h1, h2, h3, h4 { margin-bottom: 2em !important; }
`;

async function useTheme(page: Page, theme: string) {
  await page.addInitScript(
    ([key, value]) => window.localStorage.setItem(key, value),
    ["aciro-theme", theme],
  );
}

/** True when the page scrolls sideways — the 1.4.10 failure condition.
 * The 1px tolerance absorbs sub-pixel layout rounding, not real overflow. */
async function scrollsHorizontally(page: Page): Promise<boolean> {
  return page.evaluate(() => {
    const d = document.documentElement;
    return d.scrollWidth > d.clientWidth + 1;
  });
}

/** Wait for the settled page, then assert it does not scroll sideways.
 *
 * The criterion is about the rendered result, not about any single instant
 * during load: under `next dev` with parallel workers, a route can paint once
 * before its just-in-time CSS (a class as new as `grid-cols-[minmax(0,1fr)]`)
 * has compiled, and that intermediate layout genuinely does overflow. Polling
 * asserts the state the user actually sees.
 */
async function expectNoSidewaysScroll(page: Page, label: string) {
  await page
    .waitForFunction(() => document.querySelectorAll(".animate-spin").length === 0, undefined, {
      timeout: 15_000,
    })
    .catch(() => {});
  await expect
    .poll(() => scrollsHorizontally(page), {
      message: `${label} scrolls horizontally`,
      timeout: 10_000,
    })
    .toBe(false);
}

/** Elements whose content is cut off by their own box. */
async function clippedElements(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const bad: string[] = [];
    for (const el of document.querySelectorAll<HTMLElement>("p, h1, h2, h3, li, td, th, label, button, a")) {
      if (!el.getClientRects().length) continue;
      // The visually-hidden pattern clips on purpose — a 1px box with hidden
      // overflow is how the skip link and table captions stay available to a
      // screen reader without being painted. Flagging it would be flagging
      // the accessibility feature itself.
      if (el.closest(".sr-only") || el.classList.contains("sr-only")) continue;
      const cs = getComputedStyle(el);
      if (cs.overflow === "auto" || cs.overflowY === "auto" || cs.overflowY === "scroll") continue;
      // A hidden overflow with content taller/wider than the box loses text.
      const cutY = cs.overflowY === "hidden" && el.scrollHeight > el.clientHeight + 1;
      const cutX = cs.overflowX === "hidden" && el.scrollWidth > el.clientWidth + 1;
      // -webkit-line-clamp truncates without any overflow signal.
      const clamped = cs.getPropertyValue("-webkit-line-clamp") !== "none" &&
        cs.getPropertyValue("-webkit-line-clamp") !== "";
      if (cutY || cutX || clamped) {
        bad.push(`${el.tagName.toLowerCase()}.${el.className.toString().split(" ")[0]}: "${(el.textContent ?? "").slice(0, 40)}"`);
      }
    }
    return bad;
  });
}

for (const theme of THEMES) {
  test.describe(`${theme} theme`, () => {
    // Each of these walks all five routes at a non-default viewport. Against
    // `next dev` under parallel workers that is five on-demand compiles, which
    // does not fit the 30s default — the failure surfaces as a goto timeout,
    // not as a reflow violation.
    test.slow();

    test.beforeEach(async ({ page }) => {
      await useTheme(page, theme);
      await mockApi(page);
    });

    // 1.4.10 Reflow: 320 CSS px wide is the criterion's own target — it is
    // what 1280px at 400% zoom reduces to.
    test(`1.4.10 reflow: no horizontal scrolling at 320px (${theme})`, async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 640 });
      for (const route of ROUTES) {
        await page.goto(route.path);
        if (route.heading) {
          await expect(page.getByRole("heading", { level: 1, name: route.heading })).toBeVisible();
        }
        await expectNoSidewaysScroll(page, `${route.path} at 320px`);
      }
    });

    // 1.4.4 Resize text: halving the viewport is equivalent to doubling the
    // text size at the original width.
    test(`1.4.4 resize: content survives 200% zoom (${theme})`, async ({ page }) => {
      await page.setViewportSize({ width: 640, height: 512 });
      for (const route of ROUTES) {
        await page.goto(route.path);
        await expectNoSidewaysScroll(page, `${route.path} at 200% zoom`);
      }
      // Functionality, not just text: the primary control still works.
      await page.goto("/threat-map");
      await page.getByLabel("Filter by severity").selectOption("critical");
      await expect(page.locator("tbody tr").first()).toBeVisible();
    });

    // 1.4.12 Text Spacing: no loss of content or functionality when the user
    // forces the criterion's spacing metrics.
    test(`1.4.12 text spacing: nothing is clipped under user spacing (${theme})`, async ({
      page,
    }) => {
      for (const route of ROUTES) {
        await page.goto(route.path);
        await page.waitForTimeout(150);
        await page.addStyleTag({ content: TEXT_SPACING_CSS });
        await page.waitForTimeout(100);
        const clipped = await clippedElements(page);
        expect(clipped, `${route.path} clips content under 1.4.12 spacing:\n${clipped.join("\n")}`)
          .toEqual([]);
      }
    });

    // The specific string that motivated these checks.
    test(`the long Reasoning subtitle survives all three (${theme})`, async ({ page }) => {
      const readSubtitle = async () => {
        const el = page.getByText(SUBTITLE);
        await expect(el).toBeVisible();
        return el;
      };

      // Baseline: it is one element, fully rendered, not truncated.
      await page.goto("/reasoning");
      let el = await readSubtitle();
      const full = (await el.innerText()).trim();
      expect(full, "the subtitle is visibly truncated").not.toMatch(/…|\.\.\.$/);
      expect(full.length, "the subtitle is shorter than the sentence it should be")
        .toBeGreaterThan(120);
      expect(full, "the subtitle lost its closing clause").toContain("technical evidence only");

      // 1.4.10 at 320px: still whole, still not clipped, still no sideways scroll.
      await page.setViewportSize({ width: 320, height: 640 });
      await page.goto("/reasoning");
      el = await readSubtitle();
      expect((await el.innerText()).trim()).toBe(full);
      await expectNoSidewaysScroll(page, "/reasoning at 320px");
      const box320 = await el.boundingBox();
      expect(box320!.width, "the subtitle overflows the 320px viewport")
        .toBeLessThanOrEqual(320);

      // 1.4.4 at 200%: still whole.
      await page.setViewportSize({ width: 640, height: 512 });
      await page.goto("/reasoning");
      el = await readSubtitle();
      expect((await el.innerText()).trim()).toBe(full);

      // 1.4.12: the spacing override must not cut it off. Measured on the
      // element itself, since a fixed-height container is the usual way this
      // sentence would be lost.
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.goto("/reasoning");
      await page.addStyleTag({ content: TEXT_SPACING_CSS });
      el = await readSubtitle();
      expect((await el.innerText()).trim()).toBe(full);
      const overflow = await el.evaluate((node) => ({
        hidden: getComputedStyle(node).overflow,
        scrollH: node.scrollHeight,
        clientH: node.clientHeight,
      }));
      expect(
        overflow.scrollH,
        `the subtitle is clipped under 1.4.12 spacing (${overflow.scrollH} > ${overflow.clientH})`,
      ).toBeLessThanOrEqual(overflow.clientH + 1);
    });
  });
}
