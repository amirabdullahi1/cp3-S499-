"use client";

/**
 * In-app PDF viewer built on pdfjs-dist's viewer components.
 *
 * Why this exists: Chrome's built-in PDF viewer honours `#page=` but ignores
 * `#search=`, so a citation deep link could land on the right page but never
 * highlight the sentence the RAG store actually retrieved. PDF.js gives us a
 * real find controller, so the retrieved phrase is highlighted in the page.
 *
 * Loaded via /playbook?file=...&page=N&search=... The heavy pdfjs modules are
 * imported dynamically so they never enter the server bundle.
 */
import { useEffect, useRef, useState } from "react";

type Status = "loading" | "ready" | "error";

/** pdf.js FindState.NOT_FOUND. */
const NOT_FOUND = 1;

/**
 * Search terms to try, longest first.
 *
 * We want the whole retrieved passage highlighted, but a long phrase can fail
 * outright when the PDF's text layer hyphenates a word, breaks a column, or
 * spaces text differently from the extracted chunk. Falling back to the first
 * sentence and then a short distinctive phrase means the reader always lands
 * on the passage, and the status line says which one was used rather than
 * silently showing less than asked for.
 */
function searchLadder(raw: string): string[] {
  const full = raw.replace(/\s+/g, " ").trim();
  if (!full) return [];
  const stop = full.indexOf(". ");
  const sentence = stop > 40 ? full.slice(0, stop + 1) : "";
  const short = full.split(" ").slice(0, 8).join(" ");
  return [...new Set([full, sentence, short].filter(Boolean))];
}

export default function PlaybookViewer({
  file,
  page,
  search,
}: {
  file: string;
  page: number;
  search: string;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState<Status>("loading");
  const [message, setMessage] = useState("");
  const [matches, setMatches] = useState<number | null>(null);
  // Which rung of the ladder actually matched, so the status can be honest
  // about whether the full passage or only part of it is highlighted.
  const [rung, setRung] = useState(0);

  useEffect(() => {
    let cancelled = false;
    // Holds the viewer's cleanup so a re-render/unmount tears the document down.
    let destroy: (() => void) | undefined;

    (async () => {
      try {
        const pdfjs = await import("pdfjs-dist");
        const viewerMod = await import("pdfjs-dist/web/pdf_viewer.mjs");
        // The worker is copied into /public/pdfjs at install time.
        pdfjs.GlobalWorkerOptions.workerSrc = "/pdfjs/pdf.worker.min.mjs";

        const container = containerRef.current;
        if (!container || cancelled) return;

        const ladder = searchLadder(search);
        let attempt = 0;

        const eventBus = new viewerMod.EventBus();
        const runFind = () =>
          // highlightAll so every occurrence on the page is marked, not just
          // the first — the reader sees the whole retrieved passage.
          eventBus.dispatch("find", {
            source: null,
            type: "",
            query: ladder[attempt],
            phraseSearch: true,
            caseSensitive: false,
            highlightAll: true,
            findPrevious: false,
          });
        const linkService = new viewerMod.PDFLinkService({ eventBus });
        const findController = new viewerMod.PDFFindController({
          eventBus,
          linkService,
        });
        const viewer = new viewerMod.PDFViewer({
          container,
          eventBus,
          linkService,
          findController,
          textLayerMode: 1, // text layer on: needed for search + selection + AT
        });
        linkService.setViewer(viewer);

        eventBus.on("pagesinit", () => {
          if (page > 0) viewer.currentPageNumber = page;
          if (ladder.length > 0) runFind();
          setStatus("ready");
        });
        eventBus.on("updatefindmatchescount", ({ matchesCount }: { matchesCount: { total: number } }) =>
          setMatches(matchesCount?.total ?? 0),
        );
        eventBus.on(
          "updatefindcontrolstate",
          ({ state, matchesCount }: { state?: number; matchesCount?: { total: number } }) => {
            // A miss on a longer phrase drops to the next rung rather than
            // reporting "not found" while a shorter form would have matched.
            if (state === NOT_FOUND && attempt < ladder.length - 1) {
              attempt += 1;
              setRung(attempt);
              runFind();
              return;
            }
            setMatches(matchesCount?.total ?? 0);
          },
        );

        // Keep the loading task: `destroy()` lives on the task, not the proxy,
        // and it is what actually tears down the worker.
        const loadingTask = pdfjs.getDocument({ url: file });
        const doc = await loadingTask.promise;
        if (cancelled) {
          void loadingTask.destroy();
          return;
        }
        viewer.setDocument(doc);
        linkService.setDocument(doc, null);
        destroy = () => {
          void loadingTask.destroy();
        };
      } catch (e) {
        if (cancelled) return;
        setStatus("error");
        setMessage(e instanceof Error ? e.message : "Could not open the playbook.");
      }
    })();

    return () => {
      cancelled = true;
      destroy?.();
    };
  }, [file, page, search]);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {/* Status is announced: rendering is async and otherwise silent (4.1.3). */}
      <p role="status" className="text-xs text-muted">
        {status === "loading" && "Loading playbook…"}
        {status === "ready" &&
          (search
            ? `Showing page ${page || 1}. ${
                matches === null
                  ? "Searching for the cited passage…"
                  : matches > 0
                    ? `${matches} highlighted match${matches === 1 ? "" : "es"} for ${
                        rung === 0
                          ? "the full cited passage."
                          : "the longest part of the cited passage this PDF's text layer matches."
                      }`
                    : "The cited passage was not found on this page; showing the cited page."
              }`
            : `Showing page ${page || 1}.`)}
        {status === "error" && `Could not open the playbook: ${message}`}
      </p>

      {/* pdf.js requires its container to be absolutely positioned (it throws
          "The `container` must be absolutely positioned" otherwise), so the
          sized, bordered box is an outer relative wrapper. */}
      {/* min-h-0 so this flex child may shrink below its content; without it
          the box grows to the PDF height and the page scrolls again. */}
      <div className="relative min-h-0 flex-1 rounded-[3px] border border-line bg-surface">
        <div
          ref={containerRef}
          className="absolute inset-0 overflow-auto"
          // A scrollable region must be keyboard-reachable (WCAG 2.1.1).
          tabIndex={0}
          role="document"
          aria-label="Playbook document"
        >
          <div className="pdfViewer" />
        </div>
      </div>
    </div>
  );
}
