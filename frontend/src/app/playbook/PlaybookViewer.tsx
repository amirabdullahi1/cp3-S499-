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

        const eventBus = new viewerMod.EventBus();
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
          if (search) {
            // highlightAll so every occurrence on the page is marked, not just
            // the first — the assessor sees the whole retrieved passage.
            eventBus.dispatch("find", {
              source: null,
              type: "",
              query: search,
              phraseSearch: true,
              caseSensitive: false,
              highlightAll: true,
              findPrevious: false,
            });
          }
          setStatus("ready");
        });
        eventBus.on("updatefindmatchescount", ({ matchesCount }: { matchesCount: { total: number } }) =>
          setMatches(matchesCount?.total ?? 0),
        );
        eventBus.on("updatefindcontrolstate", ({ matchesCount }: { matchesCount?: { total: number } }) =>
          setMatches(matchesCount?.total ?? 0),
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
    <div className="flex flex-col gap-3">
      {/* Status is announced: rendering is async and otherwise silent (4.1.3). */}
      <p role="status" className="text-xs text-muted">
        {status === "loading" && "Loading playbook…"}
        {status === "ready" &&
          (search
            ? `Showing page ${page || 1}. ${
                matches === null
                  ? "Searching for the cited passage…"
                  : matches > 0
                    ? `${matches} highlighted match${matches === 1 ? "" : "es"} for the cited passage.`
                    : "The cited passage was not found on this page; showing the cited page."
              }`
            : `Showing page ${page || 1}.`)}
        {status === "error" && `Could not open the playbook: ${message}`}
      </p>

      {/* pdf.js requires its container to be absolutely positioned (it throws
          "The `container` must be absolutely positioned" otherwise), so the
          sized, bordered box is an outer relative wrapper. */}
      <div className="relative h-[75vh] rounded-[3px] border border-line bg-surface">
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
