"use client";

/**
 * Playbook viewer route — opened from a reasoning trace's citation or a chat
 * answer, e.g. /playbook?file=<pdf url>&page=5&search=<retrieved phrase>.
 *
 * Renders the PDF with PDF.js so the retrieved passage is actually highlighted
 * (Chrome's built-in viewer ignores #search=), and keeps the app's chrome so
 * the reader can get back to the trace.
 */
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { Button, PageHeader, Panel, StateBlock } from "@/components/ui";
import { BASE_URL } from "@/lib/api";
import PlaybookViewer from "./PlaybookViewer";

/**
 * Returns to whatever opened the playbook — a reasoning trace or a chat
 * answer — rather than assuming one of them.
 *
 * The decision is made in the handler, not at render: reading
 * `window.history` during render would differ between the server and the
 * client and flip the label after hydration. Opened cold (a pasted link, or a
 * new tab) there is no entry to go back to, so it falls through to the
 * Reasoning dashboard instead of leaving a dead control.
 */
function BackButton() {
  const router = useRouter();
  return (
    // The shared Button primitive rather than bespoke classes: its accent fill
    // and on-accent ink are already tokenised, so it stays legible in both
    // polarities instead of needing a second set of colours here.
    <Button
      onClick={() => {
        if (window.history.length > 1) router.back();
        else router.push("/reasoning");
      }}
      className="mono px-2.5 py-1 text-xs"
    >
      <span aria-hidden>‹ </span>Back
    </Button>
  );
}

function Viewer() {
  const params = useSearchParams();
  const file = params.get("file") ?? "";
  const page = Number(params.get("page") ?? "0") || 0;
  const search = params.get("search") ?? "";

  // Only ever load a PDF from our own API — a caller-supplied absolute URL
  // would let this page fetch arbitrary remote documents.
  const safeFile =
    file && file.startsWith(`${BASE_URL}/api/playbooks/`) ? file : "";

  return (
    // Sized to the viewport so the PAGE never scrolls: the viewer below takes
    // whatever height is left and owns the only scrollbar. Previously it was a
    // fixed 75vh box inside a taller-than-viewport stack, so the document and
    // the page each had one — 1048px of page in a 900px window.
    // 8rem covers the sticky navbar plus main's vertical padding.
    <div className="flex h-[calc(100dvh-8rem)] min-h-112 flex-col gap-6">
      <PageHeader
        label="Security Playbook"
        title="Playbook"
        subtitle={
          search
            ? "Opened at the cited page, with the retrieved passage highlighted."
            : "Opened at the cited page."
        }
      />
      <Panel
        label="Document"
        after={<BackButton />}
        className="flex min-h-0 flex-1 flex-col"
      >
        <div className="flex min-h-0 flex-1 flex-col px-4 py-4">
          {safeFile ? (
            <PlaybookViewer file={safeFile} page={page} search={search} />
          ) : (
            <StateBlock
              state="error"
              title="No playbook specified"
              message="Open a playbook from a reasoning trace's citation."
              action={
                <Link href="/reasoning" className="mono text-sm text-accent hover:underline">
                  Back to Reasoning
                </Link>
              }
            />
          )}
        </div>
      </Panel>
    </div>
  );
}

export default function PlaybookPage() {
  // useSearchParams needs a Suspense boundary during prerender.
  return (
    <Suspense fallback={<Panel><StateBlock state="loading" /></Panel>}>
      <Viewer />
    </Suspense>
  );
}
