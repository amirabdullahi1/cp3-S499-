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
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { PageHeader, Panel, StateBlock } from "@/components/ui";
import { BASE_URL } from "@/lib/api";
import PlaybookViewer from "./PlaybookViewer";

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
    <div className="flex flex-col gap-6">
      <PageHeader
        label="Security Playbook"
        title="Playbook"
        subtitle={
          search
            ? "Opened at the cited page, with the retrieved passage highlighted."
            : "Opened at the cited page."
        }
      />
      <Panel label="Document">
        <div className="px-4 py-4">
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
