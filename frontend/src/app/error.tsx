"use client";

/**
 * Route-level error boundary.
 *
 * Without one, an unexpected throw anywhere in a page drops the browser to
 * Next's own `<html id="__next_error__">` document, which discards the root
 * layout: no nav, no skip link, no `data-theme`. That last one matters —
 * light mode is an accessibility feature, so a user who chose it because they
 * cannot read light-on-dark gets the dark screen precisely when something has
 * gone wrong. Handling it here keeps the layout mounted, so the recovery
 * screen is themed and navigable like the rest of the console.
 */

import Link from "next/link";
import { useEffect } from "react";
import { Button, Panel, StateBlock } from "@/components/ui";

export default function RouteError({
  error,
  unstable_retry,
}: {
  error: Error & { digest?: string };
  unstable_retry: () => void;
}) {
  useEffect(() => {
    // No error service is wired up; the console is what an assessor or a
    // teammate would look at.
    console.error("Unhandled render error:", error);
  }, [error]);

  return (
    <Panel label="Error">
      <StateBlock
        state="error"
        title="This screen could not be rendered"
        message={
          error.message ||
          "An unexpected error occurred. The rest of the console is still available."
        }
        action={
          <div className="mt-1 flex items-center gap-3">
            <Button onClick={() => unstable_retry()}>Try again</Button>
            <Link href="/threat-map" className="mono text-sm text-accent hover:underline">
              Back to Threat Map
            </Link>
          </div>
        }
      />
      {error.digest && (
        <p className="mono px-4 pb-4 text-xs text-faint">Reference: {error.digest}</p>
      )}
    </Panel>
  );
}
