"use client";

/**
 * Last-resort boundary: catches throws in the root layout itself, which
 * `error.tsx` cannot. This file *replaces* the root layout, so everything it
 * needs has to be re-declared here — including the theme boot script, or a
 * light-mode user lands on a dark crash screen.
 *
 * Deliberately dependency-free beyond the stylesheet: if the root layout is
 * what broke, importing more of the app to render the apology is a way to
 * fail twice.
 */

import { THEME_BOOT_SCRIPT } from "@/lib/theme";
import "./globals.css";

export default function GlobalError({
  error,
  unstable_retry,
}: {
  error: Error & { digest?: string };
  unstable_retry: () => void;
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="min-h-dvh bg-bg text-text antialiased">
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT_SCRIPT }} />
        {/* metadata exports are unsupported in a client boundary; React's
            <title> is the documented substitute. */}
        <title>Error — ACIRO</title>
        <main className="mx-auto flex min-h-dvh max-w-2xl flex-col justify-center gap-4 px-6">
          <p className="mono text-xs tracking-widest text-accent uppercase">ACIRO</p>
          <h1 className="text-2xl font-bold">The console failed to start</h1>
          <p className="text-sm text-muted">
            {error.message ||
              "An unexpected error occurred before the interface could render."}
          </p>
          <div className="flex items-center gap-3">
            <button
              onClick={() => unstable_retry()}
              className="rounded-xs bg-accent px-4 py-2 text-sm font-semibold text-on-accent"
            >
              Try again
            </button>
            <a href="/threat-map" className="mono text-sm text-accent hover:underline">
              Reload the Threat Map
            </a>
          </div>
          {error.digest && (
            <p className="mono text-xs text-faint">Reference: {error.digest}</p>
          )}
        </main>
      </body>
    </html>
  );
}
