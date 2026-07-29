import type { Metadata, Viewport } from "next";
import { Archivo, JetBrains_Mono } from "next/font/google";
import Navbar from "@/components/layout/Navbar";
import { SmokeBackground } from "@/components/SmokeBackground";
import { THEME_BOOT_SCRIPT } from "@/lib/theme";
import "./globals.css";

const archivo = Archivo({
  subsets: ["latin"],
  variable: "--font-archivo",
  display: "swap",
});

const jetbrains = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains",
  display: "swap",
});

/** Per-polarity browser chrome (address bar / status bar on mobile). */
export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#080a0f" },
    { media: "(prefers-color-scheme: light)", color: "#f7f8fa" },
  ],
};

export const metadata: Metadata = {
  title: "ACIRO — Threat Console",
  description:
    "Autonomous Cybersecurity Incident Response Orchestrator. Detect attacks, query logs, and inspect bias-checked reasoning traces.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    // suppressHydrationWarning: the boot script below sets `data-theme` and
    // `color-scheme` on this element before React runs, so the server markup
    // and the hydrated DOM legitimately differ here.
    <html
      lang="en"
      suppressHydrationWarning
      className={`${archivo.variable} ${jetbrains.variable} h-full`}
    >
      <body className="min-h-full">
        {/* Parser-blocking and first in the body, so the stored polarity is
            applied before anything paints. Without it a light-mode user gets a
            flash of the full-contrast dark console — precisely what this
            feature exists to spare them. `next/script`'s beforeInteractive
            still runs after parse, which is too late for that. */}
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT_SCRIPT }} />
        <a
          href="#main"
          className="sr-only rounded-[3px] bg-accent px-4 py-2 text-sm font-semibold text-on-accent focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50"
        >
          Skip to main content
        </a>
        {/* Animated smoke is masked into a frame: vivid along the top edge and
            the left/right gutters, and masked away behind the central content
            column so the working area stays on the calm solid background. This
            keeps motion at the periphery and data legible — no competing
            full-screen texture behind the cards (single elevation). */}
        <div
          aria-hidden
          className="pointer-events-none fixed inset-0 z-0 overflow-hidden"
        >
          {/* Masking lives in CSS so it can differ per polarity — see
              .smoke-frame in globals.css. */}
          <div className="smoke-frame absolute inset-0">
            <SmokeBackground />
          </div>
        </div>
        <div className="relative z-10 flex min-h-dvh flex-col">
          <Navbar />
          <main
            id="main"
            className="mx-auto flex w-full max-w-[min(1360px,92vw)] flex-1 flex-col px-3 py-5 sm:px-4 md:px-6 md:py-7"
          >
            {children}
          </main>
        </div>
      </body>
    </html>
  );
}
