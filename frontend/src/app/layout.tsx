import type { Metadata } from "next";
import { Archivo, JetBrains_Mono } from "next/font/google";
import Navbar from "@/components/layout/Navbar";
import { SmokeBackground } from "@/components/SmokeBackground";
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

export const metadata: Metadata = {
  title: "ACIRO — Threat Console",
  description:
    "Autonomous Cybersecurity Incident Response Orchestrator. Detect attacks, query logs, and inspect bias-checked reasoning traces.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="en"
      className={`${archivo.variable} ${jetbrains.variable} h-full`}
    >
      <body className="min-h-full">
        <a
          href="#main"
          className="sr-only rounded-[3px] bg-accent px-4 py-2 text-sm font-semibold text-bg focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50"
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
          <div
            className="absolute inset-0 opacity-[0.62]"
            style={{
              // Two mask layers union by default (mask-composite: add): the
              // first reveals the left/right gutters full height, the second a
              // band across the very top. The central content column stays
              // masked out so cards sit on the calm solid background.
              WebkitMaskImage:
                "linear-gradient(90deg,#000 0%,#000 6%,transparent 16%,transparent 84%,#000 94%,#000 100%), linear-gradient(180deg,#000 0%,#000 5%,transparent 22%)",
              maskImage:
                "linear-gradient(90deg,#000 0%,#000 6%,transparent 16%,transparent 84%,#000 94%,#000 100%), linear-gradient(180deg,#000 0%,#000 5%,transparent 22%)",
            }}
          >
            <SmokeBackground smokeColor="#13d6bf" />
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
