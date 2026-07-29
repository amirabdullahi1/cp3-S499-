"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { ThemeToggle } from "@/components/ThemeToggle";
import { health } from "@/lib/api";

const NAV = [
  { href: "/threat-map", label: "Threat Map" },
  { href: "/reasoning", label: "Reasoning" },
  { href: "/chat-query", label: "Chat Query" },
  { href: "/admin", label: "Admin" },
];

type Status = "connecting" | "online" | "offline";

export default function Navbar() {
  const pathname = usePathname();
  const [status, setStatus] = useState<Status>("connecting");

  useEffect(() => {
    let alive = true;
    const ping = async () => {
      try {
        const res = await health();
        if (alive) setStatus(res.status === "ok" ? "online" : "offline");
      } catch {
        if (alive) setStatus("offline");
      }
    };
    ping();
    const id = setInterval(ping, 15000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, []);

  const statusColor =
    status === "online"
      ? "var(--color-low)"
      : status === "offline"
        ? "var(--color-critical)"
        : "var(--color-faint)";

  const statusLabel =
    status === "online"
      ? "API Online"
      : status === "offline"
        ? "API Offline"
        : "Connecting";

  return (
    <header className="sticky top-0 z-40 border-b border-line bg-[color-mix(in_oklab,var(--color-bg)_82%,transparent)] backdrop-blur-md">
      <div className="mx-auto flex min-h-15 w-full max-w-[min(1560px,96vw)] flex-wrap items-center gap-2 px-3 py-1.5 sm:gap-5 sm:px-4 sm:py-0 md:px-6">
        <Link href="/threat-map" className="flex shrink-0 items-center gap-2.5">
          <span
            aria-hidden
            className="grid h-7 w-7 place-items-center rounded-[3px] border border-accent-dim text-accent"
            style={{ boxShadow: "0 0 18px -6px var(--color-accent)" }}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden>
              <path
                d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z"
                stroke="currentColor"
                strokeWidth="1.6"
                strokeLinejoin="round"
              />
              <path
                d="m8.5 12 2.5 2.5L16 9.5"
                stroke="currentColor"
                strokeWidth="1.6"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </span>
          <span className="text-[1.05rem] font-extrabold tracking-[0.04em] text-text">
            ACIRO
          </span>
        </Link>

        <nav className="order-last flex w-full flex-wrap items-center gap-1 sm:order-0 sm:w-auto" aria-label="Primary">
          {NAV.map((item) => {
            const active =
              pathname === item.href || pathname.startsWith(`${item.href}/`);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`relative rounded-[3px] px-3 py-2 text-sm font-medium transition-colors ${
                  active ? "text-text" : "text-muted hover:text-text"
                }`}
              >
                {item.label}
                {active && (
                  <span
                    aria-hidden
                    className="absolute inset-x-2 -bottom-px h-0.5 rounded-full bg-accent"
                    style={{ boxShadow: "0 0 10px 0 var(--color-accent)" }}
                  />
                )}
              </Link>
            );
          })}
        </nav>

        {/* Theme sits in the navbar, not only in Admin: someone who cannot
            read the current polarity should not have to navigate two screens
            to fix it. `ml-auto` moves here so the pair sits together right. */}
        <div className="ml-auto flex items-center gap-3">
          <ThemeToggle />
          <div className="flex items-center gap-2" role="status">
            <span
              className="live-dot inline-block h-2 w-2 rounded-full"
              style={{ background: statusColor, boxShadow: `0 0 10px 0 ${statusColor}` }}
              aria-hidden
            />
            <span
              className="font-mono text-[0.625rem] uppercase tracking-[0.16em]"
              style={{ color: statusColor }}
            >
            {statusLabel}
            </span>
          </div>
        </div>
      </div>
    </header>
  );
}
