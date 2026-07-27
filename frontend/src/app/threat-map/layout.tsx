import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Threat Map — ACIRO",
};

export default function ThreatMapLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return children;
}
