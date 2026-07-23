import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Reasoning Dashboard — ACIRO",
};

export default function ReasoningLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return children;
}
