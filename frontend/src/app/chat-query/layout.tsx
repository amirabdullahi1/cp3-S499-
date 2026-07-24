import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Chat Query — ACIRO",
};

export default function ChatQueryLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return children;
}
