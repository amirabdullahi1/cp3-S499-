import type { Metadata } from "next";

export async function generateMetadata({
  params,
}: {
  params: Promise<{ id: string }>;
}): Promise<Metadata> {
  const { id } = await params;
  return { title: `${decodeURIComponent(id)} — Reasoning — ACIRO` };
}

export default function ReasoningDetailLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return children;
}
