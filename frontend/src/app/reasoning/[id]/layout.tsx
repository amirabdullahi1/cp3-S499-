import type { Metadata } from "next";

export async function generateMetadata({
  params,
}: {
  params: Promise<{ id: string }>;
}): Promise<Metadata> {
  const { id } = await params;
  // A malformed %-sequence would make decodeURIComponent throw and error the
  // route during metadata generation; fall back to the raw id.
  let label = id;
  try {
    label = decodeURIComponent(id);
  } catch {
    // keep the raw id
  }
  return { title: `${label} — Reasoning — ACIRO` };
}

export default function ReasoningDetailLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return children;
}
