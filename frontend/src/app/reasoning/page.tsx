"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ApiError, listIncidents, type IncidentListItem } from "@/lib/api";
import {
  AttackTypeBadge,
  PageHeader,
  Panel,
  SeverityBadge,
  StateBlock,
} from "@/components/ui";
import { formatTimestamp } from "@/lib/format";

export default function ReasoningIndexPage() {
  const [rows, setRows] = useState<IncidentListItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    listIncidents({ limit: 200 })
      .then((res) => alive && setRows(res.incidents))
      .catch(
        (e: unknown) =>
          alive &&
          setError(e instanceof ApiError ? e.message : "Failed to load incidents."),
      );
    return () => {
      alive = false;
    };
  }, []);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        label="Explainability"
        title="Reasoning Dashboard"
        subtitle="Select an incident to inspect its full reasoning trace — triggering IoCs, the cited playbook section, the recommended action, and the bias check that confirms the detection used technical evidence only."
        right={
          <p className="mono text-sm text-muted">
            {rows ? `${rows.length} incident${rows.length === 1 ? "" : "s"}` : "loading…"}
          </p>
        }
      />

      <Panel label="Select an Incident" className="rise" style={{ ["--d" as string]: "60ms" }}>
        {error ? (
          <StateBlock state="error" title="Cannot reach the backend" message={error} />
        ) : rows === null ? (
          <StateBlock state="loading" />
        ) : rows.length === 0 ? (
          <StateBlock
            state="empty"
            title="No incidents detected"
            message="Generate a corpus from the Admin panel to populate the engine."
          />
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">
                Incidents available for reasoning-trace inspection
              </caption>
              <thead>
                <tr className="border-b border-line text-left">
                  {["Incident ID", "Type", "Severity", "Detected"].map((h) => (
                    <th key={h} scope="col" className="px-4 py-2.5 col-head">
                      {h}
                    </th>
                  ))}
                  <th scope="col" className="px-4 py-2.5 col-head">
                    <span className="sr-only">Open reasoning trace</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    className="group border-b border-line/60 transition-colors hover:bg-surface-2"
                  >
                    <td className="px-4 py-2.5">
                      <Link
                        href={`/reasoning/${encodeURIComponent(inc.incident_id)}`}
                        className="mono font-medium text-accent hover:underline"
                      >
                        {inc.incident_id}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5">
                      <AttackTypeBadge attackType={inc.attack_type} />
                    </td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="mono px-4 py-2.5 text-xs text-muted">
                      {formatTimestamp(inc.detected_at)}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <Link
                        href={`/reasoning/${encodeURIComponent(inc.incident_id)}`}
                        aria-label={`Open reasoning trace for ${inc.incident_id}`}
                        className="text-faint transition-colors group-hover:text-accent"
                      >
                        ›
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
