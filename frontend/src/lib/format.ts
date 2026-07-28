/** Display helpers shared across screens. */

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;
export type SeverityKey = (typeof SEVERITY_ORDER)[number];

/** CSS custom-property colour for a severity (falls back to muted). */
export function severityColor(severity: string): string {
  const key = severity.toLowerCase();
  if (key === "critical") return "var(--color-critical)";
  if (key === "high") return "var(--color-high)";
  if (key === "medium") return "var(--color-medium)";
  if (key === "low" || key === "monitoring") return "var(--color-low)";
  return "var(--color-muted)";
}

const ATTACK_LABELS: Record<string, string> = {
  brute_force_authentication: "Brute Force",
  data_exfiltration: "Data Exfiltration",
  lateral_movement: "Lateral Movement",
  privilege_escalation: "Privilege Escalation",
};

export function attackLabel(attackType: string): string {
  return (
    ATTACK_LABELS[attackType] ??
    attackType.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())
  );
}

const ACTION_LABELS: Record<string, string> = {
  REVOKE_ACCESS: "Revoke Access",
  BLOCK_IP: "Block IP",
  ESCALATE_TO_HUMAN: "Escalate to Human",
  MONITOR_ONLY: "Monitor Only",
};

export function actionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action;
}

/** "find_pattern" -> "find pattern" for the tool-trace dropdown. */
export function toolLabel(tool: string): string {
  return tool.replace(/_/g, " ");
}

/** Format an ISO timestamp compactly; returns the raw string if unparseable. */
export function formatTimestamp(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatDate(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
  });
}
