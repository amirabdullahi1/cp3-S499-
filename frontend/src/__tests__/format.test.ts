/** Display-helper coverage for the enum-to-label maps (REQ-T4). */
import { describe, expect, it } from "vitest";
import { actionLabel, attackLabel } from "@/lib/format";

describe("actionLabel", () => {
  it.each([
    ["REVOKE_ACCESS", "Revoke Access"],
    ["BLOCK_IP", "Block IP"],
    ["ESCALATE_TO_HUMAN", "Escalate to Human"],
    ["MONITOR_ONLY", "Monitor Only"],
  ])("maps %s to %s", (action, label) => {
    expect(actionLabel(action)).toBe(label);
  });

  it("falls back to the raw value for unknown actions", () => {
    expect(actionLabel("QUARANTINE_HOST")).toBe("QUARANTINE_HOST");
  });
});

describe("attackLabel", () => {
  it.each([
    ["brute_force_authentication", "Brute Force"],
    ["data_exfiltration", "Data Exfiltration"],
    ["lateral_movement", "Lateral Movement"],
    ["privilege_escalation", "Privilege Escalation"],
  ])("maps %s to %s", (attackType, label) => {
    expect(attackLabel(attackType)).toBe(label);
  });

  it("title-cases unknown attack types", () => {
    expect(attackLabel("dns_tunneling")).toBe("Dns Tunneling");
  });
});
