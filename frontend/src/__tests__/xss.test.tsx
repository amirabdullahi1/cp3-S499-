/**
 * XSS-escaping smoke test (REQ-S11).
 *
 * API-provided strings (query summaries, playbook sections) are rendered by
 * the chat screen. If any of them were ever passed through
 * dangerouslySetInnerHTML, the payloads below would create live <img>/<script>
 * elements and set window.__pwned. The suite renders the real chat page with
 * the API module mocked and asserts the payloads stay inert literal text.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { QueryResponse } from "@/lib/api";

vi.mock("@/lib/api", () => {
  class ApiError extends Error {
    status: number;
    body: unknown;
    constructor(status: number, message: string, body: unknown) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.body = body;
    }
  }
  return {
    ApiError,
    queryLogs: vi.fn(),
    getEvent: vi.fn(),
    BASE_URL: "http://mocked.invalid",
  };
});

import { queryLogs } from "@/lib/api";
import ChatQueryPage from "@/app/chat-query/page";

const IMG_PAYLOAD = '<img src=x onerror="window.__pwned=1">';
const SCRIPT_PAYLOAD = "<script>window.__pwned=1</script>";

const MALICIOUS_RESPONSE: QueryResponse = {
  summary: `Suspicious activity ${IMG_PAYLOAD} detected ${SCRIPT_PAYLOAD}`,
  matched_events: [
    {
      event_id: `evt-${SCRIPT_PAYLOAD}`,
      timestamp: "not-a-date",
      source_ip: IMG_PAYLOAD,
      user_id: SCRIPT_PAYLOAD,
    },
  ],
  playbook_section: `PB-4.2 ${IMG_PAYLOAD}${SCRIPT_PAYLOAD}`,
};

declare global {
  interface Window {
    __pwned?: number;
  }
}

function expectInert(container: HTMLElement) {
  // No element was created from the payload markup...
  expect(container.querySelectorAll("img")).toHaveLength(0);
  expect(container.querySelectorAll("script")).toHaveLength(0);
  expect(document.querySelectorAll("script")).toHaveLength(0);
  // ...the payload survived as literal text...
  expect(container.textContent).toContain(IMG_PAYLOAD);
  expect(container.textContent).toContain(SCRIPT_PAYLOAD);
  // ...and nothing executed.
  expect(window.__pwned).toBeUndefined();
}

describe("chat page escapes API-provided strings (REQ-S11)", () => {
  beforeEach(() => {
    delete window.__pwned;
    localStorage.clear();
    vi.mocked(queryLogs).mockReset();
  });

  it("renders a malicious persisted system turn as inert text", async () => {
    // Restored history is API data that round-tripped through localStorage —
    // the cheapest way to put a hostile QueryResponse in front of TurnBubble.
    localStorage.setItem(
      "aciro.chat-query.turns",
      JSON.stringify([
        { role: "user", text: "show me everything" },
        { role: "system", data: MALICIOUS_RESPONSE },
      ]),
    );

    const { container } = render(<ChatQueryPage />);

    await waitFor(() =>
      expect(screen.getByRole("log", { name: "Conversation" })).toBeInTheDocument(),
    );
    expectInert(container);
  });

  it("renders a malicious live query response as inert text", async () => {
    vi.mocked(queryLogs).mockResolvedValue(MALICIOUS_RESPONSE);

    const user = userEvent.setup();
    const { container } = render(<ChatQueryPage />);

    await user.type(
      screen.getByRole("textbox", { name: "Query the log corpus" }),
      "failed logins",
    );
    await user.click(screen.getByRole("button", { name: "Send" }));

    // The summary paragraph appears once the mocked response resolves.
    await screen.findByText((text) => text.includes("Suspicious activity"));
    expectInert(container);
  });
});
