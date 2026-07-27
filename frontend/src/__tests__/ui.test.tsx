/**
 * Component contract tests for the shared UI primitives (REQ-T4).
 *
 * These pin the accessibility semantics the screens rely on: real label/input
 * association, live-region roles on state blocks, and a correctly-valued
 * progressbar on the confidence meter.
 */
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import {
  Button,
  ConfidenceMeter,
  Input,
  Label,
  StateBlock,
} from "@/components/ui";

describe("Label + Input", () => {
  it("renders a real <label> associated to the input via htmlFor", () => {
    render(
      <div>
        <Label htmlFor="threshold">Confidence threshold</Label>
        <Input id="threshold" defaultValue="0.75" />
      </div>,
    );

    // getByLabelText only resolves when the for/id wiring is real.
    const input = screen.getByLabelText("Confidence threshold");
    expect(input).toBeInstanceOf(HTMLInputElement);
    expect(input).toHaveAttribute("id", "threshold");

    const label = screen.getByText("Confidence threshold");
    expect(label.tagName).toBe("LABEL");
    expect(label).toHaveAttribute("for", "threshold");
  });
});

describe("StateBlock", () => {
  it("error variant is an assertive live region (role=alert)", () => {
    render(
      <StateBlock state="error" title="Request failed" message="Backend down" />,
    );
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("Request failed");
    expect(alert).toHaveTextContent("Backend down");
  });

  it("empty variant is a polite live region (role=status)", () => {
    render(<StateBlock state="empty" title="No incidents" />);
    const status = screen.getByRole("status");
    expect(status).toHaveTextContent("No incidents");
  });
});

describe("ConfidenceMeter", () => {
  it("exposes a progressbar named Confidence with the correct value", () => {
    render(<ConfidenceMeter value={0.87} />);
    const meter = screen.getByRole("progressbar", { name: "Confidence" });
    expect(meter).toHaveAttribute("aria-valuenow", "87");
    expect(meter).toHaveAttribute("aria-valuemin", "0");
    expect(meter).toHaveAttribute("aria-valuemax", "100");
    expect(meter).toHaveAttribute("aria-valuetext", "87% confidence");
  });

  it("hides the duplicate percentage text from assistive tech", () => {
    render(<ConfidenceMeter value={0.87} />);
    // The visible "87%" span repeats the progressbar value; it must be
    // aria-hidden so screen readers don't announce the number twice.
    const duplicate = screen.getByText("87%");
    expect(duplicate).toHaveAttribute("aria-hidden", "true");
  });

  it("clamps out-of-range values into 0-100", () => {
    render(<ConfidenceMeter value={1.4} />);
    expect(
      screen.getByRole("progressbar", { name: "Confidence" }),
    ).toHaveAttribute("aria-valuenow", "100");
  });
});

describe("Button", () => {
  it("supports the native disabled state", () => {
    render(<Button disabled>Apply</Button>);
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
  });

  it("is enabled by default", () => {
    render(<Button>Apply</Button>);
    expect(screen.getByRole("button", { name: "Apply" })).toBeEnabled();
  });
});
