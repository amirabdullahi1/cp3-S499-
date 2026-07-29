import type { CSSProperties, ReactNode } from "react";
import { useId } from "react";
import { actionLabel, attackLabel, severityColor } from "@/lib/format";

/* --- Panel ---------------------------------------------------------------- */

export function Panel({
  label,
  after,
  right,
  children,
  className = "",
  style,
}: {
  label?: string;
  /** Rendered immediately after the heading, for controls that belong with
   * the title rather than at the far edge of the bar. */
  after?: ReactNode;
  right?: ReactNode;
  children: ReactNode;
  className?: string;
  style?: CSSProperties;
}) {
  const labelId = useId();
  return (
    <section
      className={`panel ${className}`}
      style={style}
      aria-labelledby={label ? labelId : undefined}
    >
      {(label || after || right) && (
        // flex-wrap for WCAG 1.4.10: at 320px a title plus an action button
        // ("View raw logs (3 events)") exceeds the viewport on one line, and an
        // unwrapped flex row widens the whole page rather than the header,
        // pushing every panel below it off-screen sideways.
        <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b border-line px-4 py-2.5">
          {/* Grouped with the heading, so `after` sits beside the title while
              `right` stays pinned to the far edge. */}
          <div className="flex min-w-0 items-center gap-3">
            {label && (
              <h2 id={labelId} className="panel-title">
                {label}
              </h2>
            )}
            {after}
          </div>
          {right}
        </header>
      )}
      {children}
    </section>
  );
}

/* --- Page header (card) --------------------------------------------------- */

export function PageHeader({
  label,
  title,
  subtitle,
  right,
}: {
  label?: string;
  title: string;
  subtitle?: string;
  right?: ReactNode;
}) {
  return (
    <Panel className="rise">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 px-5 py-4">
        <div className="min-w-0">
          {label && <p className="panel-label mb-1">{label}</p>}
          <h1 className="text-2xl font-extrabold tracking-tight wrap-anywhere text-text">
            {title}
          </h1>
          {subtitle && (
            <p className="mt-2 max-w-3xl text-sm leading-relaxed text-muted">
              {subtitle}
            </p>
          )}
        </div>
        {right && <div className="shrink-0">{right}</div>}
      </div>
    </Panel>
  );
}

/* --- Badges --------------------------------------------------------------- */

export function SeverityBadge({ severity }: { severity: string }) {
  const color = severityColor(severity);
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-[3px] px-2 py-0.5 font-mono text-[0.6875rem] font-semibold uppercase tracking-[0.08em]"
      style={{
        // Evyatar's WCAG fix (feature/WCAG-Fixes-tts): the severity hue as ink
        // on its own 14% wash was the weakest text pair on the page. Severity
        // is still carried non-textually by the dot, the border and the wash,
        // and textually by the label itself, so 1.4.1 is unaffected.
        color: "var(--color-text)",
        background: `color-mix(in oklab, ${color} var(--chip-tint-strong), transparent)`,
        border: `1px solid color-mix(in oklab, ${color} var(--chip-edge), transparent)`,
      }}
    >
      <span
        aria-hidden
        className="h-1.5 w-1.5 rounded-full"
        style={{ background: color, boxShadow: `0 0 7px 0 ${color}` }}
      />
      {severity}
    </span>
  );
}

export function AttackTypeBadge({ attackType }: { attackType: string }) {
  return (
    <span className="inline-flex items-center rounded-[3px] border border-line-bright bg-surface-2 px-2 py-0.5 text-xs font-medium text-text">
      {attackLabel(attackType)}
    </span>
  );
}

export function ActionChip({ action }: { action: string }) {
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-[3px] px-2.5 py-1 font-mono text-xs font-semibold uppercase tracking-[0.08em] text-accent"
      style={{
        background: "color-mix(in oklab, var(--color-accent) var(--chip-tint), transparent)",
        border: "1px solid color-mix(in oklab, var(--color-accent) var(--chip-edge), transparent)",
      }}
    >
      {actionLabel(action)}
    </span>
  );
}

export function BiasBadge({ passed }: { passed: boolean }) {
  const color = passed ? "var(--color-low)" : "var(--color-critical)";
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-[3px] px-2.5 py-1 font-mono text-xs font-semibold uppercase tracking-[0.08em]"
      style={{
        color,
        background: `color-mix(in oklab, ${color} var(--chip-tint), transparent)`,
        border: `1px solid color-mix(in oklab, ${color} var(--chip-edge), transparent)`,
      }}
    >
      {passed ? "Bias Check Passed" : "Bias Check Failed"}
    </span>
  );
}

/* --- Confidence meter ----------------------------------------------------- */

export function ConfidenceMeter({ value }: { value: number }) {
  const pct = Math.round(Math.max(0, Math.min(1, value)) * 100);
  return (
    <div className="flex items-center gap-3">
      <div
        className="h-1.5 w-32 overflow-hidden rounded-full bg-surface-2"
        role="progressbar"
        aria-label="Confidence"
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuetext={`${pct}% confidence`}
      >
        <div
          className="h-full rounded-full"
          style={{
            width: `${pct}%`,
            background:
              "linear-gradient(90deg, var(--color-accent-dim), var(--color-accent))",
            boxShadow: "0 0 8px -1px var(--color-accent)",
          }}
        />
      </div>
      <span aria-hidden className="mono text-sm font-semibold text-text">
        {pct}%
      </span>
    </div>
  );
}

/* --- Spinner + state blocks ---------------------------------------------- */

export function Spinner({ className = "" }: { className?: string }) {
  return (
    <span
      className={`inline-block animate-spin rounded-full border-2 border-line-bright border-t-accent ${className}`}
      role="status"
      aria-label="Loading"
    />
  );
}

export function StateBlock({
  state,
  title,
  message,
  action,
}: {
  state: "loading" | "empty" | "error";
  title?: string;
  message?: string;
  action?: ReactNode;
}) {
  return (
    <div
      // Errors must interrupt; empty results are announced politely. The
      // loading state already announces through the Spinner's role=status.
      role={state === "error" ? "alert" : state === "empty" ? "status" : undefined}
      className="flex flex-col items-center justify-center gap-3 px-6 py-16 text-center"
    >
      {state === "loading" ? (
        <Spinner className="h-7 w-7" />
      ) : (
        <span
          className="grid h-10 w-10 place-items-center rounded-full border"
          style={{
            borderColor:
              state === "error"
                ? "color-mix(in oklab, var(--color-critical) 50%, transparent)"
                : "var(--color-line-bright)",
            color:
              state === "error" ? "var(--color-critical)" : "var(--color-faint)",
          }}
          aria-hidden
        >
          {state === "error" ? "!" : "∅"}
        </span>
      )}
      {title && <p className="text-sm font-semibold text-text">{title}</p>}
      {message && (
        <p className="max-w-md text-sm text-muted">{message}</p>
      )}
      {action}
    </div>
  );
}

/* --- Form primitives ------------------------------------------------------ */

export function Label({
  children,
  htmlFor,
}: {
  children: ReactNode;
  htmlFor?: string;
}) {
  return (
    <label htmlFor={htmlFor} className="panel-label mb-1.5 block">
      {children}
    </label>
  );
}

const fieldClasses =
  "w-full rounded-[3px] border border-line bg-bg-2 px-3 py-2 text-sm text-text outline-none transition-colors focus:border-accent-dim";

export function Input(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`${fieldClasses} ${props.className ?? ""}`} />;
}

export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select {...props} className={`${fieldClasses} ${props.className ?? ""}`} />
  );
}

export function Button({
  variant = "primary",
  className = "",
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "ghost";
}) {
  const base =
    "inline-flex items-center justify-center gap-2 rounded-[3px] px-4 py-2 text-sm font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50";
  const styles =
    variant === "primary"
      ? "bg-accent text-on-accent hover:brightness-110"
      : "border border-line-bright text-text hover:bg-surface-2";
  return <button {...props} className={`${base} ${styles} ${className}`} />;
}
