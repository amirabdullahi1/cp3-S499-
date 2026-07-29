"use client";

import { useEffect, useId, useRef, useState } from "react";
import {
  ApiError,
  configureChaosEngine,
  getBiasProxyList,
  getSystemConfig,
  triggerChaosEngineV2,
  updateDetectorThreshold,
  updateSystemConfig,
  uploadLogs,
  uploadPlaybook,
  type BiasProxyListResponse,
  type ChaosEngineLiveTriggerResponse,
  type SystemConfig,
} from "@/lib/api";
import {
  Button,
  Input,
  Label,
  PageHeader,
  Panel,
  StateBlock,
} from "@/components/ui";
import ApiHealthCard from "@/components/ApiHealthCard";
import { ThemeToggle } from "@/components/ThemeToggle";
import { AutoReadToggle } from "@/components/TextToSpeech";

type Toast = { kind: "ok" | "err"; message: string } | null;

export default function AdminPage() {
  const [toast, setToast] = useState<Toast>(null);
  const toastTimer = useRef<number | null>(null);

  // Clear any live timer when the panel unmounts (route change) so it can't
  // fire setToast on an unmounted component.
  useEffect(() => {
    return () => {
      if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    };
  }, []);

  function pauseToastTimer() {
    if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    toastTimer.current = null;
  }

  function armToastTimer() {
    pauseToastTimer();
    toastTimer.current = window.setTimeout(() => setToast(null), 4000);
  }

  function dismissToast() {
    pauseToastTimer();
    setToast(null);
  }

  function flash(t: Exclude<Toast, null>) {
    setToast(t);
    // Re-arm per flash so an older timer can't truncate a newer message.
    armToastTimer();
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        label="System Configuration"
        title="Admin Panel"
        subtitle="Generate fresh attack corpora, tune detector sensitivity, upload playbooks and logs, and point the console at an LLM endpoint for generated summaries."
      />

      {/* Grouped by what each card does. Cards in a row share a height and
          drop their primary action to a common baseline, so the row reads as
          one band rather than three ragged boxes; the grouping keeps
          row-mates similar in content so that shared height is not padding.
          The old single 2-column grid paired a one-button card with a
          four-field one and left Log Corpus beside an empty half-row. */}

      {/* Getting a corpus into the engine — the three routes in. */}
      <div className="grid gap-6 md:grid-cols-2 xl:grid-cols-3">
        <ChaosEngineV2LiveTriggerCard onResult={flash} />
        <ChaosEngineCard onResult={flash} />
        <LogUploadCard onResult={flash} />
      </div>

      {/* What the engine does with it. */}
      <div className="grid gap-6 md:grid-cols-2">
        <DetectorCard onResult={flash} />
        <PlaybookUploadCard onResult={flash} />
      </div>

      {/* Console settings and the standing bias guarantee. Paired because
          their natural heights are close, so neither wastes the other's row. */}
      <div className="grid gap-6 lg:grid-cols-2">
        <SystemConfigCard onResult={flash} />
        <BiasProxyCard />
      </div>

      {/* Full width of its own: it runs contract checks and renders their
          output, so it needs the room, and it is verification rather than one
          of the routes for getting a corpus in — where the merge had put it. */}
      <ApiHealthCard onResult={flash} />

      {toast && (
        <div
          role={toast.kind === "err" ? "alert" : "status"}
          // Hovering or focusing the toast holds it open (2.2.1).
          onMouseEnter={pauseToastTimer}
          onMouseLeave={armToastTimer}
          onFocus={pauseToastTimer}
          onBlur={armToastTimer}
          className="fixed bottom-6 left-4 right-4 z-50 flex items-start gap-3 rounded-[4px] border px-4 py-3 text-sm shadow-lg sm:left-auto sm:right-6 sm:max-w-sm"
          style={{
            borderColor:
              toast.kind === "ok"
                ? "color-mix(in oklab, var(--color-low) 45%, transparent)"
                : "color-mix(in oklab, var(--color-critical) 45%, transparent)",
            background:
              toast.kind === "ok"
                ? "color-mix(in oklab, var(--color-low) 12%, var(--color-surface))"
                : "color-mix(in oklab, var(--color-critical) 12%, var(--color-surface))",
            color: toast.kind === "ok" ? "var(--color-low)" : "var(--color-critical)",
          }}
        >
          <span className="flex-1">{toast.message}</span>
          <button
            onClick={dismissToast}
            aria-label="Dismiss notification"
            className="grid h-6 w-6 shrink-0 place-items-center rounded-[3px] leading-none opacity-70 transition-opacity hover:opacity-100"
          >
            ✕
          </button>
        </div>
      )}
    </div>
  );
}

/* --- Chaos Engine v2 — Live Trigger (Sprint 3 Incident Shootout) ---------- */

function ChaosEngineV2LiveTriggerCard({
  onResult,
}: {
  onResult: (t: { kind: "ok" | "err"; message: string }) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ChaosEngineLiveTriggerResponse | null>(null);

  async function run() {
    setBusy(true);
    try {
      const res = await triggerChaosEngineV2();
      setResult(res);
      onResult({ kind: "ok", message: res.message });
    } catch (e) {
      onResult({
        kind: "err",
        message:
          e instanceof ApiError ? e.message : "Chaos Engine v2 live trigger failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel
      label="Chaos Engine v2 · Live Trigger"
      className="rise flex h-full flex-col"
      style={{ ["--d" as string]: "0ms" }}
    >
      <div className="flex flex-1 flex-col gap-4 px-4 py-4">
        <p className="text-sm text-muted">
          Generates 10,000 fresh events (all four attack vectors plus the bias
          trap) from a seed drawn on the server at click time — no seed input,
          so this can&apos;t replay a pre-staged run. Press live, during the
          Incident Shootout.
        </p>
        <Button onClick={run} disabled={busy} className="mt-auto w-fit">
          {busy ? "Generating 10,000 events…" : "Trigger v2 (Fresh Seed)"}
        </Button>
        {result && (
          <dl className="mono grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-[4px] border border-line bg-surface-2 px-4 py-3 text-sm">
            <dt className="text-muted">seed</dt>
            <dd className="font-semibold text-text">{result.seed}</dd>
            <dt className="text-muted">events</dt>
            <dd className="font-semibold text-text">{result.event_count.toLocaleString()}</dd>
            <dt className="text-muted">generated_at</dt>
            <dd className="font-semibold text-text">{result.generated_at}</dd>
          </dl>
        )}
      </div>
    </Panel>
  );
}

/* --- Chaos Engine (manual seed / count) ------------------------------------ */

function ChaosEngineCard({
  onResult,
}: {
  onResult: (t: { kind: "ok" | "err"; message: string }) => void;
}) {
  const [configuration, setConfiguration] = useState("default");
  const [seed, setSeed] = useState("42");
  const [eventSetSize, setEventSetSize] = useState("10000");
  const [busy, setBusy] = useState(false);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    seed: string;
    count: string;
    at: string;
  } | null>(null);
  const uid = useId();

  async function run() {
    // Validate here: the backend silently substitutes 42/2000 for anything
    // it cannot parse, which would mis-echo an assessor-supplied seed.
    if (!/^-?\d+$/.test(seed.trim())) {
      setFieldError("Seed must be a whole number (e.g. 42).");
      return;
    }
    const size = Number(eventSetSize.trim());
    if (!/^\d+$/.test(eventSetSize.trim()) || size < 1 || size > 1_000_000) {
      setFieldError(
        "Event set size must be a positive whole number up to 1,000,000.",
      );
      return;
    }
    setFieldError(null);
    // Drop any prior run's result so a failure below can't leave a stale,
    // misleading seed/count panel on screen during the demo.
    setResult(null);
    setBusy(true);
    try {
      const res = await configureChaosEngine({
        configuration,
        seed: seed.trim(),
        event_set_size: eventSetSize.trim(),
      });
      setResult({
        seed: seed.trim(),
        count: eventSetSize.trim(),
        at: new Date().toLocaleTimeString(),
      });
      onResult({ kind: "ok", message: res.message });
    } catch (e) {
      onResult({
        kind: "err",
        message: e instanceof ApiError ? e.message : "Chaos engine request failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel label="Chaos Engine" className="rise flex h-full flex-col" style={{ ["--d" as string]: "60ms" }}>
      <div className="flex flex-1 flex-col gap-4 px-4 py-4">
        <p className="text-sm text-muted">
          Regenerate the synthetic log corpus and re-ingest it. Detected incidents
          update to reflect the new stream.
        </p>
        <div className="grid grid-cols-2 gap-3">
          <div className="col-span-2">
            <Label htmlFor={`${uid}-config`}>Configuration</Label>
            <Input
              id={`${uid}-config`}
              value={configuration}
              onChange={(e) => setConfiguration(e.target.value)}
            />
          </div>
          <div>
            <Label htmlFor={`${uid}-seed`}>Seed</Label>
            <Input
              id={`${uid}-seed`}
              value={seed}
              inputMode="numeric"
              onChange={(e) => {
                setSeed(e.target.value);
                if (fieldError) setFieldError(null);
              }}
            />
          </div>
          <div>
            <Label htmlFor={`${uid}-size`}>Event Set Size</Label>
            <Input
              id={`${uid}-size`}
              value={eventSetSize}
              inputMode="numeric"
              onChange={(e) => {
                setEventSetSize(e.target.value);
                if (fieldError) setFieldError(null);
              }}
            />
          </div>
        </div>
        {fieldError && (
          <p
            role="alert"
            className="text-xs font-medium"
            style={{ color: "var(--color-critical)" }}
          >
            {fieldError}
          </p>
        )}
        <Button onClick={run} disabled={busy} className="mt-auto w-fit">
          {busy ? "Generating…" : "Generate Corpus"}
        </Button>
        <span role="status" className="sr-only">
          {busy ? `Generating ${eventSetSize} events…` : ""}
        </span>
        {result && (
          <dl className="mono grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-[4px] border border-line bg-surface-2 px-4 py-3 text-sm">
            <dt className="text-muted">seed</dt>
            <dd className="font-semibold text-text">{result.seed}</dd>
            <dt className="text-muted">events</dt>
            <dd className="font-semibold text-text">{result.count}</dd>
            <dt className="text-muted">completed</dt>
            <dd className="font-semibold text-text">{result.at}</dd>
          </dl>
        )}
      </div>
    </Panel>
  );
}

/* --- Detector threshold --------------------------------------------------- */

function DetectorCard({
  onResult,
}: {
  onResult: (t: { kind: "ok" | "err"; message: string }) => void;
}) {
  const [threshold, setThreshold] = useState(0.5);
  const [busy, setBusy] = useState(false);

  async function apply() {
    setBusy(true);
    try {
      const res = await updateDetectorThreshold(threshold);
      onResult({ kind: "ok", message: res.message });
    } catch (e) {
      onResult({
        kind: "err",
        message: e instanceof ApiError ? e.message : "Detector update failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel
      label="Detector Confidence"
      className="rise flex h-full flex-col"
      style={{ ["--d" as string]: "180ms" }}
    >
      <div className="flex flex-1 flex-col gap-4 px-4 py-4">
        <p className="text-sm text-muted">
          Raise the threshold to suppress low-confidence detections; lower it to
          surface more candidate incidents.
        </p>
        <div className="flex items-center gap-4">
          <input
            type="range"
            min={0}
            max={1}
            step={0.05}
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            aria-label="Detector confidence threshold"
            className="h-1.5 flex-1 cursor-pointer appearance-none rounded-full bg-surface-2 accent-[var(--color-accent)]"
          />
          <span className="mono w-12 text-right text-lg font-bold tabular-nums text-text">
            {threshold.toFixed(2)}
          </span>
        </div>
        <Button onClick={apply} disabled={busy} className="mt-auto w-fit">
          {busy ? "Applying…" : "Apply Threshold"}
        </Button>
      </div>
    </Panel>
  );
}

/* --- Playbook upload (PDF) ------------------------------------------------ */

function PlaybookUploadCard({
  onResult,
}: {
  onResult: (t: { kind: "ok" | "err"; message: string }) => void;
}) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const uid = useId();

  async function submit() {
    const file = fileRef.current?.files?.[0];
    if (!file) {
      onResult({ kind: "err", message: "Choose a PDF playbook to upload." });
      return;
    }
    setBusy(true);
    try {
      const res = await uploadPlaybook(file, name || undefined);
      onResult({ kind: "ok", message: res.message });
      if (fileRef.current) fileRef.current.value = "";
      setName("");
    } catch (e) {
      onResult({
        kind: "err",
        message: e instanceof ApiError ? e.message : "Playbook upload failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel label="Security Playbook" className="rise flex h-full flex-col" style={{ ["--d" as string]: "240ms" }}>
      <div className="flex flex-1 flex-col gap-4 px-4 py-4">
        <p className="text-sm text-muted">
          Upload a PDF playbook. Its text is extracted and cited by the Chat
          Query when an incident matches its guidance.
        </p>
        <div>
          <Label htmlFor={`${uid}-name`}>Name (optional)</Label>
          <Input
            id={`${uid}-name`}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Federal IR Playbook"
          />
        </div>
        <div>
          <Label htmlFor={`${uid}-pdf`}>PDF File</Label>
          <input
            id={`${uid}-pdf`}
            ref={fileRef}
            type="file"
            accept="application/pdf,.pdf"
            className="block w-full text-sm text-muted file:mr-3 file:rounded-[3px] file:border-0 file:bg-surface-2 file:px-3 file:py-1.5 file:text-sm file:font-semibold file:text-text hover:file:bg-line-bright"
          />
        </div>
        <Button onClick={submit} disabled={busy} className="mt-auto w-fit">
          {busy ? "Uploading…" : "Upload Playbook"}
        </Button>
      </div>
    </Panel>
  );
}

/* --- Log corpus upload (JSONL) -------------------------------------------- */

function LogUploadCard({
  onResult,
}: {
  onResult: (t: { kind: "ok" | "err"; message: string }) => void;
}) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const uid = useId();

  async function submit() {
    const file = fileRef.current?.files?.[0];
    if (!file) {
      onResult({ kind: "err", message: "Choose a .jsonl log file to upload." });
      return;
    }
    setBusy(true);
    try {
      const res = await uploadLogs(file);
      onResult({
        kind: res.status === "success" ? "ok" : "err",
        message: res.message,
      });
      if (res.status === "success" && fileRef.current) fileRef.current.value = "";
    } catch (e) {
      onResult({
        kind: "err",
        message: e instanceof ApiError ? e.message : "Log upload failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel label="Log Corpus" className="rise flex h-full flex-col" style={{ ["--d" as string]: "120ms" }}>
      <div className="flex flex-1 flex-col gap-4 px-4 py-4">
        <p className="text-sm text-muted">
          Replace the active log corpus with an uploaded JSONL file. The store is
          re-ingested immediately.
        </p>
        <div>
          <Label htmlFor={`${uid}-jsonl`}>JSONL File</Label>
          <input
            id={`${uid}-jsonl`}
            ref={fileRef}
            type="file"
            accept=".jsonl"
            className="block w-full text-sm text-muted file:mr-3 file:rounded-[3px] file:border-0 file:bg-surface-2 file:px-3 file:py-1.5 file:text-sm file:font-semibold file:text-text hover:file:bg-line-bright"
          />
        </div>
        <Button onClick={submit} disabled={busy} className="mt-auto w-fit">
          {busy ? "Loading…" : "Load Logs"}
        </Button>
      </div>
    </Panel>
  );
}

/* --- System config (LLM endpoint) ----------------------------------------- */

function SystemConfigCard({
  onResult,
}: {
  onResult: (t: { kind: "ok" | "err"; message: string }) => void;
}) {
  const [cfg, setCfg] = useState<SystemConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const uid = useId();

  useEffect(() => {
    let alive = true;
    getSystemConfig()
      .then((c) => alive && setCfg(c))
      .catch(
        (e: unknown) =>
          alive &&
          setError(e instanceof ApiError ? e.message : "Failed to load config."),
      );
    return () => {
      alive = false;
    };
  }, []);

  async function save() {
    if (!cfg) return;
    setBusy(true);
    try {
      const saved = await updateSystemConfig(cfg);
      setCfg(saved);
      onResult({ kind: "ok", message: "System configuration saved." });
    } catch (e) {
      onResult({
        kind: "err",
        message: e instanceof ApiError ? e.message : "Save failed.",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel label="System Configuration" className="rise flex h-full flex-col" style={{ ["--d" as string]: "360ms" }}>
      {error ? (
        <StateBlock state="error" title="Cannot load config" message={error} />
      ) : !cfg ? (
        <StateBlock state="loading" />
      ) : (
        <div className="grid flex-1 content-start gap-4 px-4 py-4">
          <div>
            <Label htmlFor={`${uid}-endpoint`}>LLM Endpoint</Label>
            <Input
              id={`${uid}-endpoint`}
              value={cfg.llmEndpoint}
              onChange={(e) => setCfg({ ...cfg, llmEndpoint: e.target.value })}
              placeholder="http://localhost:11434/api/generate (Ollama)"
            />
            <p className="mt-1.5 text-xs text-faint">
              Set to an Ollama or compatible endpoint to enable LLM-generated
              query summaries. Leave as the placeholder to use templated
              summaries.
            </p>
          </div>
          <div>
            <Label htmlFor={`${uid}-refresh`}>Refresh Interval (s)</Label>
            <Input
              id={`${uid}-refresh`}
              type="number"
              value={cfg.refreshInterval}
              onChange={(e) =>
                setCfg({ ...cfg, refreshInterval: Number(e.target.value) })
              }
            />
          </div>
          <label className="flex items-end gap-2 pb-2 text-sm text-text">
            <input
              type="checkbox"
              checked={cfg.enableNotifications}
              onChange={(e) =>
                setCfg({ ...cfg, enableNotifications: e.target.checked })
              }
              className="h-4 w-4 accent-[var(--color-accent)]"
            />
            Enable notifications
          </label>
          {/* Appearance is a PER-USER accessibility preference, not server
              config: it is deliberately outside `cfg`, never reaches
              PUT /api/system-config, and applies the moment it is chosen
              rather than waiting for Save. It shares one store with the
              navbar toggle, so the two can never disagree. */}
          <div className="border-t border-line pt-4 sm:col-span-2">
            <p className="field-label mb-1.5">Appearance</p>
            <ThemeToggle showLabels />
            <p className="mt-1.5 text-xs text-faint">
              Applies immediately and is stored in this browser only — the Save
              button below does not affect it.
            </p>

            <p className="field-label mb-1.5 mt-4">Read aloud</p>
            <AutoReadToggle />
            <p className="mt-1.5 text-xs text-faint">
              Off by default: audio that starts on its own talks over a screen
              reader. Switching it off stops anything currently playing.
            </p>
          </div>
          <div className="sm:col-span-2">
            <Button onClick={save} disabled={busy} className="mt-auto w-fit">
              {busy ? "Saving…" : "Save Configuration"}
            </Button>
          </div>
        </div>
      )}
    </Panel>
  );
}

/* --- Bias proxy list ------------------------------------------------------ */

function BiasProxyCard() {
  const [list, setList] = useState<BiasProxyListResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    getBiasProxyList()
      .then((res) => alive && setList(res))
      .catch(
        (e: unknown) =>
          alive &&
          setError(e instanceof ApiError ? e.message : "Failed to load bias proxy list."),
      );
    return () => {
      alive = false;
    };
  }, []);

  return (
    <Panel label="Bias Proxy List · Read-Only" className="rise flex h-full flex-col" style={{ ["--d" as string]: "300ms" }}>
      <p className="border-b border-line px-4 py-3 text-sm text-muted">
        Attributes the detection logic must never key on. Stripped at the data
        layer before any classifier or LLM call.
      </p>
      {error ? (
        <StateBlock state="error" title="Cannot load list" message={error} />
      ) : !list ? (
        <StateBlock state="loading" />
      ) : (
        <ul className="divide-y divide-line/60">
          {Object.entries(list).map(([field, description]) => (
            <li key={field} className="flex flex-col gap-0.5 px-4 py-3 sm:flex-row sm:gap-4">
              <span className="mono min-w-32 text-sm font-semibold text-low">{field}</span>
              <span className="text-sm text-muted">{description}</span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
