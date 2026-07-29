"use client";

/**
 * Read-aloud control. Ported from Evyatar's `feature/WCAG-Fixes-tts`.
 *
 * Hybrid by design: the browser's own `speechSynthesis` sounds far better, but
 * reports zero voices on machines with no speech engine installed (Linux
 * without speech-dispatcher / espeak-ng). meSpeak — a bundled in-browser
 * eSpeak port, robotic but self-contained — covers exactly that case, so the
 * control is never present-but-dead.
 *
 * Kept out of `ui.tsx`: that file is server-safe primitives, and this one
 * needs browser speech APIs and client state.
 *
 * NOTE: /public/mespeak is GPL-3.0. Fine for coursework, but it needs a
 * licence note before this is distributed as anything else.
 */

import { useEffect, useId, useRef, useState, useSyncExternalStore } from "react";
import { Button } from "@/components/ui";
import {
  getAutoRead,
  getAutoReadServerSnapshot,
  beginSpeaking,
  endSpeaking,
  getSpeakingOwner,
  setAutoRead,
  stopAllSpeech,
  subscribeSpeech,
} from "@/lib/speech";

declare global {
  interface Window {
    meSpeak?: {
      loadConfig: (url: string) => void;
      loadVoice: (url: string, callback?: (success: boolean) => void) => void;
      speak: (
        text: string,
        options?: Record<string, unknown>,
        callback?: (success: boolean, id: number) => void,
      ) => number | false;
      stop: (id?: number) => void;
    };
  }
}

let meSpeakScriptPromise: Promise<void> | null = null;

function loadMeSpeakScript(): Promise<void> {
  if (typeof window === "undefined") return Promise.reject(new Error("no window"));
  if (window.meSpeak) return Promise.resolve();
  meSpeakScriptPromise ??= new Promise((resolve, reject) => {
    const onReady = () => {
      if (!window.meSpeak) {
        reject(new Error("mespeak.js loaded but window.meSpeak is missing"));
        return;
      }
      window.meSpeak.loadConfig("/mespeak/mespeak_config.json");
      window.meSpeak.loadVoice("/mespeak/voices/en/en-us.json", (ok) =>
        ok ? resolve() : reject(new Error("failed to load voice data")),
      );
    };
    const existing = document.querySelector<HTMLScriptElement>('script[data-mespeak="1"]');
    if (existing) {
      if (window.meSpeak) onReady();
      else existing.addEventListener("load", onReady, { once: true });
      return;
    }
    const script = document.createElement("script");
    script.src = "/mespeak/mespeak.js";
    script.dataset.mespeak = "1";
    script.onload = onReady;
    script.onerror = () => reject(new Error("failed to load /mespeak/mespeak.js"));
    document.head.appendChild(script);
  });
  return meSpeakScriptPromise;
}

/** Best available native voice — engines flag their better ones in the name. */
function pickBestNativeVoice(voices: SpeechSynthesisVoice[]) {
  const english = voices.filter((v) => v.lang.toLowerCase().startsWith("en"));
  const pool = english.length > 0 ? english : voices;
  return (
    pool.find((v) => /google|natural|premium|enhanced|neural/i.test(v.name)) ??
    pool[0] ??
    voices[0]
  );
}

/**
 * Auto-read control, which changes job while audio is playing.
 *
 * Idle it is a `role="switch"` for the preference. While something is
 * speaking it becomes a plain Stop button, in red — stopping is the urgent
 * action at that moment, and a switch cannot express "halt this now".
 * Swapping the element rather than overloading one keeps the ARIA honest:
 * whatever is rendered is exactly what it claims to be.
 */
export function AutoReadToggle() {
  const on = useSyncExternalStore(
    subscribeSpeech,
    getAutoRead,
    getAutoReadServerSnapshot,
  );
  const speakingOwner = useSyncExternalStore(
    subscribeSpeech,
    getSpeakingOwner,
    () => null,
  );

  if (speakingOwner) {
    return (
      <button
        type="button"
        onClick={stopAllSpeech}
        aria-label="Stop reading aloud"
        className="flex h-8 items-center gap-2 rounded-[3px] border px-2.5 text-xs font-semibold transition-colors"
        style={{
          color: "var(--color-critical)",
          borderColor: "color-mix(in oklab, var(--color-critical) 55%, transparent)",
          background: "color-mix(in oklab, var(--color-critical) var(--chip-tint-strong), transparent)",
        }}
      >
        <svg viewBox="0 0 16 16" width={13} height={13} fill="currentColor" aria-hidden>
          <rect x="3" y="3" width="10" height="10" rx="1.5" />
        </svg>
        Stop
      </button>
    );
  }

  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      onClick={() => setAutoRead(!on)}
      aria-label="Auto-read new answers"
      className={`flex h-8 w-8 items-center justify-center rounded-[3px] border transition-colors ${
        on
          ? "border-accent-dim bg-surface-2 text-accent"
          : "border-line text-faint hover:text-muted"
      }`}
    >
      <svg viewBox="0 0 16 16" width={16} height={16} fill="currentColor" aria-hidden>
        {/* speaker; sound waves when on, struck through when off */}
        <path d="M7.5 2.2v11.6l-3.6-2.9H1.8A.6.6 0 0 1 1.2 10.3V5.7a.6.6 0 0 1 .6-.6h2.1z" />
        {on ? (
          <>
            <path d="M10.1 5.4a3.6 3.6 0 0 1 0 5.2l-1-1a2.2 2.2 0 0 0 0-3.2z" />
            <path d="M12.1 3.2a6.4 6.4 0 0 1 0 9.6l-1-1a5 5 0 0 0 0-7.6z" />
          </>
        ) : (
          <path d="M14.3 5.7 13.3 4.7 11.5 6.5 9.7 4.7 8.7 5.7 10.5 7.5 8.7 9.3l1 1 1.8-1.8 1.8 1.8 1-1-1.8-1.8z" />
        )}
      </svg>
    </button>
  );
}

export function TextToSpeechButton({
  text,
  autoPlay = false,
}: {
  text: string;
  /** Set on the newest answer only. Speaks it once, if the reader has opted
   * into auto-read. */
  autoPlay?: boolean;
}) {
  // Identity for the shared speaking-owner slot; `useId` is stable per mount.
  const owner = useId();
  const speakingOwner = useSyncExternalStore(
    subscribeSpeech,
    getSpeakingOwner,
    () => null,
  );
  const isSpeaking = speakingOwner === owner;
  const [ttsError, setTtsError] = useState<string | null>(null);
  const speakingIdRef = useRef<number | null>(null);
  const nativeVoiceRef = useRef<SpeechSynthesisVoice | null>(null);
  const hasNativeVoicesRef = useRef<boolean | null>(null);
  const autoRead = useSyncExternalStore(
    subscribeSpeech,
    getAutoRead,
    getAutoReadServerSnapshot,
  );
  const spokenRef = useRef<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const check = () => {
      if (!("speechSynthesis" in window)) {
        hasNativeVoicesRef.current = false;
        return;
      }
      const voices = window.speechSynthesis.getVoices();
      if (voices.length > 0) {
        hasNativeVoicesRef.current = true;
        nativeVoiceRef.current = pickBestNativeVoice(voices);
      }
    };
    check();
    if ("speechSynthesis" in window) {
      window.speechSynthesis.addEventListener("voiceschanged", check);
    }
    // Some browsers populate voices asynchronously; give them a moment before
    // committing to the fallback, then warm it so there is no wait on click.
    const timer = setTimeout(() => {
      if (cancelled) return;
      hasNativeVoicesRef.current ??= false;
      if (!hasNativeVoicesRef.current) void loadMeSpeakScript().catch(() => {});
    }, 500);
    return () => {
      cancelled = true;
      clearTimeout(timer);
      if ("speechSynthesis" in window) {
        window.speechSynthesis.removeEventListener("voiceschanged", check);
      }
    };
  }, []);

  // A stop can come from elsewhere — switching the preference off silences
  // every engine — so the button must not be left showing "Stop".
  // Stop speech if the reader navigates away mid-sentence.
  useEffect(
    () => () => {
      if (typeof window === "undefined") return;
      if ("speechSynthesis" in window) window.speechSynthesis.cancel();
      window.meSpeak?.stop();
    },
    [],
  );

  const stop = () => {
    if ("speechSynthesis" in window) window.speechSynthesis.cancel();
    window.meSpeak?.stop(speakingIdRef.current ?? undefined);
    speakingIdRef.current = null;
    endSpeaking(owner);
  };

  const speakWithMeSpeak = async (clean: string) => {
    beginSpeaking(owner);
    try {
      await loadMeSpeakScript();
    } catch {
      endSpeaking(owner);
      setTtsError("Could not load the speech engine.");
      return;
    }
    const engine = window.meSpeak;
    if (!engine) {
      endSpeaking(owner);
      setTtsError("Speech engine unavailable.");
      return;
    }
    const id = engine.speak(clean, { speed: 160, amplitude: 100 }, (ok) => {
      endSpeaking(owner);
      speakingIdRef.current = null;
      if (!ok) setTtsError("Speech playback failed.");
    });
    if (id === false) {
      endSpeaking(owner);
      setTtsError("Speech engine rejected the request.");
    } else {
      speakingIdRef.current = id;
    }
  };

  // Synchronous inside the click on the native path: Chromium ties speech to
  // the click's user activation, and any await before speak() can silently
  // no-op.
  const speak = () => {
    if (isSpeaking) {
      stop();
      return;
    }
    setTtsError(null);
    // Strip characters that read as noise, keeping sentence punctuation and
    // apostrophes so contractions are not mangled.
    const clean = text.replace(/[^\w\s.,!?'-]/g, " ").replace(/\s+/g, " ").trim();
    if (!clean) {
      setTtsError("Nothing to read.");
      return;
    }

    if (hasNativeVoicesRef.current && "speechSynthesis" in window) {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(clean);
      if (nativeVoiceRef.current) utterance.voice = nativeVoiceRef.current;
      utterance.rate = 0.95;
      utterance.onstart = () => beginSpeaking(owner);
      utterance.onend = () => endSpeaking(owner);
      utterance.onerror = (event) => {
        endSpeaking(owner);
        if (event.error === "interrupted" || event.error === "canceled") return;
        // Drop to the bundled engine for this and later calls rather than
        // leaving the reader with a control that just failed.
        hasNativeVoicesRef.current = false;
        void speakWithMeSpeak(clean);
      };
      beginSpeaking(owner);
      window.speechSynthesis.speak(utterance);
      return;
    }
    void speakWithMeSpeak(clean);
  };

  // Auto-read the newest answer, once. Keyed on the text so a re-render does
  // not repeat it, and only when the reader has opted in.
  useEffect(() => {
    if (!autoPlay || !autoRead) return;
    if (!text.trim() || spokenRef.current === text) return;
    spokenRef.current = text;
    speak();
    // `speak` is re-created each render and intentionally excluded; the guard
    // above is what keeps this to one utterance per answer.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoPlay, autoRead, text]);

  return (
    <span className="inline-flex items-center gap-2">
      <Button
        variant="ghost"
        onClick={speak}
        disabled={!text.trim()}
        aria-label={isSpeaking ? "Stop reading aloud" : "Read this summary aloud"}
        className="flex items-center gap-2 px-2.5 py-1 text-xs"
      >
        <svg viewBox="0 0 16 16" width={14} height={14} fill="currentColor" aria-hidden>
          {isSpeaking ? (
            <path d="M3.5 3.5h9v9h-9z" />
          ) : (
            <path d="M8.5 1.8v12.4l-4-3.2H2A.5.5 0 0 1 1.5 10.5v-5A.5.5 0 0 1 2 5h2.5zM11 5.2a3.8 3.8 0 0 1 0 5.6l-1-1a2.4 2.4 0 0 0 0-3.6zm1.9-2.1a6.6 6.6 0 0 1 0 9.8l-1-1.05a5.2 5.2 0 0 0 0-7.7z" />
          )}
        </svg>
        {isSpeaking ? "Stop" : "Listen"}
      </Button>
      {/* Announced, not merely shown: the failure happens after the click and
          is otherwise silent for exactly the users this control serves. */}
      {ttsError && (
        <span role="status" className="text-[0.6875rem] text-critical">
          {ttsError}
        </span>
      )}
    </span>
  );
}
