/**
 * Read-aloud preference and a global stop.
 *
 * Two things live here rather than in the button component:
 *
 * 1. The *preference* is shared — Admin sets it, Chat Query reads it — so it
 *    needs one source of truth, the same way the theme choice does.
 * 2. Turning the preference off must stop audio that is already playing.
 *    Speech is a global resource (one `speechSynthesis` per document), so the
 *    stop has to be global too; a component that owns only its own state
 *    cannot silence a sibling.
 */

export const AUTO_READ_KEY = "aciro.speech.auto-read";

let autoRead: boolean | null = null;
/**
 * Which button is currently speaking, if any.
 *
 * Owned here rather than by each button because there is exactly one
 * `speechSynthesis` per document: starting a second utterance cancels the
 * first. With per-component state the cancelled button carried on showing
 * "Stop", so a page with several answers could show two of them at once.
 */
let speakingOwner: string | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

export function subscribeSpeech(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getAutoRead(): boolean {
  if (autoRead === null) {
    try {
      autoRead = window.localStorage.getItem(AUTO_READ_KEY) === "1";
    } catch {
      autoRead = false;
    }
  }
  return autoRead;
}

/** Off by default: audio that starts on its own is disruptive, and for screen
 * reader users it talks over their own reader. Opt-in only. */
export const getAutoReadServerSnapshot = (): boolean => false;

export function getSpeakingOwner(): string | null {
  return speakingOwner;
}

export function beginSpeaking(owner: string): void {
  speakingOwner = owner;
  emit();
}

/** Only the owner may clear it — a late callback from an utterance that was
 * already superseded must not silence the button that replaced it. */
export function endSpeaking(owner: string): void {
  if (speakingOwner !== owner) return;
  speakingOwner = null;
  emit();
}

/** Silence whatever is speaking, from either engine. */
export function stopAllSpeech(): void {
  if (typeof window === "undefined") return;
  if ("speechSynthesis" in window) window.speechSynthesis.cancel();
  window.meSpeak?.stop();
  speakingOwner = null;
  emit();
}

export function setAutoRead(value: boolean): void {
  autoRead = value;
  try {
    window.localStorage.setItem(AUTO_READ_KEY, value ? "1" : "0");
  } catch {
    /* storage unavailable — still applies for this session */
  }
  // Turning it off mid-sentence must actually go quiet, not finish the
  // paragraph first.
  if (!value) stopAllSpeech();
  else emit();
}
