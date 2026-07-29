import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  beginSpeaking,
  endSpeaking,
  getAutoRead,
  getSpeakingOwner,
  setAutoRead,
  stopAllSpeech,
  subscribeSpeech,
} from "@/lib/speech";

beforeEach(() => {
  localStorage.clear();
  setAutoRead(false);
  stopAllSpeech();
});

describe("speech preference", () => {
  it("is off by default — audio must never start unasked", () => {
    localStorage.clear();
    // Auto-playing audio talks over a screen reader, so opt-in is the only
    // defensible default.
    expect(getAutoRead()).toBe(false);
  });

  it("persists the choice", () => {
    setAutoRead(true);
    expect(localStorage.getItem("aciro.speech.auto-read")).toBe("1");
    expect(getAutoRead()).toBe(true);
  });

  it("switching off stops audio that is already playing", () => {
    beginSpeaking("panel-a");
    setAutoRead(true);
    expect(getSpeakingOwner()).toBe("panel-a");
    setAutoRead(false);
    expect(getSpeakingOwner()).toBeNull();
  });
});

describe("speaking ownership", () => {
  it("only one control can be speaking at a time", () => {
    // There is one speechSynthesis per document: starting B cancels A, so A
    // must not go on claiming to be playing.
    beginSpeaking("panel-a");
    beginSpeaking("panel-b");
    expect(getSpeakingOwner()).toBe("panel-b");
  });

  it("a superseded control cannot silence the one that replaced it", () => {
    beginSpeaking("panel-a");
    beginSpeaking("panel-b");
    // A late onend from A's cancelled utterance arrives here.
    endSpeaking("panel-a");
    expect(getSpeakingOwner()).toBe("panel-b");
  });

  it("the owner may clear itself", () => {
    beginSpeaking("panel-a");
    endSpeaking("panel-a");
    expect(getSpeakingOwner()).toBeNull();
  });

  it("notifies subscribers so every control re-renders", () => {
    const seen = vi.fn();
    const unsub = subscribeSpeech(seen);
    beginSpeaking("panel-a");
    stopAllSpeech();
    expect(seen).toHaveBeenCalled();
    unsub();
  });
});
