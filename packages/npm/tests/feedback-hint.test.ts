import { describe, expect, it } from "vitest";
import { shouldShowFeedbackHint, type HintContext } from "../src/feedback-hint.js";

const WEEK = 7 * 24 * 60 * 60 * 1000;
const base: HintContext = { env: {}, stdoutTTY: true, stderrTTY: true, format: "table", now: 10 * WEEK, lastShown: null };

describe("feedback hint", () => {
  it("shows on the first interactive table scan", () => {
    expect(shouldShowFeedbackHint(base)).toBe(true);
  });
  it("shows at most once a week", () => {
    expect(shouldShowFeedbackHint({ ...base, lastShown: base.now - WEEK + 1 })).toBe(false);
    expect(shouldShowFeedbackHint({ ...base, lastShown: base.now - WEEK })).toBe(true);
  });
  it.each([
    [{ CI: "true" }],
    [{ GITHUB_ACTIONS: "true" }],
    [{ ARGUS_NO_FEEDBACK: "1" }],
  ])("never shows in CI or when turned off (%o)", (env) => {
    expect(shouldShowFeedbackHint({ ...base, env })).toBe(false);
  });
  it("ARGUS_NO_FEEDBACK=0 and CI=false do not turn it off", () => {
    expect(shouldShowFeedbackHint({ ...base, env: { ARGUS_NO_FEEDBACK: "0", CI: "false" } })).toBe(true);
  });
  it("never shows for piped or machine-readable output", () => {
    expect(shouldShowFeedbackHint({ ...base, stdoutTTY: false })).toBe(false);
    expect(shouldShowFeedbackHint({ ...base, stderrTTY: false })).toBe(false);
    expect(shouldShowFeedbackHint({ ...base, format: "json" })).toBe(false);
    expect(shouldShowFeedbackHint({ ...base, format: "csv" })).toBe(false);
  });
});
