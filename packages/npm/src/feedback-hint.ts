import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/**
 * One line after a scan in a terminal, asking how it went. Shown at most once a week, never in
 * CI, never for JSON or CSV output, and never when stdout or stderr is piped. Nothing is sent
 * anywhere: it is only a link. ARGUS_NO_FEEDBACK=1 turns it off for good.
 */
export const FEEDBACK_URL = "https://code-scan.arestechub.com/feedback";
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

export type HintContext = {
  env: NodeJS.ProcessEnv;
  stdoutTTY: boolean;
  stderrTTY: boolean;
  format: string;
  now: number;
  lastShown: number | null;
};

export function shouldShowFeedbackHint(ctx: HintContext): boolean {
  const off = (v: string | undefined) => v !== undefined && v !== "" && v !== "0" && v.toLowerCase() !== "false";
  if (off(ctx.env.ARGUS_NO_FEEDBACK) || off(ctx.env.CI) || ctx.env.GITHUB_ACTIONS) return false;
  if (!ctx.stdoutTTY || !ctx.stderrTTY) return false;
  if (ctx.format !== "table") return false;
  return ctx.lastShown === null || ctx.now - ctx.lastShown >= WEEK_MS;
}

function stateFile(env: NodeJS.ProcessEnv): string {
  const base = env.XDG_CACHE_HOME || join(homedir(), ".cache");
  return join(base, "argus", "feedback-hint");
}

/** Prints the hint to stderr when it is due. Never throws. */
export function maybeShowFeedbackHint(format: string, env: NodeJS.ProcessEnv = process.env): void {
  try {
    const file = stateFile(env);
    let lastShown: number | null = null;
    try {
      const n = Number(readFileSync(file, "utf8").trim());
      if (Number.isFinite(n)) lastShown = n;
    } catch {
      // first run
    }
    const now = Date.now();
    const show = shouldShowFeedbackHint({
      env,
      stdoutTTY: Boolean(process.stdout.isTTY),
      stderrTTY: Boolean(process.stderr.isTTY),
      format,
      now,
      lastShown,
    });
    if (!show) return;
    console.error(`\nWas this scan useful? Tell us in 30 seconds: ${FEEDBACK_URL}`);
    console.error("(Shown once a week. Hide it with ARGUS_NO_FEEDBACK=1.)");
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, String(now));
  } catch {
    // a hint must never break a scan
  }
}
