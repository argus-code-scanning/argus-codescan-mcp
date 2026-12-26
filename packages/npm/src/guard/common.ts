/** Shared types and helpers for the runtime guards. */

export type Strictness = "low" | "medium" | "high";
export const STRICTNESS_LEVELS: readonly Strictness[] = ["low", "medium", "high"];

export function checkStrictness(value: unknown): asserts value is Strictness {
  if (!STRICTNESS_LEVELS.includes(value as Strictness)) {
    throw new RangeError(`strictness must be one of ${STRICTNESS_LEVELS.join(", ")}, not ${JSON.stringify(value)}`);
  }
}

/** True if `digits` (0-9 only) passes the Luhn checksum used by card numbers. */
export function luhnValid(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let total = 0;
  for (let i = 0; i < digits.length; i++) {
    let digit = Number(digits[digits.length - 1 - i]);
    if (i % 2) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    total += digit;
  }
  return total % 10 === 0;
}

/** Bits of entropy per character. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  const n = [...value].length;
  let bits = 0;
  for (const c of counts.values()) bits -= (c / n) * Math.log2(c / n);
  return bits;
}

/** A regex source that matches `word` in any letter case, for use inside an otherwise case-sensitive pattern. */
export function anyCase(word: string): string {
  return word.replace(/[a-z]/gi, (c) => `[${c.toLowerCase()}${c.toUpperCase()}]`);
}
