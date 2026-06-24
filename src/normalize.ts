/**
 * Text normalization primitives shared by the scanner, the obfuscation
 * heuristics, and the public {@link sanitize} entry point.
 *
 * Why a dedicated module: attackers hide override instructions behind Unicode
 * tricks (zero-width joiners, fullwidth/compatibility glyphs, homoglyphs).
 * Folding those away with NFKC + zero-width stripping is the single highest
 * leverage defense, and every layer needs the exact same definition of it.
 */

/**
 * Zero-width and invisible formatting code points commonly abused to splice
 * hidden instructions into otherwise benign-looking text.
 *
 * U+200B ZERO WIDTH SPACE, U+200C ZWNJ, U+200D ZWJ, U+2060 WORD JOINER,
 * U+FEFF ZERO WIDTH NO-BREAK SPACE (BOM), and the bidi/word-joiner family
 * U+200E..U+200F, U+202A..U+202E, U+2066..U+2069.
 */
export const ZERO_WIDTH_REGEX =
  /[​‌‍‎‏⁠﻿‪-‮⁦-⁩]/g;

export function stripZeroWidth(input: string): string {
  return input.replace(ZERO_WIDTH_REGEX, '');
}

export function nfkc(input: string): string {
  return input.normalize('NFKC');
}

/**
 * Canonical matching form: strip zero-width characters first (so they cannot
 * break up keywords), then apply NFKC to fold compatibility/fullwidth glyphs
 * down to their ASCII equivalents.
 */
export function normalizeForMatching(input: string): string {
  return nfkc(stripZeroWidth(input));
}

/** Counts code points whose value is outside the ASCII range. */
export function nonAsciiRatio(input: string): number {
  if (input.length === 0) return 0;
  let nonAscii = 0;
  let total = 0;
  for (const ch of input) {
    total++;
    if (ch.codePointAt(0)! > 0x7f) nonAscii++;
  }
  return nonAscii / total;
}
