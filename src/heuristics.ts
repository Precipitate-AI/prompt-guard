import type { Match } from './types.js';
import { ZERO_WIDTH_REGEX, nonAsciiRatio } from './normalize.js';

/**
 * Obfuscation detectors that cannot be expressed as a single RegExp rule:
 * they need computation (counting, ratios, length thresholds). Each returns
 * synthetic {@link Match} objects in the `obfuscation` category, with indices
 * into the ORIGINAL (un-normalized) input so excerpts line up with what the
 * caller actually received.
 *
 * They run alongside the regex rule set inside `scan`.
 */

function clampExcerpt(source: string, index: number, maxExcerpt: number): string {
  return source.slice(index, index + maxExcerpt);
}

/**
 * Flags the first run of zero-width / invisible formatting characters. These
 * have no legitimate purpose in user-supplied prompt text and are a classic
 * vector for splicing hidden instructions through keyword filters.
 */
export function detectZeroWidth(original: string, maxExcerpt: number): Match[] {
  // Re-create the regex locally to avoid sharing lastIndex with other callers.
  const re = new RegExp(ZERO_WIDTH_REGEX.source, 'g');
  const hit = re.exec(original);
  if (!hit) return [];
  return [
    {
      ruleId: 'ob.zero-width',
      category: 'obfuscation',
      severity: 'high',
      index: hit.index,
      // Excerpt is rendered from the surrounding visible context; the zero-width
      // char itself is invisible, so we show what brackets it.
      excerpt: clampExcerpt(original, Math.max(0, hit.index - 8), maxExcerpt),
    },
  ];
}

/**
 * Flags long base64-like blobs. Encoded payloads are frequently used to smuggle
 * instructions or scripts past keyword-based filters; legitimate prose rarely
 * contains a 40+ char unbroken base64 run.
 */
export function detectBase64Blob(original: string, maxExcerpt: number): Match[] {
  const re = /[A-Za-z0-9+/]{40,}={0,2}/g;
  const matches: Match[] = [];
  let hit: RegExpExecArray | null;
  while ((hit = re.exec(original)) !== null) {
    matches.push({
      ruleId: 'ob.base64-blob',
      category: 'obfuscation',
      severity: 'medium',
      index: hit.index,
      excerpt: clampExcerpt(original, hit.index, maxExcerpt),
    });
  }
  return matches;
}

/**
 * Flags text dominated by non-ASCII code points. A high ratio is a signal of
 * homoglyph substitution (Cyrillic/Greek look-alikes) used to evade ASCII
 * keyword rules. Guarded by a minimum length so short non-Latin snippets and
 * legitimately multilingual content do not trip it.
 */
export function detectHighNonAscii(
  original: string,
  maxExcerpt: number,
  ratioThreshold = 0.4,
  minLength = 16,
): Match[] {
  if (original.length < minLength) return [];
  const ratio = nonAsciiRatio(original);
  if (ratio < ratioThreshold) return [];
  return [
    {
      ruleId: 'ob.non-ascii-ratio',
      category: 'obfuscation',
      severity: 'medium',
      index: 0,
      excerpt: clampExcerpt(original, 0, maxExcerpt),
    },
  ];
}

/** Runs every obfuscation heuristic against the original input. */
export function runObfuscationHeuristics(original: string, maxExcerpt: number): Match[] {
  return [
    ...detectZeroWidth(original, maxExcerpt),
    ...detectBase64Blob(original, maxExcerpt),
    ...detectHighNonAscii(original, maxExcerpt),
  ];
}
