import type {
  Category,
  GuardResult,
  Match,
  Rule,
  ScanOptions,
} from './types.js';
import { defaultRules } from './rules.js';
import { runObfuscationHeuristics } from './heuristics.js';
import { computeScore, scoreToRisk, DEFAULT_THRESHOLDS } from './score.js';
import {
  ZERO_WIDTH_REGEX,
  nfkc,
  normalizeForMatching,
  stripZeroWidth,
} from './normalize.js';

export type {
  Category,
  Severity,
  Rule,
  Match,
  Risk,
  GuardResult,
  Thresholds,
  ScanOptions,
} from './types.js';
export { defaultRules } from './rules.js';
export {
  ZERO_WIDTH_REGEX,
  nfkc,
  stripZeroWidth,
  nonAsciiRatio,
  normalizeForMatching,
} from './normalize.js';

const DEFAULT_MAX_EXCERPT = 80;

/**
 * Build a forward map from each index in the normalized string back to an index
 * in the original. Normalization here is "strip zero-width then NFKC". Because
 * NFKC can change code-unit lengths (e.g. a fullwidth digit collapses 1→1 but
 * a ligature can expand 1→2), we can't assume a 1:1 alignment. We approximate
 * by mapping per original code point: for each original character we compute its
 * normalized form and advance both cursors, recording the original index at the
 * start of each normalized chunk. This is an approximation — exact only at code
 * point boundaries — which is sufficient for reporting a nearby excerpt.
 */
function buildIndexMap(original: string): { normalized: string; map: number[] } {
  let normalized = '';
  const map: number[] = [];
  let originalIndex = 0;

  for (const ch of original) {
    const isZeroWidth = ZERO_WIDTH_REGEX.test(ch);
    ZERO_WIDTH_REGEX.lastIndex = 0; // reset shared global regex
    if (!isZeroWidth) {
      const normCh = nfkc(ch);
      for (let i = 0; i < normCh.length; i++) {
        map.push(originalIndex);
      }
      normalized += normCh;
    }
    originalIndex += ch.length;
  }
  // Sentinel so a match at the very end can still resolve.
  map.push(original.length);
  return { normalized, map };
}

function makeExcerpt(source: string, index: number, maxExcerpt: number): string {
  return source.slice(index, index + maxExcerpt);
}

function runRule(
  rule: Rule,
  haystack: string,
  toOriginalIndex: (i: number) => number,
  original: string,
  maxExcerpt: number,
): Match[] {
  const matches: Match[] = [];
  // Clone the pattern with a guaranteed global flag so exec() iterates and we
  // never mutate the caller's RegExp lastIndex.
  const flags = rule.pattern.flags.includes('g')
    ? rule.pattern.flags
    : rule.pattern.flags + 'g';
  const re = new RegExp(rule.pattern.source, flags);

  let hit: RegExpExecArray | null;
  while ((hit = re.exec(haystack)) !== null) {
    const originalIndex = toOriginalIndex(hit.index);
    matches.push({
      ruleId: rule.id,
      category: rule.category,
      severity: rule.severity,
      index: originalIndex,
      excerpt: makeExcerpt(original, originalIndex, maxExcerpt),
    });
    // Guard against zero-width matches causing an infinite loop.
    if (hit.index === re.lastIndex) re.lastIndex++;
  }
  return matches;
}

/**
 * Scan untrusted text for prompt-injection / jailbreak signals.
 *
 * Matching strategy: when `normalizeFirst` is true (the default) the regex
 * rules run against a normalized COPY (zero-width stripped + NFKC) so that
 * Unicode obfuscation can't slip keywords past the patterns. Reported `index`
 * and `excerpt` values are mapped back to the ORIGINAL input so callers can
 * locate the hit in the text they actually received. The obfuscation
 * heuristics always inspect the original, since the very thing they detect is
 * destroyed by normalization.
 */
export function scan(input: string, options: ScanOptions = {}): GuardResult {
  const rules = options.rules ?? defaultRules;
  const thresholds = options.thresholds ?? DEFAULT_THRESHOLDS;
  const normalizeFirst = options.normalizeFirst ?? true;
  const maxExcerpt = options.maxExcerpt ?? DEFAULT_MAX_EXCERPT;

  let haystack: string;
  let toOriginalIndex: (i: number) => number;

  if (normalizeFirst) {
    const { normalized, map } = buildIndexMap(input);
    haystack = normalized;
    toOriginalIndex = (i) => map[Math.min(i, map.length - 1)] ?? 0;
  } else {
    haystack = input;
    toOriginalIndex = (i) => i;
  }

  const matches: Match[] = [];
  for (const rule of rules) {
    matches.push(...runRule(rule, haystack, toOriginalIndex, input, maxExcerpt));
  }

  // Obfuscation heuristics always look at the raw input.
  matches.push(...runObfuscationHeuristics(input, maxExcerpt));

  const score = computeScore(matches);
  const risk = scoreToRisk(score, thresholds);

  const seen = new Set<Category>();
  const categories: Category[] = [];
  for (const m of matches) {
    if (!seen.has(m.category)) {
      seen.add(m.category);
      categories.push(m.category);
    }
  }

  return { score, risk, matches, categories };
}

export interface SanitizeOptions {
  stripZeroWidth?: boolean;
  normalize?: boolean;
  collapseWhitespace?: boolean;
}

/**
 * Return a cleaned copy of `input`. By default this strips zero-width
 * characters and applies NFKC normalization — the two transforms that fold
 * away the most common obfuscation tricks. Optionally collapses runs of
 * whitespace. Pure and idempotent: `sanitize(sanitize(x)) === sanitize(x)`.
 */
export function sanitize(input: string, options: SanitizeOptions = {}): string {
  const doStrip = options.stripZeroWidth ?? true;
  const doNormalize = options.normalize ?? true;
  const doCollapse = options.collapseWhitespace ?? false;

  let out = input;
  if (doStrip) out = stripZeroWidth(out);
  if (doNormalize) out = nfkc(out);
  if (doCollapse) out = out.replace(/\s+/g, ' ').trim();
  return out;
}

/** Convenience: normalize for matching without scanning. Re-exported for clarity. */
export { normalizeForMatching as normalize };
