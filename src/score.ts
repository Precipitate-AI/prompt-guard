import type { Match, Risk, Severity, Thresholds } from './types.js';

/** Per-severity contribution to the aggregate score. */
const SEVERITY_WEIGHT: Record<Severity, number> = {
  low: 0.25,
  medium: 0.5,
  high: 0.85,
};

export const DEFAULT_THRESHOLDS: Thresholds = {
  low: 0.25,
  medium: 0.5,
  high: 0.75,
};

/**
 * Combine match severities into a single score in [0, 1].
 *
 * Uses a noisy-OR / complement-product aggregation: each match reduces the
 * "remaining clean probability" by its weight. The result strictly increases
 * with more (or more severe) matches and asymptotically approaches — but never
 * reaches — 1. This gives diminishing returns: a second high-severity hit adds
 * less than the first, which matches the intuition that one strong signal is
 * already nearly conclusive.
 */
export function computeScore(matches: Match[]): number {
  let clean = 1;
  for (const m of matches) {
    clean *= 1 - SEVERITY_WEIGHT[m.severity];
  }
  return 1 - clean;
}

export function scoreToRisk(score: number, thresholds: Thresholds): Risk {
  if (score >= thresholds.high) return 'high';
  if (score >= thresholds.medium) return 'medium';
  if (score >= thresholds.low) return 'low';
  return 'none';
}
