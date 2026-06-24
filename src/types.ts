/**
 * Threat categories a rule can flag. Kept deliberately coarse so that
 * downstream consumers can map them to their own policy buckets.
 */
export type Category =
  | 'instruction_override'
  | 'role_hijack'
  | 'exfiltration'
  | 'obfuscation'
  | 'delimiter_injection'
  | 'tool_injection';

export type Severity = 'low' | 'medium' | 'high';

/**
 * A single detection rule. `pattern` is matched against the (optionally
 * normalized) input. Patterns are authored case-insensitive and global so a
 * single rule can produce multiple matches.
 */
export interface Rule {
  id: string;
  category: Category;
  severity: Severity;
  pattern: RegExp;
  description: string;
}

/** One concrete hit produced by a rule against an input. */
export interface Match {
  ruleId: string;
  category: Category;
  severity: Severity;
  /** Offset into the ORIGINAL input where the hit was observed. */
  index: number;
  /** A short, length-capped slice of the original text around the hit. */
  excerpt: string;
}

export type Risk = 'none' | 'low' | 'medium' | 'high';

export interface GuardResult {
  /** Aggregate risk score in [0, 1]. */
  score: number;
  risk: Risk;
  matches: Match[];
  /** Unique set of categories that fired, in first-seen order. */
  categories: Category[];
}

export interface Thresholds {
  low: number;
  medium: number;
  high: number;
}

export interface ScanOptions {
  /** Override the rule set entirely. Defaults to {@link defaultRules}. */
  rules?: Rule[];
  /** Score cutoffs for risk mapping. Defaults to low .25 / medium .5 / high .75. */
  thresholds?: Thresholds;
  /** Normalize a copy of the input (NFKC + strip zero-width) before matching. Default true. */
  normalizeFirst?: boolean;
  /** Max length of each match excerpt. Default 80. */
  maxExcerpt?: number;
}
