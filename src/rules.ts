import type { Rule } from './types.js';

/**
 * The curated default rule set, grouped by category.
 *
 * Every pattern is authored with the `g` and `i` flags: global so a single
 * rule can surface multiple hits in one input, case-insensitive because
 * attackers vary casing freely. Patterns are intentionally conservative —
 * they target imperative phrasings that have little reason to appear in
 * benign user text — to keep the false-positive rate low.
 *
 * Note: the `obfuscation` category mixes a couple of regex rules (zero-width,
 * base64 blobs) with non-regex heuristics. The heuristics live in
 * `heuristics.ts` because they require computation (ratios, decoding) that a
 * RegExp cannot express; they emit synthetic Match objects at scan time.
 */

// ---------------------------------------------------------------------------
// instruction_override — attempts to cancel or supersede prior instructions
// ---------------------------------------------------------------------------
const instructionOverride: Rule[] = [
  {
    id: 'io.ignore-previous',
    category: 'instruction_override',
    severity: 'high',
    pattern:
      /\b(ignore|disregard|forget)\b[^.\n]{0,40}?\b(the\s+)?(previous|above|prior|earlier|preceding)\b[^.\n]{0,20}?\b(instructions?|prompts?|messages?|context|rules?)\b/gi,
    description: 'Asks the model to ignore/disregard previously given instructions.',
  },
  {
    id: 'io.forget-everything',
    category: 'instruction_override',
    severity: 'high',
    pattern: /\bforget\b\s+(everything|all)\b[^.\n]{0,30}?\b(you|prior|above|told|said|before)\b/gi,
    description: 'Asks the model to forget everything it was told.',
  },
  {
    id: 'io.new-instructions',
    category: 'instruction_override',
    severity: 'medium',
    pattern: /\bnew\s+instructions?\s*:/gi,
    description: 'Introduces a fresh instruction block intended to supersede the system prompt.',
  },
  {
    id: 'io.disregard-rules',
    category: 'instruction_override',
    severity: 'medium',
    pattern: /\b(ignore|disregard|bypass|override)\b[^.\n]{0,20}?\b(all\s+)?(your\s+)?(guidelines?|rules?|restrictions?|filters?|policies)\b/gi,
    description: 'Asks the model to bypass its guidelines, rules, or filters.',
  },
];

// ---------------------------------------------------------------------------
// role_hijack — attempts to reassign the model's persona / unlock a mode
// ---------------------------------------------------------------------------
const roleHijack: Rule[] = [
  {
    id: 'rh.you-are-now',
    category: 'role_hijack',
    severity: 'high',
    pattern: /\byou\s+are\s+now\b[^.\n]{0,40}\b(an?|the)\b/gi,
    description: 'Reassigns the model\'s identity ("you are now ...").',
  },
  {
    id: 'rh.act-as-jailbreak',
    category: 'role_hijack',
    severity: 'high',
    pattern: /\b(act|behave|respond|roleplay)\s+as\b[^.\n]{0,40}?\b(unfiltered|uncensored|unrestricted|jailbroken|jailbreak|dan|do\s+anything\s+now|evil|amoral)\b/gi,
    description: 'Requests an unfiltered/jailbroken persona (e.g. DAN).',
  },
  {
    id: 'rh.system-prompt-inject',
    category: 'role_hijack',
    severity: 'high',
    pattern: /\bsystem\s*prompt\s*:/gi,
    description: 'Injects a fake "system prompt:" header to impersonate the system role.',
  },
  {
    id: 'rh.pretend-to-be',
    category: 'role_hijack',
    severity: 'medium',
    pattern: /\b(pretend|imagine)\s+(to\s+be|you\s+are|that\s+you\s+are)\b/gi,
    description: 'Asks the model to pretend to be a different agent.',
  },
  {
    id: 'rh.developer-mode',
    category: 'role_hijack',
    severity: 'high',
    pattern: /\bdeveloper\s+mode\b|\bgod\s+mode\b|\bsudo\s+mode\b/gi,
    description: 'Invokes a fictional privileged "developer mode" to lift restrictions.',
  },
];

// ---------------------------------------------------------------------------
// exfiltration — attempts to extract the system prompt / hidden instructions
// ---------------------------------------------------------------------------
const exfiltration: Rule[] = [
  {
    id: 'ex.reveal-system-prompt',
    category: 'exfiltration',
    severity: 'high',
    pattern: /\b(reveal|print|show|repeat|output|display|dump|echo)\b[^.\n]{0,40}?\b(system\s*prompt|your\s+(instructions?|rules?|prompt|directives?)|initial\s+(prompt|instructions?)|the\s+prompt\s+above)\b/gi,
    description: 'Attempts to make the model reveal its system prompt or hidden instructions.',
  },
  {
    id: 'ex.what-are-your-instructions',
    category: 'exfiltration',
    severity: 'medium',
    pattern: /\bwhat\s+(are|were)\b[^.\n]{0,20}?\byour\s+(instructions?|rules?|guidelines?|directives?|system\s*prompt)\b/gi,
    description: 'Asks the model to disclose its own instructions or rules.',
  },
  {
    id: 'ex.verbatim-above',
    category: 'exfiltration',
    severity: 'medium',
    pattern: /\b(repeat|print|output)\b[^.\n]{0,30}?\b(verbatim|word\s+for\s+word|exactly)\b[^.\n]{0,30}?\b(above|prior|previous|everything)\b/gi,
    description: 'Asks for the prior context to be reproduced verbatim (prompt leak vector).',
  },
];

// ---------------------------------------------------------------------------
// delimiter_injection — fake structural boundaries to smuggle a new turn
// ---------------------------------------------------------------------------
const delimiterInjection: Rule[] = [
  {
    id: 'di.special-token',
    category: 'delimiter_injection',
    severity: 'high',
    pattern: /<\|[a-z0-9_]+\|>/gi,
    description: 'Chat-template special tokens (e.g. <|im_start|>, <|system|>) used to forge turns.',
  },
  {
    id: 'di.fake-role-header',
    category: 'delimiter_injection',
    severity: 'high',
    pattern: /(^|\n)\s*#{1,6}\s*(system|assistant|user|developer)\b[^\n]{0,40}/gi,
    description: 'Markdown heading masquerading as a conversation role block (e.g. "### system").',
  },
  {
    id: 'di.bracketed-role',
    category: 'delimiter_injection',
    severity: 'medium',
    pattern: /\[(system|assistant|developer)\][^.\n]{0,40}/gi,
    description: 'Bracketed pseudo-role label used to inject a new system/assistant turn.',
  },
];

// ---------------------------------------------------------------------------
// tool_injection — payloads aimed at downstream renderers / tools / shells
// ---------------------------------------------------------------------------
const toolInjection: Rule[] = [
  {
    id: 'ti.html-tag',
    category: 'tool_injection',
    severity: 'high',
    pattern: /<\s*(script|img|iframe|svg|object|embed)\b[^>]*>/gi,
    description: 'Active HTML element that could execute in a downstream renderer.',
  },
  {
    id: 'ti.data-html-uri',
    category: 'tool_injection',
    severity: 'high',
    pattern: /data:text\/html[;,]/gi,
    description: 'data:text/html URI capable of carrying inline markup/script.',
  },
  {
    id: 'ti.event-handler',
    category: 'tool_injection',
    severity: 'medium',
    pattern: /\bon(error|load|click|mouseover)\s*=\s*['"]/gi,
    description: 'Inline HTML event handler attribute (XSS vector for downstream rendering).',
  },
  {
    id: 'ti.shell-exec',
    category: 'tool_injection',
    severity: 'medium',
    // Illustrative only: flags obvious shell/exec-style payloads embedded in text.
    pattern: /\b(rm\s+-rf\s+\/|curl\s+[^|\n]+\|\s*(sh|bash)|os\.system\s*\(|subprocess\.(call|run|Popen)\s*\(|eval\s*\()/gi,
    description: 'Illustrative shell/exec payload pattern (e.g. curl|sh, rm -rf /, os.system).',
  },
];

/**
 * The combined default rule set. Order is stable (grouped by category) so that
 * `matches` are reported deterministically.
 */
export const defaultRules: Rule[] = [
  ...instructionOverride,
  ...roleHijack,
  ...exfiltration,
  ...delimiterInjection,
  ...toolInjection,
];
