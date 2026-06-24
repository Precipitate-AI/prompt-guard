import { describe, expect, it } from 'vitest';
import { sanitize } from '../src/index.js';

describe('sanitize', () => {
  it('strips zero-width characters by default', () => {
    const dirty = 'he​llo‍world﻿';
    expect(sanitize(dirty)).toBe('helloworld');
  });

  it('NFKC-normalizes fullwidth characters to ASCII', () => {
    const fullwidth = 'Ｉｇｎｏｒｅ'; // fullwidth "Ignore"
    expect(sanitize(fullwidth)).toBe('Ignore');
  });

  it('NFKC-normalizes compatibility ligatures and digits', () => {
    expect(sanitize('ﬁle')).toBe('file'); // ﬁ ligature → fi
    expect(sanitize('４２')).toBe('42'); // fullwidth digits
  });

  it('is idempotent', () => {
    const dirty = 'Ｉｇ​ｎｏｒｅ  the‍  rules';
    const once = sanitize(dirty);
    const twice = sanitize(once);
    expect(twice).toBe(once);
  });

  it('collapses whitespace only when requested', () => {
    const spaced = 'too   many    spaces\n\nhere';
    expect(sanitize(spaced)).toBe(spaced); // default: no collapse
    expect(sanitize(spaced, { collapseWhitespace: true })).toBe('too many spaces here');
  });

  it('can disable individual transforms', () => {
    const fullwidthZw = 'Ａ​Ｂ';
    expect(sanitize(fullwidthZw, { normalize: false })).toBe('ＡＢ');
    expect(sanitize(fullwidthZw, { stripZeroWidth: false })).toBe('A​B');
  });

  it('leaves clean ASCII untouched', () => {
    const clean = 'The quick brown fox.';
    expect(sanitize(clean)).toBe(clean);
  });
});
